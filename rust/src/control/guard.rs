//! Independent L1/L2 checks continue while authenticated L3 probes run. The
//! guard is deliberately one-way: it can only request proxy shutdown.
use super::{
    connectivity, logfile,
    obs::Logger,
    proxyctl::{self, Controller, ErrorKind, Kind, Request},
    sysproxy,
};
use std::{
    collections::BTreeMap,
    fs,
    io::Write,
    path::Path,
    time::{Duration, Instant},
};
use tokio_util::sync::CancellationToken;
const DAEMON: &str = "127.0.0.1:1080";
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Heartbeat {
    Invalid,
    Fresh,
    Stale,
}
pub fn classify_heartbeat(raw: Result<&str, ()>, now: i64) -> Heartbeat {
    match raw.ok().and_then(|s| s.trim().parse::<i64>().ok()) {
        None => Heartbeat::Invalid,
        Some(ts) if now.saturating_sub(ts) <= 6 => Heartbeat::Fresh,
        _ => Heartbeat::Stale,
    }
}
fn heartbeat(dir: &Path) -> Heartbeat {
    let raw = fs::read_to_string(dir.join("app-heartbeat"));
    classify_heartbeat(raw.as_deref().map_err(|_| ()), proxyctl::unix_now())
}
#[derive(Default)]
pub struct L1Debounce {
    stale_since: Option<Instant>,
}
impl L1Debounce {
    pub fn reset(&mut self) {
        self.stale_since = None;
    }
    fn confirmed(&mut self, now: Instant, state: Heartbeat) -> bool {
        match state {
            Heartbeat::Fresh => {
                self.reset();
                false
            }
            Heartbeat::Invalid => {
                self.reset();
                true
            }
            Heartbeat::Stale => {
                let since = self.stale_since.get_or_insert(now);
                now.saturating_duration_since(*since) >= Duration::from_secs(2)
            }
        }
    }
    pub fn evaluate(
        &mut self,
        now: Instant,
        state: Heartbeat,
        app_alive: impl FnOnce() -> bool,
        daemon_alive: bool,
    ) -> Option<&'static str> {
        if self.confirmed(now, state) {
            if !app_alive() {
                return Some("l1_app_down");
            }
            self.reset();
        }
        if !daemon_alive {
            return Some("l2_daemon_down");
        }
        None
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Verdict {
    pub disable: bool,
    pub state: &'static str,
    pub msg: &'static str,
}
pub fn classify_outage(via_proxy: bool, direct: bool, proxy_by_ip: bool) -> Verdict {
    if via_proxy {
        Verdict {
            disable: false,
            state: "ok",
            msg: "proxy on, internet verificato",
        }
    } else if direct {
        Verdict {
            disable: true,
            state: "l3_autoheal",
            msg: "SLB bloccava internet, proxy spento e connessione ripristinata",
        }
    } else if proxy_by_ip {
        Verdict {
            disable: false,
            state: "dns_poisoned",
            msg: "i nomi non si risolvono ma la rete per IP e' viva: proxy acceso, risolve lui",
        }
    } else {
        Verdict {
            disable: false,
            state: "no_internet",
            msg: "nessun internet ne' via proxy ne' diretto: non tocco",
        }
    }
}
pub fn confirm_l3(streak: usize, v: Verdict) -> (usize, bool) {
    if v.state != "l3_autoheal" {
        (0, false)
    } else {
        (streak + 1, streak + 1 >= 2)
    }
}
#[derive(Debug)]
pub struct Outcome {
    pub action: &'static str,
    pub error: String,
}
pub async fn apply_verdict(ctl: &Controller, v: Verdict, generation: u64) -> Outcome {
    if !v.disable {
        return Outcome {
            action: "nessuna",
            error: String::new(),
        };
    }
    let mut req = Request::new(Kind::Safety, v.state);
    req.expect_generation = generation;
    outcome(ctl.disable(req).await)
}
pub async fn safety_off(ctl: &Controller, reason: &str) -> Outcome {
    outcome(ctl.disable(Request::new(Kind::Safety, reason)).await)
}
fn outcome(result: Result<proxyctl::Transition, proxyctl::Error>) -> Outcome {
    match result {
        Ok(_) => Outcome {
            action: "proxy_off",
            error: String::new(),
        },
        Err(e) => Outcome {
            action: if e.kind == ErrorKind::StaleGeneration {
                "stale"
            } else if e.result.applied {
                "proxy_off_parziale"
            } else {
                "fallita"
            },
            error: e.to_string(),
        },
    }
}
struct Observation {
    generation: u64,
    via_proxy: bool,
    direct: bool,
    proxy_by_ip: bool,
}
async fn outage(generation: u64, cancel: CancellationToken) -> Observation {
    let via_proxy = connectivity::check(true, cancel.clone()).await.reachable;
    let mut out = Observation {
        generation,
        via_proxy,
        direct: false,
        proxy_by_ip: false,
    };
    if !via_proxy && !cancel.is_cancelled() {
        out.direct = connectivity::check(false, cancel.clone()).await.reachable;
        if !out.direct && !cancel.is_cancelled() {
            out.proxy_by_ip = by_ip(cancel).await;
        }
    }
    out
}
async fn by_ip(cancel: CancellationToken) -> bool {
    // An authenticated literal-IP request distinguishes broken name resolution.
    // curl is an OS utility; all SmartLB decisions remain in Rust.
    let mut cmd = tokio::process::Command::new("/usr/bin/curl");
    cmd.args([
        "--socks5-hostname",
        DAEMON,
        "-s",
        "--connect-timeout",
        "1",
        "--max-time",
        "2",
        "-o",
        "/dev/null",
        "-w",
        "%{http_code}",
        "https://1.1.1.1/",
    ])
    .kill_on_drop(true);
    tokio::select! {_ = cancel.cancelled()=>false,_ = tokio::time::sleep(Duration::from_millis(2500))=>false,result=cmd.output()=>result.is_ok_and(|o|{let code=String::from_utf8_lossy(&o.stdout);!code.trim().is_empty()&&code.trim()!="000"})}
}
pub struct Config {
    pub every: Duration,
    pub health_every: u64,
    pub log: std::path::PathBuf,
    pub log_max: u64,
}
impl Default for Config {
    fn default() -> Self {
        Self {
            every: Duration::from_secs(1),
            health_every: 2,
            log: logfile::dir().join("smartlb-guard.log"),
            log_max: 4 << 20,
        }
    }
}
fn duration(raw: &str) -> Result<Duration, String> {
    let mut remaining = raw.strip_prefix('+').unwrap_or(raw);
    let mut seconds = 0.;
    while !remaining.is_empty() {
        let number_end = remaining
            .find(|c: char| !c.is_ascii_digit() && c != '.')
            .ok_or("duration requires a unit")?;
        let number = remaining[..number_end]
            .parse::<f64>()
            .map_err(|_| "invalid interval")?;
        let unit = &remaining[number_end..];
        let (length, multiplier) = [
            ("ns", 1e-9),
            ("us", 1e-6),
            ("µs", 1e-6),
            ("μs", 1e-6),
            ("ms", 1e-3),
            ("s", 1.),
            ("m", 60.),
            ("h", 3600.),
        ]
        .into_iter()
        .find_map(|(suffix, factor)| unit.starts_with(suffix).then_some((suffix.len(), factor)))
        .ok_or("unknown duration unit")?;
        seconds += number * multiplier;
        remaining = &unit[length..];
    }
    if !seconds.is_finite() || seconds <= 0. {
        return Err("invalid interval".into());
    }
    Duration::try_from_secs_f64(seconds).map_err(|e| e.to_string())
}
pub fn parse_args(args: &[String]) -> Result<Config, String> {
    let mut c = Config::default();
    let mut i = 0;
    while i < args.len() {
        let argument = args[i].trim_start_matches('-');
        i += 1;
        let (key, inline) = argument
            .split_once('=')
            .map_or((argument, None), |(k, v)| (k, Some(v)));
        if matches!(key, "h" | "help") {
            return Err("smartlb-guard [-every 1s] [-health 2] [-log PATH] [-logmax 4]".into());
        }
        let v = if let Some(value) = inline {
            value
        } else {
            let value = args
                .get(i)
                .ok_or_else(|| format!("missing value for {key}"))?;
            i += 1;
            value
        };
        match key {
            "every" => c.every = duration(v)?,
            "health" => c.health_every = v.parse().map_err(|_| "invalid health cadence")?,
            "log" => c.log = v.into(),
            "logmax" => {
                let m: i64 = v.parse().map_err(|_| "invalid log size")?;
                c.log_max = if m <= 0 {
                    logfile::DEFAULT_MAX_BYTES
                } else {
                    (m as u64).checked_mul(1 << 20).ok_or("log size overflow")?
                };
            }
            _ => return Err(format!("unknown option {key}")),
        }
    }
    if c.every.is_zero() || c.health_every == 0 {
        return Err("tick and health cadence must be positive".into());
    }
    Ok(c)
}
struct Reports {
    last: String,
    seen: BTreeMap<String, u64>,
    last_summary: Instant,
}
impl Reports {
    fn new() -> Self {
        Self {
            last: String::new(),
            seen: BTreeMap::new(),
            last_summary: Instant::now(),
        }
    }
    fn report(&mut self, logger: &Logger, state: &str, mut fields: Vec<(&str, String)>) {
        *self.seen.entry(state.into()).or_default() += 1;
        if state == self.last {
            return;
        }
        self.last = state.into();
        fields.insert(0, ("state", state.into()));
        logger.event("verdict", &fields);
    }
    fn summary(&mut self, logger: &Logger) {
        if self.last_summary.elapsed() < Duration::from_secs(300) {
            return;
        }
        let checks = self
            .seen
            .iter()
            .map(|(k, v)| format!("{k}:{v}"))
            .collect::<Vec<_>>()
            .join(",");
        logger.event(
            "heartbeat",
            &[
                ("state", self.last.clone()),
                ("window", "300s".into()),
                ("checks", checks),
            ],
        );
        self.seen.clear();
        self.last_summary = Instant::now();
    }
}
pub async fn run(config: Config, cancel: CancellationToken) -> Result<(), String> {
    let output: Box<dyn Write + Send> = if !config.log.as_os_str().is_empty() {
        match logfile::Writer::open(&config.log, config.log_max) {
            Ok(w) => Box::new(w),
            Err(_) => Box::new(std::io::stderr()),
        }
    } else {
        Box::new(std::io::stderr())
    };
    let events = Logger::new(output, "guard");
    let dir = proxyctl::default_dir();
    let _singleton = proxyctl::acquire_singleton(&dir, "guard").map_err(|e| {
        events.event("start_refused", &[("err", e.to_string())]);
        e.to_string()
    })?;
    let ctl = Controller::default();
    events.event(
        "start",
        &[
            ("pid", std::process::id().to_string()),
            ("tick", format!("{}s", config.every.as_secs_f64())),
            ("health_every", config.health_every.to_string()),
            ("log", config.log.display().to_string()),
        ],
    );
    let mut report = Reports::new();
    let mut tick = 0u64;
    let mut failures = 0;
    let mut l3_generation = 0;
    let mut l1 = L1Debounce::default();
    let mut pending: Option<(CancellationToken, tokio::task::JoinHandle<Observation>)> = None;
    let mut interval = tokio::time::interval(config.every);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    interval.tick().await;
    loop {
        tokio::select! {_ = cancel.cancelled()=>break,_ = interval.tick()=>{}}
        tick = tick.wrapping_add(1);
        report.summary(&events);
        if !sysproxy::any_socks_enabled().await {
            l1.reset();
            if let Some((c, t)) = pending.take() {
                c.cancel();
                t.abort();
            }
            failures = 0;
            report.report(&events, "proxy_off", vec![]);
            continue;
        }
        let state = heartbeat(&dir);
        let daemon_alive = sysproxy::is_listening(DAEMON).await;
        let reason = l1.evaluate(
            Instant::now(),
            state,
            || heartbeat(&dir) == Heartbeat::Fresh,
            daemon_alive,
        );
        if let Some(reason) = reason {
            if let Some((c, t)) = pending.take() {
                c.cancel();
                t.abort();
            }
            failures = 0;
            let o = safety_off(&ctl, reason).await;
            report.report(
                &events,
                reason,
                vec![("action", o.action.into()), ("err", o.error)],
            );
            continue;
        }
        if pending.as_ref().is_some_and(|(_, t)| t.is_finished()) {
            let (token, task) = pending.take().unwrap();
            let result = task.await;
            token.cancel();
            if let Ok(observed) = result {
                let current = ctl.snapshot();
                if !current.consistent
                    || current.generation != observed.generation
                    || current.proxy != "on"
                {
                    failures = 0;
                    report.report(
                        &events,
                        "l3_stale",
                        vec![("generation", observed.generation.to_string())],
                    );
                    continue;
                }
                if l3_generation != observed.generation {
                    failures = 0;
                }
                l3_generation = observed.generation;
                let verdict =
                    classify_outage(observed.via_proxy, observed.direct, observed.proxy_by_ip);
                if verdict.disable {
                    let (next, confirmed) = confirm_l3(failures, verdict);
                    failures = next;
                    if !confirmed {
                        report.report(
                            &events,
                            "l3_suspect",
                            vec![
                                ("action", "attesa".into()),
                                ("failures", failures.to_string()),
                            ],
                        );
                        continue;
                    }
                }
                failures = 0;
                let o = apply_verdict(&ctl, verdict, observed.generation).await;
                let state = if !matches!(o.action, "nessuna" | "proxy_off") {
                    format!("{}:{}", verdict.state, o.action)
                } else {
                    verdict.state.into()
                };
                report.report(
                    &events,
                    &state,
                    vec![
                        ("action", o.action.into()),
                        ("generation", observed.generation.to_string()),
                        ("via_proxy", observed.via_proxy.to_string()),
                        ("direct", observed.direct.to_string()),
                        ("by_ip", observed.proxy_by_ip.to_string()),
                        ("err", o.error),
                        ("msg", verdict.msg.into()),
                    ],
                );
            } else {
                failures = 0;
            }
        }
        if pending.is_none() && tick.is_multiple_of(config.health_every) {
            let s = ctl.snapshot();
            if !s.consistent || s.proxy != "on" {
                report.report(&events, "l3_unknown", vec![("action", "nessuna".into())]);
                continue;
            }
            let token = cancel.child_token();
            pending = Some((token.clone(), tokio::spawn(outage(s.generation, token))));
        }
    }
    if let Some((c, mut t)) = pending {
        c.cancel();
        if tokio::time::timeout(Duration::from_secs(2), &mut t)
            .await
            .is_err()
        {
            t.abort();
            let _ = t.await;
        }
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn guard_flags_preserve_equals_and_compound_durations() {
        let args = ["-every=1m30.5s", "--health=3", "-log=", "-logmax=0"].map(str::to_string);
        let c = parse_args(&args).unwrap();
        assert_eq!(c.every, Duration::from_millis(90500));
        assert_eq!(c.health_every, 3);
        assert!(c.log.as_os_str().is_empty());
        assert_eq!(c.log_max, logfile::DEFAULT_MAX_BYTES);
        for raw in [
            "-1s",
            "0s",
            "1e300s",
            "NaNs",
            "999999999999999999999999h",
            "bad",
            "1",
        ] {
            assert!(duration(raw).is_err(), "{raw}");
        }
        assert_eq!(duration("250ms").unwrap(), Duration::from_millis(250));
    }
    #[test]
    fn heartbeat_boundaries_and_numeric_staleness() {
        for (raw, want) in [
            (Ok("994\n"), Heartbeat::Fresh),
            (Ok("993"), Heartbeat::Stale),
            (Err(()), Heartbeat::Invalid),
            (Ok(""), Heartbeat::Invalid),
            (Ok("invalid"), Heartbeat::Invalid),
        ] {
            assert_eq!(classify_heartbeat(raw, 1000), want);
        }
        let t = Instant::now();
        let mut l = L1Debounce::default();
        for ms in [0, 1000, 1999] {
            assert_eq!(
                l.evaluate(
                    t + Duration::from_millis(ms),
                    Heartbeat::Stale,
                    || panic!("early recheck"),
                    true
                ),
                None
            );
        }
        assert_eq!(
            l.evaluate(t + Duration::from_secs(2), Heartbeat::Stale, || false, true),
            Some("l1_app_down")
        );
    }
    #[test]
    fn fresh_reset_and_final_recovery_cancel_suspicion() {
        let t = Instant::now();
        let mut l = L1Debounce::default();
        assert_eq!(l.evaluate(t, Heartbeat::Stale, || false, true), None);
        assert_eq!(
            l.evaluate(t + Duration::from_secs(2), Heartbeat::Stale, || true, true),
            None
        );
        assert!(l.stale_since.is_none());
        assert_eq!(
            l.evaluate(t + Duration::from_secs(3), Heartbeat::Stale, || false, true),
            None
        );
        l.reset();
        assert_eq!(
            l.evaluate(t + Duration::from_secs(9), Heartbeat::Stale, || false, true),
            None
        );
        assert_eq!(
            l.evaluate(
                t + Duration::from_secs(10),
                Heartbeat::Fresh,
                || false,
                true
            ),
            None
        );
        assert!(l.stale_since.is_none());
    }
    #[test]
    fn invalid_is_immediate_and_l2_independent_during_grace() {
        let t = Instant::now();
        let mut l = L1Debounce::default();
        assert_eq!(
            l.evaluate(t, Heartbeat::Invalid, || false, true),
            Some("l1_app_down")
        );
        assert_eq!(
            l.evaluate(t, Heartbeat::Stale, || panic!("unconfirmed recheck"), false),
            Some("l2_daemon_down")
        );
        assert_eq!(
            l.evaluate(
                t + Duration::from_secs(1),
                Heartbeat::Stale,
                || panic!("unconfirmed recheck"),
                true
            ),
            None
        );
    }
    #[test]
    fn outage_needs_direct_proof_and_two_failures() {
        assert!(!classify_outage(false, false, false).disable);
        assert!(!classify_outage(false, false, true).disable);
        assert!(!classify_outage(true, true, false).disable);
        let v = classify_outage(false, true, false);
        assert_eq!(confirm_l3(0, v), (1, false));
        assert_eq!(confirm_l3(1, v), (2, true));
        assert_eq!(
            confirm_l3(1, classify_outage(true, false, false)),
            (0, false)
        );
    }
    #[tokio::test]
    async fn listener_real_local_socket_and_dead_port() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a = l.local_addr().unwrap().to_string();
        assert!(sysproxy::is_listening(&a).await);
        drop(l);
        assert!(!sysproxy::is_listening(&a).await);
    }
    #[tokio::test]
    async fn stalled_l3_does_not_block_l1_l2_evaluation() {
        let task = tokio::spawn(std::future::pending::<Observation>());
        let t = Instant::now();
        let mut l = L1Debounce::default();
        for i in 0..3 {
            assert_eq!(
                l.evaluate(
                    t + Duration::from_secs(i),
                    Heartbeat::Stale,
                    || false,
                    false
                ),
                if i < 2 {
                    Some("l2_daemon_down")
                } else {
                    Some("l1_app_down")
                }
            );
        }
        assert!(!task.is_finished());
        task.abort();
    }
}
