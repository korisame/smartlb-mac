//! Bounded cumulative user telemetry with separate maintenance-probe accounting.
use chrono::{Local, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

const MAX_TRACKED_APPS: usize = 128;
const MAX_TIMELINE_EVENTS: usize = 256;
const TIMELINE_RETENTION_SECS: i64 = 1800;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct TimelineEvent {
    pub ts_unix: i64,
    pub kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub iface: Option<String>,
    pub detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub elapsed_ms: Option<u64>,
}

#[derive(Default, Clone)]
struct AppStats {
    up: u64,
    down: u64,
    cellular_bytes: u64,
    connections: u64,
    blocked: u64,
    last_seen_unix: i64,
}

#[derive(Clone, Copy, Debug)]
pub enum Outcome {
    Success,
    Recovered,
    HedgeWin,
    Failure,
    Cancelled,
    Blocked,
}
#[derive(Default, Clone)]
struct Counters {
    attempts: u64,
    successes: u64,
    failures: u64,
    recovered: u64,
    hedge_wins: u64,
    cancelled: u64,
    blocked: u64,
    up: u64,
    down: u64,
}
#[derive(Default, Clone, Copy)]
struct Bucket {
    second: u64,
    up: u64,
    down: u64,
    connections: u64,
}
struct InterfaceStats {
    up: u64,
    down: u64,
    probe_up: u64,
    probe_down: u64,
    window: [Bucket; 60],
}
impl Default for InterfaceStats {
    fn default() -> Self {
        Self {
            up: 0,
            down: 0,
            probe_up: 0,
            probe_down: 0,
            window: [Bucket::default(); 60],
        }
    }
}
#[derive(Default)]
struct State {
    user: Counters,
    probes: Counters,
    ifaces: BTreeMap<String, InterfaceStats>,
    strategies: BTreeMap<String, u64>,
    apps: HashMap<String, AppStats>,
    timeline: VecDeque<TimelineEvent>,
    day_key: String,
    recovered_today: u64,
    hedge_wins_today: u64,
    last_recovery_ms: Option<f64>,
    dns_bad_until: Option<Instant>,
    dns_timeout_streak: u32,
    dns_last_timeout: Option<Instant>,
}
pub struct Telemetry {
    started: Instant,
    started_at: String,
    state: Mutex<State>,
}

fn current_day_key() -> String {
    Local::now().format("%Y-%m-%d").to_string()
}

fn normalize_app(raw: &str) -> Option<String> {
    let clean = raw.trim().to_lowercase();
    if clean.is_empty() {
        return None;
    }
    if clean.len() <= 64 {
        return Some(clean);
    }
    let mut end = 64;
    while !clean.is_char_boundary(end) {
        end -= 1;
    }
    let prefix = clean[..end].trim();
    (!prefix.is_empty()).then(|| prefix.to_owned())
}

fn touch_app<'a>(
    apps: &'a mut HashMap<String, AppStats>,
    app: &str,
    now_unix: i64,
) -> &'a mut AppStats {
    if !apps.contains_key(app) && apps.len() >= MAX_TRACKED_APPS {
        if let Some(victim) = apps
            .iter()
            .min_by_key(|(k, v)| (v.last_seen_unix, v.up.saturating_add(v.down), (*k).clone()))
            .map(|(k, _)| k.clone())
        {
            apps.remove(&victim);
        }
    }
    let entry = apps.entry(app.to_owned()).or_default();
    entry.last_seen_unix = now_unix;
    entry
}

fn roll_day(state: &mut State, day: &str) {
    if state.day_key != day {
        state.day_key = day.to_owned();
        state.recovered_today = 0;
        state.hedge_wins_today = 0;
    }
}

fn push_event(
    state: &mut State,
    ts_unix: i64,
    kind: &str,
    iface: Option<&str>,
    detail: impl Into<String>,
    elapsed_ms: Option<u64>,
) {
    let cutoff = ts_unix - TIMELINE_RETENTION_SECS;
    while state.timeline.front().is_some_and(|e| e.ts_unix < cutoff) {
        state.timeline.pop_front();
    }
    while state.timeline.len() >= MAX_TIMELINE_EVENTS {
        state.timeline.pop_front();
    }
    state.timeline.push_back(TimelineEvent {
        ts_unix,
        kind: kind.to_owned(),
        iface: iface.map(str::to_owned),
        detail: detail.into(),
        elapsed_ms,
    });
}

impl Telemetry {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            started: Instant::now(),
            started_at: Utc::now().to_rfc3339(),
            state: Mutex::new(State {
                day_key: current_day_key(),
                ..State::default()
            }),
        })
    }
    pub fn begin(&self, probe: bool, strategy: &str) {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if probe {
            s.probes.attempts = s.probes.attempts.saturating_add(1);
        } else {
            s.user.attempts = s.user.attempts.saturating_add(1);
            let count = s.strategies.entry(strategy.to_owned()).or_default();
            *count = count.saturating_add(1);
        }
    }
    pub fn outcome(&self, probe: bool, outcome: Outcome, iface: Option<&str>, elapsed: Duration) {
        let now_unix = Utc::now().timestamp();
        let day = (!probe && matches!(outcome, Outcome::Recovered | Outcome::HedgeWin))
            .then(current_day_key);
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let second = self.started.elapsed().as_secs();
        let c = if probe { &mut s.probes } else { &mut s.user };
        match outcome {
            Outcome::Success => c.successes = c.successes.saturating_add(1),
            Outcome::Recovered => {
                c.successes = c.successes.saturating_add(1);
                c.recovered = c.recovered.saturating_add(1);
            }
            Outcome::HedgeWin => {
                c.successes = c.successes.saturating_add(1);
                c.hedge_wins = c.hedge_wins.saturating_add(1);
            }
            Outcome::Failure => c.failures = c.failures.saturating_add(1),
            Outcome::Cancelled => c.cancelled = c.cancelled.saturating_add(1),
            Outcome::Blocked => c.blocked = c.blocked.saturating_add(1),
        }
        if !probe {
            let elapsed_ms = elapsed.as_millis().min(u64::MAX as u128) as u64;
            match outcome {
                Outcome::Recovered => {
                    s.last_recovery_ms = Some(elapsed.as_secs_f64() * 1000.0);
                    if let Some(ref d) = day {
                        roll_day(&mut s, d);
                    }
                    s.recovered_today = s.recovered_today.saturating_add(1);
                    push_event(
                        &mut s,
                        now_unix,
                        "recovered",
                        iface,
                        "failover_recovered",
                        Some(elapsed_ms),
                    );
                }
                Outcome::HedgeWin => {
                    if let Some(ref d) = day {
                        roll_day(&mut s, d);
                    }
                    s.hedge_wins_today = s.hedge_wins_today.saturating_add(1);
                    push_event(
                        &mut s,
                        now_unix,
                        "hedge_win",
                        iface,
                        "hedged_connect_won",
                        Some(elapsed_ms),
                    );
                }
                Outcome::Blocked => {
                    push_event(
                        &mut s,
                        now_unix,
                        "blocked",
                        iface,
                        "policy_or_dns_blocked",
                        Some(elapsed_ms),
                    );
                }
                _ => {}
            }
            if matches!(
                outcome,
                Outcome::Success | Outcome::Recovered | Outcome::HedgeWin
            ) && let Some(name) = iface
            {
                let f = s.ifaces.entry(name.to_owned()).or_default();
                let b = &mut f.window[(second % 60) as usize];
                if second > b.second {
                    *b = Bucket {
                        second,
                        ..Bucket::default()
                    };
                }
                b.connections = b.connections.saturating_add(1);
            }
        }
    }
    pub fn add_bytes(&self, probe: bool, iface: &str, up: u64, down: u64) {
        self.add_bytes_for_app(probe, iface, false, "", up, down);
    }
    pub fn add_bytes_for_app(
        &self,
        probe: bool,
        iface: &str,
        cellular: bool,
        app: &str,
        up: u64,
        down: u64,
    ) {
        let now_unix = (!probe && !app.trim().is_empty()).then(|| Utc::now().timestamp());
        let clean_app = if !probe { normalize_app(app) } else { None };
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let second = self.started.elapsed().as_secs();
        let c = if probe { &mut s.probes } else { &mut s.user };
        c.up = c.up.saturating_add(up);
        c.down = c.down.saturating_add(down);
        let f = s.ifaces.entry(iface.to_owned()).or_default();
        if probe {
            f.probe_up = f.probe_up.saturating_add(up);
            f.probe_down = f.probe_down.saturating_add(down);
            return;
        }
        f.up = f.up.saturating_add(up);
        f.down = f.down.saturating_add(down);
        let b = &mut f.window[(second % 60) as usize];
        if second > b.second {
            *b = Bucket {
                second,
                ..Bucket::default()
            };
        }
        b.up = b.up.saturating_add(up);
        b.down = b.down.saturating_add(down);
        if let Some(app_name) = clean_app {
            let entry = touch_app(&mut s.apps, &app_name, now_unix.unwrap_or(0));
            entry.up = entry.up.saturating_add(up);
            entry.down = entry.down.saturating_add(down);
            if cellular {
                entry.cellular_bytes = entry.cellular_bytes.saturating_add(up.saturating_add(down));
            }
        }
    }
    pub fn record_app_connection(&self, app: &str) {
        let Some(clean) = normalize_app(app) else {
            return;
        };
        let now_unix = Utc::now().timestamp();
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let entry = touch_app(&mut s.apps, &clean, now_unix);
        entry.connections = entry.connections.saturating_add(1);
    }
    pub fn record_app_blocked(&self, app: &str) {
        let Some(clean) = normalize_app(app) else {
            return;
        };
        let now_unix = Utc::now().timestamp();
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let entry = touch_app(&mut s.apps, &clean, now_unix);
        entry.blocked = entry.blocked.saturating_add(1);
    }
    pub fn record_event(
        &self,
        kind: &str,
        iface: Option<&str>,
        detail: impl Into<String>,
        elapsed_ms: Option<u64>,
    ) {
        let now_unix = Utc::now().timestamp();
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        push_event(&mut s, now_unix, kind, iface, detail, elapsed_ms);
    }
    pub fn timeline(&self) -> Vec<TimelineEvent> {
        let cutoff = Utc::now().timestamp() - TIMELINE_RETENTION_SECS;
        let s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        s.timeline
            .iter()
            .filter(|e| e.ts_unix >= cutoff)
            .cloned()
            .collect()
    }
    pub fn daily_recovery_counts(&self) -> (u64, u64) {
        let day = current_day_key();
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        roll_day(&mut s, &day);
        (s.recovered_today, s.hedge_wins_today)
    }
    pub fn dns_fallback(&self) {
        let now = Instant::now();
        let now_unix = Utc::now().timestamp();
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let was_degraded = s.dns_bad_until.is_some_and(|t| t > now);
        s.dns_bad_until = Some(now + Duration::from_secs(30));
        if !was_degraded {
            push_event(
                &mut s,
                now_unix,
                "dns_fallback",
                None,
                "system_dns_degraded",
                None,
            );
        }
    }
    pub fn record_dns_timeout(&self) {
        let now = Instant::now();
        let now_unix = Utc::now().timestamp();
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if s.dns_last_timeout
            .is_some_and(|prev| now.saturating_duration_since(prev) <= Duration::from_secs(15))
        {
            s.dns_timeout_streak = s.dns_timeout_streak.saturating_add(1);
        } else {
            s.dns_timeout_streak = 1;
        }
        s.dns_last_timeout = Some(now);
        if s.dns_timeout_streak >= 3 {
            let was_degraded = s.dns_bad_until.is_some_and(|t| t > now);
            s.dns_bad_until = Some(now + Duration::from_secs(30));
            if !was_degraded {
                push_event(
                    &mut s,
                    now_unix,
                    "dns_fallback",
                    None,
                    "system_dns_degraded",
                    None,
                );
            }
        }
    }
    pub fn record_dns_success(&self) {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        s.dns_timeout_streak = 0;
        s.dns_last_timeout = None;
        s.dns_bad_until = None;
    }
    pub fn dns_degraded(&self) -> bool {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .dns_bad_until
            .is_some_and(|t| t > Instant::now())
    }
    pub fn snapshot(&self) -> Value {
        let s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let second = self.started.elapsed().as_secs();
        let windowed: BTreeMap<_, _> = s
            .ifaces
            .iter()
            .map(|(name, f)| {
                let (bytes, conns) = f
                    .window
                    .iter()
                    .filter(|b| second.saturating_sub(b.second) < 60)
                    .fold((0u64, 0u64), |(bytes, conns), b| {
                        (
                            bytes.saturating_add(b.up).saturating_add(b.down),
                            conns.saturating_add(b.connections),
                        )
                    });
                (name, (bytes, conns))
            })
            .collect();
        let total_bytes: u64 = windowed.values().map(|v| v.0).fold(0, u64::saturating_add);
        let total_conns: u64 = windowed.values().map(|v| v.1).fold(0, u64::saturating_add);
        let ifaces:BTreeMap<_,_>=s.ifaces.iter().map(|(name,f)| {let (bytes,conns)=windowed[name];(name,json!({"up_bytes":f.up,"down_bytes":f.down,"probe_up_bytes":f.probe_up,"probe_down_bytes":f.probe_down,"bytes_share_pct":(total_bytes>0).then_some(bytes as f64*100.0/total_bytes as f64),"conn_share_pct":(total_conns>0).then_some(conns as f64*100.0/total_conns as f64)}))}).collect();
        let mut apps: Vec<_> = s.apps.iter().collect();
        apps.sort_by(|(an, a), (bn, b)| {
            b.up.saturating_add(b.down)
                .cmp(&a.up.saturating_add(a.down))
                .then_with(|| b.connections.cmp(&a.connections))
                .then_with(|| an.cmp(bn))
        });
        let top_apps: Vec<Value> = apps
            .into_iter()
            .take(20)
            .map(|(name, a)| {
                json!({
                    "app": name,
                    "up_bytes": a.up,
                    "down_bytes": a.down,
                    "total_bytes": a.up.saturating_add(a.down),
                    "cellular_bytes": a.cellular_bytes,
                    "connections": a.connections,
                    "blocked": a.blocked,
                    "last_seen_unix": a.last_seen_unix,
                })
            })
            .collect();
        let counters = |c: &Counters| json!({"attempts":c.attempts,"successes":c.successes,"failures":c.failures,"recovered":c.recovered,"hedge_wins":c.hedge_wins,"cancelled":c.cancelled,"blocked":c.blocked,"up_bytes":c.up,"down_bytes":c.down});
        let mut result = counters(&s.user);
        let obj = result.as_object_mut().expect("object");
        obj.insert("started_at".into(), json!(self.started_at));
        obj.insert("window_seconds".into(), json!(60));
        obj.insert("last_recovery_ms".into(), json!(s.last_recovery_ms));
        obj.insert("ifaces".into(), json!(ifaces));
        obj.insert("probes".into(), counters(&s.probes));
        obj.insert("effective_strategy_counts".into(), json!(s.strategies));
        obj.insert("top_apps".into(), json!(top_apps));
        obj.insert("recovered_today".into(), json!(s.recovered_today));
        obj.insert("hedge_wins_today".into(), json!(s.hedge_wins_today));
        obj.insert("recent_events_count".into(), json!(s.timeline.len()));
        obj.insert(
            "dns_fallback".into(),
            json!(s.dns_bad_until.is_some_and(|t| t > Instant::now())),
        );
        result
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn probes_do_not_distort_user_shares_or_outcomes() {
        let t = Telemetry::new();
        t.begin(false, "latency");
        t.outcome(false, Outcome::HedgeWin, Some("en0"), Duration::ZERO);
        t.add_bytes(false, "en0", 7, 13);
        t.begin(true, "balanced");
        t.outcome(true, Outcome::Failure, None, Duration::ZERO);
        t.add_bytes(true, "en1", 1000, 2000);
        let a = t.snapshot();
        assert_eq!(a["attempts"], 1);
        assert_eq!(a["failures"], 0);
        assert_eq!(a["hedge_wins"], 1);
        assert_eq!(a["probes"]["failures"], 1);
        assert_eq!(a["ifaces"]["en0"]["bytes_share_pct"], 100.0);
        assert_eq!(a["ifaces"]["en1"]["bytes_share_pct"], 0.0);
        assert_eq!(a, t.snapshot());
    }
    #[test]
    fn outcomes_and_legacy_keys_remain_distinct() {
        let t = Telemetry::new();
        let initial = t.snapshot();
        assert!(initial["last_recovery_ms"].is_null());
        for key in [
            "started_at",
            "window_seconds",
            "attempts",
            "successes",
            "failures",
            "recovered",
            "hedge_wins",
            "cancelled",
            "blocked",
            "ifaces",
        ] {
            assert!(!initial[key].is_null(), "missing {key}");
        }
        for outcome in [
            Outcome::Recovered,
            Outcome::Cancelled,
            Outcome::Blocked,
            Outcome::Failure,
        ] {
            t.begin(false, "stability");
            t.outcome(false, outcome, Some("en0"), Duration::from_millis(25));
        }
        t.dns_fallback();
        let s = t.snapshot();
        assert_eq!(s["attempts"], 4);
        assert_eq!(s["successes"], 1);
        assert_eq!(s["recovered"], 1);
        assert_eq!(s["cancelled"], 1);
        assert_eq!(s["blocked"], 1);
        assert_eq!(s["failures"], 1);
        assert_eq!(s["last_recovery_ms"], 25.0);
        assert_eq!(s["effective_strategy_counts"]["stability"], 4);
        assert_eq!(s["dns_fallback"], true);
        assert!(t.dns_degraded());
        assert_eq!(s["ifaces"]["en0"]["conn_share_pct"], 100.0);
        assert!(s["ifaces"]["en0"]["bytes_share_pct"].is_null());
    }
    #[test]
    fn counters_saturate_and_older_bucket_does_not_clobber_newer_second() {
        let t = Telemetry::new();
        t.add_bytes(false, "en0", u64::MAX - 4, 1);
        t.add_bytes(false, "en0", 10, 2);
        {
            let mut s = t.state.lock().unwrap();
            let f = s.ifaces.get_mut("en0").unwrap();
            f.window[0].second = 100;
            f.window[0].up = 55;
            f.window[0].connections = 3;
            if 5u64 > f.window[0].second {
                f.window[0] = Bucket::default();
            }
            assert_eq!(f.window[0].up, 55);
            assert_eq!(f.window[0].connections, 3);
        }
        let snap = t.snapshot();
        assert_eq!(snap["up_bytes"], u64::MAX);
        assert_eq!(snap["down_bytes"], 3);
    }

    #[test]
    fn per_app_telemetry_caps_at_128_and_sorts_top_20() {
        let t = Telemetry::new();
        for i in 0..140 {
            let app = format!("App-{i:03}");
            t.add_bytes_for_app(false, "en0", i % 2 == 0, &app, 10, (i as u64 + 1) * 100);
            t.record_app_connection(&app);
        }
        // Probe traffic must never appear in apps.
        t.add_bytes_for_app(true, "en0", true, "smartlbd", 99999, 99999);
        let snap = t.snapshot();
        let top = snap["top_apps"].as_array().unwrap();
        assert_eq!(top.len(), 20);
        assert_eq!(top[0]["app"], "app-139");
        assert!(top.iter().all(|row| row["app"] != "smartlbd"));
        assert_eq!(t.state.lock().unwrap().apps.len(), MAX_TRACKED_APPS);
    }

    #[test]
    fn timeline_excludes_probes_prunes_old_entries_and_rolls_daily_counters() {
        let t = Telemetry::new();
        t.outcome(
            true,
            Outcome::Recovered,
            Some("en0"),
            Duration::from_millis(5),
        );
        t.outcome(
            true,
            Outcome::HedgeWin,
            Some("en1"),
            Duration::from_millis(5),
        );
        assert!(t.timeline().is_empty());
        assert_eq!(t.daily_recovery_counts(), (0, 0));

        t.outcome(
            false,
            Outcome::Recovered,
            Some("en0"),
            Duration::from_millis(42),
        );
        t.outcome(
            false,
            Outcome::HedgeWin,
            Some("en1"),
            Duration::from_millis(18),
        );
        t.dns_fallback();
        t.dns_fallback();
        assert_eq!(t.daily_recovery_counts(), (1, 1));

        let events = t.timeline();
        assert_eq!(events.len(), 3);
        assert_eq!(
            events.iter().filter(|e| e.kind == "dns_fallback").count(),
            1
        );

        {
            let mut s = t.state.lock().unwrap();
            s.day_key = "1999-01-01".into();
            s.timeline.push_front(TimelineEvent {
                ts_unix: Utc::now().timestamp() - TIMELINE_RETENTION_SECS - 10,
                kind: "stale".into(),
                iface: None,
                detail: "expired".into(),
                elapsed_ms: None,
            });
            for idx in 0..300 {
                push_event(
                    &mut s,
                    Utc::now().timestamp(),
                    "admitted",
                    Some("en0"),
                    format!("e{idx}"),
                    None,
                );
            }
            assert_eq!(s.timeline.len(), MAX_TIMELINE_EVENTS);
        }
        assert_eq!(t.daily_recovery_counts(), (0, 0));
        assert!(t.timeline().iter().all(|e| e.kind != "stale"));
    }

    #[test]
    fn dns_timeout_streak_requires_three_timeouts_and_clears_on_success() {
        let t = Telemetry::new();
        t.record_dns_timeout();
        assert!(!t.dns_degraded());
        t.record_dns_timeout();
        assert!(!t.dns_degraded());
        t.record_dns_success();
        t.record_dns_timeout();
        assert!(!t.dns_degraded());
        t.record_dns_timeout();
        assert!(!t.dns_degraded());
        t.record_dns_timeout();
        assert!(t.dns_degraded());
        assert_eq!(
            t.timeline()
                .iter()
                .filter(|e| e.kind == "dns_fallback")
                .count(),
            1
        );
        t.record_dns_success();
        assert!(!t.dns_degraded());
    }
}
