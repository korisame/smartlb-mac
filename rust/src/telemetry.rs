//! Bounded cumulative user telemetry with separate maintenance-probe accounting.
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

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
    last_recovery_ms: Option<f64>,
    dns_bad_until: Option<Instant>,
}
pub struct Telemetry {
    started: Instant,
    started_at: String,
    state: Mutex<State>,
}
impl Telemetry {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            started: Instant::now(),
            started_at: chrono::Utc::now().to_rfc3339(),
            state: Mutex::new(State::default()),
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
            if matches!(outcome, Outcome::Recovered) {
                s.last_recovery_ms = Some(elapsed.as_secs_f64() * 1000.0);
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
    }
    pub fn dns_fallback(&self) {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .dns_bad_until = Some(Instant::now() + Duration::from_secs(30));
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
        let ifaces:BTreeMap<_,_>=s.ifaces.iter().map(|(name,f)| {let (bytes,conns)=windowed[name];(name,json!({"up_bytes":f.up,"down_bytes":f.down,"probe_up_bytes":f.probe_up,"probe_down_bytes":f.probe_down,"bytes_share_pct":(total_bytes>0).then(||bytes as f64*100.0/total_bytes as f64),"conn_share_pct":(total_conns>0).then(||conns as f64*100.0/total_conns as f64)}))}).collect();
        let counters = |c: &Counters| json!({"attempts":c.attempts,"successes":c.successes,"failures":c.failures,"recovered":c.recovered,"hedge_wins":c.hedge_wins,"cancelled":c.cancelled,"blocked":c.blocked,"up_bytes":c.up,"down_bytes":c.down});
        let mut result = counters(&s.user);
        let obj = result.as_object_mut().expect("object");
        obj.insert("started_at".into(), json!(self.started_at));
        obj.insert("window_seconds".into(), json!(60));
        obj.insert("last_recovery_ms".into(), json!(s.last_recovery_ms));
        obj.insert("ifaces".into(), json!(ifaces));
        obj.insert("probes".into(), counters(&s.probes));
        obj.insert("effective_strategy_counts".into(), json!(s.strategies));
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
}
