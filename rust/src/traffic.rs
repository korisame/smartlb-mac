//! Short-lived payload direction hints for subsequent connections. No TLS
//! inspection, URL paths, replay or persistent browsing history is involved.
use crate::network::FlowDirection;
use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU8, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

const MIN_BYTES: u64 = 256 * 1024;
const TTL: Duration = Duration::from_secs(120);
const MAX_HINTS: usize = 512;

#[derive(Clone, Hash, PartialEq, Eq)]
struct Key {
    app: String,
    host: String,
    port: u16,
}
struct Hint {
    direction: FlowDirection,
    at: Instant,
}
#[derive(Default)]
pub(crate) struct TrafficMemory {
    hints: Mutex<HashMap<Key, Hint>>,
}
pub(crate) struct Observation {
    memory: Arc<TrafficMemory>,
    key: Key,
    up: AtomicU64,
    down: AtomicU64,
    // Only a change in the observed direction takes the hints mutex.
    learned: AtomicU8,
    started: Instant,
    refreshed_seconds: AtomicU64,
}
impl TrafficMemory {
    pub(crate) fn observe(self: &Arc<Self>, app: &str, host: &str, port: u16) -> Observation {
        Observation {
            memory: self.clone(),
            key: Key {
                app: app.to_lowercase(),
                host: host.to_lowercase(),
                port,
            },
            up: AtomicU64::new(0),
            down: AtomicU64::new(0),
            learned: AtomicU8::new(0),
            started: Instant::now(),
            refreshed_seconds: AtomicU64::new(0),
        }
    }
    pub(crate) fn direction(&self, app: &str, host: &str, port: u16) -> FlowDirection {
        let key = Key {
            app: app.to_lowercase(),
            host: host.to_lowercase(),
            port,
        };
        let mut hints = self.hints.lock().unwrap_or_else(|e| e.into_inner());
        hints.retain(|_, hint| hint.at.elapsed() <= TTL);
        hints
            .get(&key)
            .map_or(FlowDirection::Unknown, |h| h.direction)
    }
    fn remember(&self, key: Key, direction: FlowDirection, now: Instant) {
        let mut hints = self.hints.lock().unwrap_or_else(|e| e.into_inner());
        hints.retain(|_, hint| now.saturating_duration_since(hint.at) <= TTL);
        if !hints.contains_key(&key)
            && hints.len() >= MAX_HINTS
            && let Some(oldest) = hints
                .iter()
                .min_by_key(|(_, hint)| hint.at)
                .map(|(key, _)| key.clone())
        {
            hints.remove(&oldest);
        }
        hints.insert(key, Hint { direction, at: now });
    }
}
impl Observation {
    pub(crate) fn add(&self, upload: bool, bytes: u64) {
        let counter = if upload { &self.up } else { &self.down };
        counter.fetch_add(bytes, Ordering::Relaxed);
        let up = self.up.load(Ordering::Relaxed);
        let down = self.down.load(Ordering::Relaxed);
        if up.max(down) < MIN_BYTES {
            return;
        }
        let (direction, code) = if up >= down.saturating_mul(4) && up > down {
            (FlowDirection::Upload, 1)
        } else if down >= up.saturating_mul(4) && down > up {
            (FlowDirection::Download, 2)
        } else {
            (FlowDirection::Unknown, 3)
        };
        let seconds = self.started.elapsed().as_secs();
        let previous = self.refreshed_seconds.load(Ordering::Relaxed);
        let refresh = seconds.saturating_sub(previous) >= 30
            && self
                .refreshed_seconds
                .compare_exchange(previous, seconds, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok();
        if self.learned.swap(code, Ordering::Relaxed) != code || refresh {
            self.memory
                .remember(self.key.clone(), direction, Instant::now());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn meaningful_payload_learns_direction_without_crossing_app_host_or_port() {
        let hints = Arc::new(TrafficMemory::default());
        let flow = hints.observe("Browser", "files.test", 443);
        flow.add(true, MIN_BYTES - 1);
        assert!(matches!(
            hints.direction("browser", "FILES.TEST", 443),
            FlowDirection::Unknown
        ));
        flow.add(true, 1);
        assert!(matches!(
            hints.direction("browser", "FILES.TEST", 443),
            FlowDirection::Upload
        ));
        for (app, host, port) in [
            ("other", "files.test", 443),
            ("browser", "else.test", 443),
            ("browser", "files.test", 80),
        ] {
            assert!(matches!(
                hints.direction(app, host, port),
                FlowDirection::Unknown
            ));
        }
        flow.add(false, MIN_BYTES);
        assert!(matches!(
            hints.direction("browser", "files.test", 443),
            FlowDirection::Unknown
        ));
    }
    #[test]
    fn active_long_flow_renews_hint_without_persisting_idle_history() {
        let hints = Arc::new(TrafficMemory::default());
        let mut flow = hints.observe("app", "host.test", 443);
        flow.add(true, MIN_BYTES);
        hints.hints.lock().unwrap().values_mut().next().unwrap().at =
            Instant::now() - TTL - Duration::from_secs(1);
        flow.started = Instant::now() - Duration::from_secs(31);
        flow.add(true, 1);
        assert!(matches!(
            hints.direction("app", "host.test", 443),
            FlowDirection::Upload
        ));
        hints.hints.lock().unwrap().values_mut().next().unwrap().at =
            Instant::now() - TTL - Duration::from_secs(1);
        assert!(matches!(
            hints.direction("app", "host.test", 443),
            FlowDirection::Unknown
        ));
    }
    #[test]
    fn history_is_bounded_and_expired_hints_are_not_used() {
        let hints = Arc::new(TrafficMemory::default());
        for port in 1..=(MAX_HINTS as u16 + 1) {
            hints
                .observe("app", "host.test", port)
                .add(false, MIN_BYTES);
        }
        assert_eq!(hints.hints.lock().unwrap().len(), MAX_HINTS);
        assert!(matches!(
            hints.direction("app", "host.test", 1),
            FlowDirection::Unknown
        ));
        for hint in hints.hints.lock().unwrap().values_mut() {
            hint.at = Instant::now() - TTL - Duration::from_secs(1);
        }
        assert!(matches!(
            hints.direction("app", "host.test", 2),
            FlowDirection::Unknown
        ));
        assert!(hints.hints.lock().unwrap().is_empty());
    }
}
