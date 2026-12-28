//! Epoch-isolated path admission, scoped authenticated proofs, fair leases and
//! persistent traffic statistics. No system network setting is modified.
mod capacity;
mod health;
mod usage;
mod watch;

use crate::{
    dns,
    model::{Interface, LinkStatus, NetworkConfig, bufferbloat_grade_for, rpm_for_rtt},
    platform,
    proof::{self, ProofTarget},
};
use capacity::{CapacityCache, network_capacity_key};
#[cfg(test)]
use futures_util::{StreamExt, stream::FuturesUnordered};
use health::{Family, FamilyHealth, Phase};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet, HashSet, VecDeque},
    fs::File,
    io,
    net::{IpAddr, SocketAddr},
    path::Path,
    sync::{
        Arc, Mutex, MutexGuard, OnceLock, Weak,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
use tokio_util::sync::CancellationToken;
use usage::Usage;

const CAPACITY_TTL: Duration = Duration::from_secs(300);
const BUFFERBLOAT_STALE: Duration = Duration::from_secs(300);
const SPEEDTEST_BUFFERBLOAT_STALE: Duration = Duration::from_secs(600);
const PREPARATION_TIMEOUT: Duration = Duration::from_secs(10);
const RATE_WINDOW: Duration = Duration::from_secs(2);
const RATE_BUCKET: Duration = Duration::from_millis(250);
const EXPLORATION_INTERVAL: u64 = 16;
const CONTROLLED_LOOPBACK: &str = "smartlb-controlled-loopback";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CellularPolicy {
    #[default]
    Normal,
    Standby,
    BlockBulk,
    CriticalOnly,
}

impl CellularPolicy {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Normal => "normal",
            Self::Standby => "standby",
            Self::BlockBulk => "block_bulk",
            Self::CriticalOnly => "critical_only",
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SsidProfile {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preset: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub strategy: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub call_shield_mode: Option<crate::callshield::CallShieldMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cellular_policy: Option<CellularPolicy>,
}

pub fn valid_preset(preset: &str) -> bool {
    matches!(preset, "home" | "office" | "travel" | "roaming")
}

pub fn resolve_profile(
    profile: &SsidProfile,
) -> (
    Option<&'static str>,
    Option<crate::callshield::CallShieldMode>,
    CellularPolicy,
) {
    let preset_defaults = match profile
        .preset
        .as_deref()
        .map(str::trim)
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("home") => (
            Some("balanced"),
            Some(crate::callshield::CallShieldMode::Auto),
            CellularPolicy::Standby,
        ),
        Some("office") => (
            Some("latency"),
            Some(crate::callshield::CallShieldMode::Auto),
            CellularPolicy::Normal,
        ),
        Some("travel") => (
            Some("balanced"),
            Some(crate::callshield::CallShieldMode::Auto),
            CellularPolicy::BlockBulk,
        ),
        Some("roaming") => (
            Some("stability"),
            Some(crate::callshield::CallShieldMode::Auto),
            CellularPolicy::CriticalOnly,
        ),
        _ => (None, None, CellularPolicy::Normal),
    };
    let strategy = match profile
        .strategy
        .as_deref()
        .map(str::trim)
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("balanced") => Some("balanced"),
        Some("bandwidth") => Some("bandwidth"),
        Some("latency") => Some("latency"),
        Some("stability") => Some("stability"),
        _ => preset_defaults.0,
    };
    let call_shield = profile.call_shield_mode.or(preset_defaults.1);
    let cellular_policy = profile.cellular_policy.unwrap_or(preset_defaults.2);
    (strategy, call_shield, cellular_policy)
}

pub fn validate_profiles(map: &BTreeMap<String, SsidProfile>) -> Result<(), String> {
    if map.len() > 128 {
        return Err("profiles exceed 128 entries".into());
    }
    for (ssid, profile) in map {
        let key = ssid.trim();
        if key.is_empty() || key.len() > 64 {
            return Err(format!("profile key {ssid:?} must be 1..=64 characters"));
        }
        if key.chars().any(char::is_control) {
            return Err(format!("profile key {ssid:?} contains control characters"));
        }
        if let Some(ref preset) = profile.preset {
            let p = preset.trim().to_ascii_lowercase();
            if !p.is_empty() && !valid_preset(&p) {
                return Err(format!("profile {key:?}: invalid preset {preset:?}"));
            }
        }
        if let Some(ref strategy) = profile.strategy {
            let s = strategy.trim().to_ascii_lowercase();
            if !s.is_empty() && !valid_strategy(&s) {
                return Err(format!("profile {key:?}: invalid strategy {strategy:?}"));
            }
        }
    }
    Ok(())
}
// DNS caches are process-wide; epochs must also be unique across isolated
// Network instances used by fixtures or an in-process engine restart.
static NEXT_EPOCH: AtomicU64 = AtomicU64::new(1);

/// Expected payload direction of a newly admitted flow. This never moves an
/// existing connection; Unknown gives upload and download equal consideration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FlowDirection {
    Unknown,
    Download,
    Upload,
}
impl FlowDirection {
    fn index(self) -> usize {
        match self {
            Self::Unknown => 0,
            Self::Download => 1,
            Self::Upload => 2,
        }
    }
}

struct DirectionMetrics {
    bw_mbps: f64,
    prior_mbps: Option<f64>,
    capacity_at: Option<Instant>,
    rate_start: Instant,
    rate_bytes: u64,
    // At most nine 250 ms buckets represent a two-second byte window. Socket
    // occupancy is deliberately not a substitute for payload load.
    recent: VecDeque<(Instant, u64)>,
}
impl DirectionMetrics {
    fn new(now: Instant) -> Self {
        Self {
            bw_mbps: 0.0,
            prior_mbps: None,
            capacity_at: None,
            rate_start: now,
            rate_bytes: 0,
            recent: VecDeque::new(),
        }
    }
    fn set_prior(&mut self, mbps: f64) {
        if mbps.is_finite() && mbps > 0.0 {
            self.prior_mbps = Some(mbps);
        }
    }
    fn prior_capacity(&self) -> Option<f64> {
        self.prior_mbps.map(|v| v * 0.85)
    }
    fn capacity(&self, now: Instant) -> Option<f64> {
        let at = self.capacity_at?;
        let elapsed = now.saturating_duration_since(at);
        if elapsed > CAPACITY_TTL {
            return None;
        }
        let full = Duration::from_secs(90);
        if elapsed <= full {
            Some(self.bw_mbps)
        } else {
            let span = CAPACITY_TTL.saturating_sub(full).as_secs_f64().max(1.0);
            let frac = elapsed.saturating_sub(full).as_secs_f64() / span;
            let factor = (1.0 - 0.5 * frac).clamp(0.5, 1.0);
            Some(self.bw_mbps * factor)
        }
    }
    fn set_capacity(&mut self, mbps: f64, now: Instant) {
        if mbps.is_finite() && mbps > 0.0 {
            self.bw_mbps = if self.capacity(now).is_some() {
                self.bw_mbps * 0.65 + mbps * 0.35
            } else {
                mbps
            };
            self.capacity_at = Some(now);
        }
    }
    fn record(&mut self, bytes: u64, now: Instant) {
        while self
            .recent
            .front()
            .is_some_and(|(at, _)| now.saturating_duration_since(*at) >= RATE_WINDOW)
        {
            self.recent.pop_front();
        }
        if bytes > 0 {
            if let Some((at, total)) = self.recent.back_mut()
                && now.saturating_duration_since(*at) < RATE_BUCKET
            {
                *total = total.saturating_add(bytes);
            } else {
                self.recent.push_back((now, bytes));
            }
        }
        self.rate_bytes = self.rate_bytes.saturating_add(bytes);
        let elapsed = now.saturating_duration_since(self.rate_start);
        if elapsed >= RATE_WINDOW {
            // A common interval per direction prevents overlapping flows from
            // adding their individual measured rates. Idle samples teach no
            // maximum capacity, and upload cannot train download or vice versa.
            if self.rate_bytes >= 64 * 1024 {
                let observed = self.rate_bytes as f64 * 8.0 / elapsed.as_secs_f64() / 1e6;
                // Passive traffic only establishes a lower bound: a quiet app
                // cannot prove that a previously faster link has slowed down.
                // Lower explicit download measurements still update capacity.
                if self.capacity(now).is_none_or(|known| observed > known) {
                    self.set_capacity(observed, now);
                }
            }
            self.rate_start = now;
            self.rate_bytes = 0;
        }
    }
    fn current_mbps(&self, now: Instant) -> f64 {
        let bytes = self
            .recent
            .iter()
            .filter(|(at, _)| now.saturating_duration_since(*at) < RATE_WINDOW)
            .map(|(_, bytes)| *bytes)
            .fold(0, u64::saturating_add);
        bytes as f64 * 8.0 / RATE_WINDOW.as_secs_f64() / 1e6
    }
    fn pressure(&self, now: Instant) -> f64 {
        self.current_mbps(now) / self.capacity(now).unwrap_or(2.0).clamp(0.1, 10000.0)
    }
}

pub struct Network {
    config: NetworkConfig,
    state: Mutex<State>,
    admission_changes: tokio::sync::watch::Sender<()>,
    manual_recheck: tokio::sync::Notify,
    last_manual_recheck: Mutex<Option<Instant>>,
    persist_lock: Mutex<()>,
    proof_clients: Mutex<BTreeMap<ProofClientKey, CachedProofClient>>,
    month_cache: Mutex<(Instant, String)>,
    usage_gen: AtomicU64,
    persisted_gen: AtomicU64,
    budgets: OnceLock<Arc<crate::budgets::BudgetManager>>,
    telemetry: OnceLock<Arc<crate::telemetry::Telemetry>>,
    // Hold the exclusive usage owner lock throughout this engine's lifetime.
    _usage_lock: File,
}
struct ProbeFinish {
    network: Arc<Network>,
    iface: Interface,
    family: Family,
    round: u64,
    completed: bool,
}
impl Drop for ProbeFinish {
    fn drop(&mut self) {
        if !self.completed && std::thread::panicking() {
            self.network.observe(
                &self.iface,
                self.family,
                self.round,
                ProbeOutcome::failed("panic"),
                Instant::now(),
            );
        }
        self.network
            .finish_probe(&self.iface, self.family, self.round);
    }
}
type ProofClientKey = (String, u64, bool, String, Vec<SocketAddr>);
struct CachedProofClient {
    client: reqwest::Client,
    created: Instant,
}
#[derive(Debug)]
struct ProbeOutcome {
    successes: usize,
    total: usize,
    latency: f64,
    error: String,
}
impl ProbeOutcome {
    fn success(latency: f64) -> Self {
        Self {
            successes: 1,
            total: 1,
            latency,
            error: String::new(),
        }
    }
    fn failed(error: impl Into<String>) -> Self {
        Self {
            successes: 0,
            total: 1,
            latency: 0.0,
            error: error.into(),
        }
    }
}
#[derive(Debug)]
struct ProbeFailure(&'static str);
impl std::fmt::Display for ProbeFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}
impl std::error::Error for ProbeFailure {}
fn probe_failure(class: &'static str) -> io::Error {
    io::Error::new(
        if class == "timeout" {
            io::ErrorKind::TimedOut
        } else {
            io::ErrorKind::Other
        },
        ProbeFailure(class),
    )
}
fn probe_class(error: &io::Error) -> &'static str {
    error
        .get_ref()
        .and_then(|e| e.downcast_ref::<ProbeFailure>())
        .map_or(
            if error.kind() == io::ErrorKind::TimedOut {
                "timeout"
            } else {
                "interface"
            },
            |e| e.0,
        )
}
fn request_failure(error: reqwest::Error, body: bool) -> io::Error {
    if error.is_timeout() {
        return probe_failure("timeout");
    }
    let mut cause = std::error::Error::source(&error);
    while let Some(part) = cause {
        let text = part.to_string().to_ascii_lowercase();
        if ["certificate", "tls", "ssl", "handshake"]
            .iter()
            .any(|word| text.contains(word))
        {
            return probe_failure("tls");
        }
        cause = part.source();
    }
    probe_failure(if body || error.is_body() || error.is_decode() {
        "payload"
    } else {
        "interface"
    })
}
struct State {
    links: BTreeMap<String, Link>,
    iphone_usb_without_address: bool,
    usage: Usage,
    capacity_cache: CapacityCache,
    next_round: u64,
    sequence: u64,
    automatic_sequence: [u64; 3],
    strategy: String,
    ssid: String,
    cellular_policy: CellularPolicy,
    profile_call_shield: Option<crate::callshield::CallShieldMode>,
    active_profile_preset: Option<String>,
}
struct Link {
    iface: Interface,
    fixture: bool,
    v4: FamilyHealth,
    v6: FamilyHealth,
    active: u64,
    bulk_active: u64,
    connections: u64,
    up: u64,
    down: u64,
    up_metrics: DirectionMetrics,
    down_metrics: DirectionMetrics,
    idle_rtt_samples: VecDeque<f64>,
    loaded_rtt_samples: VecDeque<f64>,
    loaded_rtt_at: Option<Instant>,
    speedtest_rtt: Option<(f64, f64, Instant)>,
    automatic_credit: [f64; 3],
    last_automatic_pick: [u64; 3],
    automatic_sampled: [bool; 3],
    bulk_sampled: bool,
    completed_start: Option<Instant>,
    completed_end: Option<Instant>,
    completed_bytes: u64,
    standby: bool,
    comparable_since: Option<Instant>,
}
impl Link {
    fn new(iface: Interface, fixture: bool, now: Instant) -> Self {
        let v4 = iface.ipv4.parse::<std::net::Ipv4Addr>().is_ok();
        let v6 = iface.ipv6.iter().any(|a| {
            a.split('%')
                .next()
                .and_then(|s| s.parse::<std::net::Ipv6Addr>().ok())
                .is_some_and(|a| !a.is_unicast_link_local())
        });
        Self {
            iface,
            fixture,
            v4: FamilyHealth::new(v4, fixture, now),
            v6: FamilyHealth::new(v6, fixture, now),
            active: 0,
            bulk_active: 0,
            connections: 0,
            up: 0,
            down: 0,
            up_metrics: DirectionMetrics::new(now),
            down_metrics: DirectionMetrics::new(now),
            idle_rtt_samples: VecDeque::new(),
            loaded_rtt_samples: VecDeque::new(),
            loaded_rtt_at: None,
            speedtest_rtt: None,
            automatic_credit: [0.0; 3],
            last_automatic_pick: [0; 3],
            automatic_sampled: [false; 3],
            bulk_sampled: false,
            completed_start: None,
            completed_end: None,
            completed_bytes: 0,
            standby: false,
            comparable_since: None,
        }
    }
    fn push_bounded(buf: &mut VecDeque<f64>, sample: f64) {
        if sample.is_finite() && sample > 0.0 {
            if buf.len() >= 20 {
                buf.pop_front();
            }
            buf.push_back(sample);
        }
    }
    fn median(buf: &VecDeque<f64>) -> Option<f64> {
        if buf.is_empty() {
            return None;
        }
        let mut sorted: Vec<f64> = buf.iter().copied().collect();
        sorted.sort_by(f64::total_cmp);
        let mid = sorted.len() / 2;
        Some(if sorted.len() % 2 == 1 {
            sorted[mid]
        } else {
            (sorted[mid - 1] + sorted[mid]) * 0.5
        })
    }
    fn record_idle_rtt(&mut self, rtt_ms: f64) {
        Self::push_bounded(&mut self.idle_rtt_samples, rtt_ms);
    }
    fn record_loaded_rtt(&mut self, rtt_ms: f64, now: Instant) {
        if rtt_ms.is_finite() && rtt_ms > 0.0 {
            if self
                .loaded_rtt_at
                .is_some_and(|at| now.saturating_duration_since(at) > BUFFERBLOAT_STALE)
            {
                self.loaded_rtt_samples.clear();
            }
            Self::push_bounded(&mut self.loaded_rtt_samples, rtt_ms);
            self.loaded_rtt_at = Some(now);
        }
    }
    fn record_speedtest_bufferbloat(&mut self, idle_ms: f64, loaded_ms: f64, now: Instant) {
        if idle_ms.is_finite() && idle_ms > 0.0 && loaded_ms.is_finite() && loaded_ms > 0.0 {
            self.speedtest_rtt = Some((idle_ms, loaded_ms, now));
        }
    }
    fn idle_rtt_ms(&self) -> f64 {
        Self::median(&self.idle_rtt_samples).unwrap_or(0.0)
    }
    fn loaded_rtt_ms(&self, now: Instant) -> f64 {
        if self
            .loaded_rtt_at
            .is_some_and(|at| now.saturating_duration_since(at) <= BUFFERBLOAT_STALE)
        {
            Self::median(&self.loaded_rtt_samples).unwrap_or(0.0)
        } else {
            0.0
        }
    }
    fn bufferbloat_stats(&self, now: Instant, fallback_rtt: f64) -> (f64, f64, f64, u32, String) {
        if let Some((st_idle, st_loaded, st_at)) = self.speedtest_rtt
            && now.saturating_duration_since(st_at) <= SPEEDTEST_BUFFERBLOAT_STALE
            && self.loaded_rtt_at.is_none_or(|at| {
                now.saturating_duration_since(at) > BUFFERBLOAT_STALE || st_at >= at
            })
        {
            let bloat = (st_loaded - st_idle).max(0.0);
            let grade = bufferbloat_grade_for(bloat).to_owned();
            return (st_idle, st_loaded, bloat, rpm_for_rtt(st_loaded), grade);
        }
        let idle = self.idle_rtt_ms();
        let loaded = self.loaded_rtt_ms(now);
        let (bloat, grade, effective) = if idle > 0.0 && loaded > 0.0 {
            let b = (loaded - idle).max(0.0);
            (b, bufferbloat_grade_for(b).to_owned(), loaded)
        } else {
            let eff = if loaded > 0.0 {
                loaded
            } else if idle > 0.0 {
                idle
            } else {
                fallback_rtt
            };
            (0.0, String::new(), eff)
        };
        (idle, loaded, bloat, rpm_for_rtt(effective), grade)
    }
    fn usable(&self, now: Instant) -> bool {
        self.v4.usable(now, self.fixture) || self.v6.usable(now, self.fixture)
    }
    fn has_quarantined_family(&self) -> bool {
        self.v4.phase == Phase::Quarantined || self.v6.phase == Phase::Quarantined
    }
    fn cancel_probes(&self) {
        self.v4.cancel_probe();
        self.v6.cancel_probe();
    }
    /// A single failed round does not revoke a fresh proof or an established
    /// stream. Prefer another proven family for new work while it is checked.
    fn only_suspect(&self, now: Instant) -> bool {
        let mut usable = [&self.v4, &self.v6]
            .into_iter()
            .filter(|family| family.usable(now, self.fixture))
            .peekable();
        usable.peek().is_some() && usable.all(|family| family.phase == Phase::Suspect)
    }
    fn family(&self, family: Family) -> &FamilyHealth {
        match family {
            Family::V4 => &self.v4,
            Family::V6 => &self.v6,
        }
    }
    fn family_mut(&mut self, family: Family) -> &mut FamilyHealth {
        match family {
            Family::V4 => &mut self.v4,
            Family::V6 => &mut self.v6,
        }
    }
    fn best_health(&self, now: Instant) -> &FamilyHealth {
        let v4_ok = self.v4.usable(now, self.fixture);
        let v6_ok = self.v6.usable(now, self.fixture);
        let rank = |h: &FamilyHealth| {
            (
                h.phase == Phase::Suspect,
                h.rtt().max(5.0) + h.jitter() * 2.0 + h.loss() * 1000.0,
            )
        };
        if v4_ok && v6_ok {
            let (r4s, r4q) = rank(&self.v4);
            let (r6s, r6q) = rank(&self.v6);
            if (!r4s && r6s) || (r4s == r6s && r4q <= r6q) {
                &self.v4
            } else {
                &self.v6
            }
        } else if v4_ok {
            &self.v4
        } else if v6_ok {
            &self.v6
        } else if self.v4.phase != Phase::Unavailable {
            &self.v4
        } else {
            &self.v6
        }
    }
    fn capacity(&self, now: Instant) -> Option<f64> {
        self.down_metrics.capacity(now)
    }
    fn measure_rate(&mut self, now: Instant) {
        self.up_metrics.record(0, now);
        self.down_metrics.record(0, now);
    }
    fn set_capacity(&mut self, mbps: f64, now: Instant) {
        self.down_metrics.set_capacity(mbps, now);
    }
    fn direction_capacity(&self, direction: FlowDirection, now: Instant) -> f64 {
        let up = self
            .up_metrics
            .capacity(now)
            .or_else(|| self.up_metrics.prior_capacity())
            .unwrap_or(2.0);
        let down = self
            .down_metrics
            .capacity(now)
            .or_else(|| self.down_metrics.prior_capacity())
            .unwrap_or(2.0);
        match direction {
            FlowDirection::Upload => up,
            FlowDirection::Download => down,
            FlowDirection::Unknown => (up * down).sqrt(),
        }
    }
    fn direction_capacity_unknown(&self, direction: FlowDirection, now: Instant) -> bool {
        match direction {
            FlowDirection::Upload => self.up_metrics.capacity(now).is_none(),
            FlowDirection::Download => self.down_metrics.capacity(now).is_none(),
            FlowDirection::Unknown => {
                self.up_metrics.capacity(now).is_none() && self.down_metrics.capacity(now).is_none()
            }
        }
    }
    fn pressure(&self, direction: FlowDirection, now: Instant) -> f64 {
        match direction {
            FlowDirection::Upload => self.up_metrics.pressure(now),
            FlowDirection::Download => self.down_metrics.pressure(now),
            FlowDirection::Unknown => {
                self.up_metrics.pressure(now) + self.down_metrics.pressure(now)
            }
        }
    }
}

/// Occupancy is owned by the caller until the entire flow/job work completes.
/// Dropping a stale incarnation can never decrement the replacement path.
pub struct PathLease {
    pub iface: Interface,
    owner: Weak<Network>,
    bulk: bool,
    pub(crate) early_bulk_probe: bool,
}
impl Drop for PathLease {
    fn drop(&mut self) {
        if let Some(owner) = self.owner.upgrade()
            && let Some(link) = owner
                .lock()
                .links
                .get_mut(&self.iface.name)
                .filter(|l| l.iface.epoch == self.iface.epoch)
        {
            link.active = link.active.saturating_sub(1);
            if self.bulk {
                link.bulk_active = link.bulk_active.saturating_sub(1);
            }
        }
    }
}

async fn run_staggered_probe_round<'a, T: 'a, F, Fut>(
    targets: &'a [T],
    stagger_delay: Duration,
    run_target: F,
) -> ProbeOutcome
where
    F: FnMut(&'a T) -> Fut,
    Fut: std::future::Future<Output = io::Result<f64>>,
{
    let mut failures = Vec::new();
    if let Some(latency) =
        proof::first_success(targets, stagger_delay, run_target, &mut failures).await
    {
        return ProbeOutcome::success(latency);
    }
    let errors: BTreeSet<_> = failures.iter().map(probe_class).collect();
    ProbeOutcome::failed(if errors.is_empty() {
        "interface".into()
    } else {
        errors.into_iter().collect::<Vec<_>>().join("+")
    })
}

impl Network {
    pub fn new(config: NetworkConfig) -> io::Result<Arc<Self>> {
        if config.probe_timeout.is_zero()
            || config.probe_timeout > Duration::from_secs(30)
            || config.discovery_interval.is_zero()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid network timing",
            ));
        }
        if !valid_strategy(&config.strategy) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid network strategy",
            ));
        }
        let (usage, usage_lock) = Usage::load(&config.config_dir)?;
        let capacity_cache = CapacityCache::load(&config.config_dir);
        let initial_month = usage.month.clone();
        let network = Arc::new(Self {
            state: Mutex::new(State {
                links: BTreeMap::new(),
                iphone_usb_without_address: false,
                usage,
                capacity_cache,
                next_round: 0,
                sequence: 0,
                automatic_sequence: [0; 3],
                strategy: config.strategy.clone(),
                ssid: String::new(),
                cellular_policy: CellularPolicy::Normal,
                profile_call_shield: None,
                active_profile_preset: None,
            }),
            config,
            admission_changes: tokio::sync::watch::Sender::new(()),
            manual_recheck: tokio::sync::Notify::new(),
            last_manual_recheck: Mutex::new(None),
            persist_lock: Mutex::new(()),
            proof_clients: Mutex::new(BTreeMap::new()),
            month_cache: Mutex::new((Instant::now(), initial_month)),
            usage_gen: AtomicU64::new(0),
            persisted_gen: AtomicU64::new(0),
            budgets: OnceLock::new(),
            telemetry: OnceLock::new(),
            _usage_lock: usage_lock,
        });
        if let Some(interfaces) = &network.config.fixed_interfaces {
            network.refresh(interfaces.clone());
        }
        network.refresh_configuration();
        Ok(network)
    }
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
    }
    fn finish_probe(&self, iface: &Interface, family: Family, round: u64) {
        if let Some(link) = self
            .lock()
            .links
            .get_mut(&iface.name)
            .filter(|link| link.iface.epoch == iface.epoch)
        {
            link.family_mut(family).finish_probe(round);
        }
    }
    pub fn config_dir(&self) -> &Path {
        &self.config.config_dir
    }
    /// Queue fresh interface discovery and the ordinary recovery checks. This
    /// is not health evidence: never clear quarantine, change an epoch, cancel
    /// an established stream or bypass admission because of a UI click.
    pub fn request_recheck(&self) -> bool {
        let mut last = self
            .last_manual_recheck
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let now = Instant::now();
        if last.is_some_and(|at| now.saturating_duration_since(at) < Duration::from_secs(1)) {
            return false;
        }
        *last = Some(now);
        self.manual_recheck.notify_one();
        true
    }
    #[cfg(test)]
    pub(crate) fn set_fixture_admitted(&self, name: &str, admitted: bool) -> bool {
        let mut state = self.lock();
        let Some(link) = state.links.get_mut(name).filter(|l| l.fixture) else {
            return false;
        };
        let now = Instant::now();
        let was_usable = link.usable(now);
        for h in [&mut link.v4, &mut link.v6] {
            if h.phase == Phase::Unavailable {
                continue;
            }
            h.admitted = admitted;
            h.phase = if admitted {
                Phase::Active
            } else {
                Phase::Probing
            };
            h.last_proof = admitted.then_some(now);
            h.last_checked = Some(now);
            h.inflight = false;
            h.reason = if admitted {
                "controlled fixture resumed"
            } else {
                "controlled fixture paused"
            }
            .into();
        }
        let became_usable = !was_usable && link.usable(now);
        if became_usable {
            link.automatic_sampled = [false; 3];
            link.bulk_sampled = false;
        }
        drop(state);
        if became_usable {
            self.admission_changes.send_replace(());
        }
        true
    }
    pub fn allow_loopback_tests(&self) -> bool {
        self.config.allow_loopback_tests
    }
    pub(crate) fn subscribe_admission_changes(&self) -> tokio::sync::watch::Receiver<()> {
        self.admission_changes.subscribe()
    }
    #[cfg(test)]
    pub(crate) fn admission_waiters_for_test(&self) -> usize {
        self.admission_changes.receiver_count()
    }
    #[cfg(test)]
    pub(crate) fn set_fixture_capacities_for_test(&self, name: &str, up: f64, down: f64) -> bool {
        let mut state = self.lock();
        let Some(link) = state.links.get_mut(name).filter(|link| link.fixture) else {
            return false;
        };
        let now = Instant::now();
        link.up_metrics.set_capacity(up, now);
        link.down_metrics.set_capacity(down, now);
        true
    }
    pub fn interfaces(&self) -> Vec<Interface> {
        self.lock()
            .links
            .values()
            .map(|l| l.iface.clone())
            .collect()
    }
    pub(crate) fn incarnations(&self) -> Vec<u64> {
        self.lock()
            .links
            .values()
            .map(|link| link.iface.epoch)
            .collect()
    }
    #[cfg(test)]
    pub(crate) fn replace_interfaces_for_test(&self, interfaces: Vec<Interface>) {
        assert!(self.config.allow_loopback_tests);
        self.refresh(interfaces);
    }
    pub fn strategy(&self) -> String {
        self.lock().strategy.clone()
    }
    pub fn ssid(&self) -> String {
        self.lock().ssid.clone()
    }
    pub fn cellular_policy(&self) -> CellularPolicy {
        self.lock().cellular_policy
    }
    pub fn profile_call_shield_mode(&self) -> Option<crate::callshield::CallShieldMode> {
        self.lock().profile_call_shield
    }
    pub fn active_profile_preset(&self) -> Option<String> {
        self.lock().active_profile_preset.clone()
    }
    pub fn attach_budgets(&self, budgets: Arc<crate::budgets::BudgetManager>) {
        let _ = self.budgets.set(budgets);
    }
    pub fn attach_telemetry(&self, stats: Arc<crate::telemetry::Telemetry>) {
        let _ = self.telemetry.set(stats);
    }
    pub fn reload_configuration(&self) {
        self.refresh_configuration();
        let now = Instant::now();
        let mut state = self.lock();
        refresh_standby(&mut state, now);
    }
    pub fn has_usable_interface(&self) -> bool {
        let now = Instant::now();
        self.lock().links.values().any(|l| l.usable(now))
    }
    pub(crate) fn record_loaded_rtt(&self, iface: &Interface, rtt_ms: f64) {
        if let Some(link) = self
            .lock()
            .links
            .get_mut(&iface.name)
            .filter(|l| l.iface.epoch == iface.epoch)
        {
            link.record_loaded_rtt(rtt_ms, Instant::now());
        }
    }
    pub(crate) fn record_speedtest_bufferbloat(
        &self,
        iface: &Interface,
        idle_rtt_ms: f64,
        loaded_rtt_ms: f64,
    ) {
        if let Some(link) = self
            .lock()
            .links
            .get_mut(&iface.name)
            .filter(|l| l.iface.epoch == iface.epoch)
        {
            link.record_speedtest_bufferbloat(idle_rtt_ms, loaded_rtt_ms, Instant::now());
        }
    }
    pub(crate) fn record_speedtest_capacity(
        &self,
        iface: &Interface,
        down_mbps: f64,
        up_mbps: f64,
    ) {
        let now = Instant::now();
        let mut state = self.lock();
        let cap_update = if let Some(link) = state
            .links
            .get_mut(&iface.name)
            .filter(|l| l.iface.epoch == iface.epoch)
        {
            let down = (down_mbps.is_finite() && down_mbps > 0.0).then_some(down_mbps);
            let up = (up_mbps.is_finite() && up_mbps > 0.0).then_some(up_mbps);
            if let Some(d) = down {
                link.down_metrics.set_capacity(d, now);
                link.down_metrics.set_prior(d);
            }
            if let Some(u) = up {
                link.up_metrics.set_capacity(u, now);
                link.up_metrics.set_prior(u);
            }
            if !link.fixture {
                let link_ssid = ssid_from_signature(&link.iface.network);
                let key = network_capacity_key(&link.iface, link_ssid.as_deref());
                let cache_down = down.filter(|&v| v >= 2.0);
                let cache_up = up.filter(|&v| v >= 2.0);
                (cache_down.is_some() || cache_up.is_some()).then_some((key, cache_down, cache_up))
            } else {
                None
            }
        } else {
            None
        };
        if let Some((key, d, u)) = cap_update {
            state
                .capacity_cache
                .update_authoritative(&key, d, u, capacity::now_unix());
        }
    }
    fn cached_month(&self, max_age: Duration) -> String {
        let mut cache = self.month_cache.lock().unwrap_or_else(|p| p.into_inner());
        if cache.0.elapsed() < max_age && !cache.1.is_empty() {
            return cache.1.clone();
        }
        let month = Usage::current_month();
        *cache = (Instant::now(), month.clone());
        month
    }
    pub(crate) fn has_unsaved_usage(&self) -> bool {
        self.usage_gen.load(Ordering::Acquire) > self.persisted_gen.load(Ordering::Acquire)
            || self.lock().capacity_cache.is_dirty()
            || self.budgets.get().is_some_and(|b| b.has_unsaved())
    }
    pub fn month(&self) -> String {
        let month = self.cached_month(Duration::from_secs(1));
        let mut state = self.lock();
        if state.usage.roll(&month) {
            self.usage_gen.fetch_add(1, Ordering::Release);
        }
        state.usage.month.clone()
    }
    pub fn persist(&self) -> io::Result<()> {
        // Serial saves keep snapshots ordered, without holding the shared path
        // state during fsync/rename or blocking health and transfer admission.
        let _writer = self.persist_lock.lock().unwrap_or_else(|p| p.into_inner());
        let month = self.cached_month(Duration::from_secs(1));
        let (usage, snapshot_gen, capacity_snapshot) = {
            let mut state = self.lock();
            if state.usage.roll(&month) {
                self.usage_gen.fetch_add(1, Ordering::Release);
            }
            let cap = state.capacity_cache.is_dirty().then(|| {
                state.capacity_cache.mark_saved();
                state.capacity_cache.clone()
            });
            (
                state.usage.clone(),
                self.usage_gen.load(Ordering::Acquire),
                cap,
            )
        };
        usage.save(&self.config.config_dir)?;
        self.persisted_gen.fetch_max(snapshot_gen, Ordering::AcqRel);
        if let Some(cap) = capacity_snapshot
            && cap.save(&self.config.config_dir).is_err()
        {
            self.lock().capacity_cache.restore_unsaved(cap.entries);
        }
        if let Some(budgets) = self.budgets.get() {
            budgets.persist()?;
        }
        Ok(())
    }
    fn refresh(&self, interfaces: Vec<Interface>) {
        self.apply_discovery(interfaces.into());
    }
    fn apply_discovery(&self, discovery: platform::Discovery) {
        let now = Instant::now();
        let mut state = self.lock();
        state.iphone_usb_without_address = discovery.iphone_usb_without_address;
        let old_incarnations: Vec<_> = state.links.values().map(|l| l.iface.epoch).collect();
        let mut invalidated = Vec::new();
        let mut names = HashSet::new();
        for mut iface in discovery.interfaces {
            if iface.index == 0 || iface.name.is_empty() || !names.insert(iface.name.clone()) {
                continue;
            }
            iface.dns.sort();
            iface.dns.dedup();
            iface.ipv6.sort();
            iface.ipv6.dedup();
            iface.epoch = 0;
            let fixture = self.config.allow_loopback_tests
                && self.config.fixed_interfaces.is_some()
                && loopback_interface(&iface);
            if loopback_interface(&iface) && !fixture {
                continue;
            }
            if fixture {
                iface.network = CONTROLLED_LOOPBACK.into();
            }
            let unchanged = state
                .links
                .get(&iface.name)
                .is_some_and(|current| same_incarnation(&current.iface, &iface));
            if unchanged {
                continue;
            }
            iface.epoch = NEXT_EPOCH.fetch_add(1, Ordering::Relaxed);
            let mut new_link = Link::new(iface, fixture, now);
            if !fixture {
                let link_ssid = ssid_from_signature(&new_link.iface.network);
                let key = network_capacity_key(&new_link.iface, link_ssid.as_deref());
                if let Some((down, up)) = state.capacity_cache.get(&key, capacity::now_unix()) {
                    if let Some(d) = down {
                        new_link.down_metrics.set_prior(d);
                    }
                    if let Some(u) = up {
                        new_link.up_metrics.set_prior(u);
                    }
                }
            }
            if let Some(previous) = state.links.insert(new_link.iface.name.clone(), new_link) {
                previous.cancel_probes();
                if previous.usable(now) && !fixture {
                    invalidated.push((previous.iface.name, "revalidating", "network_changed"));
                }
            }
        }
        state.links.retain(|name, link| {
            if names.contains(name) {
                true
            } else {
                link.cancel_probes();
                if link.usable(now) {
                    invalidated.push((name.clone(), "unavailable", "interface_removed"));
                }
                false
            }
        });
        let prev_ssid = state.ssid.clone();
        state.ssid = state
            .links
            .values()
            .find_map(|l| ssid_from_signature(&l.iface.network))
            .unwrap_or_default();
        let ssid_changed = prev_ssid != state.ssid;
        refresh_standby(&mut state, now);
        let live: HashSet<_> = state
            .links
            .values()
            .map(|l| (l.iface.name.clone(), l.iface.epoch))
            .collect();
        let changed = old_incarnations
            != state
                .links
                .values()
                .map(|link| link.iface.epoch)
                .collect::<Vec<_>>();
        drop(state);
        // A disappearing address can end an epoch before a probe can fail.
        // Keep only the device name, never the address, SSID or DNS records.
        if let Some(stats) = self.telemetry.get() {
            for (name, kind, reason) in invalidated {
                stats.record_event(kind, Some(&name), reason, None);
            }
        }
        if ssid_changed {
            self.reload_configuration();
        }
        if changed {
            self.admission_changes.send_replace(());
        }
        self.proof_clients
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .retain(|(name, epoch, _, _, _), entry| {
                live.contains(&(name.clone(), *epoch))
                    && entry.created.elapsed() <= Duration::from_secs(300)
            });
    }
    fn refresh_configuration(&self) {
        let profiles = std::fs::read(self.config.config_dir.join("profiles.json"))
            .ok()
            .and_then(|b| serde_json::from_slice::<BTreeMap<String, serde_json::Value>>(&b).ok());
        let mut state = self.lock();
        let matched_profile = profiles
            .as_ref()
            .and_then(|all| all.get(&state.ssid))
            .and_then(|raw| serde_json::from_value::<SsidProfile>(raw.clone()).ok());
        if let Some(profile) = matched_profile {
            let (resolved_strategy, call_shield, cellular_policy) = resolve_profile(&profile);
            state.strategy = resolved_strategy
                .unwrap_or(&self.config.strategy)
                .to_owned();
            state.cellular_policy = cellular_policy;
            state.profile_call_shield = call_shield;
            state.active_profile_preset = profile
                .preset
                .as_deref()
                .map(str::trim)
                .map(str::to_ascii_lowercase)
                .filter(|p| !p.is_empty() && valid_preset(p));
        } else {
            state.strategy = self.config.strategy.clone();
            state.cellular_policy = CellularPolicy::Normal;
            state.profile_call_shield = None;
            state.active_profile_preset = None;
        }
    }
    pub async fn run(self: Arc<Self>, cancel: CancellationToken) {
        let changed = Arc::new(tokio::sync::Notify::new());
        let watcher = self
            .config
            .fixed_interfaces
            .is_none()
            .then(|| tokio::spawn(watch::run(cancel.child_token(), changed.clone())));
        let fixed = self.config.fixed_interfaces.clone();
        self.run_inner(
            cancel.clone(),
            changed,
            move || {
                let fixed = fixed.clone();
                async move {
                    match fixed {
                        Some(interfaces) => Ok(interfaces.into()),
                        None => platform::discover_with_diagnostics().await,
                    }
                }
            },
            |network, iface, family| async move { network.probe_round(&iface, family).await },
            Duration::from_millis(250),
        )
        .await;
        if let Some(watcher) = watcher {
            let _ = watcher.await;
        }
    }
    async fn run_inner<D, DFut, P, PFut>(
        self: Arc<Self>,
        cancel: CancellationToken,
        changed: Arc<tokio::sync::Notify>,
        discover: D,
        probe: P,
        tick_period: Duration,
    ) where
        D: Fn() -> DFut,
        DFut: std::future::Future<Output = io::Result<platform::Discovery>> + Send + 'static,
        P: Fn(Arc<Network>, Interface, Family) -> PFut,
        PFut: std::future::Future<Output = ProbeOutcome> + Send + 'static,
    {
        let mut discovery = tokio::time::interval(self.config.discovery_interval);
        let mut tick = tokio::time::interval(tick_period);
        let mut persist = tokio::time::interval(Duration::from_secs(20));
        for timer in [&mut discovery, &mut tick, &mut persist] {
            timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        }
        let mut proofs = tokio::task::JoinSet::new();
        let mut discoveries = tokio::task::JoinSet::new();
        let mut saves = tokio::task::JoinSet::new();
        let mut discovery_requested = false;
        let mut change_requested = false;
        loop {
            let dispatch = tokio::select! {
                biased;
                _=cancel.cancelled()=>break,
                _=tick.tick()=>true,
                _=persist.tick()=> {
                    if saves.is_empty() && self.has_unsaved_usage() {let network=self.clone(); saves.spawn_blocking(move ||network.persist());}
                    false
                }
                Some(result)=saves.join_next(),if !saves.is_empty()=> {if !matches!(result,Ok(Ok(()))) {eprintln!("smartlbd-rust ev=usage_persist_failed");} false}
                // Completing a proof may make another independent round due
                // immediately. Do not wait for the periodic maintenance tick.
                Some(result) = proofs.join_next(), if !proofs.is_empty() => {
                    if let Err(err) = result && err.is_panic() {
                        eprintln!("smartlbd-rust ev=probe_task_panicked");
                    }
                    true
                }
                Some(result)=discoveries.join_next(),if !discoveries.is_empty()=>result.unwrap_or(false),
                _=discovery.tick()=>{discovery_requested=true; false}
                _=changed.notified()=>{discovery_requested=true; change_requested=true; false}
                _=self.manual_recheck.notified()=>{discovery_requested=true; change_requested=true; false}
            };
            if dispatch {
                let now = Instant::now();
                let work = {
                    let mut state = self.lock();
                    for link in state.links.values_mut() {
                        link.measure_rate(now);
                    }
                    refresh_standby(&mut state, now);
                    let mut work = Vec::new();
                    let names: Vec<_> = state.links.keys().cloned().collect();
                    for name in names {
                        for family in [Family::V4, Family::V6] {
                            let due = state.links.get(&name).is_some_and(|l| {
                                !l.fixture
                                    && l.family(family).phase != Phase::Unavailable
                                    && !l.family(family).inflight
                                    && l.family(family).next_probe <= now
                            });
                            if !due {
                                continue;
                            }
                            state.next_round += 1;
                            let round = state.next_round;
                            let child = cancel.child_token();
                            let link = state.links.get_mut(&name).unwrap();
                            link.family_mut(family).begin_probe(round, child.clone());
                            work.push((link.iface.clone(), family, round, child));
                        }
                    }
                    work
                };
                for (iface, family, round, child) in work {
                    let finish = ProbeFinish {
                        network: self.clone(),
                        iface: iface.clone(),
                        family,
                        round,
                        completed: false,
                    };
                    let check = probe(self.clone(), iface.clone(), family);
                    let network = self.clone();
                    proofs.spawn(async move {
                        let mut finish = finish;
                        let result = tokio::select! {biased; _=child.cancelled()=>None,result=check=>Some(result)};
                        if let Some(result) = result {
                            network.observe(&iface, family, round, result, Instant::now());
                        }
                        finish.completed = true;
                    });
                }
            }
            if discovery_requested && discoveries.is_empty() {
                discovery_requested = false;
                let wake_on_refresh = std::mem::take(&mut change_requested);
                let read = discover();
                let network = self.clone();
                let child = cancel.child_token();
                discoveries.spawn(async move {
                    let result =
                        tokio::select! {biased; _=child.cancelled()=>return false,result=read=>result};
                    tokio::task::spawn_blocking(move || {
                        let refreshed = if let Ok(discovery) = result {
                            network.apply_discovery(discovery);
                            true
                        } else { false };
                        network.refresh_configuration();
                        if refreshed && wake_on_refresh {
                            network.wake_unadmitted_after_network_change(Instant::now());
                            true
                        } else { false }
                    })
                    .await
                    .unwrap_or(false)
                });
            }
        }
        discoveries.abort_all();
        proofs.abort_all();
        while discoveries.join_next().await.is_some() {}
        while proofs.join_next().await.is_some() {}
        while saves.join_next().await.is_some() {}
        if self.has_unsaved_usage() {
            let network = self.clone();
            let _ = tokio::task::spawn_blocking(move || network.persist()).await;
        }
    }
    fn wake_unadmitted_after_network_change(&self, now: Instant) {
        let mut state = self.lock();
        for link in state.links.values_mut().filter(|link| !link.fixture) {
            for family in [Family::V4, Family::V6] {
                link.family_mut(family).wake_on_network_change(now);
            }
        }
    }
    fn observe(
        &self,
        iface: &Interface,
        family: Family,
        round: u64,
        result: ProbeOutcome,
        now: Instant,
    ) {
        let ProbeOutcome {
            successes,
            total,
            latency,
            error,
        } = result;
        let mut state = self.lock();
        let no_alternative = !state
            .links
            .values()
            .any(|other| other.iface.name != iface.name && other.usable(now));
        let mut became_usable = false;
        let mut became_quarantined = false;
        let mut lost_admission = false;
        if let Some(link) = state
            .links
            .get_mut(&iface.name)
            .filter(|l| l.iface.epoch == iface.epoch)
        {
            let was_usable = link.usable(now);
            let was_quarantined = !was_usable && link.has_quarantined_family();
            let down_p = link.down_metrics.pressure(now);
            let up_p = link.up_metrics.pressure(now);
            let throughput =
                link.down_metrics.current_mbps(now) + link.up_metrics.current_mbps(now);
            let h = link.family_mut(family);
            let accepted = h.accepts_round(round, total);
            if accepted {
                // This field describes the latest accepted independent round,
                // not a historical failure that survived later fresh proofs.
                // Duplicate/old/empty rounds cannot erase current diagnostics.
                h.last_probe_error = if successes == 0 { error } else { String::new() };
            }
            h.observe(round, successes, total, latency, now);
            if no_alternative {
                h.protect_last_path(now);
            }
            if accepted && successes > 0 && latency.is_finite() && latency > 0.0 {
                if down_p.max(up_p) >= 0.25 || throughput >= 1.0 {
                    link.record_loaded_rtt(latency, now);
                } else {
                    link.record_idle_rtt(latency);
                }
            }
            let now_usable = link.usable(now);
            let now_quarantined = !now_usable && link.has_quarantined_family();
            became_usable = !was_usable && now_usable;
            became_quarantined = !was_quarantined && now_quarantined;
            lost_admission = was_usable && !now_usable;
            if became_usable {
                link.automatic_sampled = [false; 3];
                link.bulk_sampled = false;
            }
        }
        refresh_standby(&mut state, now);
        drop(state);
        if became_usable {
            self.admission_changes.send_replace(());
        }
        if let Some(stats) = self.telemetry.get() {
            if became_usable {
                stats.record_event(
                    "admitted",
                    Some(&iface.name),
                    "authenticated_proof_admitted",
                    None,
                );
            }
            // The final link is monitored without quarantine, but its loss
            // still matters to clients and should precede the recovery event.
            if became_quarantined || lost_admission {
                stats.record_event(
                    if became_quarantined {
                        "quarantined"
                    } else {
                        "unavailable"
                    },
                    Some(&iface.name),
                    "proof_rounds_failed",
                    None,
                );
            }
        }
    }
    async fn probe_round(self: &Arc<Self>, iface: &Interface, family: Family) -> ProbeOutcome {
        run_staggered_probe_round(PROOF_TARGETS, proof::STAGGER, |target| {
            self.proof(iface, family, target)
        })
        .await
    }
    async fn proof(
        self: &Arc<Self>,
        iface: &Interface,
        family: Family,
        target: &ProofTarget,
    ) -> io::Result<f64> {
        let start = Instant::now();
        let real_index = std::ffi::CString::new(iface.name.as_str())
            .ok()
            .map(|name| unsafe { libc::if_nametoindex(name.as_ptr()) })
            .unwrap_or(0);
        if real_index != iface.index {
            return Err(probe_failure("interface"));
        }
        let addrs = dns::resolve_on_interface_family(
            iface,
            target.host,
            443,
            self.config.probe_timeout,
            family == Family::V6,
        )
        .await
        .map_err(|error| {
            probe_failure(if error.kind() == io::ErrorKind::TimedOut {
                "timeout"
            } else {
                "dns"
            })
        })?;
        let addrs: Vec<_> = addrs
            .into_iter()
            .filter(|addr| {
                public_internet_address(addr.ip()) && addr.is_ipv6() == (family == Family::V6)
            })
            .collect();
        if addrs.is_empty() {
            return Err(probe_failure("dns"));
        }
        let source = match family {
            Family::V4 => iface.ipv4.parse::<IpAddr>().ok(),
            Family::V6 => iface
                .ipv6
                .iter()
                .filter_map(|s| s.split('%').next()?.parse::<IpAddr>().ok())
                .find(|ip| public_internet_address(*ip)),
        };
        let url = format!(
            "https://{}{}{}smartlb={}",
            target.host,
            target.path,
            if target.path.contains('?') { "&" } else { "?" },
            uuid::Uuid::new_v4().simple()
        );
        let tcp_timeout = self.config.probe_timeout.min(Duration::from_secs(2));
        let (result, tcp_rtt) = tokio::join!(
            self.prepared_payload(
                iface,
                &url,
                target.body,
                start.elapsed(),
                self.proof_client(iface, family, target.host, addrs.clone(), source),
            ),
            measure_tcp_rtt(iface, &addrs, tcp_timeout),
        );
        if let Err(ref error) = result
            && probe_class(error) == "tls"
        {
            self.evict_proof_client(iface, family, target.host);
        }
        result.map(|payload_ms| tcp_rtt.unwrap_or(payload_ms))
    }
    async fn prepared_payload<F>(
        &self,
        iface: &Interface,
        url: &str,
        expected: &str,
        dns_elapsed: Duration,
        prepare: F,
    ) -> io::Result<f64>
    where
        F: std::future::Future<Output = io::Result<reqwest::Client>>,
    {
        self.prepared_payload_with_preparation_timeout(
            iface,
            url,
            expected,
            dns_elapsed,
            prepare,
            PREPARATION_TIMEOUT,
        )
        .await
    }
    async fn prepared_payload_with_preparation_timeout<F>(
        &self,
        iface: &Interface,
        url: &str,
        expected: &str,
        dns_elapsed: Duration,
        prepare: F,
        preparation_timeout: Duration,
    ) -> io::Result<f64>
    where
        F: std::future::Future<Output = io::Result<reqwest::Client>>,
    {
        let remaining = self
            .config
            .probe_timeout
            .checked_sub(dns_elapsed)
            .filter(|remaining| !remaining.is_zero())
            .ok_or_else(|| probe_failure("timeout"))?;
        // Local trust/Keychain work has its own deadline, so obsolete rounds
        // cannot wait forever. Platform's four permits remain owned by native
        // builds until their threads finish, even when this waiter times out.
        // Preparation consumes neither WAN deadline nor RTT and admits no path;
        // authenticated proofs retain their ordinary freshness TTL.
        let client = tokio::time::timeout(preparation_timeout, prepare)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, ProbeFailure("preparation")))??;
        let payload_start = Instant::now();
        tokio::time::timeout(remaining, self.fetch_payload(iface, client, url, expected))
            .await
            .map_err(|_| probe_failure("timeout"))??;
        Ok((dns_elapsed + payload_start.elapsed()).as_secs_f64() * 1000.0)
    }
    fn proof_client_builder(
        &self,
        iface: &Interface,
        host: &str,
        addrs: &[SocketAddr],
        source: Option<IpAddr>,
    ) -> reqwest::ClientBuilder {
        let mut builder = reqwest::Client::builder()
            .no_proxy()
            .interface(&iface.name)
            .resolve_to_addrs(host, addrs)
            .redirect(reqwest::redirect::Policy::none())
            .tls_built_in_native_certs(false)
            .tls_built_in_webpki_certs(true)
            .connect_timeout(self.config.probe_timeout)
            .read_timeout(self.config.probe_timeout)
            .timeout(self.config.probe_timeout)
            .pool_max_idle_per_host(0)
            .http1_only()
            .min_tls_version(reqwest::tls::Version::TLS_1_2);
        if let Some(source) = source {
            builder = builder.local_address(source);
        }
        builder
    }
    async fn proof_client(
        self: &Arc<Self>,
        iface: &Interface,
        family: Family,
        host: &str,
        addrs: Vec<SocketAddr>,
        source: Option<IpAddr>,
    ) -> io::Result<reqwest::Client> {
        let key = (
            iface.name.clone(),
            iface.epoch,
            family == Family::V6,
            host.to_owned(),
            addrs.clone(),
        );
        if let Some(client) = self
            .proof_clients
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&key)
            .filter(|entry| entry.created.elapsed() <= Duration::from_secs(300))
            .map(|entry| entry.client.clone())
        {
            return Ok(client);
        }
        // Cache TLS configuration only. Scoped DNS, socket and authenticated
        // payload remain fresh; idle connection pooling is explicitly disabled.
        let client =
            platform::build_http_client(self.proof_client_builder(iface, host, &addrs, source))
                .await
                .map_err(|_| probe_failure("tls"))?;
        self.remember_proof_client(iface, key, client.clone());
        Ok(client)
    }
    fn evict_proof_client(&self, iface: &Interface, family: Family, host: &str) {
        let mut cache = self.proof_clients.lock().unwrap_or_else(|p| p.into_inner());
        let is_v6 = family == Family::V6;
        cache.retain(|old, _| {
            !(old.0 == iface.name && old.1 == iface.epoch && old.2 == is_v6 && old.3 == host)
        });
    }
    fn remember_proof_client(
        &self,
        iface: &Interface,
        key: ProofClientKey,
        client: reqwest::Client,
    ) {
        let current = self
            .lock()
            .links
            .get(&iface.name)
            .is_some_and(|l| l.iface.epoch == iface.epoch);
        if !current {
            return;
        }
        let mut cache = self.proof_clients.lock().unwrap_or_else(|p| p.into_inner());
        cache.retain(|old, entry| {
            entry.created.elapsed() <= Duration::from_secs(300)
                && !(old.0 == key.0
                    && old.1 == key.1
                    && old.2 == key.2
                    && old.3 == key.3
                    && old.4 != key.4)
        });
        if cache.len() >= 32
            && let Some(old) = cache
                .iter()
                .min_by_key(|(_, entry)| entry.created)
                .map(|(key, _)| key.clone())
        {
            cache.remove(&old);
        }
        cache.insert(
            key,
            CachedProofClient {
                client,
                created: Instant::now(),
            },
        );
    }
    async fn fetch_payload(
        &self,
        iface: &Interface,
        client: reqwest::Client,
        url: &str,
        expected: &str,
    ) -> io::Result<()> {
        let mut response = client
            .get(url)
            .header("Accept-Encoding", "identity")
            .header("Cache-Control", "no-cache, no-store")
            .header("User-Agent", "smartlbd-health/3")
            .send()
            .await
            .map_err(|error| request_failure(error, false))?;
        if response.status() != reqwest::StatusCode::OK
            || response
                .headers()
                .get("Content-Encoding")
                .is_some_and(|v| v != "identity")
        {
            return Err(probe_failure("payload"));
        }
        let mut body = Vec::with_capacity(expected.len());
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|error| request_failure(error, true))?
        {
            self.add_probe_bytes(iface, 0, chunk.len() as u64);
            if body.len() + chunk.len() > expected.len() {
                return Err(probe_failure("payload"));
            }
            body.extend_from_slice(&chunk);
        }
        if body != expected.as_bytes() {
            return Err(probe_failure("payload"));
        }
        Ok(())
    }
    /// Admit a new ordinary proxy flow. Balanced and bandwidth use every
    /// healthy path, including quality standby. Explicit latency
    /// and stability retain their existing preferred-path and failover rules.
    pub fn acquire_for(
        self: &Arc<Self>,
        strategy: &str,
        direction: FlowDirection,
        excluded: &[String],
    ) -> Option<PathLease> {
        self.acquire_for_mode(strategy, direction, excluded, false)
    }
    /// Admit a probe flow without mutating WRR credits, sampling state, or
    /// user connection counters.
    pub fn acquire_probe(
        self: &Arc<Self>,
        strategy: &str,
        direction: FlowDirection,
        excluded: &[String],
    ) -> Option<PathLease> {
        self.acquire_for_mode(strategy, direction, excluded, true)
    }
    fn acquire_for_mode(
        self: &Arc<Self>,
        strategy: &str,
        direction: FlowDirection,
        excluded: &[String],
        probe: bool,
    ) -> Option<PathLease> {
        let now = Instant::now();
        let mut state = self.lock();
        refresh_standby(&mut state, now);
        let strategy = if valid_strategy(strategy) {
            strategy.to_owned()
        } else {
            state.strategy.clone()
        };
        if matches!(strategy.as_str(), "latency" | "stability") {
            drop(state);
            return self.acquire_inner(&strategy, false, excluded, None, probe);
        }
        let mut candidates: Vec<_> = state
            .links
            .values()
            .filter(|link| link.usable(now) && !excluded.contains(&link.iface.name))
            .map(|link| {
                let score = direction_weight(link, &strategy, direction, now)
                    / (1.0 + link.pressure(direction, now));
                (link.iface.name.clone(), score)
            })
            .collect();
        if candidates.is_empty() {
            return None;
        }
        if candidates
            .iter()
            .any(|(name, _)| !state.links[name].only_suspect(now))
        {
            candidates.retain(|(name, _)| !state.links[name].only_suspect(now));
        }
        let slot = direction.index();
        if probe {
            let selected = candidates
                .iter()
                .max_by(|(a_name, a_score), (b_name, b_score)| {
                    a_score
                        .total_cmp(b_score)
                        .then_with(|| {
                            state.links[a_name]
                                .active
                                .cmp(&state.links[b_name].active)
                                .reverse()
                        })
                        .then_with(|| b_name.cmp(a_name))
                })?
                .0
                .clone();
            let link = state.links.get_mut(&selected)?;
            link.active += 1;
            return Some(PathLease {
                iface: link.iface.clone(),
                owner: Arc::downgrade(self),
                bulk: false,
                early_bulk_probe: false,
            });
        }
        let max = candidates.iter().map(|(_, w)| *w).fold(0.0, f64::max);
        for (_, weight) in &mut candidates {
            *weight = weight.max(max / 32.0);
        }
        let total: f64 = candidates.iter().map(|(_, weight)| *weight).sum();
        state.automatic_sequence[slot] = state.automatic_sequence[slot].wrapping_add(1);
        let sequence = state.automatic_sequence[slot];
        for (name, weight) in &candidates {
            let link = state.links.get_mut(name)?;
            link.automatic_credit[slot] =
                (link.automatic_credit[slot] + weight / total).clamp(-1.0, 1.0);
        }
        // Smooth weighted admission continues to work when serial flows drop
        // their lease before the next request. Byte pressure discounts a busy
        // direction; idle sockets carry no artificial capacity penalty.
        let preferred = candidates.iter().max_by(|(a, _), (b, _)| {
            let a = &state.links[a];
            let b = &state.links[b];
            a.automatic_credit[slot]
                .total_cmp(&b.automatic_credit[slot])
                .then_with(|| b.last_automatic_pick[slot].cmp(&a.last_automatic_pick[slot]))
        });
        // Exploration includes already measured links. For N continuously
        // eligible paths in a fixed candidate set, a path waits at most 16+N-1
        // admissions of this direction (oldest overdue first). This is a
        // connection admission bound, never a guaranteed traffic percentage.
        let overdue = candidates
            .iter()
            .filter(|(name, _)| {
                sequence.wrapping_sub(state.links[name].last_automatic_pick[slot])
                    >= EXPLORATION_INTERVAL
            })
            .min_by_key(|(name, _)| state.links[name].last_automatic_pick[slot]);
        // Sample a newly admitted, unknown-capacity path early when a path
        // already used for this direction carries its estimated capacity.
        // Otherwise retain normal weights, including for known slower paths
        // and quality standbys. This never moves an existing socket.
        let saturated = candidates.iter().any(|(name, _)| {
            let link = &state.links[name];
            link.active > 0 && link.pressure(direction, now) >= 1.0
        });
        let first_use = saturated
            .then(|| {
                candidates
                    .iter()
                    .filter(|(name, _)| {
                        let link = &state.links[name];
                        !link.automatic_sampled[slot]
                            && !link.standby
                            && link.direction_capacity_unknown(direction, now)
                    })
                    .max_by(|(_, a), (_, b)| a.total_cmp(b))
            })
            .flatten();
        let selected = overdue.or(first_use).or(preferred)?.0.clone();
        let link = state.links.get_mut(&selected)?;
        link.automatic_credit[slot] -= 1.0;
        link.last_automatic_pick[slot] = sequence;
        link.automatic_sampled[slot] = true;
        link.active += 1;
        link.connections += 1;
        Some(PathLease {
            iface: link.iface.clone(),
            owner: Arc::downgrade(self),
            bulk: false,
            early_bulk_probe: false,
        })
    }
    /// Compatibility admission for explicit downloader jobs and older callers.
    /// Bulk learns download capacity; non-bulk retains standby/lease preference.
    pub fn acquire(
        self: &Arc<Self>,
        strategy: &str,
        bulk: bool,
        excluded: &[String],
    ) -> Option<PathLease> {
        self.acquire_inner(strategy, bulk, excluded, None, false)
    }

    pub fn acquire_named(self: &Arc<Self>, name: &str, bulk: bool) -> Option<PathLease> {
        let now = Instant::now();
        let mut state = self.lock();
        refresh_standby(&mut state, now);
        let link = state.links.get_mut(name)?;
        if !link.usable(now) {
            return None;
        }
        link.active += 1;
        if bulk {
            link.bulk_active += 1;
            link.bulk_sampled = true;
        }
        link.connections += 1;
        Some(PathLease {
            iface: link.iface.clone(),
            owner: Arc::downgrade(self),
            bulk,
            early_bulk_probe: false,
        })
    }

    /// Range workers can make one bounded early sample of a recovered,
    /// unknown-capacity path while another bulk path is saturated. Callers
    /// must keep such samples small and bound their duration.
    pub(crate) fn acquire_for_range(
        self: &Arc<Self>,
        excluded: &[String],
        backlog: u64,
        probe_timeout: Duration,
    ) -> Option<PathLease> {
        self.acquire_inner(
            "bandwidth",
            true,
            excluded,
            Some((backlog, probe_timeout)),
            false,
        )
    }

    fn acquire_inner(
        self: &Arc<Self>,
        strategy: &str,
        bulk: bool,
        excluded: &[String],
        early_bulk_probe: Option<(u64, Duration)>,
        probe: bool,
    ) -> Option<PathLease> {
        let now = Instant::now();
        let mut state = self.lock();
        refresh_standby(&mut state, now);
        let strategy = if valid_strategy(strategy) {
            strategy
        } else {
            &state.strategy
        };
        let mut candidates: Vec<_> = state
            .links
            .values()
            .filter(|l| l.usable(now) && !excluded.contains(&l.iface.name) && (bulk || !l.standby))
            .map(|l| {
                (
                    l.iface.name.clone(),
                    weight(l, strategy, now)
                        / (1.0
                            + if bulk {
                                l.pressure(FlowDirection::Download, now)
                            } else {
                                0.0
                            }),
                    if bulk { l.bulk_active } else { l.active },
                )
            })
            .collect();
        // Standby is a quality preference. If all preferred paths are excluded
        // or unavailable, retain a proven healthy alternate for failover.
        if candidates.is_empty() && !bulk {
            candidates = state
                .links
                .values()
                .filter(|l| l.usable(now) && !excluded.contains(&l.iface.name))
                .map(|l| (l.iface.name.clone(), weight(l, strategy, now), l.active))
                .collect();
        }
        // Latency/stability ordinarily avoid standby paths. A freshly proven
        // standby is still preferable to a preferred path with only suspect
        // families; keep suspect paths available when no such alternative is
        // present or all alternatives have already been tried for this flow.
        if !bulk
            && !candidates.is_empty()
            && candidates
                .iter()
                .all(|(name, _, _)| state.links[name].only_suspect(now))
        {
            let healthy_standby: Vec<_> = state
                .links
                .values()
                .filter(|link| {
                    link.usable(now)
                        && !link.only_suspect(now)
                        && !excluded.contains(&link.iface.name)
                })
                .map(|link| {
                    (
                        link.iface.name.clone(),
                        weight(link, strategy, now),
                        link.active,
                    )
                })
                .collect();
            if !healthy_standby.is_empty() {
                candidates = healthy_standby;
            }
        }
        if candidates.is_empty() {
            return None;
        }
        if candidates
            .iter()
            .any(|(name, _, _)| !state.links[name].only_suspect(now))
        {
            candidates.retain(|(name, _, _)| !state.links[name].only_suspect(now));
        }
        // Unknown links receive bounded exploration weight, never zero. Weight
        // ratios are capped so no measured result starves an admitted path.
        let max = candidates.iter().map(|(_, w, _)| *w).fold(0.0, f64::max);
        for (_, w, _) in &mut candidates {
            *w = w.max(max / if bulk { 32.0 } else { 16.0 });
        }
        if !probe {
            state.sequence = state.sequence.wrapping_add(1);
        }
        let turn = state.sequence as usize % candidates.len();
        candidates.rotate_left(turn);
        let exploration = if !probe && state.sequence.is_multiple_of(16) {
            candidates
                .iter()
                .filter(|(name, _, _)| {
                    state
                        .links
                        .get(name)
                        .is_some_and(|link| link.capacity(now).is_none())
                })
                .min_by_key(|(_, _, active)| *active)
                .map(|(name, _, _)| name.clone())
        } else {
            None
        };
        let active_mbps: f64 = candidates
            .iter()
            .filter_map(|(name, _, _)| {
                let link = &state.links[name];
                (link.bulk_active > 0).then(|| {
                    link.direction_capacity(FlowDirection::Download, now)
                        .max(link.down_metrics.current_mbps(now))
                })
            })
            .sum();
        // Avoid adding even a bounded sample to a nearly complete fast job.
        // Require more queued data than the active paths can plausibly drain
        // during the sample deadline, based on both capacity and recent load.
        let has_probe_time = early_bulk_probe.is_some_and(|(backlog, deadline)| {
            active_mbps > 0.0
                && backlog as f64 * 8.0 / 1e6 >= active_mbps * deadline.as_secs_f64() * 1.25
        });
        let saturated = has_probe_time
            && candidates.iter().any(|(name, _, _)| {
                let link = &state.links[name];
                link.bulk_active > 0 && link.pressure(FlowDirection::Download, now) >= 1.0
            });
        let early_probe = saturated
            .then(|| {
                candidates
                    .iter()
                    .filter(|(name, _, _)| {
                        let link = &state.links[name];
                        !link.bulk_sampled
                            && link.bulk_active == 0
                            && !link.standby
                            && link.direction_capacity_unknown(FlowDirection::Download, now)
                    })
                    .max_by(|a, b| a.1.total_cmp(&b.1))
                    .map(|(name, _, _)| name.clone())
            })
            .flatten();
        let selected = early_probe.clone().or(exploration).or_else(|| {
            candidates
                .iter()
                .min_by(|a, b| ((a.2 as f64 + 1.0) / a.1).total_cmp(&((b.2 as f64 + 1.0) / b.1)))
                .map(|(name, _, _)| name.clone())
        })?;
        let link = state.links.get_mut(&selected)?;
        link.active += 1;
        if !probe {
            if bulk {
                link.bulk_active += 1;
                link.bulk_sampled = true;
            }
            link.connections += 1;
        }
        Some(PathLease {
            iface: link.iface.clone(),
            owner: Arc::downgrade(self),
            bulk: !probe && bulk,
            early_bulk_probe: !probe && early_probe.as_deref() == Some(selected.as_str()),
        })
    }
    pub fn validate(&self, iface: &Interface, _bulk: bool) -> bool {
        self.can_transfer(iface)
    }
    pub fn can_transfer(&self, iface: &Interface) -> bool {
        self.lock()
            .links
            .get(&iface.name)
            .is_some_and(|l| l.iface.epoch == iface.epoch && l.usable(Instant::now()))
    }
    /// Continuation gate for an already established, interface-bound stream.
    /// Independent health probes govern new admission; they cannot revoke a
    /// working TCP/TLS stream. Its socket keeps its original binding and still
    /// stops on interface removal/replacement, cancellation or I/O error.
    /// Never use this gate to admit or reconnect a new socket or download job.
    pub fn can_continue_stream(&self, iface: &Interface) -> bool {
        self.lock()
            .links
            .get(&iface.name)
            .is_some_and(|link| link.iface.epoch == iface.epoch)
    }
    /// Keep IPv6 preference when both families are comparable, but do not give
    /// a suspect or unavailable IPv6 family a head start over proven IPv4.
    pub(crate) fn prefer_ipv6(&self, iface: &Interface) -> bool {
        let now = Instant::now();
        self.lock()
            .links
            .get(&iface.name)
            .filter(|link| link.iface.epoch == iface.epoch)
            .is_none_or(|link| {
                !(link.v4.usable(now, link.fixture)
                    && link.v4.phase != Phase::Suspect
                    && (!link.v6.usable(now, link.fixture) || link.v6.phase == Phase::Suspect))
            })
    }
    pub fn validate_addr(&self, iface: &Interface, addr: SocketAddr, _bulk: bool) -> bool {
        self.lock()
            .links
            .get(&iface.name)
            .filter(|l| l.iface.epoch == iface.epoch)
            .is_some_and(|l| {
                l.family(if addr.ip().to_canonical().is_ipv6() {
                    Family::V6
                } else {
                    Family::V4
                })
                .usable(Instant::now(), l.fixture)
            })
    }
    pub fn connected(&self, iface: &Interface) {
        if let Some(link) = self
            .lock()
            .links
            .get_mut(&iface.name)
            .filter(|l| l.iface.epoch == iface.epoch)
        {
            let now = Instant::now();
            link.v4.canary = Some(now);
            link.v6.canary = Some(now);
        }
    }
    pub fn failed(&self, iface: &Interface, dst: &str, error: &io::Error) {
        let now = Instant::now();
        let parsed_ip = dst.parse::<IpAddr>().ok().map(|ip| ip.to_canonical());
        let family = parsed_ip.map(|ip| if ip.is_ipv6() { Family::V6 } else { Family::V4 });
        let physical_hard = error
            .raw_os_error()
            .is_some_and(|e| [libc::ENETDOWN, libc::ENXIO].contains(&e));
        let hard_family_error = error
            .raw_os_error()
            .is_some_and(|e| [libc::ENETUNREACH, libc::EADDRNOTAVAIL].contains(&e))
            || error.kind() == io::ErrorKind::AddrNotAvailable;
        // A DNS transport failure has no destination family attribution and
        // cannot quarantine a separately proven family. Physical removal can.
        // Non-public destinations (RFC1918, ULA, link-local) must never trigger
        // hard WAN family quarantine in production.
        let mut state = self.lock();
        let allow_fixture_target = parsed_ip.is_some_and(|ip| {
            self.config.fixed_interfaces.is_some()
                && (state
                    .links
                    .get(&iface.name)
                    .is_some_and(|l| l.fixture && ip.is_loopback())
                    || match ip {
                        IpAddr::V4(v4) => v4.is_documentation(),
                        IpAddr::V6(v6) => v6.segments()[0] == 0x2001 && v6.segments()[1] == 0xdb8,
                    })
        });
        let family_hard = parsed_ip
            .is_some_and(|ip| public_internet_address(ip) || allow_fixture_target)
            && hard_family_error;
        let hard = physical_hard || family_hard;
        let no_alternative = !state
            .links
            .values()
            .any(|other| other.iface.name != iface.name && other.usable(now));
        let dispatched_round = state.next_round;
        let mut loss = None;
        if let Some(link) = state
            .links
            .get_mut(&iface.name)
            .filter(|l| l.iface.epoch == iface.epoch)
        {
            let was_usable = hard && link.usable(now);
            for f in [Family::V4, Family::V6] {
                if family.is_some_and(|known| known != f) {
                    continue;
                }
                let health = link.family_mut(f);
                if health.phase == Phase::Unavailable {
                    continue;
                }
                if hard {
                    // Late failures from already-admitted sockets are not new
                    // evidence against a recovery round dispatched afterwards.
                    // Re-quarantining here would reset that round, permit
                    // overlapping probes and delay useful work indefinitely.
                    let already_retesting = !health.admitted
                        && health.streak > 0
                        && matches!(health.phase, Phase::Quarantined | Phase::Suspect);
                    if !already_retesting {
                        health.last_round = health.last_round.max(dispatched_round);
                        health.last_probe_error = "interface".into();
                        health.quarantine(now, "hard local bound-path failure");
                        if no_alternative {
                            health.protect_last_path(now);
                        }
                    }
                } else {
                    if health.phase != Phase::Quarantined {
                        let earliest = health
                            .last_checked
                            .map_or(now, |last| last + Duration::from_secs(1));
                        health.next_probe = health.next_probe.min(now.max(earliest));
                    }
                    if !matches!(health.phase, Phase::Quarantined | Phase::Recovering) {
                        health.reason = "destination failure; independent proof requested".into();
                    }
                }
            }
            if was_usable && !link.usable(now) {
                loss = Some(if link.has_quarantined_family() {
                    "quarantined"
                } else {
                    "unavailable"
                });
            }
        }
        drop(state);
        if let (Some(kind), Some(stats)) = (loss, self.telemetry.get()) {
            stats.record_event(kind, Some(&iface.name), "bound_path_failed", None);
        }
    }
    pub fn add_bytes(&self, iface: &Interface, up: u64, down: u64) {
        self.account(iface, up, down, false);
    }
    pub fn add_probe_bytes(&self, iface: &Interface, up: u64, down: u64) {
        self.account(iface, up, down, true);
    }
    fn account(&self, iface: &Interface, up: u64, down: u64, probe: bool) {
        let total = up.saturating_add(down);
        if total == 0 {
            return;
        }
        let now = Instant::now();
        let month = self.cached_month(Duration::from_secs(30));
        let budget_ctx = {
            let mut state = self.lock();
            state.usage.roll(&month);
            // Count bytes from a previous interface epoch in total usage only.
            // They must not affect the current path capacity.
            state.usage.add(&iface.name, total);
            let (prev_up_at, prev_down_at, record_cap) = if let Some(link) = state
                .links
                .get_mut(&iface.name)
                .filter(|l| l.iface.epoch == iface.epoch)
                && !probe
            {
                let prev_up_at = link.up_metrics.capacity_at;
                let prev_down_at = link.down_metrics.capacity_at;
                link.up = link.up.saturating_add(up);
                link.down = link.down.saturating_add(down);
                link.up_metrics.record(up, now);
                link.down_metrics.record(down, now);
                let up_changed = link.up_metrics.capacity_at != prev_up_at;
                let down_changed = link.down_metrics.capacity_at != prev_down_at;
                let cap_info = if !link.fixture && (up_changed || down_changed) {
                    let link_ssid = ssid_from_signature(&link.iface.network);
                    let key = network_capacity_key(&link.iface, link_ssid.as_deref());
                    let new_down = down_changed.then_some(link.down_metrics.bw_mbps);
                    let new_up = up_changed.then_some(link.up_metrics.bw_mbps);
                    if let Some(d) = new_down
                        && link.down_metrics.prior_mbps.is_none_or(|p| d > p)
                    {
                        link.down_metrics.set_prior(d);
                    }
                    if let Some(u) = new_up
                        && link.up_metrics.prior_mbps.is_none_or(|p| u > p)
                    {
                        link.up_metrics.set_prior(u);
                    }
                    Some((key, new_down, new_up))
                } else {
                    None
                };
                (prev_up_at, prev_down_at, cap_info)
            } else {
                (None, None, None)
            };
            let _ = (prev_up_at, prev_down_at);
            if let Some((key, d, u)) = record_cap {
                state
                    .capacity_cache
                    .update_passive(&key, d, u, capacity::now_unix());
            }
            (!probe).then(|| (state.ssid.clone(), state.cellular_policy))
        };
        self.usage_gen.fetch_add(1, Ordering::Release);
        if let Some((ssid, policy)) = budget_ctx
            && let Some(budgets) = self.budgets.get()
        {
            budgets.record_bytes(iface, &ssid, policy, total);
        }
    }
    pub fn record_capacity(&self, iface: &Interface, bytes: u64, elapsed: Duration) {
        if bytes == 0 || elapsed.is_zero() {
            return;
        }
        let now = Instant::now();
        let start = now.checked_sub(elapsed).unwrap_or(now);
        let mut state = self.lock();
        let cap_update = if let Some(link) = state
            .links
            .get_mut(&iface.name)
            .filter(|l| l.iface.epoch == iface.epoch)
        {
            link.completed_start = Some(link.completed_start.map_or(start, |old| old.min(start)));
            link.completed_end = Some(now);
            link.completed_bytes = link.completed_bytes.saturating_add(bytes);
            let common = now.saturating_duration_since(link.completed_start.unwrap());
            // Aggregate bytes across overlapping and staggered jobs over the
            // union interval, rather than adding per-stream rates.
            if common >= Duration::from_millis(500) {
                let mbps = link.completed_bytes as f64 * 8.0 / common.as_secs_f64() / 1e6;
                link.set_capacity(mbps, now);
                link.completed_start = None;
                link.completed_end = None;
                link.completed_bytes = 0;
                if !link.fixture && mbps >= 2.0 {
                    let link_ssid = ssid_from_signature(&link.iface.network);
                    let key = network_capacity_key(&link.iface, link_ssid.as_deref());
                    link.down_metrics.set_prior(mbps);
                    Some((key, mbps))
                } else {
                    None
                }
            } else {
                None
            }
        } else {
            None
        };
        if let Some((key, mbps)) = cap_update {
            state
                .capacity_cache
                .update_authoritative(&key, Some(mbps), None, capacity::now_unix());
        }
    }
    /// A successful bounded range establishes a conservative initial
    /// download estimate when no recent capacity measurement exists. The
    /// minimum interval and discount limit optimism from a short TCP burst;
    /// later normal measurements continue to update the estimate.
    pub(crate) fn record_early_range_sample(
        &self,
        iface: &Interface,
        bytes: u64,
        elapsed: Duration,
    ) {
        if bytes == 0 || elapsed.is_zero() {
            return;
        }
        let now = Instant::now();
        let seconds = elapsed.max(Duration::from_millis(50)).as_secs_f64();
        let estimate = bytes as f64 * 8.0 / seconds / 1e6 * 0.5;
        if let Some(link) = self
            .lock()
            .links
            .get_mut(&iface.name)
            .filter(|link| link.iface.epoch == iface.epoch && link.capacity(now).is_none())
        {
            link.down_metrics.set_capacity(estimate, now);
        }
    }
    pub fn snapshot(&self) -> Vec<LinkStatus> {
        self.snapshot_with_diagnostics().0
    }
    pub(crate) fn snapshot_with_diagnostics(&self) -> (Vec<LinkStatus>, bool) {
        let now = Instant::now();
        let month = self.cached_month(Duration::from_secs(1));
        let mut state = self.lock();
        if state.usage.roll(&month) {
            self.usage_gen.fetch_add(1, Ordering::Release);
        }
        refresh_standby(&mut state, now);
        let total_bytes: u64 = state
            .links
            .values()
            .map(|l| l.up.saturating_add(l.down))
            .fold(0, u64::saturating_add);
        let total_connections: u64 = state.links.values().map(|l| l.connections).sum();
        let explicit_strategy = matches!(state.strategy.as_str(), "latency" | "stability");
        let mut admitted_for_share: Vec<(&str, f64)> = if explicit_strategy {
            let mut list: Vec<_> = state
                .links
                .values()
                .filter(|l| l.usable(now) && !l.standby)
                .map(|l| (l.iface.name.as_str(), weight(l, &state.strategy, now)))
                .collect();
            if list.is_empty()
                || list
                    .iter()
                    .all(|(name, _)| state.links[*name].only_suspect(now))
            {
                let fallback: Vec<_> = state
                    .links
                    .values()
                    .filter(|l| l.usable(now) && !l.only_suspect(now))
                    .map(|l| (l.iface.name.as_str(), weight(l, &state.strategy, now)))
                    .collect();
                if !fallback.is_empty() {
                    list = fallback;
                } else if list.is_empty() {
                    list = state
                        .links
                        .values()
                        .filter(|l| l.usable(now))
                        .map(|l| (l.iface.name.as_str(), weight(l, &state.strategy, now)))
                        .collect();
                }
            }
            if list
                .iter()
                .any(|(name, _)| !state.links[*name].only_suspect(now))
            {
                list.retain(|(name, _)| !state.links[*name].only_suspect(now));
            }
            list
        } else {
            let mut list: Vec<_> = state
                .links
                .values()
                .filter(|l| l.usable(now))
                .map(|l| (l.iface.name.as_str(), weight(l, &state.strategy, now)))
                .collect();
            if list
                .iter()
                .any(|(name, _)| !state.links[*name].only_suspect(now))
            {
                list.retain(|(name, _)| !state.links[*name].only_suspect(now));
            }
            list
        };
        let divisor = if explicit_strategy { 16.0 } else { 32.0 };
        let max_share_weight = admitted_for_share
            .iter()
            .map(|(_, w)| *w)
            .fold(0.0, f64::max);
        for (_, w) in &mut admitted_for_share {
            *w = w.max(max_share_weight / divisor);
        }
        let total_share_weight: f64 = admitted_for_share.iter().map(|(_, w)| *w).sum();
        let shares: BTreeMap<&str, f64> = admitted_for_share
            .into_iter()
            .map(|(name, w)| {
                let pct = if total_share_weight > 0.0 {
                    w / total_share_weight * 100.0
                } else {
                    0.0
                };
                (name, pct)
            })
            .collect();
        let links = state
            .links
            .values()
            .map(|link| {
                let h = link.best_health(now);
                let usable = link.usable(now);
                let eligible = usable && !link.standby;
                let stale = h.admitted && !usable;
                let reason = if stale {
                    "authenticated payload proof expired; awaiting fresh round".into()
                } else if link.standby {
                    "healthy quality standby; available to automatic balancing, bulk and failover"
                        .into()
                } else {
                    h.reason.clone()
                };
                let (idle_rtt_ms, loaded_rtt_ms, bufferbloat_ms, rpm, bufferbloat_grade) =
                    link.bufferbloat_stats(now, h.rtt());
                let eff_down = link
                    .down_metrics
                    .capacity(now)
                    .or_else(|| link.down_metrics.prior_capacity());
                let eff_up = link
                    .up_metrics
                    .capacity(now)
                    .or_else(|| link.up_metrics.prior_capacity());
                LinkStatus {
                    iface: link.iface.clone(),
                    health: if stale {
                        "probing".into()
                    } else {
                        h.phase.label().into()
                    },
                    reason,
                    sample_age_ms: age(h.last_checked, now),
                    proof_age_ms: age(h.last_proof, now),
                    last_round_id: link.v4.last_round.max(link.v6.last_round),
                    next_probe_ms: h.next_probe.saturating_duration_since(now).as_millis() as u64,
                    retry_after_ms: h.until.map_or(0, |until| {
                        until.saturating_duration_since(now).as_millis() as u64
                    }),
                    rtt_ms: h.rtt(),
                    jitter_ms: h.jitter(),
                    loss: h.loss(),
                    score: weight(link, &state.strategy, now),
                    samples: h.samples.len(),
                    bw_mbps: eff_down.unwrap_or(0.0),
                    bandwidth_known: eff_down.is_some(),
                    bandwidth_age_ms: age(link.down_metrics.capacity_at, now),
                    up_bw_mbps: eff_up.unwrap_or(0.0),
                    down_bw_mbps: eff_down.unwrap_or(0.0),
                    up_bandwidth_known: eff_up.is_some(),
                    down_bandwidth_known: eff_down.is_some(),
                    up_mbps: link.up_metrics.current_mbps(now),
                    down_mbps: link.down_metrics.current_mbps(now),
                    quarantined: !usable && link.has_quarantined_family(),
                    standby: link.standby,
                    eligible,
                    automatic_eligible: usable && !link.only_suspect(now),
                    bulk_eligible: usable,
                    active_flows: link.active,
                    used_bytes: state.usage.used.get(&link.iface.name).copied().unwrap_or(0),
                    up_bytes: link.up,
                    down_bytes: link.down,
                    share_pct: shares.get(link.iface.name.as_str()).copied().unwrap_or(0.0),
                    bytes_share_pct: (total_bytes > 0).then_some(
                        (link.up.saturating_add(link.down)) as f64 / total_bytes as f64 * 100.0,
                    ),
                    conn_share_pct: (total_connections > 0)
                        .then_some(link.connections as f64 / total_connections as f64 * 100.0),
                    ipv4_health: family_label(&link.v4, link.fixture, now),
                    ipv6_health: family_label(&link.v6, link.fixture, now),
                    ipv4_proof_age_ms: age(link.v4.last_proof, now),
                    ipv6_proof_age_ms: age(link.v6.last_proof, now),
                    ipv4_probe_error: link.v4.last_probe_error.clone(),
                    ipv6_probe_error: link.v6.last_probe_error.clone(),
                    idle_rtt_ms,
                    loaded_rtt_ms,
                    bufferbloat_ms,
                    rpm,
                    bufferbloat_grade,
                }
            })
            .collect();
        (links, state.iphone_usb_without_address)
    }
}
#[cfg(test)]
async fn first_success<F: std::future::Future<Output = io::Result<f64>>>(
    mut results: FuturesUnordered<F>,
) -> ProbeOutcome {
    let mut errors = BTreeSet::new();
    while let Some(result) = results.next().await {
        match result {
            Ok(latency) => return ProbeOutcome::success(latency),
            Err(error) => {
                errors.insert(probe_class(&error));
            }
        }
    }
    ProbeOutcome::failed(if errors.is_empty() {
        "interface".into()
    } else {
        errors.into_iter().collect::<Vec<_>>().join("+")
    })
}
fn valid_strategy(value: &str) -> bool {
    ["balanced", "bandwidth", "latency", "stability"].contains(&value)
}
fn family_label(h: &FamilyHealth, fixture: bool, now: Instant) -> String {
    if h.admitted && !h.usable(now, fixture) {
        "stale".into()
    } else {
        h.phase.label().into()
    }
}
fn age(value: Option<Instant>, now: Instant) -> i64 {
    value.map_or(-1, |at| {
        now.saturating_duration_since(at)
            .as_millis()
            .min(i64::MAX as u128) as i64
    })
}
fn same_incarnation(a: &Interface, b: &Interface) -> bool {
    let mut a = a.clone();
    a.epoch = 0;
    a == *b
}
fn loopback_interface(iface: &Interface) -> bool {
    let mut ips = iface
        .ipv6
        .iter()
        .filter_map(|s| s.split('%').next()?.parse::<IpAddr>().ok())
        .collect::<Vec<_>>();
    if let Ok(ip) = iface.ipv4.parse::<IpAddr>() {
        ips.push(ip);
    }
    !ips.is_empty() && ips.iter().all(IpAddr::is_loopback)
}
fn ssid_from_signature(signature: &str) -> Option<String> {
    signature
        .split(';')
        .find_map(|part| {
            part.trim()
                .strip_prefix("SSID :")
                .map(|s| s.trim().to_owned())
        })
        .filter(|s| !s.is_empty())
}
fn weight(link: &Link, strategy: &str, now: Instant) -> f64 {
    direction_weight(link, strategy, FlowDirection::Download, now)
}
fn direction_weight(link: &Link, strategy: &str, direction: FlowDirection, now: Instant) -> f64 {
    let h = link.best_health(now);
    let capacity = link.direction_capacity(direction, now).clamp(0.1, 10000.0);
    let latency = h.rtt().max(5.0);
    let current_pressure = link
        .pressure(FlowDirection::Download, now)
        .max(link.pressure(FlowDirection::Upload, now));
    let (_, _, bloat, _, _) = link.bufferbloat_stats(now, latency);
    let interactive_latency = if current_pressure >= 0.35 && bloat >= 80.0 {
        latency + bloat
    } else {
        latency
    };
    let reliability = (1.0 - h.loss()).max(0.05);
    (match strategy {
        "bandwidth" => capacity,
        "latency" => 1000.0 / interactive_latency,
        "stability" => 1000.0 / (interactive_latency + h.jitter() * 2.0 + h.loss() * 1000.0),
        _ => {
            let balanced_latency = interactive_latency
                + h.jitter() * 0.5
                + if current_pressure < 0.35 && bloat >= 40.0 {
                    bloat * 0.35
                } else {
                    0.0
                };
            capacity.powf(0.45) * (50.0 / balanced_latency).powf(0.75)
        }
    }) * reliability
}
fn refresh_standby(state: &mut State, now: Instant) {
    let healthy: Vec<_> = state
        .links
        .values()
        .filter(|l| l.usable(now))
        .map(|l| {
            let h = l.best_health(now);
            (
                l.iface.name.clone(),
                h.rtt(),
                h.jitter(),
                h.rtt().max(5.0) + h.jitter() * 2.0 + h.loss() * 1000.0,
            )
        })
        .collect();
    // A diagnostic LAN is not an Internet fallback. Reconcile immediately
    // when a proven alternate disappears or its proof expires,
    // without waiting for another probe result from the quarantined link.
    // This changes monitoring only: protect_last_path never grants admission.
    for link in state.links.values_mut() {
        if !healthy
            .iter()
            .any(|(name, _, _, _)| *name != link.iface.name)
        {
            link.v4.protect_last_path(now);
            link.v6.protect_last_path(now);
        }
    }
    let best = healthy
        .iter()
        .map(|(_, rtt, _, _)| *rtt)
        .filter(|rtt| *rtt > 0.0)
        .fold(f64::INFINITY, f64::min);
    // Absolute jitter thresholds and recovery hysteresis can otherwise bench
    // every usable link. Choose one current preferred path by measured quality,
    // and admit it immediately even if it was the previous standby. The
    // candidate set already requires authenticated health.
    let preferred = healthy
        .iter()
        .min_by(|a, b| a.3.total_cmp(&b.3).then_with(|| a.1.total_cmp(&b.1)))
        .map(|(name, _, _, _)| name.clone());
    let (preferred_jitter, preferred_saturated, preferred_cap) = preferred
        .as_deref()
        .and_then(|name| state.links.get(name))
        .map(|l| {
            let h = l.best_health(now);
            let sat = l.active > 0 && l.pressure(FlowDirection::Download, now) >= 0.8;
            (h.jitter(), sat, l.capacity(now))
        })
        .unwrap_or((0.0, false, None));
    for link in state.links.values_mut() {
        if healthy.len() < 2
            || !best.is_finite()
            || preferred.as_deref() == Some(link.iface.name.as_str())
            || !healthy
                .iter()
                .any(|(name, _, _, _)| *name == link.iface.name)
        {
            link.standby = false;
            link.comparable_since = None;
            continue;
        }
        let h = link.best_health(now);
        let rtt_limit = if preferred_saturated
            && link
                .capacity(now)
                .zip(preferred_cap)
                .is_some_and(|(cap, pref)| cap >= pref * 0.8)
        {
            (best * 4.0).max(best + 200.0)
        } else {
            (best * 3.0).max(best + 120.0)
        };
        let jitter_cap = if link.iface.cellular { 220.0 } else { 350.0 };
        let jitter_limit = (preferred_jitter * 2.5).clamp(150.0, jitter_cap);
        let comparable = h.rtt() <= rtt_limit && h.jitter() <= jitter_limit;
        if !comparable {
            link.standby = true;
            link.comparable_since = None;
        } else if link.standby {
            let since = link.comparable_since.get_or_insert(now);
            if now.saturating_duration_since(*since) >= Duration::from_secs(5) {
                link.standby = false;
                link.comparable_since = None;
            }
        }
    }
    if state.cellular_policy == CellularPolicy::Standby
        && state
            .links
            .values()
            .any(|l| l.usable(now) && !l.iface.cellular)
    {
        for link in state.links.values_mut() {
            if link.iface.cellular && link.usable(now) {
                link.standby = true;
                link.comparable_since = None;
            }
        }
    }
}
fn public_internet_address(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            !(v4.is_unspecified()
                || v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_documentation()
                || o[0] == 0
                || o[0] >= 240
                || (o[0] == 100 && (64..=127).contains(&o[1]))
                || (o[0] == 198 && (o[1] == 18 || o[1] == 19)))
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            !v6.is_unspecified()
                && !v6.is_loopback()
                && !v6.is_multicast()
                && !v6.is_unique_local()
                && !v6.is_unicast_link_local()
                && !(s[0] == 0x2001 && s[1] == 0xdb8)
                && s[0] & 0xffc0 != 0xfec0
                && v6.to_ipv4_mapped().is_none()
        }
    }
}
const ZERO_BODY: &str = concat!(
    "00000000000000000000000000000000",
    "00000000000000000000000000000000"
);
async fn measure_tcp_rtt(
    iface: &Interface,
    addrs: &[SocketAddr],
    timeout: Duration,
) -> Option<f64> {
    let addr = *addrs.first()?;
    let started = Instant::now();
    let stream = platform::connect_bound(iface, addr, timeout).await.ok()?;
    let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
    drop(stream);
    (elapsed_ms.is_finite() && elapsed_ms > 0.0).then_some(elapsed_ms)
}

static PROOF_TARGETS: &[ProofTarget] = &[
    proof::APPLE,
    proof::GOOGLE,
    ProofTarget {
        name: "cloudflare-data",
        host: "speed.cloudflare.com",
        path: "/__down?bytes=64",
        body: ZERO_BODY,
    },
];

#[cfg(test)]
mod tests {
    use super::*;
    fn iface(name: &str) -> Interface {
        Interface {
            name: name.into(),
            hardware_port: "controlled fixture".into(),
            index: 1,
            ipv4: "127.0.0.1".into(),
            ipv6: vec!["::1".into()],
            gateway: "".into(),
            dns: vec![],
            network: "".into(),
            epoch: 0,
            cellular: false,
        }
    }
    fn fixture(ifs: Vec<Interface>) -> (tempfile::TempDir, Arc<Network>) {
        fixture_with_probe_timeout(ifs, Duration::from_secs(5))
    }
    #[test]
    fn usb_hint_does_not_create_a_link_or_replace_a_working_wifi_epoch() {
        let wifi = iface("wifi");
        let (_dir, n) = fixture(vec![wifi.clone()]);
        let lease = n.acquire_named("wifi", false).unwrap();
        for attached in [true, false] {
            n.apply_discovery(platform::Discovery {
                interfaces: vec![wifi.clone()],
                iphone_usb_without_address: attached,
            });
            let (links, without_address) = n.snapshot_with_diagnostics();
            assert_eq!(without_address, attached);
            assert_eq!(links.len(), 1);
            assert!(links[0].automatic_eligible);
            assert!(n.can_continue_stream(&lease.iface));
        }
    }
    #[test]
    fn last_link_recovery_distinguishes_changed_identity_and_removed_interface() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = NetworkConfig::new(dir.path().into());
        let mut wifi = iface("wifi");
        wifi.ipv4 = "192.0.2.1".into();
        wifi.ipv6.clear();
        config.fixed_interfaces = Some(vec![wifi.clone()]);
        let n = Network::new(config).unwrap();
        let stats = crate::telemetry::Telemetry::new();
        n.attach_telemetry(stats.clone());
        let admit = || {
            let path = n.interfaces().remove(0);
            for round in 1..=3 {
                n.observe(
                    &path,
                    Family::V4,
                    round,
                    ProbeOutcome::success(15.0),
                    Instant::now(),
                );
            }
            assert!(n.can_transfer(&path));
            path
        };
        let original = admit();
        n.refresh(vec![wifi.clone()]);
        wifi.ipv4 = "192.0.2.2".into();
        n.refresh(vec![wifi.clone()]);
        assert!(!n.has_usable_interface());
        n.observe(
            &original,
            Family::V4,
            4,
            ProbeOutcome::success(15.0),
            Instant::now(),
        );
        n.refresh(vec![wifi]);
        admit();
        n.refresh(vec![]);
        n.refresh(vec![]);
        let events = stats.timeline();
        assert_eq!(
            events
                .iter()
                .map(|e| (e.kind.as_str(), e.detail.as_str()))
                .collect::<Vec<_>>(),
            [
                ("admitted", "authenticated_proof_admitted"),
                ("revalidating", "network_changed"),
                ("admitted", "authenticated_proof_admitted"),
                ("unavailable", "interface_removed"),
            ]
        );
        assert!(events.iter().all(|e| e.iface.as_deref() == Some("wifi")));
    }
    #[test]
    fn last_link_recovery_reports_bound_path_loss_once_after_both_families_fail() {
        let (_dir, n) = fixture(vec![iface("wifi")]);
        let stats = crate::telemetry::Telemetry::new();
        n.attach_telemetry(stats.clone());
        let path = n.interfaces().remove(0);
        let failure = io::Error::from_raw_os_error(libc::EADDRNOTAVAIL);
        n.failed(&path, "192.0.2.1", &failure);
        assert!(stats.timeline().is_empty());
        for _ in 0..2 {
            n.failed(&path, "2001:db8::1", &failure);
        }
        assert!(!n.has_usable_interface());
        let events = stats.timeline();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].kind, "unavailable");
        assert_eq!(events[0].detail, "bound_path_failed");
    }
    #[test]
    fn last_link_recovery_reports_loss_without_false_quarantine() {
        let mut wifi = iface("wifi");
        wifi.ipv6.clear();
        let (_dir, n) = fixture(vec![wifi]);
        let stats = crate::telemetry::Telemetry::new();
        n.attach_telemetry(stats.clone());
        let wifi = n.interfaces().remove(0);
        let now = Instant::now();
        n.observe(&wifi, Family::V4, 1, ProbeOutcome::failed("timeout"), now);
        assert!(n.can_transfer(&wifi));
        assert!(stats.timeline().is_empty());
        for round in 2..=5 {
            n.observe(
                &wifi,
                Family::V4,
                round,
                ProbeOutcome::failed("timeout"),
                now,
            );
        }
        assert!(!n.can_transfer(&wifi));
        assert!(!n.snapshot()[0].quarantined);
        for round in 6..=8 {
            n.observe(&wifi, Family::V4, round, ProbeOutcome::success(15.0), now);
        }
        let events = stats.timeline();
        assert_eq!(
            events.iter().map(|e| e.kind.as_str()).collect::<Vec<_>>(),
            ["unavailable", "admitted"]
        );
        assert_eq!(events[0].iface.as_deref(), Some("wifi"));
        assert_eq!(events[0].detail, "proof_rounds_failed");
        assert!(n.snapshot()[0].automatic_eligible);
    }
    #[test]
    fn probe_diagnostic_clears_only_on_new_positive_round_for_current_epoch() {
        let (_dir, n) = fixture(vec![iface("one")]);
        let one = n.interfaces().remove(0);
        let now = Instant::now();
        n.observe(
            &one,
            Family::V4,
            100,
            ProbeOutcome::failed("interface"),
            now,
        );
        assert_eq!(n.snapshot()[0].ipv4_probe_error, "interface");
        for round in [99, 100] {
            n.observe(&one, Family::V4, round, ProbeOutcome::success(1.0), now);
            assert_eq!(n.snapshot()[0].ipv4_probe_error, "interface");
        }
        let mut obsolete = one.clone();
        obsolete.epoch += 1;
        n.observe(&obsolete, Family::V4, 101, ProbeOutcome::success(1.0), now);
        assert_eq!(n.snapshot()[0].ipv4_probe_error, "interface");
        n.observe(
            &one,
            Family::V4,
            101,
            ProbeOutcome {
                successes: 1,
                total: 0,
                latency: 1.0,
                error: String::new(),
            },
            now,
        );
        assert_eq!(n.snapshot()[0].ipv4_probe_error, "interface");
        n.observe(&one, Family::V6, 101, ProbeOutcome::failed("tls"), now);
        n.observe(&one, Family::V4, 101, ProbeOutcome::success(1.0), now);
        assert_eq!(n.snapshot()[0].ipv4_probe_error, "");
        assert_eq!(n.snapshot()[0].ipv6_probe_error, "tls");
        n.observe(&one, Family::V4, 100, ProbeOutcome::failed("timeout"), now);
        assert_eq!(n.snapshot()[0].ipv4_probe_error, "");
        n.observe(&one, Family::V4, 102, ProbeOutcome::failed("timeout"), now);
        assert_eq!(n.snapshot()[0].ipv4_probe_error, "timeout");
    }
    fn fixture_with_probe_timeout(
        ifs: Vec<Interface>,
        probe_timeout: Duration,
    ) -> (tempfile::TempDir, Arc<Network>) {
        let dir = tempfile::tempdir().unwrap();
        let mut config = NetworkConfig::new(dir.path().into());
        config.allow_loopback_tests = true;
        config.fixed_interfaces = Some(ifs);
        config.probe_timeout = probe_timeout;
        let network = Network::new(config).unwrap();
        (dir, network)
    }
    struct TlsFixture {
        url: String,
        cert: reqwest::Certificate,
        task: tokio::task::JoinHandle<()>,
        accepted: Arc<AtomicU64>,
    }
    impl Drop for TlsFixture {
        fn drop(&mut self) {
            self.task.abort();
        }
    }
    impl TlsFixture {
        async fn new() -> Self {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            use tokio_rustls::{
                TlsAcceptor,
                rustls::{
                    self,
                    pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer},
                },
            };
            let rcgen::CertifiedKey { cert, signing_key } =
                rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
            let trusted = reqwest::Certificate::from_der(cert.der()).unwrap();
            let config = rustls::ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(
                    vec![cert.der().clone()],
                    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(signing_key.serialize_der())),
                )
                .unwrap();
            let acceptor = TlsAcceptor::from(Arc::new(config));
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let accepted = Arc::new(AtomicU64::new(0));
            let counter = accepted.clone();
            let task = tokio::spawn(async move {
                let mut clients = tokio::task::JoinSet::new();
                loop {
                    tokio::select! {
                        result = listener.accept() => { let Ok((stream,_)) = result else {break}; counter.fetch_add(1,Ordering::SeqCst); let acceptor = acceptor.clone(); clients.spawn(async move {
                            let Ok(mut stream) = acceptor.accept(stream).await else {return};
                            loop { let mut request = vec![0; 8192]; let Ok(n) = stream.read(&mut request).await else {return}; if n==0 {return;} let path = String::from_utf8_lossy(&request[..n]); let keep=path.starts_with("GET /keep ");
                            let response = if path.starts_with("GET /blackhole ") { tokio::time::sleep(Duration::from_secs(10)).await; return; }
                            else if path.starts_with("GET /redirect ") { "HTTP/1.1 302 Found\r\nLocation: https://localhost/ok\r\nContent-Length: 0\r\nConnection: close\r\n\r\n" }
                            else if path.starts_with("GET /partial ") { "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\npr" }
                            else if path.starts_with("GET /wrong ") { "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nwrong" }
                            else if path.starts_with("GET /oversized ") { "HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nproofx" }
                            else if path.starts_with("GET /budget ") { let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\n").await; tokio::time::sleep(Duration::from_millis(90)).await; "proof" }
                            else if path.starts_with("GET /slow ") { let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\n").await; tokio::time::sleep(Duration::from_millis(2100)).await; "proof" }
                            else if keep { "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: keep-alive\r\n\r\nproof" }
                            else { "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nproof" };
                            if stream.write_all(response.as_bytes()).await.is_err() {return;}
                            if !keep {let _=stream.shutdown().await; return;} }
                        }); },
                        Some(_) = clients.join_next(), if !clients.is_empty() => {}
                    }
                }
            });
            Self {
                url: format!("https://localhost:{port}"),
                cert: trusted,
                task,
                accepted,
            }
        }
        fn client(&self, trusted: bool, deadline: Duration) -> reqwest::Client {
            let mut builder = reqwest::Client::builder()
                .no_proxy()
                // A private fixture CA is the complete trust boundary here.
                // Native Keychain enumeration is unrelated to these TLS proofs.
                .tls_built_in_root_certs(false)
                .resolve(
                    "localhost",
                    SocketAddr::new("127.0.0.1".parse().unwrap(), 0),
                )
                .redirect(reqwest::redirect::Policy::none())
                .timeout(deadline)
                .http1_only()
                .pool_max_idle_per_host(0);
            #[cfg(target_os = "macos")]
            {
                builder = builder.interface("lo0");
            }
            #[cfg(target_os = "linux")]
            {
                builder = builder.interface("lo");
            }
            if trusted {
                builder = builder.add_root_certificate(self.cert.clone());
            }
            builder.build().unwrap()
        }
    }
    #[tokio::test]
    async fn pending_local_preparation_times_out_and_drops_its_waiter() {
        use std::sync::atomic::AtomicBool;
        struct Dropped<'a>(&'a AtomicBool);
        impl Drop for Dropped<'_> {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }
        let (_dir, n) = fixture(vec![iface("one")]);
        let one = n.interfaces().remove(0);
        let started = AtomicBool::new(false);
        let dropped = AtomicBool::new(false);
        let preparation_timeout = Duration::from_millis(30);
        let before = Instant::now();
        let error = tokio::time::timeout(
            Duration::from_secs(1),
            n.prepared_payload_with_preparation_timeout(
                &one,
                "https://unused.invalid/",
                "proof",
                Duration::ZERO,
                async {
                    started.store(true, Ordering::SeqCst);
                    let _guard = Dropped(&dropped);
                    std::future::pending::<io::Result<reqwest::Client>>().await
                },
                preparation_timeout,
            ),
        )
        .await
        .expect("pending local preparation must have its own bounded wait")
        .unwrap_err();
        assert!(started.load(Ordering::SeqCst));
        assert!(dropped.load(Ordering::SeqCst));
        assert!(before.elapsed() >= preparation_timeout);
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert_eq!(probe_class(&error), "preparation");
        assert_eq!(n.snapshot()[0].used_bytes, 0);
    }
    #[tokio::test]
    async fn local_client_preparation_is_excluded_from_network_deadline_and_rtt() {
        let deadline = Duration::from_millis(150);
        let (_dir, n) = fixture_with_probe_timeout(vec![iface("one")], deadline);
        let one = n.interfaces().remove(0);
        let server = TlsFixture::new().await;
        let client = server.client(true, Duration::from_secs(2));
        let start = Instant::now();
        let rtt = n
            .prepared_payload(
                &one,
                &format!("{}/ok", server.url),
                "proof",
                Duration::from_millis(20),
                async {
                    tokio::time::sleep(Duration::from_millis(250)).await;
                    Ok(client)
                },
            )
            .await
            .unwrap();
        assert!(start.elapsed() >= Duration::from_millis(250));
        assert!(rtt >= 20.0, "DNS elapsed missing from RTT {rtt}");
        assert!(rtt < deadline.as_secs_f64() * 1000.0, "RTT {rtt}");
        assert_eq!(server.accepted.load(Ordering::SeqCst), 1);
        assert_eq!(n.snapshot()[0].used_bytes, 5);
    }
    #[tokio::test]
    async fn prepared_payload_keeps_dns_in_the_remaining_full_payload_budget() {
        let deadline = Duration::from_millis(150);
        let (_dir, n) = fixture_with_probe_timeout(vec![iface("one")], deadline);
        let one = n.interfaces().remove(0);
        let server = TlsFixture::new().await;
        let client = server.client(true, Duration::from_secs(2));
        let url = format!("{}/budget", server.url);
        let rtt = n
            .prepared_payload(&one, &url, "proof", Duration::ZERO, async {
                Ok(client.clone())
            })
            .await
            .unwrap();
        assert!((90.0..150.0).contains(&rtt), "RTT {rtt}");
        // The same authenticated body fits 150 ms, but cannot fit the 50 ms
        // remaining after 100 ms of scoped DNS. Local setup still costs 250 ms.
        let error = n
            .prepared_payload(&one, &url, "proof", Duration::from_millis(100), async {
                tokio::time::sleep(Duration::from_millis(250)).await;
                Ok(client.clone())
            })
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert_eq!(probe_class(&error), "timeout");
        let prepared_at = Mutex::new(None);
        let error = n
            .prepared_payload(
                &one,
                &format!("{}/blackhole", server.url),
                "proof",
                Duration::ZERO,
                async {
                    tokio::time::sleep(Duration::from_millis(250)).await;
                    *prepared_at.lock().unwrap() = Some(Instant::now());
                    Ok(client)
                },
            )
            .await
            .unwrap_err();
        let network_elapsed = prepared_at.lock().unwrap().unwrap().elapsed();
        assert_eq!(probe_class(&error), "timeout");
        assert!(network_elapsed >= deadline);
        // Room for loaded-host scheduling, while detecting accidental use of
        // the client's two-second deadline instead of the 150 ms probe budget.
        assert!(network_elapsed < Duration::from_secs(1));
    }
    #[tokio::test]
    async fn exhausted_dns_budget_does_not_prepare_or_fetch_a_client() {
        let deadline = Duration::from_millis(150);
        let (_dir, n) = fixture_with_probe_timeout(vec![iface("one")], deadline);
        let one = n.interfaces().remove(0);
        let prepared = std::sync::atomic::AtomicBool::new(false);
        for dns_elapsed in [deadline, deadline + Duration::from_millis(1)] {
            let error = n
                .prepared_payload(
                    &one,
                    "https://unused.invalid/",
                    "proof",
                    dns_elapsed,
                    async {
                        prepared.store(true, Ordering::SeqCst);
                        Err(probe_failure("tls"))
                    },
                )
                .await
                .unwrap_err();
            assert_eq!(probe_class(&error), "timeout");
        }
        assert!(!prepared.load(Ordering::SeqCst));
    }
    #[tokio::test]
    async fn cached_tls_configuration_still_uses_a_fresh_connection_for_each_payload() {
        let (_dir, n) = fixture(vec![iface("one")]);
        let one = n.interfaces().remove(0);
        let server = TlsFixture::new().await;
        let mut bound = one.clone();
        #[cfg(target_os = "macos")]
        {
            bound.name = "lo0".into();
        }
        #[cfg(target_os = "linux")]
        {
            bound.name = "lo".into();
        }
        let addr = SocketAddr::new(
            "127.0.0.1".parse().unwrap(),
            url::Url::parse(&server.url).unwrap().port().unwrap(),
        );
        let client = platform::build_http_client(
            n.proof_client_builder(&bound, "localhost", &[addr], Some(addr.ip()))
                .tls_built_in_root_certs(false)
                .add_root_certificate(server.cert.clone()),
        )
        .await
        .unwrap();
        for expected in 1..=2 {
            n.fetch_payload(
                &one,
                client.clone(),
                &format!("{}/keep", server.url),
                "proof",
            )
            .await
            .unwrap();
            assert_eq!(server.accepted.load(Ordering::SeqCst), expected);
        }
        for host in 0..40 {
            n.remember_proof_client(
                &one,
                (
                    one.name.clone(),
                    one.epoch,
                    false,
                    format!("host{host}.fixture"),
                    vec![addr],
                ),
                client.clone(),
            );
        }
        assert_eq!(n.proof_clients.lock().unwrap().len(), 32);
        let key = (
            one.name.clone(),
            one.epoch,
            false,
            "replaced.fixture".into(),
            vec![addr],
        );
        n.remember_proof_client(&one, key.clone(), client.clone());
        let mut changed_key = key.clone();
        changed_key.4[0].set_port(if addr.port() == 65535 {
            65534
        } else {
            addr.port() + 1
        });
        n.remember_proof_client(&one, changed_key, client.clone());
        assert!(!n.proof_clients.lock().unwrap().contains_key(&key));
        {
            let mut cache = n.proof_clients.lock().unwrap();
            for entry in cache.values_mut() {
                entry.created = Instant::now() - Duration::from_secs(301);
            }
        }
        n.refresh(n.interfaces());
        assert!(n.proof_clients.lock().unwrap().is_empty());
        n.remember_proof_client(&one, key, client);
        let mut changed = one.clone();
        changed.dns.push("127.0.0.53".into());
        n.refresh(vec![changed]);
        assert!(n.proof_clients.lock().unwrap().is_empty());
        let evict_key = (
            one.name.clone(),
            n.interfaces()[0].epoch,
            false,
            "evict.fixture".into(),
            vec![addr],
        );
        let c2 = n
            .proof_client(
                &n.interfaces()[0],
                Family::V4,
                "evict.fixture",
                vec![addr],
                Some(addr.ip()),
            )
            .await
            .unwrap();
        assert!(n.proof_clients.lock().unwrap().contains_key(&evict_key));
        drop(c2);
        n.evict_proof_client(&n.interfaces()[0], Family::V4, "evict.fixture");
        assert!(!n.proof_clients.lock().unwrap().contains_key(&evict_key));
    }
    #[tokio::test]
    async fn authenticated_complete_payload_accepts_between_two_and_five_seconds() {
        let (_dir, n) = fixture(vec![iface("one")]);
        let one = n.interfaces().remove(0);
        let server = TlsFixture::new().await;
        let client = server.client(true, Duration::from_secs(5));
        let start = Instant::now();
        n.fetch_payload(&one, client, &format!("{}/slow", server.url), "proof")
            .await
            .unwrap();
        assert!(start.elapsed() >= Duration::from_secs(2));
        assert!(start.elapsed() < Duration::from_secs(5));
        assert_eq!(n.snapshot()[0].down_bytes, 0);
        assert_eq!(n.snapshot()[0].used_bytes, 5);
    }
    #[tokio::test]
    async fn tls_proof_rejects_untrusted_redirect_partial_wrong_and_blackhole() {
        let (_dir, n) = fixture(vec![iface("one")]);
        let one = n.interfaces().remove(0);
        let server = TlsFixture::new().await;
        for path in ["wrong", "partial", "redirect", "oversized", "blackhole"] {
            let client = server.client(true, Duration::from_millis(350));
            let start = Instant::now();
            let error = n
                .fetch_payload(&one, client, &format!("{}/{path}", server.url), "proof")
                .await
                .unwrap_err();
            assert_eq!(
                probe_class(&error),
                if path == "blackhole" {
                    "timeout"
                } else {
                    "payload"
                },
                "{path}"
            );
            assert!(start.elapsed() < Duration::from_secs(2));
        }
        let error = n
            .fetch_payload(
                &one,
                server.client(false, Duration::from_secs(1)),
                &format!("{}/ok", server.url),
                "proof",
            )
            .await
            .unwrap_err();
        assert_eq!(probe_class(&error), "tls");
    }
    #[tokio::test]
    async fn one_authenticated_provider_admits_without_waiting_for_blackholed_peer() {
        let (_dir, n) = fixture(vec![iface("one")]);
        let one = n.interfaces().remove(0);
        let server = TlsFixture::new().await;
        let results = FuturesUnordered::new();
        for path in ["blackhole", "ok"] {
            let network = n.clone();
            let iface = one.clone();
            let url = format!("{}/{path}", server.url);
            let client = server.client(true, Duration::from_secs(5));
            results.push(async move {
                let start = Instant::now();
                network.fetch_payload(&iface, client, &url, "proof").await?;
                Ok(start.elapsed().as_secs_f64() * 1000.0)
            });
        }
        let start = Instant::now();
        let outcome = first_success(results).await;
        let (ok, total, latency) = (outcome.successes, outcome.total, outcome.latency);
        assert_eq!((ok, total), (1, 1));
        assert!(start.elapsed() < Duration::from_secs(1));
        let mut h = FamilyHealth::new(true, false, Instant::now());
        for round in 1..=3 {
            h.observe(round, ok, total, latency, Instant::now());
        }
        assert!(h.usable(Instant::now(), false));
        assert_eq!(h.bad, 0);
        assert_eq!(h.samples.len(), 3);
    }
    #[tokio::test]
    async fn network_change_wakes_recovery_and_successes_dispatch_without_waiting() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let (_dir, n) = fixture(vec![iface("affected"), iface("alternate")]);
        let held = n
            .acquire_for("balanced", FlowDirection::Unknown, &["alternate".into()])
            .unwrap();
        let affected = held.iface.clone();
        {
            let mut state = n.lock();
            let link = state.links.get_mut("affected").unwrap();
            link.fixture = false;
            link.v4.quarantine(Instant::now(), "controlled failure");
            link.v4.next_probe = Instant::now() + Duration::from_secs(30);
            link.v6.phase = Phase::Unavailable;
            link.v6.admitted = false;
        }
        assert!(!n.can_transfer(&affected));
        assert!(n.can_continue_stream(&affected));
        let calls = Arc::new(AtomicUsize::new(0));
        let active = Arc::new(AtomicUsize::new(0));
        let maximum = Arc::new(AtomicUsize::new(0));
        let server = TlsFixture::new().await;
        let client = server.client(true, Duration::from_secs(2));
        let url = format!("{}/ok", server.url);
        let cancel = CancellationToken::new();
        let changed = Arc::new(tokio::sync::Notify::new());
        let interfaces = n.interfaces();
        let task = {
            let calls = calls.clone();
            let active = active.clone();
            let maximum = maximum.clone();
            tokio::spawn(n.clone().run_inner(
                cancel.clone(),
                changed.clone(),
                move || {
                    let interfaces = interfaces.clone();
                    async move { Ok(interfaces.into()) }
                },
                move |network, iface, family| {
                    assert_eq!(iface.name, "affected");
                    assert_eq!(family, Family::V4);
                    let calls = calls.clone();
                    let active = active.clone();
                    let maximum = maximum.clone();
                    let client = client.clone();
                    let url = url.clone();
                    async move {
                        calls.fetch_add(1, Ordering::SeqCst);
                        let count = active.fetch_add(1, Ordering::SeqCst) + 1;
                        maximum.fetch_max(count, Ordering::SeqCst);
                        tokio::time::sleep(Duration::from_millis(20)).await;
                        let result = network.fetch_payload(&iface, client, &url, "proof").await;
                        active.fetch_sub(1, Ordering::SeqCst);
                        match result {
                            Ok(()) => ProbeOutcome::success(10.0),
                            Err(error) => ProbeOutcome::failed(probe_class(&error)),
                        }
                    }
                },
                // The initial tick fires immediately. The next periodic tick
                // is far away, so completed proofs must wake their successor.
                Duration::from_secs(60),
            ))
        };
        // Exercise the same entry point used by the authenticated API/UI.
        assert!(n.request_recheck());
        for _ in 0..20 {
            assert!(!n.request_recheck(), "coalesce repeated clicks");
        }
        assert!(!n.can_transfer(&affected), "a click is not Internet proof");
        assert!(
            n.can_continue_stream(&affected),
            "recheck preserves existing streams"
        );
        tokio::time::timeout(Duration::from_millis(2500), async {
            loop {
                if n.can_transfer(&affected) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("fresh recovery rounds were delayed");
        assert!(calls.load(Ordering::SeqCst) >= 3);
        assert_eq!(maximum.load(Ordering::SeqCst), 1);
        assert!(
            server.accepted.load(Ordering::SeqCst) >= 3,
            "each proof needs a fresh TLS connection"
        );
        assert!(n.can_continue_stream(&affected));
        assert!(
            n.snapshot()
                .iter()
                .find(|s| s.iface.name == "affected")
                .unwrap()
                .automatic_eligible
        );
        cancel.cancel();
        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .unwrap()
            .unwrap();
    }
    #[tokio::test]
    async fn network_change_during_failed_probe_triggers_serial_immediate_retry() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        struct Active(Arc<AtomicUsize>);
        impl Drop for Active {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::SeqCst);
            }
        }
        let (_dir, n) = fixture(vec![iface("affected"), iface("alternate")]);
        let affected = n
            .interfaces()
            .into_iter()
            .find(|i| i.name == "affected")
            .unwrap();
        {
            let mut state = n.lock();
            let link = state.links.get_mut("affected").unwrap();
            link.fixture = false;
            link.v4.quarantine(Instant::now(), "controlled failure");
            link.v6.phase = Phase::Unavailable;
            link.v6.admitted = false;
        }
        let server = TlsFixture::new().await;
        let client = server.client(true, Duration::from_secs(2));
        let url = format!("{}/ok", server.url);
        let calls = Arc::new(AtomicUsize::new(0));
        let active = Arc::new(AtomicUsize::new(0));
        let maximum = Arc::new(AtomicUsize::new(0));
        let started = Arc::new(tokio::sync::Notify::new());
        let finish_first = Arc::new(tokio::sync::Notify::new());
        let cancel = CancellationToken::new();
        let task = {
            let calls = calls.clone();
            let active = active.clone();
            let maximum = maximum.clone();
            let started = started.clone();
            let finish_first = finish_first.clone();
            tokio::spawn(n.clone().run_inner(
                cancel.clone(),
                Arc::new(tokio::sync::Notify::new()),
                std::future::pending::<io::Result<platform::Discovery>>,
                move |network, iface, _| {
                    let call = calls.fetch_add(1, Ordering::SeqCst);
                    let active = active.clone();
                    let maximum = maximum.clone();
                    let started = started.clone();
                    let finish_first = finish_first.clone();
                    let client = client.clone();
                    let url = url.clone();
                    async move {
                        let count = active.fetch_add(1, Ordering::SeqCst) + 1;
                        maximum.fetch_max(count, Ordering::SeqCst);
                        let _active = Active(active);
                        if call == 0 {
                            started.notify_one();
                            finish_first.notified().await;
                            ProbeOutcome::failed("timeout")
                        } else {
                            match network.fetch_payload(&iface, client, &url, "proof").await {
                                Ok(()) => ProbeOutcome::success(10.0),
                                Err(error) => ProbeOutcome::failed(probe_class(&error)),
                            }
                        }
                    }
                },
                Duration::from_secs(60),
            ))
        };
        tokio::time::timeout(Duration::from_secs(1), started.notified())
            .await
            .unwrap();
        n.wake_unadmitted_after_network_change(Instant::now());
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "the in-flight round must not be duplicated"
        );
        finish_first.notify_one();
        tokio::time::timeout(Duration::from_millis(2500), async {
            while !n.can_transfer(&affected) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the changed network must be rechecked immediately after the failure");
        assert_eq!(calls.load(Ordering::SeqCst), 4);
        assert_eq!(maximum.load(Ordering::SeqCst), 1);
        assert!(server.accepted.load(Ordering::SeqCst) >= 3);
        cancel.cancel();
        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .unwrap()
            .unwrap();
    }
    #[tokio::test]
    async fn changed_network_cancels_a_stuck_recovery_probe_without_interrupting_existing_work() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        struct Active(Arc<AtomicUsize>);
        impl Drop for Active {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::SeqCst);
            }
        }
        let (_dir, n) = fixture(vec![iface("affected"), iface("alternate")]);
        let held = n
            .acquire_for("balanced", FlowDirection::Download, &["alternate".into()])
            .unwrap();
        let affected = held.iface.clone();
        {
            let mut state = n.lock();
            let link = state.links.get_mut("affected").unwrap();
            link.fixture = false;
            link.v4.quarantine(Instant::now(), "controlled failure");
            link.v6.phase = Phase::Unavailable;
            link.v6.admitted = false;
        }
        assert!(!n.can_transfer(&affected));
        assert!(n.can_continue_stream(&affected));
        let server = TlsFixture::new().await;
        let client = server.client(true, Duration::from_secs(2));
        let url = format!("{}/ok", server.url);
        let calls = Arc::new(AtomicUsize::new(0));
        let active = Arc::new(AtomicUsize::new(0));
        let maximum = Arc::new(AtomicUsize::new(0));
        let started = Arc::new(tokio::sync::Notify::new());
        let changed = Arc::new(tokio::sync::Notify::new());
        let cancel = CancellationToken::new();
        let interfaces = n.interfaces();
        let task = {
            let calls = calls.clone();
            let active = active.clone();
            let maximum = maximum.clone();
            let started = started.clone();
            tokio::spawn(n.clone().run_inner(
                cancel.clone(),
                changed.clone(),
                move || {
                    let interfaces = interfaces.clone();
                    async move { Ok(interfaces.into()) }
                },
                move |network, iface, family| {
                    assert_eq!(iface.name, "affected");
                    assert_eq!(family, Family::V4);
                    let call = calls.fetch_add(1, Ordering::SeqCst);
                    let active = active.clone();
                    let maximum = maximum.clone();
                    let started = started.clone();
                    let client = client.clone();
                    let url = url.clone();
                    async move {
                        let count = active.fetch_add(1, Ordering::SeqCst) + 1;
                        maximum.fetch_max(count, Ordering::SeqCst);
                        let _active = Active(active);
                        if call == 0 {
                            started.notify_one();
                            std::future::pending::<ProbeOutcome>().await
                        } else {
                            match network.fetch_payload(&iface, client, &url, "proof").await {
                                Ok(()) => ProbeOutcome::success(10.0),
                                Err(error) => ProbeOutcome::failed(probe_class(&error)),
                            }
                        }
                    }
                },
                Duration::from_secs(60),
            ))
        };
        tokio::time::timeout(Duration::from_secs(1), started.notified())
            .await
            .unwrap();
        let began = Instant::now();
        changed.notify_one();
        tokio::time::timeout(Duration::from_millis(1500), async {
            while !n.can_transfer(&affected) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("a pre-change stuck proof delayed recovery");
        println!(
            "controlled_event_recovery_ms={:.3}",
            began.elapsed().as_secs_f64() * 1000.0
        );
        assert_eq!(calls.load(Ordering::SeqCst), 4);
        assert_eq!(
            maximum.load(Ordering::SeqCst),
            1,
            "successive probe rounds must not overlap"
        );
        assert!(server.accepted.load(Ordering::SeqCst) >= 3);
        assert!(n.can_continue_stream(&held.iface));
        cancel.cancel();
        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .unwrap()
            .unwrap();
    }
    #[tokio::test]
    async fn repeated_route_events_do_not_starve_a_recovering_path() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        struct Active(Arc<AtomicUsize>);
        impl Drop for Active {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::SeqCst);
            }
        }
        let (_dir, n) = fixture(vec![iface("affected"), iface("alternate")]);
        let affected = n
            .interfaces()
            .into_iter()
            .find(|i| i.name == "affected")
            .unwrap();
        {
            let mut state = n.lock();
            let link = state.links.get_mut("affected").unwrap();
            link.fixture = false;
            link.v4.quarantine(Instant::now(), "controlled failure");
            link.v6.phase = Phase::Unavailable;
            link.v6.admitted = false;
        }
        let calls = Arc::new(AtomicUsize::new(0));
        let active = Arc::new(AtomicUsize::new(0));
        let maximum = Arc::new(AtomicUsize::new(0));
        let started = Arc::new(tokio::sync::Notify::new());
        let changed = Arc::new(tokio::sync::Notify::new());
        let cancel = CancellationToken::new();
        let interfaces = n.interfaces();
        let task = {
            let calls = calls.clone();
            let active = active.clone();
            let maximum = maximum.clone();
            let started = started.clone();
            tokio::spawn(n.clone().run_inner(
                cancel.clone(),
                changed.clone(),
                move || {
                    let interfaces = interfaces.clone();
                    async move { Ok(interfaces.into()) }
                },
                move |_, _, _| {
                    let call = calls.fetch_add(1, Ordering::SeqCst);
                    let active = active.clone();
                    let maximum = maximum.clone();
                    let started = started.clone();
                    async move {
                        let count = active.fetch_add(1, Ordering::SeqCst) + 1;
                        maximum.fetch_max(count, Ordering::SeqCst);
                        let _active = Active(active);
                        if call == 0 {
                            started.notify_one();
                            std::future::pending::<ProbeOutcome>().await
                        } else {
                            tokio::time::sleep(Duration::from_millis(400)).await;
                            ProbeOutcome::success(10.0)
                        }
                    }
                },
                Duration::from_secs(60),
            ))
        };
        tokio::time::timeout(Duration::from_secs(1), started.notified())
            .await
            .unwrap();
        changed.notify_one();
        let events = tokio::spawn(async move {
            for _ in 0..15 {
                tokio::time::sleep(Duration::from_millis(100)).await;
                changed.notify_one();
            }
        });
        tokio::time::timeout(Duration::from_secs(5), async {
            while !n.can_transfer(&affected) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("route-event bursts starved healthy independent proofs");
        assert!(calls.load(Ordering::SeqCst) >= 4);
        assert_eq!(maximum.load(Ordering::SeqCst), 1);
        events.await.unwrap();
        cancel.cancel();
        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .unwrap()
            .unwrap();
    }
    #[tokio::test]
    async fn hard_failure_cancels_old_probe_before_starting_recovery() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        struct Active(Arc<AtomicUsize>);
        impl Drop for Active {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::SeqCst);
            }
        }
        let (_dir, n) = fixture(vec![iface("affected"), iface("alternate")]);
        let affected = n
            .interfaces()
            .into_iter()
            .find(|i| i.name == "affected")
            .unwrap();
        {
            let mut state = n.lock();
            let link = state.links.get_mut("affected").unwrap();
            link.fixture = false;
            link.v4.next_probe = Instant::now();
            link.v6.phase = Phase::Unavailable;
            link.v6.admitted = false;
        }
        let calls = Arc::new(AtomicUsize::new(0));
        let active = Arc::new(AtomicUsize::new(0));
        let maximum = Arc::new(AtomicUsize::new(0));
        let started = Arc::new(tokio::sync::Notify::new());
        let cancel = CancellationToken::new();
        let task = {
            let calls = calls.clone();
            let active = active.clone();
            let maximum = maximum.clone();
            let started = started.clone();
            tokio::spawn(n.clone().run_inner(
                cancel.clone(),
                Arc::new(tokio::sync::Notify::new()),
                std::future::pending::<io::Result<platform::Discovery>>,
                move |_, _, _| {
                    let call = calls.fetch_add(1, Ordering::SeqCst);
                    let active = active.clone();
                    let maximum = maximum.clone();
                    let started = started.clone();
                    async move {
                        let count = active.fetch_add(1, Ordering::SeqCst) + 1;
                        maximum.fetch_max(count, Ordering::SeqCst);
                        let _active = Active(active);
                        if call == 0 {
                            started.notify_one();
                            std::future::pending::<ProbeOutcome>().await
                        } else {
                            tokio::time::sleep(Duration::from_millis(20)).await;
                            ProbeOutcome::success(10.0)
                        }
                    }
                },
                Duration::from_secs(60),
            ))
        };
        tokio::time::timeout(Duration::from_secs(1), started.notified())
            .await
            .unwrap();
        n.failed(
            &affected,
            "127.0.0.1",
            &io::Error::from_raw_os_error(libc::ENETDOWN),
        );
        assert!(!n.can_transfer(&affected));
        tokio::time::timeout(Duration::from_millis(2500), async {
            while !n.can_transfer(&affected) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("cancelling an obsolete proof must not stall recovery");
        assert_eq!(calls.load(Ordering::SeqCst), 4);
        assert_eq!(
            maximum.load(Ordering::SeqCst),
            1,
            "old and new probes must not overlap"
        );
        cancel.cancel();
        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .unwrap()
            .unwrap();
    }
    #[test]
    fn unknown_capacity_is_explored_without_claiming_zero_bandwidth_is_dead() {
        let (_dir, n) = fixture(vec![iface("known"), iface("unknown")]);
        {
            n.lock()
                .links
                .get_mut("known")
                .unwrap()
                .set_capacity(1000.0, Instant::now());
        }
        let mut unknown = 0;
        for _ in 0..64 {
            if n.acquire("bandwidth", true, &[]).unwrap().iface.name == "unknown" {
                unknown += 1;
            }
        }
        assert!((4..=8).contains(&unknown), "{unknown}");
        assert!(
            !n.snapshot()
                .iter()
                .find(|l| l.iface.name == "unknown")
                .unwrap()
                .bandwidth_known
        );
    }
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn slow_discovery_and_notification_bursts_do_not_starve_proofs_or_persistence() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        struct Active(Arc<AtomicUsize>);
        impl Drop for Active {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::SeqCst);
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let mut config = NetworkConfig::new(dir.path().into());
        config.fixed_interfaces = Some(vec![iface("controlled")]);
        config.allow_loopback_tests = true;
        config.discovery_interval = Duration::from_millis(30);
        let n = Network::new(config).unwrap();
        let one = n.interfaces().remove(0);
        {
            let mut state = n.lock();
            let link = state.links.get_mut("controlled").unwrap();
            link.fixture = false;
            link.v6.phase = Phase::Unavailable;
            link.v6.admitted = false;
            link.v4.last_proof = Some(Instant::now() - Duration::from_secs(24));
            link.v4.next_probe = Instant::now();
        }
        n.add_bytes(&one, 10, 20);
        let active = Arc::new(AtomicUsize::new(0));
        let maximum = Arc::new(AtomicUsize::new(0));
        let calls = Arc::new(AtomicUsize::new(0));
        let proofs = Arc::new(AtomicUsize::new(0));
        let cancel = CancellationToken::new();
        let changed = Arc::new(tokio::sync::Notify::new());
        let task = {
            let network = n.clone();
            let active = active.clone();
            let maximum = maximum.clone();
            let calls = calls.clone();
            let proofs = proofs.clone();
            let cancel = cancel.clone();
            let changed = changed.clone();
            tokio::spawn(network.run_inner(
                cancel,
                changed,
                move || {
                    let count = active.fetch_add(1, Ordering::SeqCst) + 1;
                    maximum.fetch_max(count, Ordering::SeqCst);
                    calls.fetch_add(1, Ordering::SeqCst);
                    let guard = Active(active.clone());
                    async move {
                        let _guard = guard;
                        tokio::time::sleep(Duration::from_secs(10)).await;
                        Ok(platform::Discovery::default())
                    }
                },
                move |_, _, _| {
                    proofs.fetch_add(1, Ordering::SeqCst);
                    async {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                        ProbeOutcome::success(10.0)
                    }
                },
                Duration::from_millis(250),
            ))
        };
        let flood = {
            let cancel = cancel.clone();
            let changed = changed.clone();
            tokio::spawn(async move {
                loop {
                    tokio::select! {biased; _=cancel.cancelled()=>break,_=tokio::time::sleep(Duration::from_millis(2))=>changed.notify_one()}
                }
            })
        };
        tokio::time::sleep(Duration::from_millis(1300)).await;
        assert!(n.can_transfer(&one));
        assert!(n.snapshot()[0].ipv4_proof_age_ms < 2000);
        assert!(proofs.load(Ordering::SeqCst) >= 1);
        assert_eq!(maximum.load(Ordering::SeqCst), 1);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        let saved: serde_json::Value =
            serde_json::from_slice(&std::fs::read(dir.path().join("usage.json")).unwrap()).unwrap();
        assert_eq!(saved["used"]["controlled"], 30);
        cancel.cancel();
        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .unwrap()
            .unwrap();
        flood.await.unwrap();
        assert_eq!(active.load(Ordering::SeqCst), 0);
    }
    #[tokio::test]
    async fn failed_round_retains_only_redacted_cause_classes_per_family() {
        let results = FuturesUnordered::new();
        for class in ["dns", "timeout", "dns"] {
            results.push(async move { Err(probe_failure(class)) });
        }
        let result = first_success(results).await;
        assert_eq!(result.error, "dns+timeout");
        let (_dir, n) = fixture(vec![iface("one")]);
        let one = n.interfaces().remove(0);
        n.observe(&one, Family::V4, 1, result, Instant::now());
        assert_eq!(n.snapshot()[0].ipv4_probe_error, "dns+timeout");
        assert!(n.snapshot()[0].ipv6_probe_error.is_empty());
        n.observe(
            &one,
            Family::V4,
            1,
            ProbeOutcome::failed("tls"),
            Instant::now(),
        );
        assert_eq!(n.snapshot()[0].ipv4_probe_error, "dns+timeout");
        n.observe(
            &one,
            Family::V4,
            2,
            ProbeOutcome::success(10.0),
            Instant::now(),
        );
        assert!(n.snapshot()[0].ipv4_probe_error.is_empty());
        let mut changed = one.clone();
        changed.dns.push("127.0.0.53".into());
        n.refresh(vec![changed]);
        assert!(n.snapshot()[0].ipv4_probe_error.is_empty());
    }
    #[test]
    fn production_epoch_includes_signature_addresses_gateway_dns_and_index() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = NetworkConfig::new(dir.path().into());
        let mut path = iface("physical-fixture");
        path.ipv4 = "192.0.2.1".into();
        path.ipv6 = vec!["2001:db8::1".into()];
        config.fixed_interfaces = Some(vec![path]);
        let n = Network::new(config).unwrap();
        for attribute in 0..6 {
            let old = n.interfaces().remove(0);
            let mut changed = old.clone();
            match attribute {
                0 => {
                    changed.network =
                        "SSID : changed;BSSID : 02:00:00:00:00:01;v4mask=255.255.255.0".into()
                }
                1 => changed.ipv4 = "192.0.2.2".into(),
                2 => changed.ipv6.push("2001:db8::2".into()),
                3 => changed.gateway = "192.0.2.254".into(),
                4 => changed.dns.push("192.0.2.53".into()),
                _ => changed.index += 1,
            };
            n.refresh(vec![changed]);
            assert_ne!(old.epoch, n.interfaces()[0].epoch);
            n.observe(
                &old,
                Family::V4,
                999,
                ProbeOutcome::success(20.0),
                Instant::now(),
            );
            assert_eq!(n.snapshot()[0].last_round_id, 0);
        }
    }
    #[test]
    fn proof_ages_are_per_family_and_canary_is_not_authentication() {
        let (_dir, n) = fixture(vec![iface("one")]);
        let now = Instant::now();
        {
            let mut state = n.lock();
            let link = state.links.get_mut("one").unwrap();
            link.v4.last_proof = Some(now - Duration::from_secs(20));
            link.v6.last_proof = None;
        }
        let one = n.interfaces().remove(0);
        n.connected(&one);
        let status = &n.snapshot()[0];
        assert!(status.ipv4_proof_age_ms >= 20000);
        assert_eq!(status.ipv6_proof_age_ms, -1);
    }
    #[test]
    fn ipv4_gets_priority_only_when_ipv6_is_suspect_or_unavailable() {
        let (_dir, n) = fixture(vec![iface("one")]);
        let one = n.interfaces().remove(0);
        assert!(n.prefer_ipv6(&one));
        {
            let mut state = n.lock();
            let link = state.links.get_mut("one").unwrap();
            link.v6.phase = Phase::Suspect;
        }
        assert!(!n.prefer_ipv6(&one));
        {
            let mut state = n.lock();
            let link = state.links.get_mut("one").unwrap();
            link.v4.phase = Phase::Suspect;
        }
        assert!(
            n.prefer_ipv6(&one),
            "retain IPv6 when both families are suspect"
        );
        {
            let mut state = n.lock();
            let link = state.links.get_mut("one").unwrap();
            link.v6.phase = Phase::Active;
        }
        assert!(
            n.prefer_ipv6(&one),
            "proven IPv6 remains preferred over suspect IPv4"
        );
        {
            let mut state = n.lock();
            let link = state.links.get_mut("one").unwrap();
            link.v4.phase = Phase::Active;
            link.v6.phase = Phase::Quarantined;
            link.v6.admitted = false;
        }
        assert!(!n.prefer_ipv6(&one));
        let mut stale = one.clone();
        stale.epoch += 1;
        assert!(
            n.prefer_ipv6(&stale),
            "stale epochs cannot use new health evidence"
        );
    }
    #[test]
    fn occupancy_lives_for_entire_lease_and_epoch_cannot_be_replayed() {
        let (_dir, n) = fixture(vec![iface("one"), iface("two")]);
        let a = n.acquire("balanced", false, &[]).unwrap();
        let b = n.acquire("balanced", false, &[]).unwrap();
        assert_ne!(a.iface.name, b.iface.name);
        assert_eq!(n.snapshot().iter().map(|l| l.active_flows).sum::<u64>(), 2);
        let old = a.iface.clone();
        let mut changed = n.interfaces();
        changed.iter_mut().find(|i| i.name == old.name).unwrap().dns = vec!["127.0.0.2".into()];
        n.refresh(changed);
        assert!(!n.validate(&old, false));
        n.observe(
            &old,
            Family::V4,
            999,
            ProbeOutcome::failed("payload"),
            Instant::now(),
        );
        drop(a);
        assert_eq!(
            n.snapshot()
                .iter()
                .find(|l| l.iface.name == old.name)
                .unwrap()
                .active_flows,
            0
        );
        drop(b);
        assert!(n.snapshot().iter().all(|l| l.active_flows == 0));
    }
    fn set_path_samples(n: &Network, name: &str, samples: &[f64]) {
        let mut state = n.lock();
        let link = state.links.get_mut(name).unwrap();
        for h in [&mut link.v4, &mut link.v6] {
            h.samples = samples.iter().map(|rtt| (true, *rtt)).collect();
        }
    }
    #[test]
    fn automatic_balancing_admits_healthy_standby_but_explicit_latency_does_not() {
        let (_dir, n) = fixture(vec![iface("wifi"), iface("phone")]);
        set_path_samples(&n, "wifi", &[20.0, 20.0]);
        set_path_samples(&n, "phone", &[600.0, 600.0]);
        let phone = n
            .snapshot()
            .into_iter()
            .find(|link| link.iface.name == "phone")
            .unwrap();
        assert!(phone.standby && phone.automatic_eligible && !phone.eligible);
        for strategy in ["balanced", "bandwidth"] {
            assert!((0..32).any(|_| {
                n.acquire_for(strategy, FlowDirection::Unknown, &[])
                    .unwrap()
                    .iface
                    .name
                    == "phone"
            }));
        }
        for strategy in ["latency", "stability"] {
            for _ in 0..32 {
                assert_eq!(
                    n.acquire_for(strategy, FlowDirection::Upload, &[])
                        .unwrap()
                        .iface
                        .name,
                    "wifi"
                );
            }
            assert_eq!(
                n.acquire_for(strategy, FlowDirection::Upload, &["wifi".into()])
                    .unwrap()
                    .iface
                    .name,
                "phone"
            );
        }
    }
    fn set_direction_capacities(n: &Network, name: &str, up: f64, down: f64) {
        let mut state = n.lock();
        let link = state.links.get_mut(name).unwrap();
        let now = Instant::now();
        link.up_metrics.set_capacity(up, now);
        link.down_metrics.set_capacity(down, now);
    }
    #[test]
    fn automatic_flows_use_a_new_healthy_path_when_the_first_is_saturated() {
        let (_dir, n) = fixture(vec![iface("fast"), iface("new")]);
        set_direction_capacities(&n, "fast", 20.0, 20.0);
        for direction in [FlowDirection::Download, FlowDirection::Upload] {
            let first = n.acquire_for("bandwidth", direction, &[]).unwrap();
            assert_eq!(first.iface.name, "fast");
            n.add_bytes(&first.iface, 5_000_000, 5_000_000);
            let second = n.acquire_for("bandwidth", direction, &[]).unwrap();
            assert_eq!(second.iface.name, "new", "new path was left idle");
        }
    }
    #[test]
    fn early_range_sampling_respects_path_health_quality_and_exclusions() {
        for case in ["idle", "known", "standby", "unadmitted", "excluded"] {
            let (_dir, n) = fixture(vec![iface("fast"), iface("new")]);
            set_direction_capacities(&n, "fast", 20.0, 20.0);
            if case == "known" {
                set_direction_capacities(&n, "new", 1.0, 1.0);
            }
            if case == "standby" {
                set_path_samples(&n, "fast", &[20.0, 20.0]);
                set_path_samples(&n, "new", &[600.0, 600.0]);
            }
            let fast = n.acquire("bandwidth", true, &["new".into()]).unwrap();
            if case != "idle" {
                n.add_bytes(&fast.iface, 0, 6_000_000);
            }
            if case == "unadmitted" {
                assert!(n.set_fixture_admitted("new", false));
            }
            let excluded = if case == "excluded" {
                vec!["new".into()]
            } else {
                vec![]
            };
            let next = n
                .acquire_for_range(&excluded, 100_000_000, Duration::from_secs(1))
                .unwrap();
            assert!(!next.early_bulk_probe, "unexpected early sample: {case}");
            if ["unadmitted", "excluded"].contains(&case) {
                assert_eq!(next.iface.name, "fast", "ineligible path selected: {case}");
            }
        }
    }
    #[test]
    fn short_range_estimate_is_bounded_and_cannot_train_a_stale_epoch() {
        let (_dir, n) = fixture(vec![iface("one")]);
        let current = n.interfaces().remove(0);
        let mut stale = current.clone();
        stale.epoch += 1;
        n.record_early_range_sample(&stale, 65_536, Duration::from_millis(1));
        assert!(n.lock().links["one"].capacity(Instant::now()).is_none());
        n.record_early_range_sample(&current, 65_536, Duration::from_millis(1));
        let value = n.lock().links["one"].capacity(Instant::now()).unwrap();
        assert!((5.0..5.3).contains(&value));
        n.record_early_range_sample(&current, 65_536, Duration::from_secs(1));
        assert_eq!(n.lock().links["one"].capacity(Instant::now()), Some(value));
    }
    #[test]
    fn early_sample_does_not_delay_a_short_backlog_on_a_fast_path() {
        let (_dir, n) = fixture(vec![iface("fast"), iface("new")]);
        set_direction_capacities(&n, "fast", 1_000.0, 1_000.0);
        let fast = n.acquire("bandwidth", true, &["new".into()]).unwrap();
        n.add_bytes(&fast.iface, 0, 300_000_000);
        let lease = n
            .acquire_for_range(&[], 4 * 1024 * 1024, Duration::from_secs(1))
            .unwrap();
        assert!(!lease.early_bulk_probe);
    }
    #[test]
    fn a_high_latency_standby_is_not_forced_into_the_first_two_flows() {
        for strategy in ["balanced", "bandwidth"] {
            let (_dir, n) = fixture(vec![iface("wifi"), iface("slow")]);
            set_path_samples(&n, "wifi", &[20.0, 20.0]);
            set_path_samples(&n, "slow", &[600.0, 600.0]);
            set_direction_capacities(&n, "wifi", 20.0, 20.0);
            let mut held = Vec::new();
            for _ in 0..2 {
                let lease = n
                    .acquire_for(strategy, FlowDirection::Unknown, &[])
                    .unwrap();
                assert_eq!(lease.iface.name, "wifi");
                n.add_bytes(&lease.iface, 5_000_000, 5_000_000);
                held.push(lease);
            }
            assert!((0..18).any(|_| {
                n.acquire_for(strategy, FlowDirection::Unknown, &[])
                    .unwrap()
                    .iface
                    .name
                    == "slow"
            }));
        }
    }
    #[test]
    fn automatic_flows_revisit_a_recovered_path_after_fresh_proofs() {
        let (_dir, n) = fixture(vec![iface("fast"), iface("recovered")]);
        set_direction_capacities(&n, "fast", 20.0, 20.0);
        let established = n
            .acquire_for("bandwidth", FlowDirection::Download, &["recovered".into()])
            .unwrap();
        let old_recovered = n
            .acquire_for("bandwidth", FlowDirection::Download, &["fast".into()])
            .unwrap();
        let recovered = old_recovered.iface.clone();
        drop(old_recovered);
        n.failed(
            &recovered,
            "example.invalid",
            &io::Error::from_raw_os_error(libc::ENETDOWN),
        );
        assert!(!n.can_transfer(&recovered));
        for _ in 0..3 {
            assert_eq!(
                n.acquire_for("bandwidth", FlowDirection::Download, &[])
                    .unwrap()
                    .iface
                    .name,
                "fast"
            );
        }
        let now = Instant::now();
        for round in 1..=3 {
            n.observe(
                &recovered,
                Family::V4,
                round,
                ProbeOutcome::success(20.0),
                now,
            );
            if round < 3 {
                assert!(!n.can_transfer(&recovered));
            }
        }
        assert!(n.can_transfer(&recovered));
        assert!(n.can_continue_stream(&established.iface));
        n.add_bytes(&established.iface, 0, 5_000_000);
        assert_eq!(
            n.acquire_for("bandwidth", FlowDirection::Download, &[])
                .unwrap()
                .iface
                .name,
            "recovered"
        );
        assert_eq!(
            n.acquire_for("bandwidth", FlowDirection::Download, &[])
                .unwrap()
                .iface
                .name,
            "fast"
        );
    }
    #[test]
    fn a_known_much_slower_recovered_path_keeps_its_weight() {
        for strategy in ["balanced", "bandwidth"] {
            let (_dir, n) = fixture(vec![iface("fast"), iface("slow")]);
            set_direction_capacities(&n, "fast", 20.0, 20.0);
            set_direction_capacities(&n, "slow", 1.0, 1.0);
            let fast = n
                .acquire_for(strategy, FlowDirection::Download, &["slow".into()])
                .unwrap();
            let slow = n
                .acquire_for(strategy, FlowDirection::Download, &["fast".into()])
                .unwrap();
            let slow_iface = slow.iface.clone();
            drop(slow);
            n.failed(
                &slow_iface,
                "example.invalid",
                &io::Error::from_raw_os_error(libc::ENETDOWN),
            );
            let now = Instant::now();
            for round in 1..=3 {
                n.observe(
                    &slow_iface,
                    Family::V4,
                    round,
                    ProbeOutcome::success(20.0),
                    now,
                );
            }
            assert!(n.can_transfer(&slow_iface));
            assert!(n.can_continue_stream(&fast.iface));
            n.add_bytes(&fast.iface, 0, 5_000_000);
            assert_eq!(
                n.acquire_for(strategy, FlowDirection::Download, &[])
                    .unwrap()
                    .iface
                    .name,
                "fast"
            );
        }
    }
    #[test]
    fn a_flow_with_unknown_direction_does_not_ignore_a_known_slow_direction() {
        let (_dir, n) = fixture(vec![iface("fast"), iface("partly-known")]);
        set_direction_capacities(&n, "fast", 20.0, 20.0);
        n.lock()
            .links
            .get_mut("partly-known")
            .unwrap()
            .down_metrics
            .set_capacity(1.0, Instant::now());
        let mut held = Vec::new();
        for _ in 0..2 {
            let lease = n
                .acquire_for("bandwidth", FlowDirection::Unknown, &[])
                .unwrap();
            assert_eq!(lease.iface.name, "fast");
            n.add_bytes(&lease.iface, 5_000_000, 5_000_000);
            held.push(lease);
        }
        assert_eq!(
            n.acquire_for("bandwidth", FlowDirection::Upload, &[])
                .unwrap()
                .iface
                .name,
            "partly-known"
        );
        assert_eq!(
            n.acquire_for("bandwidth", FlowDirection::Upload, &[])
                .unwrap()
                .iface
                .name,
            "fast"
        );
    }
    #[test]
    fn a_lightly_loaded_fast_path_is_not_preempted_by_unknown_capacity() {
        let (_dir, n) = fixture(vec![iface("fast"), iface("new")]);
        set_direction_capacities(&n, "fast", 20.0, 20.0);
        for _ in 0..2 {
            assert_eq!(
                n.acquire_for("bandwidth", FlowDirection::Download, &[])
                    .unwrap()
                    .iface
                    .name,
                "fast"
            );
        }
    }
    #[test]
    fn inverse_directional_capacities_choose_different_links_for_serial_flows() {
        let (_dir, n) = fixture(vec![iface("up"), iface("down")]);
        set_direction_capacities(&n, "up", 100.0, 10.0);
        set_direction_capacities(&n, "down", 10.0, 100.0);
        for (direction, preferred) in [
            (FlowDirection::Upload, "up"),
            (FlowDirection::Download, "down"),
        ] {
            let mut count = 0;
            let mut last_other = 0;
            for sequence in 1..=330 {
                let lease = n.acquire_for("bandwidth", direction, &[]).unwrap();
                if lease.iface.name == preferred {
                    count += 1;
                } else {
                    assert!(sequence - last_other <= 17, "serial starvation");
                    last_other = sequence;
                }
                drop(lease);
            }
            assert!((290..=310).contains(&count), "{direction:?}: {count}");
            assert!(330 - last_other <= 17);
        }
    }
    #[test]
    fn bounded_exploration_also_revisits_previously_measured_paths() {
        let (_dir, n) = fixture(vec![iface("fast"), iface("slow"), iface("slower")]);
        for (name, mbps) in [("fast", 10000.0), ("slow", 1.0), ("slower", 0.1)] {
            set_direction_capacities(&n, name, mbps, mbps);
        }
        let mut last = BTreeMap::from([
            ("fast".to_owned(), 0),
            ("slow".into(), 0),
            ("slower".into(), 0),
        ]);
        for sequence in 1..=1000 {
            let name = n
                .acquire_for("bandwidth", FlowDirection::Download, &[])
                .unwrap()
                .iface
                .name
                .clone();
            let previous = last.insert(name.clone(), sequence).unwrap();
            assert!(sequence - previous <= 18, "{name} starved");
        }
        assert!(last.values().all(|previous| 1000 - previous <= 18));
    }
    #[test]
    fn idle_leases_do_not_monopolize_automatic_admission() {
        let (_dir, n) = fixture(vec![iface("one"), iface("two")]);
        set_direction_capacities(&n, "one", 100.0, 100.0);
        set_direction_capacities(&n, "two", 100.0, 100.0);
        let held: Vec<_> = (0..100)
            .map(|_| {
                n.acquire_for("bandwidth", FlowDirection::Upload, &["two".into()])
                    .unwrap()
            })
            .collect();
        let count = (0..40)
            .filter(|_| {
                n.acquire_for("bandwidth", FlowDirection::Upload, &[])
                    .unwrap()
                    .iface
                    .name
                    == "one"
            })
            .count();
        assert!(
            (19..=21).contains(&count),
            "idle leases diverted {count}/40"
        );
        assert_eq!(held.len(), 100);
        assert_eq!(
            n.snapshot()
                .iter()
                .map(|link| link.active_flows)
                .sum::<u64>(),
            100
        );
    }
    #[test]
    fn recent_byte_pressure_is_directional_and_expires() {
        let (_dir, n) = fixture(vec![iface("busy"), iface("idle")]);
        set_direction_capacities(&n, "busy", 100.0, 100.0);
        set_direction_capacities(&n, "idle", 100.0, 100.0);
        let busy = n
            .interfaces()
            .into_iter()
            .find(|i| i.name == "busy")
            .unwrap();
        n.add_bytes(&busy, 0, 100_000_000);
        let down_count = (0..100)
            .filter(|_| {
                n.acquire_for("bandwidth", FlowDirection::Download, &[])
                    .unwrap()
                    .iface
                    .name
                    == "busy"
            })
            .count();
        assert!(down_count < 25, "busy direction received {down_count}/100");
        let up_count = (0..100)
            .filter(|_| {
                n.acquire_for("bandwidth", FlowDirection::Upload, &[])
                    .unwrap()
                    .iface
                    .name
                    == "busy"
            })
            .count();
        assert!((49..=51).contains(&up_count));
        let status = n.snapshot();
        let status = status
            .iter()
            .find(|link| link.iface.name == "busy")
            .unwrap();
        assert!(status.down_mbps >= 399.0);
        assert_eq!(status.up_mbps, 0.0);
        let state = n.lock();
        let link = &state.links["busy"];
        assert_eq!(
            link.down_metrics.current_mbps(Instant::now() + RATE_WINDOW),
            0.0
        );
    }
    #[test]
    fn directional_observations_and_downloader_never_train_the_other_direction() {
        let (_dir, n) = fixture(vec![iface("one")]);
        let one = n.interfaces().remove(0);
        {
            let mut state = n.lock();
            let link = state.links.get_mut("one").unwrap();
            link.up_metrics.rate_start = Instant::now() - RATE_WINDOW;
            link.down_metrics.rate_start = Instant::now() - RATE_WINDOW;
        }
        n.add_bytes(&one, 2_000_000, 0);
        let before = n.snapshot().remove(0);
        assert!(before.up_bandwidth_known);
        assert!(!before.down_bandwidth_known);
        assert_eq!(before.bw_mbps, 0.0);
        n.record_capacity(&one, 1_000_000, Duration::from_secs(1));
        let after = n.snapshot().remove(0);
        assert!(after.down_bandwidth_known && after.bandwidth_known);
        assert_eq!(after.up_bw_mbps, before.up_bw_mbps);
        assert_eq!(after.bw_mbps, after.down_bw_mbps);
        assert!(after.up_bw_mbps > 7.0 && after.down_bw_mbps > 7.0);
        let mut metrics = DirectionMetrics::new(Instant::now());
        let start = Instant::now();
        metrics.set_capacity(50.0, start);
        for index in 0..10000 {
            metrics.record(1, start + Duration::from_millis(index));
            assert!(metrics.recent.len() <= 9);
        }
        assert_eq!(
            metrics.capacity(start + Duration::from_secs(10)),
            Some(50.0)
        );
        assert!(
            metrics
                .capacity(start + CAPACITY_TTL + RATE_WINDOW)
                .is_none()
        );
    }
    #[test]
    fn light_background_traffic_does_not_erase_measured_download_capacity() {
        let start = Instant::now();
        let mut metrics = DirectionMetrics::new(start);
        metrics.set_capacity(20.0, start);
        for i in 1..=10 {
            metrics.record(64 * 1024, start + Duration::from_secs(i * 2));
        }
        assert!(metrics.capacity(start + Duration::from_secs(20)).unwrap() >= 19.0);
    }
    #[test]
    fn measured_slow_downloads_reduce_capacity_and_weak_traffic_does_not_extend_its_lifetime() {
        let start = Instant::now();
        let mut metrics = DirectionMetrics::new(start);
        metrics.set_capacity(20.0, start);
        metrics.set_capacity(2.0, start + Duration::from_secs(1));
        assert!(metrics.capacity(start + Duration::from_secs(1)).unwrap() < 20.0);
        metrics.record(64 * 1024, start + Duration::from_secs(200));
        assert!(
            metrics
                .capacity(start + CAPACITY_TTL + Duration::from_secs(2))
                .is_none()
        );
    }
    #[test]
    fn bulk_scheduler_keeps_fast_path_after_light_background_traffic() {
        let (_dir, n) = fixture(vec![iface("fast"), iface("slow")]);
        let start = Instant::now() - Duration::from_secs(20);
        {
            let mut state = n.lock();
            let fast = &mut state.links.get_mut("fast").unwrap().down_metrics;
            *fast = DirectionMetrics::new(start);
            fast.set_capacity(20.0, start);
            for i in 1..=10 {
                fast.record(64 * 1024, start + Duration::from_secs(i * 2));
            }
            state
                .links
                .get_mut("slow")
                .unwrap()
                .set_capacity(2.0, Instant::now());
        }
        let lease = n.acquire("bandwidth", true, &[]).unwrap();
        assert_eq!(lease.iface.name, "fast");
    }
    #[test]
    fn automatic_admission_keeps_health_exclusion_and_epoch_boundaries() {
        let (_dir, n) = fixture(vec![iface("unproven"), iface("good")]);
        assert!(n.set_fixture_admitted("unproven", false));
        for direction in [
            FlowDirection::Unknown,
            FlowDirection::Download,
            FlowDirection::Upload,
        ] {
            for _ in 0..50 {
                assert_eq!(
                    n.acquire_for("balanced", direction, &[])
                        .unwrap()
                        .iface
                        .name,
                    "good"
                );
            }
            assert!(
                n.acquire_for("balanced", direction, &["good".into()])
                    .is_none()
            );
        }
        let stale = n
            .acquire_for("balanced", FlowDirection::Upload, &[])
            .unwrap();
        let mut changed = n.interfaces();
        changed
            .iter_mut()
            .find(|i| i.name == "good")
            .unwrap()
            .dns
            .push("127.0.0.2".into());
        n.refresh(changed);
        assert!(!n.can_transfer(&stale.iface));
        n.add_bytes(&stale.iface, 1_000_000, 1_000_000);
        n.record_capacity(&stale.iface, 1_000_000, Duration::from_secs(1));
        drop(stale);
        let good = n
            .snapshot()
            .into_iter()
            .find(|link| link.iface.name == "good")
            .unwrap();
        assert_eq!(good.active_flows, 0);
        assert_eq!(good.up_bytes, 0);
        assert_eq!(good.down_bytes, 0);
        assert!(!good.up_bandwidth_known && !good.down_bandwidth_known);
        assert_eq!(good.used_bytes, 2_000_000);
    }
    #[test]
    fn high_jitter_on_every_link_still_has_an_ordinary_preferred_path() {
        let (_dir, n) = fixture(vec![iface("wifi"), iface("phone")]);
        set_path_samples(&n, "wifi", &[1000.0, 1500.0]);
        set_path_samples(&n, "phone", &[1050.0, 1600.0]);
        let status = n.snapshot();
        assert_eq!(status.iter().filter(|l| l.eligible).count(), 1);
        assert!(status.iter().all(|l| l.bulk_eligible));
        assert_eq!(
            n.acquire("balanced", false, &[]).unwrap().iface.name,
            "wifi"
        );
        assert_eq!(
            n.acquire("bandwidth", true, &["wifi".into()])
                .unwrap()
                .iface
                .name,
            "phone"
        );
    }
    #[test]
    fn changing_preferred_path_clears_prior_standby_immediately_even_during_hysteresis() {
        let (_dir, n) = fixture(vec![iface("wifi"), iface("phone")]);
        set_path_samples(&n, "wifi", &[20.0, 20.0]);
        set_path_samples(&n, "phone", &[600.0, 600.0]);
        assert!(
            n.snapshot()
                .iter()
                .find(|l| l.iface.name == "phone")
                .unwrap()
                .standby
        );
        set_path_samples(&n, "wifi", &[1000.0, 2000.0]);
        set_path_samples(&n, "phone", &[100.0, 110.0]);
        let status = n.snapshot();
        assert!(
            status
                .iter()
                .find(|l| l.iface.name == "phone")
                .unwrap()
                .eligible
        );
        assert!(
            status
                .iter()
                .find(|l| l.iface.name == "wifi")
                .unwrap()
                .standby
        );
        assert_eq!(
            n.acquire("balanced", false, &[]).unwrap().iface.name,
            "phone"
        );
    }
    #[test]
    fn both_families_and_bulk_standby_remain_independent() {
        let (_dir, n) = fixture(vec![iface("fast"), iface("slow")]);
        let now = Instant::now();
        {
            let mut state = n.lock();
            for (name, latency) in [("fast", 20.0), ("slow", 600.0)] {
                let link = state.links.get_mut(name).unwrap();
                link.v4.samples.push_back((true, latency));
                link.v6.samples.push_back((true, latency));
            }
            refresh_standby(&mut state, now);
        }
        let statuses = n.snapshot();
        assert!(
            statuses
                .iter()
                .find(|l| l.iface.name == "slow")
                .unwrap()
                .standby
        );
        assert_eq!(
            n.acquire("balanced", false, &[]).unwrap().iface.name,
            "fast"
        );
        assert_eq!(
            n.acquire("bandwidth", true, &["fast".into()])
                .unwrap()
                .iface
                .name,
            "slow"
        );
        let fast = n
            .interfaces()
            .into_iter()
            .find(|i| i.name == "fast")
            .unwrap();
        n.failed(
            &fast,
            "1.1.1.1",
            &io::Error::from_raw_os_error(libc::ENETDOWN),
        );
        assert!(!n.validate_addr(&fast, "1.1.1.1:443".parse().unwrap(), true));
        assert!(n.validate_addr(&fast, "[2606:4700::1111]:443".parse().unwrap(), true));
        n.connected(&fast);
        assert!(!n.validate_addr(&fast, "1.1.1.1:443".parse().unwrap(), true));
    }
    #[test]
    fn mapped_addresses_follow_ipv4_health_and_failure_attribution() {
        let (_dir, n) = fixture(vec![iface("one")]);
        let one = n.interfaces().remove(0);
        n.failed(
            &one,
            "2001:db8::1",
            &io::Error::from_raw_os_error(libc::ENETUNREACH),
        );
        assert!(n.validate_addr(&one, "[::ffff:192.0.2.1]:443".parse().unwrap(), false));
        assert!(!n.validate_addr(&one, "[2001:db8::1]:443".parse().unwrap(), false));

        let (_dir, n) = fixture(vec![iface("one")]);
        let one = n.interfaces().remove(0);
        n.failed(
            &one,
            "::ffff:192.0.2.1",
            &io::Error::from_raw_os_error(libc::ENETUNREACH),
        );
        assert!(!n.validate_addr(&one, "[::ffff:192.0.2.1]:443".parse().unwrap(), false));
        assert!(n.validate_addr(&one, "[2001:db8::1]:443".parse().unwrap(), false));
    }
    #[test]
    fn endpoint_error_requests_proof_without_quarantining_path() {
        let (_dir, n) = fixture(vec![iface("one")]);
        let one = n.interfaces().remove(0);
        n.failed(
            &one,
            "example.com",
            &io::Error::new(io::ErrorKind::ConnectionRefused, "remote refuses"),
        );
        assert!(n.validate(&one, false));
        assert!(!n.snapshot()[0].quarantined);
        n.failed(
            &one,
            "example.com",
            &io::Error::from_raw_os_error(libc::ENETUNREACH),
        );
        assert!(n.validate_addr(&one, "[::1]:443".parse().unwrap(), false));
    }
    #[test]
    fn usage_separates_user_and_probe_bytes_and_ignores_legacy_cap() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("cellcap-gb"), "0.00000001").unwrap();
        let mut link = iface("one");
        link.cellular = true;
        let mut config = NetworkConfig::new(dir.path().into());
        config.fixed_interfaces = Some(vec![link]);
        config.allow_loopback_tests = true;
        let n = Network::new(config).unwrap();
        let one = n.interfaces().remove(0);
        n.add_probe_bytes(&one, 5, 10);
        n.add_bytes(&one, 20, 30);
        let status = &n.snapshot()[0];
        assert_eq!(status.used_bytes, 65);
        assert_eq!(status.up_bytes, 20);
        assert_eq!(status.down_bytes, 30);
        n.add_bytes(&one, 0, 35);
        assert!(n.can_transfer(&one));
        assert!(n.acquire("balanced", true, &[]).is_some());
        n.persist().unwrap();
        let value: serde_json::Value =
            serde_json::from_slice(&std::fs::read(dir.path().join("usage.json")).unwrap()).unwrap();
        assert_eq!(value["used"]["one"], 100);
    }
    #[test]
    fn established_stream_continuation_survives_negative_proofs_without_new_admission() {
        let (_dir, n) = fixture(vec![iface("one")]);
        let lease = n
            .acquire_for("balanced", FlowDirection::Unknown, &[])
            .unwrap();
        let path = lease.iface.clone();
        assert!(n.can_transfer(&path));
        for round in [100, 101] {
            for family in [Family::V4, Family::V6] {
                n.observe(
                    &path,
                    family,
                    round,
                    ProbeOutcome::failed("timeout"),
                    Instant::now(),
                );
            }
        }
        assert_eq!(n.snapshot()[0].health, "suspect");
        assert!(!n.can_transfer(&path));
        assert!(!n.validate_addr(&path, "127.0.0.1:443".parse().unwrap(), false));
        assert!(!n.validate_addr(&path, "[::1]:443".parse().unwrap(), false));
        assert!(
            n.acquire_for("balanced", FlowDirection::Unknown, &[])
                .is_none()
        );
        assert!(n.can_continue_stream(&path));
        assert_eq!(n.snapshot()[0].active_flows, 1);
    }
    #[test]
    fn suspect_path_is_a_last_resort_and_does_not_count_for_automatic_proxy() {
        let (_dir, n) = fixture(vec![iface("good"), iface("suspect")]);
        let held = n
            .acquire_for("balanced", FlowDirection::Unknown, &["good".into()])
            .unwrap();
        assert_eq!(held.iface.name, "suspect");
        {
            let mut state = n.lock();
            let link = state.links.get_mut("suspect").unwrap();
            link.v4.phase = Phase::Suspect;
            // An independently active IPv6 family still qualifies this link.
            assert!(!link.only_suspect(Instant::now()));
            link.v6.phase = Phase::Suspect;
        }
        let status = n.snapshot();
        assert!(
            status
                .iter()
                .find(|s| s.iface.name == "good")
                .unwrap()
                .automatic_eligible
        );
        let suspect = status.iter().find(|s| s.iface.name == "suspect").unwrap();
        assert!(!suspect.automatic_eligible);
        assert!(!suspect.quarantined);
        assert!(n.can_continue_stream(&held.iface));

        for strategy in ["balanced", "bandwidth", "latency", "stability"] {
            for _ in 0..32 {
                let next = n
                    .acquire_for(strategy, FlowDirection::Unknown, &[])
                    .unwrap();
                assert_eq!(next.iface.name, "good", "strategy={strategy}");
            }
            // A destination-specific failure may exclude the preferred path.
            let fallback = n
                .acquire_for(strategy, FlowDirection::Unknown, &["good".into()])
                .unwrap();
            assert_eq!(fallback.iface.name, "suspect", "strategy={strategy}");
        }
        for _ in 0..8 {
            assert_eq!(
                n.acquire("bandwidth", true, &[]).unwrap().iface.name,
                "good"
            );
        }

        // No alternate proven path must never mean all paths are quarantined
        // or the only still-admitted route disappears from the scheduler.
        {
            let mut state = n.lock();
            let link = state.links.get_mut("good").unwrap();
            link.v4.phase = Phase::Suspect;
            link.v6.phase = Phase::Suspect;
        }
        assert!(
            n.snapshot()
                .iter()
                .all(|s| !s.automatic_eligible && !s.quarantined)
        );
        assert!(
            n.acquire_for("balanced", FlowDirection::Unknown, &[])
                .is_some()
        );
        assert!(n.can_continue_stream(&held.iface));
    }
    #[test]
    fn verified_standby_beats_suspect_primary_for_latency_and_stability() {
        let (_dir, n) = fixture(vec![iface("healthy"), iface("suspect")]);
        {
            let mut state = n.lock();
            let healthy = state.links.get_mut("healthy").unwrap();
            healthy.v4.samples.push_back((true, 1000.0));
            healthy.v6.samples.push_back((true, 1000.0));
            let suspect = state.links.get_mut("suspect").unwrap();
            suspect.v4.samples.push_back((true, 10.0));
            suspect.v6.samples.push_back((true, 10.0));
            suspect.v4.phase = Phase::Suspect;
            suspect.v6.phase = Phase::Suspect;
        }
        assert!(
            n.snapshot()
                .iter()
                .find(|s| s.iface.name == "healthy")
                .unwrap()
                .standby
        );
        for strategy in ["latency", "stability"] {
            let lease = n
                .acquire_for(strategy, FlowDirection::Unknown, &[])
                .unwrap();
            assert_eq!(lease.iface.name, "healthy", "strategy={strategy}");
        }
    }
    #[test]
    fn quarantined_link_becomes_last_path_without_readmitting_traffic() {
        let (_dir, n) = fixture(vec![iface("one"), iface("two")]);
        let one = n
            .interfaces()
            .into_iter()
            .find(|i| i.name == "one")
            .unwrap();
        n.failed(
            &one,
            "example.invalid",
            &io::Error::from_raw_os_error(libc::ENETDOWN),
        );
        assert_eq!(
            n.snapshot()
                .into_iter()
                .find(|s| s.iface.name == "one")
                .unwrap()
                .health,
            "quarantined"
        );
        n.refresh(vec![one.clone()]);
        assert_eq!(n.snapshot()[0].health, "suspect");
        assert!(!n.can_transfer(&one));
        assert!(
            n.acquire_for("balanced", FlowDirection::Unknown, &[])
                .is_none()
        );
    }
    #[test]
    fn diagnostic_lan_does_not_count_as_a_proven_internet_alternative() {
        for loss in ["removed", "expired"] {
            let (_dir, n) = fixture(vec![iface("wifi"), iface("tether"), iface("diagnostic")]);
            let wifi = n
                .interfaces()
                .into_iter()
                .find(|i| i.name == "wifi")
                .unwrap();
            {
                let mut state = n.lock();
                let local = state.links.get_mut("diagnostic").unwrap();
                local.v4 = FamilyHealth::new(true, false, Instant::now());
                local.v6 = FamilyHealth::new(false, false, Instant::now());
                local.fixture = false;
            }
            n.failed(
                &wifi,
                "example.invalid",
                &io::Error::from_raw_os_error(libc::ENETDOWN),
            );
            assert_eq!(n.lock().links["wifi"].v4.phase, Phase::Quarantined);
            let old_proof = n.lock().links["wifi"].v4.last_proof;
            {
                let mut state = n.lock();
                match loss {
                    "removed" => {
                        state.links.remove("tether");
                    }
                    "expired" => {
                        let tether = state.links.get_mut("tether").unwrap();
                        tether.fixture = false;
                        tether.v4.last_proof = Some(
                            Instant::now()
                                - crate::model::HEALTH_PROOF_FRESHNESS
                                - Duration::from_secs(1),
                        );
                        tether.v6.last_proof = tether.v4.last_proof;
                    }
                    _ => unreachable!(),
                }
                refresh_standby(&mut state, Instant::now());
                let link = &state.links["wifi"];
                assert_eq!(link.v4.phase, Phase::Suspect, "{loss}");
                assert_eq!(link.v4.last_proof, old_proof, "no fabricated proof");
                assert_eq!(link.iface.epoch, wifi.epoch, "no forced reconnect");
            }
            assert!(!n.can_transfer(&wifi), "{loss}: no unproven traffic");
            assert!(
                n.acquire_for("balanced", FlowDirection::Unknown, &[])
                    .is_none(),
                "{loss}: proof gates remain"
            );
        }
    }
    #[test]
    fn hard_failure_quarantines_one_of_two_without_cutting_existing_stream() {
        let (_dir, n) = fixture(vec![iface("one"), iface("two")]);
        let lease = n
            .acquire_for("balanced", FlowDirection::Unknown, &[])
            .unwrap();
        let path = lease.iface.clone();
        n.failed(
            &path,
            "example.invalid",
            &io::Error::from_raw_os_error(libc::ENETDOWN),
        );
        let status = n
            .snapshot()
            .into_iter()
            .find(|s| s.iface.name == path.name)
            .unwrap();
        assert_eq!(status.health, "quarantined");
        assert!(!n.can_transfer(&path));
        assert!(!n.validate_addr(&path, "127.0.0.1:443".parse().unwrap(), false));
        assert!(n.can_continue_stream(&path));
        let replacement = n
            .acquire_for("balanced", FlowDirection::Unknown, &[])
            .unwrap();
        assert_ne!(replacement.iface.name, path.name);
    }
    #[test]
    fn late_hard_errors_cannot_reset_an_inflight_recovery_round() {
        for with_alternative in [false, true] {
            let mut interfaces = vec![iface("affected")];
            if with_alternative {
                interfaces.push(iface("alternate"));
            }
            let (_dir, n) = fixture(interfaces);
            let affected = n
                .interfaces()
                .into_iter()
                .find(|i| i.name == "affected")
                .unwrap();
            n.failed(
                &affected,
                "127.0.0.1",
                &io::Error::from_raw_os_error(libc::ENETDOWN),
            );
            let expected_phase = if with_alternative {
                Phase::Quarantined
            } else {
                Phase::Suspect
            };
            let recovery_cancel = CancellationToken::new();
            let (previous_round, previous_next_probe, previous_streak) = {
                let mut state = n.lock();
                state.next_round = 101;
                let h = &mut state.links.get_mut("affected").unwrap().v4;
                assert_eq!(h.phase, expected_phase);
                assert!(!h.admitted);
                h.begin_probe(101, recovery_cancel.clone());
                (h.last_round, h.next_probe, h.streak)
            };
            n.failed(
                &affected,
                "127.0.0.1",
                &io::Error::from_raw_os_error(libc::ENETDOWN),
            );
            {
                let state = n.lock();
                let h = &state.links["affected"].v4;
                assert!(
                    h.inflight,
                    "a stale socket failure must not start another round"
                );
                assert!(!recovery_cancel.is_cancelled());
                assert_eq!(
                    (h.last_round, h.next_probe, h.streak),
                    (previous_round, previous_next_probe, previous_streak)
                );
            }
            n.observe(
                &affected,
                Family::V4,
                101,
                ProbeOutcome::success(20.0),
                Instant::now(),
            );
            let state = n.lock();
            let h = &state.links["affected"].v4;
            assert_eq!(h.good, 1, "the already-dispatched proof must remain valid");
            assert!(!h.inflight);
        }
    }
    #[test]
    fn replaced_or_removed_interface_cancels_only_its_old_proof() {
        for remove in [false, true] {
            let (_dir, n) = fixture(vec![iface("affected"), iface("alternate")]);
            let old = n
                .interfaces()
                .into_iter()
                .find(|i| i.name == "affected")
                .unwrap();
            let cancel = CancellationToken::new();
            {
                let mut state = n.lock();
                state
                    .links
                    .get_mut("affected")
                    .unwrap()
                    .v4
                    .begin_probe(55, cancel.clone());
            }
            let mut interfaces = n.interfaces();
            if remove {
                interfaces.retain(|iface| iface.name != "affected");
            } else {
                interfaces
                    .iter_mut()
                    .find(|iface| iface.name == "affected")
                    .unwrap()
                    .dns
                    .push("127.0.0.2".into());
            }
            n.refresh(interfaces);
            assert!(cancel.is_cancelled());
            n.finish_probe(&old, Family::V4, 55);
            if !remove {
                let state = n.lock();
                let replacement = &state.links["affected"];
                assert_ne!(replacement.iface.epoch, old.epoch);
                assert!(!replacement.v4.inflight);
            }
        }
    }
    #[test]
    fn bulk_admission_does_not_treat_idle_proxy_sockets_as_download_load() {
        let (_dir, n) = fixture(vec![iface("fast"), iface("slow")]);
        {
            let mut state = n.lock();
            state
                .links
                .get_mut("fast")
                .unwrap()
                .set_capacity(20.0, Instant::now());
            state
                .links
                .get_mut("slow")
                .unwrap()
                .set_capacity(2.0, Instant::now());
        }
        let sockets: Vec<_> = (0..16)
            .map(|_| {
                n.acquire_for("balanced", FlowDirection::Unknown, &["slow".into()])
                    .unwrap()
            })
            .collect();
        let download = n.acquire("bandwidth", true, &[]).unwrap();
        assert_eq!(download.iface.name, "fast");
        assert_eq!(n.lock().links["fast"].bulk_active, 1);
        drop(download);
        assert_eq!(n.lock().links["fast"].bulk_active, 0);
        drop(sockets);
    }
    #[test]
    fn bulk_admission_accounts_for_real_download_pressure() {
        let (_dir, n) = fixture(vec![iface("fast"), iface("slow")]);
        let fast = n
            .interfaces()
            .into_iter()
            .find(|i| i.name == "fast")
            .unwrap();
        {
            let mut state = n.lock();
            state
                .links
                .get_mut("fast")
                .unwrap()
                .set_capacity(20.0, Instant::now());
            state
                .links
                .get_mut("slow")
                .unwrap()
                .set_capacity(2.0, Instant::now());
        }
        n.add_bytes(&fast, 0, 100_000_000);
        let download = n.acquire("bandwidth", true, &[]).unwrap();
        assert_eq!(download.iface.name, "slow");
    }
    #[test]
    fn old_bulk_lease_does_not_change_replacement_interface_occupancy() {
        let (_dir, n) = fixture(vec![iface("one")]);
        let old = n.acquire("bandwidth", true, &[]).unwrap();
        let mut changed = n.interfaces();
        changed[0].dns = vec!["127.0.0.2".into()];
        n.refresh(changed);
        let replacement = n.acquire("bandwidth", true, &[]).unwrap();
        assert_ne!(old.iface.epoch, replacement.iface.epoch);
        drop(old);
        assert_eq!(n.lock().links["one"].bulk_active, 1);
        drop(replacement);
        assert_eq!(n.lock().links["one"].bulk_active, 0);
    }
    #[test]
    fn recovering_path_is_admitted_for_real_work_after_three_proofs() {
        let (_dir, n) = fixture(vec![iface("one"), iface("two")]);
        let one = n
            .interfaces()
            .into_iter()
            .find(|i| i.name == "one")
            .unwrap();
        n.failed(
            &one,
            "example.invalid",
            &io::Error::from_raw_os_error(libc::ENETDOWN),
        );
        assert!(!n.can_transfer(&one));
        {
            let mut state = n.lock();
            let health = &mut state.links.get_mut("one").unwrap().v4;
            for id in 1..=3 {
                health.observe(health.last_round + id, 1, 1, 20.0, Instant::now());
            }
            assert_eq!(health.phase, Phase::Recovering);
        }
        assert!(n.can_transfer(&one));
        assert!(n.validate_addr(&one, "127.0.0.1:443".parse().unwrap(), false));
        let lease = n
            .acquire_for("balanced", FlowDirection::Download, &["two".into()])
            .unwrap();
        assert_eq!(lease.iface.name, "one");
    }
    #[tokio::test]
    async fn only_a_fresh_readmission_wakes_all_waiting_downloads() {
        let (_dir, n) = fixture(vec![iface("one"), iface("two")]);
        let one = n
            .interfaces()
            .into_iter()
            .find(|i| i.name == "one")
            .unwrap();
        n.failed(
            &one,
            "example.invalid",
            &io::Error::from_raw_os_error(libc::ENETDOWN),
        );
        assert!(!n.can_transfer(&one));
        let mut first = n.subscribe_admission_changes();
        let mut second = n.subscribe_admission_changes();
        let now = Instant::now();
        for round in 1..=2 {
            n.observe(&one, Family::V4, round, ProbeOutcome::success(20.0), now);
            assert!(!n.can_transfer(&one));
            assert!(!first.has_changed().unwrap());
            assert!(!second.has_changed().unwrap());
        }
        let mut obsolete = one.clone();
        obsolete.epoch += 1;
        n.observe(&obsolete, Family::V4, 3, ProbeOutcome::success(20.0), now);
        assert!(!first.has_changed().unwrap());
        n.observe(&one, Family::V4, 3, ProbeOutcome::success(20.0), now);
        assert!(n.can_transfer(&one));
        assert!(first.has_changed().unwrap());
        assert!(second.has_changed().unwrap());
        first.changed().await.unwrap();
        second.changed().await.unwrap();
        n.observe(&one, Family::V4, 4, ProbeOutcome::success(20.0), now);
        assert!(!first.has_changed().unwrap());
        assert!(!second.has_changed().unwrap());
    }
    #[test]
    fn established_stream_continuation_survives_stale_proofs_without_new_admission() {
        let (_dir, n) = fixture(vec![iface("one")]);
        let lease = n
            .acquire_for("balanced", FlowDirection::Unknown, &[])
            .unwrap();
        let path = lease.iface.clone();
        {
            let mut state = n.lock();
            let link = state.links.get_mut("one").unwrap();
            // Exercise real production freshness instead of the controlled
            // fixture's explicit exemption, without opening a network socket.
            link.fixture = false;
            let expired = Instant::now() - health::FRESHNESS - Duration::from_secs(1);
            link.v4.last_proof = Some(expired);
            link.v6.last_proof = Some(expired);
        }
        assert!(!n.can_transfer(&path));
        assert!(!n.validate_addr(&path, "127.0.0.1:443".parse().unwrap(), false));
        assert!(!n.validate_addr(&path, "[::1]:443".parse().unwrap(), false));
        assert!(
            n.acquire_for("balanced", FlowDirection::Unknown, &[])
                .is_none()
        );
        assert!(n.can_continue_stream(&path));
        assert_eq!(n.snapshot()[0].active_flows, 1);
    }
    #[test]
    fn established_stream_continuation_rejects_epoch_changes_and_removal() {
        for boundary in ["epoch", "removed"] {
            let (_dir, n) = fixture(vec![iface("one")]);
            let lease = n
                .acquire_for("balanced", FlowDirection::Unknown, &[])
                .unwrap();
            let path = lease.iface.clone();
            assert!(n.can_continue_stream(&path));
            match boundary {
                "epoch" => {
                    let mut replacement = path.clone();
                    replacement.dns.push("127.0.0.53".into());
                    n.refresh(vec![replacement]);
                    assert_ne!(n.interfaces()[0].epoch, path.epoch);
                }
                "removed" => n.refresh(vec![]),
                _ => unreachable!(),
            }
            assert!(!n.can_continue_stream(&path), "{boundary}");
        }
    }
    #[test]
    fn every_network_attribute_invalidates_epoch() {
        let (_dir, n) = fixture(vec![iface("one")]);
        for mutate in [0, 1, 2, 3] {
            let old = n.interfaces().remove(0);
            let mut new = old.clone();
            match mutate {
                0 => new.gateway = "127.0.0.9".into(),
                1 => new.ipv6.push("::2".into()),
                2 => new.dns.push("127.0.0.53".into()),
                _ => new.index += 1,
            }
            n.refresh(vec![new]);
            assert!(!n.validate(&old, false));
        }
        let old = n.interfaces().remove(0);
        n.refresh(vec![]);
        n.refresh(vec![old.clone()]);
        assert!(!n.validate(&old, false));
    }
    #[test]
    fn production_does_not_admit_fixed_loopback_or_private_proof() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = NetworkConfig::new(dir.path().into());
        config.fixed_interfaces = Some(vec![iface("lo0")]);
        let n = Network::new(config).unwrap();
        assert!(n.interfaces().is_empty());
        for ip in [
            "127.0.0.1",
            "10.0.0.1",
            "100.64.0.1",
            "169.254.1.1",
            "198.18.0.1",
            "::1",
            "fe80::1",
            "fd00::1",
            "2001:db8::1",
            "::ffff:127.0.0.1",
            "::ffff:1.1.1.1",
            "fec0::1",
            "feff::1",
        ] {
            assert!(!public_internet_address(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["1.1.1.1", "8.8.8.8", "2606:4700:4700::1111"] {
            assert!(public_internet_address(ip.parse().unwrap()), "{ip}");
        }
    }
    #[test]
    fn common_capacity_window_does_not_sum_staggered_rates() {
        let (_dir, n) = fixture(vec![iface("one")]);
        let one = n.interfaces().remove(0);
        let now = Instant::now();
        {
            let mut state = n.lock();
            let link = state.links.get_mut("one").unwrap();
            link.completed_start = Some(now - Duration::from_secs(1));
            link.completed_bytes = 1_000_000;
        }
        n.record_capacity(&one, 1_000_000, Duration::from_millis(500));
        let mbps = n.snapshot()[0].bw_mbps;
        assert!((15.0..=16.1).contains(&mbps), "{mbps}");
    }
    #[test]
    fn dirty_usage_tracking_probe_admission_and_non_public_failed_guard() {
        let (_dir, n) = fixture(vec![iface("one"), iface("two")]);
        assert!(!n.has_unsaved_usage());
        let one = n.interfaces().remove(0);
        n.add_bytes(&one, 0, 0);
        assert!(!n.has_unsaved_usage());
        n.add_bytes(&one, 128, 256);
        assert!(n.has_unsaved_usage());
        n.persist().unwrap();
        assert!(!n.has_unsaved_usage());

        let probe_lease = n
            .acquire_probe("balanced", FlowDirection::Download, &[])
            .unwrap();
        assert_eq!(
            n.lock().links.values().map(|l| l.connections).sum::<u64>(),
            0
        );
        assert_eq!(n.lock().automatic_sequence, [0; 3]);
        drop(probe_lease);
        assert!(n.snapshot().iter().all(|s| s.active_flows == 0));

        // Private / link-local failures never trigger hard WAN family quarantine.
        n.failed(
            &one,
            "192.168.1.50",
            &io::Error::from_raw_os_error(libc::ENETUNREACH),
        );
        n.failed(
            &one,
            "fe80::1",
            &io::Error::from_raw_os_error(libc::ENETUNREACH),
        );
        assert!(n.validate_addr(&one, "1.1.1.1:443".parse().unwrap(), false));
        assert!(n.validate_addr(&one, "[2606:4700::1111]:443".parse().unwrap(), false));
        assert!(!n.snapshot()[0].quarantined);
    }
    #[test]
    fn best_health_prefers_active_over_suspect_and_share_pct_matches_automatic_admission() {
        let (_dir, n) = fixture(vec![iface("wifi"), iface("backup")]);
        {
            let now = Instant::now();
            let mut state = n.lock();
            let wifi = state.links.get_mut("wifi").unwrap();
            wifi.v4.observe(1, 1, 1, 35.0, now);
            wifi.v6.observe(1, 1, 1, 20.0, now);
            wifi.v6.observe(2, 0, 1, 0.0, now + Duration::from_secs(1));
            assert_eq!(wifi.v4.phase, Phase::Active);
            assert_eq!(wifi.v6.phase, Phase::Suspect);
            assert_eq!(wifi.best_health(now).phase, Phase::Active);
        }
        set_path_samples(&n, "wifi", &[20.0, 20.0]);
        set_path_samples(&n, "backup", &[600.0, 600.0]);
        let status = n.snapshot();
        let backup = status.iter().find(|s| s.iface.name == "backup").unwrap();
        assert!(backup.standby);
        assert!(
            backup.share_pct > 0.0,
            "balanced/automatic still uses healthy standby"
        );

        let now = Instant::now();
        let mut metrics = DirectionMetrics::new(now);
        metrics.set_capacity(100.0, now);
        assert_eq!(metrics.capacity(now + Duration::from_secs(30)), Some(100.0));
        let decayed = metrics.capacity(now + CAPACITY_TTL).unwrap();
        assert!((49.0..100.0).contains(&decayed), "decayed={decayed}");
        assert!(
            metrics
                .capacity(now + CAPACITY_TTL + Duration::from_secs(1))
                .is_none()
        );
    }
    #[tokio::test]
    async fn filtered_providers_still_require_three_independent_rounds() {
        let mut health = FamilyHealth::new(true, false, Instant::now());
        for round in 1..=3 {
            let result =
                run_staggered_probe_round(PROOF_TARGETS, proof::STAGGER, |target| async move {
                    match target.host {
                        "speed.cloudflare.com" => Err(probe_failure("dns")),
                        "www.google.com" => Err(probe_failure("timeout")),
                        "mensura.cdn-apple.com" => Ok(12.0),
                        _ => panic!("unexpected proof target"),
                    }
                })
                .await;
            assert_eq!((result.successes, result.total), (1, 1));
            health.observe(
                round,
                result.successes,
                result.total,
                result.latency,
                Instant::now(),
            );
            assert_eq!(health.admitted, round == 3);
        }
    }

    #[tokio::test]
    async fn probe_round_returns_failure_without_panicking_when_all_targets_fail() {
        enum TargetOutcome {
            Ok(f64),
            Err(&'static str),
            DelayedErr(Duration, &'static str),
        }
        async fn run_spec(spec: &TargetOutcome) -> io::Result<f64> {
            match *spec {
                TargetOutcome::Ok(latency) => Ok(latency),
                TargetOutcome::Err(class) => Err(probe_failure(class)),
                TargetOutcome::DelayedErr(delay, class) => {
                    tokio::time::sleep(delay).await;
                    Err(probe_failure(class))
                }
            }
        }

        let empty: [TargetOutcome; 0] = [];
        let outcome = run_staggered_probe_round(&empty, Duration::from_millis(20), run_spec).await;
        assert_eq!(outcome.successes, 0);
        assert_eq!(outcome.total, 1);
        assert_eq!(outcome.error, "interface");

        let single = [TargetOutcome::Err("timeout")];
        let outcome = run_staggered_probe_round(&single, Duration::from_millis(20), run_spec).await;
        assert_eq!(outcome.successes, 0);
        assert_eq!(outcome.total, 1);
        assert_eq!(outcome.error, "timeout");

        let immediate_fail_triggers_remaining = [
            TargetOutcome::Err("dns"),
            TargetOutcome::Err("timeout"),
            TargetOutcome::Err("dns"),
        ];
        let started = Instant::now();
        let outcome = tokio::time::timeout(
            Duration::from_secs(2),
            run_staggered_probe_round(
                &immediate_fail_triggers_remaining,
                Duration::from_secs(60),
                run_spec,
            ),
        )
        .await
        .expect("immediate first error must wake remaining targets without waiting for stagger");
        assert!(started.elapsed() < Duration::from_secs(1));
        assert_eq!(outcome.successes, 0);
        assert_eq!(outcome.total, 1);
        assert_eq!(outcome.error, "dns+timeout");

        let slow_stagger = [
            TargetOutcome::DelayedErr(Duration::from_millis(60), "tls"),
            TargetOutcome::DelayedErr(Duration::from_millis(60), "timeout"),
        ];
        let outcome = tokio::time::timeout(
            Duration::from_secs(2),
            run_staggered_probe_round(&slow_stagger, Duration::from_millis(20), run_spec),
        )
        .await
        .expect("staggered slow failures must complete without panicking");
        assert_eq!(outcome.successes, 0);
        assert_eq!(outcome.total, 1);
        assert_eq!(outcome.error, "timeout+tls");

        let recover_on_second = [TargetOutcome::Err("dns"), TargetOutcome::Ok(42.5)];
        let outcome =
            run_staggered_probe_round(&recover_on_second, Duration::from_secs(60), run_spec).await;
        assert_eq!(outcome.successes, 1);
        assert_eq!(outcome.total, 1);
        assert_eq!(outcome.latency, 42.5);
        assert!(outcome.error.is_empty());
    }
    #[tokio::test]
    async fn probe_finish_drop_records_failure_and_backoff_on_panic() {
        let (_dir, n) = fixture(vec![iface("one")]);
        let one = n.interfaces().remove(0);
        let round = {
            let mut state = n.lock();
            let link = state.links.get_mut("one").unwrap();
            link.v6.bad = 0;
            let round = link.v6.last_round + 1;
            link.v6.begin_probe(round, CancellationToken::new());
            round
        };
        let before = Instant::now();
        let finish = ProbeFinish {
            network: n.clone(),
            iface: one,
            family: Family::V6,
            round,
            completed: false,
        };
        let handle = tokio::spawn(async move {
            let _finish = finish;
            panic!("simulated probe panic");
        });
        let err = handle.await.unwrap_err();
        assert!(err.is_panic());

        let state = n.lock();
        let v6 = &state.links["one"].v6;
        assert!(!v6.inflight);
        assert_eq!(v6.last_round, round);
        assert_eq!(v6.last_probe_error, "panic");
        assert!(v6.next_probe > before);
    }

    #[test]
    fn bufferbloat_tracking_grades_staleness_and_interactive_penalty() {
        let i1 = iface("a");
        let mut i2 = iface("b");
        i2.index = 2;
        let (_dir, n) = fixture(vec![i1, i2]);
        n.set_fixture_admitted("a", true);
        n.set_fixture_admitted("b", true);
        let live_i1 = n.interfaces().into_iter().find(|i| i.name == "a").unwrap();
        let live_i2 = n.interfaces().into_iter().find(|i| i.name == "b").unwrap();

        let now = Instant::now();
        // Train idle RTT ~20ms on both, then simulate load + 180ms loaded RTT on "a".
        for r in 1..=3 {
            n.observe(&live_i1, Family::V4, r, ProbeOutcome::success(20.0), now);
            n.observe(&live_i2, Family::V4, r, ProbeOutcome::success(25.0), now);
        }
        n.set_fixture_capacities_for_test("a", 10.0, 10.0);
        n.add_bytes(&live_i1, 0, 2_000_000); // push current_mbps >= 1 Mbps & pressure >= 0.35
        n.observe(&live_i1, Family::V4, 4, ProbeOutcome::success(180.0), now);

        let snaps = n.snapshot();
        let link_a = snaps.iter().find(|l| l.iface.name == "a").unwrap();
        assert_eq!(link_a.idle_rtt_ms, 20.0);
        assert_eq!(link_a.loaded_rtt_ms, 180.0);
        assert_eq!(link_a.bufferbloat_ms, 160.0);
        assert_eq!(link_a.bufferbloat_grade, "C");
        assert_eq!(link_a.rpm, rpm_for_rtt(180.0));

        // Interactive latency/stability strategy should favor quiet "b" over loaded bloated "a",
        // while "bandwidth" remains unaffected by loaded latency penalty.
        {
            let state = n.lock();
            let la = &state.links["a"];
            let lb = &state.links["b"];
            assert!(
                direction_weight(la, "latency", FlowDirection::Download, now)
                    < direction_weight(lb, "latency", FlowDirection::Download, now)
            );
            assert!(
                direction_weight(la, "stability", FlowDirection::Download, now)
                    < direction_weight(lb, "stability", FlowDirection::Download, now)
            );
            assert!(
                direction_weight(la, "bandwidth", FlowDirection::Download, now)
                    > direction_weight(lb, "bandwidth", FlowDirection::Download, now)
            );
        }

        // Loaded samples older than 300s expire cleanly.
        {
            let mut state = n.lock();
            let future = now + Duration::from_secs(305);
            let (_, loaded, bloat, _, grade) = state.links["a"].bufferbloat_stats(future, 20.0);
            assert_eq!(loaded, 0.0);
            assert_eq!(bloat, 0.0);
            assert!(grade.is_empty());
            let _ = &mut state;
        }
        assert_eq!(bufferbloat_grade_for(2.0), "A+");
        assert_eq!(bufferbloat_grade_for(25.0), "A");
        assert_eq!(bufferbloat_grade_for(50.0), "B");
        assert_eq!(bufferbloat_grade_for(120.0), "C");
        assert_eq!(bufferbloat_grade_for(250.0), "D");
        assert_eq!(bufferbloat_grade_for(500.0), "F");

        // Paired speedtest bufferbloat populates grade & RPM even when idle probes differ,
        // and expires cleanly after SPEEDTEST_BUFFERBLOAT_STALE.
        n.record_speedtest_bufferbloat(&live_i2, 18.0, 38.0);
        let snaps_after_st = n.snapshot();
        let link_b = snaps_after_st.iter().find(|l| l.iface.name == "b").unwrap();
        assert_eq!(link_b.idle_rtt_ms, 18.0);
        assert_eq!(link_b.loaded_rtt_ms, 38.0);
        assert_eq!(link_b.bufferbloat_ms, 20.0);
        assert_eq!(link_b.bufferbloat_grade, "A");
        assert_eq!(link_b.rpm, rpm_for_rtt(38.0));
        {
            let state = n.lock();
            let expired = Instant::now() + SPEEDTEST_BUFFERBLOAT_STALE + Duration::from_secs(5);
            let (_, loaded, bloat, _, grade) = state.links["b"].bufferbloat_stats(expired, 25.0);
            assert_eq!(loaded, 0.0);
            assert_eq!(bloat, 0.0);
            assert!(grade.is_empty());
        }
    }

    #[test]
    fn balanced_strategy_favors_low_latency_over_high_bloat_cellular() {
        let wifi = iface("en0");
        let mut cell = iface("en15");
        cell.hardware_port = "iPhone USB".into();
        cell.cellular = true;
        let (_dir, n) = fixture(vec![wifi, cell]);
        n.set_fixture_admitted("en0", true);
        n.set_fixture_admitted("en15", true);
        let live_wifi = n
            .interfaces()
            .into_iter()
            .find(|i| i.name == "en0")
            .unwrap();
        let live_cell = n
            .interfaces()
            .into_iter()
            .find(|i| i.name == "en15")
            .unwrap();
        let now = Instant::now();
        n.set_fixture_capacities_for_test("en0", 57.0, 5.0);
        n.set_fixture_capacities_for_test("en15", 159.0, 10.0);
        for r in 1..=3 {
            n.observe(&live_wifi, Family::V4, r, ProbeOutcome::success(18.0), now);
            n.observe(&live_cell, Family::V4, r, ProbeOutcome::success(45.0), now);
        }
        // Simulate cellular bloat under prior load.
        n.add_bytes(&live_cell, 0, 2_000_000);
        n.observe(&live_cell, Family::V4, 4, ProbeOutcome::success(240.0), now);

        let state = n.lock();
        let w_wifi = direction_weight(
            &state.links["en0"],
            "balanced",
            FlowDirection::Download,
            now,
        );
        let w_cell = direction_weight(
            &state.links["en15"],
            "balanced",
            FlowDirection::Download,
            now,
        );
        assert!(
            w_wifi > w_cell,
            "balanced should prefer low-latency Wi-Fi ({w_wifi:.2}) over bloated cellular ({w_cell:.2})"
        );
        let bw_wifi = direction_weight(
            &state.links["en0"],
            "bandwidth",
            FlowDirection::Download,
            now,
        );
        let bw_cell = direction_weight(
            &state.links["en15"],
            "bandwidth",
            FlowDirection::Download,
            now,
        );
        assert!(
            bw_cell > bw_wifi,
            "bandwidth should still prefer higher raw capacity ({bw_cell:.2} > {bw_wifi:.2})"
        );
    }

    #[test]
    fn ssid_profiles_preserve_legacy_strategy_and_apply_presets_and_standby() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("profiles.json"),
            r#"{"LegacyWifi":{"strategy":"bandwidth"},"CoffeeRoam":{"preset":"travel"}}"#,
        )
        .unwrap();
        let mut wifi = iface("en0");
        // Non-loopback IP prevents fixture mode from overwriting `network` with CONTROLLED_LOOPBACK.
        wifi.ipv4 = "198.51.100.2".into();
        wifi.ipv6 = vec![];
        wifi.network = "SSID : LegacyWifi".into();
        let mut cell = iface("en7");
        cell.index = 2;
        cell.cellular = true;

        let mut cfg = NetworkConfig::new(dir.path().into());
        cfg.allow_loopback_tests = true;
        cfg.fixed_interfaces = Some(vec![wifi.clone(), cell.clone()]);
        let n = Network::new(cfg).unwrap();
        assert_eq!(n.ssid(), "LegacyWifi");
        assert_eq!(n.strategy(), "bandwidth");
        assert_eq!(n.cellular_policy(), CellularPolicy::Normal);

        wifi.network = "SSID : CoffeeRoam".into();
        n.replace_interfaces_for_test(vec![wifi.clone(), cell.clone()]);
        assert_eq!(n.ssid(), "CoffeeRoam");
        assert_eq!(n.active_profile_preset().as_deref(), Some("travel"));
        assert_eq!(n.cellular_policy(), CellularPolicy::BlockBulk);

        // Home preset sets CellularPolicy::Standby so usable cellular goes standby when Wi-Fi is usable.
        std::fs::write(
            dir.path().join("profiles.json"),
            r#"{"HomeWifi":{"preset":"home"}}"#,
        )
        .unwrap();
        wifi.network = "SSID : HomeWifi".into();
        n.replace_interfaces_for_test(vec![wifi, cell]);
        {
            let now = Instant::now();
            let mut state = n.lock();
            if let Some(link) = state.links.get_mut("en0") {
                link.v4.admitted = true;
                link.v4.phase = Phase::Active;
                link.v4.last_proof = Some(now);
            }
        }
        n.set_fixture_admitted("en7", true);
        let snaps = n.snapshot();
        let en7 = snaps.iter().find(|l| l.iface.name == "en7").unwrap();
        assert!(en7.standby);
    }

    #[test]
    fn reconnected_link_inherits_warm_capacity_prior_from_disk_cache() {
        let dir = tempfile::tempdir().unwrap();
        let mut wifi = iface("en0");
        wifi.ipv4 = "198.51.100.10".into();
        wifi.ipv6 = vec![];
        wifi.gateway = "198.51.100.1".into();
        wifi.hardware_port = "Wi-Fi".into();
        wifi.network = "SSID : StudioFiber".into();

        // Pre-seed disk cache using hashed identity.
        let key = network_capacity_key(&wifi, Some("StudioFiber"));
        let mut seed = CapacityCache::default();
        seed.update_authoritative(&key, Some(200.0), Some(80.0), capacity::now_unix());
        seed.save(dir.path()).unwrap();

        let mut cfg = NetworkConfig::new(dir.path().into());
        cfg.allow_loopback_tests = true;
        cfg.fixed_interfaces = Some(vec![wifi.clone()]);
        let n = Network::new(cfg).unwrap();
        let now = Instant::now();
        {
            let state = n.lock();
            let link = state.links.get("en0").unwrap();
            assert!(link.down_metrics.capacity(now).is_none());
            let down_cap = link.direction_capacity(FlowDirection::Download, now);
            let up_cap = link.direction_capacity(FlowDirection::Upload, now);
            assert!(down_cap > 150.0, "expected warm down prior, got {down_cap}");
            assert!(up_cap > 60.0, "expected warm up prior, got {up_cap}");
        }
        // Public snapshot exposes warm cached capacity instead of 0.0 when idle.
        let snap = n.snapshot();
        let en0 = snap.iter().find(|l| l.iface.name == "en0").unwrap();
        assert!(en0.down_bandwidth_known && en0.up_bandwidth_known);
        assert!(en0.down_bw_mbps > 150.0 && en0.up_bw_mbps > 60.0);

        // Authoritative speedtest measurement updates live and disk cache.
        n.record_speedtest_capacity(&en0.iface, 100.0, 40.0);
        n.persist().unwrap();
        let reloaded = CapacityCache::load(dir.path());
        let (cached_d, cached_u) = reloaded.get(&key, capacity::now_unix()).unwrap();
        assert!((cached_d.unwrap() - 165.0).abs() < 0.1);
        assert!((cached_u.unwrap() - 66.0).abs() < 0.1);
    }
}
