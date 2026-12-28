use serde::{Deserialize, Serialize};

/// Maximum age of authenticated health evidence accepted by the core.
pub const HEALTH_PROOF_FRESHNESS: std::time::Duration = std::time::Duration::from_secs(25);

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Interface {
    pub name: String,
    pub hardware_port: String,
    pub index: u32,
    #[serde(default)]
    pub ipv4: String,
    #[serde(default)]
    pub ipv6: Vec<String>,
    #[serde(default)]
    pub gateway: String,
    #[serde(default)]
    pub dns: Vec<String>,
    #[serde(default)]
    pub network: String,
    #[serde(default)]
    pub epoch: u64,
    #[serde(default)]
    pub cellular: bool,
}

/// Map measured bufferbloat delta in ms to a letter grade.
pub fn bufferbloat_grade_for(bloat_ms: f64) -> &'static str {
    if !bloat_ms.is_finite() || bloat_ms < 5.0 {
        "A+"
    } else if bloat_ms < 30.0 {
        "A"
    } else if bloat_ms < 60.0 {
        "B"
    } else if bloat_ms < 200.0 {
        "C"
    } else if bloat_ms < 400.0 {
        "D"
    } else {
        "F"
    }
}

/// Convert round-trip latency in ms into responsiveness (round-trips per minute).
pub fn rpm_for_rtt(rtt_ms: f64) -> u32 {
    if !rtt_ms.is_finite() || rtt_ms <= 0.0 {
        return 0;
    }
    (60_000.0 / rtt_ms.max(5.0)).round().clamp(1.0, 12_000.0) as u32
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LinkStatus {
    #[serde(flatten)]
    pub iface: Interface,
    pub health: String,
    pub reason: String,
    pub sample_age_ms: i64,
    pub proof_age_ms: i64,
    pub last_round_id: u64,
    pub next_probe_ms: u64,
    pub retry_after_ms: u64,
    pub rtt_ms: f64,
    pub jitter_ms: f64,
    pub loss: f64,
    pub score: f64,
    pub samples: usize,
    pub bw_mbps: f64,
    pub bandwidth_known: bool,
    pub bandwidth_age_ms: i64,
    /// Observed payload capacity, independently learned in each direction.
    #[serde(default)]
    pub up_bw_mbps: f64,
    #[serde(default)]
    pub down_bw_mbps: f64,
    #[serde(default)]
    pub up_bandwidth_known: bool,
    #[serde(default)]
    pub down_bandwidth_known: bool,
    /// User payload averaged over the most recent two seconds.
    #[serde(default)]
    pub up_mbps: f64,
    #[serde(default)]
    pub down_mbps: f64,
    pub quarantined: bool,
    pub standby: bool,
    pub eligible: bool,
    /// Proven beyond a suspect-only state; may include standby.
    #[serde(default)]
    pub automatic_eligible: bool,
    pub bulk_eligible: bool,
    pub active_flows: u64,
    pub used_bytes: u64,
    pub up_bytes: u64,
    pub down_bytes: u64,
    pub share_pct: f64,
    pub bytes_share_pct: Option<f64>,
    pub conn_share_pct: Option<f64>,
    #[serde(default)]
    pub ipv4_health: String,
    #[serde(default)]
    pub ipv6_health: String,
    #[serde(default)]
    pub ipv4_proof_age_ms: i64,
    #[serde(default)]
    pub ipv6_proof_age_ms: i64,
    #[serde(default)]
    pub ipv4_probe_error: String,
    #[serde(default)]
    pub ipv6_probe_error: String,
    #[serde(default)]
    pub idle_rtt_ms: f64,
    #[serde(default)]
    pub loaded_rtt_ms: f64,
    #[serde(default)]
    pub bufferbloat_ms: f64,
    #[serde(default)]
    pub rpm: u32,
    #[serde(default)]
    pub bufferbloat_grade: String,
}

#[derive(Debug, Clone)]
pub struct NetworkConfig {
    pub config_dir: std::path::PathBuf,
    pub strategy: String,
    pub probe_timeout: std::time::Duration,
    pub discovery_interval: std::time::Duration,
    pub fixed_interfaces: Option<Vec<Interface>>,
    pub allow_loopback_tests: bool,
}

impl NetworkConfig {
    pub fn new(config_dir: std::path::PathBuf) -> Self {
        Self {
            config_dir,
            strategy: "balanced".into(),
            probe_timeout: std::time::Duration::from_secs(5),
            discovery_interval: std::time::Duration::from_secs(30),
            fixed_interfaces: None,
            allow_loopback_tests: false,
        }
    }
}
