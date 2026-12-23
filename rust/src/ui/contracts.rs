//! Presentation contracts and the fail-open decision policy, independent of AppKit.
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

fn bool_or_false<'de, D: serde::Deserializer<'de>>(d: D) -> Result<bool, D::Error> {
    Ok(Option::<bool>::deserialize(d)?.unwrap_or_default())
}
fn string_or_empty<'de, D: serde::Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    Ok(Option::<String>::deserialize(d)?.unwrap_or_default())
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct IfaceStatus {
    pub name: String,
    pub index: Option<u32>,
    pub hardware_port: String,
    pub ipv4: String,
    #[serde(default, deserialize_with = "string_or_empty")]
    pub gateway: String,
    #[serde(default, deserialize_with = "string_or_empty")]
    pub network: String,
    #[serde(default)]
    pub dns: Vec<String>,
    pub rtt_ms: f64,
    pub loss: f64,
    pub samples: u64,
    pub bw_mbps: Option<f64>,
    #[serde(default, deserialize_with = "bool_or_false")]
    pub quarantined: bool,
    #[serde(default, deserialize_with = "bool_or_false")]
    pub standby: bool,
    #[serde(default, deserialize_with = "string_or_empty")]
    pub health: String,
    pub ipv4_health: Option<String>,
    pub ipv6_health: Option<String>,
    pub ipv4_probe_error: Option<String>,
    pub ipv6_probe_error: Option<String>,
    pub sample_age_ms: Option<i64>,
    pub proof_age_ms: Option<i64>,
    pub reason: Option<String>,
    pub bandwidth_known: Option<bool>,
    pub up_bw_mbps: Option<f64>,
    pub down_bw_mbps: Option<f64>,
    pub up_bandwidth_known: Option<bool>,
    pub down_bandwidth_known: Option<bool>,
    pub bulk_eligible: Option<bool>,
    pub automatic_eligible: Option<bool>,
    pub eligible: Option<bool>,
    pub retry_after_ms: Option<u64>,
    pub share_pct: Option<f64>,
    pub up_bytes: Option<u64>,
    pub down_bytes: Option<u64>,
    pub bytes_share_pct: Option<f64>,
    pub conn_share_pct: Option<f64>,
    #[serde(default)]
    pub up_mbps: Option<f64>,
    #[serde(default)]
    pub down_mbps: Option<f64>,
    #[serde(default)]
    pub jitter_ms: Option<f64>,
    #[serde(default)]
    pub active_flows: Option<u64>,
    #[serde(default, deserialize_with = "bool_or_false")]
    pub cellular: bool,
    #[serde(default)]
    pub used_bytes: Option<u64>,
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

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Lang {
    #[default]
    En,
    It,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum UiLanguage {
    #[default]
    Auto,
    En,
    It,
}

impl UiLanguage {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::En => "en",
            Self::It => "it",
        }
    }
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "it" => Self::It,
            "en" => Self::En,
            _ => Self::Auto,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PanelTab {
    #[default]
    Overview,
    Links,
    Rules,
    Settings,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UpdateBanner {
    pub tag: String,
    pub html_url: String,
    pub installing: bool,
    pub stage: crate::control::update::UpdateStage,
    pub progress_label: Option<String>,
}
impl IfaceStatus {
    pub fn port(&self) -> &str {
        if self.hardware_port.is_empty() {
            &self.name
        } else {
            &self.hardware_port
        }
    }
    pub fn active(&self) -> bool {
        self.index.unwrap_or(1) > 0
    }
    pub fn usable(&self) -> bool {
        if !self.active() || self.quarantined {
            return false;
        }
        match self.health.as_str() {
            // Only the engine can readmit a link during the stability window.
            "recovering" => self.automatic_eligible == Some(true),
            "" | "active" => self
                .automatic_eligible
                .or(self.bulk_eligible)
                .unwrap_or_else(|| {
                    self.samples >= 3
                        && self.loss < 0.45
                        && self.sample_age_ms.is_none_or(|a| (0..=4000).contains(&a))
                }),
            _ => false,
        }
    }
    pub fn healthy(&self) -> bool {
        self.usable()
    }
    pub fn wifi_timed_out(&self) -> bool {
        self.active()
            && self.hardware_port == "Wi-Fi"
            && self.bulk_eligible == Some(false)
            && matches!(self.health.as_str(), "probing" | "suspect" | "quarantined")
            && self.samples >= 3
            && self.proof_age_ms.is_some_and(|age| {
                if age < 0 {
                    self.loss == 1.0
                } else {
                    age >= 30_000
                }
            })
            && [&self.ipv4_probe_error, &self.ipv6_probe_error]
                .into_iter()
                .flatten()
                .any(|error| error.split('+').any(|code| code == "timeout"))
    }
    pub fn quality(&self) -> f64 {
        let latency = if self.rtt_ms <= 0. {
            0.4
        } else {
            (1. - (self.rtt_ms - 10.) / 300.).clamp(0., 1.)
        };
        (latency * 0.55 + (1. - self.loss * 2.).max(0.) * 0.45).clamp(0., 1.)
    }
    pub fn evidence(&self) -> Option<String> {
        self.evidence_in(Lang::It)
    }
    pub fn evidence_in(&self, lang: Lang) -> Option<String> {
        if self.quarantined {
            return Some(match (lang, self.retry_after_ms.filter(|v| *v > 0)) {
                (Lang::It, Some(v)) => format!(
                    "Internet non verificato. Riprovo tra {} s. Accesso locale non bloccato.",
                    v.div_ceil(1000)
                ),
                (Lang::It, None) => {
                    "Internet non verificato. Controllo il rientro; accesso locale non bloccato."
                        .into()
                }
                (Lang::En, Some(v)) => format!(
                    "Internet unverified. Retrying in {}s. Local subnet access remains open.",
                    v.div_ceil(1000)
                ),
                (Lang::En, None) => {
                    "Internet unverified. Checking recovery; local subnet access remains open."
                        .into()
                }
            });
        }
        if self.health == "recovering" && self.usable() {
            return Some(match lang {
                Lang::It => "Internet verificato. Controllo la stabilità.".into(),
                Lang::En => "Internet verified. Checking stability.".into(),
            });
        }
        if ["probing", "suspect", "recovering"].contains(&self.health.as_str()) {
            return Some(match lang {
                Lang::It => "Verifico Internet su questa rete".into(),
                Lang::En => "Verifying Internet connectivity on this link".into(),
            });
        }
        if self.standby && self.automatic_eligible == Some(true) {
            return Some(match lang {
                Lang::It => "Disponibile per traffico automatico".into(),
                Lang::En => "Available for automatic balancing".into(),
            });
        }
        if self.standby && self.automatic_eligible.is_none() && self.bulk_eligible == Some(true) {
            return Some(match lang {
                Lang::It => "Pronta per download e recupero".into(),
                Lang::En => "Ready for parallel downloads and failover".into(),
            });
        }
        self.proof_age_ms.filter(|v| *v >= 0).map(|v| match lang {
            Lang::It => format!("Internet verificato {} s fa", v / 1000),
            Lang::En => format!("Verified {}s ago", v / 1000),
        })
    }
    pub fn capacity(&self) -> Option<String> {
        self.capacity_in(Lang::It)
    }
    pub fn capacity_in(&self, lang: Lang) -> Option<String> {
        let value = |n: Option<f64>, known: Option<bool>| match n
            .filter(|v| known != Some(false) && v.is_finite() && *v > 0.)
        {
            Some(v) if v >= 10. => format!("{v:.0} Mbps"),
            Some(v) => format!("{v:.1} Mbps"),
            _ => match lang {
                Lang::It => "in misura".into(),
                Lang::En => "measuring".into(),
            },
        };
        if self.up_bw_mbps.is_some()
            || self.down_bw_mbps.is_some()
            || self.up_bandwidth_known.is_some()
            || self.down_bandwidth_known.is_some()
        {
            return Some(format!(
                "{} · ↓ {} · ↑ {}",
                match lang {
                    Lang::It => "Capacità osservata",
                    Lang::En => "Observed capacity",
                },
                value(self.down_bw_mbps, self.down_bandwidth_known),
                value(self.up_bw_mbps, self.up_bandwidth_known)
            ));
        }
        if self.bw_mbps.is_some_and(|v| v.is_finite() && v > 0.)
            && self.bandwidth_known != Some(false)
        {
            return Some(format!(
                "{} · {}",
                match lang {
                    Lang::It => "Capacità osservata",
                    Lang::En => "Observed capacity",
                },
                value(self.bw_mbps, self.bandwidth_known)
            ));
        }
        (self.bandwidth_known == Some(false)).then(|| match lang {
            Lang::It => "Capacità in misura".into(),
            Lang::En => "Capacity measuring".into(),
        })
    }
    pub fn probe_error(&self) -> Option<String> {
        self.probe_error_in(Lang::It)
    }
    pub fn probe_error_in(&self, lang: Lang) -> Option<String> {
        if self.usable()
            || (!self.quarantined && (self.health.is_empty() || self.health == "active"))
        {
            return None;
        }
        let mut families = vec![];
        for (name, state, error) in [
            ("IPv4", &self.ipv4_health, &self.ipv4_probe_error),
            ("IPv6", &self.ipv6_health, &self.ipv6_probe_error),
        ] {
            if state
                .as_deref()
                .is_some_and(|s| s == "active" || s == "unavailable")
            {
                continue;
            }
            let mut reasons = vec![];
            for code in error
                .as_deref()
                .unwrap_or("")
                .split('+')
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let reason = match (lang, code) {
                    (Lang::It, "dns") => "DNS non disponibile",
                    (Lang::It, "tls") => "verifica TLS non riuscita",
                    (Lang::It, "timeout") => "tempo di attesa scaduto",
                    (Lang::It, "payload") => "risposta Internet non valida",
                    (Lang::It, "interface") => "interfaccia non disponibile",
                    (Lang::It, "transport") => "connessione non riuscita",
                    (Lang::It, _) => "verifica non riuscita",
                    (Lang::En, "dns") => "DNS unavailable",
                    (Lang::En, "tls") => "TLS verification failed",
                    (Lang::En, "timeout") => "timed out",
                    (Lang::En, "payload") => "invalid HTTPS payload",
                    (Lang::En, "interface") => "interface unavailable",
                    (Lang::En, "transport") => "connection failed",
                    (Lang::En, _) => "check failed",
                };
                if !reasons.contains(&reason) {
                    reasons.push(reason);
                }
            }
            if !reasons.is_empty() {
                families.push(format!("{name}: {}", reasons.join(", ")));
            }
        }
        (!families.is_empty()).then(|| {
            let prefix = match lang {
                Lang::It => "Ultima prova fallita",
                Lang::En => "Last probe failed",
            };
            format!("{prefix} · {}", families.join(" · "))
        })
    }
}
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct TopAppStat {
    #[serde(default)]
    pub app: String,
    #[serde(default)]
    pub up_bytes: u64,
    #[serde(default)]
    pub down_bytes: u64,
    #[serde(default)]
    pub total_bytes: u64,
    #[serde(default)]
    pub cellular_bytes: u64,
    #[serde(default)]
    pub connections: u64,
    #[serde(default)]
    pub blocked: u64,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct Telemetry {
    pub started_at: String,
    pub window_seconds: u64,
    pub attempts: u64,
    pub successes: u64,
    pub failures: u64,
    pub recovered: u64,
    pub hedge_wins: u64,
    pub cancelled: u64,
    pub blocked: u64,
    pub last_recovery_ms: Option<f64>,
    #[serde(default)]
    pub top_apps: Vec<TopAppStat>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct CallShieldView {
    #[serde(default)]
    pub mode: String,
    #[serde(default)]
    pub effective_mode: String,
    #[serde(default)]
    pub active: bool,
    #[serde(default)]
    pub reasons: Vec<String>,
    #[serde(default)]
    pub detected_apps: Vec<String>,
    #[serde(default)]
    pub mic_active: bool,
    #[serde(default)]
    pub preferred_iface: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct BudgetIfaceView {
    #[serde(default)]
    pub matched_key: Option<String>,
    #[serde(default)]
    pub stage: String,
    #[serde(default)]
    pub hard_pause_bulk: bool,
    #[serde(default)]
    pub daily_used_bytes: u64,
    #[serde(default)]
    pub daily_limit_bytes: Option<u64>,
    #[serde(default)]
    pub daily_pct: Option<f64>,
    #[serde(default)]
    pub period_used_bytes: u64,
    #[serde(default)]
    pub monthly_limit_bytes: Option<u64>,
    #[serde(default)]
    pub monthly_pct: Option<f64>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct BudgetSummaryView {
    #[serde(default)]
    pub day: Option<String>,
    #[serde(default)]
    pub interfaces: BTreeMap<String, BudgetIfaceView>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct SpeedtestLinkView {
    #[serde(default)]
    pub iface: String,
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub cellular: bool,
    #[serde(default)]
    pub single_mbps: f64,
    #[serde(default)]
    pub aggregate_mbps: f64,
    #[serde(default)]
    pub upload_mbps: f64,
    #[serde(default)]
    pub idle_rtt_ms: f64,
    #[serde(default)]
    pub loaded_rtt_ms: f64,
    #[serde(default)]
    pub rpm: u32,
    #[serde(default)]
    pub bufferbloat_grade: String,
    #[serde(default)]
    pub provider: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct SpeedtestView {
    #[serde(default)]
    pub state: String,
    #[serde(default)]
    pub stage: String,
    #[serde(default)]
    pub current_iface: Option<String>,
    #[serde(default)]
    pub sum_single_mbps: f64,
    #[serde(default)]
    pub aggregate_mbps: f64,
    #[serde(default)]
    pub aggregate_upload_mbps: f64,
    #[serde(default)]
    pub progress_pct: u8,
    #[serde(default)]
    pub provider: Option<String>,
    #[serde(default)]
    pub speedup_factor: Option<f64>,
    #[serde(default)]
    pub markdown_card: String,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub links: Vec<SpeedtestLinkView>,
}
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct RouteProtectionStatus {
    #[serde(default, deserialize_with = "bool_or_false")]
    pub enabled: bool,
    #[serde(default, deserialize_with = "bool_or_false")]
    pub active: bool,
    #[serde(default, deserialize_with = "string_or_empty")]
    pub reason: String,
    #[serde(default, deserialize_with = "string_or_empty")]
    pub native_iface: String,
}
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct Status {
    pub rtt_metric: Option<String>,
    pub ifaces: Vec<IfaceStatus>,
    #[serde(default, deserialize_with = "bool_or_false")]
    pub iphone_usb_without_address: bool,
    #[serde(default, deserialize_with = "bool_or_false")]
    pub dns_fallback: bool,
    pub telemetry: Option<Telemetry>,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub strategy: Option<String>,
    #[serde(default)]
    pub route_protection: Option<RouteProtectionStatus>,
    #[serde(default)]
    pub socks_proxy: Option<String>,
    #[serde(default)]
    pub http_proxy: Option<String>,
    #[serde(default)]
    pub ssid: Option<String>,
    #[serde(default)]
    pub active_profile_preset: Option<String>,
    #[serde(default)]
    pub cellular_policy: Option<String>,
    #[serde(default)]
    pub call_shield: Option<CallShieldView>,
    #[serde(default)]
    pub budgets: Option<BudgetSummaryView>,
    #[serde(default)]
    pub recovered_today: u64,
    #[serde(default)]
    pub hedge_wins_today: u64,
}
impl Status {
    pub fn active(&self) -> Vec<IfaceStatus> {
        let mut links: Vec<_> = self.ifaces.iter().filter(|i| i.active()).cloned().collect();
        links.sort_by(|a, b| b.bw_mbps.unwrap_or(0.).total_cmp(&a.bw_mbps.unwrap_or(0.)));
        links
    }
    pub fn healthy(&self) -> usize {
        self.ifaces
            .iter()
            .filter(|i| i.active() && i.healthy())
            .count()
    }
    pub fn live_down_mbps(&self) -> f64 {
        self.ifaces
            .iter()
            .filter(|i| i.active())
            .filter_map(|i| i.down_mbps.filter(|v| v.is_finite() && *v > 0.))
            .sum()
    }
    pub fn live_up_mbps(&self) -> f64 {
        self.ifaces
            .iter()
            .filter(|i| i.active())
            .filter_map(|i| i.up_mbps.filter(|v| v.is_finite() && *v > 0.))
            .sum()
    }
    pub fn latency_label(&self) -> &str {
        self.latency_label_in(Lang::It)
    }
    pub fn latency_label_in(&self, lang: Lang) -> &str {
        if self.rtt_metric.as_deref() == Some("https_data_transfer") {
            match lang {
                Lang::It => "dati HTTPS",
                Lang::En => "HTTPS RTT",
            }
        } else {
            "ping"
        }
    }
}
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum Preference {
    #[default]
    Automatic,
    On,
    Off,
}
#[derive(Clone, Debug)]
pub struct CoordinatorState {
    pub generation: u64,
    pub proxy: String,
    pub preference: Preference,
    pub consistent: bool,
    pub seconds_since_safety: f64,
    pub retry_after_s: f64,
    pub rearms_in_window: usize,
    pub max_rearms: usize,
    pub safety_window_s: f64,
    pub available: bool,
}
impl Default for CoordinatorState {
    fn default() -> Self {
        Self {
            generation: 0,
            proxy: "off".into(),
            preference: Preference::Automatic,
            consistent: true,
            seconds_since_safety: f64::INFINITY,
            retry_after_s: 0.,
            rearms_in_window: 0,
            max_rearms: 3,
            safety_window_s: 300.,
            available: false,
        }
    }
}
pub fn coordinator_state(raw: &str) -> Option<CoordinatorState> {
    let v: serde_json::Value = serde_json::from_str(raw).ok()?;
    let mut state = CoordinatorState {
        generation: v.get("generation")?.as_u64()?,
        proxy: v.get("proxy")?.as_str()?.into(),
        consistent: v.get("consistent")?.as_bool()?,
        available: true,
        ..Default::default()
    };
    state.preference = match v.get("preference").and_then(|x| x.as_str()) {
        Some("on") => Preference::On,
        Some("off") => Preference::Off,
        _ => Preference::Automatic,
    };
    state.seconds_since_safety = v
        .get("seconds_since_safety")
        .and_then(|x| x.as_f64())
        .filter(|v| *v < 1e8)
        .unwrap_or(f64::INFINITY);
    state.retry_after_s = v
        .get("retry_after_s")
        .and_then(|x| x.as_f64())
        .unwrap_or(0.);
    state.rearms_in_window = v
        .get("rearms_in_window")
        .and_then(|x| x.as_u64())
        .unwrap_or(0) as usize;
    state.max_rearms = v.get("max_rearms").and_then(|x| x.as_u64()).unwrap_or(3) as usize;
    state.safety_window_s = v
        .get("safety_window_s")
        .and_then(|x| x.as_f64())
        .unwrap_or(300.);
    Some(state)
}
#[derive(Clone, Debug, Default)]
pub struct Signals {
    pub paths: usize,
    pub daemon: bool,
    pub proxy_ok: bool,
    pub direct_ok: bool,
    pub by_ip: bool,
    pub captive: bool,
}
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Transition {
    Enable,
    Disable,
    Keep,
}
#[derive(Clone, Debug, PartialEq)]
pub struct Decision {
    pub action: Transition,
    pub mode: String,
    pub net_state: String,
}
#[derive(Clone, Debug)]
pub struct DecisionInput {
    pub proxy_enabled: bool,
    pub since_switch: f64,
    pub failure_rounds: usize,
    pub healthy_rounds: usize,
    pub since_safety: f64,
    pub rearms: usize,
    pub retry_after: Option<f64>,
    pub preference: Preference,
}
impl Default for DecisionInput {
    fn default() -> Self {
        Self {
            proxy_enabled: false,
            since_switch: f64::INFINITY,
            failure_rounds: usize::MAX,
            healthy_rounds: usize::MAX,
            since_safety: f64::INFINITY,
            rearms: 0,
            retry_after: None,
            preference: Preference::Automatic,
        }
    }
}
pub fn decide_network(s: &Signals, i: &DecisionInput) -> Decision {
    let keep = |mode: &str, state: &str| Decision {
        action: Transition::Keep,
        mode: mode.into(),
        net_state: state.into(),
    };
    let off = |mode: &str, state: &str| Decision {
        action: if i.proxy_enabled {
            Transition::Disable
        } else {
            Transition::Keep
        },
        mode: mode.into(),
        net_state: state.into(),
    };
    let on = |mode: &str| {
        if i.proxy_enabled {
            return keep(mode, "open");
        }
        let net = if s.direct_ok { "open" } else { "unknown" };
        let delay = match i.rearms {
            0 => 30.,
            1 => 120.,
            _ => 300.,
        };
        let wait = i
            .retry_after
            .unwrap_or_else(|| (delay - i.since_safety).max(0.));
        if wait > 0. {
            return keep("attesa", net);
        }
        if i.healthy_rounds < 2 {
            return keep("verifica", net);
        }
        if i.since_switch >= 8. {
            return Decision {
                action: Transition::Enable,
                mode: mode.into(),
                net_state: "open".into(),
            };
        }
        keep("fallback", net)
    };
    if i.preference == Preference::Off {
        return off(
            "manual-off",
            if s.captive {
                "captive"
            } else if s.direct_ok {
                "open"
            } else {
                "offline"
            },
        );
    }
    // Captive portals must always fail open when no proven second path exists so
    // the user can complete login directly over the captive link.
    if s.captive {
        if s.paths >= 2 && i.preference == Preference::On && s.daemon && s.proxy_ok {
            let mut d = on("balanced");
            d.net_state = "captive".into();
            return d;
        }
        if s.paths >= 2 && s.proxy_ok && !s.direct_ok {
            return keep("captive", "captive");
        }
        return off("captive", "captive");
    }
    if !s.daemon {
        return off(
            if s.direct_ok { "fallback" } else { "offline" },
            if s.direct_ok { "open" } else { "offline" },
        );
    }
    // With fewer than two proven paths, never enable balancing. If direct
    // access is verified, return to it; otherwise preserve the existing path
    // rather than interrupting the user's only potential connectivity.
    if s.paths < 2 {
        return if s.direct_ok {
            off("direct", "open")
        } else {
            keep("verifica", "unknown")
        };
    }
    if s.proxy_ok {
        return on("balanced");
    }
    if s.direct_ok {
        if i.proxy_enabled && i.failure_rounds < 2 {
            return keep("verifica", "unknown");
        }
        return off("fallback", "open");
    }
    if s.by_ip {
        return keep(
            if i.proxy_enabled {
                "dns-fallback"
            } else {
                "verifica"
            },
            "unknown",
        );
    }
    keep("verifica", "unknown")
}
pub fn should_apply_auto_decision(decision: &Decision, coord: &CoordinatorState) -> bool {
    decision.action != Transition::Keep && coord.available
}
pub fn captive_response(raw: &str) -> &'static str {
    let (body, code) = raw.trim().rsplit_once('\n').unwrap_or(("", raw.trim()));
    if code == "200"
        && body.trim() == "<HTML><HEAD><TITLE>Success</TITLE></HEAD><BODY>Success</BODY></HTML>"
    {
        "open"
    } else if ["200", "301", "302", "303", "307", "308"].contains(&code) {
        "captive"
    } else {
        "offline"
    }
}
pub fn portal_url(raw: &str) -> Option<url::Url> {
    let raw = raw.trim();
    let (redirect, code) = raw.rsplit_once('\n').unwrap_or(("", raw));
    if !(200..400).contains(&code.parse::<u16>().ok()?) {
        return None;
    }
    let u = url::Url::parse(if redirect.trim().is_empty() {
        "http://captive.apple.com/hotspot-detect.html"
    } else {
        redirect.trim()
    })
    .ok()?;
    (matches!(u.scheme(), "http" | "https")
        && u.host_str().is_some()
        && u.username().is_empty()
        && u.password().is_none())
    .then_some(u)
}
pub fn keep_captive(previous: bool, state: &str) -> bool {
    state == "captive" || previous && state == "offline"
}
pub fn connectivity_proof(status: i32, raw: &str) -> bool {
    if status != 0 {
        return false;
    }
    let Ok(v) = serde_json::from_str::<serde_json::Value>(raw) else {
        return false;
    };
    v.get("reachable").and_then(|v| v.as_bool()) == Some(true)
        && v.get("target")
            .and_then(|v| v.as_str())
            .is_some_and(|s| !s.is_empty())
}
pub fn first_line(s: &str) -> &str {
    s.trim().lines().next().unwrap_or("")
}
pub fn bytes(n: u64) -> String {
    let mut v = n as f64;
    let units = ["B", "KB", "MB", "GB", "TB"];
    let mut i = 0;
    while v >= 1024. && i < 4 {
        v /= 1024.;
        i += 1;
    }
    if i == 0 {
        format!("{v:.0}{}", units[i])
    } else {
        format!("{v:.1}{}", units[i])
    }
}
pub fn retry_text(seconds: f64) -> String {
    retry_text_in(seconds, Lang::It)
}
pub fn retry_text_in(seconds: f64, lang: Lang) -> String {
    let s = seconds.max(0.).ceil() as u64;
    if s == 0 {
        return match lang {
            Lang::It => "Verifica della connessione del proxy in corso.".into(),
            Lang::En => "Verifying proxy connectivity…".into(),
        };
    }
    let wait = if s < 60 {
        format!("{s} s")
    } else if s.is_multiple_of(60) {
        format!("{} min", s / 60)
    } else {
        format!("{} min {} s", s / 60, s % 60)
    };
    match lang {
        Lang::It => format!("Proxy sospeso dopo ripetuti errori. Prossima verifica tra {wait}."),
        Lang::En => format!("Proxy paused after repeated errors. Next check in {wait}."),
    }
}
pub fn mode_label(mode: &str) -> &str {
    mode_label_in(mode, Lang::It)
}
pub fn mode_label_in(mode: &str, lang: Lang) -> &str {
    match (lang, mode) {
        (Lang::It, "balanced") => "Bilanciato",
        (Lang::It, "proxy-on") => "Proxy attivo",
        (Lang::It, "manual-off") => "Spento",
        (Lang::It, "direct") => "Diretto",
        (Lang::It, "fallback") => "Fallback",
        (Lang::It, "dns-fallback") => "DNS salvato",
        (Lang::It, "captive") => "Login rete",
        (Lang::It, "offline") => "Offline",
        (Lang::It, "verifica") => "Verifica rete",
        (Lang::It, "attesa") => "Attesa",
        (Lang::En, "balanced") => "Balanced",
        (Lang::En, "proxy-on") => "Proxy Active",
        (Lang::En, "manual-off") => "Manual Off",
        (Lang::En, "direct") => "Direct",
        (Lang::En, "fallback") => "Direct Fallback",
        (Lang::En, "dns-fallback") => "Saved DNS",
        (Lang::En, "captive") => "Login Required",
        (Lang::En, "offline") => "Offline",
        (Lang::En, "verifica") => "Verifying",
        (Lang::En, "attesa") => "Cooldown",
        (_, other) => other,
    }
}
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct DownloadPath {
    pub completed_bytes: u64,
    pub network_bytes: u64,
    pub retry_bytes: u64,
    pub speed_mbps: f64,
    pub network_speed_mbps: f64,
}
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct DownloadJob {
    pub id: String,
    pub state: String,
    pub url_host: String,
    pub output: String,
    pub total_bytes: u64,
    pub completed_bytes: u64,
    pub network_bytes: u64,
    pub retry_bytes: u64,
    pub speed_mbps: f64,
    pub per_interface: BTreeMap<String, DownloadPath>,
    pub error: Option<String>,
    pub sha256: Option<String>,
    pub transfer_mode: String,
    #[serde(default)]
    pub hedged_chunks: u64,
    #[serde(default)]
    pub resumed_bytes: u64,
}
impl DownloadJob {
    pub fn finished(&self) -> bool {
        matches!(self.state.as_str(), "completed" | "failed" | "cancelled")
    }
    pub fn progress(&self) -> f64 {
        if self.total_bytes > 0 {
            (self.completed_bytes as f64 / self.total_bytes as f64).min(1.)
        } else {
            0.
        }
    }
    pub fn title(&self) -> String {
        std::path::Path::new(&self.output)
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned()
    }
    pub fn state_label(&self) -> &str {
        self.state_label_in(Lang::It)
    }
    pub fn state_label_in(&self, lang: Lang) -> &str {
        match (lang, self.state.as_str()) {
            (Lang::It, "queued") => "In coda",
            (Lang::It, "running") => "Download in corso",
            (Lang::It, "verifying") => "Verifico il file",
            (Lang::It, "publishing") => "Salvo il file verificato",
            (Lang::It, "pausing") => "Sospensione",
            (Lang::It, "paused") => "In pausa",
            (Lang::It, "cancelling") => "Annullamento",
            (Lang::It, "completed") => "Completato e verificato",
            (Lang::It, "cancelled") => "Annullato",
            (Lang::It, "failed") => "Non completato",
            (Lang::It, _) => "In preparazione",
            (Lang::En, "queued") => "Queued",
            (Lang::En, "running") => "Downloading",
            (Lang::En, "verifying") => "Verifying integrity",
            (Lang::En, "publishing") => "Saving verified file",
            (Lang::En, "pausing") => "Pausing",
            (Lang::En, "paused") => "Paused",
            (Lang::En, "cancelling") => "Cancelling",
            (Lang::En, "completed") => "Completed & verified",
            (Lang::En, "cancelled") => "Cancelled",
            (Lang::En, "failed") => "Failed",
            (Lang::En, _) => "Preparing",
        }
    }
    pub fn mode_label(&self) -> Option<&str> {
        self.mode_label_in(Lang::It)
    }
    pub fn mode_label_in(&self, lang: Lang) -> Option<&str> {
        match (lang, self.transfer_mode.as_str()) {
            (Lang::It, "parallel_ranges") => Some("Trasferimento parallelo sulle reti verificate"),
            (Lang::It, "single_stream_no_strong_validator") => {
                Some("Flusso singolo: il server non garantisce una versione stabile per i blocchi")
            }
            (Lang::It, "single_stream_server_no_ranges") => {
                Some("Flusso singolo: il server non supporta gli intervalli")
            }
            (Lang::En, "parallel_ranges") => Some("Parallel range transfer across verified links"),
            (Lang::En, "single_stream_no_strong_validator") => {
                Some("Single stream: server does not provide a strong validator for safe chunks")
            }
            (Lang::En, "single_stream_server_no_ranges") => {
                Some("Single stream: server does not support HTTP Byte Ranges")
            }
            _ => None,
        }
    }
}
