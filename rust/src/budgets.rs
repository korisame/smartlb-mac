//! Metered daily/monthly interface budgets and cellular data-protection policies.
use crate::{
    control,
    model::{Interface, LinkStatus},
    network::CellularPolicy,
    telemetry::Telemetry,
};
use chrono::{Datelike, Local, NaiveDate};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, HashMap},
    io,
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
};

const BUDGETS_FILE: &str = "budgets.json";
const DAILY_USAGE_FILE: &str = "daily-usage.json";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BudgetStage {
    #[default]
    Ok,
    Warn,
    PauseBulk,
    CriticalOnly,
}

impl BudgetStage {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Warn => "warn",
            Self::PauseBulk => "pause_bulk",
            Self::CriticalOnly => "critical_only",
        }
    }
}

fn default_rollover_day() -> u8 {
    1
}
fn default_warn_pct() -> u8 {
    80
}
fn default_pause_bulk_pct() -> u8 {
    90
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct BudgetLimit {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub daily_limit_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub monthly_limit_bytes: Option<u64>,
    #[serde(default = "default_rollover_day")]
    pub rollover_day: u8,
    #[serde(default = "default_warn_pct")]
    pub warn_pct: u8,
    #[serde(default = "default_pause_bulk_pct")]
    pub pause_bulk_pct: u8,
    #[serde(default)]
    pub hard_pause_bulk: bool,
}

impl Default for BudgetLimit {
    fn default() -> Self {
        Self {
            daily_limit_bytes: None,
            monthly_limit_bytes: None,
            rollover_day: default_rollover_day(),
            warn_pct: default_warn_pct(),
            pause_bulk_pct: default_pause_bulk_pct(),
            hard_pause_bulk: false,
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct BudgetConfig {
    #[serde(default)]
    pub rules: BTreeMap<String, BudgetLimit>,
}

impl BudgetConfig {
    pub fn validate(&self) -> Result<(), String> {
        if self.rules.len() > 64 {
            return Err("budget rules exceed 64 entries".into());
        }
        for (key, rule) in &self.rules {
            let trimmed = key.trim();
            if trimmed.is_empty() || trimmed.len() > 64 {
                return Err(format!("budget key {key:?} must be 1..=64 characters"));
            }
            if trimmed.chars().any(char::is_control) {
                return Err(format!("budget key {key:?} contains control characters"));
            }
            if !(1..=28).contains(&rule.rollover_day) {
                return Err(format!("budget key {key:?}: rollover_day must be 1..=28"));
            }
            if !(1..=99).contains(&rule.warn_pct) {
                return Err(format!("budget key {key:?}: warn_pct must be 1..=99"));
            }
            if !(1..=100).contains(&rule.pause_bulk_pct) {
                return Err(format!(
                    "budget key {key:?}: pause_bulk_pct must be 1..=100"
                ));
            }
            if rule.warn_pct > rule.pause_bulk_pct {
                return Err(format!(
                    "budget key {key:?}: warn_pct must be <= pause_bulk_pct"
                ));
            }
            if rule.daily_limit_bytes == Some(0) || rule.monthly_limit_bytes == Some(0) {
                return Err(format!("budget key {key:?}: limit bytes must be > 0"));
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct DailyUsageState {
    #[serde(default)]
    day: String,
    #[serde(default)]
    daily_bytes: BTreeMap<String, u64>,
    #[serde(default)]
    period_key: BTreeMap<String, String>,
    #[serde(default)]
    period_bytes: BTreeMap<String, u64>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct InterfaceBudgetDecision {
    pub matched_key: Option<String>,
    pub stage: BudgetStage,
    pub hard_pause_bulk: bool,
    pub daily_used_bytes: u64,
    pub daily_limit_bytes: Option<u64>,
    pub daily_pct: Option<f64>,
    pub period_start: Option<String>,
    pub period_used_bytes: u64,
    pub monthly_limit_bytes: Option<u64>,
    pub monthly_pct: Option<f64>,
    pub remaining_daily_bytes: Option<u64>,
    pub remaining_monthly_bytes: Option<u64>,
}

pub fn billing_period_start(today: NaiveDate, rollover_day: u8) -> String {
    let day = rollover_day.clamp(1, 28) as u32;
    let (year, month) = if today.day() >= day {
        (today.year(), today.month())
    } else if today.month() == 1 {
        (today.year() - 1, 12)
    } else {
        (today.year(), today.month() - 1)
    };
    format!("{year:04}-{month:02}-{day:02}")
}

fn match_budget_key(cfg: &BudgetConfig, iface: &Interface, ssid: &str) -> Option<String> {
    if cfg.rules.contains_key(&iface.name) {
        return Some(iface.name.clone());
    }
    if !ssid.is_empty() && !iface.cellular && iface.network.contains(ssid) {
        let ssid_key = format!("ssid:{ssid}");
        if cfg.rules.contains_key(&ssid_key) {
            return Some(ssid_key);
        }
    }
    if iface.cellular && cfg.rules.contains_key("cellular") {
        return Some("cellular".into());
    }
    None
}

fn stage_for_usage(used: u64, limit: Option<u64>, warn_pct: u8, pause_bulk_pct: u8) -> BudgetStage {
    let Some(limit) = limit.filter(|&v| v > 0) else {
        return BudgetStage::Ok;
    };
    if used >= limit {
        BudgetStage::CriticalOnly
    } else if (used as u128).saturating_mul(100)
        >= (limit as u128).saturating_mul(pause_bulk_pct as u128)
    {
        BudgetStage::PauseBulk
    } else if (used as u128).saturating_mul(100) >= (limit as u128).saturating_mul(warn_pct as u128)
    {
        BudgetStage::Warn
    } else {
        BudgetStage::Ok
    }
}

fn roll_usage(usage: &mut DailyUsageState, today: NaiveDate, cfg: &BudgetConfig) -> bool {
    let today_str = today.format("%Y-%m-%d").to_string();
    let mut changed = false;
    if usage.day != today_str {
        usage.day = today_str;
        usage.daily_bytes.clear();
        changed = true;
    }
    for (key, rule) in &cfg.rules {
        let period = billing_period_start(today, rule.rollover_day);
        if usage.period_key.get(key) != Some(&period) {
            usage.period_key.insert(key.clone(), period);
            usage.period_bytes.insert(key.clone(), 0);
            changed = true;
        }
    }
    changed
}

fn evaluate_from_state(
    cfg: &BudgetConfig,
    usage: &DailyUsageState,
    today: NaiveDate,
    iface: &Interface,
    ssid: &str,
    policy: CellularPolicy,
) -> InterfaceBudgetDecision {
    let matched_key = match_budget_key(cfg, iface, ssid);
    let mut decision = InterfaceBudgetDecision::default();

    if let Some(ref key) = matched_key
        && let Some(rule) = cfg.rules.get(key)
    {
        let period = billing_period_start(today, rule.rollover_day);
        let daily_used = usage.daily_bytes.get(key).copied().unwrap_or(0);
        let period_used = if usage.period_key.get(key) == Some(&period) {
            usage.period_bytes.get(key).copied().unwrap_or(0)
        } else {
            0
        };
        let d_stage = stage_for_usage(
            daily_used,
            rule.daily_limit_bytes,
            rule.warn_pct,
            rule.pause_bulk_pct,
        );
        let m_stage = stage_for_usage(
            period_used,
            rule.monthly_limit_bytes,
            rule.warn_pct,
            rule.pause_bulk_pct,
        );
        decision.matched_key = Some(key.clone());
        decision.stage = d_stage.max(m_stage);
        decision.hard_pause_bulk = rule.hard_pause_bulk;
        decision.daily_used_bytes = daily_used;
        decision.daily_limit_bytes = rule.daily_limit_bytes;
        decision.daily_pct = rule
            .daily_limit_bytes
            .filter(|&v| v > 0)
            .map(|lim| daily_used as f64 * 100.0 / lim as f64);
        decision.period_start = Some(period);
        decision.period_used_bytes = period_used;
        decision.monthly_limit_bytes = rule.monthly_limit_bytes;
        decision.monthly_pct = rule
            .monthly_limit_bytes
            .filter(|&v| v > 0)
            .map(|lim| period_used as f64 * 100.0 / lim as f64);
        decision.remaining_daily_bytes = rule
            .daily_limit_bytes
            .map(|lim| lim.saturating_sub(daily_used));
        decision.remaining_monthly_bytes = rule
            .monthly_limit_bytes
            .map(|lim| lim.saturating_sub(period_used));
    } else {
        decision.daily_used_bytes = usage.daily_bytes.get(&iface.name).copied().unwrap_or(0);
    }

    if iface.cellular {
        match policy {
            CellularPolicy::BlockBulk => {
                decision.stage = decision.stage.max(BudgetStage::PauseBulk);
                decision.hard_pause_bulk = true;
            }
            CellularPolicy::CriticalOnly => {
                decision.stage = BudgetStage::CriticalOnly;
            }
            CellularPolicy::Normal | CellularPolicy::Standby => {}
        }
    }
    decision
}

struct BudgetState {
    config: BudgetConfig,
    usage: DailyUsageState,
    last_stages: HashMap<String, BudgetStage>,
}

pub struct BudgetManager {
    config_dir: PathBuf,
    stats: Option<Arc<Telemetry>>,
    state: Mutex<BudgetState>,
    persist_lock: Mutex<()>,
    generation: AtomicU64,
    persisted_gen: AtomicU64,
}

impl BudgetManager {
    pub fn load(config_dir: PathBuf, stats: Option<Arc<Telemetry>>) -> Arc<Self> {
        let config = match std::fs::read(config_dir.join(BUDGETS_FILE)) {
            Ok(bytes) => match serde_json::from_slice::<BudgetConfig>(&bytes) {
                Ok(parsed) if parsed.validate().is_ok() => parsed,
                Ok(parsed) => {
                    let err = parsed.validate().err().unwrap_or_default();
                    eprintln!("smartlb budgets.json invalid ({err}); using defaults");
                    BudgetConfig::default()
                }
                Err(err) => {
                    eprintln!("smartlb budgets.json parse failed ({err}); using defaults");
                    BudgetConfig::default()
                }
            },
            Err(_) => BudgetConfig::default(),
        };
        let mut usage = match std::fs::read(config_dir.join(DAILY_USAGE_FILE)) {
            Ok(bytes) => serde_json::from_slice::<DailyUsageState>(&bytes).unwrap_or_else(|err| {
                eprintln!("smartlb daily-usage.json parse failed ({err}); starting empty");
                DailyUsageState::default()
            }),
            Err(_) => DailyUsageState::default(),
        };
        let today = Local::now().date_naive();
        let rolled = roll_usage(&mut usage, today, &config);
        Arc::new(Self {
            config_dir,
            stats,
            state: Mutex::new(BudgetState {
                config,
                usage,
                last_stages: HashMap::new(),
            }),
            persist_lock: Mutex::new(()),
            generation: AtomicU64::new(u64::from(rolled)),
            persisted_gen: AtomicU64::new(0),
        })
    }

    pub fn config(&self) -> BudgetConfig {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .config
            .clone()
    }

    pub fn replace_config(&self, cfg: BudgetConfig) -> Result<(), String> {
        cfg.validate()?;
        let _persist = self.persist_lock.lock().unwrap_or_else(|e| e.into_inner());
        control::write_private_json_atomic(&self.config_dir, BUDGETS_FILE, &cfg)
            .map_err(|e| format!("cannot save {BUDGETS_FILE}: {e}"))?;
        let today = Local::now().date_naive();
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.config = cfg;
        let BudgetState { config, usage, .. } = &mut *guard;
        roll_usage(usage, today, config);
        guard.last_stages.clear();
        self.generation.fetch_add(1, Ordering::Release);
        Ok(())
    }

    pub fn record_bytes(&self, iface: &Interface, ssid: &str, policy: CellularPolicy, bytes: u64) {
        if bytes == 0 {
            return;
        }
        let today = Local::now().date_naive();
        let transition = {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let BudgetState {
                config,
                usage,
                last_stages,
            } = &mut *guard;
            roll_usage(usage, today, config);

            // Track usage per interface, shared "cellular" bucket, and matching SSID key.
            let iface_total = usage.daily_bytes.entry(iface.name.clone()).or_default();
            *iface_total = iface_total.saturating_add(bytes);
            if config.rules.contains_key(&iface.name) {
                let period_total = usage.period_bytes.entry(iface.name.clone()).or_default();
                *period_total = period_total.saturating_add(bytes);
            }
            if iface.cellular {
                let cell_daily = usage.daily_bytes.entry("cellular".into()).or_default();
                *cell_daily = cell_daily.saturating_add(bytes);
                if config.rules.contains_key("cellular") {
                    let cell_period = usage.period_bytes.entry("cellular".into()).or_default();
                    *cell_period = cell_period.saturating_add(bytes);
                }
            }
            if !ssid.is_empty() && !iface.cellular && iface.network.contains(ssid) {
                let ssid_key = format!("ssid:{ssid}");
                if config.rules.contains_key(&ssid_key) {
                    let s_daily = usage.daily_bytes.entry(ssid_key.clone()).or_default();
                    *s_daily = s_daily.saturating_add(bytes);
                    let s_period = usage.period_bytes.entry(ssid_key).or_default();
                    *s_period = s_period.saturating_add(bytes);
                }
            }

            let decision = evaluate_from_state(config, usage, today, iface, ssid, policy);
            let prev = last_stages
                .insert(iface.name.clone(), decision.stage)
                .unwrap_or(BudgetStage::Ok);
            (decision.stage != prev).then_some(decision.stage)
        };
        self.generation.fetch_add(1, Ordering::Release);
        if let Some(new_stage) = transition
            && let Some(stats) = &self.stats
        {
            stats.record_event("budget_stage", Some(&iface.name), new_stage.as_str(), None);
        }
    }

    pub fn evaluate_iface(
        &self,
        iface: &Interface,
        ssid: &str,
        policy: CellularPolicy,
    ) -> InterfaceBudgetDecision {
        let today = Local::now().date_naive();
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let BudgetState { config, usage, .. } = &mut *guard;
        if roll_usage(usage, today, config) {
            self.generation.fetch_add(1, Ordering::Release);
        }
        evaluate_from_state(config, usage, today, iface, ssid, policy)
    }

    pub fn exclusions_for(
        &self,
        links: &[LinkStatus],
        ssid: &str,
        policy: CellularPolicy,
        bulk: bool,
        critical: bool,
    ) -> (Vec<String>, Vec<String>) {
        let today = Local::now().date_naive();
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let BudgetState { config, usage, .. } = &mut *guard;
        if roll_usage(usage, today, config) {
            self.generation.fetch_add(1, Ordering::Release);
        }
        let mut hard_excluded = Vec::new();
        let mut soft_avoid = Vec::new();
        for link in links {
            let decision = evaluate_from_state(config, usage, today, &link.iface, ssid, policy);
            match decision.stage {
                BudgetStage::CriticalOnly => {
                    if !critical {
                        hard_excluded.push(link.iface.name.clone());
                    }
                }
                BudgetStage::PauseBulk if bulk => {
                    if decision.hard_pause_bulk {
                        hard_excluded.push(link.iface.name.clone());
                    } else {
                        soft_avoid.push(link.iface.name.clone());
                    }
                }
                _ => {}
            }
        }
        (hard_excluded, soft_avoid)
    }

    pub fn snapshot_for(&self, links: &[LinkStatus], ssid: &str, policy: CellularPolicy) -> Value {
        let today = Local::now().date_naive();
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let BudgetState { config, usage, .. } = &mut *guard;
        if roll_usage(usage, today, config) {
            self.generation.fetch_add(1, Ordering::Release);
        }
        let mut interfaces = BTreeMap::new();
        for link in links {
            let eval = evaluate_from_state(config, usage, today, &link.iface, ssid, policy);
            interfaces.insert(
                link.iface.name.clone(),
                json!({
                    "matched_key": eval.matched_key,
                    "stage": eval.stage,
                    "hard_pause_bulk": eval.hard_pause_bulk,
                    "daily_used_bytes": eval.daily_used_bytes,
                    "daily_limit_bytes": eval.daily_limit_bytes,
                    "daily_pct": eval.daily_pct,
                    "period_start": eval.period_start,
                    "period_used_bytes": eval.period_used_bytes,
                    "monthly_limit_bytes": eval.monthly_limit_bytes,
                    "monthly_pct": eval.monthly_pct,
                    "remaining_daily_bytes": eval.remaining_daily_bytes,
                    "remaining_monthly_bytes": eval.remaining_monthly_bytes,
                }),
            );
        }
        json!({
            "day": usage.day,
            "config": config,
            "interfaces": interfaces,
        })
    }

    pub fn has_unsaved(&self) -> bool {
        self.generation.load(Ordering::Acquire) > self.persisted_gen.load(Ordering::Acquire)
    }

    pub fn persist(&self) -> io::Result<()> {
        let _writer = self.persist_lock.lock().unwrap_or_else(|e| e.into_inner());
        let today = Local::now().date_naive();
        let (snapshot, gen_num) = {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let BudgetState { config, usage, .. } = &mut *guard;
            if roll_usage(usage, today, config) {
                self.generation.fetch_add(1, Ordering::Release);
            }
            (usage.clone(), self.generation.load(Ordering::Acquire))
        };
        control::write_private_json_atomic(&self.config_dir, DAILY_USAGE_FILE, &snapshot)?;
        self.persisted_gen.fetch_max(gen_num, Ordering::AcqRel);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn test_iface(name: &str, cellular: bool) -> Interface {
        Interface {
            name: name.into(),
            hardware_port: if cellular { "iPhone USB" } else { "Wi-Fi" }.into(),
            index: 1,
            ipv4: "10.0.0.2".into(),
            ipv6: vec![],
            gateway: String::new(),
            dns: vec![],
            network: if cellular {
                String::new()
            } else {
                "SSID : Home".into()
            },
            epoch: 1,
            cellular,
        }
    }

    #[test]
    fn billing_period_start_handles_year_boundary() {
        let jan5 = NaiveDate::from_ymd_opt(2026, 1, 5).unwrap();
        assert_eq!(billing_period_start(jan5, 15), "2025-12-15");
        assert_eq!(billing_period_start(jan5, 5), "2026-01-05");
        let mar20 = NaiveDate::from_ymd_opt(2026, 3, 20).unwrap();
        assert_eq!(billing_period_start(mar20, 1), "2026-03-01");
    }

    #[test]
    fn budget_stages_transition_and_persist_privately() {
        let dir = tempfile::tempdir().unwrap();
        let stats = Telemetry::new();
        let mgr = BudgetManager::load(dir.path().into(), Some(stats.clone()));

        let mut rules = BTreeMap::new();
        rules.insert(
            "cellular".into(),
            BudgetLimit {
                daily_limit_bytes: Some(1_000),
                monthly_limit_bytes: Some(2_000),
                rollover_day: 1,
                warn_pct: 80,
                pause_bulk_pct: 90,
                hard_pause_bulk: false,
            },
        );
        rules.insert(
            "en7".into(),
            BudgetLimit {
                daily_limit_bytes: Some(500),
                monthly_limit_bytes: None,
                rollover_day: 1,
                warn_pct: 80,
                pause_bulk_pct: 90,
                hard_pause_bulk: true,
            },
        );
        mgr.replace_config(BudgetConfig { rules }).unwrap();
        assert_eq!(
            std::fs::metadata(dir.path().join(BUDGETS_FILE))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );

        let en7 = test_iface("en7", true);
        let en8 = test_iface("en8", true);

        // en7 matches exact "en7" (500B limit); en8 falls back to "cellular" (1000B).
        assert_eq!(
            mgr.evaluate_iface(&en7, "", CellularPolicy::Normal)
                .matched_key
                .as_deref(),
            Some("en7")
        );
        assert_eq!(
            mgr.evaluate_iface(&en8, "", CellularPolicy::Normal)
                .matched_key
                .as_deref(),
            Some("cellular")
        );

        mgr.record_bytes(&en7, "", CellularPolicy::Normal, 400);
        assert_eq!(
            mgr.evaluate_iface(&en7, "", CellularPolicy::Normal).stage,
            BudgetStage::Warn
        );
        mgr.record_bytes(&en7, "", CellularPolicy::Normal, 60);
        assert_eq!(
            mgr.evaluate_iface(&en7, "", CellularPolicy::Normal).stage,
            BudgetStage::PauseBulk
        );
        mgr.record_bytes(&en7, "", CellularPolicy::Normal, 50);
        assert_eq!(
            mgr.evaluate_iface(&en7, "", CellularPolicy::Normal).stage,
            BudgetStage::CriticalOnly
        );
        assert!(stats.timeline().iter().any(|e| e.kind == "budget_stage"));

        // CellularPolicy elevates even under-budget cellular interfaces.
        assert_eq!(
            mgr.evaluate_iface(&en8, "", CellularPolicy::BlockBulk)
                .stage,
            BudgetStage::PauseBulk
        );
        assert!(
            mgr.evaluate_iface(&en8, "", CellularPolicy::BlockBulk)
                .hard_pause_bulk
        );
        assert_eq!(
            mgr.evaluate_iface(&en8, "", CellularPolicy::CriticalOnly)
                .stage,
            BudgetStage::CriticalOnly
        );

        mgr.persist().unwrap();
        assert!(!mgr.has_unsaved());
        assert_eq!(
            std::fs::metadata(dir.path().join(DAILY_USAGE_FILE))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );

        // Reload restores persisted daily usage.
        let reloaded = BudgetManager::load(dir.path().into(), None);
        assert_eq!(
            reloaded
                .evaluate_iface(&en7, "", CellularPolicy::Normal)
                .daily_used_bytes,
            510
        );
    }

    #[test]
    fn day_rollover_clears_daily_counters() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = BudgetManager::load(dir.path().into(), None);
        let en0 = test_iface("en0", false);
        mgr.record_bytes(&en0, "", CellularPolicy::Normal, 12345);
        assert_eq!(
            mgr.evaluate_iface(&en0, "", CellularPolicy::Normal)
                .daily_used_bytes,
            12345
        );
        {
            let mut g = mgr.state.lock().unwrap();
            g.usage.day = "2000-01-01".into();
        }
        assert_eq!(
            mgr.evaluate_iface(&en0, "", CellularPolicy::Normal)
                .daily_used_bytes,
            0
        );
    }

    #[test]
    fn validation_rejects_invalid_limits() {
        let bad = BudgetConfig {
            rules: BTreeMap::from([(
                "en7".into(),
                BudgetLimit {
                    daily_limit_bytes: Some(100),
                    warn_pct: 95,
                    pause_bulk_pct: 80,
                    ..BudgetLimit::default()
                },
            )]),
        };
        assert!(bad.validate().is_err());

        let bad_rollover = BudgetConfig {
            rules: BTreeMap::from([(
                "cellular".into(),
                BudgetLimit {
                    rollover_day: 31,
                    ..BudgetLimit::default()
                },
            )]),
        };
        assert!(bad_rollover.validate().is_err());
    }
}
