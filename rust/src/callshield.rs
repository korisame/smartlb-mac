//! Meeting Mode ("Call Shield"): protects low-jitter call uplinks when a mic or call app is active.
use crate::{control, model::LinkStatus, network::Network, telemetry::Telemetry};
use serde::{Deserialize, Serialize};
#[cfg(not(target_os = "macos"))]
use std::process::Command;
use std::{
    collections::BTreeSet,
    io,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio_util::sync::CancellationToken;

const CALL_SHIELD_FILE: &str = "call-shield.json";
const POLL_INTERVAL: Duration = Duration::from_secs(3);

const CALL_PROCESS_KEYWORDS: &[&str] = &[
    "zoom.us",
    "cpthost",
    "microsoft teams",
    "msteams",
    "facetime",
    "avconferenced",
    "discord",
    "webex",
    "ciscowebex",
    "skype",
    "krisp",
    "slack",
    "loom",
    "around",
    "whereby",
];

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CallShieldMode {
    #[default]
    Auto,
    On,
    Off,
}

impl CallShieldMode {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "auto" => Some(Self::Auto),
            "on" => Some(Self::On),
            "off" => Some(Self::Off),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::On => "on",
            Self::Off => "off",
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct CallShieldStatus {
    pub mode: CallShieldMode,
    pub effective_mode: CallShieldMode,
    pub active: bool,
    pub reasons: Vec<String>,
    pub detected_apps: Vec<String>,
    pub mic_active: bool,
    pub preferred_iface: Option<String>,
    pub updated_unix: i64,
}

#[derive(Clone, Debug, Default)]
pub struct DetectionSnapshot {
    pub detected_apps: Vec<String>,
    pub mic_active: bool,
}

pub trait Detector: Send + Sync + 'static {
    fn detect(&self) -> DetectionSnapshot;
}

pub struct SystemDetector;

impl Detector for SystemDetector {
    fn detect(&self) -> DetectionSnapshot {
        DetectionSnapshot {
            detected_apps: scan_conferencing_processes(),
            mic_active: default_input_mic_running(),
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct PersistedConfig {
    #[serde(default)]
    mode: CallShieldMode,
}

pub fn parse_ps_comm(stdout: &str) -> Vec<String> {
    let mut matched = BTreeSet::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let base = trimmed
            .rsplit('/')
            .next()
            .unwrap_or(trimmed)
            .trim()
            .to_lowercase();
        if base.is_empty() || base.starts_with("smartlb") {
            continue;
        }
        let lower_full = trimmed.to_lowercase();
        if lower_full.contains(".appex/")
            || lower_full.contains(".driver")
            || base.contains("widgetextension")
            || base.contains("audiodevice")
            || base.contains("crashpad")
            || base.contains("updater")
            || base.contains("autoupdate")
        {
            continue;
        }
        if let Some(keyword) = CALL_PROCESS_KEYWORDS
            .iter()
            .find(|kw| base == **kw || base.contains(**kw))
        {
            matched.insert((*keyword).to_owned());
        }
    }
    matched.into_iter().collect()
}

#[cfg(target_os = "macos")]
fn scan_conferencing_processes() -> Vec<String> {
    const PROC_ALL_PIDS: u32 = 1;
    // SAFETY: passing null buffer with size 0 queries required byte count.
    let needed = unsafe { libc::proc_listpids(PROC_ALL_PIDS, 0, std::ptr::null_mut(), 0) };
    if needed <= 0 {
        return Vec::new();
    }
    let count = (needed as usize / std::mem::size_of::<i32>())
        .saturating_add(64)
        .min(8192);
    let mut pids = vec![0i32; count];
    // SAFETY: `pids` is writable storage of `count * size_of::<i32>()` bytes.
    let bytes = unsafe {
        libc::proc_listpids(
            PROC_ALL_PIDS,
            0,
            pids.as_mut_ptr().cast(),
            (pids.len() * std::mem::size_of::<i32>()) as i32,
        )
    };
    if bytes <= 0 {
        return Vec::new();
    }
    let actual = (bytes as usize / std::mem::size_of::<i32>()).min(pids.len());
    let mut paths = String::new();
    let mut path_buf = [0u8; 4096];
    for &pid in &pids[..actual] {
        if pid <= 0 {
            continue;
        }
        // SAFETY: `path_buf` is valid writable storage of `path_buf.len()` bytes.
        let n =
            unsafe { libc::proc_pidpath(pid, path_buf.as_mut_ptr().cast(), path_buf.len() as u32) };
        if n > 0
            && (n as usize) <= path_buf.len()
            && let Ok(s) = std::str::from_utf8(&path_buf[..n as usize])
        {
            paths.push_str(s);
            paths.push('\n');
        }
    }
    parse_ps_comm(&paths)
}

#[cfg(not(target_os = "macos"))]
fn scan_conferencing_processes() -> Vec<String> {
    let Ok(out) = Command::new("/bin/ps").args(["-axo", "comm="]).output() else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    parse_ps_comm(&String::from_utf8_lossy(&out.stdout))
}

#[cfg(target_os = "macos")]
#[repr(C)]
struct AudioObjectPropertyAddress {
    m_selector: u32,
    m_scope: u32,
    m_element: u32,
}

#[cfg(target_os = "macos")]
#[link(name = "CoreAudio", kind = "framework")]
unsafe extern "C" {
    fn AudioObjectGetPropertyData(
        in_object_id: u32,
        in_address: *const AudioObjectPropertyAddress,
        in_qualifier_data_size: u32,
        in_qualifier_data: *const std::ffi::c_void,
        io_data_size: *mut u32,
        out_data: *mut std::ffi::c_void,
    ) -> i32;
}

#[cfg(target_os = "macos")]
fn default_input_mic_running() -> bool {
    const SYSTEM_OBJECT: u32 = 1;
    let scope_global = u32::from_be_bytes(*b"glob");
    let default_input_addr = AudioObjectPropertyAddress {
        m_selector: u32::from_be_bytes(*b"dIn "),
        m_scope: scope_global,
        m_element: 0,
    };
    let mut device_id: u32 = 0;
    let mut size = std::mem::size_of::<u32>() as u32;
    // SAFETY: SYSTEM_OBJECT is valid read-only CoreAudio root object; `default_input_addr` and
    // stack-allocated `size`/`device_id` match AudioObjectGetPropertyData ABI.
    let status = unsafe {
        AudioObjectGetPropertyData(
            SYSTEM_OBJECT,
            &default_input_addr,
            0,
            std::ptr::null(),
            &mut size,
            (&mut device_id as *mut u32).cast::<std::ffi::c_void>(),
        )
    };
    if status != 0 || device_id == 0 {
        return false;
    }

    let running_addr = AudioObjectPropertyAddress {
        m_selector: u32::from_be_bytes(*b"gone"),
        m_scope: scope_global,
        m_element: 0,
    };
    let mut running: u32 = 0;
    let mut running_size = std::mem::size_of::<u32>() as u32;
    // SAFETY: `device_id` was returned by CoreAudio for the default input device; stack pointers
    // are valid for the synchronous FFI call and zero mic permission dialog is triggered.
    let running_status = unsafe {
        AudioObjectGetPropertyData(
            device_id,
            &running_addr,
            0,
            std::ptr::null(),
            &mut running_size,
            (&mut running as *mut u32).cast::<std::ffi::c_void>(),
        )
    };
    running_status == 0 && running != 0
}

#[cfg(not(target_os = "macos"))]
fn default_input_mic_running() -> bool {
    false
}

pub fn pick_preferred_iface(links: &[LinkStatus]) -> Option<String> {
    let eligible: Vec<&LinkStatus> = links.iter().filter(|l| l.automatic_eligible).collect();
    if eligible.len() < 2 {
        return None;
    }
    eligible
        .into_iter()
        .min_by(|a, b| {
            let qa = a.rtt_ms.max(5.0) + a.jitter_ms * 2.0 + a.bufferbloat_ms;
            let qb = b.rtt_ms.max(5.0) + b.jitter_ms * 2.0 + b.bufferbloat_ms;
            qa.total_cmp(&qb)
                .then_with(|| a.iface.cellular.cmp(&b.iface.cellular))
                .then_with(|| a.iface.name.cmp(&b.iface.name))
        })
        .map(|l| l.iface.name.clone())
}

struct InnerState {
    mode: CallShieldMode,
    status: CallShieldStatus,
}

pub struct CallShield {
    config_dir: PathBuf,
    network: Arc<Network>,
    stats: Option<Arc<Telemetry>>,
    detector: Arc<dyn Detector>,
    inner: Mutex<InnerState>,
}

impl CallShield {
    pub fn new(
        config_dir: PathBuf,
        network: Arc<Network>,
        stats: Option<Arc<Telemetry>>,
    ) -> Arc<Self> {
        Self::with_detector(config_dir, network, stats, Arc::new(SystemDetector))
    }

    pub fn with_detector(
        config_dir: PathBuf,
        network: Arc<Network>,
        stats: Option<Arc<Telemetry>>,
        detector: Arc<dyn Detector>,
    ) -> Arc<Self> {
        let mode = std::fs::read(config_dir.join(CALL_SHIELD_FILE))
            .ok()
            .and_then(|bytes| serde_json::from_slice::<PersistedConfig>(&bytes).ok())
            .map(|cfg| cfg.mode)
            .unwrap_or_default();
        let initial = CallShieldStatus {
            mode,
            effective_mode: mode,
            ..CallShieldStatus::default()
        };
        let instance = Arc::new(Self {
            config_dir,
            network,
            stats,
            detector,
            inner: Mutex::new(InnerState {
                mode,
                status: initial,
            }),
        });
        let _ = instance.refresh_now();
        instance
    }

    pub fn status(&self) -> CallShieldStatus {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .status
            .clone()
    }

    pub fn set_mode(&self, mode: CallShieldMode) -> io::Result<CallShieldStatus> {
        {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            control::write_private_json_atomic(
                &self.config_dir,
                CALL_SHIELD_FILE,
                &PersistedConfig { mode },
            )?;
            guard.mode = mode;
        }
        Ok(self.refresh_now())
    }

    pub fn refresh_now(&self) -> CallShieldStatus {
        self.refresh_internal(true)
    }

    fn refresh_internal(&self, force_scan: bool) -> CallShieldStatus {
        let links = self.network.snapshot();
        let profile_mode = self.network.profile_call_shield_mode();
        let (mode, effective_mode, was_active) = {
            let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let mode = guard.mode;
            let effective = match mode {
                CallShieldMode::Auto => profile_mode.unwrap_or(CallShieldMode::Auto),
                explicit => explicit,
            };
            (mode, effective, guard.status.active)
        };
        let eligible_links = links.iter().filter(|l| l.eligible).count();
        let detection = if effective_mode == CallShieldMode::Auto
            && (force_scan || eligible_links >= 2 || was_active)
        {
            self.detector.detect()
        } else {
            DetectionSnapshot::default()
        };
        let now_unix = chrono::Utc::now().timestamp();

        let (transition, status) = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let mut reasons = Vec::new();
            let active = match effective_mode {
                CallShieldMode::On => {
                    reasons.push(if mode == CallShieldMode::Auto {
                        "profile_on".into()
                    } else {
                        "manual_on".into()
                    });
                    true
                }
                CallShieldMode::Off => {
                    reasons.push(if mode == CallShieldMode::Auto {
                        "profile_off".into()
                    } else {
                        "manual_off".into()
                    });
                    false
                }
                CallShieldMode::Auto => {
                    if detection.mic_active {
                        reasons.push("microphone_active".into());
                        if !detection.detected_apps.is_empty() {
                            reasons.push("conferencing_app_with_mic".into());
                        }
                    }
                    if detection.detected_apps.iter().any(|a| a == "cpthost") {
                        reasons.push("zoom_meeting_process".into());
                    }
                    !reasons.is_empty()
                }
            };
            let preferred_iface = if active {
                pick_preferred_iface(&links)
            } else {
                None
            };
            let prev_active = guard.status.active;
            let next = CallShieldStatus {
                mode,
                effective_mode,
                active,
                reasons,
                detected_apps: detection.detected_apps,
                mic_active: detection.mic_active,
                preferred_iface: preferred_iface.clone(),
                updated_unix: now_unix,
            };
            guard.status = next.clone();
            let transition = (prev_active != active).then_some((active, preferred_iface));
            (transition, next)
        };

        if let Some((active, preferred_iface)) = transition
            && let Some(stats) = &self.stats
        {
            stats.record_event(
                "call_shield",
                preferred_iface.as_deref(),
                if active { "activated" } else { "deactivated" },
                None,
            );
        }
        status
    }

    pub fn preferred_call_iface(&self) -> Option<String> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .status
            .active
            .then(|| guard.status.preferred_iface.clone())
            .flatten()
    }

    pub fn bulk_avoid_iface(&self) -> Option<String> {
        self.preferred_call_iface()
    }

    pub async fn run(self: Arc<Self>, cancel: CancellationToken) {
        let mut interval = tokio::time::interval(POLL_INTERVAL);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut tick_count: u64 = 0;
        loop {
            tokio::select! {
                _ = cancel.cancelled() => break,
                _ = interval.tick() => {
                    tick_count = tick_count.wrapping_add(1);
                    let force = tick_count % 4 == 1;
                    let cs = self.clone();
                    let _ = tokio::task::spawn_blocking(move || cs.refresh_internal(force)).await;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Interface, NetworkConfig};
    use std::os::unix::fs::PermissionsExt;

    struct MockDetector {
        snap: Mutex<DetectionSnapshot>,
    }

    impl MockDetector {
        fn new(snap: DetectionSnapshot) -> Arc<Self> {
            Arc::new(Self {
                snap: Mutex::new(snap),
            })
        }

        fn set(&self, snap: DetectionSnapshot) {
            *self.snap.lock().unwrap() = snap;
        }
    }

    impl Detector for MockDetector {
        fn detect(&self) -> DetectionSnapshot {
            self.snap.lock().unwrap().clone()
        }
    }

    fn iface(name: &str, cellular: bool) -> Interface {
        Interface {
            name: name.into(),
            hardware_port: if cellular { "iPhone USB" } else { "Wi-Fi" }.into(),
            index: 1,
            ipv4: "127.0.0.1".into(),
            ipv6: vec![],
            gateway: String::new(),
            dns: vec![],
            network: String::new(),
            epoch: 0,
            cellular,
        }
    }

    fn test_network(dir: &std::path::Path, ifaces: Vec<Interface>) -> Arc<Network> {
        let mut cfg = NetworkConfig::new(dir.to_path_buf());
        cfg.allow_loopback_tests = true;
        cfg.fixed_interfaces = Some(ifaces);
        let net = Network::new(cfg).unwrap();
        for i in net.interfaces() {
            net.set_fixture_admitted(&i.name, true);
        }
        net
    }

    fn fake_link(name: &str, cellular: bool, rtt: f64, jitter: f64, bloat: f64) -> LinkStatus {
        LinkStatus {
            iface: iface(name, cellular),
            health: "active".into(),
            reason: String::new(),
            sample_age_ms: 0,
            proof_age_ms: 0,
            last_round_id: 1,
            next_probe_ms: 0,
            retry_after_ms: 0,
            rtt_ms: rtt,
            jitter_ms: jitter,
            loss: 0.0,
            score: 1.0,
            samples: 5,
            bw_mbps: 10.0,
            bandwidth_known: true,
            bandwidth_age_ms: 0,
            up_bw_mbps: 10.0,
            down_bw_mbps: 10.0,
            up_bandwidth_known: true,
            down_bandwidth_known: true,
            up_mbps: 0.0,
            down_mbps: 0.0,
            quarantined: false,
            standby: false,
            eligible: true,
            automatic_eligible: true,
            bulk_eligible: true,
            active_flows: 0,
            used_bytes: 0,
            up_bytes: 0,
            down_bytes: 0,
            share_pct: 50.0,
            bytes_share_pct: None,
            conn_share_pct: None,
            ipv4_health: "active".into(),
            ipv6_health: "unavailable".into(),
            ipv4_proof_age_ms: 0,
            ipv6_proof_age_ms: -1,
            ipv4_probe_error: String::new(),
            ipv6_probe_error: String::new(),
            idle_rtt_ms: rtt,
            loaded_rtt_ms: rtt + bloat,
            bufferbloat_ms: bloat,
            rpm: 1000,
            bufferbloat_grade: "A".into(),
        }
    }

    #[test]
    fn parse_ps_comm_matches_known_call_processes_without_smartlb() {
        let out = "/Applications/Slack.app/Contents/MacOS/Slack\n/usr/local/bin/smartlbd-rust\n/Applications/zoom.us.app/Contents/Frameworks/CptHost.app/Contents/MacOS/CptHost\n/System/Library/PrivateFrameworks/AVConference.framework/avconferenced\nCore Audio Driver (MSTeamsAudioDevice.driver)\n/Applications/Microsoft Teams.app/Contents/PlugIns/TeamsWidgetExtension.appex/Contents/MacOS/TeamsWidgetExtension\n/Applications/Microsoft Teams.app/Contents/MacOS/MSTeams\n";
        let apps = parse_ps_comm(out);
        assert_eq!(apps, vec!["avconferenced", "cpthost", "msteams", "slack"]);
    }

    #[test]
    fn parse_ps_comm_ignores_driver_and_widget_extensions() {
        let out = "Core Audio Driver (MSTeamsAudioDevice.driver)\n/Applications/Microsoft Teams.app/Contents/PlugIns/TeamsWidgetExtension.appex/Contents/MacOS/TeamsWidgetExtension\n";
        assert!(parse_ps_comm(out).is_empty());
    }

    #[test]
    fn call_shield_auto_activation_manual_overrides_and_persistence() {
        let dir = tempfile::tempdir().unwrap();
        let net = test_network(dir.path(), vec![iface("en0", false), iface("en7", true)]);
        let stats = Telemetry::new();
        let detector = MockDetector::new(DetectionSnapshot {
            detected_apps: vec!["slack".into(), "discord".into(), "avconferenced".into()],
            mic_active: false,
        });
        let cs = CallShield::with_detector(
            dir.path().into(),
            net,
            Some(stats.clone()),
            detector.clone(),
        );
        // Idle Slack/Discord/avconferenced daemon without mic must not trigger false positive.
        assert!(!cs.status().active);
        assert!(cs.preferred_call_iface().is_none());

        // Mic active enables Call Shield and picks preferred link when 2 links are admitted.
        detector.set(DetectionSnapshot {
            detected_apps: vec!["slack".into()],
            mic_active: true,
        });
        let st = cs.refresh_now();
        assert!(st.active);
        assert!(st.reasons.contains(&"microphone_active".to_string()));
        assert!(st.preferred_iface.is_some());

        // Meeting helper process alone triggers even if mic state briefly drops.
        detector.set(DetectionSnapshot {
            detected_apps: vec!["cpthost".into()],
            mic_active: false,
        });
        assert!(cs.refresh_now().active);

        // Manual Off overrides detection and persists cleanly as 0600.
        let off = cs.set_mode(CallShieldMode::Off).unwrap();
        assert!(!off.active);
        assert_eq!(off.mode, CallShieldMode::Off);
        assert_eq!(
            std::fs::metadata(dir.path().join(CALL_SHIELD_FILE))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );

        // Manual On forces Call Shield even when idle.
        detector.set(DetectionSnapshot::default());
        let on = cs.set_mode(CallShieldMode::On).unwrap();
        assert!(on.active);
        assert!(on.preferred_iface.is_some());
        assert!(!stats.timeline().is_empty());
    }

    #[test]
    fn pick_preferred_iface_requires_two_links_and_minimizes_jitter_and_bloat() {
        let one = vec![fake_link("en0", false, 15.0, 2.0, 5.0)];
        assert_eq!(pick_preferred_iface(&one), None);

        let two = vec![
            fake_link("en0", false, 20.0, 5.0, 120.0), // 20 + 10 + 120 = 150
            fake_link("en7", true, 30.0, 3.0, 5.0),    // 30 + 6 + 5 = 41
        ];
        assert_eq!(pick_preferred_iface(&two).as_deref(), Some("en7"));
    }
}
