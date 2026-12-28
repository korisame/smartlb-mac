//! Serialized control worker. No process or network operation runs on AppKit's thread.
use super::contracts::*;
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    time::{Duration, Instant, SystemTime},
};

#[derive(Clone, Debug)]
pub struct Paths {
    pub base: PathBuf,
    pub state: PathBuf,
}
impl Paths {
    pub fn discover() -> Self {
        let home = std::env::var_os("HOME")
            .map(PathBuf::from)
            .unwrap_or_default();
        let base = std::env::var_os("SMARTLB_BASE_DIR")
            .map(PathBuf::from)
            .or_else(|| {
                std::env::current_exe().ok().and_then(|exe| {
                    exe.ancestors()
                        .skip(1)
                        .find(|p| p.join("bin/smartlbctl").exists())
                        .map(PathBuf::from)
                })
            })
            .or_else(|| {
                [
                    PathBuf::from("/opt/homebrew/opt/smartlb/libexec"),
                    PathBuf::from("/usr/local/opt/smartlb/libexec"),
                    home.join(".local/share/smartlb"),
                ]
                .into_iter()
                .find(|p| p.join("bin/smartlbctl").exists())
            })
            .unwrap_or_else(|| {
                std::env::current_dir().unwrap_or_else(|_| home.join(".local/share/smartlb"))
            });
        let state = std::env::var_os("SMARTLB_STATE_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join(".config/smartlb"));
        Self { base, state }
    }
    pub fn ctl(&self) -> PathBuf {
        self.base.join("bin/smartlbctl")
    }
    pub fn portal(&self) -> PathBuf {
        self.base.join("bin/smartlb-portal-proxy")
    }
}
#[derive(Clone, Debug, Default)]
pub struct Snapshot {
    pub daemon: bool,
    pub proxy: bool,
    pub preference: Preference,
    pub mode: String,
    pub net_state: String,
    pub status: Option<Status>,
    pub retry_after: f64,
    pub wifi_key: String,
    pub wifi_device: String,
    pub wifi_state: String,
    pub wifi_pending: bool,
    pub message: Option<String>,
    pub speedtest: Option<SpeedtestView>,
    pub blocked_cellular_apps: Vec<String>,
    pub pinned_wifi_apps: Vec<String>,
    pub latency_priority_apps: Vec<String>,
    pub cellular_daily_limit_bytes: Option<u64>,
}
impl Snapshot {
    pub fn network_hint(&self, lang: Lang) -> Option<&'static str> {
        let status = self.status.as_ref()?;
        if status.iphone_usb_without_address
            && self.preference == Preference::On
            && !self.wifi_pending
            && self.net_state != "captive"
            && status.healthy() < 2
        {
            return Some(super::l10n::tr(lang).iphone_usb_hint);
        }
        (self.mode == "verifica"
            && self.net_state == "unknown"
            && !self.wifi_pending
            && status.healthy() == 0
            && status.ifaces.iter().any(IfaceStatus::wifi_timed_out))
        .then_some(super::l10n::tr(lang).wifi_timeout_hint)
    }
    pub fn line(&self) -> &str {
        self.line_in(Lang::It)
    }
    pub fn line_in(&self, lang: Lang) -> &str {
        match (lang, self.mode.as_str()) {
            (Lang::It, "manual-off") => match self.net_state.as_str() {
                "captive" => "Proxy spento da te, login rete richiesto",
                "offline" => "Proxy spento da te, nessuna connessione",
                _ => "Proxy spento da te, internet diretto",
            },
            (Lang::En, "manual-off") => match self.net_state.as_str() {
                "captive" => "Paused manually, Wi-Fi login required",
                "offline" => "Paused manually, no Internet access",
                _ => "Paused manually, direct Internet",
            },
            (Lang::It, "dns-fallback") => "DNS di sistema rotto, risolve SmartLB",
            (Lang::En, "dns-fallback") => "System DNS unreachable, SmartLB resolving",
            (Lang::It, "direct") => "Internet diretto verificato",
            (Lang::En, "direct") => "Direct Internet verified",
            (Lang::It, "fallback") => "Proxy in pausa, internet diretto",
            (Lang::En, "fallback") => "Proxy paused, direct Internet active",
            (Lang::It, _) => {
                if !self.daemon {
                    if self.net_state == "open" {
                        "Daemon fermo, internet diretto"
                    } else {
                        "Daemon fermo, connettività non verificata"
                    }
                } else if matches!(self.mode.as_str(), "verifica" | "offline") {
                    if self.proxy {
                        "Proxy configurato, connettività in verifica"
                    } else {
                        "Connettività in verifica"
                    }
                } else if self.mode == "attesa" && self.net_state == "open" {
                    "Internet diretto verificato, proxy in attesa"
                } else if self.proxy {
                    if self.mode == "balanced" {
                        "Proxy verificato, traffico bilanciato"
                    } else {
                        "Proxy attivo"
                    }
                } else if self.net_state == "captive" {
                    "Rete Wi-Fi con login richiesto"
                } else if self.net_state == "offline" {
                    "Nessuna connessione"
                } else {
                    "In pausa, proxy fermo"
                }
            }
            (Lang::En, _) => {
                if !self.daemon {
                    if self.net_state == "open" {
                        "Engine stopped, direct Internet"
                    } else {
                        "Engine stopped, connectivity unverified"
                    }
                } else if matches!(self.mode.as_str(), "verifica" | "offline") {
                    if self.proxy {
                        "Proxy configured, verifying connectivity"
                    } else {
                        "Verifying connectivity"
                    }
                } else if self.mode == "attesa" && self.net_state == "open" {
                    "Direct Internet verified, proxy cooling down"
                } else if self.proxy {
                    if self.mode == "balanced" {
                        "Proxy verified, traffic balanced"
                    } else {
                        "Proxy active"
                    }
                } else if self.net_state == "captive" {
                    "Wi-Fi captive login required"
                } else if self.net_state == "offline" {
                    "No Internet connection"
                } else {
                    "Paused, proxy off"
                }
            }
        }
    }
}
pub enum Request {
    Evaluate,
    RecheckNetworks,
    Toggle {
        enable: bool,
        retry_now: bool,
        lang: Lang,
    },
    SetPreference(Preference),
    CheckUpdates {
        manual: bool,
    },
    WakeCheckUpdates,
    InstallUpdate,
    DismissUpdate(String),
    SetAutoCheckUpdates(bool),
    Downloads,
    Start {
        url: String,
        output: String,
        hash: String,
    },
    PauseDownload(String),
    ResumeDownload(String),
    Cancel(String),
    SetCallShieldMode(String),
    StartSpeedtest,
    CancelSpeedtest,
    PollSpeedtest,
    StartExtensionPair,
    SetSsidPreset {
        ssid: String,
        preset: Option<String>,
    },
    SetCellularBudgetBytes(Option<u64>),
    ToggleBlockCellular(String),
    TogglePinWifi {
        app: String,
        wifi_iface: String,
    },
    ToggleLatencyPriority(String),
    Quit,
    Panic,
    MigratePreference(Option<String>),
}
pub enum Event {
    Snapshot {
        snapshot: Box<Snapshot>,
        manual: bool,
    },
    UpdateState {
        banner: Option<UpdateBanner>,
        menubar_dot: Option<(String, String)>,
        auto_check_enabled: bool,
        manual_note: Option<String>,
    },
    Downloads(Result<Vec<DownloadJob>, String>),
    Speedtest(Option<SpeedtestView>),
    ExtensionPairCode(Result<String, String>),
    Migration(bool),
    Quit(Result<String, String>),
}
pub struct Worker {
    pub tx: mpsc::Sender<Request>,
    pub rx: mpsc::Receiver<Event>,
}
#[derive(Default)]
struct History {
    generation: u64,
    healthy: usize,
    failed: usize,
    last_switch: Option<Instant>,
    snapshot: Snapshot,
    last_note: String,
    last_log: Option<Instant>,
    last_socks_err: Option<(String, Instant)>,
    last_direct_err: Option<(String, Instant)>,
    last_captive_probe: Option<Instant>,
    last_captive_key: String,
    last_captive_state: String,
}
#[derive(Debug)]
pub struct CommandResult {
    pub status: i32,
    pub output: String,
    pub stderr: String,
}
impl CommandResult {
    pub fn error_text(&self) -> &str {
        let err = self.stderr.trim();
        if !err.is_empty() {
            err
        } else {
            self.output.trim()
        }
    }
}
async fn command(
    path: impl AsRef<std::ffi::OsStr>,
    args: &[String],
    timeout: u64,
) -> CommandResult {
    let mut child = tokio::process::Command::new(path);
    child.args(args).kill_on_drop(true);
    match tokio::time::timeout(Duration::from_secs(timeout), child.output()).await {
        Ok(Ok(out)) => CommandResult {
            status: out.status.code().unwrap_or(-1),
            output: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        },
        Ok(Err(e)) => CommandResult {
            status: -1,
            output: String::new(),
            stderr: e.to_string(),
        },
        Err(_) => CommandResult {
            status: -1,
            output: String::new(),
            stderr: "Tempo di attesa del comando scaduto".into(),
        },
    }
}
fn strings(args: &[&str]) -> Vec<String> {
    args.iter().map(|s| (*s).into()).collect()
}
async fn ctl(paths: &Paths, args: &[&str]) -> CommandResult {
    // Allow the authority's mutation, rollback, lock wait and margin to finish.
    command(
        paths.ctl(),
        &strings(args),
        if args.first() == Some(&"proxy-state") {
            8
        } else {
            80
        },
    )
    .await
}
async fn socks_enabled() -> bool {
    crate::control::any_socks_enabled().await.unwrap_or(false)
}
fn coordinator_state_from_paths(paths: &Paths) -> CoordinatorState {
    let opts = crate::control::proxyctl::Options {
        dir: paths.state.clone(),
        ..Default::default()
    };
    let snap = crate::control::proxyctl::Controller::new(opts).snapshot();
    CoordinatorState {
        generation: snap.generation,
        proxy: snap.proxy,
        preference: match snap.preference.as_str() {
            "on" => Preference::On,
            "off" => Preference::Off,
            _ => Preference::Automatic,
        },
        consistent: snap.consistent,
        seconds_since_safety: if snap.seconds_since_safety < 1e8 {
            snap.seconds_since_safety
        } else {
            f64::INFINITY
        },
        retry_after_s: snap.retry_after_s,
        rearms_in_window: snap.rearms_in_window,
        max_rearms: if snap.max_rearms == 0 {
            3
        } else {
            snap.max_rearms
        },
        safety_window_s: snap.safety_window_s,
        available: true,
    }
}
async fn listening() -> bool {
    tokio::time::timeout(
        Duration::from_secs(1),
        tokio::net::TcpStream::connect("127.0.0.1:1080"),
    )
    .await
    .is_ok_and(|r| r.is_ok())
}
async fn connectivity_raw(route: &str) -> crate::control::connectivity::ConnectivityResult {
    crate::control::connectivity::check(
        route == "socks",
        tokio_util::sync::CancellationToken::new(),
    )
    .await
}
fn record_connectivity(
    h: &mut History,
    route: &str,
    r: crate::control::connectivity::ConnectivityResult,
) -> bool {
    let ok = r.reachable && !r.target.is_empty();
    let slot = if route == "socks" {
        &mut h.last_socks_err
    } else {
        &mut h.last_direct_err
    };
    if ok {
        *slot = None;
    } else {
        let summary = if r.failures.is_empty() {
            "unreachable".to_string()
        } else {
            let mut sorted = r.failures.clone();
            sorted.sort();
            sorted.dedup();
            sorted.join("; ")
        };
        let should_log = match slot {
            Some((prev, at)) => prev != &summary || at.elapsed() >= Duration::from_secs(300),
            None => true,
        };
        if should_log {
            eprintln!(
                "{} app ev=connectivity_fail route={} err={}",
                chrono::Local::now().to_rfc3339(),
                route,
                summary
            );
            *slot = Some((summary, Instant::now()));
        }
    }
    ok
}
struct ProbeClients {
    api: reqwest::Client,
    captive_direct: reqwest::Client,
    by_ip_socks: Option<reqwest::Client>,
}
impl ProbeClients {
    fn new() -> Self {
        let api = reqwest::Client::builder()
            .no_proxy()
            .tls_built_in_root_certs(false)
            .timeout(Duration::from_secs(8))
            .build()
            .expect("UI network client");
        let captive_direct = reqwest::Client::builder()
            .no_proxy()
            .tls_built_in_root_certs(false)
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(1))
            .timeout(Duration::from_secs(2))
            .build()
            .expect("UI captive client");
        let by_ip_socks = reqwest::Proxy::all("socks5h://127.0.0.1:1080")
            .ok()
            .and_then(|proxy| {
                reqwest::Client::builder()
                    .proxy(proxy)
                    .tls_built_in_root_certs(false)
                    .tls_built_in_webpki_certs(true)
                    .redirect(reqwest::redirect::Policy::none())
                    .connect_timeout(Duration::from_secs(1))
                    .timeout(Duration::from_secs(2))
                    .build()
                    .ok()
            });
        Self {
            api,
            captive_direct,
            by_ip_socks,
        }
    }
}
fn parse_http_captive_response(raw: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(raw);
    let (head, body) = text
        .split_once("\r\n\r\n")
        .or_else(|| text.split_once("\n\n"))?;
    let status_line = head.lines().next()?;
    let code = status_line.split_whitespace().nth(1)?;
    if code.parse::<u16>().is_err() {
        return None;
    }
    Some(format!("{}\n{code}", body.trim()))
}
async fn read_http_captive_bound(iface: &crate::model::Interface) -> Option<String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let addrs = crate::dns::resolve_on_interface_family(
        iface,
        "captive.apple.com",
        80,
        Duration::from_millis(900),
        false,
    )
    .await
    .ok()?;
    for addr in addrs {
        let Ok(mut stream) =
            crate::platform::connect_bound(iface, addr, Duration::from_secs(1)).await
        else {
            continue;
        };
        let req = b"GET /hotspot-detect.html HTTP/1.0\r\nHost: captive.apple.com\r\nConnection: close\r\n\r\n";
        if stream.write_all(req).await.is_err() {
            continue;
        }
        let mut buf = Vec::with_capacity(2048);
        if tokio::time::timeout(
            Duration::from_secs(2),
            stream.take(16384).read_to_end(&mut buf),
        )
        .await
        .is_ok_and(|r| r.is_ok())
            && let Some(formatted) = parse_http_captive_response(&buf)
        {
            return Some(formatted);
        }
    }
    None
}
async fn apple(clients: &ProbeClients, iface: Option<&crate::model::Interface>) -> String {
    if let Some(iface) = iface {
        let raw = read_http_captive_bound(iface).await.unwrap_or_default();
        return captive_response(&raw).into();
    }
    let raw = match clients
        .captive_direct
        .get("http://captive.apple.com/hotspot-detect.html")
        .send()
        .await
    {
        Ok(mut resp) => {
            let code = resp.status().as_u16();
            let mut body = Vec::new();
            while body.len() < 16384
                && let Ok(Some(chunk)) = resp.chunk().await
            {
                let remaining = 16384 - body.len();
                let take = chunk.len().min(remaining);
                body.extend_from_slice(&chunk[..take]);
            }
            format!("{}\n{code}", String::from_utf8_lossy(&body).trim())
        }
        Err(_) => String::new(),
    };
    captive_response(&raw).into()
}
struct WifiCandidate {
    key: String,
    device: String,
    iface: Option<crate::model::Interface>,
}
async fn find_wifi(status: Option<&Status>) -> Option<WifiCandidate> {
    if let Some(iface) = status.and_then(|s| {
        s.ifaces
            .iter()
            .find(|i| i.active() && i.hardware_port == "Wi-Fi")
    }) {
        if iface.ipv4.parse::<std::net::Ipv4Addr>().is_ok() {
            let key = format!("{}:{}:{}", iface.name, iface.ipv4, iface.gateway);
            let model_iface = crate::model::Interface {
                name: iface.name.clone(),
                hardware_port: iface.hardware_port.clone(),
                index: iface.index.unwrap_or(0),
                ipv4: iface.ipv4.clone(),
                ipv6: vec![],
                gateway: iface.gateway.clone(),
                dns: iface.dns.clone(),
                network: iface.network.clone(),
                epoch: 0,
                cellular: false,
            };
            return Some(WifiCandidate {
                key,
                device: iface.name.clone(),
                iface: (model_iface.index > 0).then_some(model_iface),
            });
        }
        return None;
    }
    let discovered = crate::platform::discover().await.ok()?;
    let iface = discovered
        .into_iter()
        .find(|i| i.index > 0 && i.hardware_port == "Wi-Fi")?;
    if iface.ipv4.parse::<std::net::Ipv4Addr>().is_err() {
        return None;
    }
    let key = format!("{}:{}:{}", iface.name, iface.ipv4, iface.gateway);
    let device = iface.name.clone();
    Some(WifiCandidate {
        key,
        device,
        iface: Some(iface),
    })
}
async fn wifi(
    clients: &ProbeClients,
    status: Option<&Status>,
    h: &mut History,
) -> (String, String, String, bool) {
    let Some(candidate) = find_wifi(status).await else {
        h.last_captive_key.clear();
        h.last_captive_state.clear();
        h.last_captive_probe = None;
        return (String::new(), String::new(), "offline".into(), false);
    };
    let probe_due = candidate.key != h.last_captive_key
        || h.last_captive_state != "open"
        || h.last_captive_probe
            .is_none_or(|at| at.elapsed() >= Duration::from_secs(25));
    let state = if probe_due {
        let probed = apple(clients, candidate.iface.as_ref()).await;
        h.last_captive_key = candidate.key.clone();
        h.last_captive_state = probed.clone();
        h.last_captive_probe = Some(Instant::now());
        probed
    } else {
        h.last_captive_state.clone()
    };
    let pending = keep_captive(
        candidate.key == h.snapshot.wifi_key && h.snapshot.wifi_pending,
        &state,
    );
    (candidate.key, candidate.device, state, pending)
}
fn read_local_policy_summary(
    state_dir: &std::path::Path,
) -> (Vec<String>, Vec<String>, Vec<String>, Option<u64>) {
    let rules = crate::rules::RuleSet::load_user_only(state_dir);
    let mut blocked = BTreeSet::new();
    let mut pinned = BTreeSet::new();
    let mut latency = BTreeSet::new();
    for rule in rules.rules {
        if rule.app.is_empty() || !rule.host.is_empty() || rule.port != 0 {
            continue;
        }
        if rule.block_on_cellular {
            blocked.insert(rule.app.clone());
        }
        if rule.pin_iface.is_some() {
            pinned.insert(rule.app.clone());
        }
        if rule.strategy == "latency" {
            latency.insert(rule.app);
        }
    }
    let limit = fs::read(state_dir.join("budgets.json"))
        .ok()
        .and_then(|bytes| serde_json::from_slice::<crate::budgets::BudgetConfig>(&bytes).ok())
        .and_then(|cfg| cfg.rules.get("cellular").and_then(|r| r.daily_limit_bytes));
    (
        blocked.into_iter().collect(),
        pinned.into_iter().collect(),
        latency.into_iter().collect(),
        limit,
    )
}

fn apply_app_rule_mutation(
    rules: &mut crate::rules::RuleSet,
    app: &str,
    mutate: impl FnOnce(&mut crate::rules::Rule),
) -> Result<(), String> {
    let clean = app.trim().to_ascii_lowercase();
    if clean.is_empty() {
        return Err("Nome app mancante.".to_string());
    }
    if let Some(idx) = rules
        .rules
        .iter()
        .position(|r| r.app == clean && r.host.is_empty() && r.port == 0)
    {
        mutate(&mut rules.rules[idx]);
        if rules.rules[idx].strategy.is_empty()
            && !rules.rules[idx].block_on_cellular
            && rules.rules[idx].pin_iface.is_none()
        {
            rules.rules.remove(idx);
        }
    } else {
        let mut rule = crate::rules::Rule {
            app: clean,
            ..Default::default()
        };
        mutate(&mut rule);
        if !rule.strategy.is_empty() || rule.block_on_cellular || rule.pin_iface.is_some() {
            rules.rules.push(rule);
        }
    }
    Ok(())
}

async fn mutate_app_rule(
    paths: &Paths,
    client: &reqwest::Client,
    app: &str,
    mutate: impl FnOnce(&mut crate::rules::Rule),
) -> Result<(), String> {
    let current = api_request(paths, client, "/rules", None).await?;
    let mut rules: crate::rules::RuleSet =
        serde_json::from_value(current).map_err(|e| e.to_string())?;
    apply_app_rule_mutation(&mut rules, app, mutate)?;
    let payload = serde_json::to_value(&rules).map_err(|e| e.to_string())?;
    api_put_request(paths, client, "/rules", payload)
        .await
        .map(|_| ())
}

async fn read_status(client: &reqwest::Client, state_dir: Option<&Path>) -> Option<Status> {
    let mut req = client
        .get("http://127.0.0.1:8473/status")
        .timeout(Duration::from_secs(1));
    if let Some(dir) = state_dir
        && let Ok(tok) = tokio::fs::read_to_string(dir.join("api-token")).await
    {
        let trimmed = tok.trim();
        if trimmed.len() >= 16 {
            req = req.bearer_auth(trimmed);
        }
    }
    req.send()
        .await
        .ok()?
        .error_for_status()
        .ok()?
        .json()
        .await
        .ok()
}

// Keep testing a configured proxy during a transition. When the system is
// already direct, only probe SOCKS if balancing can actually be enabled.
fn should_probe_proxy(daemon: bool, proxy: bool, paths: usize, preference: Preference) -> bool {
    daemon && (proxy || (paths >= 2 && preference != Preference::Off))
}

// An interface can lose admission between the initial status read and
// smartlbctl's final gate. Never display the requested state as the actual one.
fn reconcile_activation(decision: &mut Decision, enabled: bool, signals: &Signals) {
    if decision.action == Transition::Enable && !enabled {
        let (mode, state) = if signals.captive {
            ("captive", "captive")
        } else if signals.direct_ok {
            ("fallback", "open")
        } else {
            ("verifica", "unknown")
        };
        decision.mode = mode.into();
        decision.net_state = state.into();
    }
}

async fn evaluate(paths: &Paths, clients: &ProbeClients, h: &mut History) -> Snapshot {
    let coord_paths = paths.clone();
    let policy_dir = paths.state.clone();
    let (
        coord,
        daemon,
        status,
        speedtest,
        (
            blocked_cellular_apps,
            pinned_wifi_apps,
            latency_priority_apps,
            cellular_daily_limit_bytes,
        ),
        mut proxy,
    ) = tokio::join!(
        async move {
            tokio::task::spawn_blocking(move || coordinator_state_from_paths(&coord_paths))
                .await
                .unwrap_or_default()
        },
        listening(),
        read_status(&clients.api, Some(&paths.state)),
        async {
            match clients
                .api
                .get("http://127.0.0.1:8473/speedtest")
                .timeout(Duration::from_secs(1))
                .send()
                .await
            {
                Ok(r) if r.status().is_success() => r.json::<SpeedtestView>().await.ok(),
                _ => None,
            }
        },
        async move {
            tokio::task::spawn_blocking(move || read_local_policy_summary(&policy_dir))
                .await
                .unwrap_or_default()
        },
        socks_enabled()
    );
    let paths_count = status.as_ref().map_or(0, Status::healthy);
    let probe_proxy = should_probe_proxy(daemon, proxy, paths_count, coord.preference);
    let route = if probe_proxy { "socks" } else { "direct" };
    let ((key, device, wifi_state, wifi_captive), result) =
        tokio::join!(wifi(clients, status.as_ref(), h), connectivity_raw(route));
    let reachable = record_connectivity(h, route, result);
    let proxy_ok = probe_proxy && reachable;
    let check_direct = !proxy_ok
        || !proxy
        || wifi_captive
        || coord.preference == Preference::Off
        || paths_count < 2;
    let direct_ok = if !probe_proxy {
        reachable
    } else if check_direct {
        record_connectivity(h, "direct", connectivity_raw("direct").await)
    } else {
        false
    };
    let direct_captive = check_direct && !direct_ok && apple(clients, None).await == "captive";
    let captive = wifi_captive || direct_captive;
    let by_ip = if probe_proxy
        && paths_count >= 2
        && !proxy_ok
        && !direct_ok
        && let Some(socks_client) = clients.by_ip_socks.as_ref()
    {
        socks_client.get("https://1.1.1.1/").send().await.is_ok()
    } else {
        false
    };
    let same = coord.available && h.generation == coord.generation;
    h.healthy = if proxy_ok && (!captive || coord.preference == Preference::On) {
        if same { h.healthy + 1 } else { 1 }
    } else {
        0
    };
    h.failed = if probe_proxy && !proxy_ok && direct_ok {
        if same { h.failed + 1 } else { 1 }
    } else {
        0
    };
    let signals = Signals {
        paths: paths_count,
        daemon,
        proxy_ok,
        direct_ok,
        by_ip,
        captive,
    };
    let mut decision = decide_network(
        &signals,
        &DecisionInput {
            proxy_enabled: proxy,
            since_switch: h
                .last_switch
                .map(|t| t.elapsed().as_secs_f64())
                .unwrap_or(f64::INFINITY),
            failure_rounds: h.failed,
            healthy_rounds: h.healthy,
            since_safety: coord.seconds_since_safety,
            rearms: coord.rearms_in_window,
            retry_after: Some(coord.retry_after_s),
            preference: coord.preference,
        },
    );
    if should_apply_auto_decision(&decision, &coord) {
        let enable = decision.action == Transition::Enable;
        let generation = coord.generation.to_string();
        let reason = format!("app_{}", decision.mode);
        let result = ctl(
            paths,
            &[
                if enable {
                    "sysproxy-on"
                } else {
                    "sysproxy-off"
                },
                "--mode",
                if !enable && decision.mode == "fallback" {
                    "safety"
                } else {
                    "auto"
                },
                "--generation",
                &generation,
                "--reason",
                &reason,
            ],
        )
        .await;
        proxy = socks_enabled().await;
        if result.status == 0 || !enable {
            h.last_switch = Some(Instant::now());
        }
        h.last_note = format!("{}:{}", if enable { "on" } else { "off" }, result.status);
        if result.status != 0 {
            eprintln!(
                "SmartLB app proxy command refused: {}",
                first_line(result.error_text())
            );
        }
    } else if decision.action != Transition::Keep {
        h.last_note = "coord_unavailable".into();
    }
    reconcile_activation(&mut decision, proxy, &signals);
    let availability = |s: &Status| (s.healthy(), s.iphone_usb_without_address);
    if h.snapshot.mode != decision.mode
        || h.snapshot.status.as_ref().map(availability) != status.as_ref().map(availability)
        || h.last_log
            .is_none_or(|t| t.elapsed() > Duration::from_secs(300))
    {
        println!(
            "{} app ev=decision mode={} action={:?} paths={} daemon={} via_proxy={} direct={} wifi_captive={} generation={} iphone_usb_without_address={}",
            chrono::Local::now().to_rfc3339(),
            decision.mode,
            decision.action,
            paths_count,
            daemon,
            if !probe_proxy {
                "skipped"
            } else if proxy_ok {
                "true"
            } else {
                "false"
            },
            direct_ok,
            captive,
            coord.generation,
            match status.as_ref() {
                Some(s) if s.iphone_usb_without_address => "true",
                Some(_) => "false",
                None => "unknown",
            }
        );
        h.last_log = Some(Instant::now());
    }
    h.generation = coord.generation;
    let is_captive = !proxy_ok && direct_captive;
    Snapshot {
        daemon,
        proxy,
        preference: coord.preference,
        mode: if is_captive {
            "captive".into()
        } else {
            decision.mode
        },
        net_state: if is_captive {
            "captive".into()
        } else {
            decision.net_state
        },
        status,
        retry_after: coord.retry_after_s,
        wifi_key: key,
        wifi_device: device,
        wifi_state,
        wifi_pending: captive,
        message: h.snapshot.message.take(),
        speedtest,
        blocked_cellular_apps,
        pinned_wifi_apps,
        latency_priority_apps,
        cellular_daily_limit_bytes,
    }
}
async fn api_send_json(
    paths: &Paths,
    client: &reqwest::Client,
    method: reqwest::Method,
    path: &str,
    body: Option<Value>,
) -> Result<Value, String> {
    let token = tokio::fs::read_to_string(paths.state.join("api-token"))
        .await
        .map_err(|e| e.to_string())?;
    let url = format!("http://127.0.0.1:8473{path}");
    let mut req = client.request(method, url).bearer_auth(token.trim());
    if let Some(body) = body {
        req = req.json(&body);
    }
    let response = req.send().await.map_err(|e| e.to_string())?;
    let status = response.status();
    let data = response.json::<Value>().await.map_err(|e| e.to_string())?;
    if !status.is_success() {
        return Err(data
            .get("error")
            .and_then(|v| v.as_str())
            .unwrap_or("Il motore non risponde alla richiesta.")
            .into());
    }
    Ok(data)
}
async fn api_request(
    paths: &Paths,
    client: &reqwest::Client,
    path: &str,
    body: Option<Value>,
) -> Result<Value, String> {
    let method = if body.is_some() {
        reqwest::Method::POST
    } else {
        reqwest::Method::GET
    };
    api_send_json(paths, client, method, path, body).await
}
async fn api_put_request(
    paths: &Paths,
    client: &reqwest::Client,
    path: &str,
    body: Value,
) -> Result<Value, String> {
    api_send_json(paths, client, reqwest::Method::PUT, path, Some(body)).await
}
async fn jobs(paths: &Paths, client: &reqwest::Client) -> Result<Vec<DownloadJob>, String> {
    let value = api_request(paths, client, "/downloads", None).await?;
    let mut jobs: Vec<DownloadJob> = serde_json::from_value(value).map_err(|e| e.to_string())?;
    jobs.reverse();
    Ok(jobs)
}
fn file_mtime(path: &std::path::Path) -> Option<SystemTime> {
    fs::metadata(path).ok().and_then(|m| m.modified().ok())
}

fn progress_text(prog: &crate::control::update::UpdateProgress) -> Option<String> {
    use crate::control::update::UpdateStage;
    let tag = prog.target_tag.as_deref().unwrap_or("");
    let s = match prog.stage {
        UpdateStage::Checking => "Checking release…".to_string(),
        UpdateStage::Downloading => {
            if tag.is_empty() {
                "Downloading update…".to_string()
            } else {
                format!("Downloading {tag}…")
            }
        }
        UpdateStage::Verifying => "Verifying SHA-256…".to_string(),
        UpdateStage::Installing => "Installing update…".to_string(),
        UpdateStage::VerifyingHealth => "Starting updated engine…".to_string(),
        UpdateStage::Idle | UpdateStage::Done | UpdateStage::Failed => return None,
    };
    Some(s)
}

fn emit_update_state(
    state_dir: &std::path::Path,
    events: &mpsc::Sender<Event>,
    installing: bool,
    manual_note: Option<String>,
) {
    let st = crate::control::update::load_state(state_dir);
    let prog = crate::control::update::load_progress(state_dir);
    let active_installing = installing || prog.stage.is_active();
    let progress_label = progress_text(&prog);
    let current = env!("CARGO_PKG_VERSION");
    let menubar_dot = crate::control::update::cached_available_update_for(&st, current, true);
    let banner = crate::control::update::cached_available_update_for(&st, current, false).map(
        |(tag, html_url)| UpdateBanner {
            tag,
            html_url,
            installing: active_installing,
            stage: prog.stage,
            progress_label,
        },
    );
    let _ = events.send(Event::UpdateState {
        banner,
        menubar_dot,
        auto_check_enabled: st.auto_check_enabled,
        manual_note,
    });
}

fn spawn_update_check(
    state_dir: PathBuf,
    events: mpsc::Sender<Event>,
    in_flight: Arc<AtomicBool>,
    install_flag: Arc<AtomicBool>,
    manual: bool,
) {
    if in_flight.swap(true, Ordering::SeqCst) {
        return;
    }
    tokio::spawn(async move {
        let res = crate::control::update::check_updates_once(&state_dir, manual).await;
        let installing = install_flag.load(Ordering::SeqCst);
        let manual_note = if manual {
            match &res {
                Ok(st) => {
                    match crate::control::update::cached_available_update_for(
                        st,
                        env!("CARGO_PKG_VERSION"),
                        true,
                    ) {
                        Some((tag, _)) => Some(format!("Update {tag} available")),
                        None => Some(format!("Up to date (v{})", env!("CARGO_PKG_VERSION"))),
                    }
                }
                Err(e) => Some(format!("Update check failed: {e}")),
            }
        } else {
            None
        };
        emit_update_state(&state_dir, &events, installing, manual_note);
        in_flight.store(false, Ordering::SeqCst);
    });
}

pub fn start(paths: Paths) -> Worker {
    let (tx, requests) = mpsc::channel();
    let (events, rx) = mpsc::channel();
    std::thread::Builder::new()
        .name("SmartLB UI network control".into())
        .spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("UI network runtime");
            runtime.block_on(async move {
                let clients = ProbeClients::new();
                let client = &clients.api;
                let mut history = History::default();
                let booted_at = Instant::now();
                let mut last_update_gate = Instant::now() - Duration::from_secs(600);
                let update_in_flight = Arc::new(AtomicBool::new(false));
                let install_in_progress = Arc::new(AtomicBool::new(false));
                let wake_pending = Arc::new(AtomicBool::new(false));
                let check_file = crate::control::update::state_path(&paths.state);
                let prog_file = crate::control::update::progress_path(&paths.state);
                let mut last_check_mtime = file_mtime(&check_file);
                let mut last_prog_mtime = file_mtime(&prog_file);
                emit_update_state(&paths.state, &events, false, None);
                while let Ok(first) = requests.recv() {
                    let mut batch = vec![first];
                    while let Ok(more) = requests.try_recv() {
                        batch.push(more);
                    }
                    // Coalesce stale background Evaluate polls and serve Quit/Panic immediately.
                    if let Some(quit_req) = batch
                        .iter()
                        .position(|r| matches!(r, Request::Quit | Request::Panic))
                        .map(|idx| batch.swap_remove(idx))
                    {
                        let r = if matches!(quit_req, Request::Panic) {
                            ctl(&paths, &["panic"]).await
                        } else {
                            ctl(
                                &paths,
                                &["sysproxy-off", "--mode", "auto", "--reason", "app_quit"],
                            )
                            .await
                        };
                        let result = if r.status == 0 {
                            Ok(r.output)
                        } else {
                            Err(r.output)
                        };
                        let _ = events.send(Event::Quit(result));
                        break;
                    }
                    let mut seen_evaluate = false;
                    let mut seen_poll_speedtest = false;
                    let mut filtered = Vec::with_capacity(batch.len());
                    for req in batch.into_iter().rev() {
                        if matches!(req, Request::Evaluate) {
                            if seen_evaluate {
                                continue;
                            }
                            seen_evaluate = true;
                        }
                        if matches!(req, Request::PollSpeedtest) {
                            if seen_poll_speedtest {
                                continue;
                            }
                            seen_poll_speedtest = true;
                        }
                        filtered.push(req);
                    }
                    filtered.reverse();
                    for request in filtered {
                        match request {
                            Request::RecheckNetworks => {
                                let result = api_request(
                                    &paths,
                                    client,
                                    "/networks/recheck",
                                    Some(json!({})),
                                )
                                .await;
                                history.snapshot.message = match result {
                                    Ok(_) => None,
                                    Err(error) => Some(format!("Verifica non avviata: {error}")),
                                };
                                let snapshot = evaluate(&paths, &clients, &mut history).await;
                                history.snapshot = snapshot.clone();
                                history.snapshot.message = None;
                                let _ = events.send(Event::Snapshot {
                                    snapshot: Box::new(snapshot),
                                    manual: true,
                                });
                            }
                            Request::Evaluate => {
                                let snapshot = evaluate(&paths, &clients, &mut history).await;
                                history.snapshot = snapshot.clone();
                                history.snapshot.message = None;
                                let _ = events.send(Event::Snapshot {
                                    snapshot: Box::new(snapshot),
                                    manual: false,
                                });
                                let cur_check_mtime = file_mtime(&check_file);
                                let cur_prog_mtime = file_mtime(&prog_file);
                                if cur_check_mtime != last_check_mtime
                                    || cur_prog_mtime != last_prog_mtime
                                {
                                    last_check_mtime = cur_check_mtime;
                                    last_prog_mtime = cur_prog_mtime;
                                    emit_update_state(
                                        &paths.state,
                                        &events,
                                        install_in_progress.load(Ordering::SeqCst),
                                        None,
                                    );
                                }
                                if booted_at.elapsed() >= Duration::from_secs(20)
                                    && last_update_gate.elapsed() >= Duration::from_secs(300)
                                {
                                    last_update_gate = Instant::now();
                                    let st = crate::control::update::load_state(&paths.state);
                                    if crate::control::update::should_check_now(
                                        &st,
                                        crate::control::update::now_secs(),
                                    ) {
                                        spawn_update_check(
                                            paths.state.clone(),
                                            events.clone(),
                                            update_in_flight.clone(),
                                            install_in_progress.clone(),
                                            false,
                                        );
                                    }
                                }
                            }
                            Request::SetPreference(pref) => {
                                let val = match pref {
                                    Preference::Automatic => "automatic",
                                    Preference::On => "on",
                                    Preference::Off => "off",
                                };
                                let r = ctl(&paths, &["proxy-pref", val]).await;
                                if r.status != 0 {
                                    history.snapshot.message =
                                        Some(first_line(r.error_text()).to_string());
                                } else {
                                    history.snapshot.message = None;
                                }
                                let snapshot = evaluate(&paths, &clients, &mut history).await;
                                history.snapshot = snapshot.clone();
                                history.snapshot.message = None;
                                let _ = events.send(Event::Snapshot {
                                    snapshot: Box::new(snapshot),
                                    manual: true,
                                });
                            }
                            Request::CheckUpdates { manual } => {
                                spawn_update_check(
                                    paths.state.clone(),
                                    events.clone(),
                                    update_in_flight.clone(),
                                    install_in_progress.clone(),
                                    manual,
                                );
                            }
                            Request::WakeCheckUpdates => {
                                if !wake_pending.swap(true, Ordering::SeqCst) {
                                    let wake_flag = wake_pending.clone();
                                    let state_dir = paths.state.clone();
                                    let ev_tx = events.clone();
                                    let in_flight = update_in_flight.clone();
                                    let inst_flag = install_in_progress.clone();
                                    tokio::spawn(async move {
                                        tokio::time::sleep(Duration::from_secs(8)).await;
                                        wake_flag.store(false, Ordering::SeqCst);
                                        let st = crate::control::update::load_state(&state_dir);
                                        if crate::control::update::should_check_now(
                                            &st,
                                            crate::control::update::now_secs(),
                                        ) {
                                            spawn_update_check(
                                                state_dir,
                                                ev_tx,
                                                in_flight,
                                                inst_flag,
                                                false,
                                            );
                                        }
                                    });
                                }
                            }
                            Request::InstallUpdate => {
                                if !install_in_progress.swap(true, Ordering::SeqCst) {
                                    emit_update_state(&paths.state, &events, true, None);
                                    let ctl_path = paths.ctl();
                                    let state_dir = paths.state.clone();
                                    let ev_tx = events.clone();
                                    let flag = install_in_progress.clone();
                                    tokio::spawn(async move {
                                        let launched = tokio::task::spawn_blocking(move || {
                                            crate::control::update::spawn_detached_self_update(
                                                &ctl_path,
                                            )
                                        })
                                        .await
                                        .unwrap_or_else(|e| Err(e.to_string()));
                                        match launched {
                                            Ok(()) => {
                                                crate::control::update::send_notification(
                                                    "SmartLB",
                                                    "Installing update in the background…",
                                                );
                                                let mut prev_stage = None;
                                                let mut finished = false;
                                                for _ in 0..180 {
                                                    tokio::time::sleep(Duration::from_secs(1)).await;
                                                    let prog = crate::control::update::load_progress(
                                                        &state_dir,
                                                    );
                                                    let cur = (prog.stage, prog.detail.clone());
                                                    if !prog.stage.is_active() {
                                                        use crate::control::update::UpdateStage;
                                                        flag.store(false, Ordering::SeqCst);
                                                        let note = if prog.stage == UpdateStage::Failed {
                                                            prog.detail.as_deref().map(|d| format!("Update failed: {d}"))
                                                        } else {
                                                            None
                                                        };
                                                        emit_update_state(
                                                            &state_dir,
                                                            &ev_tx,
                                                            false,
                                                            note,
                                                        );
                                                        finished = true;
                                                        break;
                                                    }
                                                    if prev_stage.as_ref() != Some(&cur) {
                                                        prev_stage = Some(cur);
                                                        emit_update_state(
                                                            &state_dir,
                                                            &ev_tx,
                                                            true,
                                                            None,
                                                        );
                                                    }
                                                }
                                                if !finished {
                                                    flag.store(false, Ordering::SeqCst);
                                                    emit_update_state(
                                                        &state_dir,
                                                        &ev_tx,
                                                        false,
                                                        None,
                                                    );
                                                }
                                            }
                                            Err(err) => {
                                                flag.store(false, Ordering::SeqCst);
                                                emit_update_state(
                                                    &state_dir,
                                                    &ev_tx,
                                                    false,
                                                    Some(format!("Update launch failed: {err}")),
                                                );
                                            }
                                        }
                                    });
                                }
                            }
                            Request::DismissUpdate(tag) => {
                                crate::control::update::dismiss_tag(&paths.state, &tag);
                                emit_update_state(
                                    &paths.state,
                                    &events,
                                    install_in_progress.load(Ordering::SeqCst),
                                    None,
                                );
                            }
                            Request::SetAutoCheckUpdates(enabled) => {
                                crate::control::update::set_auto_check_enabled(
                                    &paths.state,
                                    enabled,
                                );
                                emit_update_state(
                                    &paths.state,
                                    &events,
                                    install_in_progress.load(Ordering::SeqCst),
                                    None,
                                );
                                if enabled {
                                    spawn_update_check(
                                        paths.state.clone(),
                                        events.clone(),
                                        update_in_flight.clone(),
                                        install_in_progress.clone(),
                                        false,
                                    );
                                }
                            }
                            Request::Toggle { enable, retry_now, lang } => {
                                let mut message = None;
                                let note;
                                if enable {
                                    let result =
                                        manual_enable(&mut LiveManualControl(&paths, client), retry_now, lang)
                                            .await;
                                    message = result.message;
                                    note = result.note;
                                } else {
                                    let r = ctl(
                                        &paths,
                                        &[
                                            "sysproxy-off",
                                            "--mode",
                                            "manual",
                                            "--reason",
                                            "app_toggle",
                                        ],
                                    )
                                    .await;
                                    note = format!("off:{}", r.status);
                                    if r.status != 0 {
                                        message = Some(format!(
                                            "Non sono riuscito a spegnere il proxy: {}",
                                            first_line(r.error_text())
                                        ));
                                    }
                                }
                                let actual = socks_enabled().await;
                                if actual != enable && message.is_none() {
                                    message = Some(
                                        if enable {
                                            "Il proxy è rimasto spento: riprova tra poco."
                                        } else {
                                            "Non sono riuscito a spegnere il proxy: riprova."
                                        }
                                        .into(),
                                    );
                                }
                                println!(
                                    "{} app ev=proxy_manual requested={} actual={} esito={}",
                                    chrono::Local::now().to_rfc3339(),
                                    enable,
                                    actual,
                                    note
                                );
                                history.last_switch = Some(Instant::now());
                                history.healthy = 0;
                                history.snapshot.message = message;
                                let snapshot = evaluate(&paths, &clients, &mut history).await;
                                history.snapshot = snapshot.clone();
                                history.snapshot.message = None;
                                let _ = events.send(Event::Snapshot {
                                    snapshot: Box::new(snapshot),
                                    manual: true,
                                });
                            }
                            Request::Downloads => {
                                let _ = events.send(Event::Downloads(jobs(&paths, client).await));
                            }
                            Request::Start { url, output, hash } => {
                                let result = async {
                                    let parsed = url::Url::parse(url.trim()).map_err(|_| {
                                        "Inserisci il collegamento HTTPS diretto al file."
                                            .to_string()
                                    })?;
                                    if parsed.scheme() != "https" || parsed.host_str().is_none() {
                                        return Err(
                                            "Inserisci il collegamento HTTPS diretto al file."
                                                .into(),
                                        );
                                    }
                                    if output.is_empty() {
                                        return Err("Scegli dove salvare il file.".into());
                                    }
                                    if std::path::Path::new(&output).exists() {
                                        return Err(
                                            "Il file esiste già. Scegli un nome nuovo per conservarlo."
                                                .into(),
                                        );
                                    }
                                    let mut payload = json!({
                                        "url": url.trim(),
                                        "output": output,
                                        "streams": 8,
                                        "resumable": true
                                    });
                                    if !hash.trim().is_empty() {
                                        payload["sha256"] = json!(hash.trim());
                                    }
                                    api_request(&paths, client, "/downloads", Some(payload)).await?;
                                    jobs(&paths, client).await
                                }
                                .await;
                                let _ = events.send(Event::Downloads(result));
                            }
                            Request::PauseDownload(id) => {
                                let result = async {
                                    api_request(
                                        &paths,
                                        client,
                                        &format!("/downloads/{id}/pause"),
                                        Some(json!({})),
                                    )
                                    .await?;
                                    jobs(&paths, client).await
                                }
                                .await;
                                let _ = events.send(Event::Downloads(result));
                            }
                            Request::ResumeDownload(id) => {
                                let result = async {
                                    api_request(
                                        &paths,
                                        client,
                                        &format!("/downloads/{id}/resume"),
                                        Some(json!({})),
                                    )
                                    .await?;
                                    jobs(&paths, client).await
                                }
                                .await;
                                let _ = events.send(Event::Downloads(result));
                            }
                            Request::Cancel(id) => {
                                let result = async {
                                    api_request(
                                        &paths,
                                        client,
                                        &format!("/downloads/{id}/cancel"),
                                        Some(json!({})),
                                    )
                                    .await?;
                                    jobs(&paths, client).await
                                }
                                .await;
                                let _ = events.send(Event::Downloads(result));
                            }
                            Request::SetCallShieldMode(mode) => {
                                let result = api_request(
                                    &paths,
                                    client,
                                    "/call-shield",
                                    Some(json!({"mode": mode})),
                                )
                                .await;
                                history.snapshot.message = result.err();
                                let snapshot = evaluate(&paths, &clients, &mut history).await;
                                history.snapshot = snapshot.clone();
                                history.snapshot.message = None;
                                let _ = events.send(Event::Snapshot {
                                    snapshot: Box::new(snapshot),
                                    manual: true,
                                });
                            }
                            Request::StartSpeedtest => {
                                let result = api_request(
                                    &paths,
                                    client,
                                    "/speedtest",
                                    Some(json!({})),
                                )
                                .await;
                                history.snapshot.message = result.err();
                                let snapshot = evaluate(&paths, &clients, &mut history).await;
                                history.snapshot = snapshot.clone();
                                history.snapshot.message = None;
                                let _ = events.send(Event::Snapshot {
                                    snapshot: Box::new(snapshot),
                                    manual: true,
                                });
                            }
                            Request::CancelSpeedtest => {
                                let result = api_request(
                                    &paths,
                                    client,
                                    "/speedtest/cancel",
                                    Some(json!({})),
                                )
                                .await;
                                history.snapshot.message = result.err();
                                let snapshot = evaluate(&paths, &clients, &mut history).await;
                                history.snapshot = snapshot.clone();
                                history.snapshot.message = None;
                                let _ = events.send(Event::Snapshot {
                                    snapshot: Box::new(snapshot),
                                    manual: true,
                                });
                            }
                            Request::PollSpeedtest => {
                                let st = match client
                                    .get("http://127.0.0.1:8473/speedtest")
                                    .timeout(Duration::from_secs(1))
                                    .send()
                                    .await
                                {
                                    Ok(r) if r.status().is_success() => {
                                        r.json::<SpeedtestView>().await.ok()
                                    }
                                    _ => None,
                                };
                                let _ = events.send(Event::Speedtest(st));
                            }
                            Request::StartExtensionPair => {
                                let res = api_request(&paths, client, "/extension/pair/start", Some(json!({})))
                                    .await
                                    .and_then(|v| {
                                        v.get("code")
                                            .and_then(|c| c.as_str())
                                            .map(str::to_owned)
                                            .ok_or_else(|| "Risposta pairing non valida.".to_string())
                                    });
                                let _ = events.send(Event::ExtensionPairCode(res));
                            }
                            Request::SetSsidPreset { ssid, preset } => {
                                let result = async {
                                    let key = ssid.trim().to_string();
                                    if key.is_empty() {
                                        return Err("Connettiti a una rete Wi-Fi per salvare il profilo.".to_string());
                                    }
                                    let mut profiles = api_request(&paths, client, "/profiles", None).await?;
                                    let obj = profiles
                                        .as_object_mut()
                                        .ok_or_else(|| "Profili Wi-Fi non validi.".to_string())?;
                                    match preset {
                                        Some(p) => {
                                            obj.insert(key, json!({"preset": p}));
                                        }
                                        None => {
                                            obj.remove(&key);
                                        }
                                    }
                                    api_put_request(&paths, client, "/profiles", profiles).await
                                }
                                .await;
                                history.snapshot.message = result.err();
                                let snapshot = evaluate(&paths, &clients, &mut history).await;
                                history.snapshot = snapshot.clone();
                                history.snapshot.message = None;
                                let _ = events.send(Event::Snapshot {
                                    snapshot: Box::new(snapshot),
                                    manual: true,
                                });
                            }
                            Request::SetCellularBudgetBytes(limit_bytes) => {
                                let result = async {
                                    let current = api_request(&paths, client, "/budgets", None).await?;
                                    let mut cfg: crate::budgets::BudgetConfig = current
                                        .get("config")
                                        .and_then(|v| serde_json::from_value(v.clone()).ok())
                                        .unwrap_or_default();
                                    if let Some(limit) = limit_bytes.filter(|&b| b > 0) {
                                        let rule = cfg.rules.entry("cellular".into()).or_default();
                                        rule.daily_limit_bytes = Some(limit);
                                    } else if let Some(rule) = cfg.rules.get_mut("cellular") {
                                        rule.daily_limit_bytes = None;
                                        if rule.monthly_limit_bytes.is_none() && !rule.hard_pause_bulk {
                                            cfg.rules.remove("cellular");
                                        }
                                    }
                                    let payload = serde_json::to_value(&cfg).map_err(|e| e.to_string())?;
                                    api_put_request(&paths, client, "/budgets", payload).await
                                }
                                .await;
                                history.snapshot.message = result.err();
                                let snapshot = evaluate(&paths, &clients, &mut history).await;
                                history.snapshot = snapshot.clone();
                                history.snapshot.message = None;
                                let _ = events.send(Event::Snapshot {
                                    snapshot: Box::new(snapshot),
                                    manual: true,
                                });
                            }
                            Request::ToggleBlockCellular(app) => {
                                let result = mutate_app_rule(&paths, client, &app, |r| {
                                    r.block_on_cellular = !r.block_on_cellular;
                                })
                                .await;
                                history.snapshot.message = result.err();
                                let snapshot = evaluate(&paths, &clients, &mut history).await;
                                history.snapshot = snapshot.clone();
                                history.snapshot.message = None;
                                let _ = events.send(Event::Snapshot {
                                    snapshot: Box::new(snapshot),
                                    manual: true,
                                });
                            }
                            Request::TogglePinWifi { app, wifi_iface } => {
                                let clean_iface = wifi_iface.trim().to_string();
                                let result = if clean_iface.is_empty() {
                                    Err("Nessuna interfaccia Wi-Fi attiva.".to_string())
                                } else {
                                    mutate_app_rule(&paths, client, &app, |r| {
                                        if r.pin_iface.as_deref() == Some(clean_iface.as_str()) {
                                            r.pin_iface = None;
                                        } else {
                                            r.pin_iface = Some(clean_iface);
                                        }
                                    })
                                    .await
                                };
                                history.snapshot.message = result.err();
                                let snapshot = evaluate(&paths, &clients, &mut history).await;
                                history.snapshot = snapshot.clone();
                                history.snapshot.message = None;
                                let _ = events.send(Event::Snapshot {
                                    snapshot: Box::new(snapshot),
                                    manual: true,
                                });
                            }
                            Request::ToggleLatencyPriority(app) => {
                                let result = mutate_app_rule(&paths, client, &app, |r| {
                                    if r.strategy == "latency" {
                                        r.strategy.clear();
                                    } else {
                                        r.strategy = "latency".to_string();
                                    }
                                })
                                .await;
                                history.snapshot.message = result.err();
                                let snapshot = evaluate(&paths, &clients, &mut history).await;
                                history.snapshot = snapshot.clone();
                                history.snapshot.message = None;
                                let _ = events.send(Event::Snapshot {
                                    snapshot: Box::new(snapshot),
                                    manual: true,
                                });
                            }
                            Request::MigratePreference(legacy) => {
                                let ok =
                                    if let Some(value) = legacy.filter(|v| v == "on" || v == "off")
                                    {
                                        ctl(&paths, &["proxy-pref", &value]).await.status == 0
                                    } else {
                                        true
                                    };
                                let _ = events.send(Event::Migration(ok));
                            }
                            Request::Quit | Request::Panic => unreachable!(),
                        }
                    }
                }
            });
        })
        .expect("UI control worker");
    Worker { tx, rx }
}

struct ManualEnableResult {
    message: Option<String>,
    note: String,
}
trait ManualControl {
    async fn run(&mut self, arguments: Vec<String>) -> CommandResult;
    async fn verified_paths(&mut self) -> Option<usize>;
    async fn healthy(&mut self) -> bool;
}
struct LiveManualControl<'a>(&'a Paths, &'a reqwest::Client);
impl ManualControl for LiveManualControl<'_> {
    async fn run(&mut self, arguments: Vec<String>) -> CommandResult {
        let timeout = if arguments.first().is_some_and(|a| a == "proxy-state") {
            8
        } else {
            80
        };
        command(self.0.ctl(), &arguments, timeout).await
    }
    async fn verified_paths(&mut self) -> Option<usize> {
        read_status(self.1, Some(&self.0.state))
            .await
            .map(|s| s.healthy())
    }
    async fn healthy(&mut self) -> bool {
        if !listening().await {
            return false;
        }
        let r = connectivity_raw("socks").await;
        if !(r.reachable && !r.target.is_empty()) {
            if !r.failures.is_empty() {
                eprintln!(
                    "{} app ev=connectivity_fail route=socks_manual err={}",
                    chrono::Local::now().to_rfc3339(),
                    r.failures.join("; ")
                );
            }
            return false;
        }
        true
    }
}
async fn manual_enable(
    control: &mut impl ManualControl,
    retry_now: bool,
    lang: Lang,
) -> ManualEnableResult {
    let preference = control.run(strings(&["proxy-pref", "on"])).await;
    if preference.status != 0 {
        return ManualEnableResult {
            message: Some(format!(
                "Non riesco a salvare la richiesta: {}",
                first_line(preference.error_text())
            )),
            note: "preferenza_fallita".into(),
        };
    }
    let generation = if retry_now {
        let result = control.run(strings(&["proxy-state"])).await;
        let state =
            coordinator_state(&result.output).filter(|s| result.status == 0 && s.consistent);
        let Some(state) = state else {
            return ManualEnableResult {
                message: Some("Stato del proxy in verifica. Riprova tra poco.".into()),
                note: "stato_non_affidabile".into(),
            };
        };
        Some(state.generation)
    } else {
        None
    };
    if control
        .verified_paths()
        .await
        .is_some_and(|count| count < 2)
    {
        return ManualEnableResult {
            message: Some(super::l10n::tr(lang).waiting_for_links.into()),
            note: "attesa_reti".into(),
        };
    }
    if !control.healthy().await {
        return ManualEnableResult {
            message: Some(super::l10n::tr(lang).proxy_unverified.into()),
            note: "on_non_tentato".into(),
        };
    }
    let mut args = strings(&[
        "sysproxy-on",
        "--mode",
        "manual",
        "--reason",
        if retry_now {
            "app_retry_now"
        } else {
            "app_toggle"
        },
    ]);
    if let Some(generation) = generation {
        args.extend([
            "--force".into(),
            "--generation".into(),
            generation.to_string(),
        ]);
    }
    let result = control.run(args).await;
    let message = if result.status == 0 {
        None
    } else {
        Some(format!(
            "{} {}",
            if result.status == 3 {
                "Richiesta salvata: riproverò rispettando le protezioni."
            } else {
                "Non sono riuscito ad accendere il proxy."
            },
            first_line(result.error_text())
        ))
    };
    ManualEnableResult {
        message,
        note: if result.status == 0 {
            "on".into()
        } else {
            format!("on_rifiutato:{}", result.status)
        },
    }
}
/// Uses the production manual command planner with synthetic command results.
/// No real CLI, network request, preference, or system setting is touched.
pub fn manual_contract_self_test() -> Result<(), String> {
    struct Fixture {
        commands: Vec<Vec<String>>,
        replies: std::collections::VecDeque<CommandResult>,
        healthy: bool,
        paths: Option<usize>,
        probes: usize,
    }
    impl ManualControl for Fixture {
        async fn run(&mut self, args: Vec<String>) -> CommandResult {
            self.commands.push(args);
            self.replies.pop_front().unwrap_or(CommandResult {
                status: 0,
                output: String::new(),
                stderr: String::new(),
            })
        }
        async fn verified_paths(&mut self) -> Option<usize> {
            self.paths
        }
        async fn healthy(&mut self) -> bool {
            self.probes += 1;
            self.healthy
        }
    }
    fn fixture(healthy: bool, replies: Vec<(i32, &str)>) -> Fixture {
        Fixture {
            commands: vec![],
            replies: replies
                .into_iter()
                .map(|(status, output)| CommandResult {
                    status,
                    output: output.into(),
                    stderr: String::new(),
                })
                .collect(),
            healthy,
            paths: Some(2),
            probes: 0,
        }
    }
    fn require(ok: bool, message: &str) -> Result<(), String> {
        if ok { Ok(()) } else { Err(message.into()) }
    }
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?
        .block_on(async {
            for (count, lang) in [(0, Lang::It), (1, Lang::En)] {
                let mut f = fixture(false, vec![]);
                f.paths = Some(count);
                let result = manual_enable(&mut f, false, lang).await;
                require(
                    f.commands == vec![strings(&["proxy-pref", "on"])]
                        && f.probes == 0
                        && result.message.as_deref()
                            == Some(super::l10n::tr(lang).waiting_for_links),
                    "save intent and explain the link requirement before attempting SOCKS",
                )?;
            }
            let mut f = fixture(false, vec![]);
            let result = manual_enable(&mut f, false, Lang::It).await;
            require(
                f.commands == vec![strings(&["proxy-pref", "on"])]
                    && result.note == "on_non_tentato",
                "offline click saves intent before health proof",
            )?;
            let mut f = fixture(true, vec![(1, "stato non scrivibile")]);
            let result = manual_enable(&mut f, false, Lang::It).await;
            require(
                f.commands.len() == 1 && f.probes == 0 && result.note == "preferenza_fallita",
                "failed intent write stops without health probe",
            )?;
            let mut f = fixture(true, vec![(0, ""), (3, "cooldown")]);
            let result = manual_enable(&mut f, false, Lang::It).await;
            require(
                f.commands.len() == 2
                    && !f.commands[1].iter().any(|a| a == "--force")
                    && result.note == "on_rifiutato:3",
                "cooldown preserves intent without force",
            )?;
            let state = r#"{"generation":42,"proxy":"off","consistent":true}"#;
            let mut f = fixture(false, vec![(0, ""), (0, state)]);
            let _ = manual_enable(&mut f, true, Lang::It).await;
            require(
                !f.commands
                    .iter()
                    .any(|a| a.first().is_some_and(|s| s == "sysproxy-on")),
                "retry offline never enables",
            )?;
            let mut f = fixture(true, vec![(0, ""), (0, state)]);
            let _ = manual_enable(&mut f, true, Lang::It).await;
            let command = f.commands.last().unwrap();
            require(
                command.iter().any(|a| a == "--force")
                    && command.ends_with(&strings(&["--generation", "42"])),
                "retry keeps pre-probe generation and overrides only cooldown",
            )?;
            for reply in [
                "invalid",
                r#"{"generation":42,"proxy":"off","consistent":false}"#,
            ] {
                let mut f = fixture(true, vec![(0, ""), (0, reply)]);
                let result = manual_enable(&mut f, true, Lang::It).await;
                require(
                    f.probes == 0 && f.commands.len() == 2 && result.note == "stato_non_affidabile",
                    "retry rejects untrusted coordinator before proof",
                )?;
            }
            let mut snap = Snapshot {
                mode: "manual-off".into(),
                net_state: "captive".into(),
                ..Default::default()
            };
            require(
                snap.line().contains("login rete"),
                "manual-off captive line",
            )?;
            snap.net_state = "offline".into();
            require(
                snap.line().contains("nessuna connessione"),
                "manual-off offline line",
            )?;
            Ok(())
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refused_activation_never_claims_balancing_or_unverified_internet() {
        for (direct_ok, enabled, mode, state) in [
            (true, false, "fallback", "open"),
            (false, false, "verifica", "unknown"),
            (false, true, "balanced", "open"),
        ] {
            let signals = Signals {
                daemon: true,
                paths: 2,
                proxy_ok: true,
                direct_ok,
                ..Default::default()
            };
            let mut decision = decide_network(&signals, &DecisionInput::default());
            assert_eq!(decision.action, Transition::Enable);
            reconcile_activation(&mut decision, enabled, &signals);
            assert_eq!(decision.mode, mode);
            assert_eq!(decision.net_state, state);
        }
    }

    #[test]
    fn skip_socks_only_when_direct_and_balancing_is_unavailable() {
        for preference in [Preference::On, Preference::Automatic, Preference::Off] {
            for paths in [0, 1] {
                assert!(!should_probe_proxy(true, false, paths, preference));
                assert!(should_probe_proxy(true, true, paths, preference));
            }
            assert_eq!(
                should_probe_proxy(true, false, 2, preference),
                preference != Preference::Off
            );
            assert!(!should_probe_proxy(false, true, 2, preference));
        }
    }

    #[test]
    fn app_rule_mutation_toggles_flags_independently_and_prunes_empty_rule() {
        let mut set = crate::rules::RuleSet::default();
        apply_app_rule_mutation(&mut set, "Docker", |r| r.block_on_cellular = true).unwrap();
        assert_eq!(set.rules.len(), 1);
        assert!(set.rules[0].block_on_cellular);

        apply_app_rule_mutation(&mut set, "docker", |r| r.pin_iface = Some("en0".into())).unwrap();
        apply_app_rule_mutation(&mut set, "docker", |r| r.strategy = "latency".into()).unwrap();
        assert_eq!(set.rules.len(), 1);
        assert!(set.rules[0].block_on_cellular);
        assert_eq!(set.rules[0].pin_iface.as_deref(), Some("en0"));
        assert_eq!(set.rules[0].strategy, "latency");

        apply_app_rule_mutation(&mut set, "docker", |r| r.block_on_cellular = false).unwrap();
        assert_eq!(set.rules.len(), 1);
        apply_app_rule_mutation(&mut set, "docker", |r| r.pin_iface = None).unwrap();
        assert_eq!(set.rules.len(), 1);
        apply_app_rule_mutation(&mut set, "docker", |r| r.strategy.clear()).unwrap();
        assert!(set.rules.is_empty());
    }

    #[test]
    fn record_connectivity_deduplicates_reordered_failures() {
        let mut h = History::default();
        let r1 = crate::control::connectivity::ConnectivityResult {
            reachable: false,
            target: String::new(),
            failures: vec!["google".into(), "cloudflare".into(), "apple".into()],
            elapsed_ms: 0.0,
        };
        let r2 = crate::control::connectivity::ConnectivityResult {
            reachable: false,
            target: String::new(),
            failures: vec!["apple".into(), "google".into(), "cloudflare".into()],
            elapsed_ms: 0.0,
        };
        assert!(!record_connectivity(&mut h, "direct", r1));
        let (first_msg, first_at) = h.last_direct_err.clone().unwrap();
        assert_eq!(first_msg, "apple; cloudflare; google");
        assert!(!record_connectivity(&mut h, "direct", r2));
        let (second_msg, second_at) = h.last_direct_err.clone().unwrap();
        assert_eq!(second_msg, first_msg);
        assert_eq!(second_at, first_at);
    }
}
