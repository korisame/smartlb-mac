//! Serialized control worker. No process or network operation runs on AppKit's thread.
use super::contracts::*;
use serde_json::{Value, json};
use std::{
    path::PathBuf,
    sync::mpsc,
    time::{Duration, Instant},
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
            .unwrap_or_else(|| home.join("ClaudeCode/smartlb-mac"));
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
    pub mode: String,
    pub net_state: String,
    pub status: Option<Status>,
    pub retry_after: f64,
    pub wifi_key: String,
    pub wifi_device: String,
    pub wifi_state: String,
    pub wifi_pending: bool,
    pub message: Option<String>,
}
impl Snapshot {
    pub fn line(&self) -> &str {
        match self.mode.as_str() {
            "manual-off" => "Proxy spento da te, internet diretto",
            "dns-fallback" => "DNS di sistema rotto, risolve SmartLB",
            "direct" => "Internet diretto verificato",
            "fallback" => "Proxy in pausa, internet diretto",
            _ => {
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
        }
    }
}
pub enum Request {
    Evaluate,
    RecheckNetworks,
    Toggle {
        enable: bool,
        retry_now: bool,
    },
    Downloads,
    Start {
        url: String,
        output: String,
        hash: String,
    },
    Cancel(String),
    Quit,
    Panic,
    MigratePreference(Option<String>),
}
pub enum Event {
    Snapshot {
        snapshot: Box<Snapshot>,
        manual: bool,
    },
    Downloads(Result<Vec<DownloadJob>, String>),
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
}
#[derive(Debug)]
pub struct CommandResult {
    pub status: i32,
    pub output: String,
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
            output: format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            ),
        },
        Ok(Err(e)) => CommandResult {
            status: -1,
            output: e.to_string(),
        },
        Err(_) => CommandResult {
            status: -1,
            output: "Tempo di attesa del comando scaduto".into(),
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
async fn shell(path: &str, args: &[&str]) -> String {
    command(path, &strings(args), 8).await.output.trim().into()
}
async fn socks_enabled() -> bool {
    shell("/usr/sbin/scutil", &["--proxy"])
        .await
        .contains("SOCKSEnable : 1")
}
async fn listening() -> bool {
    tokio::time::timeout(
        Duration::from_secs(1),
        tokio::net::TcpStream::connect("127.0.0.1:1080"),
    )
    .await
    .is_ok_and(|r| r.is_ok())
}
async fn connectivity(_paths: &Paths, route: &str) -> bool {
    let r = crate::control::connectivity::check(
        route == "socks",
        tokio_util::sync::CancellationToken::new(),
    )
    .await;
    r.reachable && !r.target.is_empty()
}
async fn apple(device: Option<&str>) -> String {
    let mut args = vec![
        "--noproxy",
        "*",
        "-s",
        "--connect-timeout",
        "1",
        "--max-time",
        "2",
        "--max-filesize",
        "16384",
        "-w",
        "\n%{http_code}",
        "http://captive.apple.com/hotspot-detect.html",
    ];
    if let Some(device) = device {
        args.splice(0..0, ["--interface", device]);
    }
    captive_response(&shell("/usr/bin/curl", &args).await).into()
}
async fn wifi(status: Option<&Status>, old: &Snapshot) -> (String, String, String, bool) {
    let mut device = status
        .and_then(|s| {
            s.ifaces
                .iter()
                .find(|i| i.active() && i.hardware_port == "Wi-Fi")
        })
        .map(|i| i.name.clone())
        .unwrap_or_default();
    if device.is_empty() {
        let ports = shell("/usr/sbin/networksetup", &["-listallhardwareports"]).await;
        let mut lines = ports.lines();
        while let Some(line) = lines.next() {
            if line == "Hardware Port: Wi-Fi" {
                device = lines
                    .next()
                    .and_then(|s| s.strip_prefix("Device: "))
                    .unwrap_or("")
                    .into();
                break;
            }
        }
    }
    if device.is_empty() {
        return (String::new(), device, "offline".into(), false);
    }
    let address = shell("/usr/sbin/ipconfig", &["getifaddr", &device]).await;
    if address.parse::<std::net::Ipv4Addr>().is_err() {
        return (String::new(), device, "offline".into(), false);
    }
    let router = shell("/usr/sbin/ipconfig", &["getoption", &device, "router"]).await;
    let key = format!("{device}:{address}:{router}");
    let state = apple(Some(&device)).await;
    let pending = keep_captive(key == old.wifi_key && old.wifi_pending, &state);
    (key, device, state, pending)
}
async fn evaluate(paths: &Paths, client: &reqwest::Client, h: &mut History) -> Snapshot {
    let raw = ctl(paths, &["proxy-state"]).await;
    let coord = if raw.status == 0 {
        coordinator_state(&raw.output).unwrap_or_default()
    } else {
        CoordinatorState::default()
    };
    let daemon = listening().await;
    let status = match client
        .get("http://127.0.0.1:8473/status")
        .timeout(Duration::from_secs(1))
        .send()
        .await
    {
        Ok(r) if r.status().is_success() => r.json::<Status>().await.ok(),
        _ => None,
    };
    let paths_count = status
        .as_ref()
        .map(|s| s.ifaces.iter().filter(|i| i.usable()).count())
        .unwrap_or(0);
    let mut proxy = socks_enabled().await;
    let (key, device, wifi_state, captive) = wifi(status.as_ref(), &h.snapshot).await;
    let proxy_ok = daemon && connectivity(paths, "socks").await;
    let mut raw_direct = "unknown".to_string();
    if !proxy_ok || !proxy || captive || coord.preference == Preference::Off || paths_count < 2 {
        raw_direct = if connectivity(paths, "direct").await {
            "open".into()
        } else {
            let a = apple(None).await;
            if a == "captive" { a } else { "offline".into() }
        };
    }
    let direct_ok = raw_direct == "open";
    let by_ip = if daemon && !proxy_ok && !direct_ok {
        let code = shell(
            "/usr/bin/curl",
            &[
                "--socks5-hostname",
                "127.0.0.1:1080",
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
            ],
        )
        .await;
        !code.is_empty() && code != "000"
    } else {
        false
    };
    let same = coord.available && h.generation == coord.generation;
    h.healthy = if proxy_ok && !captive {
        if same { h.healthy + 1 } else { 1 }
    } else {
        0
    };
    h.failed = if !proxy_ok && direct_ok {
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
    let decision = decide_network(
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
    if decision.action != Transition::Keep {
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
                first_line(&result.output)
            );
        }
    }
    if h.snapshot.mode != decision.mode
        || h.last_log
            .is_none_or(|t| t.elapsed() > Duration::from_secs(300))
    {
        println!(
            "{} app ev=decision mode={} action={:?} paths={} daemon={} via_proxy={} direct={} wifi_captive={} generation={}",
            chrono::Local::now().to_rfc3339(),
            decision.mode,
            decision.action,
            paths_count,
            daemon,
            proxy_ok,
            direct_ok,
            captive,
            coord.generation
        );
        h.last_log = Some(Instant::now());
    }
    h.generation = coord.generation;
    let is_captive = !proxy_ok && raw_direct == "captive";
    Snapshot {
        daemon,
        proxy,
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
    }
}
async fn api_request(
    paths: &Paths,
    client: &reqwest::Client,
    path: &str,
    body: Option<Value>,
) -> Result<Value, String> {
    let token = tokio::fs::read_to_string(paths.state.join("api-token"))
        .await
        .map_err(|e| e.to_string())?;
    let url = format!("http://127.0.0.1:8473{path}");
    let mut req = if body.is_some() {
        client.post(url)
    } else {
        client.get(url)
    }
    .bearer_auth(token.trim());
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
async fn jobs(paths: &Paths, client: &reqwest::Client) -> Result<Vec<DownloadJob>, String> {
    let value = api_request(paths, client, "/downloads", None).await?;
    let mut jobs: Vec<DownloadJob> = serde_json::from_value(value).map_err(|e| e.to_string())?;
    jobs.reverse();
    Ok(jobs)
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
                let client = reqwest::Client::builder()
                    .no_proxy()
                    .tls_built_in_native_certs(false)
                    .timeout(Duration::from_secs(8))
                    .build()
                    .expect("UI network client");
                let mut history = History::default();
                while let Ok(request) = requests.recv() {
                    match request {
                        Request::RecheckNetworks => {
                            let result =
                                api_request(&paths, &client, "/networks/recheck", Some(json!({})))
                                    .await;
                            history.snapshot.message = match result {
                                Ok(_) => None,
                                Err(error) => Some(format!("Verifica non avviata: {error}")),
                            };
                            let snapshot = evaluate(&paths, &client, &mut history).await;
                            history.snapshot = snapshot.clone();
                            let _ = events.send(Event::Snapshot {
                                snapshot: Box::new(snapshot),
                                manual: true,
                            });
                        }
                        Request::Evaluate => {
                            let snapshot = evaluate(&paths, &client, &mut history).await;
                            history.snapshot = snapshot.clone();
                            let _ = events.send(Event::Snapshot {
                                snapshot: Box::new(snapshot),
                                manual: false,
                            });
                        }
                        Request::Toggle { enable, retry_now } => {
                            let mut message = None;
                            let note;
                            if enable {
                                let result =
                                    manual_enable(&mut LiveManualControl(&paths), retry_now).await;
                                message = result.message;
                                note = result.note;
                            } else {
                                let r = ctl(
                                    &paths,
                                    &["sysproxy-off", "--mode", "manual", "--reason", "app_toggle"],
                                )
                                .await;
                                note = format!("off:{}", r.status);
                                if r.status != 0 {
                                    message = Some(format!(
                                        "Non sono riuscito a spegnere il proxy: {}",
                                        first_line(&r.output)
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
                            let snapshot = evaluate(&paths, &client, &mut history).await;
                            history.snapshot = snapshot.clone();
                            let _ = events.send(Event::Snapshot {
                                snapshot: Box::new(snapshot),
                                manual: true,
                            });
                        }
                        Request::Downloads => {
                            let _ = events.send(Event::Downloads(jobs(&paths, &client).await));
                        }
                        Request::Start { url, output, hash } => {
                            let result = async {
                                let parsed = url::Url::parse(url.trim()).map_err(|_| {
                                    "Inserisci il collegamento HTTPS diretto al file.".to_string()
                                })?;
                                if parsed.scheme() != "https" || parsed.host_str().is_none() {
                                    return Err(
                                        "Inserisci il collegamento HTTPS diretto al file.".into()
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
                                let mut payload =
                                    json!({"url":url.trim(),"output":output,"streams":8});
                                if !hash.trim().is_empty() {
                                    payload["sha256"] = json!(hash.trim());
                                }
                                api_request(&paths, &client, "/downloads", Some(payload)).await?;
                                jobs(&paths, &client).await
                            }
                            .await;
                            let _ = events.send(Event::Downloads(result));
                        }
                        Request::Cancel(id) => {
                            let result = async {
                                api_request(
                                    &paths,
                                    &client,
                                    &format!("/downloads/{id}/cancel"),
                                    Some(json!({})),
                                )
                                .await?;
                                jobs(&paths, &client).await
                            }
                            .await;
                            let _ = events.send(Event::Downloads(result));
                        }
                        Request::MigratePreference(legacy) => {
                            let ok = if let Some(value) = legacy.filter(|v| v == "on" || v == "off")
                            {
                                ctl(&paths, &["proxy-pref", &value]).await.status == 0
                            } else {
                                true
                            };
                            let _ = events.send(Event::Migration(ok));
                        }
                        Request::Quit | Request::Panic => {
                            let r = if matches!(request, Request::Panic) {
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
    async fn healthy(&mut self) -> bool;
}
struct LiveManualControl<'a>(&'a Paths);
impl ManualControl for LiveManualControl<'_> {
    async fn run(&mut self, arguments: Vec<String>) -> CommandResult {
        let timeout = if arguments.first().is_some_and(|a| a == "proxy-state") {
            8
        } else {
            80
        };
        command(self.0.ctl(), &arguments, timeout).await
    }
    async fn healthy(&mut self) -> bool {
        listening().await && connectivity(self.0, "socks").await
    }
}
async fn manual_enable(control: &mut impl ManualControl, retry_now: bool) -> ManualEnableResult {
    let preference = control.run(strings(&["proxy-pref", "on"])).await;
    if preference.status != 0 {
        return ManualEnableResult {
            message: Some(format!(
                "Non riesco a salvare la richiesta: {}",
                first_line(&preference.output)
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
    if !control.healthy().await {
        return ManualEnableResult {
            message: Some(
                "Il proxy non risponde. Riprenderò quando la connessione sarà disponibile.".into(),
            ),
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
            first_line(&result.output)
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
        probes: usize,
    }
    impl ManualControl for Fixture {
        async fn run(&mut self, args: Vec<String>) -> CommandResult {
            self.commands.push(args);
            self.replies.pop_front().unwrap_or(CommandResult {
                status: 0,
                output: String::new(),
            })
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
                })
                .collect(),
            healthy,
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
            let mut f = fixture(false, vec![]);
            let result = manual_enable(&mut f, false).await;
            require(
                f.commands == vec![strings(&["proxy-pref", "on"])]
                    && result.note == "on_non_tentato",
                "offline click saves intent before health proof",
            )?;
            let mut f = fixture(true, vec![(1, "stato non scrivibile")]);
            let result = manual_enable(&mut f, false).await;
            require(
                f.commands.len() == 1 && f.probes == 0 && result.note == "preferenza_fallita",
                "failed intent write stops without health probe",
            )?;
            let mut f = fixture(true, vec![(0, ""), (3, "cooldown")]);
            let result = manual_enable(&mut f, false).await;
            require(
                f.commands.len() == 2
                    && !f.commands[1].iter().any(|a| a == "--force")
                    && result.note == "on_rifiutato:3",
                "cooldown preserves intent without force",
            )?;
            let state = r#"{"generation":42,"proxy":"off","consistent":true}"#;
            let mut f = fixture(false, vec![(0, ""), (0, state)]);
            let _ = manual_enable(&mut f, true).await;
            require(
                !f.commands
                    .iter()
                    .any(|a| a.first().is_some_and(|s| s == "sysproxy-on")),
                "retry offline never enables",
            )?;
            let mut f = fixture(true, vec![(0, ""), (0, state)]);
            let _ = manual_enable(&mut f, true).await;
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
                let result = manual_enable(&mut f, true).await;
                require(
                    f.probes == 0 && f.commands.len() == 2 && result.note == "stato_non_affidabile",
                    "retry rejects untrusted coordinator before proof",
                )?;
            }
            Ok(())
        })
}
