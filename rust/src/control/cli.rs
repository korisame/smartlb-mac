//! Legacy smartlbctl command and exit-code contract.
use super::{
    connectivity,
    proxyctl::{Controller, Kind, Request},
    sysproxy,
};
use std::{net::SocketAddr, time::Duration};
use tokio_util::sync::CancellationToken;
pub fn parse_intent(args: &[String], reason: &str) -> Result<Request, String> {
    let mut r = Request::new(Kind::Manual, reason);
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--force" => r.force = true,
            "--mode" | "--generation" | "--reason" => {
                let key = &args[i];
                i += 1;
                let value = args
                    .get(i)
                    .ok_or_else(|| format!("{key} richiede un valore"))?;
                match key.as_str() {
                    "--mode" => {
                        r.kind = match value.as_str() {
                            "manual" => Kind::Manual,
                            "auto" => Kind::Automatic,
                            "safety" => Kind::Safety,
                            _ => return Err(format!("modo sconosciuto {value:?}")),
                        }
                    }
                    "--generation" => {
                        r.expect_generation = value.parse().map_err(|_| "generation non valida")?
                    }
                    "--reason" => r.reason = value.clone(),
                    _ => unreachable!(),
                }
            }
            other => return Err(format!("opzione sconosciuta {other:?}")),
        }
        i += 1;
    }
    if r.force && r.kind != Kind::Manual {
        return Err("--force vale solo con --mode manual".into());
    }
    Ok(r)
}
fn sufficient_verified_paths(value: &serde_json::Value) -> bool {
    value
        .get("ifaces")
        .and_then(|v| v.as_array())
        .is_some_and(|ifaces| {
            ifaces
                .iter()
                .filter(|i| i.get("automatic_eligible").and_then(|v| v.as_bool()) == Some(true))
                .take(2)
                .count()
                >= 2
        })
}
async fn enough_verified_paths(addr: &str) -> bool {
    let Ok(client) = reqwest::Client::builder()
        .no_proxy()
        .tls_built_in_root_certs(false)
        .timeout(Duration::from_secs(2))
        .build()
    else {
        return false;
    };
    let Ok(response) = client.get(format!("http://{addr}/status")).send().await else {
        return false;
    };
    if !response.status().is_success() {
        return false;
    }
    let Ok(value) = response.json::<serde_json::Value>().await else {
        return false;
    };
    sufficient_verified_paths(&value)
}

async fn local_api_call(
    addr: &str,
    method: reqwest::Method,
    path: &str,
    body: Option<&serde_json::Value>,
    auth: bool,
    timeout: Duration,
) -> Result<(reqwest::StatusCode, serde_json::Value), String> {
    let endpoint: SocketAddr = addr
        .parse()
        .map_err(|_| format!("indirizzo daemon non valido: {addr:?}"))?;
    if !endpoint.ip().is_loopback() {
        return Err("solo indirizzi loopback sono consentiti per il daemon".into());
    }
    let client = reqwest::Client::builder()
        .no_proxy()
        .tls_built_in_root_certs(false)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(timeout)
        .build()
        .map_err(|e| format!("client HTTP locale non disponibile: {e}"))?;
    let mut req = client.request(method, format!("http://{endpoint}{path}"));
    if auth {
        let token = tokio::fs::read_to_string(super::proxyctl::default_dir().join("api-token"))
            .await
            .map_err(|e| format!("api-token non leggibile: {e}"))?;
        req = req.bearer_auth(token.trim());
    }
    if let Some(json_body) = body {
        req = req.json(json_body);
    }
    let resp = req
        .send()
        .await
        .map_err(|e| format!("smartlbd non raggiungibile su {addr}: {e}"))?;
    let status = resp.status();
    let text = resp
        .text()
        .await
        .map_err(|e| format!("lettura risposta fallita: {e}"))?;
    let parsed = if text.trim().is_empty() {
        serde_json::Value::Null
    } else {
        serde_json::from_str(&text).unwrap_or_else(|_| serde_json::json!({"raw": text}))
    };
    Ok((status, parsed))
}

fn format_bytes_human(bytes: u64) -> String {
    let units = ["B", "KB", "MB", "GB", "TB"];
    let mut v = bytes as f64;
    let mut i = 0usize;
    while v >= 1024.0 && i < units.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{bytes} B")
    } else {
        format!("{v:.2} {}", units[i])
    }
}

fn parse_size_bytes(raw: &str, unit_bytes: u64) -> Result<u64, String> {
    let val: f64 = raw
        .trim()
        .parse()
        .map_err(|_| format!("valore numerico non valido: {raw:?}"))?;
    if !val.is_finite() || val <= 0.0 {
        return Err("il limite deve essere > 0".into());
    }
    let scaled = val * unit_bytes as f64;
    if scaled > u64::MAX as f64 {
        return Err("valore troppo grande".into());
    }
    Ok(scaled.round().max(1.0) as u64)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct BudgetSetArgs {
    key: String,
    daily_limit_bytes: Option<u64>,
    monthly_limit_bytes: Option<u64>,
    rollover_day: u8,
    warn_pct: u8,
    pause_bulk_pct: u8,
    hard_pause_bulk: bool,
}

fn parse_budget_set_args(rest: &[String]) -> Result<BudgetSetArgs, String> {
    let Some(key) = rest
        .first()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
    else {
        return Err("uso: smartlbctl budgets set <chiave> [--daily-gb N|--daily-mb N] [--monthly-gb N|--monthly-mb N] [--rollover DAY] [--warn PCT] [--pause-bulk PCT] [--hard-pause]".into());
    };
    let mut args = BudgetSetArgs {
        key,
        daily_limit_bytes: None,
        monthly_limit_bytes: None,
        rollover_day: 1,
        warn_pct: 80,
        pause_bulk_pct: 90,
        hard_pause_bulk: false,
    };
    let mut i = 1;
    while i < rest.len() {
        let flag = rest[i].as_str();
        let next_val = |idx: &mut usize, name: &str| -> Result<&str, String> {
            *idx += 1;
            rest.get(*idx)
                .map(String::as_str)
                .ok_or_else(|| format!("{name} richiede un valore"))
        };
        match flag {
            "--daily-gb" => {
                let v = next_val(&mut i, "--daily-gb")?;
                args.daily_limit_bytes = Some(parse_size_bytes(v, 1024 * 1024 * 1024)?);
            }
            "--daily-mb" => {
                let v = next_val(&mut i, "--daily-mb")?;
                args.daily_limit_bytes = Some(parse_size_bytes(v, 1024 * 1024)?);
            }
            "--monthly-gb" => {
                let v = next_val(&mut i, "--monthly-gb")?;
                args.monthly_limit_bytes = Some(parse_size_bytes(v, 1024 * 1024 * 1024)?);
            }
            "--monthly-mb" => {
                let v = next_val(&mut i, "--monthly-mb")?;
                args.monthly_limit_bytes = Some(parse_size_bytes(v, 1024 * 1024)?);
            }
            "--rollover" => {
                let v = next_val(&mut i, "--rollover")?;
                args.rollover_day = v
                    .parse::<u8>()
                    .map_err(|_| "--rollover deve essere 1..28")?;
                if !(1..=28).contains(&args.rollover_day) {
                    return Err("--rollover deve essere 1..28".into());
                }
            }
            "--warn" => {
                let v = next_val(&mut i, "--warn")?;
                args.warn_pct = v.parse::<u8>().map_err(|_| "--warn deve essere 1..99")?;
            }
            "--pause-bulk" => {
                let v = next_val(&mut i, "--pause-bulk")?;
                args.pause_bulk_pct = v
                    .parse::<u8>()
                    .map_err(|_| "--pause-bulk deve essere 1..100")?;
            }
            "--hard-pause" => {
                args.hard_pause_bulk = true;
            }
            other => return Err(format!("opzione budgets set sconosciuta: {other:?}")),
        }
        i += 1;
    }
    if args.daily_limit_bytes.is_none()
        && args.monthly_limit_bytes.is_none()
        && !args.hard_pause_bulk
    {
        return Err(
            "specifica almeno --daily-gb/--daily-mb, --monthly-gb/--monthly-mb o --hard-pause"
                .into(),
        );
    }
    Ok(args)
}

async fn recheck_networks(addr: &str) -> i32 {
    match local_api_call(
        addr,
        reqwest::Method::POST,
        "/networks/recheck",
        None,
        true,
        Duration::from_secs(3),
    )
    .await
    {
        Ok((status, _)) if status == reqwest::StatusCode::ACCEPTED => {
            println!("Nuova verifica richiesta; disponibilità Internet ancora da verificare.");
            0
        }
        Ok((status, body)) => fail(format!("verifica non avviata: HTTP {status} {body}")),
        Err(error) => fail(error),
    }
}
fn fail(message: impl std::fmt::Display) -> i32 {
    eprintln!("errore: {message}");
    1
}
pub fn help_text() -> &'static str {
    "smartlbctl [comando]\n\n\
Senza comando: tabella stato live\n\n\
  status [--json]   Stato live in tabella o JSON\n\
  call-shield [auto|on|off] [--json]  Protezione chiamate (Meeting Mode)\n\
  budgets [set|clear] [--json]        Limiti dati giornalieri/mensili\n\
  rules [block-cellular|clear]        Regole app (blocco rete cellulare)\n\
  profiles [set|clear] [--json]       Profili automatici per SSID Wi-Fi\n\
  timeline [--json]                   Ultimi 30 minuti di eventi reali\n\
  speedtest [--markdown] [--json] [--cancel]  Test aggregato locale HTTPS\n\
  extension list|allow|remove|pair    Gestisce origini e pairing estensioni browser\n\
  shell-env         Stampa variabili proxy zsh/sh (--unset per rimuoverle)\n\
  run <cmd> [...]   Esegue un comando CLI instradato attraverso SmartLB\n\
  sysproxy-on       Attiva SOCKS5 di sistema (solo se il daemon e' vivo)\n\
  sysproxy-off      Disattiva il proxy di sistema\n\
  sysproxy-status   Stato proxy per ogni rete\n\
  proxy-state       Stato del coordinatore in JSON\n\
  recheck-networks  Rileggi le reti e riprova Internet senza forzare lo sblocco\n\
  check-connectivity [--route socks|direct]  Prova payload HTTPS, sola lettura\n\
  proxy-pref        Preferenza persistente: automatic|on|off\n\
  captive           Helper captive portal (spegne proxy + apre login)\n\
  update [--check]  Controlla o installa aggiornamenti da GitHub Releases\n\
  version           Mostra la versione installata\n\
  panic             Kill switch: ripristina internet a default\n\
  help              Questo help\n\n\
Opzioni sysproxy-on/off:\n\
  --mode manual|auto|safety\n\
  --generation N\n\
  --reason TESTO\n\
  --force (solo manual)\n\n\
Uscita: 0 fatto, 3 rifiutato, 1 errore"
}
pub fn help() {
    println!("{}", help_text());
}
async fn status(addr: &str, json_output: bool) -> i32 {
    let client = match reqwest::Client::builder()
        .no_proxy()
        .tls_built_in_root_certs(false)
        .timeout(Duration::from_secs(2))
        .build()
    {
        Ok(c) => c,
        Err(e) => return fail(e),
    };
    let mut req = client.get(format!("http://{addr}/status"));
    if let Ok(tok) = std::fs::read_to_string(super::proxyctl::default_dir().join("api-token")) {
        let trimmed = tok.trim();
        if trimmed.len() >= 16 {
            req = req.bearer_auth(trimmed);
        }
    }
    let response = match req.send().await {
        Ok(r) => r,
        Err(e) => return fail(format!("smartlbd non raggiungibile su {addr}: {e}")),
    };
    let s: serde_json::Value = match response.json().await {
        Ok(s) => s,
        Err(e) => return fail(e),
    };
    if json_output {
        match serde_json::to_string_pretty(&s) {
            Ok(text) => {
                println!("{text}");
                return 0;
            }
            Err(e) => return fail(e),
        }
    }
    let mut interfaces = s["ifaces"].as_array().cloned().unwrap_or_default();
    interfaces.sort_by(|a, b| {
        b["score"]
            .as_f64()
            .unwrap_or(0.)
            .total_cmp(&a["score"].as_f64().unwrap_or(0.))
    });
    println!(
        "smartlbd status @ {}\n\nIFACE\tPORT\tIP\tRTT\tJITTER\tLOSS\tBW\tSCORE\tN",
        s["time"].as_str().unwrap_or("?")
    );
    for i in interfaces {
        let n = |k: &str| i[k].as_f64().unwrap_or(0.);
        let bw = n("bw_mbps");
        println!(
            "{}\t{}\t{}\t{:.1}ms\t{:.1}ms\t{:.1}%\t{}\t{:.3}\t{}",
            i["name"].as_str().unwrap_or("?"),
            i["hardware_port"]
                .as_str()
                .filter(|s| !s.is_empty())
                .unwrap_or("?"),
            i["ipv4"].as_str().unwrap_or(""),
            n("rtt_ms"),
            n("jitter_ms"),
            n("loss") * 100.,
            if bw > 0. {
                format!("{bw:.0}Mbps")
            } else {
                "?".into()
            },
            n("score"),
            i["samples"].as_u64().unwrap_or(0)
        );
    }
    if s["iphone_usb_without_address"].as_bool() == Some(true) && !sufficient_verified_paths(&s) {
        eprintln!("iPhone USB senza indirizzo IP. Controlla Hotspot personale sull’iPhone.");
    }
    0
}
async fn run_os(path: &str, args: &[&str]) -> bool {
    let mut command = tokio::process::Command::new(path);
    command.args(args).kill_on_drop(true);
    tokio::time::timeout(Duration::from_secs(5), command.status())
        .await
        .is_ok_and(|r| r.is_ok_and(|s| s.success()))
}
async fn panic(ctl: &Controller) -> i32 {
    println!("SmartLB PANIC MODE");
    // Unload user LaunchAgents first so KeepAlive never respawns stopped workers,
    // then clean up any remaining daemon/guard processes as a fallback. Never
    // kill SmartLB.app forcefully mid-panic so its UI alert/exit path can run.
    // SAFETY: getuid has no arguments, pointers or ownership requirements.
    let uid = unsafe { libc::getuid() };
    for label in [
        "io.github.korisame.smartlb-menubar",
        "io.github.korisame.smartlb-guard",
        "io.github.korisame.smartlbd",
        "com.shaun.smartlb-menubar",
        "com.shaun.smartlb-guard",
        "com.shaun.smartlb",
        "com.shaun.smartlbd",
    ] {
        let domain = format!("gui/{uid}/{label}");
        let _ = run_os("/bin/launchctl", &["bootout", &domain]).await;
    }
    tokio::time::sleep(Duration::from_millis(250)).await;
    for name in [
        "smartlbd",
        "smartlb-guard",
        "smartlbd-rust",
        "smartlb-guard-rust",
        "smartlb-native-supervisor",
        "smartlb-portal-proxy",
    ] {
        let _ = run_os("/usr/bin/pkill", &["-9", "-x", name]).await;
    }
    let rank_socket = crate::native::routeassert::active_socket_path(uid);
    if rank_socket.exists()
        && let Err(error) = crate::native::routeassert::client_at(
            &rank_socket,
            crate::native::routeassert::Plan::default(),
        )
        .await
    {
        eprintln!("ripristino rank fisici non confermato: {error}");
    }
    for file in ["proxy-desired", "app-heartbeat"] {
        let _ = std::fs::remove_file(ctl.dir().join(file));
    }
    let disable_result = ctl
        .emergency_disable(Request::new(Kind::Safety, "panic"))
        .await;
    if let Err(error) = ctl.set_preference("off", "panic").await {
        eprintln!("preferenza off non salvata: {error}");
    }
    match disable_result {
        Err(e) => {
            eprintln!("proxy NON spento: {e}");
            return e.exit_code();
        }
        Ok(r) => {
            for service in r.services {
                println!("  {service}: off");
            }
        }
    }
    // The historic packet-filter anchor is optional; noninteractive sudo never
    // prompts. Proxy recovery is already complete before this cleanup.
    let _ = run_os(
        "/usr/bin/sudo",
        &["-n", "/sbin/pfctl", "-a", "smartlb", "-F", "all"],
    )
    .await;
    println!("Proxy spento. Internet ripristinato.");
    0
}
const NO_PROXY_BYPASS: &str = "localhost,127.0.0.1,::1,.local,.internal,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,169.254.0.0/16";

fn parse_loopback_proxy_addr(raw: &str) -> Result<SocketAddr, String> {
    let parsed: SocketAddr = raw
        .trim()
        .parse()
        .map_err(|_| format!("indirizzo proxy non valido: {raw:?}"))?;
    if !parsed.ip().is_loopback() || parsed.port() == 0 {
        return Err(format!(
            "l'indirizzo proxy deve essere loopback con porta > 0: {raw:?}"
        ));
    }
    Ok(parsed)
}

fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

fn proxy_env_pairs(socks: SocketAddr, http: Option<SocketAddr>) -> Vec<(&'static str, String)> {
    let socks_url = format!("socks5h://{socks}");
    let mut pairs = vec![("ALL_PROXY", socks_url.clone()), ("all_proxy", socks_url)];
    if let Some(http_addr) = http {
        let http_url = format!("http://{http_addr}");
        pairs.push(("HTTP_PROXY", http_url.clone()));
        pairs.push(("http_proxy", http_url.clone()));
        pairs.push(("HTTPS_PROXY", http_url.clone()));
        pairs.push(("https_proxy", http_url));
    }
    pairs.push(("NO_PROXY", NO_PROXY_BYPASS.into()));
    pairs.push(("no_proxy", NO_PROXY_BYPASS.into()));
    pairs
}

fn format_shell_env(unset: bool, socks: SocketAddr, http: Option<SocketAddr>) -> String {
    if unset {
        return "unset ALL_PROXY all_proxy HTTP_PROXY http_proxy HTTPS_PROXY https_proxy NO_PROXY no_proxy".into();
    }
    proxy_env_pairs(socks, http)
        .into_iter()
        .map(|(k, v)| format!("export {k}={}", shell_quote(&v)))
        .collect::<Vec<_>>()
        .join("\n")
}

#[derive(Debug, PartialEq, Eq)]
struct ShellEnvArgs {
    unset: bool,
    socks: Option<SocketAddr>,
    http: Option<SocketAddr>,
}

fn parse_shell_env_args(rest: &[String]) -> Result<ShellEnvArgs, String> {
    let mut unset = false;
    let mut socks = None;
    let mut http = None;
    let mut i = 0;
    while i < rest.len() {
        let arg = rest[i].as_str();
        if arg == "--unset" {
            unset = true;
        } else if arg == "--socks" {
            i += 1;
            let val = rest.get(i).ok_or("--socks richiede un valore")?;
            socks = Some(parse_loopback_proxy_addr(val)?);
        } else if let Some(val) = arg.strip_prefix("--socks=") {
            socks = Some(parse_loopback_proxy_addr(val)?);
        } else if arg == "--http" {
            i += 1;
            let val = rest.get(i).ok_or("--http richiede un valore")?;
            http = Some(parse_loopback_proxy_addr(val)?);
        } else if let Some(val) = arg.strip_prefix("--http=") {
            http = Some(parse_loopback_proxy_addr(val)?);
        } else {
            return Err("uso: smartlbctl shell-env [--unset] [--socks ADDR] [--http ADDR]".into());
        }
        i += 1;
    }
    Ok(ShellEnvArgs { unset, socks, http })
}

#[derive(Debug, PartialEq, Eq)]
struct RunArgs {
    socks: Option<SocketAddr>,
    http: Option<SocketAddr>,
    cmd: String,
    cmd_args: Vec<String>,
}

fn parse_run_args(rest: &[String]) -> Result<RunArgs, String> {
    let mut socks = None;
    let mut http = None;
    let mut i = 0;
    while i < rest.len() {
        let arg = rest[i].as_str();
        if arg == "--" {
            i += 1;
            break;
        } else if arg == "--socks" {
            i += 1;
            let val = rest.get(i).ok_or("--socks richiede un valore")?;
            socks = Some(parse_loopback_proxy_addr(val)?);
        } else if let Some(val) = arg.strip_prefix("--socks=") {
            socks = Some(parse_loopback_proxy_addr(val)?);
        } else if arg == "--http" {
            i += 1;
            let val = rest.get(i).ok_or("--http richiede un valore")?;
            http = Some(parse_loopback_proxy_addr(val)?);
        } else if let Some(val) = arg.strip_prefix("--http=") {
            http = Some(parse_loopback_proxy_addr(val)?);
        } else if arg.starts_with('-') {
            return Err(format!("opzione sconosciuta per run: {arg:?}"));
        } else {
            break;
        }
        i += 1;
    }
    let Some(cmd) = rest.get(i).cloned() else {
        return Err("uso: smartlbctl run [--socks ADDR] [--http ADDR] [--] <cmd> [args...]".into());
    };
    let cmd_args = rest[i + 1..].to_vec();
    Ok(RunArgs {
        socks,
        http,
        cmd,
        cmd_args,
    })
}

async fn resolve_proxy_endpoints(
    api_addr: &str,
    socks_override: Option<SocketAddr>,
    http_override: Option<SocketAddr>,
) -> (SocketAddr, Option<SocketAddr>) {
    let default_socks = SocketAddr::from(([127, 0, 0, 1], 1080));
    let default_http = SocketAddr::from(([127, 0, 0, 1], 8080));
    if let (Some(socks), Some(http)) = (socks_override, http_override) {
        return (socks, Some(http));
    }
    let mut detected_socks = None;
    let mut detected_http = Some(default_http);
    if let Ok(client) = reqwest::Client::builder()
        .no_proxy()
        .tls_built_in_root_certs(false)
        .timeout(Duration::from_millis(400))
        .build()
        && let Ok(resp) = client.get(format!("http://{api_addr}/status")).send().await
        && resp.status().is_success()
        && let Ok(status) = resp.json::<serde_json::Value>().await
    {
        if let Some(s) = status
            .get("socks_proxy")
            .and_then(|v| v.as_str())
            .and_then(|s| parse_loopback_proxy_addr(s).ok())
        {
            detected_socks = Some(s);
        }
        if let Some(http_val) = status.get("http_proxy") {
            detected_http = http_val
                .as_str()
                .and_then(|s| parse_loopback_proxy_addr(s).ok());
        }
    }
    (
        socks_override.unwrap_or_else(|| detected_socks.unwrap_or(default_socks)),
        http_override.or(detected_http),
    )
}

pub async fn run(mut args: Vec<String>) -> i32 {
    let mut addr = "127.0.0.1:8473".to_string();
    if args.first().is_some_and(|s| s == "-addr" || s == "--addr") {
        if args.len() < 2 {
            return fail("-addr richiede un valore");
        }
        addr = args[1].clone();
        args.drain(..2);
    } else if args
        .first()
        .is_some_and(|s| s.starts_with("-addr=") || s.starts_with("--addr="))
    {
        addr = args.remove(0).split_once('=').unwrap().1.into();
    }
    let Some(command) = args.first().cloned() else {
        return status(&addr, false).await;
    };
    let rest = &args[1..];
    let ctl = Controller::default();
    match command.as_str() {
        "--json" => {
            if !rest.is_empty() {
                return fail("uso: smartlbctl [--json]");
            }
            status(&addr, true).await
        }
        "status" => match rest {
            [] => status(&addr, false).await,
            [flag] if flag == "--json" => status(&addr, true).await,
            _ => fail("uso: smartlbctl status [--json]"),
        },
        "call-shield" => handle_call_shield(&addr, rest).await,
        "budgets" => handle_budgets(&addr, rest).await,
        "rules" => handle_rules(&addr, rest).await,
        "profiles" => handle_profiles(&addr, rest).await,
        "timeline" => handle_timeline(&addr, rest).await,
        "speedtest" => handle_speedtest(&addr, rest).await,
        "extension" => handle_extension(&addr, rest).await,
        "shell-env" => {
            let parsed = match parse_shell_env_args(rest) {
                Ok(parsed) => parsed,
                Err(err) => return fail(err),
            };
            let (socks, http) = if parsed.unset {
                (SocketAddr::from(([127, 0, 0, 1], 1080)), None)
            } else {
                resolve_proxy_endpoints(&addr, parsed.socks, parsed.http).await
            };
            println!("{}", format_shell_env(parsed.unset, socks, http));
            0
        }
        "run" => {
            let parsed = match parse_run_args(rest) {
                Ok(parsed) => parsed,
                Err(err) => return fail(err),
            };
            let (socks, http) = resolve_proxy_endpoints(&addr, parsed.socks, parsed.http).await;
            let mut child = std::process::Command::new(&parsed.cmd);
            child.args(&parsed.cmd_args);
            for (k, v) in proxy_env_pairs(socks, http) {
                child.env(k, v);
            }
            match child.status() {
                Ok(exit) => exit.code().unwrap_or(1),
                Err(err) => fail(format!("impossibile eseguire {}: {err}", parsed.cmd)),
            }
        }
        "recheck-networks" => {
            if !rest.is_empty() {
                return fail("uso: smartlbctl recheck-networks");
            }
            recheck_networks(&addr).await
        }
        "help" | "-h" | "--help" => {
            help();
            0
        }
        "proxy-state" => match serde_json::to_string(&ctl.snapshot()) {
            Ok(s) => {
                println!("{s}");
                0
            }
            Err(e) => fail(e),
        },
        "proxy-pref" => {
            if rest.len() != 1 {
                return fail("uso: smartlbctl proxy-pref automatic|on|off");
            }
            match ctl.set_preference(&rest[0], "cli_proxy_pref").await {
                Ok(()) => {
                    println!("preferenza: {}", rest[0]);
                    0
                }
                Err(e) => {
                    eprintln!("errore: {e}");
                    e.exit_code()
                }
            }
        }
        "check-connectivity" => {
            let route = match rest {
                [] => "socks",
                [key, value] if key == "--route" || key == "-route" => value.as_str(),
                [one] if one.starts_with("--route=") || one.starts_with("-route=") => {
                    one.split_once('=').unwrap().1
                }
                _ => return fail("uso: check-connectivity --route socks|direct"),
            };
            if !matches!(route, "socks" | "direct") {
                return fail("--route richiede socks oppure direct");
            }
            let r = connectivity::check(route == "socks", CancellationToken::new()).await;
            println!("{}", serde_json::to_string(&r).unwrap());
            if r.reachable { 0 } else { 1 }
        }
        "sysproxy-on" | "sysproxy-off" => {
            let on = command == "sysproxy-on";
            let req = match parse_intent(
                rest,
                if on {
                    "cli_sysproxy_on"
                } else {
                    "cli_sysproxy_off"
                },
            ) {
                Ok(r) => r,
                Err(e) => return fail(e),
            };
            if on && !sysproxy::is_listening("127.0.0.1:1080").await {
                return fail(
                    "smartlbd NON in ascolto su 127.0.0.1:1080. Non attivo il proxy per non bloccarti internet.",
                );
            }
            if on && !enough_verified_paths(&addr).await {
                return fail(
                    "proxy non attivato: servono almeno due connessioni Internet verificate",
                );
            }
            let result = if on {
                ctl.enable(req).await
            } else {
                ctl.disable(req).await
            };
            match result {
                Ok(r) => {
                    println!(
                        "{}",
                        if on {
                            "SOCKS5 di sistema ATTIVATO su:"
                        } else {
                            "Proxy di sistema DISATTIVATO su:"
                        }
                    );
                    for s in r.services {
                        println!("  - {s}");
                    }
                    if r.overridden {
                        println!(
                            "ATTENZIONE: cooldown di sicurezza scavalcato su richiesta esplicita (--force)."
                        );
                    }
                    println!("\ngeneration: {}", r.generation);
                    0
                }
                Err(e) => {
                    eprintln!("proxy NON {}: {e}", if on { "attivato" } else { "spento" });
                    e.exit_code()
                }
            }
        }
        "sysproxy-status" => match sysproxy::status().await {
            Err(e) => fail(e),
            Ok(st) => {
                println!("SERVICE\tSOCKS5");
                for (k, v) in st {
                    println!("{k}\t{v}");
                }
                println!(
                    "\ndaemon in ascolto su 127.0.0.1:1080: {}",
                    sysproxy::is_listening("127.0.0.1:1080").await
                );
                0
            }
        },
        "captive" => {
            println!("CAPTIVE PORTAL HELPER\n[1/2] spengo il proxy di sistema...");
            let result = ctl
                .disable(Request::new(Kind::Automatic, "captive_helper"))
                .await;
            if let Err(e) = &result {
                eprintln!("proxy NON spento: {e}");
            }
            println!("[2/2] apro Safari sul check captive (HTTP)...");
            for u in ["http://captive.apple.com", "http://neverssl.com"] {
                if run_os("/usr/bin/open", &["-a", "Safari", u]).await {
                    break;
                }
            }
            println!("Fai il login. Poi, se vuoi SLB: smartlbctl sysproxy-on");
            result.err().map_or(0, |e| e.exit_code())
        }
        "update" => {
            let check_only = rest.iter().any(|s| s == "--check");
            let notify = rest.iter().any(|s| s == "--notify");
            if rest.iter().any(|s| s != "--check" && s != "--notify") {
                return fail("uso: smartlbctl update [--check] [--notify]");
            }
            match super::update::run_update(check_only, notify).await {
                Ok(()) => 0,
                Err(e) => fail(e),
            }
        }
        "version" | "--version" | "-V" => {
            println!("smartlbctl {}", env!("CARGO_PKG_VERSION"));
            0
        }
        "panic" => panic(&ctl).await,
        _ => {
            eprintln!("comando sconosciuto: {command}");
            help();
            1
        }
    }
}
fn print_json(value: &serde_json::Value) -> i32 {
    match serde_json::to_string_pretty(value) {
        Ok(s) => {
            println!("{s}");
            0
        }
        Err(e) => fail(e),
    }
}

async fn handle_call_shield(addr: &str, rest: &[String]) -> i32 {
    let mut json_out = false;
    let mut mode: Option<&str> = None;
    for arg in rest {
        if arg == "--json" {
            json_out = true;
        } else if crate::callshield::CallShieldMode::parse(arg).is_some() && mode.is_none() {
            mode = Some(arg.as_str());
        } else {
            return fail("uso: smartlbctl call-shield [auto|on|off] [--json]");
        }
    }
    let res = if let Some(m) = mode {
        local_api_call(
            addr,
            reqwest::Method::POST,
            "/call-shield",
            Some(&serde_json::json!({"mode": m.to_ascii_lowercase()})),
            true,
            Duration::from_secs(3),
        )
        .await
    } else {
        local_api_call(
            addr,
            reqwest::Method::GET,
            "/call-shield",
            None,
            false,
            Duration::from_secs(2),
        )
        .await
    };
    match res {
        Ok((code, body)) if code.is_success() => {
            if json_out {
                return print_json(&body);
            }
            println!(
                "Call Shield: {} (mode={}, effective={}, mic={}, link={}, apps={})",
                if body["active"].as_bool() == Some(true) {
                    "ATTIVO"
                } else {
                    "inattivo"
                },
                body["mode"].as_str().unwrap_or("auto"),
                body["effective_mode"].as_str().unwrap_or("auto"),
                body["mic_active"].as_bool().unwrap_or(false),
                body["preferred_iface"].as_str().unwrap_or("-"),
                body["detected_apps"]
                    .as_array()
                    .map(|a| {
                        let s: Vec<_> = a.iter().filter_map(|v| v.as_str()).collect();
                        if s.is_empty() {
                            "-".into()
                        } else {
                            s.join(",")
                        }
                    })
                    .unwrap_or_else(|| "-".into())
            );
            0
        }
        Ok((code, body)) => fail(format!("call-shield HTTP {code}: {body}")),
        Err(e) => fail(e),
    }
}

async fn handle_budgets(addr: &str, rest: &[String]) -> i32 {
    if rest.is_empty() || rest == ["--json"] {
        let json_out = rest == ["--json"];
        return match local_api_call(
            addr,
            reqwest::Method::GET,
            "/budgets",
            None,
            true,
            Duration::from_secs(2),
        )
        .await
        {
            Ok((code, body)) if code.is_success() => {
                if json_out {
                    return print_json(&body);
                }
                println!("Budget dati ({}):", body["day"].as_str().unwrap_or("?"));
                if let Some(ifaces) = body["interfaces"].as_object() {
                    for (name, st) in ifaces {
                        println!(
                            "  {name}: stage={} matched={} day={} month={}",
                            st["stage"].as_str().unwrap_or("ok"),
                            st["matched_key"].as_str().unwrap_or("-"),
                            format_bytes_human(st["daily_used_bytes"].as_u64().unwrap_or(0)),
                            format_bytes_human(st["period_used_bytes"].as_u64().unwrap_or(0)),
                        );
                    }
                }
                if let Some(rules) = body["config"]["rules"].as_object()
                    && !rules.is_empty()
                {
                    println!("Regole configurate:");
                    for (key, r) in rules {
                        println!(
                            "  {key}: daily={} monthly={} warn={}% pause_bulk={}% rollover={}",
                            r["daily_limit_bytes"]
                                .as_u64()
                                .map(format_bytes_human)
                                .unwrap_or_else(|| "-".into()),
                            r["monthly_limit_bytes"]
                                .as_u64()
                                .map(format_bytes_human)
                                .unwrap_or_else(|| "-".into()),
                            r["warn_pct"].as_u64().unwrap_or(80),
                            r["pause_bulk_pct"].as_u64().unwrap_or(90),
                            r["rollover_day"].as_u64().unwrap_or(1),
                        );
                    }
                }
                0
            }
            Ok((code, body)) => fail(format!("budgets HTTP {code}: {body}")),
            Err(e) => fail(e),
        };
    }

    match rest[0].as_str() {
        "set" => {
            let parsed = match parse_budget_set_args(&rest[1..]) {
                Ok(p) => p,
                Err(e) => return fail(e),
            };
            let current = local_api_call(
                addr,
                reqwest::Method::GET,
                "/budgets",
                None,
                true,
                Duration::from_secs(2),
            )
            .await;
            let mut cfg: crate::budgets::BudgetConfig = match current {
                Ok((code, body)) if code.is_success() => {
                    serde_json::from_value(body["config"].clone()).unwrap_or_default()
                }
                Ok((code, body)) => return fail(format!("budgets GET HTTP {code}: {body}")),
                Err(e) => return fail(e),
            };
            cfg.rules.insert(
                parsed.key.clone(),
                crate::budgets::BudgetLimit {
                    daily_limit_bytes: parsed.daily_limit_bytes,
                    monthly_limit_bytes: parsed.monthly_limit_bytes,
                    rollover_day: parsed.rollover_day,
                    warn_pct: parsed.warn_pct,
                    pause_bulk_pct: parsed.pause_bulk_pct,
                    hard_pause_bulk: parsed.hard_pause_bulk,
                },
            );
            let payload = match serde_json::to_value(&cfg) {
                Ok(v) => v,
                Err(e) => return fail(e),
            };
            match local_api_call(
                addr,
                reqwest::Method::PUT,
                "/budgets",
                Some(&payload),
                true,
                Duration::from_secs(3),
            )
            .await
            {
                Ok((code, _)) if code.is_success() => {
                    println!("Budget aggiornato per '{}'.", parsed.key);
                    0
                }
                Ok((code, body)) => fail(format!("budgets PUT HTTP {code}: {body}")),
                Err(e) => fail(e),
            }
        }
        "clear" => {
            if rest.len() != 2 {
                return fail("uso: smartlbctl budgets clear <chiave>");
            }
            let key = rest[1].trim();
            let current = local_api_call(
                addr,
                reqwest::Method::GET,
                "/budgets",
                None,
                true,
                Duration::from_secs(2),
            )
            .await;
            let mut cfg: crate::budgets::BudgetConfig = match current {
                Ok((code, body)) if code.is_success() => {
                    serde_json::from_value(body["config"].clone()).unwrap_or_default()
                }
                Ok((code, body)) => return fail(format!("budgets GET HTTP {code}: {body}")),
                Err(e) => return fail(e),
            };
            cfg.rules.remove(key);
            let payload = serde_json::to_value(&cfg).unwrap_or_default();
            match local_api_call(
                addr,
                reqwest::Method::PUT,
                "/budgets",
                Some(&payload),
                true,
                Duration::from_secs(3),
            )
            .await
            {
                Ok((code, _)) if code.is_success() => {
                    println!("Budget rimosso per '{key}'.");
                    0
                }
                Ok((code, body)) => fail(format!("budgets PUT HTTP {code}: {body}")),
                Err(e) => fail(e),
            }
        }
        _ => fail("uso: smartlbctl budgets [--json] | set ... | clear <chiave>"),
    }
}

async fn handle_rules(addr: &str, rest: &[String]) -> i32 {
    if rest.is_empty() || rest == ["--json"] {
        let json_out = rest == ["--json"];
        return match local_api_call(
            addr,
            reqwest::Method::GET,
            "/rules",
            None,
            true,
            Duration::from_secs(2),
        )
        .await
        {
            Ok((code, body)) if code.is_success() => {
                if json_out {
                    return print_json(&body);
                }
                let rules = body["rules"].as_array().cloned().unwrap_or_default();
                if rules.is_empty() {
                    println!("Nessuna regola utente salvata in rules.json.");
                } else {
                    for r in rules {
                        println!(
                            "app={:?} host={:?} port={} strategy={:?} block_on_cellular={} pin={}",
                            r["app"].as_str().unwrap_or(""),
                            r["host"].as_str().unwrap_or(""),
                            r["port"].as_u64().unwrap_or(0),
                            r["strategy"].as_str().unwrap_or(""),
                            r["block_on_cellular"].as_bool().unwrap_or(false),
                            r["pin_iface"].as_str().unwrap_or("-"),
                        );
                    }
                }
                0
            }
            Ok((code, body)) => fail(format!("rules HTTP {code}: {body}")),
            Err(e) => fail(e),
        };
    }

    match rest[0].as_str() {
        "block-cellular" => {
            let Some(app) = rest
                .get(1)
                .map(|s| s.trim().to_lowercase())
                .filter(|s| !s.is_empty())
            else {
                return fail("uso: smartlbctl rules block-cellular <app> [--off]");
            };
            let enable = !rest[2..].iter().any(|a| a == "--off");
            if rest[2..].iter().any(|a| a != "--off") {
                return fail("uso: smartlbctl rules block-cellular <app> [--off]");
            }
            let current = local_api_call(
                addr,
                reqwest::Method::GET,
                "/rules",
                None,
                true,
                Duration::from_secs(2),
            )
            .await;
            let mut ruleset: crate::rules::RuleSet = match current {
                Ok((code, body)) if code.is_success() => {
                    serde_json::from_value(body).unwrap_or_default()
                }
                Ok((code, body)) => return fail(format!("rules GET HTTP {code}: {body}")),
                Err(e) => return fail(e),
            };
            if enable {
                if let Some(existing) = ruleset
                    .rules
                    .iter_mut()
                    .find(|r| r.app == app && r.host.is_empty() && r.port == 0)
                {
                    existing.block_on_cellular = true;
                } else {
                    ruleset.rules.insert(
                        0,
                        crate::rules::Rule {
                            app: app.clone(),
                            block_on_cellular: true,
                            ..crate::rules::Rule::default()
                        },
                    );
                }
            } else {
                for r in &mut ruleset.rules {
                    if r.app == app {
                        r.block_on_cellular = false;
                    }
                }
                ruleset.rules.retain(|r| {
                    !r.strategy.is_empty() || r.block_on_cellular || r.pin_iface.is_some()
                });
            }
            let payload = serde_json::to_value(&ruleset).unwrap_or_default();
            match local_api_call(
                addr,
                reqwest::Method::PUT,
                "/rules",
                Some(&payload),
                true,
                Duration::from_secs(3),
            )
            .await
            {
                Ok((code, _)) if code.is_success() => {
                    println!(
                        "Blocco cellulare {} per '{app}'.",
                        if enable { "attivato" } else { "disattivato" }
                    );
                    0
                }
                Ok((code, body)) => fail(format!("rules PUT HTTP {code}: {body}")),
                Err(e) => fail(e),
            }
        }
        "clear" => {
            if rest.len() != 1 {
                return fail("uso: smartlbctl rules clear");
            }
            let empty = serde_json::json!({"default":"","rules":[]});
            match local_api_call(
                addr,
                reqwest::Method::PUT,
                "/rules",
                Some(&empty),
                true,
                Duration::from_secs(3),
            )
            .await
            {
                Ok((code, _)) if code.is_success() => {
                    println!("Regole utente azzerate.");
                    0
                }
                Ok((code, body)) => fail(format!("rules PUT HTTP {code}: {body}")),
                Err(e) => fail(e),
            }
        }
        _ => fail("uso: smartlbctl rules [--json] | block-cellular <app> [--off] | clear"),
    }
}

async fn handle_profiles(addr: &str, rest: &[String]) -> i32 {
    if rest.is_empty() || rest == ["--json"] {
        let json_out = rest == ["--json"];
        return match local_api_call(
            addr,
            reqwest::Method::GET,
            "/profiles",
            None,
            true,
            Duration::from_secs(2),
        )
        .await
        {
            Ok((code, body)) if code.is_success() => {
                if json_out {
                    return print_json(&body);
                }
                let Some(map) = body.as_object() else {
                    println!("Nessun profilo SSID configurato.");
                    return 0;
                };
                if map.is_empty() {
                    println!("Nessun profilo SSID configurato.");
                    return 0;
                }
                for (ssid, prof) in map {
                    println!(
                        "  {ssid}: preset={} strategy={} cellular={}",
                        prof["preset"].as_str().unwrap_or("-"),
                        prof["strategy"].as_str().unwrap_or("-"),
                        prof["cellular_policy"].as_str().unwrap_or("-")
                    );
                }
                0
            }
            Ok((code, body)) => fail(format!("profiles HTTP {code}: {body}")),
            Err(e) => fail(e),
        };
    }

    match rest[0].as_str() {
        "set" => {
            if rest.len() != 3 {
                return fail("uso: smartlbctl profiles set <ssid> <home|office|travel|roaming>");
            }
            let ssid = rest[1].trim();
            let preset = rest[2].trim().to_ascii_lowercase();
            if ssid.is_empty() || !crate::network::valid_preset(&preset) {
                return fail("preset validi: home, office, travel, roaming");
            }
            let current = local_api_call(
                addr,
                reqwest::Method::GET,
                "/profiles",
                None,
                true,
                Duration::from_secs(2),
            )
            .await;
            let mut map: std::collections::BTreeMap<String, crate::network::SsidProfile> =
                match current {
                    Ok((code, body)) if code.is_success() => {
                        serde_json::from_value(body).unwrap_or_default()
                    }
                    Ok((code, body)) => return fail(format!("profiles GET HTTP {code}: {body}")),
                    Err(e) => return fail(e),
                };
            map.insert(
                ssid.to_owned(),
                crate::network::SsidProfile {
                    preset: Some(preset.clone()),
                    ..crate::network::SsidProfile::default()
                },
            );
            let payload = serde_json::to_value(&map).unwrap_or_default();
            match local_api_call(
                addr,
                reqwest::Method::PUT,
                "/profiles",
                Some(&payload),
                true,
                Duration::from_secs(3),
            )
            .await
            {
                Ok((code, _)) if code.is_success() => {
                    println!("Profilo SSID '{ssid}' impostato su preset '{preset}'.");
                    0
                }
                Ok((code, body)) => fail(format!("profiles PUT HTTP {code}: {body}")),
                Err(e) => fail(e),
            }
        }
        "clear" => {
            if rest.len() != 2 {
                return fail("uso: smartlbctl profiles clear <ssid>");
            }
            let ssid = rest[1].trim();
            let current = local_api_call(
                addr,
                reqwest::Method::GET,
                "/profiles",
                None,
                true,
                Duration::from_secs(2),
            )
            .await;
            let mut map: std::collections::BTreeMap<String, crate::network::SsidProfile> =
                match current {
                    Ok((code, body)) if code.is_success() => {
                        serde_json::from_value(body).unwrap_or_default()
                    }
                    Ok((code, body)) => return fail(format!("profiles GET HTTP {code}: {body}")),
                    Err(e) => return fail(e),
                };
            map.remove(ssid);
            let payload = serde_json::to_value(&map).unwrap_or_default();
            match local_api_call(
                addr,
                reqwest::Method::PUT,
                "/profiles",
                Some(&payload),
                true,
                Duration::from_secs(3),
            )
            .await
            {
                Ok((code, _)) if code.is_success() => {
                    println!("Profilo SSID '{ssid}' rimosso.");
                    0
                }
                Ok((code, body)) => fail(format!("profiles PUT HTTP {code}: {body}")),
                Err(e) => fail(e),
            }
        }
        _ => fail("uso: smartlbctl profiles [--json] | set <ssid> <preset> | clear <ssid>"),
    }
}

async fn handle_timeline(addr: &str, rest: &[String]) -> i32 {
    let json_out = match rest {
        [] => false,
        [f] if f == "--json" => true,
        _ => return fail("uso: smartlbctl timeline [--json]"),
    };
    match local_api_call(
        addr,
        reqwest::Method::GET,
        "/timeline",
        None,
        false,
        Duration::from_secs(2),
    )
    .await
    {
        Ok((code, body)) if code.is_success() => {
            if json_out {
                return print_json(&body);
            }
            let events = body.as_array().cloned().unwrap_or_default();
            if events.is_empty() {
                println!("Nessun evento negli ultimi 30 minuti.");
                return 0;
            }
            for ev in events {
                let ms = ev["elapsed_ms"]
                    .as_u64()
                    .map(|m| format!(" ({m}ms)"))
                    .unwrap_or_default();
                println!(
                    "{}\t{}\t{}\t{}{}",
                    ev["ts_unix"].as_i64().unwrap_or(0),
                    ev["kind"].as_str().unwrap_or("?"),
                    ev["iface"].as_str().unwrap_or("-"),
                    ev["detail"].as_str().unwrap_or(""),
                    ms
                );
            }
            0
        }
        Ok((code, body)) => fail(format!("timeline HTTP {code}: {body}")),
        Err(e) => fail(e),
    }
}

async fn handle_speedtest(addr: &str, rest: &[String]) -> i32 {
    let mut markdown = false;
    let mut json_out = false;
    let mut cancel = false;
    for arg in rest {
        match arg.as_str() {
            "--markdown" => markdown = true,
            "--json" => json_out = true,
            "--cancel" => cancel = true,
            _ => return fail("uso: smartlbctl speedtest [--markdown] [--json] [--cancel]"),
        }
    }
    if cancel {
        return match local_api_call(
            addr,
            reqwest::Method::POST,
            "/speedtest/cancel",
            None,
            true,
            Duration::from_secs(3),
        )
        .await
        {
            Ok((code, body)) if code.is_success() => {
                if json_out {
                    print_json(&body)
                } else {
                    println!("Speedtest annullato.");
                    0
                }
            }
            Ok((code, body)) => fail(format!("speedtest cancel HTTP {code}: {body}")),
            Err(e) => fail(e),
        };
    }

    match local_api_call(
        addr,
        reqwest::Method::POST,
        "/speedtest",
        None,
        true,
        Duration::from_secs(3),
    )
    .await
    {
        Ok((code, _body)) if code == reqwest::StatusCode::ACCEPTED || code.is_success() => {}
        Ok((code, body)) => return fail(format!("speedtest HTTP {code}: {body}")),
        Err(e) => return fail(e),
    }

    let deadline = tokio::time::Instant::now() + Duration::from_secs(45);
    loop {
        tokio::time::sleep(Duration::from_millis(500)).await;
        match local_api_call(
            addr,
            reqwest::Method::GET,
            "/speedtest",
            None,
            false,
            Duration::from_secs(2),
        )
        .await
        {
            Ok((code, body)) if code.is_success() => {
                let state = body["state"].as_str().unwrap_or("");
                if matches!(state, "completed" | "cancelled" | "failed") {
                    if json_out {
                        return print_json(&body);
                    }
                    if markdown {
                        print!("{}", body["markdown_card"].as_str().unwrap_or(""));
                        return if state == "completed" { 0 } else { 1 };
                    }
                    let links = body["links"].as_array();
                    let link_count = links.map_or(0, Vec::len);
                    let provider = body["provider"]
                        .as_str()
                        .filter(|p| !p.is_empty())
                        .map(|p| format!(" [{p}]"))
                        .unwrap_or_default();
                    if state == "failed" {
                        let err = body["error"].as_str().unwrap_or("speedtest non riuscito");
                        println!("Speedtest fallito{provider}: {err}");
                    } else if state == "cancelled" {
                        println!("Speedtest annullato.");
                    } else {
                        let up_mbps = body["aggregate_upload_mbps"].as_f64().unwrap_or(0.0);
                        let up_txt = if up_mbps > 0.05 {
                            format!(" | upload {:.1} Mbps", up_mbps)
                        } else {
                            String::new()
                        };
                        if link_count >= 2 {
                            let factor = body["speedup_factor"]
                                .as_f64()
                                .map(|f| format!(" ({f:.2}x)"))
                                .unwrap_or_default();
                            println!(
                                "Speedtest ({state}){provider}: {:.1} Mbps aggregati{factor} (somma singoli {:.1} Mbps){up_txt}",
                                body["aggregate_mbps"].as_f64().unwrap_or(0.0),
                                body["sum_single_mbps"].as_f64().unwrap_or(0.0),
                            );
                        } else {
                            println!(
                                "Speedtest ({state}){provider}: download {:.1} Mbps{up_txt}",
                                body["aggregate_mbps"].as_f64().unwrap_or(0.0),
                            );
                        }
                    }
                    if let Some(links) = links {
                        for l in links {
                            let iface = l["iface"].as_str().unwrap_or("?");
                            let label = l["label"].as_str().unwrap_or(iface);
                            if let Some(err) = l["error"]
                                .as_str()
                                .filter(|_| l["single_mbps"].as_f64().unwrap_or(0.0) <= 0.0)
                            {
                                println!("  {label} ({iface}): errore ({err})");
                                continue;
                            }
                            let up = l["upload_mbps"].as_f64().unwrap_or(0.0);
                            let up_part = if up > 0.05 {
                                format!(" | upload {:.1} Mbps", up)
                            } else {
                                String::new()
                            };
                            let idle = l["idle_rtt_ms"].as_f64().unwrap_or(0.0);
                            let loaded = l["loaded_rtt_ms"].as_f64().unwrap_or(0.0);
                            let rtt_part = if idle > 0.0 && loaded > 0.0 {
                                format!(" | RTT {idle:.0}->{loaded:.0} ms")
                            } else if idle > 0.0 {
                                format!(" | RTT {idle:.0} ms")
                            } else {
                                String::new()
                            };
                            let grade = l["bufferbloat_grade"].as_str().unwrap_or("");
                            let rpm_part = if grade.is_empty() {
                                format!("RPM {}", l["rpm"].as_u64().unwrap_or(0))
                            } else {
                                format!("RPM {} ({grade})", l["rpm"].as_u64().unwrap_or(0))
                            };
                            if link_count >= 2 {
                                println!(
                                    "  {label} ({iface}): singolo {:.1} Mbps | aggregato {:.1} Mbps{up_part}{rtt_part} | {rpm_part}",
                                    l["single_mbps"].as_f64().unwrap_or(0.0),
                                    l["aggregate_mbps"].as_f64().unwrap_or(0.0),
                                );
                            } else {
                                println!(
                                    "  {label} ({iface}): download {:.1} Mbps{up_part}{rtt_part} | {rpm_part}",
                                    l["single_mbps"].as_f64().unwrap_or(0.0),
                                );
                            }
                        }
                    }
                    return if state == "completed" { 0 } else { 1 };
                }
            }
            Ok((code, body)) => return fail(format!("speedtest poll HTTP {code}: {body}")),
            Err(e) => return fail(e),
        }
        if tokio::time::Instant::now() >= deadline {
            return fail("timeout attesa completamento speedtest (45s)");
        }
    }
}

fn print_extension_list(dir: &std::path::Path, json_out: bool) -> i32 {
    let origins = crate::api::load_extension_origins(dir);
    if json_out {
        return print_json(&serde_json::json!({"origins": origins}));
    }
    if origins.is_empty() {
        println!("Nessuna estensione browser autorizzata.");
    } else {
        for o in origins {
            println!("{o}");
        }
    }
    0
}

async fn handle_extension(addr: &str, rest: &[String]) -> i32 {
    let dir = super::proxyctl::default_dir();
    match rest {
        [] => print_extension_list(&dir, false),
        [flag] if flag == "--json" => print_extension_list(&dir, true),
        [cmd, flag] if cmd == "list" && flag == "--json" => print_extension_list(&dir, true),
        [cmd] if cmd == "list" => print_extension_list(&dir, false),
        [cmd] if cmd == "pair" => {
            let token_path = dir.join("api-token");
            let token = match std::fs::read_to_string(&token_path) {
                Ok(t) if t.trim().len() >= 16 => t.trim().to_owned(),
                _ => return fail("api-token non trovato in ~/.config/smartlb/api-token"),
            };
            let res: Result<serde_json::Value, String> = async {
                let client = reqwest::Client::builder()
                    .no_proxy()
                    .tls_built_in_root_certs(false)
                    .timeout(std::time::Duration::from_secs(5))
                    .build()
                    .map_err(|e| e.to_string())?;
                let resp = client
                    .post(format!("http://{addr}/extension/pair/start"))
                    .header("Authorization", format!("Bearer {token}"))
                    .send()
                    .await
                    .map_err(|e| format!("daemon non raggiungibile: {e}"))?;
                let status = resp.status();
                let data: serde_json::Value = resp.json().await.map_err(|e| e.to_string())?;
                if !status.is_success() {
                    return Err(data
                        .get("error")
                        .and_then(|v| v.as_str())
                        .unwrap_or("pairing rifiutato")
                        .to_owned());
                }
                Ok(data)
            }
            .await;
            match res {
                Ok(data) => {
                    let code = data
                        .get("code")
                        .and_then(|v| v.as_str())
                        .unwrap_or_default();
                    let ttl = data
                        .get("expires_in_secs")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(120);
                    println!("Codice pairing estensione: {code} (valido {ttl}s)");
                    0
                }
                Err(e) => fail(e),
            }
        }
        [cmd, origin] if cmd == "allow" => {
            let clean = origin.trim().to_owned();
            if !crate::api::is_extension_origin(&clean) {
                return fail(
                    "origine non valida: usa chrome-extension://<id>, moz-extension://<id> o safari-web-extension://<id>",
                );
            }
            let mut origins = crate::api::load_extension_origins(&dir);
            if !origins.contains(&clean) {
                origins.push(clean.clone());
            }
            match crate::api::save_extension_origins(&dir, &origins) {
                Ok(()) => {
                    println!("Estensione autorizzata: {clean}");
                    0
                }
                Err(e) => fail(e),
            }
        }
        [cmd, origin] if cmd == "remove" => {
            let clean = origin.trim();
            let mut origins = crate::api::load_extension_origins(&dir);
            let before = origins.len();
            origins.retain(|o| o != clean);
            if origins.len() == before {
                println!("Origine non presente: {clean}");
                return 0;
            }
            match crate::api::save_extension_origins(&dir, &origins) {
                Ok(()) => {
                    println!("Estensione rimossa: {clean}");
                    0
                }
                Err(e) => fail(e),
            }
        }
        _ => fail(
            "uso: smartlbctl extension [list [--json] | pair | allow <origin> | remove <origin>]",
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn proxy_requires_two_verified_paths_even_when_one_is_quarantined() {
        use serde_json::json;
        assert!(!sufficient_verified_paths(&json!({})));
        assert!(!sufficient_verified_paths(
            &json!({"ifaces":[{"automatic_eligible":true}]} )
        ));
        assert!(!sufficient_verified_paths(
            &json!({"ifaces":[{"automatic_eligible":true},{"automatic_eligible":false}]})
        ));
        assert!(sufficient_verified_paths(
            &json!({"ifaces":[{"automatic_eligible":true},{"automatic_eligible":true,"eligible":false}]})
        ));
    }
    fn args(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| s.to_string()).collect()
    }
    #[test]
    fn intents_keep_manual_default_and_explicit_force() {
        let r = parse_intent(&[], "cli").unwrap();
        assert_eq!(r.kind, Kind::Manual);
        assert_eq!(r.expect_generation, 0);
        assert!(!r.force);
        let r = parse_intent(
            &args(&[
                "--mode",
                "auto",
                "--generation",
                "42",
                "--reason",
                "app_dwell",
            ]),
            "cli",
        )
        .unwrap();
        assert_eq!(r.kind, Kind::Automatic);
        assert_eq!(r.expect_generation, 42);
        assert_eq!(r.reason, "app_dwell");
        assert!(parse_intent(&args(&["--force"]), "cli").unwrap().force);
    }
    #[test]
    fn force_is_human_only_and_invalid_options_fail() {
        for a in [
            &["--mode", "auto", "--force"][..],
            &["--mode", "safety", "--force"][..],
            &["--mode", "sideways"][..],
            &["--generation", "-1"][..],
            &["--generation", "no"][..],
            &["--reason"][..],
            &["--unknown"][..],
        ] {
            assert!(parse_intent(&args(a), "cli").is_err());
        }
    }
    #[test]
    fn help_lists_recheck_networks_below_header() {
        let txt = help_text();
        let hdr = txt.find("smartlbctl [comando]").unwrap();
        let recheck = txt.find("recheck-networks").unwrap();
        assert!(recheck > hdr);
        assert!(txt.contains("shell-env"));
        assert!(txt.contains("run <cmd>"));
    }

    #[test]
    fn shell_env_formats_exports_and_unset_safely() {
        let parsed = parse_shell_env_args(&args(&[
            "--socks",
            "127.0.0.1:1080",
            "--http=127.0.0.1:8080",
        ]))
        .unwrap();
        assert!(!parsed.unset);
        let exports = format_shell_env(parsed.unset, parsed.socks.unwrap(), parsed.http);
        assert!(exports.contains("export ALL_PROXY='socks5h://127.0.0.1:1080'"));
        assert!(exports.contains("export HTTP_PROXY='http://127.0.0.1:8080'"));
        assert!(exports.contains("export HTTPS_PROXY='http://127.0.0.1:8080'"));
        assert!(exports.contains("export NO_PROXY='localhost,127.0.0.1"));

        let unset = parse_shell_env_args(&args(&["--unset"])).unwrap();
        assert!(unset.unset);
        let unset_out = format_shell_env(true, "127.0.0.1:1080".parse().unwrap(), None);
        assert!(unset_out.starts_with("unset ALL_PROXY all_proxy HTTP_PROXY"));

        assert!(parse_shell_env_args(&args(&["--socks", "1.2.3.4:1080"])).is_err());
        assert_eq!(shell_quote("a'b"), "'a'\\''b'");
    }

    #[test]
    fn run_parses_child_flags_verbatim_and_executes_env() {
        let parsed = parse_run_args(&args(&[
            "--socks",
            "127.0.0.1:1081",
            "--http",
            "127.0.0.1:8081",
            "curl",
            "-sI",
            "--max-time",
            "3",
            "https://example.com",
        ]))
        .unwrap();
        assert_eq!(parsed.cmd, "curl");
        assert_eq!(
            parsed.cmd_args,
            vec!["-sI", "--max-time", "3", "https://example.com"]
        );
        assert_eq!(parsed.socks, Some("127.0.0.1:1081".parse().unwrap()));
        assert_eq!(parsed.http, Some("127.0.0.1:8081".parse().unwrap()));

        let mut child = std::process::Command::new("/usr/bin/env");
        for (k, v) in proxy_env_pairs(parsed.socks.unwrap(), parsed.http) {
            child.env(k, v);
        }
        let out = child.output().unwrap();
        assert!(out.status.success());
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(stdout.contains("ALL_PROXY=socks5h://127.0.0.1:1081"));
        assert!(stdout.contains("HTTPS_PROXY=http://127.0.0.1:8081"));
    }

    #[test]
    fn phase_b_cli_parsers_validate_budgets_profiles_and_modes() {
        assert_eq!(
            crate::callshield::CallShieldMode::parse("ON"),
            Some(crate::callshield::CallShieldMode::On)
        );
        assert_eq!(crate::callshield::CallShieldMode::parse("bogus"), None);

        let parsed = parse_budget_set_args(&args(&[
            "cellular",
            "--daily-gb",
            "1.5",
            "--monthly-gb",
            "20",
            "--rollover",
            "15",
            "--warn",
            "75",
            "--pause-bulk",
            "90",
            "--hard-pause",
        ]))
        .unwrap();
        assert_eq!(parsed.key, "cellular");
        assert_eq!(parsed.daily_limit_bytes, Some(1_610_612_736));
        assert_eq!(parsed.monthly_limit_bytes, Some(20 * 1024 * 1024 * 1024));
        assert_eq!(parsed.rollover_day, 15);
        assert!(parsed.hard_pause_bulk);

        assert!(parse_budget_set_args(&args(&["cellular"])).is_err());
        assert!(
            parse_budget_set_args(&args(&["cellular", "--rollover", "29", "--hard-pause"]))
                .is_err()
        );
        assert!(crate::network::valid_preset("travel"));
        assert!(!crate::network::valid_preset("invalid"));
        assert!(crate::api::is_extension_origin(
            "chrome-extension://abcdefghijklmnop"
        ));
        assert!(crate::api::is_extension_origin(
            "moz-extension://1234-abcd-5678"
        ));
        assert!(crate::api::is_extension_origin(
            "safari-web-extension://AABB-CCDD"
        ));
        assert!(!crate::api::is_extension_origin("https://evil.example"));
        assert!(!crate::api::is_extension_origin(
            "chrome-extension://id/path"
        ));
        assert!(!crate::api::is_extension_origin("chrome-extension://"));
    }
}
