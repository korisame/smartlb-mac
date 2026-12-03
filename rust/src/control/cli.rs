//! Legacy smartlbctl command and exit-code contract.
use super::{
    connectivity,
    proxyctl::{Controller, Kind, Request},
    sysproxy,
};
use std::time::Duration;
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

async fn recheck_networks(addr: &str) -> i32 {
    // The private token must never follow a user-supplied remote address or a
    // redirect. The command only talks to the local authenticated engine API.
    let endpoint: std::net::SocketAddr = match addr.parse::<std::net::SocketAddr>() {
        Ok(value) if value.ip().is_loopback() => value,
        _ => return fail("recheck-networks richiede un indirizzo numerico loopback"),
    };
    let result = async {
        let token =
            tokio::fs::read_to_string(super::proxyctl::default_dir().join("api-token")).await?;
        let client = reqwest::Client::builder()
            .no_proxy()
            .tls_built_in_root_certs(false)
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(3))
            .build()
            .map_err(std::io::Error::other)?;
        let response = client
            .post(format!("http://{endpoint}/networks/recheck"))
            .bearer_auth(token.trim())
            .send()
            .await
            .map_err(std::io::Error::other)?;
        if response.status() != reqwest::StatusCode::ACCEPTED {
            return Err(std::io::Error::other(format!(
                "verifica non avviata: HTTP {}",
                response.status()
            )));
        }
        Ok(())
    }
    .await;
    match result {
        Ok(()) => {
            println!("Nuova verifica richiesta; disponibilità Internet ancora da verificare.");
            0
        }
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
  help              Questo help\n\n\\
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
async fn status(addr: &str) -> i32 {
    let client = match reqwest::Client::builder()
        .no_proxy()
        .tls_built_in_root_certs(false)
        .timeout(Duration::from_secs(2))
        .build()
    {
        Ok(c) => c,
        Err(e) => return fail(e),
    };
    let response = match client.get(format!("http://{addr}/status")).send().await {
        Ok(r) => r,
        Err(e) => return fail(format!("smartlbd non raggiungibile su {addr}: {e}")),
    };
    let s: serde_json::Value = match response.json().await {
        Ok(s) => s,
        Err(e) => return fail(e),
    };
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
        return status(&addr).await;
    };
    let rest = &args[1..];
    let ctl = Controller::default();
    match command.as_str() {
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
    }
}
