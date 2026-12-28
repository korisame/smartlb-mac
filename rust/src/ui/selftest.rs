//! Headless native contract/DOM/run-loop tests and deterministic visual fixtures.
use super::{
    appkit,
    contracts::*,
    portal::{self, PORTAL, Portal},
    portal_script,
    worker::{Paths, Snapshot},
};
use objc2::{MainThreadOnly, rc::Retained};
use objc2_app_kit::*;
use objc2_foundation::*;
use objc2_web_kit::*;
use serde_json::{Value, json};
use std::{
    cell::{Cell, RefCell},
    path::{Path, PathBuf},
    rc::Rc,
    time::{Duration, Instant},
};

pub fn dispatch(args: &[String]) -> Option<i32> {
    let flag = args.iter().skip(1).find(|a| a.starts_with("--"))?;
    let result = match flag.as_str() {
        "--portal-fixture-helper" => {
            let path = args
                .iter()
                .position(|s| s == "--interface")
                .and_then(|i| args.get(i + 1));
            match path {
                Some(path) => tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap()
                    .block_on(crate::native::portaltransport::run_fixture_helper(
                        Path::new(path),
                    ))
                    .map_err(|e| e.to_string()),
                None => Err("Missing fixture result path".into()),
            }
        }
        "--self-test-network" | "--self-test-network-decision" => network(),
        "--self-test-login" => login(),
        "--self-test-downloads" => downloads(),
        "--self-test-monitor-activity" => activity(),
        "--self-test-heartbeat" => heartbeat(),
        "--self-test-ui-actions" => appkit::self_test_actions_and_instance(),
        "--self-test-portal-forms" => forms(),
        "--self-test-portal-coordinator" => coordinator(args),
        "--render-panel" | "--render-downloads" => {
            let path = args
                .iter()
                .position(|a| a == flag)
                .and_then(|i| args.get(i + 1))
                .map(PathBuf::from);
            match path {
                Some(path) => render(flag, &path),
                None => Err("Missing PNG output path".into()),
            }
        }
        _ => return None,
    };
    Some(match result {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("SmartLB native test: FAIL: {e}");
            1
        }
    })
}
fn require(ok: bool, name: &str) -> Result<(), String> {
    if ok { Ok(()) } else { Err(name.into()) }
}
fn check(count: &mut usize, ok: bool, name: &str) -> Result<(), String> {
    require(ok, name)?;
    *count += 1;
    Ok(())
}
fn network() -> Result<(), String> {
    let mut n = 0;
    let base = Signals {
        paths: 2,
        daemon: true,
        proxy_ok: true,
        ..Default::default()
    };
    let input = DecisionInput::default();
    check(
        &mut n,
        decide_network(&base, &input).action == Transition::Enable,
        "healthy dual path enables",
    )?;
    for (since, rearms, expected) in [
        (29., 0, Transition::Keep),
        (30., 0, Transition::Enable),
        (119., 1, Transition::Keep),
        (120., 1, Transition::Enable),
        (299., 2, Transition::Keep),
        (300., 2, Transition::Enable),
    ] {
        let i = DecisionInput {
            since_safety: since,
            rearms,
            ..input.clone()
        };
        check(
            &mut n,
            decide_network(&base, &i).action == expected,
            "progressive cooldown",
        )?;
    }
    for rounds in [0, 1] {
        check(
            &mut n,
            decide_network(
                &base,
                &DecisionInput {
                    healthy_rounds: rounds,
                    ..input.clone()
                },
            )
            .action
                == Transition::Keep,
            "two independent healthy rounds required",
        )?;
    }
    check(
        &mut n,
        decide_network(
            &base,
            &DecisionInput {
                since_switch: 1.,
                ..input.clone()
            },
        )
        .action
            == Transition::Keep,
        "enable dwell",
    )?;
    for proxy in [false, true] {
        let s = Signals {
            direct_ok: true,
            proxy_ok: false,
            ..base.clone()
        };
        check(
            &mut n,
            decide_network(
                &s,
                &DecisionInput {
                    proxy_enabled: proxy,
                    ..input.clone()
                },
            )
            .action
                == if proxy {
                    Transition::Disable
                } else {
                    Transition::Keep
                },
            "immediate fail open",
        )?;
    }
    check(
        &mut n,
        decide_network(
            &Signals {
                direct_ok: true,
                proxy_ok: false,
                ..base.clone()
            },
            &DecisionInput {
                proxy_enabled: true,
                failure_rounds: 1,
                ..input.clone()
            },
        )
        .action
            == Transition::Keep,
        "single timeout does not flap",
    )?;
    check(
        &mut n,
        decide_network(
            &Signals {
                paths: 1,
                direct_ok: true,
                ..base.clone()
            },
            &DecisionInput {
                proxy_enabled: true,
                ..input.clone()
            },
        )
        .mode
            == "direct",
        "single direct path",
    )?;
    check(
        &mut n,
        decide_network(
            &Signals {
                paths: 1,
                direct_ok: true,
                ..base.clone()
            },
            &DecisionInput {
                preference: Preference::On,
                ..input.clone()
            },
        )
        .action
            == Transition::Keep,
        "manual on cannot enable proxy with one path",
    )?;
    check(
        &mut n,
        decide_network(
            &base,
            &DecisionInput {
                preference: Preference::Off,
                proxy_enabled: true,
                ..input.clone()
            },
        )
        .action
            == Transition::Disable,
        "manual off persists",
    )?;
    check(
        &mut n,
        decide_network(
            &Signals {
                captive: true,
                direct_ok: true,
                ..base.clone()
            },
            &DecisionInput {
                proxy_enabled: true,
                ..input.clone()
            },
        )
        .action
            == Transition::Disable,
        "captive permits direct login",
    )?;
    check(
        &mut n,
        decide_network(
            &Signals {
                captive: true,
                ..base.clone()
            },
            &DecisionInput {
                proxy_enabled: true,
                ..input.clone()
            },
        )
        .action
            == Transition::Keep,
        "captive keeps only proven internet route",
    )?;
    check(
        &mut n,
        decide_network(
            &Signals {
                captive: true,
                ..base.clone()
            },
            &DecisionInput {
                preference: Preference::On,
                ..input.clone()
            },
        )
        .action
            == Transition::Enable,
        "manual on captive second route",
    )?;
    // Single captive path with SOCKS active must fail open even if direct is not proven yet.
    for (pref, proxy_ok) in [
        (Preference::Automatic, false),
        (Preference::Automatic, true),
        (Preference::On, true),
    ] {
        let d = decide_network(
            &Signals {
                paths: 1,
                daemon: true,
                proxy_ok,
                direct_ok: false,
                by_ip: false,
                captive: true,
            },
            &DecisionInput {
                proxy_enabled: true,
                preference: pref,
                ..input.clone()
            },
        );
        check(
            &mut n,
            d.action == Transition::Disable && d.mode == "captive",
            "single captive path fails open",
        )?;
    }
    // Dwell net_state reflects unknown when direct_ok is false.
    let dwell = decide_network(
        &base,
        &DecisionInput {
            since_switch: 2.,
            ..input.clone()
        },
    );
    check(
        &mut n,
        dwell.action == Transition::Keep && dwell.net_state == "unknown",
        "dwell preserves unknown direct state",
    )?;
    // Preference::On captive recovery advances from healthy_rounds=0 -> 1 -> 2 -> Enable.
    check(
        &mut n,
        decide_network(
            &Signals {
                captive: true,
                ..base.clone()
            },
            &DecisionInput {
                preference: Preference::On,
                healthy_rounds: 0,
                ..input.clone()
            },
        )
        .action
            == Transition::Keep,
        "manual on captive requires two healthy rounds",
    )?;
    check(
        &mut n,
        decide_network(
            &Signals {
                captive: true,
                ..base.clone()
            },
            &DecisionInput {
                preference: Preference::On,
                healthy_rounds: 2,
                ..input.clone()
            },
        )
        .action
            == Transition::Enable,
        "manual on captive recovers after two healthy rounds",
    )?;
    // Coordinator availability gates automatic proxy mutations (never sends --generation 0).
    let enable_decision = decide_network(&base, &input);
    let coord_ok = CoordinatorState {
        available: true,
        generation: 4,
        ..Default::default()
    };
    check(
        &mut n,
        !should_apply_auto_decision(&enable_decision, &CoordinatorState::default())
            && should_apply_auto_decision(&enable_decision, &coord_ok),
        "unavailable coordinator blocks automatic proxy mutation",
    )?;
    // Non-Wi-Fi captive detected via raw_direct == "captive" feeds captive signal.
    let wired_captive = decide_network(
        &Signals {
            paths: 1,
            daemon: true,
            proxy_ok: false,
            direct_ok: false,
            captive: true,
            ..Default::default()
        },
        &DecisionInput {
            proxy_enabled: true,
            ..input.clone()
        },
    );
    check(
        &mut n,
        wired_captive.action == Transition::Disable && wired_captive.mode == "captive",
        "non-wifi captive fails open cleanly",
    )?;
    for proxy in [false, true] {
        let d = decide_network(
            &Signals {
                proxy_ok: false,
                by_ip: true,
                ..base.clone()
            },
            &DecisionInput {
                proxy_enabled: proxy,
                ..input.clone()
            },
        );
        check(
            &mut n,
            d.action == Transition::Keep
                && d.mode == if proxy { "dns-fallback" } else { "verifica" },
            "IP-only does not enable unproven named HTTPS",
        )?;
    }
    check(
        &mut n,
        decide_network(
            &Signals {
                daemon: false,
                direct_ok: true,
                ..base.clone()
            },
            &DecisionInput {
                proxy_enabled: true,
                ..input.clone()
            },
        )
        .action
            == Transition::Disable,
        "daemon death fails open",
    )?;
    for (code, body, ok) in [
        (0, r#"{"reachable":true,"target":"google-data"}"#, true),
        (1, r#"{"reachable":true,"target":"google-data"}"#, false),
        (0, "200", false),
        (0, r#"{"reachable":true}"#, false),
        (0, r#"{"reachable":false,"target":"google-data"}"#, false),
    ] {
        check(
            &mut n,
            connectivity_proof(code, body) == ok,
            "structured connectivity proof",
        )?;
    }
    check(
        &mut n,
        coordinator_state("{bad").is_none(),
        "malformed coordinator",
    )?;
    check(
        &mut n,
        coordinator_state(r#"{"proxy":"on"}"#).is_none(),
        "missing generation",
    )?;
    let coord = coordinator_state(
        r#"{"generation":7,"proxy":"off","consistent":false,"seconds_since_safety":1000000000}"#,
    )
    .unwrap();
    check(
        &mut n,
        !coord.consistent && coord.seconds_since_safety.is_infinite(),
        "inconsistent state and infinity",
    )?;
    check(
        &mut n,
        retry_text(95.).contains("1 min 35 s") && retry_text(120.).contains("2 min"),
        "readable cooldown",
    )?;
    let history: Status = serde_json::from_str(
        r#"{"ifaces":[{"name":"en0","index":4,"hardware_port":"Wi-Fi","ipv4":"127.0.0.1","rtt_ms":10,"loss":0,"samples":4},{"name":"historical","index":0,"hardware_port":"Storico","ipv4":"","rtt_ms":0,"loss":0,"samples":0}]}"#,
    )
    .unwrap();
    check(
        &mut n,
        history.active().len() == 1,
        "history never becomes extra path",
    )?;
    check(
        &mut n,
        serde_json::from_str::<Status>("{}").is_err(),
        "missing measurement fields never become invented zeros",
    )?;
    check(
        &mut n,
        keep_captive(true, "offline") && !keep_captive(true, "open"),
        "captive timeout carries state until success",
    )?;
    super::worker::manual_contract_self_test()?;
    println!("network decision self-test: PASS ({n} policy checks + manual/retry fixtures)");
    Ok(())
}
fn login() -> Result<(), String> {
    for (raw, valid) in [
        ("https://portal.example/login?dst=test\n302", true),
        ("\n200", true),
        ("\n000", false),
        ("file:///tmp/test\n302", false),
        ("https://user:password@portal.example/\n302", false),
        ("https://portal.example/\n503", false),
    ] {
        require(portal_url(raw).is_some() == valid, "portal URL policy")?;
    }
    require(
        captive_response(
            "<HTML><HEAD><TITLE>Success</TITLE></HEAD><BODY>Success</BODY></HTML>\n200",
        ) == "open",
        "Apple payload proof",
    )?;
    for code in ["200", "301", "302", "303", "307", "308"] {
        require(
            captive_response(&format!("<html>Login</html>\n{code}")) == "captive",
            "redirect is captive",
        )?;
    }
    println!("login URL self-test: PASS");
    Ok(())
}
fn downloads() -> Result<(), String> {
    let raw = r#"{"id":"fixture","state":"running","url_host":"example.test","output":"/tmp/file.bin","total_bytes":100,"completed_bytes":40,"network_bytes":50,"retry_bytes":10,"speed_mbps":12.5,"per_interface":{"en0":{"completed_bytes":25,"network_bytes":30,"retry_bytes":5,"speed_mbps":8,"network_speed_mbps":9}},"error":null,"sha256":null,"transfer_mode":"parallel_ranges"}"#;
    let job: DownloadJob = serde_json::from_str(raw).unwrap();
    require(
        job.progress() == 0.4
            && !job.finished()
            && job.title() == "file.bin"
            && job.per_interface["en0"].completed_bytes == 25
            && job.mode_label().unwrap().contains("parallelo"),
        "download fields",
    )?;
    let publishing: DownloadJob =
        serde_json::from_str(&raw.replace("\"running\"", "\"publishing\"")).unwrap();
    require(
        publishing.state_label() == "Salvo il file verificato" && !publishing.finished(),
        "publication stays active",
    )?;
    let mut link = IfaceStatus {
        name: "en7".into(),
        index: Some(7),
        samples: 3,
        standby: true,
        bulk_eligible: Some(true),
        sample_age_ms: Some(5000),
        health: "active".into(),
        ..Default::default()
    };
    require(
        link.usable() && link.evidence().as_deref() == Some("Pronta per download e recupero"),
        "bulk compatibility",
    )?;
    link.automatic_eligible = Some(true);
    link.up_bw_mbps = Some(12.5);
    link.down_bw_mbps = Some(80.);
    link.up_bandwidth_known = Some(true);
    link.down_bandwidth_known = Some(true);
    require(
        link.evidence().as_deref() == Some("Disponibile per traffico automatico")
            && link.capacity().unwrap() == "Capacità osservata · ↓ 80 Mbps · ↑ 12 Mbps",
        "directional measured capacities",
    )?;
    link.up_bandwidth_known = Some(false);
    require(
        link.capacity().unwrap().ends_with("↑ in misura"),
        "unknown capacity not zero",
    )?;
    link.automatic_eligible = Some(false);
    require(!link.usable(), "explicit exclusion wins")?;
    link.quarantined = true;
    require(
        link.evidence().is_some_and(|s| {
            s.contains("Internet non verificato") && s.contains("accesso locale non bloccato")
        }),
        "WAN exclusion does not claim a LAN block",
    )?;
    link.ipv4_health = Some("quarantined".into());
    link.ipv4_probe_error = Some("dns+timeout".into());
    link.ipv6_health = Some("suspect".into());
    link.ipv6_probe_error = Some("tls".into());
    require(
        link.probe_error().as_deref()
            == Some(
                "Ultima prova fallita · IPv4: DNS non disponibile, tempo di attesa scaduto · IPv6: verifica TLS non riuscita",
            ),
        "sanitized diagnostic",
    )?;
    link.quarantined = false;
    require(
        link.probe_error().is_none(),
        "historical failure hidden once healthy",
    )?;
    link.health = "probing".into();
    link.ipv4_probe_error = Some("https://example.invalid/private?secret=hidden".into());
    link.ipv6_health = Some("unavailable".into());
    require(
        link.probe_error().as_deref() == Some("Ultima prova fallita · IPv4: verifica non riuscita"),
        "unknown errors do not leak URL",
    )?;
    println!("download UI contract self-test: PASS");
    Ok(())
}
fn headless() -> (objc2::MainThreadMarker, Retained<NSApplication>) {
    let mtm = objc2::MainThreadMarker::new().unwrap();
    let app = NSApplication::sharedApplication(mtm);
    app.setActivationPolicy(NSApplicationActivationPolicy::Prohibited);
    (mtm, app)
}
fn activity() -> Result<(), String> {
    let (_, app) = headless();
    let before = app.windows().count();
    let options = NSActivityOptions::UserInitiatedAllowingIdleSystemSleep;
    require(
        !options.intersects(
            NSActivityOptions::IdleSystemSleepDisabled
                | NSActivityOptions::IdleDisplaySleepDisabled
                | NSActivityOptions::LatencyCritical,
        ),
        "idle/display sleep remain allowed",
    )?;
    let mut a = appkit::MonitorActivity::new();
    require(!a.active() && !a.stop(), "inactive construction")?;
    require(a.start() && a.active() && !a.start(), "idempotent start")?;
    require(a.stop() && !a.active() && !a.stop(), "idempotent stop")?;
    require(a.start() && a.stop(), "restart")?;
    require(
        app.windows().count() == before && !NSRunningApplication::currentApplication().isActive(),
        "headless no activation",
    )?;
    println!(
        "monitor activity self-test: PASS (idempotent lifecycle; idle/display sleep allowed; headless)"
    );
    Ok(())
}
fn pump(mode: &NSRunLoopMode, until: Instant, condition: impl Fn() -> bool) {
    while !condition() && Instant::now() < until {
        NSRunLoop::mainRunLoop()
            .runMode_beforeDate(mode, &NSDate::dateWithTimeIntervalSinceNow(0.02));
    }
}
fn heartbeat() -> Result<(), String> {
    let (_, app) = headless();
    let before = app.windows().count();
    let beats = Rc::new(Cell::new(0));
    let wrong = Rc::new(Cell::new(false));
    let modes = Rc::new(RefCell::new(Vec::new()));
    let state_dir =
        std::env::temp_dir().join(format!("smartlb-heartbeat-fixture-{}", std::process::id()));
    std::fs::create_dir_all(&state_dir).map_err(|e| e.to_string())?;
    let heartbeat_paths = Paths {
        base: state_dir.clone(),
        state: state_dir.clone(),
    };
    let heartbeat_file = state_dir.join("app-heartbeat");
    let (b, w, m) = (beats.clone(), wrong.clone(), modes.clone());
    let timer = appkit::main_timer(0.02, move || {
        appkit::write_heartbeat(&heartbeat_paths).expect("fixture heartbeat write");
        b.set(b.get() + 1);
        w.set(w.get() || objc2::MainThreadMarker::new().is_none());
        m.borrow_mut().push(
            NSRunLoop::currentRunLoop()
                .currentMode()
                .map(|s| s.to_string())
                .unwrap_or_default(),
        );
    });
    let default_beats = Rc::new(Cell::new(0));
    let d = default_beats.clone();
    let block = block2::RcBlock::new(move |_: std::ptr::NonNull<NSTimer>| d.set(d.get() + 1));
    let default_timer =
        unsafe { NSTimer::scheduledTimerWithTimeInterval_repeats_block(0.02, true, &block) };
    let mut activity = appkit::MonitorActivity::new();
    activity.start();
    for mode in unsafe {
        [
            NSDefaultRunLoopMode,
            NSEventTrackingRunLoopMode,
            NSModalPanelRunLoopMode,
        ]
    } {
        let start = beats.get();
        let default_start = default_beats.get();
        let index = modes.borrow().len();
        pump(mode, Instant::now() + Duration::from_secs(2), || {
            beats.get() >= start + 2
        });
        require(
            beats.get() >= start + 2,
            &format!("heartbeat mode {}", mode),
        )?;
        require(
            modes.borrow()[index..]
                .iter()
                .all(|m| m == &mode.to_string()),
            "callback observes nested run-loop mode",
        )?;
        if mode != unsafe { NSDefaultRunLoopMode } {
            require(
                default_beats.get() == default_start,
                "default-only control excluded",
            )?;
        } else {
            require(default_beats.get() > default_start, "default control fires")?;
        }
    }
    let before_block = beats.get();
    let persisted = std::fs::read_to_string(&heartbeat_file).map_err(|e| e.to_string())?;
    require(
        persisted.parse::<u64>().is_ok(),
        "production heartbeat persists epoch seconds",
    )?;
    let modified = std::fs::metadata(&heartbeat_file)
        .and_then(|m| m.modified())
        .map_err(|e| e.to_string())?;
    std::thread::sleep(Duration::from_millis(100));
    require(beats.get() == before_block, "blocked main stops heartbeat")?;
    require(
        std::fs::metadata(&heartbeat_file)
            .and_then(|m| m.modified())
            .map_err(|e| e.to_string())?
            == modified,
        "blocked main stops persisted heartbeat writes",
    )?;
    timer.invalidate();
    default_timer.invalidate();
    activity.stop();
    let _ = std::fs::remove_dir_all(state_dir);
    require(
        !wrong.get()
            && app.windows().count() == before
            && !NSRunningApplication::currentApplication().isActive(),
        "main thread headless",
    )?;
    println!(
        "main run-loop heartbeat self-test: PASS (default/eventTracking/modalPanel; blocked main stops heartbeat)"
    );
    Ok(())
}
struct Fixture {
    web: Retained<WKWebView>,
}
impl Fixture {
    fn new() -> Self {
        portal::warmup();
        let (mtm, _) = headless();
        let config = unsafe { WKWebViewConfiguration::new(mtm) };
        unsafe {
            config.setWebsiteDataStore(&WKWebsiteDataStore::nonPersistentDataStore(mtm));
        }
        let web = unsafe {
            WKWebView::initWithFrame_configuration(
                WKWebView::alloc(mtm),
                appkit::rect(0., 0., 800., 600.),
                &config,
            )
        };
        Self { web }
    }
    fn load(&self, html: &str, url: &str) -> Result<(), String> {
        let html = format!("<html><body>{html}</body></html>");
        unsafe {
            self.web.loadHTMLString_baseURL(
                &NSString::from_str(&html),
                NSURL::URLWithString(&NSString::from_str(url)).as_deref(),
            );
        }
        let until = Instant::now() + Duration::from_secs(10);
        pump(unsafe { NSDefaultRunLoopMode }, until, || !unsafe {
            self.web.isLoading()
        });
        require(!unsafe { self.web.isLoading() }, "fixture load deadline")?;
        self.js("return document.readyState", json!({}))?;
        Ok(())
    }
    fn js(&self, script: &str, args: Value) -> Result<Value, String> {
        let result = Rc::new(RefCell::new(None));
        let target = result.clone();
        portal::javascript(&self.web, script, args, move |r| {
            *target.borrow_mut() = Some(r)
        });
        pump(
            unsafe { NSDefaultRunLoopMode },
            Instant::now() + Duration::from_secs(10),
            || result.borrow().is_some(),
        );
        result
            .borrow_mut()
            .take()
            .ok_or("WebKit JavaScript deadline")?
    }
    fn inspect(&self) -> Result<Value, String> {
        self.js(&portal_script::inspect(),json!({"profile":{"fullName":"Example Guest","firstName":"Example","lastName":"Guest","email":"guest@example.invalid","phone":"+390000000000","phoneCountryCode":"+39","phoneNational":"0000000000"}}))
    }
    fn default_load(&self, html: &str) -> Result<(), String> {
        self.load(html, "https://example.invalid/")
    }
}
fn forms() -> Result<(), String> {
    let f = Fixture::new();
    let email = "<input name='email' type='email' required>";
    let button = "<button type='submit'>Connect</button>";
    let form = |s: &str| format!("<form onsubmit='event.preventDefault()'>{s}{button}</form>");
    let mut n = 0;
    f.default_load(&form(&format!(
        "{email}<label><input required type='checkbox'>Accept terms and privacy</label>"
    )))?;
    let mut r = f.inspect()?;
    check(&mut n, r["status"] == "ready", "basic form ready")?;
    check(
        &mut n,
        f.js("return document.querySelector('input').value", json!({}))? == "guest@example.invalid",
        "profile populated",
    )?;
    f.js("document.querySelector('button').addEventListener('click',()=>globalThis.clicked=true);return true",json!({}))?;
    let s = f.js(
        &portal_script::submit(),
        json!({"actionToken":r["actionToken"]}),
    )?;
    check(&mut n, s["reason"] == "submitted", "validated submission")?;
    check(
        &mut n,
        f.js("return globalThis.clicked === true", json!({}))? == true,
        "button clicked",
    )?;
    let replay = f.js(
        &portal_script::submit(),
        json!({"actionToken":r["actionToken"]}),
    )?;
    check(&mut n, replay["reason"] == "stale-plan", "one-use token")?;
    check(
        &mut n,
        f.inspect()?["reason"] == "already-submitted",
        "unchanged AJAX form not resubmitted",
    )?;
    check(
        &mut n,
        !r["actionSignature"]
            .as_str()
            .unwrap_or("")
            .contains("guest@example.invalid"),
        "signature excludes profile values",
    )?;
    f.js("document.querySelector('form').insertAdjacentHTML('afterbegin','<input name=first_name>');return true",json!({}))?;
    check(
        &mut n,
        f.inspect()?["status"] == "ready",
        "different AJAX step allowed",
    )?;
    f.default_load(&form(
        "<label><input type='checkbox' required>Condizioni e privacy</label>",
    ))?;
    check(&mut n, f.inspect()?["status"] == "ready", "terms only")?;
    f.default_load(&form("<input type='checkbox' name='policy_accept' id='uc-logonForm-terms'><label for='uc-logonForm-terms'>I accept the Terms &amp; Conditions</label>"))?;
    check(
        &mut n,
        f.inspect()?["status"] == "ready",
        "Ucopia access terms ready",
    )?;
    check(
        &mut n,
        f.js(
            "return document.querySelector('[name=policy_accept]').checked",
            json!({}),
        )? == true,
        "Ucopia terms accepted",
    )?;
    f.default_load("<button>Get online</button>")?;
    check(
        &mut n,
        f.inspect()?["status"] == "ready",
        "access button only",
    )?;
    f.default_load(&form(&format!(
        "{email}<label><input id='ad' type='checkbox' checked>Newsletter marketing</label>"
    )))?;
    check(
        &mut n,
        f.inspect()?["status"] == "ready",
        "optional marketing allowed only cleared",
    )?;
    check(
        &mut n,
        f.js("return document.querySelector('#ad').checked", json!({}))? == false,
        "marketing cleared",
    )?;
    let refused = vec![
        (
            "required marketing",
            form(&format!(
                "{email}<label><input type='checkbox' required>Marketing</label>"
            )),
        ),
        (
            "aria required marketing",
            form(&format!(
                "{email}<label><input type='checkbox' aria-required='true'>Marketing</label>"
            )),
        ),
        (
            "custom checkbox",
            form(&format!(
                "{email}<div role='checkbox' aria-required='true'>Terms</div>"
            )),
        ),
        (
            "bundled marketing",
            form(&format!(
                "{email}<label><input type='checkbox'>Terms and marketing</label>"
            )),
        ),
        ("OTP", form(&format!("{email}<input name='otp' required>"))),
        ("password", form(&format!("{email}<input type='password'>"))),
        (
            "unknown required",
            form(&format!("{email}<input name='room' required>")),
        ),
        (
            "unknown optional",
            form(&format!("{email}<input name='room'>")),
        ),
        (
            "unrelated country select",
            form(&format!(
                "{email}<select name='country'><option value='39'>Italy</option></select>"
            )),
        ),
        (
            "username distinct from name",
            form(&format!("{email}<input name='username' required>")),
        ),
        ("multiple forms", format!("{}{}", form(email), form(email))),
        (
            "unsafe scheme",
            format!("<form action='javascript:alert(1)'>{email}{button}</form>"),
        ),
        (
            "purchase action",
            format!("<form action='/buy'>{email}{button}</form>"),
        ),
        (
            "purchase query action",
            format!("<form action='/portal?action=register'>{email}{button}</form>"),
        ),
        (
            "purchase button",
            format!("<form>{email}<button>Buy</button></form>"),
        ),
        (
            "readonly missing",
            form(&format!("{email}<input name='fullName' required readonly>")),
        ),
        (
            "readonly invalid",
            form(&format!(
                "{email}<input name='email2' type='email' value='invalid' required readonly>"
            )),
        ),
        (
            "custom hidden consent",
            form(&format!(
                "{email}<label><input style='display:none' type='checkbox' required>Marketing</label>"
            )),
        ),
        (
            "captcha",
            form(&format!("{email}<div class='g-recaptcha'></div>")),
        ),
    ];
    for (name, html) in refused {
        f.default_load(&html)?;
        check(
            &mut n,
            f.inspect()?["status"] == "manual",
            &format!("{name} refused"),
        )?;
        check(
            &mut n,
            f.js(
                "return document.querySelector('[name=email]').value",
                json!({}),
            )? == "",
            &format!("{name} no PII"),
        )?;
    }
    f.default_load(&form(email))?;
    r = f.inspect()?;
    f.js("document.querySelector('form').insertAdjacentHTML('beforeend', '<input required name=otp>');return true",json!({}))?;
    let mutated = f.js(
        &portal_script::submit(),
        json!({"actionToken":r["actionToken"]}),
    )?;
    check(
        &mut n,
        mutated["reason"] == "stale-plan",
        "DOM mutation rejected",
    )?;
    f.default_load(&form(
        "<input name='first_name' required><input name='last_name' required>",
    ))?;
    check(&mut n, f.inspect()?["status"] == "ready", "name components")?;
    f.default_load(&form(
        "<input name='nome' required><input name='cognome' required>",
    ))?;
    check(
        &mut n,
        f.inspect()?["status"] == "ready",
        "generic name with surname ready",
    )?;
    check(
        &mut n,
        f.js(
            "return document.querySelector('[name=nome]').value",
            json!({}),
        )? == "Example",
        "generic name uses first name",
    )?;
    f.default_load(&form("<input name='nome' required>"))?;
    f.inspect()?;
    check(
        &mut n,
        f.js(
            "return document.querySelector('[name=nome]').value",
            json!({}),
        )? == "Example Guest",
        "standalone name retains full name",
    )?;
    f.default_load(&form("<input id='a' autocomplete='section-contact given-name' required><input id='b' autocomplete='family-name' required>"))?;
    check(
        &mut n,
        f.inspect()?["status"] == "ready",
        "autocomplete compound tokens",
    )?;
    check(
        &mut n,
        f.js(
            "return document.querySelector('#a').value + '|' + document.querySelector('#b').value",
            json!({}),
        )? == "Example|Guest",
        "autocomplete correct",
    )?;
    f.default_load(&form("<select autocomplete='tel-country-code' required><option value=''>Choose</option><option value='39'>Italy +39</option><option value='44'>UK +44</option></select><input autocomplete='tel-national' required>"))?;
    check(
        &mut n,
        f.inspect()?["status"] == "ready",
        "split phone ready",
    )?;
    check(
        &mut n,
        f.js("return document.querySelector('select').value", json!({}))? == "39",
        "phone country selected",
    )?;
    check(
        &mut n,
        f.js("return document.querySelector('input').value", json!({}))? == "0000000000",
        "national phone filled",
    )?;
    f.default_load(&form(&format!("{email}<select autocomplete='tel-country-code'><option value='+39'>A</option><option value='39'>B</option></select>")))?;
    check(
        &mut n,
        f.inspect()?["status"] == "manual",
        "ambiguous country refused",
    )?;
    check(
        &mut n,
        f.js("return document.querySelector('input').value", json!({}))? == "",
        "ambiguous country no PII",
    )?;
    f.default_load(&form("<input name='email' type='email'>"))?;
    check(
        &mut n,
        f.inspect()?["status"] == "ready",
        "known optional email accepted",
    )?;
    f.load(
        &format!("<form action='/next?session=synthetic-secret'>{email}{button}</form>"),
        "https://example.invalid/?token=synthetic-secret",
    )?;
    let signature = f.inspect()?["actionSignature"]
        .as_str()
        .unwrap_or("")
        .to_string();
    check(
        &mut n,
        !signature.is_empty() && !signature.contains("synthetic-secret"),
        "signature excludes query data",
    )?;
    require(n == 66, "same 66 legacy portal assertions")?;
    println!("66 portal form checks passed; synthetic example.invalid fixtures only");
    Ok(())
}
fn sample_snapshot() -> Snapshot {
    let mut status: Status = serde_json::from_value(json!({
        "version": "5.0.0",
        "strategy": "adaptive",
        "rtt_metric": "https_data_transfer",
        "socks_proxy": "127.0.0.1:1080",
        "http_proxy": "127.0.0.1:8080",
        "ssid": "Studio-WiFi",
        "active_profile_preset": "office",
        "cellular_policy": "normal",
        "recovered_today": 4,
        "hedge_wins_today": 7,
        "ifaces": [],
        "route_protection": { "enabled": true, "active": true }
    }))
    .unwrap();
    status.call_shield = Some(
        serde_json::from_value(json!({
            "mode": "auto",
            "effective_mode": "auto",
            "active": true,
            "reasons": ["app:zoom.us"],
            "detected_apps": ["zoom.us"],
            "mic_active": true,
            "preferred_iface": "en0"
        }))
        .unwrap(),
    );
    status.budgets = Some(
        serde_json::from_value(json!({
            "day": "2026-12-06",
            "interfaces": {
                "en7": {
                    "matched_key": "cellular",
                    "stage": "ok",
                    "hard_pause_bulk": false,
                    "daily_used_bytes": 1288490188,
                    "daily_limit_bytes": 3221225472u64,
                    "daily_pct": 40.0
                }
            }
        }))
        .unwrap(),
    );
    status.telemetry = Some(
        serde_json::from_value(json!({
            "started_at": chrono::Utc::now().checked_sub_signed(chrono::Duration::minutes(21)).unwrap().to_rfc3339(),
            "window_seconds": 60,
            "attempts": 128,
            "successes": 125,
            "failures": 3,
            "recovered": 4,
            "hedge_wins": 7,
            "cancelled": 0,
            "blocked": 1,
            "last_recovery_ms": 120,
            "top_apps": [
                {"app": "curl", "up_bytes": 4194304, "down_bytes": 524288000, "total_bytes": 528482304, "cellular_bytes": 83886080, "connections": 14, "blocked": 0},
                {"app": "Docker", "up_bytes": 16777216, "down_bytes": 314572800, "total_bytes": 331350016, "cellular_bytes": 0, "connections": 9, "blocked": 1},
                {"app": "Dropbox", "up_bytes": 94371840, "down_bytes": 125829120, "total_bytes": 220200960, "cellular_bytes": 41943040, "connections": 6, "blocked": 0}
            ]
        }))
        .unwrap(),
    );
    status.ifaces = serde_json::from_value(json!([
        {
            "name": "en0",
            "index": 4,
            "hardware_port": "Wi-Fi",
            "ipv4": "",
            "rtt_ms": 24,
            "idle_rtt_ms": 22,
            "loaded_rtt_ms": 28,
            "bufferbloat_ms": 6,
            "rpm": 1840,
            "bufferbloat_grade": "A+",
            "jitter_ms": 2.1,
            "loss": 0,
            "samples": 5,
            "health": "active",
            "down_mbps": 95.2,
            "up_mbps": 21.8,
            "active_flows": 14,
            "cellular": false,
            "up_bytes": 62914560,
            "down_bytes": 838860800,
            "bytes_share_pct": 66,
            "proof_age_ms": 1000,
            "up_bw_mbps": 25,
            "down_bw_mbps": 110,
            "up_bandwidth_known": true,
            "down_bandwidth_known": true,
            "automatic_eligible": true
        },
        {
            "name": "en7",
            "index": 7,
            "hardware_port": "iPhone USB",
            "ipv4": "",
            "rtt_ms": 75,
            "idle_rtt_ms": 58,
            "loaded_rtt_ms": 82,
            "bufferbloat_ms": 24,
            "rpm": 920,
            "bufferbloat_grade": "B",
            "jitter_ms": 6.4,
            "loss": 0,
            "samples": 5,
            "health": "active",
            "standby": true,
            "down_mbps": 47.6,
            "up_mbps": 12.4,
            "active_flows": 8,
            "cellular": true,
            "up_bytes": 41943040,
            "down_bytes": 419430400,
            "bytes_share_pct": 34,
            "proof_age_ms": 2000,
            "up_bw_mbps": 12.5,
            "down_bw_mbps": 65,
            "up_bandwidth_known": false,
            "down_bandwidth_known": true,
            "automatic_eligible": true
        }
    ]))
    .unwrap();
    let speedtest: SpeedtestView = serde_json::from_value(json!({
        "state": "completed",
        "stage": "done",
        "sum_single_mbps": 138.0,
        "aggregate_mbps": 148.6,
        "aggregate_upload_mbps": 34.2,
        "progress_pct": 100,
        "provider": "cloudflare",
        "speedup_factor": 1.08,
        "markdown_card": "### SmartLB Aggregate Speedtest\n- Combined: 148.6 Mbps (1.08x), 34.2 Mbps upload",
        "links": [
            {"iface": "en0", "label": "Wi-Fi", "cellular": false, "single_mbps": 92.4, "aggregate_mbps": 98.1, "upload_mbps": 21.8, "idle_rtt_ms": 22.0, "loaded_rtt_ms": 28.0, "rpm": 1840, "bufferbloat_grade": "A+", "provider": "cloudflare"},
            {"iface": "en7", "label": "iPhone USB", "cellular": true, "single_mbps": 45.6, "aggregate_mbps": 50.5, "upload_mbps": 12.4, "idle_rtt_ms": 58.0, "loaded_rtt_ms": 82.0, "rpm": 920, "bufferbloat_grade": "B", "provider": "cloudflare"}
        ]
    }))
    .unwrap();
    Snapshot {
        daemon: true,
        proxy: true,
        mode: "balanced".into(),
        net_state: "open".into(),
        status: Some(status),
        speedtest: Some(speedtest),
        blocked_cellular_apps: vec!["docker".into()],
        pinned_wifi_apps: vec![],
        latency_priority_apps: vec![],
        cellular_daily_limit_bytes: Some(3 * 1024 * 1024 * 1024),
        ..Default::default()
    }
}
fn wifi_snapshot(stalled: bool) -> Snapshot {
    let mut snapshot = sample_snapshot();
    let status = snapshot.status.as_mut().unwrap();
    status.ifaces.truncate(1);
    status.call_shield = None;
    let wifi = &mut status.ifaces[0];
    wifi.active_flows = Some(0);
    wifi.up_mbps = None;
    wifi.down_mbps = None;
    wifi.bulk_eligible = Some(!stalled);
    wifi.automatic_eligible = Some(!stalled);
    if stalled {
        wifi.health = "suspect".into();
        wifi.rtt_ms = 0.;
        wifi.loss = 1.;
        wifi.ipv4_probe_error = Some("timeout".into());
        wifi.proof_age_ms = Some(-1);
    }
    snapshot.speedtest = None;
    snapshot.proxy = false;
    snapshot.mode = if stalled { "verifica" } else { "direct" }.into();
    snapshot.net_state = if stalled { "unknown" } else { "open" }.into();
    snapshot
}

fn inactive_usb_snapshot() -> Snapshot {
    let mut snapshot = wifi_snapshot(false);
    snapshot.preference = Preference::On;
    snapshot.status.as_mut().unwrap().iphone_usb_without_address = true;
    snapshot
}

fn render(flag: &str, path: &Path) -> Result<(), String> {
    let (mtm, _) = headless();
    let en_render = std::env::var("SMARTLB_RENDER_LANG")
        .map(|v| v.eq_ignore_ascii_case("en"))
        .unwrap_or(false);
    if flag == "--render-panel" {
        let portal_label = if en_render {
            "Automatic for compatible portals"
        } else {
            "Automatico per i portali compatibili"
        };
        let snapshot = match std::env::var("SMARTLB_RENDER_WIFI").as_deref() {
            Ok("timeout") => wifi_snapshot(true),
            Ok("direct") => wifi_snapshot(false),
            Ok("inactive-usb") => inactive_usb_snapshot(),
            _ => sample_snapshot(),
        };
        let view = appkit::panel_view(mtm, &snapshot, false, true, portal_label, None);
        appkit::render_view(&view, path)?;
    } else {
        let output_path = if en_render {
            "/Users/example/Downloads/ubuntu-24.04-desktop.iso"
        } else {
            "/Users/example/Downloads/archivio.zip"
        };
        let job_running: DownloadJob = serde_json::from_value(json!({
            "id": "preview",
            "state": "running",
            "url_host": "example.test",
            "output": output_path,
            "total_bytes": 104857600,
            "completed_bytes": 62914560,
            "network_bytes": 63963136,
            "retry_bytes": 1048576,
            "hedged_chunks": 6,
            "resumed_bytes": 0,
            "speed_mbps": 142.8,
            "per_interface": {
                "en0": {"completed_bytes": 41943040, "network_bytes": 42991616, "retry_bytes": 1048576, "speed_mbps": 95.2, "network_speed_mbps": 97.5},
                "en7": {"completed_bytes": 20971520, "network_bytes": 20971520, "retry_bytes": 0, "speed_mbps": 47.6, "network_speed_mbps": 47.6}
            },
            "error": null,
            "sha256": null,
            "transfer_mode": "parallel_ranges"
        }))
        .unwrap();
        let paused_path = if en_render {
            "/Users/example/Downloads/xcode-cli-tools.dmg"
        } else {
            "/Users/example/Downloads/pacchetto-sdk.dmg"
        };
        let job_paused: DownloadJob = serde_json::from_value(json!({
            "id": "preview-paused",
            "state": "paused",
            "url_host": "cdn.example.test",
            "output": paused_path,
            "total_bytes": 83886080,
            "completed_bytes": 33554432,
            "network_bytes": 33554432,
            "retry_bytes": 0,
            "hedged_chunks": 2,
            "resumed_bytes": 20971520,
            "speed_mbps": 0.0,
            "per_interface": {
                "en0": {"completed_bytes": 25165824, "network_bytes": 25165824, "retry_bytes": 0, "speed_mbps": 0.0, "network_speed_mbps": 0.0},
                "en7": {"completed_bytes": 8388608, "network_bytes": 8388608, "retry_bytes": 0, "speed_mbps": 0.0, "network_speed_mbps": 0.0}
            },
            "error": null,
            "sha256": null,
            "transfer_mode": "parallel_ranges"
        }))
        .unwrap();
        appkit::render_downloads_preview(
            mtm,
            &[job_running, job_paused],
            sample_snapshot().status.as_ref(),
            path,
        )?;
    }
    println!("native UI preview rendered: {}", path.display());
    Ok(())
}
fn coordinator(args: &[String]) -> Result<(), String> {
    let helper = args
        .iter()
        .position(|s| s == "--self-test-portal-coordinator")
        .and_then(|i| args.get(i + 1))
        .map(PathBuf::from)
        .unwrap_or_else(|| std::env::current_exe().unwrap());
    if !helper.exists() {
        return Err(format!(
            "Native portal fixture helper not found: {}",
            helper.display()
        ));
    }
    let (mtm, app) = headless();
    portal::warmup();
    let root =
        std::env::temp_dir().join(format!("smartlb-portal-coordinator-{}", std::process::id()));
    std::fs::create_dir_all(&root).map_err(|e| e.to_string())?;
    let profile = root.join("profile.json");
    std::fs::write(&profile,serde_json::to_vec(&json!({"fullName":"Example Guest","firstName":"Example","lastName":"Guest","email":"guest@example.invalid","phone":"+390000000000"})).unwrap()).map_err(|e|e.to_string())?;
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&profile, std::fs::Permissions::from_mode(0o600))
        .map_err(|e| e.to_string())?;
    let result: Result<(), String> = (|| {
        for scenario in ["basic", "otp"] {
            let output = root.join(format!("{scenario}-result.json"));
            let key = format!("test-{scenario}");
            let paths = Paths {
                base: root.clone(),
                state: root.clone(),
            };
            let mut portal = Portal::new(paths, mtm);
            portal.profile_path = profile.clone();
            portal.attempt_path = root.join(format!("{scenario}-attempts.json"));
            portal.helper_path = helper.clone();
            if helper == std::env::current_exe().unwrap() {
                portal.helper_arguments = vec!["--portal-fixture-helper".into()];
            }
            portal.enabled = true;
            PORTAL.with(|p| *p.borrow_mut() = Some(portal));
            portal::with_portal(|p| p.observe(&key, &output.to_string_lossy(), "captive"));
            let deadline = Instant::now() + Duration::from_secs(25);
            let mut submitted: Option<Instant> = None;
            let expected = "Servono credenziali o una verifica: premi Login Wi-Fi";
            while Instant::now() < deadline {
                require(
                    !app.windows().iter().any(|w| w.isVisible()),
                    "automatic portal showed visible window",
                )?;
                portal::with_portal(|p| p.tick());
                if output.exists() && submitted.is_none() {
                    submitted = Some(Instant::now());
                }
                let manual = PORTAL.with(|p| {
                    p.borrow()
                        .as_ref()
                        .unwrap()
                        .status_history
                        .iter()
                        .any(|s| s == expected)
                });
                if scenario == "basic"
                    && submitted.is_some_and(|s| s.elapsed() > Duration::from_secs(7))
                    || scenario == "otp" && manual
                {
                    break;
                }
                NSRunLoop::mainRunLoop().runMode_beforeDate(
                    unsafe { NSDefaultRunLoopMode },
                    &NSDate::dateWithTimeIntervalSinceNow(0.1),
                );
            }
            if scenario == "basic" {
                let outcome: Value =
                    serde_json::from_slice(&std::fs::read(&output).map_err(|e| e.to_string())?)
                        .map_err(|e| e.to_string())?;
                require(
                    outcome["valid"] == true && outcome["count"] == 1,
                    "profile/consent mismatch or duplicate submit",
                )?;
                portal::with_portal(|p| {
                    p.observe(&key, &output.to_string_lossy(), "open");
                    p.observe(&key, &output.to_string_lossy(), "open");
                });
                require(
                    PORTAL.with(|p| {
                        p.borrow()
                            .as_ref()
                            .unwrap()
                            .status_history
                            .iter()
                            .any(|s| s == "Accesso Wi-Fi completato")
                    }),
                    "independent proof completion",
                )?;
            } else {
                require(!output.exists(), "OTP form submitted")?;
                require(
                    PORTAL.with(|p| {
                        p.borrow()
                            .as_ref()
                            .unwrap()
                            .status_history
                            .iter()
                            .any(|s| s == expected)
                    }),
                    "OTP manual intervention missing",
                )?;
                portal::with_portal(|p| p.stop());
            }
            let stopped = PathBuf::from(format!("{}.stopped", output.display()));
            pump(
                unsafe { NSDefaultRunLoopMode },
                Instant::now() + Duration::from_secs(3),
                || stopped.exists(),
            );
            require(stopped.exists(), "portal child not stopped")?;
            println!("PASS {scenario}: hidden browser, submission policy, helper cleanup");
            PORTAL.with(|p| *p.borrow_mut() = None);
        }
        Ok(())
    })();
    portal::with_portal(|p| p.stop());
    PORTAL.with(|p| *p.borrow_mut() = None);
    let _ = std::fs::remove_dir_all(root);
    result?;
    println!("PASS coordinator end-to-end fixtures");
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn usb_hint_is_specific_to_balancing_waiting_for_a_second_link() {
        use super::{Lang, Preference};
        let mut snapshot = super::inactive_usb_snapshot();
        assert!(
            snapshot
                .network_hint(Lang::It)
                .unwrap()
                .contains("Hotspot personale")
        );
        assert!(
            snapshot
                .network_hint(Lang::En)
                .unwrap()
                .contains("Personal Hotspot")
        );
        snapshot.preference = Preference::Off;
        assert!(snapshot.network_hint(Lang::It).is_none());
        snapshot.preference = Preference::On;
        snapshot.wifi_pending = true;
        assert!(snapshot.network_hint(Lang::It).is_none());
        snapshot.wifi_pending = false;
        snapshot.status = super::sample_snapshot().status;
        snapshot.status.as_mut().unwrap().iphone_usb_without_address = true;
        assert!(snapshot.network_hint(Lang::It).is_none());
    }
    #[test]
    fn last_link_recovery_counts_only_explicitly_readmitted_links() {
        let mut status = super::wifi_snapshot(false).status.unwrap();
        let mut phone = status.ifaces[0].clone();
        phone.name = "usb".into();
        phone.hardware_port = "iPhone USB".into();
        phone.health = "recovering".into();
        phone.automatic_eligible = Some(true);
        status.ifaces.push(phone);
        assert_eq!(status.healthy(), 2);
        for value in [Some(false), None] {
            status.ifaces[1].automatic_eligible = value;
            assert_eq!(status.healthy(), 1);
        }
        status.ifaces[1].automatic_eligible = Some(true);
        status.ifaces[1].quarantined = true;
        assert_eq!(status.healthy(), 1);
    }
    #[test]
    fn reconnect_hint_requires_persistent_wifi_timeouts_without_a_working_route() {
        use super::Lang;
        let mut snapshot = super::wifi_snapshot(true);
        assert!(snapshot.network_hint(Lang::It).is_some());
        snapshot.wifi_pending = true;
        assert!(snapshot.network_hint(Lang::It).is_none());
        snapshot.wifi_pending = false;
        snapshot.status.as_mut().unwrap().ifaces[0].proof_age_ms = Some(6_000);
        assert!(snapshot.network_hint(Lang::En).is_none());
        snapshot.status.as_mut().unwrap().ifaces[0].proof_age_ms = Some(60_000);
        assert!(snapshot.network_hint(Lang::En).is_some());
        snapshot.mode = "direct".into();
        snapshot.net_state = "open".into();
        assert!(snapshot.network_hint(Lang::En).is_none());
        assert!(super::wifi_snapshot(false).network_hint(Lang::En).is_none());
    }
    #[test]
    fn decision_matrix_preserves_fail_open_and_manual_intent() {
        super::network().unwrap();
    }
    #[test]
    fn portal_destinations_and_payload_proofs_are_conservative() {
        super::login().unwrap();
    }
    #[test]
    fn native_download_and_link_contracts_remain_compatible() {
        super::downloads().unwrap();
    }
}
