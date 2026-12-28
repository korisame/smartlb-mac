use clap::Parser;
use smartlb::{
    api::{self, ApiState},
    budgets::BudgetManager,
    callshield::CallShield,
    download::DownloadManager,
    model::{Interface, NetworkConfig},
    network::Network,
    proxy::{self, ProxyConfig},
    speedtest::SpeedtestManager,
    telemetry::Telemetry,
};
use std::{io, net::SocketAddr, path::PathBuf, sync::Arc, time::Duration};
use tokio_util::sync::CancellationToken;

#[derive(Parser, Debug)]
#[command(version, about = "SmartLB native multi-connection network engine")]
struct Args {
    #[arg(long, default_value = "127.0.0.1:1080")]
    socks: SocketAddr,
    #[arg(long)]
    http_proxy: Option<SocketAddr>,
    #[arg(long)]
    no_http_proxy: bool,
    #[arg(long, default_value = "127.0.0.1:8473")]
    status: SocketAddr,
    #[arg(long, default_value = "balanced")]
    strategy: String,
    #[arg(long)]
    config_dir: Option<PathBuf>,
    #[arg(long, default_value_t = 5.0)]
    probe_timeout: f64,
    #[arg(long)]
    interfaces_json: Option<PathBuf>,
    #[arg(long)]
    allow_loopback_tests: bool,
    #[arg(long)]
    native_supervisor: Option<PathBuf>,
    // Compatible with the old launchd invocation; output is structured events.
    #[arg(long, default_value_t = 0)]
    print: u64,
}

const RUNTIME_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(1);
const TARGET_NOFILE_SOFT_LIMIT: libc::rlim_t = 8192;

#[derive(Debug)]
struct FileDescriptorLimit {
    soft_before: libc::rlim_t,
    soft_after: libc::rlim_t,
    hard: libc::rlim_t,
}

fn nofile_target_soft_limit(soft: libc::rlim_t, hard: libc::rlim_t) -> libc::rlim_t {
    soft.max(hard.min(TARGET_NOFILE_SOFT_LIMIT))
}

fn raise_nofile_soft_limit() -> io::Result<FileDescriptorLimit> {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: getrlimit writes to a valid, initialized rlimit; this runs before
    // Tokio starts worker threads and does not change another process's limits.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let soft_before = limit.rlim_cur;
    let soft_after = nofile_target_soft_limit(soft_before, limit.rlim_max);
    if soft_after > soft_before {
        // Keep the inherited hard limit, including RLIM_INFINITY. On macOS,
        // the finite 8192 target is below OPEN_MAX even when hard is unlimited.
        limit.rlim_cur = soft_after;
        // SAFETY: setrlimit reads a valid rlimit and only raises this process's
        // soft limit within the inherited hard ceiling.
        if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limit) } != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(FileDescriptorLimit {
        soft_before,
        soft_after,
        hard: limit.rlim_max,
    })
}

fn prepare_file_descriptor_limit() {
    match raise_nofile_soft_limit() {
        Ok(limit) => eprintln!(
            "smartlbd-rust ev=nofile_limit soft_before={} soft={} hard={} target={}",
            limit.soft_before, limit.soft_after, limit.hard, TARGET_NOFILE_SOFT_LIMIT
        ),
        Err(error) => eprintln!(
            "smartlbd-rust ev=nofile_limit_failed kind={:?} errno={} target={}",
            error.kind(),
            error.raw_os_error().unwrap_or(0),
            TARGET_NOFILE_SOFT_LIMIT
        ),
    }
}

fn build_runtime() -> io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
}

fn shutdown_runtime(runtime: tokio::runtime::Runtime) {
    // Started blocking filesystem/keychain operations cannot be aborted. Do not
    // let an unresponsive native call keep the daemon and usage lock alive.
    // They may finish during this grace period; process exit ends any remainder.
    runtime.shutdown_timeout(RUNTIME_SHUTDOWN_TIMEOUT);
}

fn main() {
    let _stderr_guard = smartlb::control::logfile::install_stderr_rotation_from_env();
    prepare_file_descriptor_limit();
    let result = build_runtime().and_then(|runtime| {
        let result = runtime.block_on(run());
        shutdown_runtime(runtime);
        result
    });
    if let Err(error) = result {
        eprintln!("smartlbd-rust: {error}");
        std::process::exit(1);
    }
}

async fn run() -> io::Result<()> {
    let arguments = std::env::args().map(|arg| {
        if ["-print", "-socks", "-http-proxy", "-status", "-strategy"].contains(&arg.as_str()) {
            format!("-{arg}")
        } else {
            arg
        }
    });
    let args = Args::parse_from(arguments);
    if !args.socks.ip().is_loopback()
        || !args.status.ip().is_loopback()
        || args.http_proxy.is_some_and(|a| !a.ip().is_loopback())
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "listeners must bind loopback",
        ));
    }
    if !["balanced", "bandwidth", "latency", "stability"].contains(&args.strategy.as_str()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid strategy",
        ));
    }
    if !args.probe_timeout.is_finite() || !(0.5..=15.0).contains(&args.probe_timeout) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "probe timeout must be 0.5..15 seconds",
        ));
    }
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .ok_or_else(|| io::Error::other("HOME unavailable"))?;
    let config_dir = args
        .config_dir
        .unwrap_or_else(|| home.join(".config/smartlb"));
    std::fs::create_dir_all(&config_dir)?;
    let mut config = NetworkConfig::new(config_dir.clone());
    config.strategy = args.strategy;
    config.probe_timeout = Duration::from_secs_f64(args.probe_timeout);
    config.allow_loopback_tests = args.allow_loopback_tests;
    if let Some(file) = args.interfaces_json {
        if !args.allow_loopback_tests {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "fixed interfaces require explicit test mode",
            ));
        }
        let interfaces: Vec<Interface> = serde_json::from_slice(&std::fs::read(file)?)?;
        config.fixed_interfaces = Some(interfaces);
    }
    let network = Network::new(config)?;
    let stats = Telemetry::new();
    let budgets = BudgetManager::load(config_dir.clone(), Some(stats.clone()));
    network.attach_telemetry(stats.clone());
    network.attach_budgets(budgets.clone());
    let call_shield = CallShield::new(config_dir.clone(), network.clone(), Some(stats.clone()));
    let downloads = DownloadManager::new(network.clone());
    downloads.attach_policies(call_shield.clone(), budgets.clone());
    let speedtest = SpeedtestManager::new(network.clone());
    let token = Arc::new(api::load_token(&config_dir)?);
    let cancel = CancellationToken::new();
    let socks_listener = tokio::net::TcpListener::bind(args.socks).await?;
    let socks_bound = socks_listener.local_addr()?;
    let http_listener = if args.no_http_proxy {
        None
    } else if let Some(explicit) = args.http_proxy {
        Some(tokio::net::TcpListener::bind(explicit).await?)
    } else if args.socks.port() == 0 || (args.allow_loopback_tests && args.socks.port() != 1080) {
        Some(tokio::net::TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0))).await?)
    } else {
        let default_http: SocketAddr = ([127, 0, 0, 1], 8080).into();
        match tokio::net::TcpListener::bind(default_http).await {
            Ok(listener) => Some(listener),
            Err(err) if err.kind() == io::ErrorKind::AddrInUse => {
                eprintln!(
                    "smartlbd-rust ev=http_proxy_bind_skipped addr={default_http} reason=addr_in_use"
                );
                None
            }
            Err(err) => return Err(err),
        }
    };
    let http_bound = match http_listener.as_ref() {
        Some(listener) => Some(listener.local_addr()?),
        None => None,
    };
    let state = ApiState {
        network: network.clone(),
        downloads: downloads.clone(),
        stats: stats.clone(),
        token,
        config_dir: config_dir.clone(),
        socks_addr: Some(socks_bound),
        http_proxy_addr: http_bound,
        call_shield: Some(call_shield.clone()),
        budgets: Some(budgets.clone()),
        speedtest: Some(speedtest.clone()),
        pairing: Default::default(),
    };
    let mut health_task = tokio::spawn(network.clone().run(cancel.child_token()));
    let call_shield_task = tokio::spawn(call_shield.clone().run(cancel.child_token()));
    let mut proxy_task = tokio::spawn(proxy::serve_socks_listener(
        socks_listener,
        ProxyConfig {
            bind: socks_bound,
            network: network.clone(),
            config_dir: config_dir.clone(),
            stats: stats.clone(),
            call_shield: Some(call_shield.clone()),
            budgets: Some(budgets.clone()),
        },
        cancel.child_token(),
    ));
    let mut http_proxy_task = http_listener.map(|listener| {
        let bind = listener
            .local_addr()
            .unwrap_or(SocketAddr::from(([127, 0, 0, 1], 8080)));
        tokio::spawn(proxy::serve_http_connect_listener(
            listener,
            ProxyConfig {
                bind,
                network: network.clone(),
                config_dir: config_dir.clone(),
                stats,
                call_shield: Some(call_shield),
                budgets: Some(budgets),
            },
            cancel.child_token(),
        ))
    });
    let mut api_task = tokio::spawn(api::serve(args.status, state, cancel.child_token()));
    const SUPERVISOR_HEALTHY_UPTIME: Duration = Duration::from_secs(30);
    const MAX_RAPID_SUPERVISOR_EXITS: u32 = 3;
    let supervisor_path = args.native_supervisor;
    let mut supervisor = None;
    let mut supervisor_started = None;
    let mut supervisor_backoff = Duration::from_secs(1);
    let mut supervisor_rapid_exits: u32 = 0;
    let mut supervisor_respawn_at: Option<tokio::time::Instant> = None;
    if let Some(path) = supervisor_path.as_deref() {
        supervisor = Some(spawn_native_supervisor(path, args.status, &config_dir)?);
        supervisor_started = Some(std::time::Instant::now());
    }
    eprintln!(
        "{} smartlbd-rust ev=start pid={} version={} socks={} http_proxy={} status={}",
        chrono::Local::now().to_rfc3339(),
        std::process::id(),
        env!("CARGO_PKG_VERSION"),
        socks_bound,
        http_bound.map_or_else(|| "off".to_string(), |a| a.to_string()),
        args.status
    );
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let outcome = loop {
        tokio::select! {
            result=&mut proxy_task => break task_result("SOCKS",result),
            result=async { match http_proxy_task.as_mut() { Some(t)=>t.await, None=>std::future::pending().await } } => break task_result("HTTP_PROXY",result),
            result=&mut api_task => break task_result("API",result),
            result=&mut health_task => break match result {Ok(())=>Err(io::Error::other("health engine stopped")),Err(e)=>Err(io::Error::other(e))},
            result=async { match supervisor.as_mut() { Some(child)=>child.wait().await, None=>std::future::pending().await } } => {
                supervisor = None;
                if supervisor_started.is_some_and(|t| t.elapsed() >= SUPERVISOR_HEALTHY_UPTIME) {
                    supervisor_rapid_exits = 0;
                    supervisor_backoff = Duration::from_secs(1);
                } else {
                    supervisor_rapid_exits += 1;
                    if supervisor_rapid_exits >= MAX_RAPID_SUPERVISOR_EXITS {
                        break Err(io::Error::other(format!(
                            "native supervisor stopped repeatedly ({supervisor_rapid_exits} rapid exits): {result:?}"
                        )));
                    }
                }
                eprintln!(
                    "{} smartlbd-rust ev=native_supervisor_exited status={:?} rapid_exits={} respawn_in_secs={}",
                    chrono::Local::now().to_rfc3339(),
                    result,
                    supervisor_rapid_exits,
                    supervisor_backoff.as_secs()
                );
                supervisor_respawn_at = Some(tokio::time::Instant::now() + supervisor_backoff);
                supervisor_backoff = (supervisor_backoff * 2).min(Duration::from_secs(15));
            }
            _=async { match supervisor_respawn_at { Some(deadline)=>tokio::time::sleep_until(deadline).await, None=>std::future::pending().await } } => {
                supervisor_respawn_at = None;
                if let Some(path) = supervisor_path.as_deref() {
                    match spawn_native_supervisor(path, args.status, &config_dir) {
                        Ok(child) => {
                            supervisor = Some(child);
                            supervisor_started = Some(std::time::Instant::now());
                            eprintln!(
                                "{} smartlbd-rust ev=native_supervisor_respawned",
                                chrono::Local::now().to_rfc3339()
                            );
                        }
                        Err(err) => {
                            supervisor_rapid_exits += 1;
                            if supervisor_rapid_exits >= MAX_RAPID_SUPERVISOR_EXITS {
                                break Err(io::Error::other(format!(
                                    "native supervisor respawn failed repeatedly: {err}"
                                )));
                            }
                            eprintln!(
                                "{} smartlbd-rust ev=native_supervisor_spawn_failed error={err} retry_in_secs={}",
                                chrono::Local::now().to_rfc3339(),
                                supervisor_backoff.as_secs()
                            );
                            supervisor_respawn_at = Some(tokio::time::Instant::now() + supervisor_backoff);
                            supervisor_backoff = (supervisor_backoff * 2).min(Duration::from_secs(15));
                        }
                    }
                }
            }
            _=tokio::signal::ctrl_c()=>break Ok(()),
            _=term.recv()=>break Ok(()),
        }
    };
    downloads.close_and_cancel_all();
    speedtest.cancel();
    cancel.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if downloads.list().iter().all(|job| {
                ["completed", "cancelled", "failed", "paused"].contains(&job.state.as_str())
            }) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await;
    if let Some(mut child) = supervisor {
        stop_supervisor(&mut child).await;
    }
    let persist = tokio::task::spawn_blocking(move || network.persist());
    match tokio::time::timeout(Duration::from_secs(2), persist).await {
        Ok(Ok(Ok(()))) => {}
        Ok(Ok(Err(error))) => eprintln!(
            "smartlbd-rust ev=shutdown_usage_persist_failed kind={:?}",
            error.kind()
        ),
        Ok(Err(_)) => eprintln!("smartlbd-rust ev=shutdown_usage_persist_task_failed"),
        Err(_) => eprintln!("smartlbd-rust ev=shutdown_usage_persist_timeout timeout_seconds=2"),
    }
    // Bound task shutdown. An admitted half-closed flow must not stall exit forever.
    tokio::time::sleep(Duration::from_millis(100)).await;
    proxy_task.abort();
    if let Some(task) = http_proxy_task {
        task.abort();
    }
    api_task.abort();
    health_task.abort();
    call_shield_task.abort();
    eprintln!(
        "{} smartlbd-rust ev=stop",
        chrono::Local::now().to_rfc3339()
    );
    outcome
}

fn spawn_native_supervisor(
    path: &std::path::Path,
    status: SocketAddr,
    config_dir: &std::path::Path,
) -> io::Result<tokio::process::Child> {
    tokio::process::Command::new(path)
        .args([
            "--status",
            &format!("http://{status}/status"),
            "--config-dir",
            config_dir
                .to_str()
                .ok_or_else(|| io::Error::other("invalid config path"))?,
            "--parent-pid",
            &std::process::id().to_string(),
            "--apply",
        ])
        .kill_on_drop(true)
        .spawn()
}

async fn stop_supervisor(child: &mut tokio::process::Child) {
    let Some(pid) = child.id() else {
        return;
    };
    // SAFETY: this PID belongs to our unreaped child, never to API input.
    // SIGTERM allows the native helper to release its own route/rank lease.
    unsafe {
        libc::kill(pid as i32, libc::SIGTERM);
    }
    if matches!(
        tokio::time::timeout(Duration::from_secs(4), child.wait()).await,
        Ok(Ok(_))
    ) {
        return;
    }
    // A hung helper must not outlive its owning engine. Force-stop only after
    // the cleanup grace period; expiring ranks and the owned-route journal
    // retain the native recovery boundary if graceful cleanup was impossible.
    eprintln!("smartlbd-rust ev=native_supervisor_force_stop");
    let _ = child.start_kill();
    if !matches!(
        tokio::time::timeout(Duration::from_secs(1), child.wait()).await,
        Ok(Ok(_))
    ) {
        eprintln!("smartlbd-rust ev=native_supervisor_reap_timeout");
    }
}

fn task_result(
    name: &str,
    result: Result<io::Result<()>, tokio::task::JoinError>,
) -> io::Result<()> {
    match result {
        Ok(Err(e)) => Err(e),
        Err(e) => Err(io::Error::other(e)),
        Ok(Ok(())) => Err(io::Error::other(format!("{name} listener stopped"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::Read,
        process::{Command, Stdio},
        time::Instant,
    };

    #[test]
    fn nofile_target_respects_hard_ceiling_and_preserves_higher_soft_limits() {
        assert_eq!(nofile_target_soft_limit(64, 128), 128);
        assert_eq!(nofile_target_soft_limit(256, libc::RLIM_INFINITY), 8192);
        assert_eq!(nofile_target_soft_limit(16384, 32768), 16384);
        assert_eq!(nofile_target_soft_limit(16384, libc::RLIM_INFINITY), 16384);
    }

    #[test]
    fn nofile_limit_raises_to_inherited_hard_ceiling_in_real_process() {
        const CHILD: &str = "SMARTLB_TEST_NOFILE_LIMIT_CHILD";
        if std::env::var_os(CHILD).is_some() {
            let inherited = libc::rlimit {
                rlim_cur: 64,
                rlim_max: 128,
            };
            // SAFETY: this exact test runs alone in a disposable subprocess.
            // Lowering its hard limit cannot affect the parent test process.
            assert_eq!(
                unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &inherited) },
                0,
                "cannot establish child limit: {}",
                io::Error::last_os_error()
            );
            let changed = raise_nofile_soft_limit().unwrap();
            assert_eq!(changed.soft_before, 64);
            assert_eq!(changed.soft_after, 128);
            assert_eq!(changed.hard, 128);
            let mut actual = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            // SAFETY: actual is a valid writable rlimit in this child process.
            assert_eq!(
                unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut actual) },
                0
            );
            assert_eq!(actual.rlim_cur, 128);
            assert_eq!(actual.rlim_max, 128);
            println!("nofile-soft-raised-hard-preserved");
            return;
        }
        let output = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "tests::nofile_limit_raises_to_inherited_hard_ceiling_in_real_process",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(CHILD, "1")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success(),
            "child nofile adjustment failed: {stdout}\n{stderr}"
        );
        assert!(stdout.contains("nofile-soft-raised-hard-preserved"));
    }

    #[test]
    fn runtime_shutdown_bounds_inflight_blocking_work_in_real_process() {
        const CHILD: &str = "SMARTLB_TEST_RUNTIME_TEARDOWN_CHILD";
        if std::env::var_os(CHILD).is_some() {
            let runtime = build_runtime().unwrap();
            let (started, ready) = std::sync::mpsc::channel();
            runtime.spawn_blocking(move || {
                started.send(()).unwrap();
                std::thread::sleep(Duration::from_secs(30));
            });
            ready.recv_timeout(Duration::from_secs(1)).unwrap();
            println!("blocking-work-started");
            shutdown_runtime(runtime);
            println!("bounded-runtime-stopped");
            return;
        }
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "tests::runtime_shutdown_bounds_inflight_blocking_work_in_real_process",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let start = Instant::now();
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if start.elapsed() >= Duration::from_secs(3) {
                let _ = child.kill();
                let _ = child.wait();
                panic!(
                    "runtime waited for the 30-second blocking task instead of bounded teardown"
                );
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        let mut output = String::new();
        child
            .stdout
            .take()
            .unwrap()
            .read_to_string(&mut output)
            .unwrap();
        assert!(status.success(), "child teardown failed: {output}");
        assert!(
            output.contains("blocking-work-started") && output.contains("bounded-runtime-stopped"),
            "missing actual runtime progress: {output}"
        );
        assert!(start.elapsed() >= RUNTIME_SHUTDOWN_TIMEOUT);
        assert!(start.elapsed() < Duration::from_secs(3));
    }
}
