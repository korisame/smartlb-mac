use clap::Parser;
use smartlb::{
    api::{self, ApiState},
    download::DownloadManager,
    model::{Interface, NetworkConfig},
    network::Network,
    proxy::{self, ProxyConfig},
    telemetry::Telemetry,
};
use std::{io, net::SocketAddr, path::PathBuf, sync::Arc, time::Duration};
use tokio_util::sync::CancellationToken;

#[derive(Parser, Debug)]
#[command(version, about = "SmartLB native multi-connection network engine")]
struct Args {
    #[arg(long, default_value = "127.0.0.1:1080")]
    socks: SocketAddr,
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
        if ["-print", "-socks", "-status", "-strategy"].contains(&arg.as_str()) {
            format!("-{arg}")
        } else {
            arg
        }
    });
    let args = Args::parse_from(arguments);
    if !args.socks.ip().is_loopback() || !args.status.ip().is_loopback() {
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
    let downloads = DownloadManager::new(network.clone());
    let stats = Telemetry::new();
    let token = Arc::new(api::load_token(&config_dir)?);
    let state = ApiState {
        network: network.clone(),
        downloads: downloads.clone(),
        stats: stats.clone(),
        token,
        config_dir: config_dir.clone(),
    };
    let cancel = CancellationToken::new();
    let mut health_task = tokio::spawn(network.clone().run(cancel.child_token()));
    let mut proxy_task = tokio::spawn(proxy::serve(
        ProxyConfig {
            bind: args.socks,
            network: network.clone(),
            config_dir: config_dir.clone(),
            stats,
        },
        cancel.child_token(),
    ));
    let mut api_task = tokio::spawn(api::serve(args.status, state, cancel.child_token()));
    let mut supervisor = None;
    if let Some(path) = args.native_supervisor {
        let child = tokio::process::Command::new(path)
            .args([
                "--status",
                &format!("http://{}/status", args.status),
                "--config-dir",
                config_dir
                    .to_str()
                    .ok_or_else(|| io::Error::other("invalid config path"))?,
                "--parent-pid",
                &std::process::id().to_string(),
                "--apply",
            ])
            .kill_on_drop(true)
            .spawn()?;
        supervisor = Some(child);
    }
    eprintln!(
        "{} smartlbd-rust ev=start pid={} version={} socks={} status={}",
        chrono::Local::now().to_rfc3339(),
        std::process::id(),
        env!("CARGO_PKG_VERSION"),
        args.socks,
        args.status
    );
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let outcome = tokio::select! {
        result=&mut proxy_task => task_result("SOCKS",result),
        result=&mut api_task => task_result("API",result),
        result=&mut health_task => match result {Ok(())=>Err(io::Error::other("health engine stopped")),Err(e)=>Err(io::Error::other(e))},
        result=async { match supervisor.as_mut() { Some(child)=>child.wait().await, None=>std::future::pending().await } } => Err(io::Error::other(format!("native supervisor stopped: {result:?}"))),
        _=tokio::signal::ctrl_c()=>Ok(()),
        _=term.recv()=>Ok(()),
    };
    downloads.close_and_cancel_all();
    cancel.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if downloads
                .list()
                .iter()
                .all(|job| ["completed", "cancelled", "failed"].contains(&job.state.as_str()))
            {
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
    api_task.abort();
    health_task.abort();
    eprintln!(
        "{} smartlbd-rust ev=stop",
        chrono::Local::now().to_rfc3339()
    );
    outcome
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
