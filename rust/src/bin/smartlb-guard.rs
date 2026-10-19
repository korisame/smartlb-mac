use std::{process::ExitCode, time::Duration};
fn main() -> ExitCode {
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .thread_name("SmartLB Guard")
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("SmartLB guard runtime: {error}");
            return ExitCode::FAILURE;
        }
    };
    let code = runtime.block_on(run());
    // TLS certificate preparation is read-only blocking OS work. A stuck
    // Keychain call must not keep a stopped launchd guard alive indefinitely.
    runtime.shutdown_timeout(Duration::from_secs(1));
    ExitCode::from(code)
}
async fn run() -> u8 {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args
        .iter()
        .any(|arg| matches!(arg.as_str(), "-h" | "--help" | "-help"))
    {
        println!("smartlb-guard [-every 1s] [-health 2] [-log PATH] [-logmax 4]");
        return 0;
    }
    let config = match smartlb::control::guard::parse_args(&args) {
        Ok(config) => config,
        Err(error) => {
            eprintln!("{error}");
            return 1;
        }
    };
    let cancel = tokio_util::sync::CancellationToken::new();
    let stop = cancel.clone();
    // Install both launchd TERM and interactive INT handlers before guard
    // startup publishes its singleton/log readiness, avoiding a signal race.
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut terminate = match signal(SignalKind::terminate()) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("SIGTERM handler: {e}");
                return 1;
            }
        };
        let mut interrupt = match signal(SignalKind::interrupt()) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("SIGINT handler: {e}");
                return 1;
            }
        };
        tokio::spawn(async move {
            tokio::select! { _ = terminate.recv() => {}, _ = interrupt.recv() => {} }
            stop.cancel();
        });
    }
    #[cfg(not(unix))]
    tokio::spawn(async move {
        let _ = tokio::signal::ctrl_c().await;
        stop.cancel();
    });
    match smartlb::control::guard::run(config, cancel).await {
        Ok(()) => 0,
        Err(error) => {
            eprintln!("{error}");
            1
        }
    }
}
