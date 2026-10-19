//! Real executable lifecycle checks; isolated state and loopback listeners only.
use std::{
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

struct Process(Child);
impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

#[tokio::test]
async fn real_daemon_terminates_and_releases_state_lock() {
    let dir = tempfile::tempdir().unwrap();
    let fixtures = dir.path().join("interfaces.json");
    std::fs::write(&fixtures, "[]").unwrap();
    let api_port = port();
    let mut command = Command::new(env!("CARGO_BIN_EXE_smartlbd-rust"));
    command
        .args([
            "--socks",
            &format!("127.0.0.1:{}", port()),
            "--status",
            &format!("127.0.0.1:{api_port}"),
            "--config-dir",
        ])
        .arg(dir.path())
        .arg("--interfaces-json")
        .arg(&fixtures)
        .arg("--allow-loopback-tests")
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut process = Process(command.spawn().unwrap());
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(1))
        .build()
        .unwrap();
    let started = Instant::now();
    loop {
        assert!(process.0.try_wait().unwrap().is_none());
        if let Ok(reply) = client
            .get(format!("http://127.0.0.1:{api_port}/healthz"))
            .send()
            .await
        {
            assert_eq!(
                reply.json::<serde_json::Value>().await.unwrap()["engine"],
                "rust"
            );
            break;
        }
        assert!(started.elapsed() < Duration::from_secs(8));
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    unsafe {
        libc::kill(process.0.id() as i32, libc::SIGTERM);
    }
    let deadline = Instant::now();
    loop {
        if let Some(status) = process.0.try_wait().unwrap() {
            assert!(status.success());
            break;
        }
        assert!(deadline.elapsed() < Duration::from_secs(8));
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    // The state lock was released by actual process exit, not a test stub.
    let network =
        smartlb::network::Network::new(smartlb::model::NetworkConfig::new(dir.path().into()))
            .unwrap();
    assert!(dir.path().join("usage.json").exists());
    drop(network);
}

#[test]
fn failed_native_supervisor_causes_bounded_daemon_exit() {
    let dir = tempfile::tempdir().unwrap();
    let fixtures = dir.path().join("interfaces.json");
    std::fs::write(&fixtures, "[]").unwrap();
    let mut process = Process(
        Command::new(env!("CARGO_BIN_EXE_smartlbd-rust"))
            .args([
                "--socks",
                &format!("127.0.0.1:{}", port()),
                "--status",
                &format!("127.0.0.1:{}", port()),
                "--config-dir",
            ])
            .arg(dir.path())
            .arg("--interfaces-json")
            .arg(fixtures)
            .arg("--allow-loopback-tests")
            .args(["--native-supervisor", "/usr/bin/false"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let deadline = Instant::now();
    loop {
        if let Some(status) = process.0.try_wait().unwrap() {
            assert!(!status.success());
            break;
        }
        assert!(deadline.elapsed() < Duration::from_secs(8));
        std::thread::sleep(Duration::from_millis(25));
    }
}

#[cfg(unix)]
#[test]
fn daemon_reaps_owned_supervisor_which_ignores_graceful_termination() {
    use std::os::unix::fs::PermissionsExt;
    // Complete normal macOS first-launch validation before measuring helper
    // startup/shutdown. That OS work precedes the daemon's first instruction
    // and is independent of the owned-child termination contract below.
    assert!(
        Command::new(env!("CARGO_BIN_EXE_smartlbd-rust"))
            .arg("--version")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .unwrap()
            .success()
    );
    let dir = tempfile::tempdir().unwrap();
    let fixtures = dir.path().join("interfaces.json");
    std::fs::write(&fixtures, "[]").unwrap();
    // A shell fixture gives the owned exec'd child an inherited SIG_IGN
    // disposition. It never loads native network helpers or changes the host.
    let helper = dir.path().join("unresponsive-supervisor");
    std::fs::write(&helper, "#!/bin/sh\ntrap '' TERM\nprintf '%s\\n' \"$$\" > \"$SMARTLB_TEST_SUPERVISOR_PIDFILE\"\nexec /bin/sleep 30\n").unwrap();
    std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o700)).unwrap();
    let pid_file = dir.path().join("helper.pid");
    let mut process = Process(
        Command::new(env!("CARGO_BIN_EXE_smartlbd-rust"))
            .args([
                "--socks",
                &format!("127.0.0.1:{}", port()),
                "--status",
                &format!("127.0.0.1:{}", port()),
                "--config-dir",
            ])
            .arg(dir.path())
            .arg("--interfaces-json")
            .arg(fixtures)
            .arg("--allow-loopback-tests")
            .arg("--native-supervisor")
            .arg(helper)
            .env("SMARTLB_TEST_SUPERVISOR_PIDFILE", &pid_file)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let start = Instant::now();
    let helper_pid: i32 = loop {
        assert!(process.0.try_wait().unwrap().is_none());
        if let Ok(text) = std::fs::read_to_string(&pid_file)
            && let Ok(pid) = text.trim().parse()
        {
            break pid;
        }
        assert!(
            start.elapsed() < Duration::from_secs(3),
            "helper did not start"
        );
        std::thread::sleep(Duration::from_millis(10));
    };
    let stopped = Instant::now();
    // SAFETY: the PID belongs to the test's unreaped daemon process.
    unsafe {
        libc::kill(process.0.id() as i32, libc::SIGTERM);
    }
    loop {
        if let Some(status) = process.0.try_wait().unwrap() {
            assert!(status.success());
            break;
        }
        if stopped.elapsed() >= Duration::from_secs(8) {
            // SAFETY: this PID came from our isolated child fixture, which is
            // deliberately still alive if bounded cleanup regressed.
            unsafe {
                libc::kill(helper_pid, libc::SIGKILL);
            }
            panic!("daemon shutdown did not bound its native helper wait");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        stopped.elapsed() >= Duration::from_secs(4),
        "helper did not exercise the full graceful-termination deadline"
    );
    // A successful owned wait reaps the helper before the daemon exits.
    assert_eq!(unsafe { libc::kill(helper_pid, 0) }, -1);
    assert_eq!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::ESRCH)
    );
}
