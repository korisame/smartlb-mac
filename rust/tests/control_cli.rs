//! Actual executable contracts; fixtures never invoke proxy or route mutation.
use std::time::{Duration, Instant};
use std::{
    path::Path,
    process::{Command, Output},
};
fn run(binary: &str, args: &[&str], home: &Path, state: &Path) -> Output {
    Command::new(binary)
        .args(args)
        .env("HOME", home)
        .env("SMARTLB_STATE_DIR", state)
        .output()
        .unwrap()
}
#[test]
fn guard_and_control_help_exit_zero_without_creating_state_or_logs() {
    let home = tempfile::tempdir().unwrap();
    let state = home.path().join("absent-state");
    for (binary, label) in [
        (env!("CARGO_BIN_EXE_smartlb-guard"), "smartlb-guard"),
        (env!("CARGO_BIN_EXE_smartlbctl"), "smartlbctl"),
    ] {
        for flag in ["-h", "--help"] {
            let output = run(binary, &[flag], home.path(), &state);
            assert!(
                output.status.success(),
                "{label} {flag}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(String::from_utf8_lossy(&output.stdout).contains(label));
            assert!(!state.exists());
            assert!(!home.path().join("Library/Logs").exists());
        }
    }
}
#[test]
fn executable_proxy_state_is_read_only_and_preference_is_persistent_in_fixture_only() {
    let home = tempfile::tempdir().unwrap();
    let state = home.path().join("isolated-state");
    let ctl = env!("CARGO_BIN_EXE_smartlbctl");
    let snapshot = run(ctl, &["proxy-state"], home.path(), &state);
    assert!(snapshot.status.success());
    let initial: serde_json::Value = serde_json::from_slice(&snapshot.stdout).unwrap();
    assert_eq!(initial["generation"], 1);
    assert_eq!(initial["proxy"], "off");
    assert_eq!(initial["consistent"], true);
    assert!(!state.exists());
    let changed = run(ctl, &["proxy-pref", "off"], home.path(), &state);
    assert!(changed.status.success());
    let snapshot = run(ctl, &["proxy-state"], home.path(), &state);
    let persisted: serde_json::Value = serde_json::from_slice(&snapshot.stdout).unwrap();
    assert_eq!(persisted["preference"], "off");
    assert_eq!(persisted["generation"], 1);
    assert_eq!(persisted["consistent"], true);
    let before = std::fs::read(state.join("proxy-state.json")).unwrap();
    assert_eq!(
        run(ctl, &["proxy-pref", "unknown"], home.path(), &state)
            .status
            .code(),
        Some(1)
    );
    assert_eq!(
        std::fs::read(state.join("proxy-state.json")).unwrap(),
        before
    );
    assert_eq!(
        run(
            ctl,
            &["sysproxy-on", "--mode", "auto", "--force"],
            home.path(),
            &state
        )
        .status
        .code(),
        Some(1)
    );
    assert_eq!(
        std::fs::read(state.join("proxy-state.json")).unwrap(),
        before
    );
}
#[test]
fn guard_sigterm_exits_cleanly_and_releases_singleton_before_any_tick() {
    let home = tempfile::tempdir().unwrap();
    let state = home.path().join("isolated-state");
    let log = home.path().join("isolated-guard.log");
    let ctl = env!("CARGO_BIN_EXE_smartlbctl");
    assert!(
        run(ctl, &["proxy-pref", "off"], home.path(), &state)
            .status
            .success()
    );
    let before = std::fs::read(state.join("proxy-state.json")).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_smartlb-guard"))
        .args(["-every", "60s", "-log", log.to_str().unwrap()])
        .env("HOME", home.path())
        .env("SMARTLB_STATE_DIR", &state)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut ready = false;
    while Instant::now() < deadline {
        if std::fs::read_to_string(&log).is_ok_and(|s| s.contains(" ev=start ")) {
            ready = true;
            break;
        }
        if child.try_wait().unwrap().is_some() {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let held = smartlb::control::proxyctl::acquire_singleton(&state, "guard")
        .err()
        .is_some_and(|e| e.kind == smartlb::control::proxyctl::ErrorKind::AlreadyRunning);
    // SAFETY: this PID belongs to the child created by this test and is still
    // owned here. SIGTERM exercises the installed graceful launchd handler.
    let signalled = if child.try_wait().unwrap().is_none() {
        // The unreaped child reserves its PID even if it exits between this
        // nonblocking check and kill, so no unrelated process can receive TERM.
        (unsafe { libc::kill(child.id() as i32, libc::SIGTERM) }) == 0
    } else {
        false
    };
    let deadline = Instant::now() + Duration::from_secs(4);
    let mut exit = None;
    while Instant::now() < deadline {
        if let Some(status) = child.try_wait().unwrap() {
            exit = Some(status);
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    if exit.is_none() {
        let _ = child.kill();
        let _ = child.wait();
    }
    assert!(
        ready && held && signalled,
        "guard did not reach owned startup readiness"
    );
    assert!(
        exit.is_some_and(|s| s.success()),
        "guard TERM did not exit zero: {exit:?}"
    );
    assert!(smartlb::control::proxyctl::acquire_singleton(&state, "guard").is_ok());
    assert_eq!(
        std::fs::read(state.join("proxy-state.json")).unwrap(),
        before
    );
    assert!(!home.path().join("Library/Logs").exists());
    let content = std::fs::read_to_string(log).unwrap();
    assert!(
        !content.contains(" ev=verdict "),
        "a network safety tick ran inside the isolated signal fixture"
    );
}
