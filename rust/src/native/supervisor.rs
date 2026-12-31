//! Engine evidence is the sole admission authority. Resolver maintenance is
//! isolated from one-second lease refreshes and may never overlap itself.
use super::{
    netcfg::{self, RouteGuard, RouteGuardStatus, RoutePath},
    util,
};
use crate::model::HEALTH_PROOF_FRESHNESS;
use serde::{Deserialize, Serialize};
use std::{
    io,
    path::PathBuf,
    time::{Duration, Instant},
};
use tokio_util::sync::CancellationToken;

#[derive(Clone, Debug, Deserialize, Default)]
#[serde(default)]
pub struct Link {
    pub name: String,
    pub epoch: u64,
    pub score: f64,
    pub ipv4: String,
    #[serde(default = "missing_proof_age")]
    pub ipv4_proof_age_ms: i64,
    pub ipv4_health: String,
    pub ipv4_probe_error: String,
    pub automatic_eligible: bool,
    pub cellular: bool,
    pub quarantined: bool,
}
fn missing_proof_age() -> i64 {
    -1
}
#[derive(Clone, Debug, Deserialize, Default)]
#[serde(default)]
pub struct Snapshot {
    pub engine: String,
    pub pid: u32,
    pub ifaces: Vec<Link>,
}
fn has_routable_ipv4(ip: &str) -> bool {
    ip.parse::<std::net::Ipv4Addr>()
        .is_ok_and(|v4| !v4.is_unspecified() && !v4.is_link_local())
}
pub fn route_paths(snapshot: &Snapshot) -> Vec<RoutePath> {
    route_paths_at(snapshot, Instant::now())
}
fn route_paths_at(snapshot: &Snapshot, requested: Instant) -> Vec<RoutePath> {
    snapshot
        .ifaces
        .iter()
        .map(|l| {
            let routable_ipv4 = has_routable_ipv4(&l.ipv4);
            RoutePath {
                device: l.name.clone(),
                epoch: l.epoch,
                score: l.score,
                tether: l.cellular,
                verified: routable_ipv4
                    && l.ipv4_health == "active"
                    && (0..=15000).contains(&l.ipv4_proof_age_ms)
                    && !l.quarantined,
                // Only the engine can readmit IPv4 after three fresh rounds.
                // Do not turn early readmission into a stable primary verdict.
                recovery_until: (routable_ipv4
                    && l.epoch != 0
                    && l.ipv4_health == "recovering"
                    && l.automatic_eligible
                    && (0..=5000).contains(&l.ipv4_proof_age_ms)
                    && l.ipv4_probe_error.is_empty()
                    && !l.quarantined)
                    .then(|| requested + Duration::from_millis(5000 - l.ipv4_proof_age_ms as u64)),
                provisional_fallback: routable_ipv4
                    && l.ipv4_health == "active"
                    && (0..=10000).contains(&l.ipv4_proof_age_ms)
                    && !l.quarantined,
                // One failed authenticated round is a provisional warning,
                // not quarantine. A verified alternative may be preferred for
                // new native traffic while this path is independently checked.
                provisional_failure: routable_ipv4
                    && l.ipv4_health == "suspect"
                    && !l.ipv4_probe_error.is_empty(),
                unusable: routable_ipv4
                    && (l.quarantined
                        || ["quarantined", "down", "unavailable", "stale"]
                            .contains(&l.ipv4_health.as_str())
                        || l.ipv4_proof_age_ms > HEALTH_PROOF_FRESHNESS.as_millis() as i64),
            }
        })
        .collect()
}
#[derive(Serialize)]
struct Published {
    #[serde(flatten)]
    status: RouteGuardStatus,
    observed_unix: u64,
}
fn publish_throttled(
    dir: &std::path::Path,
    status: RouteGuardStatus,
    last: &mut Option<(String, Instant)>,
) {
    let key = serde_json::to_string(&status).unwrap_or_default();
    let should_write = match last {
        Some((prev, at)) => *prev != key || at.elapsed() >= Duration::from_secs(3),
        None => true,
    };
    if !should_write {
        return;
    }
    if let Ok(data) = serde_json::to_vec(&Published {
        status,
        observed_unix: util::unix_seconds(),
    }) && util::atomic_write_no_sync(&dir.join("native-route-status.json"), &data).is_ok()
    {
        *last = Some((key, Instant::now()));
    }
}
async fn fetch_snapshot(client: &reqwest::Client, endpoint: &str) -> io::Result<Snapshot> {
    let mut response = client
        .get(endpoint)
        .send()
        .await
        .map_err(io::Error::other)?;
    if response.status() != reqwest::StatusCode::OK {
        return Err(io::Error::other(format!(
            "Rust API HTTP {}",
            response.status()
        )));
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(io::Error::other)? {
        if chunk.len() > 4 * 1024 * 1024 - bytes.len() {
            return Err(io::Error::other("Rust status too large"));
        }
        bytes.extend_from_slice(&chunk);
    }
    serde_json::from_slice::<Snapshot>(&bytes).map_err(io::Error::other)
}
fn admitted(snapshot: &Snapshot, parent: u32) -> bool {
    snapshot.engine == "rust" && (parent == 0 || snapshot.pid == parent)
}
pub async fn run(endpoint: &str, dir: PathBuf, parent: u32, apply: bool) -> io::Result<()> {
    let stop = CancellationToken::new();
    let signals = stop.clone();
    tokio::spawn(async move {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("SIGTERM handler");
        tokio::select! {_=term.recv()=>{},_=tokio::signal::ctrl_c()=>{}}
        signals.cancel();
    });
    run_with_stop(endpoint, dir, parent, apply, stop).await
}
pub async fn run_with_stop(
    endpoint: &str,
    dir: PathBuf,
    parent: u32,
    apply: bool,
    stop: CancellationToken,
) -> io::Result<()> {
    let _singleton = util::FileLock::singleton(&dir, "native-route-supervisor")?;
    let url = url::Url::parse(endpoint).map_err(io::Error::other)?;
    let local_http = url.scheme() == "http"
        && match url.host() {
            Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
            Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
            _ => false,
        };
    let mut builder = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_millis(1500));
    // An explicitly numeric loopback HTTP API never uses TLS. Avoid loading
    // Keychain roots there; HTTPS endpoints retain normal certificate checks.
    if local_http {
        builder = builder.tls_built_in_root_certs(false);
    }
    let client = crate::platform::build_http_client(builder).await?;
    let mut guard = if apply {
        Some(RouteGuard::new(dir.join("route-bypass.json"))?)
    } else {
        None
    };
    let mut ticker = tokio::time::interval_at(
        tokio::time::Instant::now() + Duration::from_secs(1),
        Duration::from_secs(1),
    );
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut maintenance: Option<tokio::task::JoinHandle<()>> = None;
    let mut next_maintenance = tokio::time::Instant::now();
    let mut status_failures: u8 = 0;
    let mut last_published: Option<(String, Instant)> = None;
    loop {
        tokio::select! {_=stop.cancelled()=>break,_=ticker.tick()=>{}}
        // SAFETY: signal zero only checks process existence/permission and
        // never delivers a signal or accesses memory through pointers.
        if parent > 0 && unsafe { libc::kill(parent as i32, 0) } != 0 {
            break;
        }
        let requested = Instant::now();
        let snapshot = tokio::select! {_=stop.cancelled()=>break,result=fetch_snapshot(&client,endpoint)=>result};
        let snapshot = match snapshot {
            Ok(s) if admitted(&s, parent) => {
                status_failures = 0;
                s
            }
            _ => {
                status_failures = status_failures.saturating_add(1);
                if status_failures >= 3 {
                    if let Some(g) = guard.as_mut() {
                        let _ = g.close().await;
                    }
                    publish_throttled(
                        &dir,
                        RouteGuardStatus {
                            enabled: apply,
                            reason: "engine_unavailable".into(),
                            ..Default::default()
                        },
                        &mut last_published,
                    );
                }
                continue;
            }
        };
        let Some(g) = guard.as_mut() else {
            publish_throttled(
                &dir,
                RouteGuardStatus {
                    reason: "read_only".into(),
                    ..Default::default()
                },
                &mut last_published,
            );
            continue;
        };
        if maintenance.as_ref().is_some_and(|h| h.is_finished())
            && let Some(handle) = maintenance.take()
        {
            let _ = handle.await;
        }
        if maintenance.is_none() && tokio::time::Instant::now() >= next_maintenance {
            next_maintenance = tokio::time::Instant::now() + Duration::from_secs(30);
            maintenance = Some(tokio::spawn(async {
                let _ = netcfg::ensure_tether_resolvers().await;
            }));
        }
        let native = netcfg::default_route_iface_with_timeout(Duration::from_secs(1)).await;
        if let Err(e) = g.step(&route_paths_at(&snapshot, requested), &native).await {
            eprintln!("native route: {e}");
        }
        publish_throttled(&dir, g.status(), &mut last_published);
    }
    if let Some(handle) = maintenance {
        handle.abort();
        let _ = handle.await;
    }
    if let Some(g) = guard.as_mut() {
        g.close().await?;
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn recovery_needs_explicit_fresh_admission_in_the_current_ipv4_epoch() {
        let candidate = serde_json::json!({
            "ipv4": "192.0.2.2", "epoch": 3, "ipv4_health": "recovering",
            "ipv4_proof_age_ms": 5000, "automatic_eligible": true
        });
        let path = |value| {
            route_paths(&Snapshot {
                ifaces: vec![serde_json::from_value(value).unwrap()],
                ..Default::default()
            })
            .pop()
            .unwrap()
        };
        let recovery = path(candidate.clone());
        assert!(recovery.recovery_until.is_some());
        assert!(!recovery.verified && !recovery.provisional_fallback);
        for field in [
            "epoch",
            "automatic_eligible",
            "ipv4_proof_age_ms",
            "ipv4_health",
            "ipv4",
        ] {
            let mut missing = candidate.clone();
            missing.as_object_mut().unwrap().remove(field);
            assert!(path(missing).recovery_until.is_none(), "missing {field}");
        }
        for (field, invalid) in [
            ("ipv4", "169.254.1.1".into()),
            ("ipv4_proof_age_ms", (-1).into()),
            ("ipv4_proof_age_ms", 5001.into()),
            ("automatic_eligible", false.into()),
            ("quarantined", true.into()),
            ("ipv4_probe_error", "timeout".into()),
            ("ipv4_health", "suspect".into()),
            ("ipv4_health", "probing".into()),
        ] {
            let mut value = candidate.clone();
            value[field] = invalid;
            assert!(path(value).recovery_until.is_none(), "{field}");
        }
    }

    #[test]
    fn ipv4_evidence_is_fresh_and_cap_aware() {
        let s = Snapshot {
            ifaces: vec![
                Link {
                    name: "wifi".into(),
                    ipv4: "192.0.2.1".into(),
                    ipv4_health: "active".into(),
                    ipv4_proof_age_ms: 1000,
                    ..Default::default()
                },
                Link {
                    name: "stale".into(),
                    ipv4: "192.0.2.2".into(),
                    ipv4_health: "active".into(),
                    ipv4_proof_age_ms: 21000,
                    ..Default::default()
                },
                Link {
                    name: "probing".into(),
                    ipv4: "192.0.2.3".into(),
                    ipv4_health: "probing".into(),
                    ipv4_proof_age_ms: -1,
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        let paths = route_paths(&s);
        assert!(paths[0].verified && !paths[0].unusable);
        assert!(!paths[1].verified && !paths[1].unusable);
        assert!(!paths[2].verified && !paths[2].unusable);
    }
    #[test]
    fn native_failure_waits_until_core_proof_freshness_expires() {
        assert_eq!(HEALTH_PROOF_FRESHNESS, Duration::from_secs(25));
        for phase in ["active", "suspect"] {
            for age in [15000, 15001, 20000, 24999, 25000, 25001] {
                let path = route_paths(&Snapshot {
                    ifaces: vec![Link {
                        name: "wifi".into(),
                        ipv4: "192.0.2.1".into(),
                        ipv4_health: phase.into(),
                        ipv4_proof_age_ms: age,
                        ..Default::default()
                    }],
                    ..Default::default()
                })
                .pop()
                .unwrap();
                assert_eq!(
                    path.verified,
                    phase == "active" && age <= 15000,
                    "candidate admission: phase={phase}, age={age}"
                );
                assert_eq!(
                    path.unusable,
                    age > 25000,
                    "failure admission: phase={phase}, age={age}"
                );
            }
        }
    }
    #[test]
    fn failed_ipv4_phase_and_quarantine_override_fresh_proof() {
        for phase in ["quarantined", "down", "unavailable", "stale"] {
            let path = route_paths(&Snapshot {
                ifaces: vec![Link {
                    ipv4: "192.0.2.1".into(),
                    ipv4_health: phase.into(),
                    ipv4_proof_age_ms: 1000,
                    ..Default::default()
                }],
                ..Default::default()
            })
            .pop()
            .unwrap();
            assert!(!path.verified && path.unusable, "phase={phase}");
        }
        let path = route_paths(&Snapshot {
            ifaces: vec![Link {
                ipv4: "192.0.2.1".into(),
                ipv4_health: "active".into(),
                ipv4_proof_age_ms: 1000,
                quarantined: true,
                ..Default::default()
            }],
            ..Default::default()
        })
        .pop()
        .unwrap();
        assert!(!path.verified && path.unusable);
    }
    #[test]
    fn only_a_suspect_path_with_a_current_probe_error_is_provisional() {
        for (phase, error, expected) in [
            ("suspect", "timeout", true),
            ("suspect", "", false),
            ("active", "timeout", false),
            ("recovering", "timeout", false),
            ("quarantined", "timeout", false),
        ] {
            let path = route_paths(&Snapshot {
                ifaces: vec![Link {
                    ipv4: "192.0.2.1".into(),
                    ipv4_health: phase.into(),
                    ipv4_probe_error: error.into(),
                    ipv4_proof_age_ms: 1000,
                    ..Default::default()
                }],
                ..Default::default()
            })
            .pop()
            .unwrap();
            assert_eq!(
                path.provisional_failure, expected,
                "phase={phase}, error={error}"
            );
            if phase == "suspect" {
                assert!(!path.unusable, "a provisional failure is not quarantine");
            }
        }
    }
    #[test]
    fn provisional_fallback_requires_a_very_recent_active_proof() {
        for (phase, age, expected) in [
            ("active", 10000, true),
            ("active", 10001, false),
            ("active", -1, false),
            ("suspect", 0, false),
        ] {
            let path = route_paths(&Snapshot {
                ifaces: vec![Link {
                    ipv4: "192.0.2.1".into(),
                    ipv4_health: phase.into(),
                    ipv4_proof_age_ms: age,
                    ..Default::default()
                }],
                ..Default::default()
            })
            .pop()
            .unwrap();
            assert_eq!(
                path.provisional_fallback, expected,
                "phase={phase}, age={age}"
            );
        }
    }
    #[test]
    fn ipv6_only_or_link_local_nics_are_never_marked_unusable_in_route_plan() {
        for ipv4 in ["", "0.0.0.0", "169.254.12.34"] {
            let path = route_paths(&Snapshot {
                ifaces: vec![Link {
                    name: "en9".into(),
                    ipv4: ipv4.into(),
                    ipv4_health: "unavailable".into(),
                    ipv4_proof_age_ms: 90000,
                    quarantined: true,
                    ..Default::default()
                }],
                ..Default::default()
            })
            .pop()
            .unwrap();
            assert!(!path.unusable, "ipv4={ipv4}");
            assert!(!path.verified, "ipv4={ipv4}");
            assert!(!path.provisional_failure, "ipv4={ipv4}");
        }
    }
    #[test]
    fn engine_and_parent_identity_are_required() {
        let mut s = Snapshot {
            engine: "rust".into(),
            pid: 123,
            ..Default::default()
        };
        assert!(admitted(&s, 123));
        assert!(!admitted(&s, 456));
        s.engine = "go".into();
        assert!(!admitted(&s, 123));
        assert!(!admitted(&s, 0));
    }
    #[tokio::test]
    async fn read_only_status_loopback_avoids_native_mutations() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let d = tempfile::tempdir().unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let fixture = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                tokio::spawn(async move {
                    let mut buf = [0; 1024];
                    let _ = stream.read(&mut buf).await;
                    let body = b"{\"engine\":\"rust\",\"pid\":1,\"ifaces\":[]}";
                    let header = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(header.as_bytes()).await;
                    let _ = stream.write_all(body).await;
                });
            }
        });
        let stop = CancellationToken::new();
        let dir = d.path().to_owned();
        let endpoint = format!("http://{addr}/status");
        let task = run_with_stop(&endpoint, dir.clone(), 0, false, stop.clone());
        let check = async {
            tokio::time::sleep(Duration::from_millis(1300)).await;
            let status: serde_json::Value = serde_json::from_slice(
                &std::fs::read(dir.join("native-route-status.json")).unwrap(),
            )
            .unwrap();
            assert_eq!(status["reason"], "read_only");
            assert_eq!(status["enabled"], false);
            stop.cancel();
        };
        let (result, _) = tokio::join!(task, check);
        result.unwrap();
        fixture.abort();
    }
    #[tokio::test]
    async fn three_consecutive_status_failures_required_before_engine_unavailable() {
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let d = tempfile::tempdir().unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let count = Arc::new(AtomicUsize::new(0));
        let reqs = count.clone();
        let fixture = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                let n = reqs.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut buf = [0; 1024];
                    let _ = stream.read(&mut buf).await;
                    if n == 0 {
                        let body = b"{\"engine\":\"rust\",\"pid\":1,\"ifaces\":[]}";
                        let header = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = stream.write_all(header.as_bytes()).await;
                        let _ = stream.write_all(body).await;
                    } else {
                        let _ = stream
                            .write_all(b"HTTP/1.1 503 Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                    }
                });
            }
        });
        let stop = CancellationToken::new();
        let dir = d.path().to_owned();
        let endpoint = format!("http://{addr}/status");
        let task = run_with_stop(&endpoint, dir.clone(), 0, false, stop.clone());
        let check = async {
            let status_path = dir.join("native-route-status.json");
            let wait_for = |target: &str| {
                let target = target.to_string();
                let status_path = status_path.clone();
                async move {
                    for _ in 0..80 {
                        if let Ok(bytes) = std::fs::read(&status_path)
                            && let Ok(val) = serde_json::from_slice::<serde_json::Value>(&bytes)
                            && val["reason"] == target
                        {
                            return val;
                        }
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                    panic!("did not observe reason={target}");
                }
            };
            wait_for("read_only").await;
            // After tick 2 & tick 3 (2 failures), reason must still be read_only (< 3 failures).
            while count.load(Ordering::SeqCst) < 3 {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
            let mid: serde_json::Value =
                serde_json::from_slice(&std::fs::read(&status_path).unwrap()).unwrap();
            assert_eq!(mid["reason"], "read_only");
            // On >= 3 consecutive failures, engine_unavailable is published.
            wait_for("engine_unavailable").await;
            stop.cancel();
        };
        let (result, _) = tokio::join!(task, check);
        result.unwrap();
        fixture.abort();
    }
}
