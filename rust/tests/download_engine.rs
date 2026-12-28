//! All traffic in this suite is explicitly admitted and bound to lo0/loopback.
use sha2::{Digest, Sha256};
use smartlb::{
    api::{ApiState, router},
    download::{DownloadManager, DownloadRequest, ExpectedRepresentation, JobStatus},
    model::{Interface, NetworkConfig},
    network::Network,
    telemetry::Telemetry,
};
use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};
use tokio_util::sync::CancellationToken;

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Normal,
    NoRanges,
    NoIdentity,
    LastModified,
    ChangedIdentity,
    WrongRange,
    IgnoredRange,
    Redirect,
    Truncated,
    RecoverOnce,
    Slow,
    KeepAlive,
}
struct Fixture {
    url: String,
    requests: Arc<Mutex<Vec<String>>>,
    accepted: Arc<AtomicUsize>,
    closed: Arc<AtomicUsize>,
    cancel: CancellationToken,
    task: tokio::task::JoinHandle<()>,
}
impl Drop for Fixture {
    fn drop(&mut self) {
        self.cancel.cancel();
        self.task.abort();
    }
}
impl Fixture {
    async fn new(body: Arc<Vec<u8>>, mode: Mode) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!(
            "http://{}/artifact?secret=never-log",
            listener.local_addr().unwrap()
        );
        let requests = Arc::new(Mutex::new(Vec::new()));
        let counts = Arc::new(AtomicUsize::new(0));
        let cancel = CancellationToken::new();
        let tasks_cancel = cancel.clone();
        let recorded = requests.clone();
        let accepted = Arc::new(AtomicUsize::new(0));
        let closed = Arc::new(AtomicUsize::new(0));
        let accepted_connections = accepted.clone();
        let closed_connections = closed.clone();
        let task = tokio::spawn(async move {
            loop {
                let incoming = tokio::select! { _ = tasks_cancel.cancelled() => break, incoming = listener.accept() => incoming };
                let Ok((stream, _)) = incoming else {
                    break;
                };
                accepted_connections.fetch_add(1, Ordering::SeqCst);
                let body = body.clone();
                let counts = counts.clone();
                let requests = recorded.clone();
                let cancel = tasks_cancel.clone();
                let closed = closed_connections.clone();
                tokio::spawn(async move {
                    tokio::select! { _ = cancel.cancelled() => {}, _ = serve(stream, body, mode, counts, requests) => {} }
                    closed.fetch_add(1, Ordering::SeqCst);
                });
            }
        });
        Self {
            url,
            requests,
            accepted,
            closed,
            cancel,
            task,
        }
    }
}
async fn serve(
    mut stream: TcpStream,
    body: Arc<Vec<u8>>,
    mode: Mode,
    counts: Arc<AtomicUsize>,
    requests: Arc<Mutex<Vec<String>>>,
) {
    if mode == Mode::KeepAlive {
        serve_keepalive(stream, body, requests).await;
        return;
    }
    let mut raw = Vec::new();
    let mut buffer = [0u8; 1024];
    while raw.len() < 16384 && !raw.windows(4).any(|v| v == b"\r\n\r\n") {
        let Ok(count) = stream.read(&mut buffer).await else {
            return;
        };
        if count == 0 {
            return;
        }
        raw.extend_from_slice(&buffer[..count]);
    }
    let request = String::from_utf8_lossy(&raw).to_string();
    requests.lock().unwrap().push(request.clone());
    let range = request
        .lines()
        .find_map(|line| {
            line.to_ascii_lowercase()
                .strip_prefix("range: bytes=")
                .map(str::to_owned)
        })
        .and_then(|v| {
            let (start, end) = v.trim().split_once('-')?;
            Some((start.parse::<usize>().ok()?, end.parse::<usize>().ok()?))
        });
    let probe = range == Some((0, 0));
    let attempt = if probe {
        0
    } else {
        counts.fetch_add(1, Ordering::SeqCst)
    };
    if mode == Mode::Redirect {
        let _ = stream.write_all(b"HTTP/1.1 302 Found\r\nLocation: http://192.168.1.1/private?secret=target\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
        return;
    }
    let use_range =
        range.is_some() && mode != Mode::NoRanges && !(mode == Mode::IgnoredRange && !probe);
    let (start, end) = if use_range {
        range.unwrap()
    } else {
        (0, body.len().saturating_sub(1))
    };
    let data: &[u8] = if body.is_empty() {
        &[]
    } else {
        &body[start..=end]
    };
    let mut headers = format!(
        "HTTP/1.1 {}\r\nContent-Length: {}\r\nConnection: close\r\n",
        if use_range {
            "206 Partial Content"
        } else {
            "200 OK"
        },
        data.len()
    );
    if use_range {
        let reported_start = if mode == Mode::WrongRange && !probe {
            start + 1
        } else {
            start
        };
        headers.push_str(&format!(
            "Content-Range: bytes {reported_start}-{end}/{}\r\n",
            body.len()
        ));
    }
    if mode == Mode::LastModified {
        headers.push_str("Last-Modified: Mon, 19 Oct 2026 10:00:00 GMT\r\n");
    } else if mode != Mode::NoIdentity {
        headers.push_str(if mode == Mode::ChangedIdentity && !probe {
            "ETag: \"version-two\"\r\n"
        } else {
            "ETag: \"version-one\"\r\n"
        });
    }
    headers.push_str("\r\n");
    if stream.write_all(headers.as_bytes()).await.is_err() {
        return;
    }
    let truncate =
        !probe && (mode == Mode::Truncated || (mode == Mode::RecoverOnce && attempt == 0));
    let data = if truncate {
        &data[..data.len() / 2]
    } else {
        data
    };
    if mode == Mode::Slow && !probe {
        for part in data.chunks(8192) {
            if stream.write_all(part).await.is_err() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(3)).await;
        }
    } else {
        let _ = stream.write_all(data).await;
    }
    let _ = stream.shutdown().await;
}
async fn serve_keepalive(
    mut stream: TcpStream,
    body: Arc<Vec<u8>>,
    requests: Arc<Mutex<Vec<String>>>,
) {
    loop {
        let mut raw = Vec::new();
        while raw.len() < 16384 && !raw.windows(4).any(|value| value == b"\r\n\r\n") {
            let mut buffer = [0; 1024];
            let Ok(count) = stream.read(&mut buffer).await else {
                return;
            };
            if count == 0 {
                return;
            }
            raw.extend_from_slice(&buffer[..count]);
        }
        let request = String::from_utf8_lossy(&raw).to_string();
        requests.lock().unwrap().push(request.clone());
        let range = request
            .lines()
            .find_map(|line| {
                line.to_ascii_lowercase()
                    .strip_prefix("range: bytes=")
                    .map(str::to_owned)
            })
            .unwrap();
        let (start, end) = range.trim().split_once('-').unwrap();
        let (start, end) = (
            start.parse::<usize>().unwrap(),
            end.parse::<usize>().unwrap(),
        );
        let headers = format!(
            "HTTP/1.1 206 Partial Content\r\nContent-Length: {}\r\nContent-Range: bytes {start}-{end}/{}\r\nETag: \"stable-keepalive\"\r\nConnection: keep-alive\r\n\r\n",
            end - start + 1,
            body.len()
        );
        if stream.write_all(headers.as_bytes()).await.is_err()
            || stream.write_all(&body[start..=end]).await.is_err()
        {
            return;
        }
    }
}
fn payload() -> Arc<Vec<u8>> {
    Arc::new(
        (0..(4 * 1024 * 1024 + 137))
            .map(|v| ((v * 31 + v / 997) % 251) as u8)
            .collect(),
    )
}
fn hash(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
fn network(dir: &std::path::Path, paths: usize) -> Arc<Network> {
    let index = unsafe { libc::if_nametoindex(c"lo0".as_ptr()) };
    let index = if index == 0 {
        unsafe { libc::if_nametoindex(c"lo".as_ptr()) }
    } else {
        index
    };
    assert_ne!(index, 0);
    let fixed = (0..paths)
        .map(|n| Interface {
            name: format!("fixture{n}"),
            hardware_port: format!("Controlled path {n}"),
            index,
            ipv4: "127.0.0.1".into(),
            ipv6: vec![],
            gateway: String::new(),
            dns: vec![],
            network: "controlled-test".into(),
            epoch: 0,
            cellular: false,
        })
        .collect();
    let mut config = NetworkConfig::new(dir.into());
    config.allow_loopback_tests = true;
    config.fixed_interfaces = Some(fixed);
    Network::new(config).unwrap()
}
fn request(url: &str, output: &std::path::Path) -> DownloadRequest {
    DownloadRequest {
        url: url.into(),
        output: output.to_string_lossy().into(),
        streams: 2,
        sha256: None,
        expected_representation: None,
        resumable: false,
    }
}
async fn terminal(manager: &DownloadManager, id: &str) -> JobStatus {
    tokio::time::timeout(Duration::from_secs(45), async {
        loop {
            let job = manager.get(id).unwrap();
            if matches!(job.state.as_str(), "completed" | "failed" | "cancelled") {
                return job;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("download never reached terminal state")
}

#[tokio::test]
async fn verified_ranges_use_both_paths_and_publish_exact_sha256() {
    let data = payload();
    let fixture = Fixture::new(data.clone(), Mode::Normal).await;
    let dir = tempfile::tempdir().unwrap();
    let output = dir.path().join("artifact.bin");
    let manager = DownloadManager::new(network(dir.path(), 2));
    let job = manager.start(request(&fixture.url, &output)).await.unwrap();
    let done = terminal(&manager, &job.id).await;
    assert_eq!(done.state, "completed", "{:?}", done.error);
    assert_eq!(done.transfer_mode, "parallel_ranges");
    assert_eq!(done.completed_bytes, data.len() as u64);
    assert_eq!(done.sha256, Some(hash(&data)));
    assert_eq!(std::fs::read(&output).unwrap(), *data);
    assert!(done.per_interface["fixture0"].completed_bytes > 0);
    assert!(done.per_interface["fixture1"].completed_bytes > 0);
    assert_eq!(done.network_bytes, data.len() as u64 + 1);
    assert_eq!(done.retry_bytes, 0);
    assert!(!serde_json::to_string(&done).unwrap().contains("secret"));
    assert!(
        fixture
            .requests
            .lock()
            .unwrap()
            .iter()
            .skip(1)
            .all(|request| request.contains("if-match: \"version-one\""))
    );
    assert!(!manager.cancel(&job.id));
}

#[tokio::test]
async fn verified_api_requires_authorization_and_downloads_the_original_representation() {
    let data = payload();
    let fixture = Fixture::new(data.clone(), Mode::Normal).await;
    let dir = tempfile::tempdir().unwrap();
    let output = dir.path().join("verified.bin");
    let network = network(dir.path(), 2);
    let manager = DownloadManager::new(network.clone());
    let state = ApiState {
        network,
        downloads: manager.clone(),
        stats: Telemetry::new(),
        token: Arc::new("test-only-private-token".into()),
        config_dir: dir.path().into(),
        socks_addr: None,
        http_proxy_addr: None,
        call_shield: None,
        budgets: None,
        speedtest: None,
        pairing: Default::default(),
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, router(state)).await });
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let mut original = request(&fixture.url, &output);
    original.expected_representation = Some(ExpectedRepresentation {
        etag: "\"version-one\"".into(),
        length: data.len() as u64,
    });
    let endpoint = format!("{base}/verified-downloads");
    assert_eq!(
        client
            .post(&endpoint)
            .json(&original)
            .send()
            .await
            .unwrap()
            .status(),
        401
    );
    assert_eq!(
        client
            .post(&endpoint)
            .bearer_auth("test-only-private-token")
            .header("Origin", "https://untrusted.test")
            .json(&original)
            .send()
            .await
            .unwrap()
            .status(),
        401
    );
    assert_eq!(
        client
            .post(&endpoint)
            .bearer_auth("test-only-private-token")
            .json(&request(&fixture.url, &output))
            .send()
            .await
            .unwrap()
            .status(),
        400
    );
    assert!(fixture.requests.lock().unwrap().is_empty());
    assert!(!output.exists());
    let response = client
        .post(&endpoint)
        .bearer_auth("test-only-private-token")
        .json(&original)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 202);
    let job: JobStatus = response.json().await.unwrap();
    let done = terminal(&manager, &job.id).await;
    assert_eq!(done.state, "completed", "{:?}", done.error);
    assert_eq!(done.transfer_mode, "parallel_ranges");
    assert_eq!(done.sha256, Some(hash(&data)));
    assert_eq!(std::fs::read(&output).unwrap(), *data);
    assert!(done.per_interface["fixture0"].completed_bytes > 0);
    assert!(done.per_interface["fixture1"].completed_bytes > 0);
    let status = serde_json::to_string(&done).unwrap();
    assert!(!status.contains("never-log"));
    assert!(!status.contains("version-one"));
    assert!(!format!("{:?}", original.expected_representation).contains("version-one"));
    assert!(
        fixture
            .requests
            .lock()
            .unwrap()
            .iter()
            .skip(1)
            .all(|request| request.contains("if-match: \"version-one\""))
    );
    server.abort();
}

#[tokio::test]
async fn original_representation_mismatches_never_publish_or_leave_partial_files() {
    let data = payload();
    for (mode, etag, length, fails_during_probe) in [
        (
            Mode::Normal,
            "\"different-version\"",
            data.len() as u64,
            true,
        ),
        (Mode::Normal, "\"version-one\"", data.len() as u64 + 1, true),
        (Mode::NoRanges, "\"version-one\"", data.len() as u64, true),
        (Mode::NoIdentity, "\"version-one\"", data.len() as u64, true),
        (
            Mode::LastModified,
            "\"version-one\"",
            data.len() as u64,
            true,
        ),
        (
            Mode::ChangedIdentity,
            "\"version-one\"",
            data.len() as u64,
            false,
        ),
    ] {
        let fixture = Fixture::new(data.clone(), mode).await;
        let dir = tempfile::tempdir().unwrap();
        let output = dir.path().join("must-not-publish.bin");
        let manager = DownloadManager::new(network(dir.path(), 2));
        let mut original = request(&fixture.url, &output);
        original.expected_representation = Some(ExpectedRepresentation {
            etag: etag.into(),
            length,
        });
        let job = manager.start(original).await.unwrap();
        let done = terminal(&manager, &job.id).await;
        assert_eq!(done.state, "failed");
        assert!(!output.exists());
        assert!(!std::fs::read_dir(dir.path()).unwrap().any(|entry| {
            entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .ends_with(".part")
        }));
        let status = serde_json::to_string(&done).unwrap();
        assert!(!status.contains("never-log"));
        assert!(!status.contains("version-one"));
        if fails_during_probe {
            assert_eq!(fixture.requests.lock().unwrap().len(), 1);
            assert!(
                done.error
                    .unwrap()
                    .contains("representation was not confirmed")
            );
        }
    }
}

#[tokio::test]
async fn malformed_original_validators_are_rejected_before_any_file_or_network_access() {
    let fixture = Fixture::new(payload(), Mode::Normal).await;
    let dir = tempfile::tempdir().unwrap();
    let output = dir.path().join("must-not-exist.bin");
    let manager = DownloadManager::new(network(dir.path(), 1));
    for (etag, length) in [
        ("W/\"weak\"".to_string(), 1),
        ("*".to_string(), 1),
        ("\"space inside\"".to_string(), 1),
        ("\"two\"quotes\"".to_string(), 1),
        ("\"newline\ninside\"".to_string(), 1),
        (format!("\"{}\"", "x".repeat(1023)), 1),
        ("\"valid\"".to_string(), 0),
    ] {
        let mut original = request(&fixture.url, &output);
        original.expected_representation = Some(ExpectedRepresentation { etag, length });
        assert!(manager.start(original).await.is_err());
    }
    assert!(fixture.requests.lock().unwrap().is_empty());
    assert!(manager.list().is_empty());
    assert!(!std::fs::read_dir(dir.path()).unwrap().any(|entry| {
        let name = entry.unwrap().file_name();
        let name = name.to_string_lossy();
        name.ends_with(".part") || name.ends_with(".bin")
    }));
}

#[test]
fn legacy_request_json_remains_compatible_without_expected_representation() {
    let request: DownloadRequest =
        serde_json::from_str(r#"{"url":"https://example.test/file","output":"/tmp/file"}"#)
            .unwrap();
    assert!(request.expected_representation.is_none());
    assert!(
        !serde_json::to_string(&request)
            .unwrap()
            .contains("expected_representation")
    );
}
#[tokio::test]
async fn one_job_reuses_bound_http_connections_and_releases_the_pool_on_completion() {
    let data = payload();
    let fixture = Fixture::new(data.clone(), Mode::KeepAlive).await;
    let dir = tempfile::tempdir().unwrap();
    let output = dir.path().join("keepalive.bin");
    let manager = DownloadManager::new(network(dir.path(), 1));
    let mut request = request(&fixture.url, &output);
    request.streams = 1;
    let job = manager.start(request).await.unwrap();
    let done = terminal(&manager, &job.id).await;
    assert_eq!(done.state, "completed", "{:?}", done.error);
    assert_eq!(done.sha256, Some(hash(&data)));
    assert_eq!(std::fs::read(output).unwrap(), *data);
    assert_eq!(fixture.requests.lock().unwrap().len(), 6);
    let accepted = fixture.accepted.load(Ordering::SeqCst);
    assert!(
        (1..=2).contains(&accepted),
        "six requests opened {accepted} connections; completed ranges should reuse their admitted pool"
    );
    tokio::time::timeout(Duration::from_secs(2), async {
        while fixture.closed.load(Ordering::SeqCst) != accepted {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("completed job retained its idle client connection");
}
#[tokio::test]
async fn empty_one_byte_and_single_byte_tail_objects_are_exact() {
    for size in [0, 1, 1024 * 1024 + 1] {
        let data = Arc::new(vec![0x7b; size]);
        let fixture = Fixture::new(
            data.clone(),
            if size == 0 {
                Mode::NoRanges
            } else {
                Mode::Normal
            },
        )
        .await;
        let dir = tempfile::tempdir().unwrap();
        let output = dir.path().join("artifact.bin");
        let manager = DownloadManager::new(network(dir.path(), 2));
        let job = manager.start(request(&fixture.url, &output)).await.unwrap();
        let done = terminal(&manager, &job.id).await;
        assert_eq!(done.state, "completed", "{:?}", done.error);
        assert_eq!(done.completed_bytes, size as u64);
        assert_eq!(done.sha256, Some(hash(&data)));
        assert_eq!(std::fs::read(output).unwrap(), *data);
    }
}
#[tokio::test]
async fn unsafe_segmentation_falls_back_to_single_stream() {
    for mode in [Mode::NoRanges, Mode::NoIdentity, Mode::LastModified] {
        let data = payload();
        let fixture = Fixture::new(data.clone(), mode).await;
        let dir = tempfile::tempdir().unwrap();
        let output = dir.path().join("artifact.bin");
        let manager = DownloadManager::new(network(dir.path(), 2));
        let job = manager.start(request(&fixture.url, &output)).await.unwrap();
        let done = terminal(&manager, &job.id).await;
        assert_eq!(done.state, "completed", "{:?}", done.error);
        assert!(done.transfer_mode.starts_with("single_stream_"));
        assert_eq!(std::fs::read(output).unwrap(), *data);
        let requests = fixture.requests.lock().unwrap();
        assert_eq!(requests.len(), 2);
        assert!(!requests[1].to_ascii_lowercase().contains("range:"));
        if mode == Mode::LastModified {
            assert!(requests[1].contains("if-unmodified-since:"));
        }
    }
}
#[tokio::test]
async fn expected_hash_allows_no_identity_segmentation_and_rejects_corruption() {
    for valid in [true, false] {
        let data = payload();
        let fixture = Fixture::new(data.clone(), Mode::NoIdentity).await;
        let dir = tempfile::tempdir().unwrap();
        let output = dir.path().join("artifact.bin");
        let manager = DownloadManager::new(network(dir.path(), 2));
        let mut request = request(&fixture.url, &output);
        request.sha256 = Some(if valid { hash(&data) } else { "0".repeat(64) });
        let job = manager.start(request).await.unwrap();
        let done = terminal(&manager, &job.id).await;
        assert_eq!(done.transfer_mode, "parallel_ranges");
        assert_eq!(done.state, if valid { "completed" } else { "failed" });
        assert_eq!(output.exists(), valid);
        if !valid {
            assert!(done.error.unwrap().contains("SHA-256 mismatch"));
        }
    }
}
#[tokio::test]
async fn invalid_range_semantics_and_identity_never_publish() {
    for mode in [
        Mode::ChangedIdentity,
        Mode::WrongRange,
        Mode::IgnoredRange,
        Mode::Truncated,
        Mode::Redirect,
    ] {
        let fixture = Fixture::new(payload(), mode).await;
        let dir = tempfile::tempdir().unwrap();
        let output = dir.path().join("artifact.bin");
        let manager = DownloadManager::new(network(dir.path(), 2));
        let job = manager.start(request(&fixture.url, &output)).await.unwrap();
        let done = terminal(&manager, &job.id).await;
        assert_eq!(done.state, "failed");
        assert!(!output.exists());
        assert!(!std::fs::read_dir(dir.path()).unwrap().any(|entry| {
            entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .ends_with(".part")
        }));
        assert!(!done.error.as_ref().unwrap().contains("secret"));
        if mode == Mode::Redirect {
            assert!(done.error.unwrap().contains("redirect refused"));
            assert_eq!(fixture.requests.lock().unwrap().len(), 4);
        }
    }
}
#[tokio::test]
async fn retries_count_network_bytes_once_and_do_not_double_count_progress() {
    let data = payload();
    let fixture = Fixture::new(data.clone(), Mode::RecoverOnce).await;
    let dir = tempfile::tempdir().unwrap();
    let output = dir.path().join("artifact.bin");
    let manager = DownloadManager::new(network(dir.path(), 2));
    let job = manager.start(request(&fixture.url, &output)).await.unwrap();
    let done = terminal(&manager, &job.id).await;
    assert_eq!(done.state, "completed", "{:?}", done.error);
    assert_eq!(done.completed_bytes, data.len() as u64);
    assert!(done.retry_bytes > 0);
    assert_eq!(
        done.network_bytes,
        done.completed_bytes + done.retry_bytes + 1
    );
    assert_eq!(std::fs::read(output).unwrap(), *data);
}
#[tokio::test]
async fn verified_useful_progress_is_visible_before_the_job_finishes() {
    let fixture = Fixture::new(payload(), Mode::Slow).await;
    let dir = tempfile::tempdir().unwrap();
    let output = dir.path().join("artifact.bin");
    let manager = DownloadManager::new(network(dir.path(), 2));
    let job = manager.start(request(&fixture.url, &output)).await.unwrap();
    let progress = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let status = manager.get(&job.id).unwrap();
            if status.completed_bytes > 0 {
                return status;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(progress.state, "running");
    assert!(progress.completed_bytes < progress.total_bytes);
    assert!(progress.network_bytes >= progress.completed_bytes);
    assert!(progress.speed_mbps > 0.0);
    assert_eq!(
        progress
            .per_interface
            .values()
            .map(|path| path.completed_bytes)
            .sum::<u64>(),
        progress.completed_bytes
    );
    assert!(!output.exists());
    assert_eq!(terminal(&manager, &job.id).await.state, "completed");
}
#[tokio::test]
async fn cancellation_and_new_output_race_preserve_user_files() {
    let fixture = Fixture::new(payload(), Mode::Slow).await;
    let dir = tempfile::tempdir().unwrap();
    let output = dir.path().join("artifact.bin");
    let manager = DownloadManager::new(network(dir.path(), 2));
    let job = manager.start(request(&fixture.url, &output)).await.unwrap();
    tokio::time::timeout(Duration::from_secs(20), async {
        while manager.get(&job.id).unwrap().network_bytes <= 1 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("fixture body did not start: {:?}", manager.get(&job.id)));
    assert!(manager.cancel(&job.id));
    let done = terminal(&manager, &job.id).await;
    assert_eq!(done.state, "cancelled");
    assert!(!output.exists());
    assert!(done.network_bytes > 0);
    let job = manager.start(request(&fixture.url, &output)).await.unwrap();
    std::fs::write(&output, b"user-owned").unwrap();
    let done = terminal(&manager, &job.id).await;
    assert_eq!(done.state, "failed");
    assert_eq!(std::fs::read(&output).unwrap(), b"user-owned");
    assert!(manager.start(request(&fixture.url, &output)).await.is_err());
}
#[tokio::test]
async fn download_ignores_exhausted_legacy_quota() {
    let data = payload();
    let fixture = Fixture::new(data.clone(), Mode::Normal).await;
    let dir = tempfile::tempdir().unwrap();
    let output = dir.path().join("artifact.bin");
    let legacy_usage = serde_json::json!({
        "month": chrono::Local::now().format("%Y-%m").to_string(),
        "used": {"fixture0": 32768},
        "caps": {"fixture0": 32768},
    });
    std::fs::write(
        dir.path().join("usage.json"),
        serde_json::to_vec(&legacy_usage).unwrap(),
    )
    .unwrap();
    let manager = DownloadManager::new(network(dir.path(), 1));
    let job = manager.start(request(&fixture.url, &output)).await.unwrap();
    let done = terminal(&manager, &job.id).await;
    assert_eq!(done.state, "completed");
    assert_eq!(std::fs::read(output).unwrap(), data.as_slice());
    assert!(done.network_bytes > 32768);
}
#[tokio::test]
async fn validation_rejects_http_credentials_and_bad_hash_before_creating_files() {
    let dir = tempfile::tempdir().unwrap();
    let manager = DownloadManager::new(network(dir.path(), 1));
    let output = dir.path().join("artifact.bin");
    for url in [
        "http://example.com/file",
        "https://user:password@example.com/file",
        "ftp://127.0.0.1/file",
    ] {
        assert!(manager.start(request(url, &output)).await.is_err());
    }
    let mut bad = request("https://example.com/file", &output);
    bad.sha256 = Some("bad".into());
    assert!(manager.start(bad).await.is_err());
    assert!(manager.list().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn closing_admission_cancels_jobs_and_rejects_concurrent_and_late_starts() {
    let fixture = Fixture::new(payload(), Mode::Slow).await;
    let dir = tempfile::tempdir().unwrap();
    let manager = DownloadManager::new(network(dir.path(), 2));
    let existing = manager
        .start(request(&fixture.url, &dir.path().join("existing.bin")))
        .await
        .unwrap();
    let barrier = Arc::new(tokio::sync::Barrier::new(33));
    let mut starts = Vec::new();
    for index in 0..32 {
        let manager = manager.clone();
        let barrier = barrier.clone();
        let request = request(
            &fixture.url,
            &dir.path().join(format!("concurrent-{index}.bin")),
        );
        starts.push(tokio::spawn(async move {
            barrier.wait().await;
            manager.start(request).await
        }));
    }
    barrier.wait().await;
    assert!(manager.close_and_cancel_all() >= 1);
    for start in starts {
        match start.await.unwrap() {
            Ok(job) => assert_eq!(terminal(&manager, &job.id).await.state, "cancelled"),
            Err(error) => assert!(error.contains("shutting down")),
        }
    }
    assert_eq!(terminal(&manager, &existing.id).await.state, "cancelled");
    assert_eq!(manager.close_and_cancel_all(), 0);
    assert!(
        manager
            .start(request(&fixture.url, &dir.path().join("late.bin")))
            .await
            .unwrap_err()
            .contains("shutting down")
    );
    assert!(manager.list().iter().all(|job| job.state == "cancelled"));
    assert!(!std::fs::read_dir(dir.path()).unwrap().any(|entry| {
        let name = entry.unwrap().file_name();
        let name = name.to_string_lossy();
        name.ends_with(".part") || name.ends_with(".bin")
    }));
}
