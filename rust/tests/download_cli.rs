use serde_json::{Value, json};
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    process::Command,
};

async fn read_request(stream: &mut TcpStream) -> String {
    let mut request = Vec::new();
    let mut buffer = [0; 1024];
    loop {
        let count = stream.read(&mut buffer).await.unwrap();
        assert!(count > 0);
        request.extend_from_slice(&buffer[..count]);
        if let Some(position) = request.windows(4).position(|bytes| bytes == b"\r\n\r\n") {
            let headers = String::from_utf8_lossy(&request[..position]).to_ascii_lowercase();
            let length = headers
                .lines()
                .find_map(|line| {
                    line.strip_prefix("content-length: ")
                        .and_then(|length| length.parse::<usize>().ok())
                })
                .unwrap_or(0);
            if request.len() >= position + 4 + length {
                return String::from_utf8(request).unwrap();
            }
        }
        assert!(request.len() < 16384);
    }
}
async fn respond(stream: &mut TcpStream, status: &str, body: &Value) {
    let body = body.to_string();
    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(response.as_bytes()).await.unwrap();
}
fn status(state: &str, output: &str) -> Value {
    json!({"id":"fixture-job","state":state,"url_host":"example.invalid","output":output,"total_bytes":42,"completed_bytes":if state=="completed" {42}else{0},"network_bytes":43,"retry_bytes":0,"speed_mbps":1.5,"per_interface":{},"error":null,"sha256":if state=="completed" {Some("f".repeat(64))}else{None},"transfer_mode":"parallel_ranges"})
}

#[tokio::test]
async fn cli_submits_and_polls_authenticated_daemon_without_fetching_artifact() {
    let dir = tempfile::tempdir().unwrap();
    let token = "t".repeat(64);
    std::fs::write(dir.path().join("api-token"), &token).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api = format!("http://{}", listener.local_addr().unwrap());
    let expected_output = dir
        .path()
        .canonicalize()
        .unwrap()
        .join("artifact.bin")
        .to_string_lossy()
        .to_string();
    let response_output = expected_output.clone();
    let fixture = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let create = read_request(&mut stream).await;
        assert!(create.starts_with("POST /downloads HTTP/1.1"));
        assert!(create.contains(&format!("authorization: Bearer {token}")));
        let (_, body) = create.split_once("\r\n\r\n").unwrap();
        let submitted: Value = serde_json::from_str(body).unwrap();
        assert_eq!(submitted["output"], response_output);
        assert_eq!(submitted["streams"], 8);
        assert_eq!(
            submitted["url"],
            "https://example.invalid/artifact?never-log=secret"
        );
        respond(
            &mut stream,
            "202 Accepted",
            &status("queued", &response_output),
        )
        .await;
        drop(stream);
        let (mut stream, _) = listener.accept().await.unwrap();
        let get = read_request(&mut stream).await;
        assert!(get.starts_with("GET /downloads/fixture-job HTTP/1.1"));
        assert!(get.contains(&format!("authorization: Bearer {token}")));
        respond(
            &mut stream,
            "200 OK",
            &status("completed", &response_output),
        )
        .await;
    });
    let result = tokio::time::timeout(
        Duration::from_secs(10),
        Command::new(env!("CARGO_BIN_EXE_smartlb-dl-rust"))
            .current_dir(dir.path())
            .args([
                "--url",
                "https://example.invalid/artifact?never-log=secret",
                "--out",
                "artifact.bin",
                "--streams",
                "0",
                "--api",
                &api,
                "--config-dir",
                dir.path().to_str().unwrap(),
                "--json",
            ])
            .output(),
    )
    .await
    .unwrap()
    .unwrap();
    fixture.await.unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let statuses: Vec<Value> = String::from_utf8(result.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(statuses.len(), 2);
    assert_eq!(statuses[1]["state"], "completed");
    assert_eq!(statuses[1]["output"], expected_output);
    assert!(!dir.path().join("artifact.bin").exists());
}
#[tokio::test]
async fn cli_authentication_failure_never_starts_a_fallback_download() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("api-token"), "t".repeat(64)).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api = format!("http://{}", listener.local_addr().unwrap());
    let fixture = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let _ = read_request(&mut stream).await;
        respond(&mut stream, "401 Unauthorized", &json!({})).await;
    });
    let result = Command::new(env!("CARGO_BIN_EXE_smartlb-dl-rust"))
        .current_dir(dir.path())
        .env_remove("HOME")
        .args([
            "https://example.invalid/artifact",
            "--api",
            &api,
            "--token-file",
            dir.path().join("api-token").to_str().unwrap(),
        ])
        .output()
        .await
        .unwrap();
    fixture.await.unwrap();
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("rejected authentication"));
    assert!(!dir.path().join("artifact").exists());
}
