//! Independent regression: all sockets are explicit bound loopback fixtures.
use smartlb::{
    download::{DownloadManager, DownloadRequest},
    model::{Interface, NetworkConfig},
    network::Network,
};
use std::{sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};
use tokio_util::sync::CancellationToken;

#[tokio::test]
async fn repeated_content_encoding_cannot_hide_an_encoded_representation() {
    let dir = tempfile::tempdir().unwrap();
    let index = unsafe {
        libc::if_nametoindex(if cfg!(target_os = "macos") {
            c"lo0".as_ptr()
        } else {
            c"lo".as_ptr()
        })
    };
    assert_ne!(index, 0);
    let mut config = NetworkConfig::new(dir.path().into());
    config.allow_loopback_tests = true;
    config.fixed_interfaces = Some(vec![Interface {
        name: "fixture".into(),
        hardware_port: "review".into(),
        index,
        ipv4: "127.0.0.1".into(),
        ipv6: vec![],
        gateway: String::new(),
        dns: vec![],
        network: String::new(),
        epoch: 0,
        cellular: false,
    }]);
    let manager = DownloadManager::new(Network::new(config).unwrap());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/artifact", listener.local_addr().unwrap());
    let cancel = CancellationToken::new();
    let token = cancel.clone();
    let server = tokio::spawn(async move {
        let body = Arc::new(b"encoded-body".to_vec());
        loop {
            let incoming = tokio::select! {_ = token.cancelled()=>break,r=listener.accept()=>r};
            let Ok((mut stream, _)) = incoming else {
                break;
            };
            let body = body.clone();
            tokio::spawn(async move {
                let mut request = Vec::new();
                let mut chunk = [0u8; 1024];
                while !request.windows(4).any(|v| v == b"\r\n\r\n") {
                    let Ok(n) = stream.read(&mut chunk).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    request.extend_from_slice(&chunk[..n]);
                    if request.len() > 16384 {
                        return;
                    }
                }
                let range = String::from_utf8_lossy(&request)
                    .lines()
                    .find_map(|line| {
                        line.to_ascii_lowercase()
                            .strip_prefix("range: bytes=")
                            .map(str::to_owned)
                    })
                    .unwrap();
                let (start, end) = range.trim().split_once('-').unwrap();
                let start = start.parse::<usize>().unwrap();
                let end = end.parse::<usize>().unwrap();
                let extra = if (start, end) == (0, 0) {
                    ""
                } else {
                    "Content-Encoding: identity\r\nContent-Encoding: gzip\r\n"
                };
                let headers = format!(
                    "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {start}-{end}/{}\r\nContent-Length: {}\r\nETag: \"stable\"\r\n{extra}Connection: close\r\n\r\n",
                    body.len(),
                    end - start + 1
                );
                if stream.write_all(headers.as_bytes()).await.is_ok() {
                    let _ = stream.write_all(&body[start..=end]).await;
                }
                let _ = stream.shutdown().await;
            });
        }
    });
    let output = dir.path().join("artifact.bin");
    let job = manager
        .start(DownloadRequest {
            url,
            output: output.to_string_lossy().into(),
            streams: 2,
            sha256: None,
            expected_representation: None,
            resumable: false,
        })
        .await
        .unwrap();
    let done = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let job = manager.get(&job.id).unwrap();
            if ["completed", "cancelled", "failed"].contains(&job.state.as_str()) {
                return job;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    cancel.cancel();
    server.await.unwrap();
    assert_eq!(
        done.state, "failed",
        "encoded response was accepted and published: {done:?}"
    );
    assert!(!output.exists());
}
