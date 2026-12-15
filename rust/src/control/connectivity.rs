//! Authenticated end-to-end HTTPS proof shared by CLI, UI and guard. Uses
//! compiled-in Mozilla roots (webpki-roots) so macOS Keychain / trustd boot
//! delays can never yield an empty RootCertStore; DNS, TLS and payload share
//! five seconds.
use crate::proof;
use serde::Serialize;
use std::{
    sync::Mutex,
    time::{Duration, Instant},
};
use tokio_util::sync::CancellationToken;
const TIMEOUT: Duration = Duration::from_secs(5);
const CLIENT_TTL: Duration = Duration::from_secs(600);
struct CachedClient {
    created: Instant,
    client: reqwest::Client,
}
static DIRECT: Mutex<Option<CachedClient>> = Mutex::new(None);
static SOCKS: Mutex<Option<CachedClient>> = Mutex::new(None);
fn cache_for(proxy: bool) -> &'static Mutex<Option<CachedClient>> {
    if proxy { &SOCKS } else { &DIRECT }
}
pub fn invalidate_client(proxy: bool) {
    *cache_for(proxy).lock().unwrap_or_else(|p| p.into_inner()) = None;
}
#[derive(Clone)]
pub struct Target {
    pub name: String,
    pub url: String,
    pub body: String,
}
#[derive(Clone, Debug, Default, Serialize)]
pub struct ConnectivityResult {
    pub reachable: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub target: String,
    pub elapsed_ms: f64,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub failures: Vec<String>,
}
fn targets() -> Vec<Target> {
    let primary = Target {
        name: "cloudflare-data".into(),
        url: "https://speed.cloudflare.com/__down?bytes=1024".into(),
        body: "0".repeat(1024),
    };
    let [google, apple] = [proof::GOOGLE, proof::APPLE].map(|t| Target {
        name: t.name.into(),
        url: format!("https://{}{}", t.host, t.path),
        body: t.body.into(),
    });
    vec![primary, google, apple]
}
fn builder() -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .tls_built_in_native_certs(false)
        .tls_built_in_webpki_certs(true)
        .min_tls_version(reqwest::tls::Version::TLS_1_2)
        .pool_max_idle_per_host(0)
        .connect_timeout(TIMEOUT)
        .timeout(TIMEOUT)
}
async fn client(proxy: bool) -> Result<reqwest::Client, String> {
    {
        let mut guard = cache_for(proxy).lock().unwrap_or_else(|p| p.into_inner());
        if let Some(entry) = guard.as_ref()
            && entry.created.elapsed() < CLIENT_TTL
        {
            return Ok(entry.client.clone());
        }
        *guard = None;
    }
    let built = tokio::task::spawn_blocking(move || {
        let mut b = builder();
        if proxy {
            b = b
                .proxy(reqwest::Proxy::all("socks5h://127.0.0.1:1080").map_err(|e| e.to_string())?);
        }
        b.build().map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| e.to_string())??;
    *cache_for(proxy).lock().unwrap_or_else(|p| p.into_inner()) = Some(CachedClient {
        created: Instant::now(),
        client: built.clone(),
    });
    Ok(built)
}
pub async fn check(proxy: bool, cancellation: CancellationToken) -> ConnectivityResult {
    let start = Instant::now();
    let prepared = tokio::select! { _ = cancellation.cancelled() => Err("cancelled".into()), c = client(proxy) => c };
    match prepared {
        Ok(client) => {
            let result = check_with_client(client, targets(), cancellation).await;
            if !result.reachable && result.failures.iter().any(|f| is_tls_failure_message(f)) {
                invalidate_client(proxy);
            }
            result
        }
        Err(e) => ConnectivityResult {
            failures: vec![e],
            elapsed_ms: start.elapsed().as_secs_f64() * 1000.,
            ..ConnectivityResult::default()
        },
    }
}
fn is_tls_failure_message(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    ["certificate", "tls", "ssl", "handshake", "issuer"]
        .iter()
        .any(|word| lower.contains(word))
}
fn format_reqwest_error(error: &reqwest::Error) -> String {
    let mut parts = vec![error.to_string()];
    let mut source = std::error::Error::source(error);
    while let Some(part) = source {
        let text = part.to_string();
        if !parts.iter().any(|p| p == &text) {
            parts.push(text);
        }
        source = part.source();
    }
    parts.join(": ")
}
async fn payload(client: reqwest::Client, target: &Target) -> Result<(), String> {
    if target.body.is_empty() || target.body.len() > 4096 {
        return Err("missing or oversized payload contract".into());
    }
    let mut url = url::Url::parse(&target.url).map_err(|e| e.to_string())?;
    if url.scheme() != "https" || url.host_str().is_none() {
        return Err("HTTPS target required".into());
    }
    url.query_pairs_mut()
        .append_pair("smartlb", &uuid::Uuid::new_v4().simple().to_string());
    let mut response = client
        .get(url)
        .header("Cache-Control", "no-cache, no-store")
        .header("Accept-Encoding", "identity")
        .header("User-Agent", "smartlb-connectivity/1")
        .send()
        .await
        .map_err(|e| format_reqwest_error(&e.without_url()))?;
    if response.status() != reqwest::StatusCode::OK {
        return Err(format!("HTTP {}", response.status().as_u16()));
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|e| e.to_string())? {
        if bytes.len() + chunk.len() > target.body.len() {
            return Err("unexpected HTTPS payload".into());
        }
        bytes.extend_from_slice(&chunk);
    }
    if bytes != target.body.as_bytes() {
        return Err("unexpected HTTPS payload".into());
    }
    Ok(())
}
async fn check_with_client(
    client: reqwest::Client,
    targets: Vec<Target>,
    cancel: CancellationToken,
) -> ConnectivityResult {
    check_with_budget(client, targets, cancel, TIMEOUT).await
}
async fn check_with_budget(
    client: reqwest::Client,
    targets: Vec<Target>,
    cancel: CancellationToken,
    budget: Duration,
) -> ConnectivityResult {
    let start = Instant::now();
    let mut out = ConnectivityResult::default();
    if targets.is_empty() {
        out.failures.push("no connectivity targets".into());
        return out;
    }
    async fn attempt(client: reqwest::Client, target: &Target) -> Result<String, String> {
        payload(client, target)
            .await
            .map(|()| target.name.clone())
            .map_err(|e| format!("{}: {e}", target.name))
    }
    let outcome = tokio::select! {
        biased;
        _ = cancel.cancelled() => Err("cancelled"),
        _ = tokio::time::sleep(budget) => Err("connectivity deadline exceeded"),
        winner = proof::first_success(
            &targets, proof::STAGGER, |target| attempt(client.clone(), target), &mut out.failures
        ) => Ok(winner),
    };
    match outcome {
        Ok(Some(name)) => {
            out.reachable = true;
            out.target = name;
            out.failures.clear();
        }
        Ok(None) => {}
        Err(error) => out.failures.push(error.into()),
    }
    out.elapsed_ms = start.elapsed().as_secs_f64() * 1000.;
    out
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };
    async fn fixture(
        response: Vec<u8>,
        trusted: bool,
    ) -> (reqwest::Client, Target, tokio::task::JoinHandle<()>) {
        fixture_with_stall(response, trusted, Duration::ZERO).await
    }
    async fn fixture_with_stall(
        response: Vec<u8>,
        trusted: bool,
        stall: Duration,
    ) -> (reqwest::Client, Target, tokio::task::JoinHandle<()>) {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let server_cert = cert.cert.der().clone();
        let key = tokio_rustls::rustls::pki_types::PrivatePkcs8KeyDer::from(
            cert.signing_key.serialize_der(),
        );
        let config = tokio_rustls::rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![server_cert.clone()], key.into())
            .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            if let Ok(mut tls) = tokio_rustls::TlsAcceptor::from(Arc::new(config))
                .accept(tcp)
                .await
            {
                let mut req = [0; 2048];
                let _ = tls.read(&mut req).await;
                let _ = tls.write_all(&response).await;
                tokio::time::sleep(stall).await;
                let _ = tls.shutdown().await;
            }
        });
        let mut b = builder().tls_built_in_root_certs(false);
        if trusted {
            b = b.add_root_certificate(
                reqwest::Certificate::from_der(server_cert.as_ref()).unwrap(),
            );
        }
        (
            b.build().unwrap(),
            Target {
                name: "local".into(),
                url: format!("https://localhost:{}/proof", address.port()),
                body: "proof".into(),
            },
            task,
        )
    }
    #[tokio::test]
    async fn complete_authenticated_payload_required() {
        for (status, body, trusted, reachable) in [
            ("200 OK", "proof", true, true),
            ("200 OK", "proo", true, false),
            ("200 OK", "proof-extra", true, false),
            ("302 Found", "proof", true, false),
            ("200 OK", "proof", false, false),
        ] {
            let response = format!(
                "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .into_bytes();
            let (c, t, task) = fixture(response, trusted).await;
            let result = check_with_client(c, vec![t], CancellationToken::new()).await;
            assert_eq!(
                result.reachable, reachable,
                "{status} {body} trusted={trusted}"
            );
            task.await.unwrap();
        }
    }
    #[tokio::test]
    async fn stalled_providers_use_only_the_exact_authenticated_fallback() {
        // Accept TCP in the backlog, but never complete either TLS handshake.
        let stalls = [
            TcpListener::bind("127.0.0.1:0").await.unwrap(),
            TcpListener::bind("127.0.0.1:0").await.unwrap(),
        ];
        for (body, reachable) in [("x", true), ("y", false)] {
            let (client, local, task) = fixture(
                format!("HTTP/1.1 200 OK\r\nContent-Length: 1\r\nConnection: close\r\n\r\n{body}")
                    .into_bytes(),
                true,
            )
            .await;
            let mut endpoints = targets();
            for (endpoint, listener) in endpoints.iter_mut().zip(&stalls) {
                endpoint.url = format!(
                    "https://localhost:{}/stall",
                    listener.local_addr().unwrap().port()
                );
            }
            let fallback = endpoints
                .iter_mut()
                .find(|t| t.name == "apple-data")
                .unwrap();
            fallback.url = local.url;
            let result = check_with_budget(
                client,
                endpoints,
                CancellationToken::new(),
                Duration::from_secs(2),
            )
            .await;
            assert_eq!(result.reachable, reachable);
            if reachable {
                assert_eq!(result.target, "apple-data");
                assert!(result.failures.is_empty());
            } else {
                assert!(
                    result
                        .failures
                        .iter()
                        .any(|s| s.contains("unexpected HTTPS payload"))
                );
            }
            task.await.unwrap();
        }
    }
    #[tokio::test]
    async fn truncated_content_length_and_cancel_are_not_success() {
        let (c, t, task) = fixture(
            b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\nConnection: close\r\n\r\nproof".to_vec(),
            true,
        )
        .await;
        assert!(
            !check_with_client(c, vec![t], CancellationToken::new())
                .await
                .reachable
        );
        task.await.unwrap();
        let token = CancellationToken::new();
        token.cancel();
        let (c, t, task) = fixture(vec![], true).await;
        assert!(!check_with_client(c, vec![t], token).await.reachable);
        task.abort();
    }
    #[tokio::test]
    async fn complete_body_shares_the_total_deadline() {
        assert_eq!(TIMEOUT, Duration::from_secs(5));
        let (client, target, task) = fixture_with_stall(
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\npro".to_vec(),
            true,
            Duration::from_secs(5),
        )
        .await;
        let start = Instant::now();
        let result = check_with_budget(
            client,
            vec![target],
            CancellationToken::new(),
            Duration::from_millis(500),
        )
        .await;
        assert!(!result.reachable);
        assert!(result.failures.iter().any(|s| s.contains("deadline")));
        assert!(start.elapsed() < Duration::from_secs(2));
        task.abort();
    }
    #[tokio::test]
    async fn webpki_clients_build_without_native_roots_and_cache_evicts_on_tls_error() {
        let direct = client(false).await.unwrap();
        let _socks = client(true).await.unwrap();
        let first_created = cache_for(false).lock().unwrap().as_ref().unwrap().created;
        let (_c, target, task) = fixture(
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nproof".to_vec(),
            true,
        )
        .await;
        let result = check_with_client(direct, vec![target], CancellationToken::new()).await;
        assert!(!result.reachable);
        assert!(
            result.failures.iter().any(|f| is_tls_failure_message(f)),
            "{:?}",
            result.failures
        );
        invalidate_client(false);
        assert!(cache_for(false).lock().unwrap().is_none());
        let _rebuilt = client(false).await.unwrap();
        let rebuilt_created = cache_for(false).lock().unwrap().as_ref().unwrap().created;
        assert!(rebuilt_created > first_created);
        task.abort();
    }
}
