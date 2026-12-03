use crate::{
    download::{DownloadManager, DownloadRequest},
    network::Network,
    telemetry::Telemetry,
};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Path, Request, State},
    http::{HeaderMap, StatusCode, header},
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
};
use serde_json::{Value, json};
use std::{
    io,
    net::SocketAddr,
    path::{Path as FsPath, PathBuf},
    sync::Arc,
};
use tokio_util::sync::CancellationToken;

#[derive(Clone)]
pub struct ApiState {
    pub network: Arc<Network>,
    pub downloads: Arc<DownloadManager>,
    pub stats: Arc<Telemetry>,
    pub token: Arc<String>,
    pub config_dir: PathBuf,
}

pub fn load_token(dir: &FsPath) -> io::Result<String> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    std::fs::create_dir_all(dir)?;
    let path = dir.join("api-token");
    match std::fs::read_to_string(&path) {
        Ok(token) if token.trim().len() >= 32 => {
            let mode = std::fs::metadata(&path)?.permissions().mode();
            if mode & 0o077 != 0 {
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
            }
            Ok(token.trim().into())
        }
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid existing API token",
        )),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            use std::io::Write;
            let token = format!(
                "{}{}",
                uuid::Uuid::new_v4().simple(),
                uuid::Uuid::new_v4().simple()
            );
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)?;
            file.write_all(token.as_bytes())?;
            file.sync_all()?;
            Ok(token)
        }
        Err(e) => Err(e),
    }
}

fn authorized(headers: &HeaderMap, token: &str) -> bool {
    if headers.contains_key(header::ORIGIN) {
        return false;
    }
    if let Some(site) = headers.get("sec-fetch-site")
        && site != "none"
        && site != "same-origin"
    {
        return false;
    }
    let Some(value) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    else {
        return false;
    };
    let Some(supplied) = value.strip_prefix("Bearer ") else {
        return false;
    };
    if supplied.len() != token.len() {
        return false;
    }
    supplied
        .as_bytes()
        .iter()
        .zip(token.as_bytes())
        .fold(0u8, |acc, (a, b)| acc | (a ^ b))
        == 0
}

fn allowed_host_header(raw: &str) -> bool {
    let host = raw.trim();
    if let Some(rest) = host.strip_prefix('[') {
        let Some((addr, after)) = rest.split_once(']') else {
            return false;
        };
        if addr != "::1" {
            return false;
        }
        return after.is_empty()
            || after
                .strip_prefix(':')
                .and_then(|p| p.parse::<u16>().ok())
                .is_some_and(|p| p > 0);
    }
    if host.eq_ignore_ascii_case("::1") {
        return true;
    }
    let (name, port_ok) = match host.rsplit_once(':') {
        Some((h, port)) => (h, port.parse::<u16>().ok().is_some_and(|p| p > 0)),
        None => (host, true),
    };
    port_ok && (name == "127.0.0.1" || name.eq_ignore_ascii_case("localhost"))
}

async fn validate_host_header(req: Request, next: Next) -> Response {
    if let Some(host) = req
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        && !allowed_host_header(host)
    {
        return StatusCode::FORBIDDEN.into_response();
    }
    next.run(req).await
}

pub fn router(state: ApiState) -> Router {
    Router::new()
        .route("/", get(dashboard))
        .route("/dashboard", get(dashboard))
        .route("/status", get(status))
        .route("/healthz", get(healthz))
        .route("/networks/recheck", post(recheck_networks))
        .route("/downloads", get(list_downloads).post(start_download))
        // An older engine has no such route, so callers cannot accidentally
        // treat an ignored JSON field as a verified representation contract.
        .route("/verified-downloads", post(start_verified_download))
        .route("/downloads/{id}", get(get_download))
        .route("/downloads/{id}/cancel", post(cancel_download))
        .layer(DefaultBodyLimit::max(8192))
        .layer(middleware::from_fn(validate_host_header))
        .with_state(state)
}

pub async fn serve(bind: SocketAddr, state: ApiState, cancel: CancellationToken) -> io::Result<()> {
    if !bind.ip().is_loopback() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "API must bind loopback",
        ));
    }
    let listener = tokio::net::TcpListener::bind(bind).await?;
    axum::serve(listener, router(state))
        .with_graceful_shutdown(cancel.cancelled_owned())
        .await
}

async fn healthz() -> Json<Value> {
    Json(json!({"ok":true,"engine":"rust","version":env!("CARGO_PKG_VERSION")}))
}

async fn recheck_networks(State(state): State<ApiState>, headers: HeaderMap) -> Response {
    if !authorized(&headers, &state.token) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let scheduled = state.network.request_recheck();
    (
        StatusCode::ACCEPTED,
        Json(json!({"scheduled":scheduled,"health_verified":false})),
    )
        .into_response()
}

async fn status(State(state): State<ApiState>) -> Json<Value> {
    let mut route = json!({"enabled":false,"active":false,"reason":"supervisor_not_running"});
    if let Ok(bytes) = tokio::fs::read(state.config_dir.join("native-route-status.json")).await
        && let Ok(value) = serde_json::from_slice::<Value>(&bytes)
    {
        let observed = value
            .get("observed_unix")
            .and_then(Value::as_i64)
            .unwrap_or(0);
        if (0..=5).contains(&(chrono::Utc::now().timestamp() - observed)) {
            route = value;
        }
    }
    let telemetry = state.stats.snapshot();
    let mut links = serde_json::to_value(state.network.snapshot()).unwrap_or_else(|_| json!([]));
    if let Some(rows) = links.as_array_mut() {
        for link in rows {
            let name = link
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            let measured = telemetry.get("ifaces").and_then(|m| m.get(&name));
            if let Some(object) = link.as_object_mut() {
                for key in ["up_bytes", "down_bytes"] {
                    if let Some(total) = object.get(key).cloned() {
                        object.insert(format!("network_{key}"), total);
                    }
                    object.insert(
                        key.into(),
                        measured
                            .and_then(|m| m.get(key))
                            .cloned()
                            .unwrap_or_else(|| json!(0)),
                    );
                }
                for key in ["bytes_share_pct", "conn_share_pct"] {
                    object.insert(
                        key.into(),
                        measured
                            .and_then(|m| m.get(key))
                            .cloned()
                            .unwrap_or(Value::Null),
                    );
                }
            }
        }
    }
    Json(json!({
        "engine":"rust", "version":env!("CARGO_PKG_VERSION"), "pid":std::process::id(),
        "rtt_metric":"https_data_transfer", "route_protection":route,
        "time":chrono::Local::now().to_rfc3339(), "ssid":state.network.ssid(),
        "strategy":state.network.strategy(), "scheduler":"directional_load_with_bounded_exploration", "month":state.network.month(),
        "telemetry_scope":"socks_user_payload", "probe_scope":"socks_monitoring_clients; per-family internal proof state is in ifaces",
        "dns_fallback":telemetry.get("dns_fallback").and_then(Value::as_bool).unwrap_or(false), "ifaces":links, "telemetry":telemetry,
        "capabilities":{"parallel_downloads":true,"automatic_tcp_distribution":true,"automatic_upload_distribution":true,"directional_capacity":true,"system_wide_capture":false,"single_flow_bonding":false,"ipv4":true,"ipv6":true,"udp":false,"native_ui":true}
    }))
}

async fn list_downloads(State(state): State<ApiState>, headers: HeaderMap) -> Response {
    if !authorized(&headers, &state.token) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    Json(state.downloads.list()).into_response()
}
async fn start_download(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(request): Json<DownloadRequest>,
) -> Response {
    if !authorized(&headers, &state.token) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    match state.downloads.start(request).await {
        Ok(job) => (StatusCode::ACCEPTED, Json(job)).into_response(),
        Err(message) => (StatusCode::BAD_REQUEST, Json(json!({"error":message}))).into_response(),
    }
}
async fn start_verified_download(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(request): Json<DownloadRequest>,
) -> Response {
    if !authorized(&headers, &state.token) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    if request.expected_representation.is_none() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error":"expected representation is required"})),
        )
            .into_response();
    }
    match state.downloads.start(request).await {
        Ok(job) => (StatusCode::ACCEPTED, Json(job)).into_response(),
        Err(message) => (StatusCode::BAD_REQUEST, Json(json!({"error":message}))).into_response(),
    }
}
async fn get_download(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    if !authorized(&headers, &state.token) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    match state.downloads.get(&id) {
        Some(job) => Json(job).into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}
async fn cancel_download(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    if !authorized(&headers, &state.token) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    if state.downloads.cancel(&id) {
        Json(json!({"cancelled":true})).into_response()
    } else {
        StatusCode::NOT_FOUND.into_response()
    }
}

async fn dashboard() -> Response {
    let mut response = Html(DASHBOARD).into_response();
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_SECURITY_POLICY, "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'".parse().unwrap());
    headers.insert(header::X_CONTENT_TYPE_OPTIONS, "nosniff".parse().unwrap());
    headers.insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
    response
}

const DASHBOARD: &str = r#"<!doctype html><html lang="it"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>SmartLB</title>
<style>body{margin:40px auto;padding:0 20px;max-width:1000px;background:#111820;color:#e9f0f5;font:16px/1.5 system-ui}h1{font-size:38px}table{width:100%;border-collapse:collapse}td,th{text-align:left;padding:14px;border-bottom:1px solid #344252}.muted{color:#a5bac9}a{color:#63ccee}section{overflow:auto}code{overflow-wrap:anywhere}</style>
<h1>SmartLB</h1><p id="summary">Carico lo stato del motore…</p>
<p>Le nuove connessioni delle app che usano SmartLB vengono distribuite automaticamente tra le reti verificate, in download e upload. Non occorre aprire lo strumento per scaricare un file.</p>
<section><table><thead><tr><th>Connessione</th><th>Stato</th><th>Capacità osservata ↓ / ↑</th><th>Carico recente ↓ / ↑</th><th>Traffico</th></tr></thead><tbody id="links"></tbody></table></section>
<p class="muted">Una singola connessione cifrata resta sulla propria rete. UDP/QUIC e app che ignorano il proxy non sono intercettati. Le misure descrivono il traffico osservato, non la velocità massima della linea.</p><p id="metrics" class="muted"></p>
<script>const rate=(value,known)=>known?(value||0).toFixed(1)+' Mbps':'in misura';
async function update(){try{const r=await fetch('/status',{cache:'no-store'});if(!r.ok)throw Error();const s=await r.json();document.querySelector('#summary').textContent='Motore '+s.engine+' '+s.version+' · '+s.strategy;const body=document.querySelector('#links');body.replaceChildren();for(const i of s.ifaces){const tr=document.createElement('tr');for(const text of [i.hardware_port||i.name,i.health+' · '+(i.automatic_eligible?'disponibile per traffico automatico':i.reason),rate(i.down_bw_mbps,i.down_bandwidth_known)+' / '+rate(i.up_bw_mbps,i.up_bandwidth_known),(i.down_mbps||0).toFixed(1)+' / '+(i.up_mbps||0).toFixed(1)+' Mbps',((i.down_bytes+i.up_bytes)/1048576).toFixed(1)+' MiB']){const td=document.createElement('td');td.textContent=text;tr.append(td)}body.append(tr)}document.querySelector('#metrics').textContent='Connessioni utente riuscite: '+(s.telemetry.successes||0)+' · fallite: '+(s.telemetry.failures||0)}catch{document.querySelector('#summary').textContent='Motore non raggiungibile. La protezione mantiene disponibile la connessione diretta.'}}update();setInterval(update,3000)</script></html>"#;

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn authorization_rejects_cross_site_and_missing_token() {
        let mut h = HeaderMap::new();
        assert!(!authorized(&h, "secret"));
        h.insert(header::AUTHORIZATION, "Bearer secret".parse().unwrap());
        assert!(authorized(&h, "secret"));
        h.insert(header::ORIGIN, "https://evil.example".parse().unwrap());
        assert!(!authorized(&h, "secret"));
    }
    #[test]
    fn token_is_private_and_persistent() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let a = load_token(dir.path()).unwrap();
        assert!(a.len() >= 64);
        assert_eq!(a, load_token(dir.path()).unwrap());
        assert_eq!(
            std::fs::metadata(dir.path().join("api-token"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }

    #[tokio::test]
    async fn real_http_api_requires_token_and_rejects_cross_site_mutations() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = crate::model::NetworkConfig::new(dir.path().into());
        config.allow_loopback_tests = true;
        config.fixed_interfaces = Some(vec![]);
        let network = Network::new(config).unwrap();
        let downloads = DownloadManager::new(network.clone());
        let state = ApiState {
            network,
            downloads: downloads.clone(),
            stats: Telemetry::new(),
            token: Arc::new("test-only-private-token".into()),
            config_dir: dir.path().into(),
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, router(state)).await });
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let status: Value = client
            .get(format!("{base}/status"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(status["engine"], "rust");
        assert_eq!(status["telemetry_scope"], "socks_user_payload");
        assert!(!status.to_string().contains("test-only-private-token"));
        assert_eq!(
            client
                .post(format!("{base}/networks/recheck"))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            client
                .post(format!("{base}/networks/recheck"))
                .bearer_auth("test-only-private-token")
                .header("Origin", "https://untrusted.test")
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED
        );
        for (attempt, scheduled) in [(0, true), (1, false)] {
            let response = client
                .post(format!("{base}/networks/recheck"))
                .bearer_auth("test-only-private-token")
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::ACCEPTED, "attempt {attempt}");
            let body: Value = response.json().await.unwrap();
            assert_eq!(body["scheduled"], scheduled);
            assert_eq!(body["health_verified"], false);
        }
        assert_eq!(
            client
                .get(format!("{base}/downloads"))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            client
                .get(format!("{base}/downloads"))
                .bearer_auth("test-only-private-token")
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
        let output = dir.path().join("must-not-be-created");
        let request = json!({"url":"https://example.test/file","output":output,"streams":2});
        assert_eq!(
            client
                .post(format!("{base}/downloads"))
                .bearer_auth("test-only-private-token")
                .header("Origin", "https://untrusted.test")
                .json(&request)
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED
        );
        assert!(downloads.list().is_empty());
        assert!(!output.exists());
        assert_eq!(
            client
                .post(format!("{base}/downloads"))
                .bearer_auth("test-only-private-token")
                .json(&json!({"url":"https://example.test/file","output":output,"streams":17}))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::BAD_REQUEST
        );
        assert!(downloads.list().is_empty());
        downloads.close_and_cancel_all();
        assert_eq!(
            client
                .post(format!("{base}/downloads"))
                .bearer_auth("test-only-private-token")
                .json(&request)
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::BAD_REQUEST
        );
        assert!(downloads.list().is_empty());
        server.abort();
    }
    #[tokio::test]
    async fn host_header_blocks_dns_rebinding_and_allows_loopback() {
        for ok in [
            "127.0.0.1",
            "127.0.0.1:8473",
            "localhost",
            "localhost:8473",
            "[::1]:8473",
            "::1",
        ] {
            assert!(allowed_host_header(ok), "{ok}");
        }
        for bad in [
            "evil.com",
            "evil.com:8473",
            "127.0.0.1.evil.com",
            "localhost.evil.com",
            "127.0.0.1:0",
            "",
        ] {
            assert!(!allowed_host_header(bad), "{bad}");
        }
        let dir = tempfile::tempdir().unwrap();
        let mut config = crate::model::NetworkConfig::new(dir.path().into());
        config.allow_loopback_tests = true;
        config.fixed_interfaces = Some(vec![]);
        let network = Network::new(config).unwrap();
        let downloads = DownloadManager::new(network.clone());
        let state = ApiState {
            network,
            downloads,
            stats: Telemetry::new(),
            token: Arc::new("test-only-private-token".into()),
            config_dir: dir.path().into(),
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, router(state)).await });
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let blocked = client
            .get(format!("{base}/healthz"))
            .header(header::HOST, "rebind.evil.test:8473")
            .send()
            .await
            .unwrap();
        assert_eq!(blocked.status(), StatusCode::FORBIDDEN);
        let ok = client.get(format!("{base}/healthz")).send().await.unwrap();
        assert_eq!(ok.status(), StatusCode::OK);
        server.abort();
    }
}
