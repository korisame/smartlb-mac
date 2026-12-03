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

const DASHBOARD: &str = r##"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>SmartLB · Live Dashboard</title>
<style>
:root{
  --bg:#0b1018;--surface:#121926;--surface-2:#172030;--border:rgba(255,255,255,.09);
  --text:#f0f4fa;--muted:#93a4bc;--dim:#6f8099;--accent:#3b82f6;--accent-2:#38bdf8;
  --good:#22c55e;--warn:#f59e0b;--bad:#ef4444;--kofi:#ff5e5b;
  --up:#38bdf8;--down:#3b82f6;
}
@media (prefers-color-scheme:light){
  :root{
    --bg:#f5f7fb;--surface:#ffffff;--surface-2:#eef2f8;--border:rgba(15,23,42,.10);
    --text:#0f172a;--muted:#475569;--dim:#64748b;--accent:#0d6efd;--accent-2:#0284c7;
    --good:#15803d;--warn:#b45309;--bad:#dc2626;--kofi:#e11d48;
    --up:#0284c7;--down:#0d6efd;
  }
}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);font:14px/1.5 -apple-system,BlinkMacSystemFont,"SF Pro Text",system-ui,sans-serif;-webkit-font-smoothing:antialiased}
.wrap{max-width:1120px;margin:0 auto;padding:24px 20px 44px}
header{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:14px;padding-bottom:18px;border-bottom:1px solid var(--border);margin-bottom:20px}
.brand{display:flex;align-items:center;gap:12px}
.logo{width:38px;height:38px;border-radius:10px;background:linear-gradient(135deg,#0d6efd,#38bdf8);display:grid;place-items:center;color:#fff;flex-shrink:0}
.title-row{display:flex;align-items:center;gap:8px;flex-wrap:wrap}
h1{font-size:20px;line-height:1.2;margin:0;font-weight:700;letter-spacing:-.02em}
.subtitle{font-size:12.5px;color:var(--muted);margin-top:2px}
.pill{display:inline-flex;align-items:center;gap:6px;padding:3px 9px;border-radius:999px;font-size:11.5px;font-weight:600;border:1px solid var(--border);background:var(--surface);color:var(--muted);font-variant-numeric:tabular-nums}
.pill.good{color:var(--good);border-color:color-mix(in srgb,var(--good) 35%,transparent)}
.pill.warn{color:var(--warn);border-color:color-mix(in srgb,var(--warn) 35%,transparent)}
.pill.bad{color:var(--bad);border-color:color-mix(in srgb,var(--bad) 35%,transparent)}
.dot{width:7px;height:7px;border-radius:50%;background:currentColor}
.controls{display:flex;align-items:center;gap:8px;flex-wrap:wrap}
.lang-btn{appearance:none;border:1px solid var(--border);background:var(--surface);color:var(--text);padding:5px 10px;border-radius:8px;font:600 12px/1 inherit;cursor:pointer}
.lang-btn:hover{border-color:var(--accent)}
.kpis{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px;margin-bottom:16px}
@media (max-width:860px){.kpis{grid-template-columns:repeat(2,minmax(0,1fr))}}
@media (max-width:480px){.kpis{grid-template-columns:1fr}}
.card{background:var(--surface);border:1px solid var(--border);border-radius:12px;padding:14px 16px}
.kpi-label{font-size:11.5px;color:var(--muted);font-weight:600;margin-bottom:6px}
.kpi-val{font-size:22px;font-weight:700;letter-spacing:-.02em;font-variant-numeric:tabular-nums;line-height:1.15}
.kpi-sub{font-size:12px;color:var(--dim);margin-top:5px;font-variant-numeric:tabular-nums}
.panels{display:grid;grid-template-columns:1.45fr 1fr;gap:12px;margin-bottom:16px}
@media (max-width:860px){.panels{grid-template-columns:1fr}}
.panel-head{display:flex;align-items:center;justify-content:space-between;gap:10px;margin-bottom:10px}
.panel-title{font-size:13.5px;font-weight:700}
.panel-meta{font-size:12px;color:var(--muted);font-variant-numeric:tabular-nums}
.spark-box{background:var(--surface-2);border:1px solid var(--border);border-radius:10px;padding:8px 10px}
.spark-svg{display:block;width:100%;height:112px}
.legend{display:flex;flex-wrap:wrap;gap:12px;margin-top:8px;font-size:12px;color:var(--muted);font-variant-numeric:tabular-nums}
.legend-item{display:inline-flex;align-items:center;gap:6px}
.swatch{width:10px;height:10px;border-radius:3px;display:inline-block}
.split-track{height:14px;border-radius:999px;background:var(--surface-2);border:1px solid var(--border);overflow:hidden;display:flex;margin:10px 0 12px}
.split-seg{height:100%;transition:width .25s ease}
.ifaces-head{display:flex;align-items:center;justify-content:space-between;gap:10px;margin:18px 0 10px}
.ifaces-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(290px,1fr));gap:12px}
.iface-top{display:flex;align-items:flex-start;justify-content:space-between;gap:10px;margin-bottom:10px}
.iface-name{font-size:15px;font-weight:700;line-height:1.25}
.iface-dev{font-size:12px;color:var(--dim);font-family:ui-monospace,SFMono-Regular,Menlo,monospace}
.iface-reason{font-size:12px;color:var(--muted);margin-bottom:12px;min-height:18px}
.stats-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:8px 12px;border-top:1px solid var(--border);padding-top:10px;font-variant-numeric:tabular-nums}
.stat-k{font-size:11px;color:var(--dim)}
.stat-v{font-size:13px;font-weight:600;color:var(--text)}
.banner{display:none;padding:11px 14px;border-radius:10px;margin-bottom:14px;border:1px solid color-mix(in srgb,var(--bad) 45%,transparent);background:color-mix(in srgb,var(--bad) 12%,var(--surface));color:var(--text);font-size:13px}
footer{margin-top:24px;padding-top:16px;border-top:1px solid var(--border);display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:12px;font-size:12px;color:var(--muted)}
.foot-links{display:flex;align-items:center;gap:14px;flex-wrap:wrap}
a{color:var(--accent-2);text-decoration:none;font-weight:600}
a:hover{text-decoration:underline}
.kofi{color:var(--kofi)}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div class="brand">
      <div class="logo" aria-hidden="true">
        <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">
          <path d="M5 12h6l2-5 3 10 2-5h2"/><circle cx="5" cy="12" r="1.5" fill="currentColor"/><circle cx="19" cy="12" r="1.5" fill="currentColor"/>
        </svg>
      </div>
      <div>
        <div class="title-row">
          <h1>SmartLB</h1>
          <span class="pill" id="version-pill">v-</span>
          <span class="pill" id="guard-pill"><span class="dot"></span><span id="guard-text">Route Guard</span></span>
        </div>
        <div class="subtitle" id="subtitle">Connecting to local engine...</div>
      </div>
    </div>
    <div class="controls">
      <span class="pill good" id="live-pill"><span class="dot"></span><span id="live-text">Live · 3s</span></span>
      <button type="button" class="lang-btn" id="lang-btn">EN / IT</button>
    </div>
  </header>

  <div class="banner" id="err-banner"></div>

  <section class="kpis">
    <div class="card">
      <div class="kpi-label" id="lbl-speed">Live Aggregate Throughput</div>
      <div class="kpi-val" id="kpi-speed">0.0 / 0.0 Mbps</div>
      <div class="kpi-sub" id="kpi-cap">Observed cap: measuring</div>
    </div>
    <div class="card">
      <div class="kpi-label" id="lbl-links">Eligible Uplinks</div>
      <div class="kpi-val" id="kpi-links">0 / 0</div>
      <div class="kpi-sub" id="kpi-flows">0 active flows</div>
    </div>
    <div class="card">
      <div class="kpi-label" id="lbl-vol">Session Traffic</div>
      <div class="kpi-val" id="kpi-vol">0.0 MiB</div>
      <div class="kpi-sub" id="kpi-rel">0 succeeded · 0 failed</div>
    </div>
    <div class="card">
      <div class="kpi-label" id="lbl-strat">Scheduler & Policy</div>
      <div class="kpi-val" id="kpi-strat">-</div>
      <div class="kpi-sub" id="kpi-hedge">0 hedge wins · 0 recovered</div>
    </div>
  </section>

  <section class="panels">
    <div class="card">
      <div class="panel-head">
        <div class="panel-title" id="lbl-spark">Aggregate Throughput (Last 60 Samples)</div>
        <div class="panel-meta" id="spark-peak">Peak: 0.0 Mbps</div>
      </div>
      <div class="spark-box">
        <svg class="spark-svg" id="spark-svg" viewBox="0 0 600 120" preserveAspectRatio="none"></svg>
      </div>
      <div class="legend">
        <span class="legend-item"><span class="swatch" style="background:var(--down)"></span><span id="leg-down">Download Mbps</span></span>
        <span class="legend-item"><span class="swatch" style="background:var(--up)"></span><span id="leg-up">Upload Mbps</span></span>
      </div>
    </div>

    <div class="card">
      <div class="panel-head">
        <div class="panel-title" id="lbl-split">Multi-Link Traffic Split</div>
        <div class="panel-meta" id="split-mode">By bytes</div>
      </div>
      <div class="split-track" id="split-track"></div>
      <div class="legend" id="split-legend"></div>
    </div>
  </section>

  <div class="ifaces-head">
    <div class="panel-title" id="lbl-ifaces">Network Interfaces</div>
    <div class="panel-meta" id="iface-count">0 detected</div>
  </div>
  <section class="ifaces-grid" id="ifaces-grid"></section>

  <footer>
    <div id="foot-note">A single encrypted flow stays pinned to its chosen uplink. Raw UDP/QUIC and non-proxy apps bypass SmartLB.</div>
    <div class="foot-links">
      <a href="https://github.com/korisame/smartlb-mac" target="_blank" rel="noopener noreferrer">GitHub</a>
      <a class="kofi" href="https://ko-fi.com/shaungori" target="_blank" rel="noopener noreferrer" id="kofi-link">Support on Ko-fi</a>
    </div>
  </footer>
</div>

<script>
const I18N = {
  en: {
    subtitle: (s) => "Engine " + s.engine + " · pid " + s.pid + (s.ssid ? " · Wi-Fi " + s.ssid : ""),
    guardOn: "Route Guard active",
    guardOff: "Route Guard off",
    live: "Live · 3s",
    offline: "Disconnected",
    err: "Engine unreachable. Route protection keeps your direct native route usable.",
    lblSpeed: "Live Aggregate Throughput",
    cap: (d, u) => "Observed cap: " + d + " / " + u,
    measuring: "measuring",
    lblLinks: "Eligible Uplinks",
    flows: (n) => n + (n === 1 ? " active flow" : " active flows"),
    lblVol: "Session Traffic",
    rel: (ok, fail) => ok + " succeeded · " + fail + " failed",
    lblStrat: "Scheduler & Policy",
    hedge: (h, r) => h + " hedge wins · " + r + " recovered",
    lblSpark: "Aggregate Throughput (Last 60 Samples)",
    peak: (p) => "Peak: " + p.toFixed(1) + " Mbps",
    legDown: "Download Mbps",
    legUp: "Upload Mbps",
    lblSplit: "Multi-Link Traffic Split",
    splitMode: "Share by bytes",
    splitEmpty: "Waiting for routed traffic...",
    lblIfaces: "Network Interfaces",
    detected: (n) => n + " detected",
    ready: "Eligible for automatic traffic",
    standby: "Standby failover uplink",
    quarantined: "Temporarily quarantined",
    rttJitter: "RTT / Jitter",
    loss: "Packet Loss",
    capObs: "Observed Cap ↓ / ↑",
    loadNow: "Recent Load ↓ / ↑",
    flowsVol: "Flows · Volume",
    shareRetry: "Traffic Share · Retry",
    foot: "A single encrypted flow stays pinned to its chosen uplink. Raw UDP/QUIC and non-proxy apps bypass SmartLB.",
    kofi: "Support on Ko-fi"
  },
  it: {
    subtitle: (s) => "Motore " + s.engine + " · pid " + s.pid + (s.ssid ? " · Wi-Fi " + s.ssid : ""),
    guardOn: "Protezione rotta attiva",
    guardOff: "Protezione disattiva",
    live: "Live · 3s",
    offline: "Disconnesso",
    err: "Motore non raggiungibile. La protezione mantiene disponibile la rotta diretta.",
    lblSpeed: "Velocità Aggregata Attuale",
    cap: (d, u) => "Capacità osservata: " + d + " / " + u,
    measuring: "in misura",
    lblLinks: "Rete Idonee",
    flows: (n) => n + (n === 1 ? " flusso attivo" : " flussi attivi"),
    lblVol: "Traffico Sessione",
    rel: (ok, fail) => ok + " riuscite · " + fail + " fallite",
    lblStrat: "Strategia e Scheduler",
    hedge: (h, r) => h + " hedge vinti · " + r + " recuperi",
    lblSpark: "Andamento Velocità (Ultimi 60 Campioni)",
    peak: (p) => "Picco: " + p.toFixed(1) + " Mbps",
    legDown: "Download Mbps",
    legUp: "Upload Mbps",
    lblSplit: "Ripartizione Multi-Link",
    splitMode: "Quota per byte",
    splitEmpty: "In attesa di traffico instradato...",
    lblIfaces: "Interfacce di Rete",
    detected: (n) => n + " rilevate",
    ready: "Idonea per traffico automatico",
    standby: "Standby per failover",
    quarantined: "In quarantena temporanea",
    rttJitter: "RTT / Jitter",
    loss: "Perdita Pacchetti",
    capObs: "Capacità Osservata ↓ / ↑",
    loadNow: "Carico Recente ↓ / ↑",
    flowsVol: "Flussi · Volume",
    shareRetry: "Quota · Retry",
    foot: "Una singola connessione cifrata resta sulla propria rete. UDP/QUIC e app che ignorano il proxy restano diretti.",
    kofi: "Supporta su Ko-fi"
  }
};
const PALETTE = ["#3b82f6","#22c55e","#f59e0b","#38bdf8","#a855f7","#ec4899"];
const MAX_PTS = 60;
const historyDown = [];
const historyUp = [];
let lang = localStorage.getItem("smartlb_dash_lang") || ((navigator.language || "").toLowerCase().startsWith("it") ? "it" : "en");
let lastStatus = null;

function fmtBytes(b) {
  const n = Number(b || 0);
  if (n >= 1073741824) return (n / 1073741824).toFixed(2) + " GiB";
  return (n / 1048576).toFixed(1) + " MiB";
}
function fmtCap(val, known, t) {
  return known ? Number(val || 0).toFixed(1) + " Mbps" : t.measuring;
}
function healthClass(i) {
  if (i.quarantined || i.health === "down") return "bad";
  if (i.standby || i.health !== "healthy") return "warn";
  return "good";
}
function el(tag, cls, txt) {
  const node = document.createElement(tag);
  if (cls) node.className = cls;
  if (txt !== undefined) node.textContent = txt;
  return node;
}
function drawSparkline(t) {
  const svg = document.getElementById("spark-svg");
  svg.replaceChildren();
  const w = 600, h = 120, pad = 8;
  const peak = Math.max(1, ...historyDown, ...historyUp);
  document.getElementById("spark-peak").textContent = t.peak(peak);
  const ns = "http://www.w3.org/2000/svg";
  for (let g = 1; g <= 3; g++) {
    const y = pad + ((h - pad * 2) * g) / 4;
    const line = document.createElementNS(ns, "line");
    line.setAttribute("x1", "0"); line.setAttribute("x2", String(w));
    line.setAttribute("y1", String(y)); line.setAttribute("y2", String(y));
    line.setAttribute("stroke", "currentColor"); line.setAttribute("stroke-opacity", "0.08");
    svg.appendChild(line);
  }
  const makePoints = (arr) => {
    if (arr.length === 0) return "";
    if (arr.length === 1) {
      const y = h - pad - ((arr[0] / peak) * (h - pad * 2));
      return "0," + y.toFixed(1) + " " + w + "," + y.toFixed(1);
    }
    return arr.map((v, idx) => {
      const x = (idx / (MAX_PTS - 1)) * w;
      const y = h - pad - ((v / peak) * (h - pad * 2));
      return x.toFixed(1) + "," + y.toFixed(1);
    }).join(" ");
  };
  const addLine = (arr, color, fillOp) => {
    const pts = makePoints(arr);
    if (!pts) return;
    if (arr.length > 1 && fillOp > 0) {
      const poly = document.createElementNS(ns, "polygon");
      const lastX = ((arr.length - 1) / (MAX_PTS - 1)) * w;
      poly.setAttribute("points", "0," + (h - pad) + " " + pts + " " + lastX.toFixed(1) + "," + (h - pad));
      poly.setAttribute("fill", color);
      poly.setAttribute("fill-opacity", String(fillOp));
      svg.appendChild(poly);
    }
    const line = document.createElementNS(ns, "polyline");
    line.setAttribute("points", pts);
    line.setAttribute("fill", "none");
    line.setAttribute("stroke", color);
    line.setAttribute("stroke-width", "2.4");
    line.setAttribute("stroke-linejoin", "round");
    line.setAttribute("stroke-linecap", "round");
    svg.appendChild(line);
  };
  addLine(historyUp, "var(--up)", 0.10);
  addLine(historyDown, "var(--down)", 0.16);
}
function applyStaticText(t) {
  document.documentElement.lang = lang;
  document.getElementById("lang-btn").textContent = lang === "en" ? "IT" : "EN";
  document.getElementById("lbl-speed").textContent = t.lblSpeed;
  document.getElementById("lbl-links").textContent = t.lblLinks;
  document.getElementById("lbl-vol").textContent = t.lblVol;
  document.getElementById("lbl-strat").textContent = t.lblStrat;
  document.getElementById("lbl-spark").textContent = t.lblSpark;
  document.getElementById("leg-down").textContent = t.legDown;
  document.getElementById("leg-up").textContent = t.legUp;
  document.getElementById("lbl-split").textContent = t.lblSplit;
  document.getElementById("split-mode").textContent = t.splitMode;
  document.getElementById("lbl-ifaces").textContent = t.lblIfaces;
  document.getElementById("foot-note").textContent = t.foot;
  document.getElementById("kofi-link").textContent = t.kofi;
}
function render(s) {
  const t = I18N[lang] || I18N.en;
  applyStaticText(t);
  document.getElementById("err-banner").style.display = "none";
  const livePill = document.getElementById("live-pill");
  livePill.className = "pill good";
  document.getElementById("live-text").textContent = t.live;
  document.getElementById("version-pill").textContent = "v" + (s.version || "?");
  document.getElementById("subtitle").textContent = t.subtitle(s);

  const rp = s.route_protection || {};
  const gp = document.getElementById("guard-pill");
  gp.className = "pill " + (rp.active ? "good" : (rp.enabled ? "warn" : ""));
  document.getElementById("guard-text").textContent = rp.active ? t.guardOn : (rp.reason || t.guardOff);

  const ifaces = Array.isArray(s.ifaces) ? s.ifaces : [];
  let sumDown = 0, sumUp = 0, capDown = 0, capUp = 0, anyCapD = false, anyCapU = false, flows = 0, elig = 0;
  for (const i of ifaces) {
    sumDown += Number(i.down_mbps || 0);
    sumUp += Number(i.up_mbps || 0);
    if (i.down_bandwidth_known) { capDown += Number(i.down_bw_mbps || 0); anyCapD = true; }
    if (i.up_bandwidth_known) { capUp += Number(i.up_bw_mbps || 0); anyCapU = true; }
    flows += Number(i.active_flows || 0);
    if (i.automatic_eligible) elig += 1;
  }
  document.getElementById("kpi-speed").textContent = "↓ " + sumDown.toFixed(1) + " · ↑ " + sumUp.toFixed(1) + " Mbps";
  document.getElementById("kpi-cap").textContent = t.cap(anyCapD ? capDown.toFixed(0) + " Mbps" : t.measuring, anyCapU ? capUp.toFixed(0) + " Mbps" : t.measuring);
  document.getElementById("kpi-links").textContent = elig + " / " + ifaces.length;
  document.getElementById("kpi-flows").textContent = t.flows(flows);
  const tel = s.telemetry || {};
  const totBytes = Number(tel.down_bytes || 0) + Number(tel.up_bytes || 0);
  document.getElementById("kpi-vol").textContent = fmtBytes(totBytes);
  document.getElementById("kpi-rel").textContent = t.rel(tel.successes || 0, tel.failures || 0);
  document.getElementById("kpi-strat").textContent = (s.strategy || "-") + " · " + (s.scheduler || "-");
  document.getElementById("kpi-hedge").textContent = t.hedge(tel.hedge_wins || 0, tel.recovered || 0);

  drawSparkline(t);

  const track = document.getElementById("split-track");
  const leg = document.getElementById("split-legend");
  track.replaceChildren();
  leg.replaceChildren();
  let totalShare = 0;
  ifaces.forEach((i, idx) => {
    const pct = Math.max(0, Number(i.bytes_share_pct || 0));
    totalShare += pct;
    const color = PALETTE[idx % PALETTE.length];
    if (pct > 0) {
      const seg = el("div", "split-seg");
      seg.style.width = pct.toFixed(1) + "%";
      seg.style.background = color;
      track.appendChild(seg);
    }
    const item = el("span", "legend-item");
    const sw = el("span", "swatch");
    sw.style.background = color;
    item.appendChild(sw);
    item.appendChild(el("span", "", (i.hardware_port || i.name) + " " + pct.toFixed(0) + "%"));
    leg.appendChild(item);
  });
  if (totalShare <= 0) {
    leg.appendChild(el("span", "", t.splitEmpty));
  }

  document.getElementById("iface-count").textContent = t.detected(ifaces.length);
  const grid = document.getElementById("ifaces-grid");
  grid.replaceChildren();
  ifaces.forEach((i) => {
    const card = el("div", "card");
    const top = el("div", "iface-top");
    const left = el("div");
    left.appendChild(el("div", "iface-name", i.hardware_port || i.name));
    left.appendChild(el("div", "iface-dev", i.name));
    const badge = el("span", "pill " + healthClass(i));
    badge.appendChild(el("span", "dot"));
    badge.appendChild(el("span", "", String(i.health || "unknown")));
    top.appendChild(left);
    top.appendChild(badge);
    card.appendChild(top);

    const reasonText = i.quarantined ? (t.quarantined + (i.reason ? " (" + i.reason + ")" : "")) : (i.automatic_eligible ? t.ready : (i.standby ? t.standby : (i.reason || "-")));
    card.appendChild(el("div", "iface-reason", reasonText));

    const stats = el("div", "stats-grid");
    const pairs = [
      [t.rttJitter, Number(i.rtt_ms || 0).toFixed(1) + " ± " + Number(i.jitter_ms || 0).toFixed(1) + " ms"],
      [t.loss, (Number(i.loss || 0) * 100).toFixed(1) + "%"],
      [t.capObs, fmtCap(i.down_bw_mbps, i.down_bandwidth_known, t) + " / " + fmtCap(i.up_bw_mbps, i.up_bandwidth_known, t)],
      [t.loadNow, Number(i.down_mbps || 0).toFixed(1) + " / " + Number(i.up_mbps || 0).toFixed(1) + " Mbps"],
      [t.flowsVol, (i.active_flows || 0) + " · " + fmtBytes(Number(i.down_bytes || 0) + Number(i.up_bytes || 0))],
      [t.shareRetry, Number(i.bytes_share_pct || 0).toFixed(0) + "% (" + Number(i.conn_share_pct || 0).toFixed(0) + "% conn)" + (Number(i.retry_after_ms || 0) > 0 ? " · " + (i.retry_after_ms / 1000).toFixed(0) + "s" : "")]
    ];
    for (const [k, v] of pairs) {
      const cell = el("div");
      cell.appendChild(el("div", "stat-k", k));
      cell.appendChild(el("div", "stat-v", v));
      stats.appendChild(cell);
    }
    card.appendChild(stats);
    grid.appendChild(card);
  });
}
document.getElementById("lang-btn").addEventListener("click", () => {
  lang = lang === "en" ? "it" : "en";
  localStorage.setItem("smartlb_dash_lang", lang);
  if (lastStatus) render(lastStatus);
  else applyStaticText(I18N[lang]);
});
async function update() {
  const t = I18N[lang] || I18N.en;
  try {
    const r = await fetch("/status", { cache: "no-store" });
    if (!r.ok) throw new Error("HTTP " + r.status);
    const s = await r.json();
    lastStatus = s;
    const ifaces = Array.isArray(s.ifaces) ? s.ifaces : [];
    const sumD = ifaces.reduce((a, i) => a + Number(i.down_mbps || 0), 0);
    const sumU = ifaces.reduce((a, i) => a + Number(i.up_mbps || 0), 0);
    historyDown.push(sumD);
    historyUp.push(sumU);
    if (historyDown.length > MAX_PTS) historyDown.shift();
    if (historyUp.length > MAX_PTS) historyUp.shift();
    render(s);
  } catch {
    applyStaticText(t);
    document.getElementById("live-pill").className = "pill bad";
    document.getElementById("live-text").textContent = t.offline;
    const b = document.getElementById("err-banner");
    b.textContent = t.err;
    b.style.display = "block";
  }
}
update();
setInterval(update, 3000);
</script>
</body>
</html>"##;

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
