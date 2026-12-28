use crate::{
    budgets::{BudgetConfig, BudgetManager},
    callshield::{CallShield, CallShieldMode, CallShieldStatus},
    control,
    download::{DownloadManager, DownloadRequest},
    network::{Network, SsidProfile, validate_profiles},
    rules::RuleSet,
    speedtest::{SpeedtestManager, StartError},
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
    collections::BTreeMap,
    io,
    net::SocketAddr,
    path::{Path as FsPath, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio_util::sync::CancellationToken;

#[derive(Clone, Debug)]
pub struct PairingSession {
    code: String,
    expires_at: Instant,
    failed_attempts: u8,
}

#[derive(Clone)]
pub struct ApiState {
    pub network: Arc<Network>,
    pub downloads: Arc<DownloadManager>,
    pub stats: Arc<Telemetry>,
    pub token: Arc<String>,
    pub config_dir: PathBuf,
    pub socks_addr: Option<SocketAddr>,
    pub http_proxy_addr: Option<SocketAddr>,
    pub call_shield: Option<Arc<CallShield>>,
    pub budgets: Option<Arc<BudgetManager>>,
    pub speedtest: Option<Arc<SpeedtestManager>>,
    pub pairing: Arc<Mutex<Option<PairingSession>>>,
}

pub fn load_token(dir: &FsPath) -> io::Result<String> {
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
    if !dir.exists() {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)?;
    }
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
            use std::ffi::CString;
            use std::io::Write;
            use std::os::unix::ffi::OsStrExt;
            let token = format!(
                "{}{}",
                uuid::Uuid::new_v4().simple(),
                uuid::Uuid::new_v4().simple()
            );
            let tmp = dir.join(format!(".api-token-{}.tmp", uuid::Uuid::new_v4().simple()));
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(&tmp)?;
            let write_res = (|| -> io::Result<()> {
                file.write_all(token.as_bytes())?;
                file.sync_all()?;
                Ok(())
            })();
            drop(file);
            if let Err(err) = write_res {
                let _ = std::fs::remove_file(&tmp);
                return Err(err);
            }
            let src = CString::new(tmp.as_os_str().as_bytes())
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid temp path"))?;
            let dst = CString::new(path.as_os_str().as_bytes())
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid token path"))?;
            #[cfg(target_os = "macos")]
            let rc = unsafe { libc::renamex_np(src.as_ptr(), dst.as_ptr(), libc::RENAME_EXCL) };
            #[cfg(not(target_os = "macos"))]
            let rc = unsafe { libc::rename(src.as_ptr(), dst.as_ptr()) };
            if rc != 0 {
                let err = io::Error::last_os_error();
                let _ = std::fs::remove_file(&tmp);
                if err.raw_os_error() == Some(libc::EEXIST) {
                    return load_token(dir);
                }
                return Err(err);
            }
            if let Ok(d) = std::fs::File::open(dir) {
                let _ = d.sync_all();
            }
            Ok(token)
        }
        Err(e) => Err(e),
    }
}

#[derive(Clone, Default, serde::Serialize, serde::Deserialize)]
struct ExtensionOriginsFile {
    #[serde(default)]
    origins: Vec<String>,
    /// Per-extension revocable Bearer tokens keyed by exact origin.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    tokens: BTreeMap<String, String>,
}

pub fn is_extension_origin(raw: &str) -> bool {
    let origin = raw.trim();
    if origin.is_empty() || origin.len() > 128 {
        return false;
    }
    if origin.chars().any(char::is_control) {
        return false;
    }
    let Some(id) = origin
        .strip_prefix("chrome-extension://")
        .or_else(|| origin.strip_prefix("moz-extension://"))
        .or_else(|| origin.strip_prefix("safari-web-extension://"))
    else {
        return false;
    };
    !id.is_empty()
        && id.len() <= 96
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

fn load_extension_origins_file(dir: &FsPath) -> ExtensionOriginsFile {
    let Ok(bytes) = std::fs::read(dir.join("extension-origins.json")) else {
        return ExtensionOriginsFile::default();
    };
    let Ok(parsed) = serde_json::from_slice::<ExtensionOriginsFile>(&bytes) else {
        return ExtensionOriginsFile::default();
    };
    let origins: Vec<String> = parsed
        .origins
        .into_iter()
        .map(|s| s.trim().to_owned())
        .filter(|s| is_extension_origin(s))
        .collect();
    let tokens: BTreeMap<String, String> = parsed
        .tokens
        .into_iter()
        .map(|(k, v)| (k.trim().to_owned(), v.trim().to_owned()))
        .filter(|(k, v)| is_extension_origin(k) && v.len() >= 32 && origins.contains(k))
        .collect();
    ExtensionOriginsFile { origins, tokens }
}

pub fn load_extension_origins(dir: &FsPath) -> Vec<String> {
    load_extension_origins_file(dir).origins
}

pub fn save_extension_origins(dir: &FsPath, origins: &[String]) -> io::Result<()> {
    let existing = load_extension_origins_file(dir);
    let mut set = std::collections::BTreeSet::new();
    for origin in origins {
        let trimmed = origin.trim();
        if !is_extension_origin(trimmed) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid extension origin: {origin:?}"),
            ));
        }
        set.insert(trimmed.to_owned());
    }
    if set.len() > 16 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "at most 16 extension origins may be allowlisted",
        ));
    }
    let clean_tokens: BTreeMap<String, String> = existing
        .tokens
        .into_iter()
        .filter(|(k, _)| set.contains(k))
        .collect();
    let clean = ExtensionOriginsFile {
        origins: set.into_iter().collect(),
        tokens: clean_tokens,
    };
    control::write_private_json_atomic(dir, "extension-origins.json", &clean)
}

fn save_extension_origin_with_token(dir: &FsPath, origin: &str, token: &str) -> io::Result<()> {
    let mut file = load_extension_origins_file(dir);
    if !file.origins.iter().any(|o| o == origin) {
        if file.origins.len() >= 16 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "at most 16 extension origins may be allowlisted",
            ));
        }
        file.origins.push(origin.to_owned());
    }
    file.origins.sort();
    file.origins.dedup();
    file.tokens.insert(origin.to_owned(), token.to_owned());
    control::write_private_json_atomic(dir, "extension-origins.json", &file)
}

fn bearer_value(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
}

fn has_valid_bearer(headers: &HeaderMap, token: &str) -> bool {
    let Some(supplied) = bearer_value(headers) else {
        return false;
    };
    constant_time_eq_str(supplied, token)
}

#[cfg_attr(not(test), allow(dead_code))]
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
    has_valid_bearer(headers, token)
}

fn authorized_request(headers: &HeaderMap, state: &ApiState) -> bool {
    let Some(supplied) = bearer_value(headers) else {
        return false;
    };
    let site = headers.get("sec-fetch-site").and_then(|v| v.to_str().ok());
    if let Some(raw_origin) = headers.get(header::ORIGIN) {
        let Ok(origin) = raw_origin.to_str().map(str::trim) else {
            return false;
        };
        if is_extension_origin(origin) {
            let ext_file = load_extension_origins_file(&state.config_dir);
            if !ext_file.origins.iter().any(|allowed| allowed == origin) {
                return false;
            }
            if let Some(scoped) = ext_file.tokens.get(origin) {
                return constant_time_eq_str(supplied, scoped);
            }
            return constant_time_eq_str(supplied, &state.token);
        }
        if site == Some("same-origin")
            && let Some(host) = headers.get(header::HOST).and_then(|v| v.to_str().ok())
            && allowed_host_header(host)
            && origin.eq_ignore_ascii_case(&format!("http://{}", host.trim()))
        {
            return constant_time_eq_str(supplied, &state.token);
        }
        return false;
    }
    matches!(site, None | Some("none") | Some("same-origin"))
        && constant_time_eq_str(supplied, &state.token)
}

async fn extension_cors(State(state): State<ApiState>, req: Request, next: Next) -> Response {
    let is_pair_complete = req.uri().path() == "/extension/pair/complete";
    let allow_origin = req
        .headers()
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|origin| {
            is_extension_origin(origin)
                && (is_pair_complete
                    || load_extension_origins(&state.config_dir)
                        .iter()
                        .any(|allowed| allowed == origin))
        })
        .map(str::to_owned);
    if req.method() == axum::http::Method::OPTIONS {
        if let Some(origin) = allow_origin
            && let Ok(val) = origin.parse::<header::HeaderValue>()
        {
            let mut resp = StatusCode::NO_CONTENT.into_response();
            let h = resp.headers_mut();
            h.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, val);
            h.insert(header::VARY, header::HeaderValue::from_static("Origin"));
            h.insert(
                header::ACCESS_CONTROL_ALLOW_METHODS,
                header::HeaderValue::from_static("GET, POST, PUT, OPTIONS"),
            );
            h.insert(
                header::ACCESS_CONTROL_ALLOW_HEADERS,
                header::HeaderValue::from_static("Authorization, Content-Type"),
            );
            h.insert(
                header::ACCESS_CONTROL_MAX_AGE,
                header::HeaderValue::from_static("600"),
            );
            return resp;
        }
        return StatusCode::FORBIDDEN.into_response();
    }
    let mut resp = next.run(req).await;
    if let Some(origin) = allow_origin
        && let Ok(val) = origin.parse::<header::HeaderValue>()
    {
        let h = resp.headers_mut();
        h.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, val);
        h.insert(header::VARY, header::HeaderValue::from_static("Origin"));
    }
    resp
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
    let valid = req
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .is_some_and(allowed_host_header);
    if !valid {
        return StatusCode::FORBIDDEN.into_response();
    }
    next.run(req).await
}

pub fn router(state: ApiState) -> Router {
    Router::new()
        .route("/", get(dashboard))
        .route("/dashboard", get(dashboard))
        .route("/status", get(status))
        .route("/timeline", get(get_timeline))
        .route("/call-shield", get(get_call_shield).post(set_call_shield))
        .route("/budgets", get(get_budgets).put(put_budgets))
        .route("/rules", get(get_rules).put(put_rules))
        .route("/profiles", get(get_profiles).put(put_profiles))
        .route("/speedtest", get(get_speedtest).post(start_speedtest))
        .route("/speedtest/cancel", post(cancel_speedtest))
        .route("/extension/pair/start", post(start_extension_pair))
        .route("/extension/pair/complete", post(complete_extension_pair))
        .route("/proxy.pac", get(proxy_pac))
        .route("/healthz", get(healthz))
        .route("/networks/recheck", post(recheck_networks))
        .route("/downloads", get(list_downloads).post(start_download))
        // An older engine has no such route, so callers cannot accidentally
        // treat an ignored JSON field as a verified representation contract.
        .route("/verified-downloads", post(start_verified_download))
        .route("/downloads/{id}", get(get_download))
        .route("/downloads/{id}/pause", post(pause_download))
        .route("/downloads/{id}/resume", post(resume_download))
        .route("/downloads/{id}/cancel", post(cancel_download))
        .layer(DefaultBodyLimit::max(8192))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            extension_cors,
        ))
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

async fn proxy_pac(State(state): State<ApiState>) -> Response {
    let socks = state
        .socks_addr
        .unwrap_or_else(|| SocketAddr::from(([127, 0, 0, 1], 1080)));
    let fallback_route = match state.http_proxy_addr {
        Some(http) => format!("SOCKS5 {socks}; PROXY {http}; DIRECT"),
        None => format!("SOCKS5 {socks}; DIRECT"),
    };
    let pac = format!(
        "function FindProxyForURL(url, host) {{\n  var h = (host || '').toLowerCase();\n  var u = h.replace(/^\\[|\\]$/g, '');\n  if (\n    isPlainHostName(h) ||\n    h === 'localhost' ||\n    shExpMatch(h, '*.local') ||\n    shExpMatch(h, '*.internal') ||\n    isInNet(h, '127.0.0.0', '255.0.0.0') ||\n    isInNet(h, '10.0.0.0', '255.0.0.0') ||\n    isInNet(h, '172.16.0.0', '255.240.0.0') ||\n    isInNet(h, '192.168.0.0', '255.255.0.0') ||\n    isInNet(h, '169.254.0.0', '255.255.0.0') ||\n    u === '::1' ||\n    (u.indexOf(':') !== -1 && (u.indexOf('fe80:') === 0 || u.indexOf('fc') === 0 || u.indexOf('fd') === 0))\n  ) {{\n    return 'DIRECT';\n  }}\n  return '{fallback_route}';\n}}\n"
    );
    (
        [
            (
                header::CONTENT_TYPE,
                "application/x-ns-proxy-autoconfig; charset=utf-8",
            ),
            (header::CACHE_CONTROL, "no-store"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        pac,
    )
        .into_response()
}

async fn recheck_networks(State(state): State<ApiState>, headers: HeaderMap) -> Response {
    if !authorized_request(&headers, &state) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let scheduled = state.network.request_recheck();
    (
        StatusCode::ACCEPTED,
        Json(json!({"scheduled":scheduled,"health_verified":false})),
    )
        .into_response()
}

async fn status(State(state): State<ApiState>, headers: HeaderMap) -> Json<Value> {
    let authed = authorized_request(&headers, &state);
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
    let mut telemetry = state.stats.snapshot();
    let (link_structs, iphone_usb_without_address) = state.network.snapshot_with_diagnostics();
    let ssid = state.network.ssid();
    let cell_policy = state.network.cellular_policy();
    let (recovered_today, hedge_wins_today) = state.stats.daily_recovery_counts();
    let mut call_shield_status = state
        .call_shield
        .as_ref()
        .map(|cs| cs.status())
        .unwrap_or_default();
    let budgets_snap = if authed {
        state
            .budgets
            .as_ref()
            .map(|b| b.snapshot_for(&link_structs, &ssid, cell_policy))
    } else {
        call_shield_status.detected_apps.clear();
        call_shield_status.mic_active = false;
        call_shield_status.reasons.clear();
        if let Some(obj) = telemetry.as_object_mut() {
            obj.insert("top_apps".into(), json!([]));
        }
        None
    };
    let exposed_ssid = if authed { ssid } else { String::new() };
    let mut links = serde_json::to_value(&link_structs).unwrap_or_else(|_| json!([]));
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
    let capabilities = json!({
        "parallel_downloads":true, "automatic_tcp_distribution":true,
        "automatic_upload_distribution":true, "directional_capacity":true,
        "http_connect_proxy":state.http_proxy_addr.is_some(), "proxy_pac":true,
        "bufferbloat_rpm":true, "call_shield":true, "metered_budgets":true,
        "aggregate_speedtest":true, "system_wide_capture":false, "single_flow_bonding":false,
        "ipv4":true, "ipv6":true, "udp":true, "native_ui":true
    });
    Json(json!({
        "engine":"rust", "version":env!("CARGO_PKG_VERSION"), "pid":std::process::id(),
        "socks_proxy":state.socks_addr.map(|a| a.to_string()),
        "http_proxy":state.http_proxy_addr.map(|a| a.to_string()),
        "rtt_metric":"tcp_rtt_verified", "route_protection":route,
        "iphone_usb_without_address":iphone_usb_without_address,
        "time":chrono::Local::now().to_rfc3339(), "ssid":exposed_ssid,
        "strategy":state.network.strategy(), "scheduler":"directional_load_with_bounded_exploration", "month":state.network.month(),
        "active_profile_preset":state.network.active_profile_preset(),
        "cellular_policy":cell_policy,
        "call_shield":call_shield_status,
        "budgets":budgets_snap,
        "recovered_today":recovered_today,
        "hedge_wins_today":hedge_wins_today,
        "recent_events_count":telemetry.get("recent_events_count").and_then(Value::as_u64).unwrap_or(0),
        "telemetry_scope":"socks_user_payload", "probe_scope":"socks_monitoring_clients; per-family internal proof state is in ifaces",
        "dns_fallback":telemetry.get("dns_fallback").and_then(Value::as_bool).unwrap_or(false), "ifaces":links, "telemetry":telemetry,
        "capabilities":capabilities
    }))
}

async fn get_timeline(State(state): State<ApiState>) -> Json<Value> {
    Json(json!(state.stats.timeline()))
}

async fn get_call_shield(
    State(state): State<ApiState>,
    headers: HeaderMap,
) -> Json<CallShieldStatus> {
    let mut st = state
        .call_shield
        .as_ref()
        .map(|cs| cs.status())
        .unwrap_or_default();
    if !authorized_request(&headers, &state) {
        st.detected_apps.clear();
        st.mic_active = false;
        st.reasons.clear();
    }
    Json(st)
}

async fn set_call_shield(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    if !authorized_request(&headers, &state) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let Some(mode) = body
        .get("mode")
        .and_then(Value::as_str)
        .and_then(CallShieldMode::parse)
    else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error":"mode must be auto, on, or off"})),
        )
            .into_response();
    };
    let Some(cs) = &state.call_shield else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"error":"call shield unavailable"})),
        )
            .into_response();
    };
    let cs = cs.clone();
    match tokio::task::spawn_blocking(move || cs.set_mode(mode)).await {
        Ok(Ok(st)) => Json(st).into_response(),
        Ok(Err(err)) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": err.to_string()})),
        )
            .into_response(),
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": "call shield task failed"})),
        )
            .into_response(),
    }
}

async fn get_budgets(State(state): State<ApiState>, headers: HeaderMap) -> Response {
    if !authorized_request(&headers, &state) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let links = state.network.snapshot();
    let ssid = state.network.ssid();
    let policy = state.network.cellular_policy();
    match &state.budgets {
        Some(b) => Json(b.snapshot_for(&links, &ssid, policy)).into_response(),
        None => Json(json!({"day":null,"config":{"rules":{}},"interfaces":{}})).into_response(),
    }
}

async fn put_budgets(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(cfg): Json<BudgetConfig>,
) -> Response {
    if !authorized_request(&headers, &state) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let Some(b) = &state.budgets else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"error":"budgets unavailable"})),
        )
            .into_response();
    };
    if let Err(err) = b.replace_config(cfg) {
        return (StatusCode::BAD_REQUEST, Json(json!({"error": err}))).into_response();
    }
    let links = state.network.snapshot();
    let ssid = state.network.ssid();
    let policy = state.network.cellular_policy();
    Json(b.snapshot_for(&links, &ssid, policy)).into_response()
}

async fn get_rules(State(state): State<ApiState>, headers: HeaderMap) -> Response {
    if !authorized_request(&headers, &state) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    Json(RuleSet::load_user_only(&state.config_dir)).into_response()
}

async fn put_rules(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(rules): Json<RuleSet>,
) -> Response {
    if !authorized_request(&headers, &state) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let dir = state.config_dir.clone();
    match tokio::task::spawn_blocking(move || {
        RuleSet::save_user(&dir, &rules)?;
        Ok::<_, io::Error>(RuleSet::load_user_only(&dir))
    })
    .await
    {
        Ok(Ok(loaded)) => Json(loaded).into_response(),
        Ok(Err(err)) if err.kind() == io::ErrorKind::InvalidInput => (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": err.to_string()})),
        )
            .into_response(),
        Ok(Err(err)) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": err.to_string()})),
        )
            .into_response(),
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": "rules save task failed"})),
        )
            .into_response(),
    }
}

async fn get_profiles(State(state): State<ApiState>, headers: HeaderMap) -> Response {
    if !authorized_request(&headers, &state) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let map: BTreeMap<String, Value> = tokio::fs::read(state.config_dir.join("profiles.json"))
        .await
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();
    Json(map).into_response()
}

async fn put_profiles(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(profiles): Json<BTreeMap<String, SsidProfile>>,
) -> Response {
    if !authorized_request(&headers, &state) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    if let Err(err) = validate_profiles(&profiles) {
        return (StatusCode::BAD_REQUEST, Json(json!({"error": err}))).into_response();
    }
    let dir = state.config_dir.clone();
    let profiles_copy = profiles.clone();
    let net = state.network.clone();
    let cs = state.call_shield.clone();
    match tokio::task::spawn_blocking(move || -> io::Result<()> {
        control::write_private_json_atomic(&dir, "profiles.json", &profiles_copy)?;
        net.reload_configuration();
        if let Some(cs) = cs {
            cs.refresh_now();
        }
        Ok(())
    })
    .await
    {
        Ok(Ok(())) => Json(profiles).into_response(),
        Ok(Err(err)) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": err.to_string()})),
        )
            .into_response(),
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": "profiles save task failed"})),
        )
            .into_response(),
    }
}

async fn get_speedtest(State(state): State<ApiState>) -> Response {
    match &state.speedtest {
        Some(st) => Json(st.snapshot()).into_response(),
        None => Json(json!({"state":"idle","stage":"idle","links":[]})).into_response(),
    }
}

async fn start_speedtest(State(state): State<ApiState>, headers: HeaderMap) -> Response {
    if !authorized_request(&headers, &state) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let Some(st) = &state.speedtest else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"error":"speedtest unavailable"})),
        )
            .into_response();
    };
    match st.start() {
        Ok(snap) => (StatusCode::ACCEPTED, Json(snap)).into_response(),
        Err(StartError::AlreadyRunning) => (
            StatusCode::CONFLICT,
            Json(json!({"error":"speedtest already running"})),
        )
            .into_response(),
        Err(StartError::NoAdmittedLinks) => (
            StatusCode::BAD_REQUEST,
            Json(json!({"error":"no admitted links available for speedtest"})),
        )
            .into_response(),
    }
}

async fn cancel_speedtest(State(state): State<ApiState>, headers: HeaderMap) -> Response {
    if !authorized_request(&headers, &state) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let Some(st) = &state.speedtest else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"error":"speedtest unavailable"})),
        )
            .into_response();
    };
    if st.cancel() {
        Json(json!({"cancelled":true})).into_response()
    } else {
        (
            StatusCode::CONFLICT,
            Json(json!({"error":"no running speedtest"})),
        )
            .into_response()
    }
}

fn normalize_pair_code(raw: &str) -> String {
    raw.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

fn constant_time_eq_str(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    let max_len = ab.len().max(bb.len());
    let mut diff = ab.len() ^ bb.len();
    for i in 0..max_len {
        let x = ab.get(i).copied().unwrap_or(0);
        let y = bb.get(i).copied().unwrap_or(0);
        diff |= (x ^ y) as usize;
    }
    std::hint::black_box(diff) == 0
}

async fn start_extension_pair(State(state): State<ApiState>, headers: HeaderMap) -> Response {
    if !authorized_request(&headers, &state) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    // Only local trusted surfaces (app, CLI, same-origin dashboard) may mint a
    // pairing code; disallow browser extensions from re-minting codes.
    if let Some(raw_origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok())
        && is_extension_origin(raw_origin)
    {
        return StatusCode::FORBIDDEN.into_response();
    }
    let hex = uuid::Uuid::new_v4().simple().to_string().to_uppercase();
    let code = format!("{}-{}", &hex[..4], &hex[4..8]);
    let session = PairingSession {
        code: code.clone(),
        expires_at: Instant::now() + Duration::from_secs(120),
        failed_attempts: 0,
    };
    *state.pairing.lock().unwrap_or_else(|e| e.into_inner()) = Some(session);
    Json(json!({
        "ok": true,
        "code": code,
        "expires_in_secs": 120
    }))
    .into_response()
}

async fn complete_extension_pair(
    State(state): State<ApiState>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let Some(origin) = headers
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|o| is_extension_origin(o))
        .map(str::to_owned)
    else {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"error":"valid browser extension origin required"})),
        )
            .into_response();
    };
    let parsed: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"error":"invalid JSON payload"})),
            )
                .into_response();
        }
    };
    let supplied = normalize_pair_code(parsed.get("code").and_then(Value::as_str).unwrap_or(""));
    if supplied.len() != 8 {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"error":"invalid pairing code"})),
        )
            .into_response();
    }
    let verified = {
        let mut slot = state.pairing.lock().unwrap_or_else(|e| e.into_inner());
        let Some(session) = slot.as_mut() else {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({"error":"pairing code expired or not active"})),
            )
                .into_response();
        };
        if Instant::now() >= session.expires_at {
            *slot = None;
            return (
                StatusCode::FORBIDDEN,
                Json(json!({"error":"pairing code expired or not active"})),
            )
                .into_response();
        }
        let expected = normalize_pair_code(&session.code);
        if constant_time_eq_str(&supplied, &expected) {
            *slot = None;
            true
        } else {
            session.failed_attempts = session.failed_attempts.saturating_add(1);
            if session.failed_attempts >= 5 {
                *slot = None;
            }
            false
        }
    };
    if !verified {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"error":"pairing code mismatch"})),
        )
            .into_response();
    }
    let ext_token = format!(
        "{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    );
    let dir = state.config_dir.clone();
    let origin_saved = origin.clone();
    let token_saved = ext_token.clone();
    let pairing_guard = state.pairing.clone();
    let save_res = tokio::task::spawn_blocking(move || {
        // Hold pairing lock briefly to serialize concurrent extension origin writes.
        let _guard = pairing_guard.lock().unwrap_or_else(|e| e.into_inner());
        save_extension_origin_with_token(&dir, &origin_saved, &token_saved)
    })
    .await;
    match save_res {
        Ok(Ok(())) => {}
        Ok(Err(err)) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": err.to_string()})),
            )
                .into_response();
        }
        Err(_) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": "extension save task failed"})),
            )
                .into_response();
        }
    }
    Json(json!({
        "ok": true,
        "origin": origin,
        "token": ext_token
    }))
    .into_response()
}

pub(crate) fn validate_api_download_output(
    raw: &str,
    allow_loopback_tests: bool,
) -> Result<PathBuf, String> {
    if raw.is_empty() {
        return Err("output filename is required".into());
    }
    let path = FsPath::new(raw);
    if !path.is_absolute() {
        return Err("API download output must be an absolute path".into());
    }
    if path
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err("output path must not contain '..'".into());
    }
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| "output filename is required".to_string())?;
    if name.starts_with('.') {
        return Err("hidden dotfiles are not permitted as API download targets".into());
    }
    let parent = path
        .parent()
        .ok_or_else(|| "output directory is required".to_string())?;
    let canon_parent = parent
        .canonicalize()
        .map_err(|_| "output directory must already exist".to_string())?;
    let parent_str = canon_parent.to_string_lossy();
    for forbidden in [
        "/Library/LaunchAgents",
        "/Library/LaunchDaemons",
        "/.ssh",
        "/.gnupg",
        "/.config",
        "/.local/bin",
        "/System",
        "/etc",
        "/private/etc",
        "/usr",
        "/bin",
        "/sbin",
    ] {
        if parent_str.contains(forbidden) {
            return Err(format!("output directory is not allowed: {forbidden}"));
        }
    }
    let mut allowed_roots: Vec<PathBuf> = Vec::new();
    if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
        if let Ok(p) = home.join("Downloads").canonicalize() {
            allowed_roots.push(p);
        }
        if let Ok(p) = home.join("Desktop").canonicalize() {
            allowed_roots.push(p);
        }
    }
    if let Some(extra) = std::env::var_os("SMARTLB_DOWNLOAD_DIRS") {
        for entry in std::env::split_paths(&extra) {
            if let Ok(p) = entry.canonicalize() {
                allowed_roots.push(p);
            }
        }
    }
    if allow_loopback_tests && let Ok(tmp) = std::env::temp_dir().canonicalize() {
        allowed_roots.push(tmp);
    }
    if !allowed_roots
        .iter()
        .any(|root| canon_parent == *root || canon_parent.starts_with(root))
    {
        return Err(
            "API download output must live inside ~/Downloads, ~/Desktop, or SMARTLB_DOWNLOAD_DIRS"
                .into(),
        );
    }
    Ok(canon_parent.join(name))
}

async fn list_downloads(State(state): State<ApiState>, headers: HeaderMap) -> Response {
    if !authorized_request(&headers, &state) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    Json(state.downloads.list()).into_response()
}
async fn start_download(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(mut request): Json<DownloadRequest>,
) -> Response {
    if !authorized_request(&headers, &state) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let validated =
        match validate_api_download_output(&request.output, state.network.allow_loopback_tests()) {
            Ok(p) => p,
            Err(message) => {
                return (StatusCode::BAD_REQUEST, Json(json!({"error":message}))).into_response();
            }
        };
    request.output = validated.to_string_lossy().into_owned();
    match state.downloads.start(request).await {
        Ok(job) => (StatusCode::ACCEPTED, Json(job)).into_response(),
        Err(message) => (StatusCode::BAD_REQUEST, Json(json!({"error":message}))).into_response(),
    }
}
async fn start_verified_download(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(mut request): Json<DownloadRequest>,
) -> Response {
    if !authorized_request(&headers, &state) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    if request.expected_representation.is_none() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error":"expected representation is required"})),
        )
            .into_response();
    }
    let validated =
        match validate_api_download_output(&request.output, state.network.allow_loopback_tests()) {
            Ok(p) => p,
            Err(message) => {
                return (StatusCode::BAD_REQUEST, Json(json!({"error":message}))).into_response();
            }
        };
    request.output = validated.to_string_lossy().into_owned();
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
    if !authorized_request(&headers, &state) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    match state.downloads.get(&id) {
        Some(job) => Json(job).into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}
async fn pause_download(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    if !authorized_request(&headers, &state) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    if state.downloads.get(&id).is_none() {
        return StatusCode::NOT_FOUND.into_response();
    }
    if state.downloads.pause(&id) {
        Json(json!({"paused": true})).into_response()
    } else {
        (
            StatusCode::CONFLICT,
            Json(json!({"error": "download cannot be paused in its current state"})),
        )
            .into_response()
    }
}
async fn resume_download(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    if !authorized_request(&headers, &state) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    if state.downloads.get(&id).is_none() {
        return StatusCode::NOT_FOUND.into_response();
    }
    match state.downloads.resume(&id).await {
        Ok(job) => (StatusCode::ACCEPTED, Json(job)).into_response(),
        Err(error) => (StatusCode::BAD_REQUEST, Json(json!({"error": error}))).into_response(),
    }
}
async fn cancel_download(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    if !authorized_request(&headers, &state) {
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
  --good:#22c55e;--warn:#f59e0b;--bad:#ef4444;--violet:#a78bfa;--kofi:#ff5e5b;
  --up:#38bdf8;--down:#3b82f6;
}
@media (prefers-color-scheme:light){
  :root{
    --bg:#f5f7fb;--surface:#ffffff;--surface-2:#eef2f8;--border:rgba(15,23,42,.10);
    --text:#0f172a;--muted:#475569;--dim:#64748b;--accent:#0d6efd;--accent-2:#0284c7;
    --good:#15803d;--warn:#b45309;--bad:#dc2626;--violet:#6d28d9;--kofi:#e11d48;
    --up:#0284c7;--down:#0d6efd;
  }
}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);font:14px/1.5 -apple-system,BlinkMacSystemFont,"SF Pro Text",system-ui,sans-serif;-webkit-font-smoothing:antialiased}
.wrap{max-width:1160px;margin:0 auto;padding:24px 20px 44px}
header{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:14px;padding-bottom:16px;border-bottom:1px solid var(--border);margin-bottom:14px}
.brand{display:flex;align-items:center;gap:12px}
.logo{width:38px;height:38px;border-radius:10px;background:linear-gradient(135deg,#0d6efd,#38bdf8);display:grid;place-items:center;color:#fff;flex-shrink:0}
.title-row{display:flex;align-items:center;gap:8px;flex-wrap:wrap}
h1{font-size:20px;line-height:1.2;margin:0;font-weight:700;letter-spacing:-.02em}
.subtitle{font-size:12.5px;color:var(--muted);margin-top:2px}
.pill{display:inline-flex;align-items:center;gap:6px;padding:3px 9px;border-radius:999px;font-size:11.5px;font-weight:600;border:1px solid var(--border);background:var(--surface);color:var(--muted);font-variant-numeric:tabular-nums}
.pill.good{color:var(--good);border-color:color-mix(in srgb,var(--good) 35%,transparent)}
.pill.warn{color:var(--warn);border-color:color-mix(in srgb,var(--warn) 35%,transparent)}
.pill.bad{color:var(--bad);border-color:color-mix(in srgb,var(--bad) 35%,transparent)}
.pill.violet{color:var(--violet);border-color:color-mix(in srgb,var(--violet) 40%,transparent)}
.dot{width:7px;height:7px;border-radius:50%;background:currentColor}
.controls{display:flex;align-items:center;gap:8px;flex-wrap:wrap}
.btn,.lang-btn{appearance:none;border:1px solid var(--border);background:var(--surface);color:var(--text);padding:6px 10px;border-radius:8px;font:600 12px/1 inherit;cursor:pointer;display:inline-flex;align-items:center;gap:6px}
.btn:hover,.lang-btn:hover{border-color:var(--accent)}
.btn.primary{background:color-mix(in srgb,var(--accent) 18%,var(--surface));border-color:color-mix(in srgb,var(--accent) 45%,transparent);color:var(--accent-2)}
.btn.danger{background:color-mix(in srgb,var(--bad) 14%,var(--surface));border-color:color-mix(in srgb,var(--bad) 40%,transparent);color:var(--bad)}
.btn.sm{padding:4px 8px;font-size:11px;border-radius:6px}
.btn:disabled{opacity:.45;cursor:not-allowed}
.ep-bar{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:10px;padding:10px 14px;border-radius:10px;background:var(--surface);border:1px solid var(--border);margin-bottom:14px;font-size:12px}
.ep-list{display:flex;flex-wrap:wrap;align-items:center;gap:8px}
.mono-tag{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:11.5px;padding:3px 8px;border-radius:6px;background:var(--surface-2);border:1px solid var(--border);color:var(--text)}
.drawer{display:none;padding:12px 14px;border-radius:10px;background:var(--surface);border:1px solid color-mix(in srgb,var(--accent) 35%,var(--border));margin-bottom:14px}
.drawer-row{display:flex;flex-wrap:wrap;align-items:center;gap:8px;margin-top:8px}
.tok-input{flex:1;min-width:220px;padding:7px 10px;border-radius:8px;border:1px solid var(--border);background:var(--surface-2);color:var(--text);font:12px ui-monospace,SFMono-Regular,Menlo,monospace}
.kpis{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px;margin-bottom:14px}
@media (max-width:860px){.kpis{grid-template-columns:repeat(2,minmax(0,1fr))}}
@media (max-width:480px){.kpis{grid-template-columns:1fr}}
.card{background:var(--surface);border:1px solid var(--border);border-radius:12px;padding:14px 16px}
.kpi-label{font-size:11.5px;color:var(--muted);font-weight:600;margin-bottom:6px}
.kpi-val{font-size:21px;font-weight:700;letter-spacing:-.02em;font-variant-numeric:tabular-nums;line-height:1.18}
.kpi-sub{font-size:12px;color:var(--dim);margin-top:5px;font-variant-numeric:tabular-nums}
.panels{display:grid;grid-template-columns:1.45fr 1fr;gap:12px;margin-bottom:14px}
.panels-eq{display:grid;grid-template-columns:1fr 1fr;gap:12px;margin-top:14px}
@media (max-width:860px){.panels,.panels-eq{grid-template-columns:1fr}}
.panel-head{display:flex;align-items:center;justify-content:space-between;gap:10px;margin-bottom:10px;flex-wrap:wrap}
.panel-title{font-size:13.5px;font-weight:700}
.panel-meta{font-size:12px;color:var(--muted);font-variant-numeric:tabular-nums}
.spark-box{background:var(--surface-2);border:1px solid var(--border);border-radius:10px;padding:8px 10px}
.spark-svg{display:block;width:100%;height:112px}
.legend{display:flex;flex-wrap:wrap;gap:12px;margin-top:8px;font-size:12px;color:var(--muted);font-variant-numeric:tabular-nums}
.legend-item{display:inline-flex;align-items:center;gap:6px}
.swatch{width:10px;height:10px;border-radius:3px;display:inline-block}
.split-track{height:14px;border-radius:999px;background:var(--surface-2);border:1px solid var(--border);overflow:hidden;display:flex;margin:10px 0 12px}
.split-seg{height:100%;transition:width .25s ease}
.ifaces-head{display:flex;align-items:center;justify-content:space-between;gap:10px;margin:16px 0 10px}
.ifaces-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(300px,1fr));gap:12px}
.iface-top{display:flex;align-items:flex-start;justify-content:space-between;gap:10px;margin-bottom:8px}
.iface-name{font-size:15px;font-weight:700;line-height:1.25}
.iface-dev{font-size:12px;color:var(--dim);font-family:ui-monospace,SFMono-Regular,Menlo,monospace}
.iface-reason{font-size:12px;color:var(--muted);margin-bottom:10px;min-height:18px}
.stats-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:8px 12px;border-top:1px solid var(--border);padding-top:10px;font-variant-numeric:tabular-nums}
.stat-k{font-size:11px;color:var(--dim)}
.stat-v{font-size:13px;font-weight:600;color:var(--text)}
.budget-box{margin-top:10px;padding-top:9px;border-top:1px solid var(--border)}
.budget-row{display:flex;justify-content:space-between;font-size:11.5px;color:var(--muted);margin-bottom:4px;font-variant-numeric:tabular-nums}
.bar-bg{height:6px;border-radius:999px;background:var(--surface-2);overflow:hidden}
.bar-fg{height:100%;border-radius:999px;background:var(--accent)}
.bar-fg.warn{background:var(--warn)}
.bar-fg.bad{background:var(--bad)}
.table-wrap{overflow-x:auto}
table{width:100%;border-collapse:collapse;font-size:12.5px;font-variant-numeric:tabular-nums}
th,td{text-align:left;padding:6px 8px;border-bottom:1px solid var(--border)}
th{font-size:11px;color:var(--dim);font-weight:600;text-transform:uppercase;letter-spacing:.03em}
.tl-list{display:flex;flex-direction:column;gap:7px;max-height:260px;overflow-y:auto}
.tl-row{display:flex;align-items:center;justify-content:space-between;gap:8px;padding:7px 9px;border-radius:8px;background:var(--surface-2);font-size:12px}
.tl-left{display:flex;align-items:center;gap:8px;min-width:0}
.tl-detail{color:var(--muted);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.tl-time{color:var(--dim);font-size:11px;font-variant-numeric:tabular-nums;white-space:nowrap}
.action-strip{display:none;margin-top:14px}
.dl-list{display:flex;flex-direction:column;gap:8px;margin-top:10px}
.dl-item{padding:10px;border-radius:9px;background:var(--surface-2);border:1px solid var(--border)}
.dl-top{display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:6px}
.banner{display:none;padding:11px 14px;border-radius:10px;margin-bottom:14px;border:1px solid color-mix(in srgb,var(--bad) 45%,transparent);background:color-mix(in srgb,var(--bad) 12%,var(--surface));color:var(--text);font-size:13px}
footer{margin-top:24px;padding-top:16px;border-top:1px solid var(--border);display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:12px;font-size:12px;color:var(--muted)}
.foot-links{display:flex;align-items:center;gap:14px;flex-wrap:wrap}
a{color:var(--accent-2);text-decoration:none;font-weight:600}
a:hover{text-decoration:underline}
.kofi{color:var(--kofi)}
.grade{display:inline-block;padding:1px 6px;border-radius:5px;font-size:11px;font-weight:700;margin-left:4px;background:color-mix(in srgb,var(--good) 18%,transparent);color:var(--good)}
.grade.warn{background:color-mix(in srgb,var(--warn) 18%,transparent);color:var(--warn)}
.grade.bad{background:color-mix(in srgb,var(--bad) 18%,transparent);color:var(--bad)}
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
          <span class="pill" id="cs-pill"><span class="dot"></span><span id="cs-text">Call Shield</span></span>
        </div>
        <div class="subtitle" id="subtitle">Connecting to local engine...</div>
      </div>
    </div>
    <div class="controls">
      <span class="pill good" id="live-pill"><span class="dot"></span><span id="live-text">Live · 3s</span></span>
      <button type="button" class="btn" id="unlock-btn">Unlock Controls</button>
      <button type="button" class="lang-btn" id="lang-btn">EN / IT</button>
    </div>
  </header>

  <div class="drawer" id="unlock-drawer">
    <div id="unlock-help" style="font-size:12px;color:var(--muted)"></div>
    <div class="drawer-row">
      <input type="password" class="tok-input" id="tok-input" placeholder="~/.config/smartlb/api-token">
      <button type="button" class="btn primary" id="tok-save">Save (Session)</button>
      <button type="button" class="btn" id="tok-clear">Lock</button>
    </div>
  </div>

  <div class="ep-bar">
    <div class="ep-list">
      <span class="mono-tag" id="ep-socks">SOCKS5 :1080</span>
      <span class="mono-tag" id="ep-http">HTTP :8080</span>
      <a href="/proxy.pac" target="_blank" class="mono-tag" id="ep-pac">/proxy.pac</a>
      <span class="pill" id="preset-pill" style="display:none"></span>
    </div>
    <div class="ep-list">
      <button type="button" class="btn sm" id="pair-ext-btn">Pair Extension</button>
      <button type="button" class="btn sm" id="copy-env-btn">Copy shell-env</button>
      <button type="button" class="btn sm" id="copy-pac-btn">Copy PAC URL</button>
    </div>
  </div>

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
      <div class="kpi-label" id="lbl-strat">Resilience Today & Policy</div>
      <div class="kpi-val" id="kpi-strat">-</div>
      <div class="kpi-sub" id="kpi-hedge">0 recovered · 0 hedge wins today</div>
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

  <section class="card" style="margin-bottom:14px">
    <div class="panel-head">
      <div>
        <span class="panel-title" id="lbl-speedtest">Aggregate Speedtest & RPM</span>
        <span class="panel-meta" id="st-meta" style="margin-left:8px"></span>
      </div>
      <div class="ep-list">
        <button type="button" class="btn sm" id="cs-auto-btn" style="display:none">Call Shield: Auto</button>
        <button type="button" class="btn sm" id="cs-on-btn" style="display:none">Call Shield: On</button>
        <button type="button" class="btn sm" id="cs-off-btn" style="display:none">Call Shield: Off</button>
        <button type="button" class="btn sm" id="recheck-btn" style="display:none">Recheck</button>
        <button type="button" class="btn sm primary" id="st-run-btn" style="display:none">Run Speedtest</button>
        <button type="button" class="btn sm danger" id="st-cancel-btn" style="display:none">Cancel</button>
        <button type="button" class="btn sm" id="st-copy-btn" style="display:none">Copy Markdown</button>
      </div>
    </div>
    <div id="st-body" class="panel-meta">No speedtest run in this session.</div>
  </section>

  <div class="ifaces-head">
    <div class="panel-title" id="lbl-ifaces">Network Interfaces</div>
    <div class="panel-meta" id="iface-count">0 detected</div>
  </div>
  <section class="ifaces-grid" id="ifaces-grid"></section>

  <section class="panels-eq">
    <div class="card">
      <div class="panel-head">
        <div class="panel-title" id="lbl-timeline">Live Events (Last 30 Min)</div>
        <div class="panel-meta" id="tl-count">0 events</div>
      </div>
      <div class="tl-list" id="tl-list"></div>
    </div>
    <div class="card">
      <div class="panel-head">
        <div class="panel-title" id="lbl-apps">Top Apps (Session RAM Only)</div>
        <div class="panel-meta" id="apps-count">0 apps</div>
      </div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th id="th-app">App</th>
              <th id="th-vol">Traffic</th>
              <th id="th-cell">Cellular</th>
              <th id="th-flows">Flows</th>
              <th id="th-actions">Actions</th>
            </tr>
          </thead>
          <tbody id="apps-tbody"></tbody>
        </table>
      </div>
    </div>
  </section>

  <section class="card action-strip" id="dl-panel">
    <div class="panel-head">
      <div class="panel-title" id="lbl-dls">Active Parallel Downloads</div>
      <div class="panel-meta" id="dl-count">0</div>
    </div>
    <div class="dl-list" id="dl-list"></div>
  </section>

  <footer>
    <div id="foot-note">100% local on-device routing. Zero external servers or cloud relays. Raw UDP/QUIC stays direct for stability.</div>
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
    csActive: (p) => "Call Shield ON" + (p ? " (" + p + ")" : ""),
    csIdle: (m) => "Call Shield " + m,
    live: "Live · 3s",
    offline: "Disconnected",
    err: "Engine unreachable. Route protection keeps your direct native route usable.",
    unlock: "Unlock Controls",
    unlocked: "Controls Unlocked",
    unlockHelp: "Optional: paste your local api-token (~/.config/smartlb/api-token). Held in sessionStorage for this tab only.",
    lblSpeed: "Live Aggregate Throughput",
    cap: (d, u) => "Observed cap: " + d + " / " + u,
    measuring: "measuring",
    lblLinks: "Eligible Uplinks",
    usbHint: "iPhone USB has no IP address. Check Personal Hotspot.",
    flows: (n) => n + (n === 1 ? " active flow" : " active flows"),
    lblVol: "Session Traffic",
    rel: (ok, fail) => ok + " succeeded · " + fail + " failed",
    lblStrat: "Resilience Today & Policy",
    hedge: (r, h) => r + " recovered · " + h + " hedge wins today",
    lblSpark: "Aggregate Throughput (Last 60 Samples)",
    peak: (p) => "Peak: " + p.toFixed(1) + " Mbps",
    legDown: "Download Mbps",
    legUp: "Upload Mbps",
    lblSplit: "Multi-Link Traffic Split",
    splitMode: "Share by bytes",
    splitEmpty: "Waiting for routed traffic...",
    lblSpeedtest: "Aggregate Speedtest & RPM",
    stIdle: "No speedtest run in this session (unlock controls or run smartlbctl speedtest).",
    stRunning: (s) => {
      const stages = { single: "Testing download", aggregate: "Combined download", upload: "Testing upload" };
      const lbl = stages[s.stage] || "Running";
      const cur = s.current_iface ? ((s.links || []).find((l) => l.iface === s.current_iface)?.label || s.current_iface) : "";
      const pct = s.progress_pct ? " · " + s.progress_pct + "%" : "";
      return lbl + (cur ? " (" + cur + ")" : "") + pct + "...";
    },
    stFailed: "Speedtest failed",
    stCancelled: "Speedtest cancelled",
    stRun: "Run Speedtest",
    stRetry: "Retry",
    stCopy: "Copy Markdown",
    lblIfaces: "Network Interfaces",
    detected: (n) => n + " detected",
    ready: "Eligible for automatic traffic",
    standby: "Standby failover uplink",
    quarantined: "Temporarily quarantined",
    rttJitter: "RTT / Jitter",
    bloatRpm: "Idle / Loaded · RPM",
    capObs: "Observed Cap ↓ / ↑",
    loadNow: "Recent Load ↓ / ↑",
    flowsVol: "Flows · Volume",
    shareLoss: "Share · Loss",
    lblTimeline: "Live Events (Last 30 Min)",
    noEvents: "No events in the last 30 minutes.",
    lblApps: "Top Apps (Session RAM Only)",
    noApps: "No per-app traffic observed yet.",
    lblDls: "Parallel Downloads",
    pause: "Pause",
    resume: "Resume",
    cancel: "Cancel",
    copied: "Copied",
    foot: "100% local on-device routing. Zero external servers or cloud relays. Raw UDP/QUIC stays direct for stability.",
    kofi: "Support on Ko-fi"
  },
  it: {
    subtitle: (s) => "Motore " + s.engine + " · pid " + s.pid + (s.ssid ? " · Wi-Fi " + s.ssid : ""),
    guardOn: "Protezione rotta attiva",
    guardOff: "Protezione disattiva",
    csActive: (p) => "Call Shield ATTIVO" + (p ? " (" + p + ")" : ""),
    csIdle: (m) => "Call Shield " + m,
    live: "Live · 3s",
    offline: "Disconnesso",
    err: "Motore non raggiungibile. La protezione mantiene disponibile la rotta diretta.",
    unlock: "Sblocca Controlli",
    unlocked: "Controlli Attivi",
    unlockHelp: "Opzionale: incolla il tuo api-token locale (~/.config/smartlb/api-token). Salvato solo in sessionStorage per questa scheda.",
    lblSpeed: "Velocità Aggregata Attuale",
    cap: (d, u) => "Capacità osservata: " + d + " / " + u,
    measuring: "in misura",
    lblLinks: "Reti Idonee",
    usbHint: "iPhone USB senza indirizzo IP. Controlla Hotspot personale.",
    flows: (n) => n + (n === 1 ? " flusso attivo" : " flussi attivi"),
    lblVol: "Traffico Sessione",
    rel: (ok, fail) => ok + " riuscite · " + fail + " fallite",
    lblStrat: "Protezione Oggi e Strategia",
    hedge: (r, h) => r + " recuperi · " + h + " hedge vinti oggi",
    lblSpark: "Andamento Velocità (Ultimi 60 Campioni)",
    peak: (p) => "Picco: " + p.toFixed(1) + " Mbps",
    legDown: "Download Mbps",
    legUp: "Upload Mbps",
    lblSplit: "Ripartizione Multi-Link",
    splitMode: "Quota per byte",
    splitEmpty: "In attesa di traffico instradato...",
    lblSpeedtest: "Speedtest Aggregato e RPM",
    stIdle: "Nessuno speedtest eseguito in questa sessione (sblocca controlli o usa smartlbctl speedtest).",
    stRunning: (s) => {
      const stages = { single: "Test download", aggregate: "Download aggregato", upload: "Test upload" };
      const lbl = stages[s.stage] || "In corso";
      const cur = s.current_iface ? ((s.links || []).find((l) => l.iface === s.current_iface)?.label || s.current_iface) : "";
      const pct = s.progress_pct ? " · " + s.progress_pct + "%" : "";
      return lbl + (cur ? " (" + cur + ")" : "") + pct + "...";
    },
    stFailed: "Speedtest non riuscito",
    stCancelled: "Speedtest annullato",
    stRun: "Avvia test",
    stRetry: "Riprova",
    stCopy: "Copia report",
    lblIfaces: "Interfacce di Rete",
    detected: (n) => n + " rilevate",
    ready: "Idonea per traffico automatico",
    standby: "Standby per failover",
    quarantined: "In quarantena temporanea",
    rttJitter: "RTT / Jitter",
    bloatRpm: "Idle / Carico · RPM",
    capObs: "Capacità Osservata ↓ / ↑",
    loadNow: "Carico Recente ↓ / ↑",
    flowsVol: "Flussi · Volume",
    shareLoss: "Quota · Perdita",
    lblTimeline: "Eventi Reali (Ultimi 30 Min)",
    noEvents: "Nessun evento negli ultimi 30 minuti.",
    lblApps: "Top App (Solo RAM Sessione)",
    noApps: "Nessun traffico per app ancora rilevato.",
    lblDls: "Download Paralleli",
    pause: "Pausa",
    resume: "Riprendi",
    cancel: "Annulla",
    copied: "Copiato",
    foot: "Routing 100% locale sul Mac. Zero server esterni o relay cloud. UDP/QUIC resta diretto per stabilità.",
    kofi: "Supporta su Ko-fi"
  }
};
const PALETTE = ["#3b82f6","#22c55e","#f59e0b","#38bdf8","#a855f7","#ec4899"];
const MAX_PTS = 60;
const historyDown = [];
const historyUp = [];
const TOKEN_KEY = "smartlb_session_token";
let lang = localStorage.getItem("smartlb_dash_lang") || ((navigator.language || "").toLowerCase().startsWith("it") ? "it" : "en");
let lastStatus = null;
let lastTimeline = [];
let lastSpeedtest = null;
let lastDownloads = [];
let lastRules = { default: "", rules: [] };

function sessionToken() {
  return sessionStorage.getItem(TOKEN_KEY) || "";
}
function fmtBytes(b) {
  const n = Number(b || 0);
  if (n >= 1073741824) return (n / 1073741824).toFixed(2) + " GB";
  if (n >= 1048576) return (n / 1048576).toFixed(1) + " MB";
  return (n / 1024).toFixed(0) + " KB";
}
function fmtCap(val, known, t) {
  return known ? Number(val || 0).toFixed(1) + " Mbps" : t.measuring;
}
function healthClass(i) {
  if (i.quarantined || i.health === "quarantined" || i.health === "down" || i.health === "unavailable") return "bad";
  if (!i.standby && i.health === "recovering" && i.automatic_eligible === true) return "good";
  if (i.standby || (i.health !== "active" && i.health !== "healthy")) return "warn";
  return "good";
}
function gradeClass(g) {
  if (!g) return "";
  if (g === "A+" || g === "A") return "grade";
  if (g === "B" || g === "C") return "grade warn";
  return "grade bad";
}
function el(tag, cls, txt) {
  const node = document.createElement(tag);
  if (cls) node.className = cls;
  if (txt !== undefined) node.textContent = txt;
  return node;
}
function flashCopy(btn, value, t) {
  const prev = btn.textContent;
  navigator.clipboard?.writeText(value).catch(() => {});
  btn.textContent = t.copied;
  setTimeout(() => { btn.textContent = prev; }, 1200);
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
  document.getElementById("unlock-btn").textContent = sessionToken() ? t.unlocked : t.unlock;
  document.getElementById("unlock-help").textContent = t.unlockHelp;
  document.getElementById("lbl-speed").textContent = t.lblSpeed;
  document.getElementById("lbl-links").textContent = t.lblLinks;
  document.getElementById("lbl-vol").textContent = t.lblVol;
  document.getElementById("lbl-strat").textContent = t.lblStrat;
  document.getElementById("lbl-spark").textContent = t.lblSpark;
  document.getElementById("leg-down").textContent = t.legDown;
  document.getElementById("leg-up").textContent = t.legUp;
  document.getElementById("lbl-split").textContent = t.lblSplit;
  document.getElementById("split-mode").textContent = t.splitMode;
  document.getElementById("lbl-speedtest").textContent = t.lblSpeedtest;
  document.getElementById("lbl-ifaces").textContent = t.lblIfaces;
  document.getElementById("lbl-timeline").textContent = t.lblTimeline;
  document.getElementById("lbl-apps").textContent = t.lblApps;
  document.getElementById("lbl-dls").textContent = t.lblDls;
  document.getElementById("foot-note").textContent = t.foot;
  document.getElementById("kofi-link").textContent = t.kofi;
}
function renderSpeedtest(t) {
  const st = lastSpeedtest;
  const unlocked = Boolean(sessionToken());
  const running = st && st.state === "running";
  const failed = st && st.state === "failed";
  const cancelled = st && st.state === "cancelled";
  const completed = st && st.state === "completed" && Number(st.aggregate_mbps || 0) > 0;
  document.getElementById("cs-auto-btn").style.display = unlocked ? "inline-flex" : "none";
  document.getElementById("cs-on-btn").style.display = unlocked ? "inline-flex" : "none";
  document.getElementById("cs-off-btn").style.display = unlocked ? "inline-flex" : "none";
  document.getElementById("recheck-btn").style.display = unlocked ? "inline-flex" : "none";
  const runBtn = document.getElementById("st-run-btn");
  runBtn.textContent = failed ? t.stRetry : t.stRun;
  runBtn.style.display = unlocked && !running ? "inline-flex" : "none";
  document.getElementById("st-cancel-btn").textContent = t.cancel;
  document.getElementById("st-cancel-btn").style.display = unlocked && running ? "inline-flex" : "none";
  const copyBtn = document.getElementById("st-copy-btn");
  copyBtn.textContent = t.stCopy;
  copyBtn.style.display = completed && st.markdown_card ? "inline-flex" : "none";

  const body = document.getElementById("st-body");
  const meta = document.getElementById("st-meta");
  body.replaceChildren();
  if (!st || st.state === "idle") {
    meta.textContent = "";
    body.textContent = t.stIdle;
    return;
  }
  if (running) {
    meta.textContent = t.stRunning(st);
    const bg = el("div", "bar-bg");
    bg.style.marginBottom = "8px";
    const fg = el("div", "bar-fg");
    fg.style.width = Math.max(4, Math.min(100, Number(st.progress_pct || 5))) + "%";
    bg.appendChild(fg);
    body.appendChild(bg);
    const liveTags = el("div", "legend");
    (st.links || []).forEach((l) => {
      const down = Number(l.aggregate_mbps || l.single_mbps || 0);
      const up = Number(l.upload_mbps || 0);
      const txt = (l.label || l.iface) + ": ↓ " + down.toFixed(1) + (up > 0.05 ? " · ↑ " + up.toFixed(1) : "") + " Mbps";
      liveTags.appendChild(el("span", "mono-tag", txt));
    });
    body.appendChild(liveTags);
    return;
  }
  if (failed) {
    meta.textContent = t.stFailed;
    const head = el("div", "", t.stFailed + (st.error ? " (" + st.error + ")" : ""));
    head.style.fontWeight = "700";
    head.style.color = "var(--bad)";
    head.style.marginBottom = "6px";
    body.appendChild(head);
    const rowWrap = el("div", "legend");
    (st.links || []).forEach((l) => {
      const errTxt = l.error || "failed";
      rowWrap.appendChild(el("span", "mono-tag", (l.label || l.iface) + ": " + errTxt));
    });
    body.appendChild(rowWrap);
    return;
  }
  if (cancelled) {
    meta.textContent = t.stCancelled;
    body.appendChild(el("div", "panel-meta", t.stCancelled));
    return;
  }
  const multi = (st.links || []).length >= 2;
  const prov = st.provider ? " · " + st.provider : "";
  const factorTxt = multi && st.speedup_factor ? " · " + Number(st.speedup_factor).toFixed(2) + "x" : "";
  meta.textContent = st.state + factorTxt + prov;
  const upTxt = Number(st.aggregate_upload_mbps || 0) > 0.05 ? " · ↑ " + Number(st.aggregate_upload_mbps).toFixed(1) + " Mbps" : "";
  const sumTxt = multi ? " (sum " + Number(st.sum_single_mbps || 0).toFixed(1) + " Mbps)" : "";
  const head = el("div", "", "↓ " + Number(st.aggregate_mbps || 0).toFixed(1) + " Mbps" + upTxt + sumTxt);
  head.style.fontWeight = "700";
  head.style.color = "var(--text)";
  head.style.marginBottom = "6px";
  body.appendChild(head);
  const rowWrap = el("div", "legend");
  (st.links || []).forEach((l) => {
    const downTxt = multi
      ? Number(l.single_mbps || 0).toFixed(1) + " -> " + Number(l.aggregate_mbps || 0).toFixed(1)
      : Number(l.single_mbps || 0).toFixed(1);
    const lUp = Number(l.upload_mbps || 0) > 0.05 ? " · ↑ " + Number(l.upload_mbps).toFixed(1) : "";
    const rttTxt = l.idle_rtt_ms > 0 && l.loaded_rtt_ms > 0
      ? " · " + Math.round(l.idle_rtt_ms) + "->" + Math.round(l.loaded_rtt_ms) + "ms"
      : "";
    const tag = l.error && Number(l.single_mbps || 0) <= 0
      ? (l.label || l.iface) + ": " + l.error
      : (l.label || l.iface) + ": ↓ " + downTxt + lUp + " Mbps" + rttTxt + " · " + (l.rpm || 0) + " RPM" + (l.bufferbloat_grade ? " (" + l.bufferbloat_grade + ")" : "");
    rowWrap.appendChild(el("span", "mono-tag", tag));
  });
  body.appendChild(rowWrap);
}
function renderTimeline(t) {
  const list = document.getElementById("tl-list");
  list.replaceChildren();
  const events = Array.isArray(lastTimeline) ? [...lastTimeline].reverse() : [];
  document.getElementById("tl-count").textContent = events.length + " events";
  if (events.length === 0) {
    list.appendChild(el("div", "panel-meta", t.noEvents));
    return;
  }
  const nowS = Math.floor(Date.now() / 1000);
  events.slice(0, 60).forEach((ev) => {
    const row = el("div", "tl-row");
    const left = el("div", "tl-left");
    const cls = ["quarantined", "blocked", "unavailable"].includes(ev.kind) ? "pill bad"
      : ev.kind === "call_shield" ? "pill violet"
      : ["budget_stage", "dns_fallback", "revalidating"].includes(ev.kind) ? "pill warn" : "pill good";
    left.appendChild(el("span", cls, ev.kind));
    if (ev.iface) left.appendChild(el("span", "mono-tag", ev.iface));
    const msTxt = ev.elapsed_ms != null ? " (" + ev.elapsed_ms + "ms)" : "";
    left.appendChild(el("span", "tl-detail", (ev.detail || "") + msTxt));
    row.appendChild(left);
    const ago = Math.max(0, nowS - Number(ev.ts_unix || nowS));
    const agoTxt = ago >= 60 ? Math.floor(ago / 60) + "m" : ago + "s";
    row.appendChild(el("span", "tl-time", agoTxt));
    list.appendChild(row);
  });
}
function renderDownloads(t) {
  const panel = document.getElementById("dl-panel");
  const list = document.getElementById("dl-list");
  if (!sessionToken()) {
    panel.style.display = "none";
    return;
  }
  panel.style.display = "block";
  const jobs = Array.isArray(lastDownloads) ? lastDownloads : [];
  document.getElementById("dl-count").textContent = String(jobs.length);
  list.replaceChildren();
  if (jobs.length === 0) {
    list.appendChild(el("div", "panel-meta", "-"));
    return;
  }
  jobs.slice(0, 8).forEach((job) => {
    const item = el("div", "dl-item");
    const top = el("div", "dl-top");
    const name = (job.output || "").split("/").pop() || job.url_host || job.id;
    top.appendChild(el("strong", "", name + " · " + job.state));
    const btns = el("div", "ep-list");
    if (job.state === "running" || job.state === "queued") {
      const pBtn = el("button", "btn sm", t.pause);
      pBtn.addEventListener("click", () => authedAction("/downloads/" + job.id + "/pause", "POST"));
      btns.appendChild(pBtn);
    } else if (job.state === "paused") {
      const rBtn = el("button", "btn sm primary", t.resume);
      rBtn.addEventListener("click", () => authedAction("/downloads/" + job.id + "/resume", "POST"));
      btns.appendChild(rBtn);
    }
    if (!["completed","failed","cancelled"].includes(job.state)) {
      const cBtn = el("button", "btn sm danger", t.cancel);
      cBtn.addEventListener("click", () => authedAction("/downloads/" + job.id + "/cancel", "POST"));
      btns.appendChild(cBtn);
    }
    top.appendChild(btns);
    item.appendChild(top);
    const meta = fmtBytes(job.completed_bytes) + (job.total_bytes ? " / " + fmtBytes(job.total_bytes) : "") + " · " + Number(job.speed_mbps || 0).toFixed(1) + " Mbps";
    item.appendChild(el("div", "panel-meta", meta));
    list.appendChild(item);
  });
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

  const cs = s.call_shield || {};
  const csp = document.getElementById("cs-pill");
  csp.className = "pill " + (cs.active ? "violet" : "");
  document.getElementById("cs-text").textContent = cs.active ? t.csActive(cs.preferred_iface) : t.csIdle(cs.effective_mode || cs.mode || "auto");

  document.getElementById("ep-socks").textContent = "SOCKS5 " + (s.socks_proxy || "off");
  document.getElementById("ep-http").textContent = "HTTP " + (s.http_proxy || "off");
  const pp = document.getElementById("preset-pill");
  if (s.active_profile_preset) {
    pp.style.display = "inline-flex";
    pp.textContent = "Profile: " + s.active_profile_preset;
  } else {
    pp.style.display = "none";
  }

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
  const usbHint = s.iphone_usb_without_address && elig < 2 ? " · " + t.usbHint : "";
  document.getElementById("kpi-flows").textContent = t.flows(flows) + usbHint;
  const tel = s.telemetry || {};
  const totBytes = Number(tel.down_bytes || 0) + Number(tel.up_bytes || 0);
  document.getElementById("kpi-vol").textContent = fmtBytes(totBytes);
  document.getElementById("kpi-rel").textContent = t.rel(tel.successes || 0, tel.failures || 0);
  document.getElementById("kpi-strat").textContent = (s.strategy || "-") + (s.cellular_policy && s.cellular_policy !== "normal" ? " · " + s.cellular_policy : "");
  document.getElementById("kpi-hedge").textContent = t.hedge(s.recovered_today || 0, s.hedge_wins_today || 0);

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
  const bIfaces = (s.budgets && s.budgets.interfaces) || {};
  ifaces.forEach((i) => {
    const card = el("div", "card");
    const top = el("div", "iface-top");
    const left = el("div");
    left.appendChild(el("div", "iface-name", i.hardware_port || i.name));
    left.appendChild(el("div", "iface-dev", i.name + (i.cellular ? " · cellular" : "")));
    const badge = el("span", "pill " + healthClass(i));
    badge.appendChild(el("span", "dot"));
    badge.appendChild(el("span", "", String(i.health || "unknown")));
    top.appendChild(left);
    top.appendChild(badge);
    card.appendChild(top);

    const reasonText = i.quarantined ? (t.quarantined + (i.reason ? " (" + i.reason + ")" : "")) : (i.automatic_eligible ? t.ready : (i.standby ? t.standby : (i.reason || "-")));
    card.appendChild(el("div", "iface-reason", reasonText));

    const stats = el("div", "stats-grid");
    const rpmVal = Number(i.rpm || 0);
    const bloatTxt = (Number(i.idle_rtt_ms || 0).toFixed(0)) + " -> " + (Number(i.loaded_rtt_ms || i.rtt_ms || 0).toFixed(0)) + " ms" + (rpmVal > 0 ? " · " + rpmVal : "");
    const pairs = [
      [t.rttJitter, Number(i.rtt_ms || 0).toFixed(1) + " +- " + Number(i.jitter_ms || 0).toFixed(1) + " ms"],
      [t.bloatRpm, bloatTxt, i.bufferbloat_grade || ""],
      [t.capObs, fmtCap(i.down_bw_mbps, i.down_bandwidth_known, t) + " / " + fmtCap(i.up_bw_mbps, i.up_bandwidth_known, t)],
      [t.loadNow, Number(i.down_mbps || 0).toFixed(1) + " / " + Number(i.up_mbps || 0).toFixed(1) + " Mbps"],
      [t.flowsVol, (i.active_flows || 0) + " · " + fmtBytes(Number(i.down_bytes || 0) + Number(i.up_bytes || 0))],
      [t.shareLoss, Number(i.bytes_share_pct || 0).toFixed(0) + "% (" + (Number(i.loss || 0) * 100).toFixed(1) + "% loss)"]
    ];
    for (const [k, v, grd] of pairs) {
      const cell = el("div");
      cell.appendChild(el("div", "stat-k", k));
      const valEl = el("div", "stat-v", v);
      if (grd) {
        valEl.appendChild(el("span", gradeClass(grd), grd));
      }
      cell.appendChild(valEl);
      stats.appendChild(cell);
    }
    card.appendChild(stats);

    const b = bIfaces[i.name];
    if (b && (b.daily_limit_bytes || b.monthly_limit_bytes)) {
      const lim = b.daily_limit_bytes || b.monthly_limit_bytes;
      const used = b.daily_limit_bytes ? b.daily_used_bytes : b.period_used_bytes;
      const pct = Math.min(100, Math.max(0, Number(b.daily_pct ?? b.monthly_pct ?? 0)));
      const box = el("div", "budget-box");
      const row = el("div", "budget-row");
      row.appendChild(el("span", "", "Budget (" + b.stage + ")"));
      row.appendChild(el("span", "", fmtBytes(used) + " / " + fmtBytes(lim)));
      box.appendChild(row);
      const bg = el("div", "bar-bg");
      const fg = el("div", "bar-fg" + (b.stage === "critical_only" ? " bad" : (b.stage !== "ok" ? " warn" : "")));
      fg.style.width = pct.toFixed(1) + "%";
      bg.appendChild(fg);
      box.appendChild(bg);
      card.appendChild(box);
    }
    grid.appendChild(card);
  });

  const apps = Array.isArray(tel.top_apps) ? tel.top_apps : [];
  document.getElementById("apps-count").textContent = apps.length + " apps";
  const tbody = document.getElementById("apps-tbody");
  tbody.replaceChildren();
  const wifiIface = (ifaces.find((i) => !i.cellular && String(i.hardware_port || "").toLowerCase().includes("wi-fi")) || ifaces.find((i) => !i.cellular) || {}).name || "";
  const rulesList = Array.isArray(lastRules.rules) ? lastRules.rules : [];
  const ruleForApp = (name) => rulesList.find((r) => String(r.app || "").toLowerCase() === String(name || "").toLowerCase() && !r.host && !(Number(r.port) > 0));
  const toggleAppRule = async (appName, kind) => {
    const tok = sessionToken();
    if (!tok) {
      document.getElementById("unlock-drawer").style.display = "block";
      document.getElementById("tok-input").focus();
      return;
    }
    if (!rulesLoaded) {
      const check = await fetch("/rules", { cache: "no-store", headers: { "Authorization": "Bearer " + tok } }).catch(() => null);
      if (!check || !check.ok) return;
      lastRules = await check.json();
      rulesLoaded = true;
    }
    const clean = String(appName || "").trim().toLowerCase();
    if (!clean) return;
    const baseRules = Array.isArray(lastRules.rules) ? lastRules.rules : [];
    const nextRules = baseRules.map((r) => Object.assign({}, r));
    let idx = nextRules.findIndex((r) => String(r.app || "").toLowerCase() === clean && !r.host && !(Number(r.port) > 0));
    if (idx === -1) {
      nextRules.push({ app: clean, host: "", port: 0, strategy: "", category: "", block_on_cellular: false });
      idx = nextRules.length - 1;
    }
    const r = nextRules[idx];
    if (kind === "block5g") r.block_on_cellular = !r.block_on_cellular;
    if (kind === "wifi" && wifiIface) r.pin_iface = r.pin_iface === wifiIface ? null : wifiIface;
    if (kind === "latency") r.strategy = r.strategy === "latency" ? "" : "latency";
    if (!r.strategy && !r.block_on_cellular && !r.pin_iface) nextRules.splice(idx, 1);
    const body = { default: lastRules.default || "", rules: nextRules };
    const res = await fetch("/rules", {
      method: "PUT",
      headers: { "Authorization": "Bearer " + tok, "Content-Type": "application/json" },
      body: JSON.stringify(body)
    }).catch(() => null);
    if (res && res.ok) lastRules = body;
    update();
  };
  if (apps.length === 0) {
    const tr = document.createElement("tr");
    const td = el("td", "panel-meta", t.noApps);
    td.colSpan = 5;
    tr.appendChild(td);
    tbody.appendChild(tr);
  } else {
    apps.slice(0, 12).forEach((a) => {
      const tr = document.createElement("tr");
      tr.appendChild(el("td", "", a.app));
      tr.appendChild(el("td", "", fmtBytes(a.total_bytes)));
      tr.appendChild(el("td", "", fmtBytes(a.cellular_bytes)));
      tr.appendChild(el("td", "", String(a.connections || 0) + (a.blocked ? " (" + a.blocked + " blk)" : "")));
      const tdAct = el("td", "");
      const wrap = el("div", "ep-list");
      const r = ruleForApp(a.app);
      const mkBtn = (label, active, kind, disabled) => {
        const b = el("button", "btn sm" + (active ? " primary" : ""), label);
        b.type = "button";
        if (disabled) b.disabled = true;
        b.addEventListener("click", () => toggleAppRule(a.app, kind));
        return b;
      };
      wrap.appendChild(mkBtn("No 5G", Boolean(r && r.block_on_cellular), "block5g", false));
      wrap.appendChild(mkBtn("Wi-Fi", Boolean(r && r.pin_iface), "wifi", !wifiIface));
      wrap.appendChild(mkBtn(lang === "it" ? "Latenza" : "Latency", Boolean(r && r.strategy === "latency"), "latency", false));
      tdAct.appendChild(wrap);
      tr.appendChild(tdAct);
      tbody.appendChild(tr);
    });
  }

  renderSpeedtest(t);
  renderTimeline(t);
  renderDownloads(t);
}
async function authedAction(path, method, payload) {
  const tok = sessionToken();
  if (!tok) return;
  const opts = { method, headers: { "Authorization": "Bearer " + tok } };
  if (payload !== undefined) {
    opts.headers["Content-Type"] = "application/json";
    opts.body = JSON.stringify(payload);
  }
  await fetch(path, opts).catch(() => {});
  update();
}
document.getElementById("lang-btn").addEventListener("click", () => {
  lang = lang === "en" ? "it" : "en";
  localStorage.setItem("smartlb_dash_lang", lang);
  if (lastStatus) render(lastStatus);
  else applyStaticText(I18N[lang]);
});
document.getElementById("unlock-btn").addEventListener("click", () => {
  const d = document.getElementById("unlock-drawer");
  d.style.display = d.style.display === "block" ? "none" : "block";
});
document.getElementById("tok-save").addEventListener("click", () => {
  const v = document.getElementById("tok-input").value.trim();
  if (v.length >= 16) {
    sessionStorage.setItem(TOKEN_KEY, v);
    document.getElementById("unlock-drawer").style.display = "none";
    update();
  }
});
document.getElementById("tok-clear").addEventListener("click", () => {
  sessionStorage.removeItem(TOKEN_KEY);
  document.getElementById("tok-input").value = "";
  document.getElementById("unlock-drawer").style.display = "none";
  if (lastStatus) render(lastStatus);
});
document.getElementById("copy-env-btn").addEventListener("click", (e) => {
  flashCopy(e.target, 'eval "$(smartlbctl shell-env)"', I18N[lang] || I18N.en);
});
document.getElementById("copy-pac-btn").addEventListener("click", (e) => {
  flashCopy(e.target, location.origin + "/proxy.pac", I18N[lang] || I18N.en);
});
document.getElementById("pair-ext-btn").addEventListener("click", async (e) => {
  const btn = e.target;
  const tok = sessionToken();
  if (!tok) {
    document.getElementById("unlock-drawer").style.display = "block";
    document.getElementById("tok-input").focus();
    return;
  }
  try {
    const res = await fetch("/extension/pair/start", {
      method: "POST",
      headers: { "Authorization": "Bearer " + tok }
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok || !data.code) {
      btn.textContent = "Unlock first";
      setTimeout(() => { btn.textContent = "Pair Extension"; }, 1800);
      return;
    }
    btn.textContent = data.code + " (2m)";
    setTimeout(() => { btn.textContent = "Pair Extension"; }, 120000);
  } catch {
    btn.textContent = "Error";
    setTimeout(() => { btn.textContent = "Pair Extension"; }, 1800);
  }
});
document.getElementById("cs-auto-btn").addEventListener("click", () => authedAction("/call-shield", "POST", { mode: "auto" }));
document.getElementById("cs-on-btn").addEventListener("click", () => authedAction("/call-shield", "POST", { mode: "on" }));
document.getElementById("cs-off-btn").addEventListener("click", () => authedAction("/call-shield", "POST", { mode: "off" }));
document.getElementById("recheck-btn").addEventListener("click", () => authedAction("/networks/recheck", "POST", {}));
document.getElementById("st-run-btn").addEventListener("click", () => authedAction("/speedtest", "POST", {}));
document.getElementById("st-cancel-btn").addEventListener("click", () => authedAction("/speedtest/cancel", "POST", {}));
document.getElementById("st-copy-btn").addEventListener("click", (e) => {
  if (lastSpeedtest && lastSpeedtest.markdown_card) {
    flashCopy(e.target, lastSpeedtest.markdown_card, I18N[lang] || I18N.en);
  }
});
let rulesLoaded = false;
async function update() {
  const t = I18N[lang] || I18N.en;
  try {
    const tok = sessionToken();
    const authHeaders = tok ? { "Authorization": "Bearer " + tok } : undefined;
    const reqs = [
      fetch("/status", { cache: "no-store", headers: authHeaders }),
      fetch("/timeline", { cache: "no-store", headers: authHeaders }),
      fetch("/speedtest", { cache: "no-store", headers: authHeaders })
    ];
    if (tok) {
      reqs.push(fetch("/rules", { cache: "no-store", headers: authHeaders }));
      reqs.push(fetch("/downloads", { cache: "no-store", headers: authHeaders }));
    } else {
      rulesLoaded = false;
    }
    const [rStatus, rTl, rSt, rRules, rDl] = await Promise.all(reqs);
    if (!rStatus.ok) throw new Error("HTTP " + rStatus.status);
    const s = await rStatus.json();
    lastStatus = s;
    if (rTl && rTl.ok) lastTimeline = await rTl.json();
    if (rSt && rSt.ok) lastSpeedtest = await rSt.json();
    if (rRules && rRules.ok) {
      lastRules = await rRules.json();
      rulesLoaded = true;
    } else if (tok) {
      rulesLoaded = false;
    }
    if (rDl && rDl.ok) lastDownloads = await rDl.json();
    const ifaces = Array.isArray(s.ifaces) ? s.ifaces : [];
    const sumD = ifaces.reduce((a, i) => a + Number(i.down_mbps || 0), 0);
    const sumU = ifaces.reduce((a, i) => a + Number(i.up_mbps || 0), 0);
    historyDown.push(sumD);
    historyUp.push(sumU);
    if (historyDown.length > MAX_PTS) historyDown.shift();
    if (historyUp.length > MAX_PTS) historyUp.shift();
    render(s);
    if (lastSpeedtest && lastSpeedtest.state === "running") {
      setTimeout(async () => {
        try {
          const r = await fetch("/speedtest", { cache: "no-store" });
          if (r.ok) {
            lastSpeedtest = await r.json();
            renderSpeedtest(I18N[lang] || I18N.en);
          }
        } catch {}
      }, 650);
    }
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
            socks_addr: Some("127.0.0.1:1080".parse().unwrap()),
            http_proxy_addr: Some("127.0.0.1:8080".parse().unwrap()),
            call_shield: None,
            budgets: None,
            speedtest: None,
            pairing: Default::default(),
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
        assert_eq!(status["ssid"], "");
        assert!(status["budgets"].is_null());
        assert!(!status.to_string().contains("test-only-private-token"));
        assert_eq!(
            client
                .get(format!("{base}/status"))
                .header("Host", "evil.example")
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::FORBIDDEN
        );
        assert!(
            validate_api_download_output("/Users/example/Library/LaunchAgents/bad.plist", true)
                .is_err()
        );
        assert!(validate_api_download_output("relative/file.bin", true).is_err());
        assert!(validate_api_download_output("/tmp/.zshrc", true).is_err());
        assert!(validate_api_download_output("/tmp/../etc/passwd", true).is_err());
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
        assert_eq!(
            client
                .post(format!("{base}/downloads/missing-id/pause"))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            client
                .post(format!("{base}/downloads/missing-id/pause"))
                .bearer_auth("test-only-private-token")
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            client
                .post(format!("{base}/downloads/missing-id/resume"))
                .bearer_auth("test-only-private-token")
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::NOT_FOUND
        );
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
            socks_addr: None,
            http_proxy_addr: None,
            call_shield: None,
            budgets: None,
            speedtest: None,
            pairing: Default::default(),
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

    #[tokio::test]
    async fn proxy_pac_returns_autoconfig_with_socks_http_and_direct_bypass() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = crate::model::NetworkConfig::new(dir.path().into());
        config.allow_loopback_tests = true;
        config.fixed_interfaces = Some(vec![]);
        let network = Network::new(config).unwrap();
        let state = ApiState {
            network: network.clone(),
            downloads: DownloadManager::new(network),
            stats: Telemetry::new(),
            token: Arc::new("test-only-private-token".into()),
            config_dir: dir.path().into(),
            socks_addr: Some("127.0.0.1:1080".parse().unwrap()),
            http_proxy_addr: Some("127.0.0.1:8080".parse().unwrap()),
            call_shield: None,
            budgets: None,
            speedtest: None,
            pairing: Default::default(),
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, router(state)).await });
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let resp = client
            .get(format!("{base}/proxy.pac"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(
            resp.headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v.contains("application/x-ns-proxy-autoconfig"))
        );
        let body = resp.text().await.unwrap();
        assert!(body.contains("FindProxyForURL"));
        assert!(body.contains("SOCKS5 127.0.0.1:1080; PROXY 127.0.0.1:8080; DIRECT"));
        assert!(body.contains("u.indexOf(':') !== -1"));
        assert!(body.contains("return 'DIRECT';"));
        server.abort();
    }

    #[tokio::test]
    async fn phase_b_intelligence_endpoints_enforce_auth_and_persist_policies() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = crate::model::NetworkConfig::new(dir.path().into());
        config.allow_loopback_tests = true;
        config.fixed_interfaces = Some(vec![]);
        let stats = Telemetry::new();
        let network = Network::new(config).unwrap();
        let budgets = BudgetManager::load(dir.path().into(), Some(stats.clone()));
        network.attach_telemetry(stats.clone());
        network.attach_budgets(budgets.clone());
        let call_shield = CallShield::new(dir.path().into(), network.clone(), Some(stats.clone()));
        let speedtest = SpeedtestManager::new(network.clone());
        let downloads = DownloadManager::new(network.clone());
        let state = ApiState {
            network,
            downloads,
            stats,
            token: Arc::new("test-only-private-token".into()),
            config_dir: dir.path().into(),
            socks_addr: Some("127.0.0.1:1080".parse().unwrap()),
            http_proxy_addr: Some("127.0.0.1:8080".parse().unwrap()),
            call_shield: Some(call_shield),
            budgets: Some(budgets),
            speedtest: Some(speedtest),
            pairing: Default::default(),
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, router(state)).await });
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let tok = "test-only-private-token";

        // Unauthenticated read endpoints succeed.
        assert_eq!(
            client
                .get(format!("{base}/timeline"))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
        assert_eq!(
            client
                .get(format!("{base}/call-shield"))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
        assert_eq!(
            client
                .get(format!("{base}/speedtest"))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );

        // Mutations & private config GETs require Bearer auth and reject untrusted Origin.
        for path in ["/rules", "/budgets", "/profiles"] {
            assert_eq!(
                client
                    .get(format!("{base}{path}"))
                    .send()
                    .await
                    .unwrap()
                    .status(),
                StatusCode::UNAUTHORIZED
            );
        }
        assert_eq!(
            client
                .post(format!("{base}/call-shield"))
                .bearer_auth(tok)
                .header("Origin", "https://untrusted.test")
                .json(&json!({"mode":"on"}))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED
        );

        // Authenticated Call Shield toggle works and records timeline event.
        let cs: Value = client
            .post(format!("{base}/call-shield"))
            .bearer_auth(tok)
            .json(&json!({"mode":"on"}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(cs["active"], true);
        let tl: Value = client
            .get(format!("{base}/timeline"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(!tl.as_array().unwrap().is_empty());

        // PUT/GET rules, budgets, profiles round-trip cleanly.
        assert_eq!(
            client
                .put(format!("{base}/rules"))
                .bearer_auth(tok)
                .json(&json!({"rules":[{"app":"steam","strategy":"bandwidth","block_on_cellular":true}]}))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
        let got_rules: Value = client
            .get(format!("{base}/rules"))
            .bearer_auth(tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(got_rules["rules"][0]["block_on_cellular"], true);

        assert_eq!(
            client
                .put(format!("{base}/budgets"))
                .bearer_auth(tok)
                .json(&json!({"rules":{"cellular":{"daily_limit_bytes":5000000}}}))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
        assert_eq!(
            client
                .put(format!("{base}/profiles"))
                .bearer_auth(tok)
                .json(&json!({"HotelWiFi":{"preset":"travel"}}))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
        let got_profiles: Value = client
            .get(format!("{base}/profiles"))
            .bearer_auth(tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(got_profiles["HotelWiFi"]["preset"], "travel");

        // POST /speedtest returns 400 when 0 admitted links exist.
        assert_eq!(
            client
                .post(format!("{base}/speedtest"))
                .bearer_auth(tok)
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::BAD_REQUEST
        );
        server.abort();
    }

    #[tokio::test]
    async fn extension_allowlist_and_same_origin_auth_enforce_strict_origin_isolation() {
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
            socks_addr: Some("127.0.0.1:1080".parse().unwrap()),
            http_proxy_addr: Some("127.0.0.1:8080".parse().unwrap()),
            call_shield: None,
            budgets: None,
            speedtest: None,
            pairing: Default::default(),
        };
        let allowed_ext = "chrome-extension://abcdefghijklmnopabcdefghijklmnop";
        let unlisted_ext = "chrome-extension://zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz";
        save_extension_origins(dir.path(), &[allowed_ext.into()]).unwrap();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let host_port = listener.local_addr().unwrap();
        let base = format!("http://{host_port}");
        let server = tokio::spawn(async move { axum::serve(listener, router(state)).await });
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let tok = "test-only-private-token";

        // Allowlisted extension preflight and Bearer POST succeed with matching CORS header.
        let preflight = client
            .request(reqwest::Method::OPTIONS, format!("{base}/downloads"))
            .header("Origin", allowed_ext)
            .send()
            .await
            .unwrap();
        assert_eq!(preflight.status(), StatusCode::NO_CONTENT);
        assert_eq!(
            preflight
                .headers()
                .get("access-control-allow-origin")
                .and_then(|v| v.to_str().ok()),
            Some(allowed_ext)
        );
        let ext_list = client
            .get(format!("{base}/downloads"))
            .bearer_auth(tok)
            .header("Origin", allowed_ext)
            .send()
            .await
            .unwrap();
        assert_eq!(ext_list.status(), StatusCode::OK);
        assert_eq!(
            ext_list
                .headers()
                .get("access-control-allow-origin")
                .and_then(|v| v.to_str().ok()),
            Some(allowed_ext)
        );

        // Unlisted extension, null origin, and web origins are rejected.
        for bad_origin in [unlisted_ext, "https://evil.test", "null", "file://"] {
            let r = client
                .get(format!("{base}/downloads"))
                .bearer_auth(tok)
                .header("Origin", bad_origin)
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::UNAUTHORIZED, "{bad_origin}");
            assert!(r.headers().get("access-control-allow-origin").is_none());
        }

        // Same-origin local dashboard unlock succeeds; cross-site spoof fails.
        let same_origin = client
            .get(format!("{base}/downloads"))
            .bearer_auth(tok)
            .header("Origin", &base)
            .header("Sec-Fetch-Site", "same-origin")
            .send()
            .await
            .unwrap();
        assert_eq!(same_origin.status(), StatusCode::OK);

        let cross_site = client
            .get(format!("{base}/downloads"))
            .bearer_auth(tok)
            .header("Origin", &base)
            .header("Sec-Fetch-Site", "cross-site")
            .send()
            .await
            .unwrap();
        assert_eq!(cross_site.status(), StatusCode::UNAUTHORIZED);
        server.abort();
    }

    #[tokio::test]
    async fn extension_pairing_code_flow_allowlists_origin_and_is_single_use() {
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
            socks_addr: Some("127.0.0.1:1080".parse().unwrap()),
            http_proxy_addr: Some("127.0.0.1:8080".parse().unwrap()),
            call_shield: None,
            budgets: None,
            speedtest: None,
            pairing: Default::default(),
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, router(state)).await });
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let tok = "test-only-private-token";
        let ext_origin = "chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

        // Unauthenticated start fails.
        assert_eq!(
            client
                .post(format!("{base}/extension/pair/start"))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED
        );
        // Authenticated start mints code.
        let started: Value = client
            .post(format!("{base}/extension/pair/start"))
            .bearer_auth(tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let code = started["code"].as_str().unwrap().to_owned();
        assert_eq!(code.len(), 9);

        // Non-extension origin rejected.
        assert_eq!(
            client
                .post(format!("{base}/extension/pair/complete"))
                .header("Origin", "https://evil.example")
                .json(&json!({"code": code}))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::FORBIDDEN
        );
        // Wrong code rejected.
        assert_eq!(
            client
                .post(format!("{base}/extension/pair/complete"))
                .header("Origin", ext_origin)
                .json(&json!({"code": "0000-0000"}))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::FORBIDDEN
        );
        // Preflight for /extension/pair/complete works for valid extension origin even before allowlisting.
        let pre = client
            .request(
                reqwest::Method::OPTIONS,
                format!("{base}/extension/pair/complete"),
            )
            .header("Origin", ext_origin)
            .send()
            .await
            .unwrap();
        assert_eq!(pre.status(), StatusCode::NO_CONTENT);
        assert_eq!(
            pre.headers()
                .get("access-control-allow-origin")
                .and_then(|v| v.to_str().ok()),
            Some(ext_origin)
        );
        // Valid completion succeeds and returns a dedicated scoped token + persists origin.
        let paired_resp = client
            .post(format!("{base}/extension/pair/complete"))
            .header("Origin", ext_origin)
            .json(&json!({"code": code.to_lowercase().replace('-', "")}))
            .send()
            .await
            .unwrap();
        assert_eq!(paired_resp.status(), StatusCode::OK);
        let paired: Value = paired_resp.json().await.unwrap();
        let ext_tok = paired["token"].as_str().unwrap().to_owned();
        assert_ne!(
            ext_tok, tok,
            "extension must receive a scoped token, not master token"
        );
        assert!(ext_tok.len() >= 32);
        assert!(load_extension_origins(dir.path()).contains(&ext_origin.to_owned()));

        // Returned scoped token + origin now work on protected endpoint.
        assert_eq!(
            client
                .get(format!("{base}/downloads"))
                .bearer_auth(&ext_tok)
                .header("Origin", ext_origin)
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
        // Scoped extension token cannot authenticate non-extension callers or mint pairing codes.
        assert_eq!(
            client
                .get(format!("{base}/downloads"))
                .bearer_auth(&ext_tok)
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            client
                .post(format!("{base}/extension/pair/start"))
                .bearer_auth(&ext_tok)
                .header("Origin", ext_origin)
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::FORBIDDEN
        );
        // Revoking the origin immediately invalidates the scoped token.
        save_extension_origins(dir.path(), &[]).unwrap();
        assert_eq!(
            client
                .get(format!("{base}/downloads"))
                .bearer_auth(&ext_tok)
                .header("Origin", ext_origin)
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED
        );
        // Replaying consumed code fails.
        assert_eq!(
            client
                .post(format!("{base}/extension/pair/complete"))
                .header("Origin", ext_origin)
                .json(&json!({"code": code}))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::FORBIDDEN
        );
        server.abort();
    }

    #[tokio::test]
    async fn extension_pairing_code_locks_out_after_five_failures() {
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
            socks_addr: None,
            http_proxy_addr: None,
            call_shield: None,
            budgets: None,
            speedtest: None,
            pairing: Default::default(),
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, router(state)).await });
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let tok = "test-only-private-token";
        let ext_origin = "chrome-extension://bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let started: Value = client
            .post(format!("{base}/extension/pair/start"))
            .bearer_auth(tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let code = started["code"].as_str().unwrap().to_owned();
        let wrong = if code == "DEAD-BEEF" {
            "CAFE-BABE"
        } else {
            "DEAD-BEEF"
        };
        for _ in 0..5 {
            assert_eq!(
                client
                    .post(format!("{base}/extension/pair/complete"))
                    .header("Origin", ext_origin)
                    .json(&json!({"code": wrong}))
                    .send()
                    .await
                    .unwrap()
                    .status(),
                StatusCode::FORBIDDEN
            );
        }
        // Even the real code must now fail because session was cleared.
        assert_eq!(
            client
                .post(format!("{base}/extension/pair/complete"))
                .header("Origin", ext_origin)
                .json(&json!({"code": code}))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::FORBIDDEN
        );
        server.abort();
    }
}
