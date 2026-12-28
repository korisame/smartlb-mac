//! 1-click local per-link and aggregate HTTPS speedtest (download + upload + bufferbloat/RPM).
use crate::{
    model::{Interface, bufferbloat_grade_for, rpm_for_rtt},
    network::Network,
    upload::build_bound_client_with_ua,
};
use futures_util::{StreamExt, stream::FuturesUnordered};
use reqwest::{Body, Client, Method, header};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashMap},
    io,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
use tokio_util::sync::CancellationToken;
use url::Url;

const CLOUDFLARE_DOWNLOAD_TEMPLATE: &str = "https://speed.cloudflare.com/__down?bytes={bytes}";
const CLOUDFLARE_PROBE_URL: &str = "https://speed.cloudflare.com/__down?bytes=64";
const CLOUDFLARE_UPLOAD_URL: &str = "https://speed.cloudflare.com/__up";
const CLOUDFLARE_REFERER: &str = "https://speed.cloudflare.com/";

const APPLE_DOWNLOAD_URL: &str = "https://mensura.cdn-apple.com/api/v1/gm/large";
const APPLE_PROBE_URL: &str = "https://mensura.cdn-apple.com/api/v1/gm/small";
const APPLE_UPLOAD_URL: &str = "https://mensura.cdn-apple.com/api/v1/gm/slurp";

const DEFAULT_CHUNK_BYTES: u64 = 25_000_000;
const MAX_BYTES_NON_CELLULAR: u64 = 512 * 1024 * 1024;
const MAX_BYTES_CELLULAR: u64 = 64 * 1024 * 1024;
const MAX_UPLOAD_BYTES_NON_CELLULAR: u64 = 64 * 1024 * 1024;
const MAX_UPLOAD_BYTES_CELLULAR: u64 = 16 * 1024 * 1024;
const SINGLE_STAGE_DURATION: Duration = Duration::from_secs(4);
const MULTI_SINGLE_STAGE_DURATION: Duration = Duration::from_millis(3500);
const AGGREGATE_STAGE_DURATION: Duration = Duration::from_millis(4500);
const UPLOAD_STAGE_DURATION: Duration = Duration::from_millis(3500);
const DOWNLOAD_STREAMS_PER_LINK: usize = 4;
const UPLOAD_STREAMS_PER_LINK: usize = 2;
const RTT_PROBE_TIMEOUT: Duration = Duration::from_secs(2);
const RTT_IDLE_SAMPLES: usize = 3;
const RTT_LOADED_INITIAL_DELAY: Duration = Duration::from_millis(250);
const RTT_LOADED_INTERVAL: Duration = Duration::from_millis(350);
const LIVE_TICK_INTERVAL: Duration = Duration::from_millis(250);
const STEADY_SPAN_THRESHOLD: Duration = Duration::from_millis(200);
const MIN_UPLOAD_CHUNK_BYTES: u64 = 128 * 1024;
const MAX_UPLOAD_CHUNK_BYTES: u64 = 4 * 1024 * 1024;
const UPLOAD_STREAM_BLOCK: usize = 64 * 1024;

static ZERO_UPLOAD_BLOCK: [u8; UPLOAD_STREAM_BLOCK] = [0u8; UPLOAD_STREAM_BLOCK];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StartError {
    AlreadyRunning,
    NoAdmittedLinks,
}

#[derive(Clone, Debug)]
pub(crate) struct SpeedtestEndpoint {
    pub provider: String,
    pub download_template: String,
    pub probe_template: String,
    pub upload_url: Option<String>,
    pub upload_method: Method,
    pub referer: Option<String>,
    pub chunk_bytes: u64,
}

fn default_endpoints() -> Vec<SpeedtestEndpoint> {
    vec![
        SpeedtestEndpoint {
            provider: "cloudflare".into(),
            download_template: CLOUDFLARE_DOWNLOAD_TEMPLATE.into(),
            probe_template: CLOUDFLARE_PROBE_URL.into(),
            upload_url: Some(CLOUDFLARE_UPLOAD_URL.into()),
            upload_method: Method::POST,
            referer: Some(CLOUDFLARE_REFERER.into()),
            chunk_bytes: DEFAULT_CHUNK_BYTES,
        },
        SpeedtestEndpoint {
            provider: "apple".into(),
            download_template: APPLE_DOWNLOAD_URL.into(),
            probe_template: APPLE_PROBE_URL.into(),
            upload_url: Some(APPLE_UPLOAD_URL.into()),
            upload_method: Method::PUT,
            referer: None,
            chunk_bytes: DEFAULT_CHUNK_BYTES,
        },
    ]
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct LinkSpeedResult {
    pub iface: String,
    pub label: String,
    pub cellular: bool,
    pub single_mbps: f64,
    pub single_bytes: u64,
    pub single_elapsed_ms: u64,
    pub aggregate_mbps: f64,
    pub aggregate_bytes: u64,
    #[serde(default)]
    pub upload_mbps: f64,
    #[serde(default)]
    pub upload_bytes: u64,
    #[serde(default)]
    pub upload_elapsed_ms: u64,
    pub idle_rtt_ms: f64,
    pub loaded_rtt_ms: f64,
    pub bufferbloat_ms: f64,
    pub rpm: u32,
    pub bufferbloat_grade: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct SpeedtestSnapshot {
    pub state: String,
    pub stage: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub current_iface: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub run_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub started_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<String>,
    pub links: Vec<LinkSpeedResult>,
    pub sum_single_mbps: f64,
    pub aggregate_mbps: f64,
    pub aggregate_elapsed_ms: u64,
    #[serde(default)]
    pub aggregate_upload_mbps: f64,
    #[serde(default)]
    pub aggregate_upload_elapsed_ms: u64,
    #[serde(default)]
    pub progress_pct: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub speedup_factor: Option<f64>,
    pub markdown_card: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

struct ActiveRun {
    cancel: CancellationToken,
}

pub struct SpeedtestManager {
    network: Arc<Network>,
    endpoints: Vec<SpeedtestEndpoint>,
    max_bytes_non_cellular: u64,
    max_bytes_cellular: u64,
    max_upload_bytes_non_cellular: u64,
    max_upload_bytes_cellular: u64,
    single_duration: Duration,
    multi_single_duration: Duration,
    aggregate_duration: Duration,
    upload_duration: Duration,
    download_streams: usize,
    upload_streams: usize,
    allow_loopback_http: bool,
    state: Mutex<(SpeedtestSnapshot, Option<ActiveRun>)>,
}

#[derive(Clone)]
struct LinkTarget {
    iface: Interface,
    label: String,
    baseline_idle_rtt: f64,
}

#[derive(Clone)]
struct ResolvedLinkEndpoint {
    endpoint: SpeedtestEndpoint,
    client: Client,
    probe_client: Client,
}

fn mbps(bytes: u64, elapsed: Duration) -> f64 {
    let secs = elapsed.as_secs_f64();
    if bytes == 0 || secs <= 0.0 {
        return 0.0;
    }
    bytes as f64 * 8.0 / secs / 1e6
}

fn median(samples: &[f64]) -> Option<f64> {
    let mut vals: Vec<f64> = samples
        .iter()
        .copied()
        .filter(|v| v.is_finite() && *v > 0.0)
        .collect();
    if vals.is_empty() {
        return None;
    }
    vals.sort_by(f64::total_cmp);
    let mid = vals.len() / 2;
    Some(if vals.len() % 2 == 1 {
        vals[mid]
    } else {
        (vals[mid - 1] + vals[mid]) * 0.5
    })
}

fn concise_reqwest_error(err: &reqwest::Error) -> String {
    if err.is_timeout() {
        return "timeout".into();
    }
    let lower = err.to_string().to_ascii_lowercase();
    if lower.contains("dns") || lower.contains("lookup") || lower.contains("nodename") {
        return "DNS error".into();
    }
    if lower.contains("tls")
        || lower.contains("ssl")
        || lower.contains("certificate")
        || lower.contains("handshake")
    {
        return "TLS error".into();
    }
    if err.is_connect() {
        return "connection failed".into();
    }
    if err.is_body() || err.is_decode() {
        return "stream interrupted".into();
    }
    "request failed".into()
}

fn claim_bytes(counter: &AtomicU64, max_bytes: u64, amount: u64) -> u64 {
    let mut cur = counter.load(Ordering::Acquire);
    loop {
        if cur >= max_bytes {
            return 0;
        }
        let take = amount.min(max_bytes - cur);
        match counter.compare_exchange_weak(
            cur,
            cur.saturating_add(take),
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => return take,
            Err(next) => cur = next,
        }
    }
}

fn format_markdown_card(snap: &SpeedtestSnapshot) -> String {
    let mut out = String::new();
    let multi = snap.links.len() >= 2;
    let best_single = snap.links.iter().map(|l| l.single_mbps).fold(0.0, f64::max);
    let factor = if multi && best_single > 0.0 && snap.aggregate_mbps > 0.0 {
        format!(
            " ({:.2}x vs fastest single link)",
            snap.aggregate_mbps / best_single
        )
    } else {
        String::new()
    };
    let upload_note = if snap.aggregate_upload_mbps > 0.0 {
        format!(", {:.1} Mbps upload", snap.aggregate_upload_mbps)
    } else {
        String::new()
    };
    let provider_note = snap
        .provider
        .as_deref()
        .filter(|p| !p.is_empty())
        .map(|p| format!(" [{p}]"))
        .unwrap_or_default();

    if multi {
        out.push_str(&format!(
            "**SmartLB Aggregate Speedtest**{}: {:.1} Mbps combined{}{}\n\n",
            provider_note, snap.aggregate_mbps, factor, upload_note
        ));
        out.push_str(
            "| Link | Single Down | Combined Down | Upload | Idle RTT | Loaded RTT | Bloat (RPM) |\n",
        );
        out.push_str("|---|---:|---:|---:|---:|---:|---|\n");
    } else {
        out.push_str(&format!(
            "**SmartLB Speedtest**{}: {:.1} Mbps download{}\n\n",
            provider_note, snap.aggregate_mbps, upload_note
        ));
        out.push_str("| Link | Download | Upload | Idle RTT | Loaded RTT | Bloat (RPM) |\n");
        out.push_str("|---|---:|---:|---:|---:|---|\n");
    }

    for l in &snap.links {
        let label = if l.label.is_empty() {
            l.iface.as_str()
        } else {
            l.label.as_str()
        };
        let up_col = if l.upload_mbps > 0.0 {
            format!("{:.1} Mbps", l.upload_mbps)
        } else {
            "-".into()
        };
        let idle_col = if l.idle_rtt_ms > 0.0 {
            format!("{:.0} ms", l.idle_rtt_ms)
        } else {
            "-".into()
        };
        let loaded_col = if l.loaded_rtt_ms > 0.0 {
            format!("{:.0} ms", l.loaded_rtt_ms)
        } else {
            "-".into()
        };
        let grade = if let Some(err) = l.error.as_deref().filter(|_| l.single_bytes == 0) {
            format!("failed ({err})")
        } else if !l.bufferbloat_grade.is_empty() {
            format!("{} ({} RPM)", l.bufferbloat_grade, l.rpm)
        } else if l.rpm > 0 {
            format!("{} RPM", l.rpm)
        } else {
            "-".into()
        };
        if multi {
            out.push_str(&format!(
                "| {} ({}) | {:.1} Mbps | {:.1} Mbps | {} | {} | {} | {} |\n",
                label,
                l.iface,
                l.single_mbps,
                l.aggregate_mbps,
                up_col,
                idle_col,
                loaded_col,
                grade
            ));
        } else {
            out.push_str(&format!(
                "| {} ({}) | {:.1} Mbps | {} | {} | {} | {} |\n",
                label, l.iface, l.single_mbps, up_col, idle_col, loaded_col, grade
            ));
        }
    }
    out
}

fn build_endpoint_url(
    template: &str,
    bytes: u64,
    allow_loopback_http: bool,
) -> Result<Url, String> {
    let raw = template.replace("{bytes}", &bytes.to_string());
    let mut url = Url::parse(&raw).map_err(|_| "invalid speedtest endpoint URL")?;
    let loopback = url
        .host_str()
        .and_then(|h| h.trim_matches(['[', ']']).parse::<std::net::IpAddr>().ok())
        .is_some_and(|ip| ip.is_loopback());
    if url.scheme() != "https" && !(allow_loopback_http && url.scheme() == "http" && loopback) {
        return Err("speedtest requires HTTPS (or loopback HTTP in test fixtures)".into());
    }
    url.set_fragment(None);
    Ok(url)
}

fn apply_endpoint_headers(
    mut req: reqwest::RequestBuilder,
    endpoint: &SpeedtestEndpoint,
) -> reqwest::RequestBuilder {
    req = req.header(header::ACCEPT, "*/*");
    if let Some(ref referer) = endpoint.referer {
        req = req.header(header::REFERER, referer);
    }
    req
}

async fn send_single_probe_rtt(
    network: &Network,
    iface: &Interface,
    client: &Client,
    endpoint: &SpeedtestEndpoint,
    url: &Url,
    cancel: &CancellationToken,
) -> Result<f64, String> {
    let started = Instant::now();
    let req =
        apply_endpoint_headers(client.get(url.clone()).timeout(RTT_PROBE_TIMEOUT), endpoint).send();
    let resp = tokio::select! {
        biased;
        _ = cancel.cancelled() => return Err("cancelled".into()),
        r = req => match r {
            Ok(r) => r,
            Err(e) => return Err(concise_reqwest_error(&e)),
        }
    };
    if !resp.status().is_success() {
        return Err(format!("HTTP {}", resp.status()));
    }
    let mut stream = resp.bytes_stream();
    while let Some(chunk) = tokio::select! {
        biased;
        _ = cancel.cancelled() => return Err("cancelled".into()),
        next = stream.next() => next,
    } {
        match chunk {
            Ok(bytes) => network.add_probe_bytes(iface, 0, bytes.len() as u64),
            Err(e) => return Err(concise_reqwest_error(&e)),
        }
    }
    let ms = started.elapsed().as_secs_f64() * 1000.0;
    if ms.is_finite() && ms > 0.0 {
        Ok(ms)
    } else {
        Err("invalid RTT sample".into())
    }
}

async fn measure_idle_rtt(
    network: &Network,
    iface: &Interface,
    probe_client: &Client,
    endpoint: &SpeedtestEndpoint,
    allow_loopback_http: bool,
    cancel: &CancellationToken,
) -> Result<Option<f64>, String> {
    let probe_url = build_endpoint_url(&endpoint.probe_template, 64, allow_loopback_http)?;
    // Warm up TCP+TLS connection first so subsequent idle/loaded RTT samples measure pure HTTP RTT.
    let warm_rtt =
        send_single_probe_rtt(network, iface, probe_client, endpoint, &probe_url, cancel).await?;
    let mut samples = Vec::with_capacity(RTT_IDLE_SAMPLES);
    for _ in 0..RTT_IDLE_SAMPLES {
        if cancel.is_cancelled() {
            return Err("cancelled".into());
        }
        if let Ok(ms) =
            send_single_probe_rtt(network, iface, probe_client, endpoint, &probe_url, cancel).await
        {
            samples.push(ms);
        }
    }
    Ok(median(&samples).or(Some(warm_rtt)))
}

async fn sample_loaded_rtt_loop(
    network: &Network,
    iface: &Interface,
    probe_client: &Client,
    endpoint: &SpeedtestEndpoint,
    allow_loopback_http: bool,
    bytes_started: Arc<AtomicBool>,
    stage_cancel: CancellationToken,
) -> Option<f64> {
    let probe_url = build_endpoint_url(&endpoint.probe_template, 64, allow_loopback_http).ok()?;
    // Wait until download has started transferring bytes, then let TCP ramp up briefly.
    let wait_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while !bytes_started.load(Ordering::Acquire) {
        if stage_cancel.is_cancelled() || tokio::time::Instant::now() >= wait_deadline {
            return None;
        }
        tokio::select! {
            biased;
            _ = stage_cancel.cancelled() => return None,
            _ = tokio::time::sleep(Duration::from_millis(25)) => {}
        }
    }
    tokio::select! {
        biased;
        _ = stage_cancel.cancelled() => return None,
        _ = tokio::time::sleep(RTT_LOADED_INITIAL_DELAY) => {}
    }
    let mut samples = Vec::new();
    loop {
        if stage_cancel.is_cancelled() {
            break;
        }
        if let Ok(ms) = send_single_probe_rtt(
            network,
            iface,
            probe_client,
            endpoint,
            &probe_url,
            &stage_cancel,
        )
        .await
        {
            samples.push(ms);
        }
        if stage_cancel.is_cancelled() {
            break;
        }
        tokio::select! {
            biased;
            _ = stage_cancel.cancelled() => break,
            _ = tokio::time::sleep(RTT_LOADED_INTERVAL) => {}
        }
    }
    median(&samples)
}

#[derive(Clone, Copy)]
struct DownloadStageCfg {
    max_bytes: u64,
    streams: usize,
    allow_loopback_http: bool,
    deadline: tokio::time::Instant,
    measure_loaded_rtt: bool,
}

struct DownloadOutcome {
    bytes: u64,
    elapsed: Duration,
    first_byte_at: Option<Instant>,
    last_byte_at: Option<Instant>,
    loaded_rtt_ms: Option<f64>,
    error: Option<String>,
}

async fn run_download_streams(
    network: Arc<Network>,
    iface: Interface,
    resolved: ResolvedLinkEndpoint,
    cfg: DownloadStageCfg,
    live_bytes: Arc<AtomicU64>,
    cancel: CancellationToken,
) -> DownloadOutcome {
    let deadline = cfg.deadline;
    let measure_loaded_rtt = cfg.measure_loaded_rtt;
    let stage_started = Instant::now();
    let stage_cancel = cancel.child_token();
    let stream_count = if cfg.max_bytes <= 1024 * 1024 {
        1
    } else {
        cfg.streams.max(1)
    };
    let bytes_started = Arc::new(AtomicBool::new(false));
    let first_byte_at = Arc::new(Mutex::new(None::<Instant>));
    let last_byte_at = Arc::new(Mutex::new(None::<Instant>));
    let first_error = Arc::new(Mutex::new(None::<String>));
    let fatal_zero = Arc::new(AtomicBool::new(false));

    let probe_net = network.clone();
    let probe_iface = iface.clone();
    let probe_client = resolved.probe_client.clone();
    let probe_endpoint = resolved.endpoint.clone();
    let probe_started = bytes_started.clone();
    let probe_cancel = stage_cancel.child_token();
    let probe_fut = async move {
        if measure_loaded_rtt {
            sample_loaded_rtt_loop(
                &probe_net,
                &probe_iface,
                &probe_client,
                &probe_endpoint,
                cfg.allow_loopback_http,
                probe_started,
                probe_cancel,
            )
            .await
        } else {
            None
        }
    };

    let dl_cancel = stage_cancel.clone();
    let dl_bytes = live_bytes.clone();
    let dl_first = first_byte_at.clone();
    let dl_last = last_byte_at.clone();
    let dl_err = first_error.clone();
    let dl_fatal = fatal_zero.clone();
    let dl_started = bytes_started.clone();
    let download_fut = async move {
        let mut tasks = FuturesUnordered::new();
        for _ in 0..stream_count {
            let net = network.clone();
            let iface = iface.clone();
            let client = resolved.client.clone();
            let endpoint = resolved.endpoint.clone();
            let tok = dl_cancel.clone();
            let counter = dl_bytes.clone();
            let first = dl_first.clone();
            let last = dl_last.clone();
            let err_slot = dl_err.clone();
            let fatal = dl_fatal.clone();
            let started_flag = dl_started.clone();
            tasks.push(async move {
                loop {
                    if tok.is_cancelled() || tokio::time::Instant::now() >= deadline {
                        break;
                    }
                    let already = counter.load(Ordering::Acquire);
                    if already >= cfg.max_bytes {
                        break;
                    }
                    let remaining = cfg.max_bytes.saturating_sub(already);
                    let req_bytes = remaining.min(endpoint.chunk_bytes.max(1));
                    let url = match build_endpoint_url(
                        &endpoint.download_template,
                        req_bytes,
                        cfg.allow_loopback_http,
                    ) {
                        Ok(u) => u,
                        Err(e) => {
                            let mut g = err_slot.lock().unwrap_or_else(|p| p.into_inner());
                            if g.is_none() {
                                *g = Some(e);
                            }
                            if counter.load(Ordering::Acquire) == 0 {
                                fatal.store(true, Ordering::Release);
                                tok.cancel();
                            }
                            break;
                        }
                    };
                    let time_left = deadline
                        .saturating_duration_since(tokio::time::Instant::now())
                        .max(Duration::from_millis(100));
                    let req =
                        apply_endpoint_headers(client.get(url).timeout(time_left), &endpoint)
                            .send();
                    let resp = tokio::select! {
                        biased;
                        _ = tok.cancelled() => break,
                        _ = tokio::time::sleep_until(deadline) => break,
                        r = req => match r {
                            Ok(r) => r,
                            Err(e) => {
                                let mut g = err_slot.lock().unwrap_or_else(|p| p.into_inner());
                                if g.is_none() {
                                    *g = Some(concise_reqwest_error(&e));
                                }
                                break;
                            }
                        }
                    };
                    if !resp.status().is_success() {
                        let status = resp.status();
                        let mut g = err_slot.lock().unwrap_or_else(|p| p.into_inner());
                        if g.is_none() {
                            *g = Some(format!("HTTP {status}"));
                        }
                        if counter.load(Ordering::Acquire) == 0
                            && (status.as_u16() == 403
                                || status.as_u16() == 404
                                || status.as_u16() == 429
                                || status.is_server_error())
                        {
                            fatal.store(true, Ordering::Release);
                            tok.cancel();
                        }
                        break;
                    }
                    let mut stream = resp.bytes_stream();
                    let mut got_chunk = false;
                    loop {
                        if tok.is_cancelled()
                            || tokio::time::Instant::now() >= deadline
                            || counter.load(Ordering::Acquire) >= cfg.max_bytes
                        {
                            break;
                        }
                        tokio::select! {
                            biased;
                            _ = tok.cancelled() => break,
                            _ = tokio::time::sleep_until(deadline) => break,
                            chunk = stream.next() => match chunk {
                                Some(Ok(bytes)) => {
                                    if bytes.is_empty() {
                                        continue;
                                    }
                                    let take = claim_bytes(&counter, cfg.max_bytes, bytes.len() as u64);
                                    if take > 0 {
                                        got_chunk = true;
                                        let now = Instant::now();
                                        if !started_flag.swap(true, Ordering::AcqRel) {
                                            let mut f = first.lock().unwrap_or_else(|p| p.into_inner());
                                            if f.is_none() {
                                                *f = Some(now);
                                            }
                                        }
                                        *last.lock().unwrap_or_else(|p| p.into_inner()) = Some(now);
                                        net.add_probe_bytes(&iface, 0, take);
                                    }
                                    if counter.load(Ordering::Acquire) >= cfg.max_bytes {
                                        break;
                                    }
                                }
                                Some(Err(e)) => {
                                    if !got_chunk && counter.load(Ordering::Acquire) == 0 {
                                        let mut g = err_slot.lock().unwrap_or_else(|p| p.into_inner());
                                        if g.is_none() {
                                            *g = Some(concise_reqwest_error(&e));
                                        }
                                    }
                                    break;
                                }
                                None => break,
                            }
                        }
                    }
                    if !got_chunk {
                        break;
                    }
                }
            });
        }
        while tasks.next().await.is_some() {}
        // Stop loaded-RTT probing immediately once saturation ends so we never sample idle latency.
        dl_cancel.cancel();
    };

    let ((), loaded_rtt_ms) = tokio::join!(download_fut, probe_fut);
    let total_bytes = live_bytes.load(Ordering::Acquire);
    let fb = *first_byte_at.lock().unwrap_or_else(|p| p.into_inner());
    let lb = *last_byte_at.lock().unwrap_or_else(|p| p.into_inner());
    let elapsed = match (fb, lb) {
        (Some(start), Some(end)) => {
            let span = end.saturating_duration_since(start);
            if span >= STEADY_SPAN_THRESHOLD {
                span
            } else {
                stage_started.elapsed().max(Duration::from_millis(1))
            }
        }
        _ => stage_started.elapsed().max(Duration::from_millis(1)),
    };
    let error = if cancel.is_cancelled() {
        Some("cancelled".into())
    } else if total_bytes == 0 {
        first_error
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
            .or_else(|| Some("no data received".into()))
    } else {
        None
    };
    DownloadOutcome {
        bytes: total_bytes,
        elapsed,
        first_byte_at: fb,
        last_byte_at: lb,
        loaded_rtt_ms,
        error,
    }
}

fn zero_upload_body(total_bytes: u64, cancel: CancellationToken) -> Body {
    let stream = futures_util::stream::unfold(0u64, move |sent| {
        let tok = cancel.clone();
        async move {
            if sent >= total_bytes {
                return None;
            }
            if tok.is_cancelled() {
                return Some((
                    Err(io::Error::new(io::ErrorKind::Interrupted, "cancelled")),
                    total_bytes,
                ));
            }
            let remaining = (total_bytes - sent) as usize;
            let len = remaining.min(UPLOAD_STREAM_BLOCK);
            Some((Ok(&ZERO_UPLOAD_BLOCK[..len]), sent + len as u64))
        }
    });
    Body::wrap_stream(stream)
}

fn next_adaptive_upload_chunk(prev_chunk: u64, elapsed: Duration) -> u64 {
    let secs = elapsed.as_secs_f64();
    if secs <= 0.005 {
        return (prev_chunk.saturating_mul(2))
            .clamp(MIN_UPLOAD_CHUNK_BYTES, MAX_UPLOAD_CHUNK_BYTES);
    }
    // Target ~0.5s per confirmed upload request so both slow (1 Mbps) and fast (1 Gbps) links measure cleanly.
    let bytes_per_sec = prev_chunk as f64 / secs;
    let raw = (bytes_per_sec * 0.5) as u64;
    let rounded = (raw / (64 * 1024)).max(1) * (64 * 1024);
    rounded.clamp(MIN_UPLOAD_CHUNK_BYTES, MAX_UPLOAD_CHUNK_BYTES)
}

#[derive(Clone, Copy)]
struct UploadStageCfg {
    max_upload_bytes: u64,
    streams: usize,
    allow_loopback_http: bool,
    deadline: tokio::time::Instant,
}

struct UploadOutcome {
    bytes: u64,
    elapsed: Duration,
    first_start: Option<Instant>,
    last_confirm: Option<Instant>,
}

async fn run_upload_streams(
    network: Arc<Network>,
    iface: Interface,
    resolved: ResolvedLinkEndpoint,
    cfg: UploadStageCfg,
    live_bytes: Arc<AtomicU64>,
    cancel: CancellationToken,
) -> UploadOutcome {
    let UploadStageCfg {
        max_upload_bytes,
        streams,
        allow_loopback_http,
        deadline,
    } = cfg;
    let Some(ref raw_upload_url) = resolved.endpoint.upload_url else {
        return UploadOutcome {
            bytes: 0,
            elapsed: Duration::ZERO,
            first_start: None,
            last_confirm: None,
        };
    };
    let Ok(upload_url) = build_endpoint_url(raw_upload_url, 0, allow_loopback_http) else {
        return UploadOutcome {
            bytes: 0,
            elapsed: Duration::ZERO,
            first_start: None,
            last_confirm: None,
        };
    };
    // Build a dedicated bound client if upload host differs from download host.
    let upload_client = if build_endpoint_url(
        &resolved.endpoint.download_template,
        64,
        allow_loopback_http,
    )
    .ok()
    .and_then(|u| u.host_str().map(str::to_owned))
        == upload_url.host_str().map(str::to_owned)
    {
        resolved.client.clone()
    } else {
        match build_bound_client_with_ua(
            &network,
            &cancel,
            &upload_url,
            &iface,
            "SmartLB/5 speedtest",
        )
        .await
        {
            Ok(c) => c,
            Err(_) => {
                return UploadOutcome {
                    bytes: 0,
                    elapsed: Duration::ZERO,
                    first_start: None,
                    last_confirm: None,
                };
            }
        }
    };

    let stage_cancel = cancel.child_token();
    let stream_count = if max_upload_bytes <= 1024 * 1024 {
        1
    } else {
        streams.max(1)
    };
    let reserved = Arc::new(AtomicU64::new(0));
    let first_start = Arc::new(Mutex::new(None::<Instant>));
    let last_confirm = Arc::new(Mutex::new(None::<Instant>));
    let mut tasks = FuturesUnordered::new();

    for _ in 0..stream_count {
        let net = network.clone();
        let iface = iface.clone();
        let client = upload_client.clone();
        let endpoint = resolved.endpoint.clone();
        let url = upload_url.clone();
        let tok = stage_cancel.clone();
        let confirmed = live_bytes.clone();
        let budget = reserved.clone();
        let fs = first_start.clone();
        let lc = last_confirm.clone();
        tasks.push(async move {
            let mut chunk_size = MIN_UPLOAD_CHUNK_BYTES.min(max_upload_bytes);
            loop {
                if tok.is_cancelled() || tokio::time::Instant::now() >= deadline {
                    break;
                }
                let take = claim_bytes(&budget, max_upload_bytes, chunk_size);
                if take == 0 {
                    break;
                }
                let req_start = Instant::now();
                {
                    let mut g = fs.lock().unwrap_or_else(|p| p.into_inner());
                    if g.is_none() {
                        *g = Some(req_start);
                    }
                }
                let time_left = deadline
                    .saturating_duration_since(tokio::time::Instant::now())
                    .max(Duration::from_millis(150));
                let body_cancel = tok.child_token();
                let req = apply_endpoint_headers(
                    client
                        .request(endpoint.upload_method.clone(), url.clone())
                        .header(header::CONTENT_TYPE, "application/octet-stream")
                        .header(header::CONTENT_LENGTH, take)
                        .timeout(time_left)
                        .body(zero_upload_body(take, body_cancel.clone())),
                    &endpoint,
                )
                .send();
                let resp = tokio::select! {
                    biased;
                    _ = tok.cancelled() => {
                        body_cancel.cancel();
                        break;
                    }
                    _ = tokio::time::sleep_until(deadline) => {
                        body_cancel.cancel();
                        break;
                    }
                    r = req => match r {
                        Ok(r) => r,
                        Err(_) => break,
                    }
                };
                if !resp.status().is_success() {
                    break;
                }
                // Drain small response body so the keep-alive connection can be reused.
                let _ = tokio::select! {
                    biased;
                    _ = tok.cancelled() => None,
                    _ = tokio::time::sleep_until(deadline) => None,
                    b = resp.bytes() => b.ok(),
                };
                let done_at = Instant::now();
                confirmed.fetch_add(take, Ordering::AcqRel);
                net.add_probe_bytes(&iface, take, 0);
                *lc.lock().unwrap_or_else(|p| p.into_inner()) = Some(done_at);
                chunk_size =
                    next_adaptive_upload_chunk(take, done_at.saturating_duration_since(req_start));
            }
        });
    }
    while tasks.next().await.is_some() {}
    stage_cancel.cancel();

    let bytes = live_bytes.load(Ordering::Acquire);
    let fs = *first_start.lock().unwrap_or_else(|p| p.into_inner());
    let lc = *last_confirm.lock().unwrap_or_else(|p| p.into_inner());
    let elapsed = match (fs, lc) {
        (Some(start), Some(end)) => end
            .saturating_duration_since(start)
            .max(Duration::from_millis(1)),
        _ => Duration::ZERO,
    };
    UploadOutcome {
        bytes,
        elapsed,
        first_start: fs,
        last_confirm: lc,
    }
}

impl SpeedtestManager {
    pub fn new(network: Arc<Network>) -> Arc<Self> {
        Arc::new(Self {
            network,
            endpoints: default_endpoints(),
            max_bytes_non_cellular: MAX_BYTES_NON_CELLULAR,
            max_bytes_cellular: MAX_BYTES_CELLULAR,
            max_upload_bytes_non_cellular: MAX_UPLOAD_BYTES_NON_CELLULAR,
            max_upload_bytes_cellular: MAX_UPLOAD_BYTES_CELLULAR,
            single_duration: SINGLE_STAGE_DURATION,
            multi_single_duration: MULTI_SINGLE_STAGE_DURATION,
            aggregate_duration: AGGREGATE_STAGE_DURATION,
            upload_duration: UPLOAD_STAGE_DURATION,
            download_streams: DOWNLOAD_STREAMS_PER_LINK,
            upload_streams: UPLOAD_STREAMS_PER_LINK,
            allow_loopback_http: false,
            state: Mutex::new((
                SpeedtestSnapshot {
                    state: "idle".into(),
                    stage: "idle".into(),
                    ..SpeedtestSnapshot::default()
                },
                None,
            )),
        })
    }

    #[cfg(test)]
    pub(crate) fn with_config_for_test(
        network: Arc<Network>,
        endpoint_template: String,
        max_bytes: u64,
        stage_timeout: Duration,
        allow_loopback_http: bool,
    ) -> Arc<Self> {
        let ep = SpeedtestEndpoint {
            provider: "test".into(),
            download_template: endpoint_template.clone(),
            probe_template: endpoint_template,
            upload_url: None,
            upload_method: Method::POST,
            referer: None,
            chunk_bytes: max_bytes.max(64),
        };
        Self::with_endpoints_for_test(
            network,
            vec![ep],
            max_bytes,
            max_bytes,
            stage_timeout,
            allow_loopback_http,
        )
    }

    #[cfg(test)]
    pub(crate) fn with_endpoints_for_test(
        network: Arc<Network>,
        endpoints: Vec<SpeedtestEndpoint>,
        max_bytes: u64,
        max_upload_bytes: u64,
        stage_timeout: Duration,
        allow_loopback_http: bool,
    ) -> Arc<Self> {
        Arc::new(Self {
            network,
            endpoints,
            max_bytes_non_cellular: max_bytes,
            max_bytes_cellular: max_bytes,
            max_upload_bytes_non_cellular: max_upload_bytes,
            max_upload_bytes_cellular: max_upload_bytes,
            single_duration: stage_timeout,
            multi_single_duration: stage_timeout,
            aggregate_duration: stage_timeout,
            upload_duration: stage_timeout,
            download_streams: DOWNLOAD_STREAMS_PER_LINK,
            upload_streams: UPLOAD_STREAMS_PER_LINK,
            allow_loopback_http,
            state: Mutex::new((
                SpeedtestSnapshot {
                    state: "idle".into(),
                    stage: "idle".into(),
                    ..SpeedtestSnapshot::default()
                },
                None,
            )),
        })
    }

    pub fn snapshot(&self) -> SpeedtestSnapshot {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .0
            .clone()
    }

    pub fn cancel(&self) -> bool {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if guard.0.state == "running"
            && let Some(active) = &guard.1
        {
            active.cancel.cancel();
            return true;
        }
        false
    }

    pub fn start(self: &Arc<Self>) -> Result<SpeedtestSnapshot, StartError> {
        let targets: Vec<LinkTarget> = self
            .network
            .snapshot()
            .into_iter()
            .filter(|l| l.bulk_eligible)
            .map(|l| LinkTarget {
                label: if l.iface.hardware_port.is_empty() {
                    l.iface.name.clone()
                } else {
                    l.iface.hardware_port.clone()
                },
                baseline_idle_rtt: if l.idle_rtt_ms > 0.0 {
                    l.idle_rtt_ms
                } else {
                    l.rtt_ms
                },
                iface: l.iface,
            })
            .collect();
        if targets.is_empty() {
            return Err(StartError::NoAdmittedLinks);
        }

        let cancel = CancellationToken::new();
        let initial_links: Vec<LinkSpeedResult> = targets
            .iter()
            .map(|t| LinkSpeedResult {
                iface: t.iface.name.clone(),
                label: t.label.clone(),
                cellular: t.iface.cellular,
                idle_rtt_ms: t.baseline_idle_rtt,
                ..LinkSpeedResult::default()
            })
            .collect();
        let initial = SpeedtestSnapshot {
            state: "running".into(),
            stage: "single".into(),
            current_iface: targets.first().map(|t| t.iface.name.clone()),
            run_id: Some(uuid::Uuid::new_v4().to_string()),
            started_at: Some(chrono::Utc::now().to_rfc3339()),
            finished_at: None,
            links: initial_links,
            sum_single_mbps: 0.0,
            aggregate_mbps: 0.0,
            aggregate_elapsed_ms: 0,
            aggregate_upload_mbps: 0.0,
            aggregate_upload_elapsed_ms: 0,
            progress_pct: 2,
            provider: None,
            speedup_factor: None,
            markdown_card: String::new(),
            error: None,
        };

        {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if guard.0.state == "running" {
                return Err(StartError::AlreadyRunning);
            }
            *guard = (
                initial.clone(),
                Some(ActiveRun {
                    cancel: cancel.clone(),
                }),
            );
        }

        let mgr = self.clone();
        tokio::spawn(async move {
            struct PanicGuard {
                mgr: Arc<SpeedtestManager>,
                finished: bool,
            }
            impl Drop for PanicGuard {
                fn drop(&mut self) {
                    if !self.finished {
                        let mut guard = self.mgr.state.lock().unwrap_or_else(|e| e.into_inner());
                        guard.0.state = "failed".into();
                        guard.0.stage = "failed".into();
                        guard.0.error = Some("speedtest task aborted unexpectedly".into());
                        guard.0.finished_at = Some(chrono::Utc::now().to_rfc3339());
                        guard.1 = None;
                    }
                }
            }
            let mut guard = PanicGuard {
                mgr: mgr.clone(),
                finished: false,
            };
            mgr.run_job(targets, cancel).await;
            guard.finished = true;
        });
        Ok(initial)
    }

    fn max_download_for(&self, cellular: bool) -> u64 {
        if cellular {
            self.max_bytes_cellular
        } else {
            self.max_bytes_non_cellular
        }
    }

    fn max_upload_for(&self, cellular: bool) -> u64 {
        if cellular {
            self.max_upload_bytes_cellular
        } else {
            self.max_upload_bytes_non_cellular
        }
    }

    async fn resolve_and_measure_single(
        self: &Arc<Self>,
        target: &LinkTarget,
        stage_duration: Duration,
        progress_start: u8,
        progress_end: u8,
        cancel: &CancellationToken,
    ) -> (
        Option<ResolvedLinkEndpoint>,
        Option<f64>,
        DownloadOutcome,
        Option<String>,
    ) {
        let mut last_error: Option<String> = None;
        for endpoint in &self.endpoints {
            if cancel.is_cancelled() {
                return (
                    None,
                    None,
                    DownloadOutcome {
                        bytes: 0,
                        elapsed: Duration::ZERO,
                        first_byte_at: None,
                        last_byte_at: None,
                        loaded_rtt_ms: None,
                        error: Some("cancelled".into()),
                    },
                    None,
                );
            }
            let dl_url = match build_endpoint_url(
                &endpoint.download_template,
                endpoint
                    .chunk_bytes
                    .min(self.max_download_for(target.iface.cellular)),
                self.allow_loopback_http,
            ) {
                Ok(u) => u,
                Err(e) => {
                    last_error = Some(e);
                    continue;
                }
            };
            let client = match build_bound_client_with_ua(
                &self.network,
                cancel,
                &dl_url,
                &target.iface,
                "SmartLB/5 speedtest",
            )
            .await
            {
                Ok(c) => c,
                Err(e) => {
                    last_error = Some(if cancel.is_cancelled() {
                        "cancelled".into()
                    } else {
                        e
                    });
                    continue;
                }
            };
            let probe_url =
                match build_endpoint_url(&endpoint.probe_template, 64, self.allow_loopback_http) {
                    Ok(u) => u,
                    Err(e) => {
                        last_error = Some(e);
                        continue;
                    }
                };
            let probe_client = match build_bound_client_with_ua(
                &self.network,
                cancel,
                &probe_url,
                &target.iface,
                "SmartLB/5 speedtest-probe",
            )
            .await
            {
                Ok(c) => c,
                Err(e) => {
                    last_error = Some(if cancel.is_cancelled() {
                        "cancelled".into()
                    } else {
                        e
                    });
                    continue;
                }
            };

            let idle_rtt = match measure_idle_rtt(
                &self.network,
                &target.iface,
                &probe_client,
                endpoint,
                self.allow_loopback_http,
                cancel,
            )
            .await
            {
                Ok(rtt) => rtt,
                Err(e) => {
                    last_error = Some(e);
                    if cancel.is_cancelled() {
                        break;
                    }
                    continue;
                }
            };

            let resolved = ResolvedLinkEndpoint {
                endpoint: endpoint.clone(),
                client,
                probe_client,
            };
            let live_bytes = Arc::new(AtomicU64::new(0));
            let dl_started = Instant::now();
            let deadline = tokio::time::Instant::now() + stage_duration;
            let cfg = DownloadStageCfg {
                max_bytes: self.max_download_for(target.iface.cellular),
                streams: self.download_streams,
                allow_loopback_http: self.allow_loopback_http,
                deadline,
                measure_loaded_rtt: true,
            };

            let ticker_cancel = cancel.child_token();
            let ticker_tok = ticker_cancel.clone();
            let ticker_bytes = live_bytes.clone();
            let mgr = self.clone();
            let iface_name = target.iface.name.clone();
            let ticker = tokio::spawn(async move {
                loop {
                    tokio::select! {
                        biased;
                        _ = ticker_tok.cancelled() => break,
                        _ = tokio::time::sleep(LIVE_TICK_INTERVAL) => {
                            let elapsed = dl_started.elapsed();
                            let frac = (elapsed.as_secs_f64() / stage_duration.as_secs_f64().max(0.1)).clamp(0.0, 1.0);
                            let pct = (progress_start as f64 + frac * (progress_end.saturating_sub(progress_start) as f64)).round() as u8;
                            let bytes = ticker_bytes.load(Ordering::Acquire);
                            let rate = mbps(bytes, elapsed);
                            let mut guard = mgr.state.lock().unwrap_or_else(|e| e.into_inner());
                            guard.0.progress_pct = guard.0.progress_pct.max(pct.min(99));
                            if let Some(lk) = guard.0.links.iter_mut().find(|l| l.iface == iface_name) {
                                lk.single_bytes = bytes;
                                lk.single_mbps = rate;
                            }
                        }
                    }
                }
            });

            let outcome = run_download_streams(
                self.network.clone(),
                target.iface.clone(),
                resolved.clone(),
                cfg,
                live_bytes,
                cancel.clone(),
            )
            .await;
            ticker_cancel.cancel();
            let _ = ticker.await;

            if outcome.bytes > 0 {
                return (
                    Some(resolved),
                    idle_rtt,
                    outcome,
                    Some(endpoint.provider.clone()),
                );
            }
            last_error = outcome.error.or(last_error);
            if cancel.is_cancelled() {
                break;
            }
        }
        (
            None,
            None,
            DownloadOutcome {
                bytes: 0,
                elapsed: Duration::ZERO,
                first_byte_at: None,
                last_byte_at: None,
                loaded_rtt_ms: None,
                error: Some(last_error.unwrap_or_else(|| "no reachable speedtest endpoint".into())),
            },
            None,
        )
    }

    async fn run_job(self: Arc<Self>, targets: Vec<LinkTarget>, cancel: CancellationToken) {
        let mut results: BTreeMap<String, LinkSpeedResult> = targets
            .iter()
            .map(|t| {
                (
                    t.iface.name.clone(),
                    LinkSpeedResult {
                        iface: t.iface.name.clone(),
                        label: t.label.clone(),
                        cellular: t.iface.cellular,
                        idle_rtt_ms: t.baseline_idle_rtt,
                        ..LinkSpeedResult::default()
                    },
                )
            })
            .collect();
        let mut resolved_endpoints: HashMap<String, ResolvedLinkEndpoint> = HashMap::new();

        let has_upload = self.endpoints.iter().any(|e| e.upload_url.is_some());
        let has_aggregate = targets.len() >= 2;
        let single_total_weight: u8 = match (has_aggregate, has_upload) {
            (true, true) => 45,
            (true, false) => 55,
            (false, true) => 60,
            (false, false) => 95,
        };
        let agg_end_pct: u8 = if has_upload { 75 } else { 98 };
        let single_stage_dur = if targets.len() >= 2 {
            self.multi_single_duration
        } else {
            self.single_duration
        };

        // Stage 1: sequential per-link latency + download saturation with automatic provider fallback.
        let count = targets.len().max(1);
        for (idx, target) in targets.iter().enumerate() {
            if cancel.is_cancelled() {
                break;
            }
            let p_start = 2 + ((idx * single_total_weight as usize) / count) as u8;
            let p_end = 2 + (((idx + 1) * single_total_weight as usize) / count) as u8;
            {
                let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
                guard.0.stage = "single".into();
                guard.0.current_iface = Some(target.iface.name.clone());
                guard.0.progress_pct = guard.0.progress_pct.max(p_start);
            }
            let (resolved, idle_rtt, outcome, provider) = self
                .resolve_and_measure_single(target, single_stage_dur, p_start, p_end, &cancel)
                .await;
            if let Some(ep) = resolved {
                resolved_endpoints.insert(target.iface.name.clone(), ep);
            }
            if let Some(entry) = results.get_mut(&target.iface.name) {
                entry.single_bytes = outcome.bytes;
                entry.single_elapsed_ms = outcome.elapsed.as_millis().min(u64::MAX as u128) as u64;
                entry.single_mbps = mbps(outcome.bytes, outcome.elapsed);
                if let Some(ms) = idle_rtt {
                    entry.idle_rtt_ms = ms;
                }
                if let Some(ms) = outcome.loaded_rtt_ms {
                    entry.loaded_rtt_ms = ms;
                }
                if provider.is_some() {
                    entry.provider = provider;
                }
                entry.error = outcome.error;
            }
            self.sync_partial_links(&targets, &results);
        }

        if cancel.is_cancelled() {
            self.finish_cancelled(&targets, &results);
            return;
        }

        // Stage 2: simultaneous duration-bounded aggregate download when >= 2 links succeeded.
        let active_targets: Vec<LinkTarget> = targets
            .iter()
            .filter(|t| resolved_endpoints.contains_key(&t.iface.name))
            .cloned()
            .collect();
        let mut agg_elapsed = Duration::ZERO;
        if active_targets.len() >= 2 {
            let agg_start_pct = 2 + single_total_weight;
            {
                let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
                guard.0.stage = "aggregate".into();
                guard.0.current_iface = None;
                guard.0.progress_pct = guard.0.progress_pct.max(agg_start_pct);
            }
            let agg_started = Instant::now();
            let agg_dur = self.aggregate_duration;
            let shared_deadline = tokio::time::Instant::now() + agg_dur;
            let live_counters: Vec<(String, Arc<AtomicU64>)> = active_targets
                .iter()
                .map(|t| (t.iface.name.clone(), Arc::new(AtomicU64::new(0))))
                .collect();

            let ticker_cancel = cancel.child_token();
            let ticker_tok = ticker_cancel.clone();
            let ticker_counters = live_counters.clone();
            let mgr = self.clone();
            let ticker = tokio::spawn(async move {
                loop {
                    tokio::select! {
                        biased;
                        _ = ticker_tok.cancelled() => break,
                        _ = tokio::time::sleep(LIVE_TICK_INTERVAL) => {
                            let elapsed = agg_started.elapsed();
                            let frac = (elapsed.as_secs_f64() / agg_dur.as_secs_f64().max(0.1)).clamp(0.0, 1.0);
                            let pct = (agg_start_pct as f64 + frac * (agg_end_pct.saturating_sub(agg_start_pct) as f64)).round() as u8;
                            let mut total = 0u64;
                            let mut guard = mgr.state.lock().unwrap_or_else(|e| e.into_inner());
                            guard.0.progress_pct = guard.0.progress_pct.max(pct.min(99));
                            for (name, c) in &ticker_counters {
                                let b = c.load(Ordering::Acquire);
                                total = total.saturating_add(b);
                                if let Some(lk) = guard.0.links.iter_mut().find(|l| l.iface == *name) {
                                    lk.aggregate_bytes = b;
                                    lk.aggregate_mbps = mbps(b, elapsed);
                                }
                            }
                            guard.0.aggregate_mbps = mbps(total, elapsed);
                        }
                    }
                }
            });

            let agg_stage_cancel = cancel.child_token();
            let mut batch = FuturesUnordered::new();
            for (target, (_, counter)) in active_targets.iter().zip(live_counters.iter()) {
                let net = self.network.clone();
                let ep = resolved_endpoints[&target.iface.name].clone();
                let link_max = self.max_download_for(target.iface.cellular);
                let cfg = DownloadStageCfg {
                    max_bytes: link_max,
                    streams: self.download_streams,
                    allow_loopback_http: self.allow_loopback_http,
                    deadline: shared_deadline,
                    measure_loaded_rtt: true,
                };
                let tok = agg_stage_cancel.clone();
                let name = target.iface.name.clone();
                let iface = target.iface.clone();
                let counter = counter.clone();
                batch.push(async move {
                    let res = run_download_streams(net, iface, ep, cfg, counter, tok).await;
                    (name, link_max, res)
                });
            }

            let mut earliest_fb: Option<Instant> = None;
            let mut latest_lb: Option<Instant> = None;
            while let Some((name, link_max, outcome)) = batch.next().await {
                if let Some(fb) = outcome.first_byte_at {
                    earliest_fb = Some(earliest_fb.map_or(fb, |old| old.min(fb)));
                }
                if let Some(lb) = outcome.last_byte_at {
                    latest_lb = Some(latest_lb.map_or(lb, |old| old.max(lb)));
                }
                if let Some(entry) = results.get_mut(&name) {
                    entry.aggregate_bytes = outcome.bytes;
                    if let Some(ms) = outcome.loaded_rtt_ms {
                        entry.loaded_rtt_ms = ms;
                    }
                    if entry.error.is_none() && outcome.bytes == 0 {
                        entry.error = outcome.error;
                    }
                }
                // In production caps (> 1 MiB), if a fast/cellular link hits its safety cap
                // after at least 2s of simultaneous saturation, close the shared window together
                // so no link sits idle diluting aggregate throughput.
                if link_max > 1024 * 1024
                    && outcome.bytes >= link_max
                    && agg_started.elapsed() >= Duration::from_secs(2)
                {
                    agg_stage_cancel.cancel();
                }
            }
            agg_stage_cancel.cancel();
            ticker_cancel.cancel();
            let _ = ticker.await;

            agg_elapsed = match (earliest_fb, latest_lb) {
                (Some(start), Some(end)) => {
                    let span = end.saturating_duration_since(start);
                    if span >= STEADY_SPAN_THRESHOLD {
                        span
                    } else {
                        agg_started.elapsed().max(Duration::from_millis(1))
                    }
                }
                _ => agg_started.elapsed().max(Duration::from_millis(1)),
            };
            for entry in results.values_mut() {
                entry.aggregate_mbps = mbps(entry.aggregate_bytes, agg_elapsed);
            }
            self.sync_partial_links(&targets, &results);
        } else if let Some(only) = active_targets.first()
            && let Some(entry) = results.get_mut(&only.iface.name)
        {
            entry.aggregate_bytes = entry.single_bytes;
            entry.aggregate_mbps = entry.single_mbps;
            agg_elapsed = Duration::from_millis(entry.single_elapsed_ms);
        }

        if cancel.is_cancelled() {
            self.finish_cancelled(&targets, &results);
            return;
        }

        // Stage 3: simultaneous upload across all succeeded links whose provider supports upload.
        let upload_targets: Vec<LinkTarget> = active_targets
            .iter()
            .filter(|t| {
                resolved_endpoints
                    .get(&t.iface.name)
                    .is_some_and(|ep| ep.endpoint.upload_url.is_some())
            })
            .cloned()
            .collect();
        let mut agg_upload_elapsed = Duration::ZERO;
        if !upload_targets.is_empty() {
            let up_start_pct = if has_aggregate {
                agg_end_pct
            } else {
                2 + single_total_weight
            };
            {
                let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
                guard.0.stage = "upload".into();
                guard.0.current_iface =
                    (upload_targets.len() == 1).then(|| upload_targets[0].iface.name.clone());
                guard.0.progress_pct = guard.0.progress_pct.max(up_start_pct);
            }
            let up_started = Instant::now();
            let up_dur = self.upload_duration;
            let up_deadline = tokio::time::Instant::now() + up_dur;
            let live_counters: Vec<(String, Arc<AtomicU64>)> = upload_targets
                .iter()
                .map(|t| (t.iface.name.clone(), Arc::new(AtomicU64::new(0))))
                .collect();

            let ticker_cancel = cancel.child_token();
            let ticker_tok = ticker_cancel.clone();
            let ticker_counters = live_counters.clone();
            let mgr = self.clone();
            let ticker = tokio::spawn(async move {
                loop {
                    tokio::select! {
                        biased;
                        _ = ticker_tok.cancelled() => break,
                        _ = tokio::time::sleep(LIVE_TICK_INTERVAL) => {
                            let elapsed = up_started.elapsed();
                            let frac = (elapsed.as_secs_f64() / up_dur.as_secs_f64().max(0.1)).clamp(0.0, 1.0);
                            let pct = (up_start_pct as f64 + frac * (98u8.saturating_sub(up_start_pct) as f64)).round() as u8;
                            let mut total = 0u64;
                            let mut guard = mgr.state.lock().unwrap_or_else(|e| e.into_inner());
                            guard.0.progress_pct = guard.0.progress_pct.max(pct.min(99));
                            for (name, c) in &ticker_counters {
                                let b = c.load(Ordering::Acquire);
                                total = total.saturating_add(b);
                                if let Some(lk) = guard.0.links.iter_mut().find(|l| l.iface == *name) {
                                    lk.upload_bytes = b;
                                    lk.upload_mbps = mbps(b, elapsed);
                                }
                            }
                            guard.0.aggregate_upload_mbps = mbps(total, elapsed);
                        }
                    }
                }
            });

            let mut batch = FuturesUnordered::new();
            for (target, (_, counter)) in upload_targets.iter().zip(live_counters.iter()) {
                let net = self.network.clone();
                let ep = resolved_endpoints[&target.iface.name].clone();
                let cfg = UploadStageCfg {
                    max_upload_bytes: self.max_upload_for(target.iface.cellular),
                    streams: self.upload_streams,
                    allow_loopback_http: self.allow_loopback_http,
                    deadline: up_deadline,
                };
                let tok = cancel.clone();
                let name = target.iface.name.clone();
                let iface = target.iface.clone();
                let counter = counter.clone();
                batch.push(async move {
                    let res = run_upload_streams(net, iface, ep, cfg, counter, tok).await;
                    (name, res)
                });
            }

            let mut earliest_start: Option<Instant> = None;
            let mut latest_confirm: Option<Instant> = None;
            while let Some((name, outcome)) = batch.next().await {
                if let Some(fs) = outcome.first_start {
                    earliest_start = Some(earliest_start.map_or(fs, |old| old.min(fs)));
                }
                if let Some(lc) = outcome.last_confirm {
                    latest_confirm = Some(latest_confirm.map_or(lc, |old| old.max(lc)));
                }
                if let Some(entry) = results.get_mut(&name) {
                    entry.upload_bytes = outcome.bytes;
                    entry.upload_elapsed_ms =
                        outcome.elapsed.as_millis().min(u64::MAX as u128) as u64;
                    entry.upload_mbps = mbps(outcome.bytes, outcome.elapsed);
                }
            }
            ticker_cancel.cancel();
            let _ = ticker.await;

            agg_upload_elapsed = match (earliest_start, latest_confirm) {
                (Some(start), Some(end)) => end
                    .saturating_duration_since(start)
                    .max(Duration::from_millis(1)),
                _ => Duration::ZERO,
            };
        }

        if cancel.is_cancelled() {
            self.finish_cancelled(&targets, &results);
            return;
        }

        // Enrich bufferbloat/RPM summary and feed paired speedtest latency back into Network.
        let live_snaps = self.network.snapshot();
        for target in &targets {
            let Some(entry) = results.get_mut(&target.iface.name) else {
                continue;
            };
            if let Some(live) = live_snaps.iter().find(|l| l.iface.name == entry.iface) {
                if entry.idle_rtt_ms <= 0.0 {
                    entry.idle_rtt_ms = if live.idle_rtt_ms > 0.0 {
                        live.idle_rtt_ms
                    } else {
                        live.rtt_ms
                    };
                }
                if entry.loaded_rtt_ms <= 0.0 {
                    entry.loaded_rtt_ms = live.loaded_rtt_ms;
                }
            }
            if entry.idle_rtt_ms > 0.0 && entry.loaded_rtt_ms > 0.0 {
                entry.bufferbloat_ms = (entry.loaded_rtt_ms - entry.idle_rtt_ms).max(0.0);
                entry.bufferbloat_grade = bufferbloat_grade_for(entry.bufferbloat_ms).to_owned();
                entry.rpm = rpm_for_rtt(entry.loaded_rtt_ms);
                self.network.record_speedtest_bufferbloat(
                    &target.iface,
                    entry.idle_rtt_ms,
                    entry.loaded_rtt_ms,
                );
            } else {
                if entry.loaded_rtt_ms > 0.0 {
                    self.network
                        .record_loaded_rtt(&target.iface, entry.loaded_rtt_ms);
                }
                let eff = if entry.loaded_rtt_ms > 0.0 {
                    entry.loaded_rtt_ms
                } else {
                    entry.idle_rtt_ms
                };
                entry.rpm = rpm_for_rtt(eff);
            }
            let measured_down = entry.single_mbps.max(entry.aggregate_mbps);
            let measured_up = entry.upload_mbps;
            if measured_down > 0.0 || measured_up > 0.0 {
                self.network
                    .record_speedtest_capacity(&target.iface, measured_down, measured_up);
            }
        }

        let ordered: Vec<LinkSpeedResult> = targets
            .iter()
            .filter_map(|t| results.get(&t.iface.name).cloned())
            .collect();
        let total_agg_bytes: u64 = ordered
            .iter()
            .map(|l| l.aggregate_bytes)
            .fold(0, u64::saturating_add);
        let total_up_bytes: u64 = ordered
            .iter()
            .map(|l| l.upload_bytes)
            .fold(0, u64::saturating_add);
        let sum_single_mbps: f64 = ordered.iter().map(|l| l.single_mbps).sum();
        let best_single = ordered.iter().map(|l| l.single_mbps).fold(0.0, f64::max);
        let succeeded_count = ordered
            .iter()
            .filter(|l| l.single_bytes > 0 || l.aggregate_bytes > 0)
            .count();
        let aggregate_mbps = mbps(total_agg_bytes, agg_elapsed);
        let aggregate_upload_mbps = if upload_targets.len() == 1 {
            ordered.iter().map(|l| l.upload_mbps).sum()
        } else {
            mbps(total_up_bytes, agg_upload_elapsed)
        };
        let speedup_factor = (succeeded_count >= 2 && best_single > 0.0 && aggregate_mbps > 0.0)
            .then_some(aggregate_mbps / best_single);

        let mut providers: Vec<String> = Vec::new();
        for l in &ordered {
            if let Some(ref p) = l.provider
                && !providers.contains(p)
            {
                providers.push(p.clone());
            }
        }
        let provider = (!providers.is_empty()).then(|| providers.join("+"));

        let all_failed = succeeded_count == 0;
        let summary_error = if all_failed {
            let cause = ordered
                .iter()
                .filter_map(|l| l.error.as_deref())
                .find(|e| !e.is_empty());
            Some(match cause {
                Some(c) => format!("all links failed speedtest ({c})"),
                None => "all links failed speedtest".into(),
            })
        } else {
            None
        };

        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.0.state = if all_failed { "failed" } else { "completed" }.into();
        guard.0.stage = "done".into();
        guard.0.current_iface = None;
        guard.0.finished_at = Some(chrono::Utc::now().to_rfc3339());
        guard.0.links = ordered;
        guard.0.sum_single_mbps = sum_single_mbps;
        guard.0.aggregate_mbps = aggregate_mbps;
        guard.0.aggregate_elapsed_ms = agg_elapsed.as_millis().min(u64::MAX as u128) as u64;
        guard.0.aggregate_upload_mbps = aggregate_upload_mbps;
        guard.0.aggregate_upload_elapsed_ms =
            agg_upload_elapsed.as_millis().min(u64::MAX as u128) as u64;
        guard.0.progress_pct = 100;
        guard.0.provider = provider;
        guard.0.speedup_factor = speedup_factor;
        guard.0.error = summary_error;
        guard.0.markdown_card = if all_failed {
            String::new()
        } else {
            format_markdown_card(&guard.0)
        };
        guard.1 = None;
    }

    fn sync_partial_links(
        &self,
        targets: &[LinkTarget],
        results: &BTreeMap<String, LinkSpeedResult>,
    ) {
        let ordered: Vec<LinkSpeedResult> = targets
            .iter()
            .filter_map(|t| results.get(&t.iface.name).cloned())
            .collect();
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.0.links = ordered;
    }

    fn finish_cancelled(
        &self,
        targets: &[LinkTarget],
        results: &BTreeMap<String, LinkSpeedResult>,
    ) {
        let ordered: Vec<LinkSpeedResult> = targets
            .iter()
            .filter_map(|t| results.get(&t.iface.name).cloned())
            .collect();
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.0.state = "cancelled".into();
        guard.0.stage = "done".into();
        guard.0.current_iface = None;
        guard.0.finished_at = Some(chrono::Utc::now().to_rfc3339());
        guard.0.links = ordered;
        guard.0.progress_pct = 0;
        guard.0.markdown_card = String::new();
        guard.0.error = Some("speedtest cancelled".into());
        guard.1 = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::NetworkConfig;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn controlled_network(dir: &std::path::Path) -> Arc<Network> {
        let lo_index = unsafe { libc::if_nametoindex(c"lo0".as_ptr()) };
        assert!(lo_index > 0);
        let mk = |name: &str, ip: &str| Interface {
            name: name.into(),
            hardware_port: format!("Port-{name}"),
            index: lo_index,
            ipv4: ip.into(),
            ipv6: vec![],
            gateway: String::new(),
            dns: vec![],
            network: String::new(),
            epoch: 0,
            cellular: name == "cell",
        };
        let mut cfg = NetworkConfig::new(dir.to_path_buf());
        cfg.allow_loopback_tests = true;
        cfg.fixed_interfaces = Some(vec![mk("wifi", "127.0.0.1"), mk("cell", "127.0.0.1")]);
        let net = Network::new(cfg).unwrap();
        net.set_fixture_admitted("wifi", true);
        net.set_fixture_admitted("cell", true);
        net
    }

    async fn spawn_speed_server(delay: Duration) -> (String, tokio::task::JoinHandle<()>) {
        spawn_speed_server_with_mode(delay, false).await
    }

    async fn spawn_speed_server_with_mode(
        delay: Duration,
        forbid_large_without_referer: bool,
    ) -> (String, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    loop {
                        let header_end = loop {
                            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                break pos + 4;
                            }
                            let mut tmp = [0u8; 1024];
                            let Ok(n) = socket.read(&mut tmp).await else {
                                return;
                            };
                            if n == 0 {
                                return;
                            }
                            buf.extend_from_slice(&tmp[..n]);
                        };
                        let header_bytes = buf[..header_end].to_vec();
                        buf.drain(..header_end);
                        let header_str = String::from_utf8_lossy(&header_bytes);
                        let req_line = header_str.lines().next().unwrap_or("");
                        let mut parts = req_line.split_whitespace();
                        let method = parts.next().unwrap_or("GET");
                        let path = parts.next().unwrap_or("/");
                        let has_referer = header_str
                            .lines()
                            .any(|l| l.to_ascii_lowercase().starts_with("referer:"));
                        let content_len: usize = header_str
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.eq_ignore_ascii_case("content-length")
                                    .then(|| v.trim().parse().ok())
                                    .flatten()
                            })
                            .unwrap_or(0);

                        if method == "POST" || method == "PUT" {
                            let mut remaining = content_len.saturating_sub(buf.len());
                            if buf.len() >= content_len {
                                buf.drain(..content_len);
                            } else {
                                buf.clear();
                            }
                            let mut sink = [0u8; 16384];
                            while remaining > 0 {
                                let want = remaining.min(sink.len());
                                let Ok(n) = socket.read(&mut sink[..want]).await else {
                                    return;
                                };
                                if n == 0 {
                                    return;
                                }
                                remaining -= n;
                            }
                            if !delay.is_zero() {
                                tokio::time::sleep(delay).await;
                            }
                            let resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok";
                            if socket.write_all(resp.as_bytes()).await.is_err() {
                                return;
                            }
                            continue;
                        }

                        let bytes: usize = path
                            .split("bytes=")
                            .nth(1)
                            .and_then(|s| s.split('&').next())
                            .and_then(|n| n.parse().ok())
                            .unwrap_or(64);
                        if forbid_large_without_referer && bytes > 1024 && !has_referer {
                            let resp = "HTTP/1.1 403 Forbidden\r\nContent-Length: 1\r\nConnection: close\r\n\r\n0";
                            let _ = socket.write_all(resp.as_bytes()).await;
                            return;
                        }
                        if !delay.is_zero() {
                            tokio::time::sleep(delay).await;
                        }
                        let hdr = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {bytes}\r\nConnection: keep-alive\r\n\r\n"
                        );
                        if socket.write_all(hdr.as_bytes()).await.is_err() {
                            return;
                        }
                        let chunk = vec![b'0'; bytes.min(65536)];
                        let mut left = bytes;
                        while left > 0 {
                            let send = left.min(chunk.len());
                            if socket.write_all(&chunk[..send]).await.is_err() {
                                return;
                            }
                            left -= send;
                        }
                    }
                });
            }
        });
        (format!("http://{addr}/__down?bytes={{bytes}}"), handle)
    }

    async fn wait_finished(mgr: &SpeedtestManager) -> SpeedtestSnapshot {
        tokio::time::timeout(Duration::from_secs(12), async {
            loop {
                let s = mgr.snapshot();
                if s.state != "running" {
                    return s;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn aggregate_speedtest_measures_both_links_rejects_overlap_and_formats_markdown() {
        let dir = tempfile::tempdir().unwrap();
        let net = controlled_network(dir.path());
        let (tmpl, server) = spawn_speed_server(Duration::from_millis(20)).await;
        let mgr = SpeedtestManager::with_config_for_test(
            net,
            tmpl,
            256 * 1024,
            Duration::from_secs(5),
            true,
        );

        let started = mgr.start().unwrap();
        assert_eq!(started.state, "running");
        assert_eq!(mgr.start().unwrap_err(), StartError::AlreadyRunning);

        let final_snap = wait_finished(&mgr).await;
        server.abort();

        assert_eq!(final_snap.state, "completed", "{:?}", final_snap.error);
        assert_eq!(final_snap.links.len(), 2);
        assert!(final_snap.aggregate_mbps > 0.0);
        for l in &final_snap.links {
            assert_eq!(l.single_bytes, 256 * 1024);
            assert_eq!(l.aggregate_bytes, 256 * 1024);
            assert!(l.rpm > 0);
        }
        assert!(
            final_snap
                .markdown_card
                .contains("SmartLB Aggregate Speedtest")
        );
        assert!(!final_snap.markdown_card.contains('\u{2014}'));
        assert!(!final_snap.markdown_card.contains('\u{2013}'));
    }

    #[tokio::test]
    async fn speedtest_falls_back_from_403_primary_and_measures_upload_and_bufferbloat() {
        let dir = tempfile::tempdir().unwrap();
        let net = controlled_network(dir.path());
        let (primary_tmpl, primary_server) =
            spawn_speed_server_with_mode(Duration::from_millis(5), true).await;
        let (fallback_tmpl, fallback_server) =
            spawn_speed_server_with_mode(Duration::from_millis(10), false).await;
        let fallback_base = fallback_tmpl.split("/__down").next().unwrap().to_string();

        let endpoints = vec![
            SpeedtestEndpoint {
                provider: "blocked-primary".into(),
                download_template: primary_tmpl.clone(),
                probe_template: primary_tmpl,
                upload_url: None,
                upload_method: Method::POST,
                referer: None, // triggers 403 on large download
                chunk_bytes: 256 * 1024,
            },
            SpeedtestEndpoint {
                provider: "apple-fallback".into(),
                download_template: fallback_tmpl.clone(),
                probe_template: fallback_tmpl,
                upload_url: Some(format!("{fallback_base}/__up")),
                upload_method: Method::POST,
                referer: None,
                chunk_bytes: 256 * 1024,
            },
        ];

        let mgr = SpeedtestManager::with_endpoints_for_test(
            net.clone(),
            endpoints,
            256 * 1024,
            256 * 1024,
            Duration::from_secs(4),
            true,
        );
        mgr.start().unwrap();
        let snap = wait_finished(&mgr).await;
        primary_server.abort();
        fallback_server.abort();

        assert_eq!(snap.state, "completed", "{:?}", snap.error);
        assert_eq!(snap.provider.as_deref(), Some("apple-fallback"));
        assert!(snap.aggregate_mbps > 0.0);
        assert!(snap.aggregate_upload_mbps > 0.0);
        assert_eq!(snap.progress_pct, 100);
        for l in &snap.links {
            assert_eq!(l.provider.as_deref(), Some("apple-fallback"));
            assert!(l.upload_bytes > 0);
            assert!(l.upload_mbps > 0.0);
            assert!(l.idle_rtt_ms > 0.0);
        }
        assert!(snap.markdown_card.contains("apple-fallback"));
        assert!(snap.markdown_card.contains("Upload"));
    }

    #[tokio::test]
    async fn speedtest_referer_prevents_403_and_failed_run_omits_markdown_card() {
        let dir = tempfile::tempdir().unwrap();
        let net = controlled_network(dir.path());
        let (tmpl, server) = spawn_speed_server_with_mode(Duration::from_millis(5), true).await;

        // Without referer and no fallback -> fails cleanly with HTTP 403 and empty markdown card.
        let fail_ep = SpeedtestEndpoint {
            provider: "strict".into(),
            download_template: tmpl.clone(),
            probe_template: tmpl.clone(),
            upload_url: None,
            upload_method: Method::POST,
            referer: None,
            chunk_bytes: 128 * 1024,
        };
        let fail_mgr = SpeedtestManager::with_endpoints_for_test(
            net.clone(),
            vec![fail_ep],
            128 * 1024,
            128 * 1024,
            Duration::from_secs(3),
            true,
        );
        fail_mgr.start().unwrap();
        let failed = wait_finished(&fail_mgr).await;
        assert_eq!(failed.state, "failed");
        assert!(failed.markdown_card.is_empty());
        assert!(
            failed
                .error
                .as_deref()
                .is_some_and(|e| e.contains("HTTP 403"))
        );
        assert!(
            failed
                .links
                .iter()
                .all(|l| l.error.as_deref().is_some_and(|e| e.contains("403")))
        );

        // With Referer header -> succeeds cleanly.
        let ok_ep = SpeedtestEndpoint {
            provider: "strict".into(),
            download_template: tmpl.clone(),
            probe_template: tmpl,
            upload_url: None,
            upload_method: Method::POST,
            referer: Some("https://speed.cloudflare.com/".into()),
            chunk_bytes: 128 * 1024,
        };
        let ok_mgr = SpeedtestManager::with_endpoints_for_test(
            net,
            vec![ok_ep],
            128 * 1024,
            128 * 1024,
            Duration::from_secs(3),
            true,
        );
        ok_mgr.start().unwrap();
        let ok = wait_finished(&ok_mgr).await;
        server.abort();
        assert_eq!(ok.state, "completed", "{:?}", ok.error);
        assert!(ok.aggregate_mbps > 0.0);
    }

    #[tokio::test]
    async fn aggregate_speedtest_cancel_transitions_to_cancelled() {
        let dir = tempfile::tempdir().unwrap();
        let net = controlled_network(dir.path());
        let (tmpl, server) = spawn_speed_server(Duration::from_millis(800)).await;
        let mgr = SpeedtestManager::with_config_for_test(
            net,
            tmpl,
            512 * 1024,
            Duration::from_secs(5),
            true,
        );

        mgr.start().unwrap();
        assert!(mgr.cancel());

        let snap = wait_finished(&mgr).await;
        server.abort();
        assert_eq!(snap.state, "cancelled");
        assert!(snap.markdown_card.is_empty());
    }
}
