//! 1-click local per-link and aggregate HTTPS speedtest + RPM measurement.
use crate::{
    model::{Interface, bufferbloat_grade_for, rpm_for_rtt},
    network::Network,
    upload::build_bound_client_with_ua,
};
use futures_util::{StreamExt, stream::FuturesUnordered};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio_util::sync::CancellationToken;
use url::Url;

const DEFAULT_ENDPOINT_TEMPLATE: &str = "https://speed.cloudflare.com/__down?bytes={bytes}";
const MAX_BYTES_PER_LINK_STAGE: u64 = 16 * 1024 * 1024;
const MAX_STAGE_DURATION: Duration = Duration::from_secs(8);
const RTT_PROBE_DELAY: Duration = Duration::from_millis(250);
const RTT_PROBE_TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StartError {
    AlreadyRunning,
    NoAdmittedLinks,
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
    pub idle_rtt_ms: f64,
    pub loaded_rtt_ms: f64,
    pub bufferbloat_ms: f64,
    pub rpm: u32,
    pub bufferbloat_grade: String,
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
    endpoint_template: String,
    max_bytes: u64,
    stage_timeout: Duration,
    allow_loopback_http: bool,
    state: Mutex<(SpeedtestSnapshot, Option<ActiveRun>)>,
}

#[derive(Clone)]
struct LinkTarget {
    iface: Interface,
    label: String,
    baseline_idle_rtt: f64,
}

fn mbps(bytes: u64, elapsed: Duration) -> f64 {
    let secs = elapsed.as_secs_f64();
    if bytes == 0 || secs <= 0.0 {
        return 0.0;
    }
    bytes as f64 * 8.0 / secs / 1e6
}

fn format_markdown_card(snap: &SpeedtestSnapshot) -> String {
    let mut out = String::new();
    let best_single = snap.links.iter().map(|l| l.single_mbps).fold(0.0, f64::max);
    let factor = if best_single > 0.0 && snap.aggregate_mbps > 0.0 {
        format!(
            " ({:.2}x vs fastest single link)",
            snap.aggregate_mbps / best_single
        )
    } else {
        String::new()
    };
    out.push_str(&format!(
        "**SmartLB Aggregate Speedtest**: {:.1} Mbps combined{}\n\n",
        snap.aggregate_mbps, factor
    ));
    out.push_str("| Link | Single | Combined | Idle RTT | Loaded RTT | Bloat (RPM) |\n");
    out.push_str("|---|---:|---:|---:|---:|---|\n");
    for l in &snap.links {
        let label = if l.label.is_empty() {
            l.iface.as_str()
        } else {
            l.label.as_str()
        };
        let grade = if l.bufferbloat_grade.is_empty() {
            "?".to_string()
        } else {
            format!("{} ({} RPM)", l.bufferbloat_grade, l.rpm)
        };
        out.push_str(&format!(
            "| {} ({}) | {:.1} Mbps | {:.1} Mbps | {:.0} ms | {:.0} ms | {} |\n",
            label, l.iface, l.single_mbps, l.aggregate_mbps, l.idle_rtt_ms, l.loaded_rtt_ms, grade
        ));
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

async fn measure_loaded_rtt_sample(
    network: &Network,
    iface: &Interface,
    endpoint_template: &str,
    allow_loopback_http: bool,
    cancel: &CancellationToken,
) -> Option<f64> {
    tokio::select! {
        _ = cancel.cancelled() => return None,
        _ = tokio::time::sleep(RTT_PROBE_DELAY) => {}
    }
    let url = build_endpoint_url(endpoint_template, 64, allow_loopback_http).ok()?;
    let client =
        build_bound_client_with_ua(network, cancel, &url, iface, "SmartLB/5 speedtest-probe")
            .await
            .ok()?;
    let started = Instant::now();
    let req = client.get(url).timeout(RTT_PROBE_TIMEOUT).send();
    let resp = tokio::select! {
        _ = cancel.cancelled() => return None,
        r = req => r.ok()?,
    };
    if !resp.status().is_success() {
        return None;
    }
    let mut stream = resp.bytes_stream();
    while let Some(chunk) = tokio::select! {
        _ = cancel.cancelled() => return None,
        next = stream.next() => next,
    } {
        if let Ok(bytes) = chunk {
            network.add_probe_bytes(iface, 0, bytes.len() as u64);
        }
    }
    let ms = started.elapsed().as_secs_f64() * 1000.0;
    if ms.is_finite() && ms > 0.0 {
        network.record_loaded_rtt(iface, ms);
        Some(ms)
    } else {
        None
    }
}

#[derive(Clone, Copy)]
struct EndpointCfg<'a> {
    template: &'a str,
    max_bytes: u64,
    stage_timeout: Duration,
    allow_loopback_http: bool,
}

async fn measure_link_download(
    network: &Network,
    target: &LinkTarget,
    cfg: EndpointCfg<'_>,
    measure_loaded_rtt: bool,
    cancel: &CancellationToken,
) -> (u64, Duration, Option<f64>, Option<String>) {
    let url = match build_endpoint_url(cfg.template, cfg.max_bytes, cfg.allow_loopback_http) {
        Ok(u) => u,
        Err(e) => return (0, Duration::ZERO, None, Some(e)),
    };
    let client = match build_bound_client_with_ua(
        network,
        cancel,
        &url,
        &target.iface,
        "SmartLB/5 speedtest",
    )
    .await
    {
        Ok(c) => c,
        Err(e) => return (0, Duration::ZERO, None, Some(e)),
    };

    let stage_cancel = cancel.child_token();
    let probe_fut = async {
        if measure_loaded_rtt {
            measure_loaded_rtt_sample(
                network,
                &target.iface,
                cfg.template,
                cfg.allow_loopback_http,
                &stage_cancel,
            )
            .await
        } else {
            None
        }
    };
    let download_fut = async {
        let started = Instant::now();
        let deadline = tokio::time::Instant::now() + cfg.stage_timeout;
        let resp = tokio::select! {
            _ = cancel.cancelled() => {
                stage_cancel.cancel();
                return (0u64, started.elapsed(), Some("cancelled".into()));
            }
            _ = tokio::time::sleep_until(deadline) => {
                stage_cancel.cancel();
                return (0u64, started.elapsed(), Some("stage timeout".into()));
            }
            r = client.get(url).timeout(cfg.stage_timeout).send() => match r {
                Ok(r) => r,
                Err(e) => {
                    stage_cancel.cancel();
                    return (0u64, started.elapsed(), Some(format!("request failed: {e}")));
                }
            }
        };
        if !resp.status().is_success() {
            stage_cancel.cancel();
            return (
                0,
                started.elapsed(),
                Some(format!("HTTP {}", resp.status())),
            );
        }
        let mut downloaded = 0u64;
        let mut stream = resp.bytes_stream();
        loop {
            if tokio::time::Instant::now() >= deadline {
                break;
            }
            tokio::select! {
                _ = cancel.cancelled() => {
                    stage_cancel.cancel();
                    return (downloaded, started.elapsed(), Some("cancelled".into()));
                }
                _ = tokio::time::sleep_until(deadline) => break,
                chunk = stream.next() => {
                    match chunk {
                        Some(Ok(bytes)) => {
                            let remaining = cfg.max_bytes.saturating_sub(downloaded);
                            let take = (bytes.len() as u64).min(remaining);
                            if take > 0 {
                                downloaded = downloaded.saturating_add(take);
                                network.add_probe_bytes(&target.iface, 0, take);
                            }
                            if downloaded >= cfg.max_bytes {
                                break;
                            }
                        }
                        Some(Err(e)) => {
                            if downloaded == 0 {
                                stage_cancel.cancel();
                            }
                            return (
                                downloaded,
                                started.elapsed(),
                                (downloaded == 0).then(|| format!("stream read failed: {e}")),
                            );
                        }
                        None => break,
                    }
                }
            }
        }
        (downloaded, started.elapsed(), None)
    };
    let ((bytes, elapsed, err), loaded_rtt) = tokio::join!(download_fut, probe_fut);
    stage_cancel.cancel();
    (bytes, elapsed, loaded_rtt, err)
}

impl SpeedtestManager {
    pub fn new(network: Arc<Network>) -> Arc<Self> {
        Arc::new(Self {
            network,
            endpoint_template: DEFAULT_ENDPOINT_TEMPLATE.into(),
            max_bytes: MAX_BYTES_PER_LINK_STAGE,
            stage_timeout: MAX_STAGE_DURATION,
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
        Arc::new(Self {
            network,
            endpoint_template,
            max_bytes,
            stage_timeout,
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
            mgr.run_job(targets, cancel).await;
        });
        Ok(initial)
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

        // Stage 1: sequential single-link throughput measurements.
        let endpoint_cfg = EndpointCfg {
            template: &self.endpoint_template,
            max_bytes: self.max_bytes,
            stage_timeout: self.stage_timeout,
            allow_loopback_http: self.allow_loopback_http,
        };
        let single_loaded_rtt = targets.len() == 1;
        for target in &targets {
            if cancel.is_cancelled() {
                break;
            }
            {
                let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
                guard.0.stage = "single".into();
                guard.0.current_iface = Some(target.iface.name.clone());
            }
            let (bytes, elapsed, loaded_rtt, err) = measure_link_download(
                &self.network,
                target,
                endpoint_cfg,
                single_loaded_rtt,
                &cancel,
            )
            .await;
            if let Some(entry) = results.get_mut(&target.iface.name) {
                entry.single_bytes = bytes;
                entry.single_elapsed_ms = elapsed.as_millis().min(u64::MAX as u128) as u64;
                entry.single_mbps = mbps(bytes, elapsed);
                if let Some(ms) = loaded_rtt {
                    entry.loaded_rtt_ms = ms;
                }
                if err.is_some() {
                    entry.error = err;
                }
            }
            self.sync_partial_links(&targets, &results);
        }

        if cancel.is_cancelled() {
            self.finish_cancelled(&targets, &results);
            return;
        }

        // Stage 2: simultaneous aggregate measurement when >= 2 links are admitted.
        let mut agg_elapsed = Duration::ZERO;
        if targets.len() >= 2 {
            {
                let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
                guard.0.stage = "aggregate".into();
                guard.0.current_iface = None;
            }
            let started = Instant::now();
            let mut batch = FuturesUnordered::new();
            for target in &targets {
                let net = &self.network;
                let tok = &cancel;
                batch.push(async move {
                    let res = measure_link_download(net, target, endpoint_cfg, true, tok).await;
                    (target.iface.name.clone(), res)
                });
            }
            while let Some((name, (bytes, _elapsed, loaded_rtt, err))) = batch.next().await {
                if let Some(entry) = results.get_mut(&name) {
                    entry.aggregate_bytes = bytes;
                    if let Some(ms) = loaded_rtt {
                        entry.loaded_rtt_ms = ms;
                    }
                    if entry.error.is_none() {
                        entry.error = err;
                    }
                }
            }
            agg_elapsed = started.elapsed();
            for entry in results.values_mut() {
                entry.aggregate_mbps = mbps(entry.aggregate_bytes, agg_elapsed);
            }
        } else if let Some(only) = targets.first()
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

        // Enrich bufferbloat/RPM summary for each tested link.
        let live_snaps = self.network.snapshot();
        for entry in results.values_mut() {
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
            } else {
                let eff = if entry.loaded_rtt_ms > 0.0 {
                    entry.loaded_rtt_ms
                } else {
                    entry.idle_rtt_ms
                };
                entry.rpm = rpm_for_rtt(eff);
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
        let sum_single_mbps: f64 = ordered.iter().map(|l| l.single_mbps).sum();
        let best_single = ordered.iter().map(|l| l.single_mbps).fold(0.0, f64::max);
        let aggregate_mbps = mbps(total_agg_bytes, agg_elapsed);
        let speedup_factor =
            (best_single > 0.0 && aggregate_mbps > 0.0).then(|| aggregate_mbps / best_single);

        let all_failed = ordered
            .iter()
            .all(|l| l.single_bytes == 0 && l.aggregate_bytes == 0);
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.0.state = if all_failed { "failed" } else { "completed" }.into();
        guard.0.stage = "done".into();
        guard.0.current_iface = None;
        guard.0.finished_at = Some(chrono::Utc::now().to_rfc3339());
        guard.0.links = ordered;
        guard.0.sum_single_mbps = sum_single_mbps;
        guard.0.aggregate_mbps = aggregate_mbps;
        guard.0.aggregate_elapsed_ms = agg_elapsed.as_millis().min(u64::MAX as u128) as u64;
        guard.0.speedup_factor = speedup_factor;
        guard.0.error = all_failed.then(|| "all links failed speedtest".into());
        guard.0.markdown_card = format_markdown_card(&guard.0);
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
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut req = Vec::new();
                    while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                        let mut buf = [0u8; 512];
                        let Ok(n) = socket.read(&mut buf).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        req.extend_from_slice(&buf[..n]);
                    }
                    let line = String::from_utf8_lossy(&req);
                    let req_line = line.lines().next().unwrap_or("");
                    let path = req_line.split_whitespace().nth(1).unwrap_or("/");
                    let bytes: usize = path
                        .split("bytes=")
                        .nth(1)
                        .and_then(|s| s.split('&').next())
                        .and_then(|n| n.parse().ok())
                        .unwrap_or(64);
                    if !delay.is_zero() {
                        tokio::time::sleep(delay).await;
                    }
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {bytes}\r\nConnection: close\r\n\r\n"
                    );
                    if socket.write_all(hdr.as_bytes()).await.is_ok() {
                        let chunk = vec![b'0'; bytes.min(65536)];
                        let mut left = bytes;
                        while left > 0 {
                            let send = left.min(chunk.len());
                            if socket.write_all(&chunk[..send]).await.is_err() {
                                break;
                            }
                            left -= send;
                        }
                    }
                });
            }
        });
        (format!("http://{addr}/__down?bytes={{bytes}}"), handle)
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

        let final_snap = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let s = mgr.snapshot();
                if s.state != "running" {
                    return s;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();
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

        let snap = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let s = mgr.snapshot();
                if s.state != "running" {
                    return s;
                }
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        })
        .await
        .unwrap();
        server.abort();
        assert_eq!(snap.state, "cancelled");
    }
}
