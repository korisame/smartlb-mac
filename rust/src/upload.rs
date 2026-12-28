//! Resumable and parallel multi-link uploads (presigned multipart + tus v1.0.0) without external relays.
use crate::{
    dns,
    model::Interface,
    network::{Network, PathLease},
    platform,
};
use futures_util::StreamExt;
use reqwest::{Body, Client, Response, StatusCode, header};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, VecDeque},
    fs::File,
    io,
    net::{IpAddr, SocketAddr},
    os::unix::fs::FileExt,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio_util::sync::CancellationToken;
use url::Url;

const ATTEMPTS: usize = 4;
const IO_TIMEOUT: Duration = Duration::from_secs(10);
const STREAM_CHUNK_BYTES: usize = 64 * 1024;
const DEFAULT_TUS_CHUNK_BYTES: u64 = 4 * 1024 * 1024;
const MIN_TUS_CHUNK_BYTES: u64 = 64 * 1024;
const MAX_TUS_CHUNK_BYTES: u64 = 64 * 1024 * 1024;
const PATH_RECOVERY_TIMEOUT: Duration = Duration::from_secs(30);
const PATH_RECHECK_INTERVAL: Duration = Duration::from_millis(100);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MultipartUploadRequest {
    pub file: PathBuf,
    pub part_urls: Vec<String>,
    pub part_size_bytes: Option<u64>,
    pub streams: usize,
    pub allow_loopback_http: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TusUploadRequest {
    pub file: PathBuf,
    pub url: String,
    pub chunk_bytes: u64,
    pub allow_loopback_http: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UploadedPart {
    pub part_number: usize,
    pub etag: String,
    pub bytes: u64,
    pub iface: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UploadReport {
    pub protocol: String,
    pub file: String,
    pub total_bytes: u64,
    pub sha256: String,
    pub elapsed_ms: u64,
    pub speed_mbps: f64,
    pub per_interface_bytes: BTreeMap<String, u64>,
    pub parts: Vec<UploadedPart>,
}

fn validate_upload_url(raw: &str, allow_loopback_http: bool) -> Result<Url, String> {
    let mut url = Url::parse(raw).map_err(|_| "invalid upload URL")?;
    if url.host_str().is_none() || !url.username().is_empty() || url.password().is_some() {
        return Err("upload URL must have a hostname and no embedded credentials".into());
    }
    let loopback = url
        .host_str()
        .and_then(|h| h.trim_matches(['[', ']']).parse::<IpAddr>().ok())
        .is_some_and(|ip| ip.is_loopback());
    if url.scheme() != "https" && !(allow_loopback_http && url.scheme() == "http" && loopback) {
        return Err("HTTPS required for uploads; HTTP is limited to explicit loopback URLs".into());
    }
    url.set_fragment(None);
    Ok(url)
}

async fn inspect_and_hash_file(path: &Path) -> Result<(Arc<File>, u64, String), String> {
    let owned = path.to_path_buf();
    tokio::task::spawn_blocking(move || {
        let meta = std::fs::symlink_metadata(&owned)
            .map_err(|_| format!("cannot access upload file: {}", owned.display()))?;
        if !meta.file_type().is_file() {
            return Err("upload target must be a regular file".into());
        }
        let file = File::open(&owned)
            .map_err(|_| format!("cannot open upload file: {}", owned.display()))?;
        let total = file
            .metadata()
            .map_err(|_| "cannot stat upload file".to_string())?
            .len();
        if total == 0 {
            return Err("cannot upload an empty file".into());
        }
        let mut hasher = Sha256::new();
        let mut buf = vec![0u8; 256 * 1024];
        let mut offset = 0u64;
        while offset < total {
            let n = file
                .read_at(&mut buf, offset)
                .map_err(|_| "failed reading upload file for SHA-256".to_string())?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
            offset += n as u64;
        }
        if offset != total {
            return Err("upload file size changed during inspection".into());
        }
        Ok((Arc::new(file), total, format!("{:x}", hasher.finalize())))
    })
    .await
    .map_err(|_| "file inspection task failed".to_string())?
}

fn bound_interface_name(iface: &Interface, fixture: bool) -> Result<String, String> {
    let controlled_alias = fixture && iface.network == "smartlb-controlled-loopback";
    if !controlled_alias {
        let name =
            std::ffi::CString::new(iface.name.as_str()).map_err(|_| "invalid interface name")?;
        // SAFETY: `name` owns a live NUL-terminated C string; libc only borrows it.
        if iface.index == 0 || unsafe { libc::if_nametoindex(name.as_ptr()) } != iface.index {
            return Err("interface name or index changed before upload binding".into());
        }
        return Ok(iface.name.clone());
    }
    let mut name = [0i8; libc::IF_NAMESIZE];
    // SAFETY: `name` provides writable IF_NAMESIZE bytes for libc::if_indextoname.
    let res = unsafe { libc::if_indextoname(iface.index, name.as_mut_ptr()) };
    if res.is_null() {
        return Err("fixture interface index is invalid".into());
    }
    // SAFETY: successful `if_indextoname` NUL-terminates within `name`.
    Ok(unsafe { std::ffi::CStr::from_ptr(name.as_ptr()) }
        .to_string_lossy()
        .into())
}

fn admitted_families(network: &Network, iface: &Interface) -> u8 {
    let mut families = 0;
    if let Ok(ip) = iface.ipv4.parse::<std::net::Ipv4Addr>()
        && network.validate_addr(iface, SocketAddr::new(ip.into(), 0), true)
    {
        families |= 1;
    }
    if iface
        .ipv6
        .iter()
        .filter_map(|v| v.split('%').next()?.parse::<std::net::Ipv6Addr>().ok())
        .any(|ip| network.validate_addr(iface, SocketAddr::new(ip.into(), 0), true))
    {
        families |= 2;
    }
    families
}

async fn resolve_admitted(
    network: &Network,
    cancel: &CancellationToken,
    iface: &Interface,
    host: &str,
    port: u16,
) -> Result<Vec<SocketAddr>, String> {
    let families = admitted_families(network, iface);
    let mut pending = futures_util::stream::FuturesUnordered::new();
    for ipv6 in [false, true]
        .into_iter()
        .filter(|ipv6| families & if *ipv6 { 2 } else { 1 } != 0)
    {
        pending.push(dns::resolve_on_interface_family(
            iface, host, port, IO_TIMEOUT, ipv6,
        ));
    }
    let mut addrs = Vec::new();
    while let Some(res) = tokio::select! {
        biased;
        _ = cancel.cancelled() => return Err("upload cancelled".into()),
        value = pending.next() => value,
    } {
        match res {
            Ok(found) => addrs.extend(
                found
                    .into_iter()
                    .filter(|addr| network.validate_addr(iface, *addr, true)),
            ),
            Err(err) if dns::is_sinkhole(&err) => {
                return Err("interface DNS blocked the upload hostname".into());
            }
            Err(_) => {}
        }
    }
    addrs.sort_unstable();
    addrs.dedup();
    if addrs.is_empty() {
        return Err("transport: no address on an admitted interface family".into());
    }
    Ok(addrs)
}

pub(crate) async fn build_bound_client(
    network: &Network,
    cancel: &CancellationToken,
    url: &Url,
    iface: &Interface,
) -> Result<Client, String> {
    build_bound_client_with_ua(network, cancel, url, iface, "SmartLB/5 upload-client").await
}

pub(crate) async fn build_bound_client_with_ua(
    network: &Network,
    cancel: &CancellationToken,
    url: &Url,
    iface: &Interface,
    user_agent: &str,
) -> Result<Client, String> {
    if cancel.is_cancelled() {
        return Err("upload cancelled".into());
    }
    if !network.validate(iface, true) {
        return Err("interface epoch or health changed".into());
    }
    let bound_name = bound_interface_name(iface, network.allow_loopback_tests())?;
    let host = url
        .host_str()
        .ok_or("upload URL has no hostname")?
        .trim_matches(['[', ']']);
    let port = url
        .port_or_known_default()
        .ok_or("upload URL has no port")?;
    let addrs = resolve_admitted(network, cancel, iface, host, port).await?;
    if url.scheme() == "http" && addrs.iter().any(|addr| !addr.ip().is_loopback()) {
        return Err("HTTP upload resolved outside loopback".into());
    }
    let mut builder = Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .interface(&bound_name)
        .resolve_to_addrs(host, &addrs)
        .connect_timeout(IO_TIMEOUT)
        .read_timeout(IO_TIMEOUT)
        .http1_only()
        .pool_max_idle_per_host(8)
        .pool_idle_timeout(Duration::from_secs(10))
        .tls_built_in_webpki_certs(true)
        .user_agent(user_agent);
    #[cfg(test)]
    if network.allow_loopback_tests()
        && url.scheme() == "http"
        && addrs.iter().all(|addr| addr.ip().is_loopback())
    {
        builder = builder.tls_built_in_root_certs(false);
    }
    if network.allow_loopback_tests() {
        if let Ok(ip) = iface.ipv4.parse::<IpAddr>() {
            builder = builder.local_address(ip);
        } else if let Some(ip) = iface
            .ipv6
            .iter()
            .find_map(|s| s.split('%').next()?.parse::<IpAddr>().ok())
        {
            builder = builder.local_address(ip);
        }
    }
    platform::build_http_client(builder)
        .await
        .map_err(|err| format!("cannot build bound upload client: {err}"))
}

async fn acquire_or_wait_upload_path(
    network: &Arc<Network>,
    excluded: &mut Vec<String>,
    attempt: usize,
    cancel: &CancellationToken,
) -> Result<PathLease, String> {
    let deadline = tokio::time::Instant::now() + PATH_RECOVERY_TIMEOUT;
    let mut changes = None;
    loop {
        if cancel.is_cancelled() {
            return Err("upload cancelled".into());
        }
        if tokio::time::Instant::now() >= deadline {
            return Err("no healthy admitted path recovered within 30 seconds".into());
        }
        let lease = network.acquire("bandwidth", true, excluded).or_else(|| {
            if attempt > 0 {
                excluded.clear();
                network.acquire("bandwidth", true, excluded)
            } else {
                None
            }
        });
        if let Some(lease) = lease {
            return Ok(lease);
        }
        if changes.is_none() {
            changes = Some(network.subscribe_admission_changes());
            continue;
        }
        tokio::select! {
            biased;
            _ = cancel.cancelled() => return Err("upload cancelled".into()),
            _ = tokio::time::sleep_until(deadline) => return Err("no healthy admitted path recovered within 30 seconds".into()),
            _ = changes.as_mut().unwrap().changed() => {},
            _ = tokio::time::sleep(PATH_RECHECK_INTERVAL) => {},
        }
    }
}

fn stream_file_slice(
    file: Arc<File>,
    start: u64,
    len: u64,
    network: Arc<Network>,
    iface: Interface,
    cancel: CancellationToken,
) -> Body {
    let stream = futures_util::stream::unfold(0u64, move |sent| {
        let file = file.clone();
        let network = network.clone();
        let iface = iface.clone();
        let cancel = cancel.clone();
        async move {
            if sent >= len {
                return None;
            }
            if cancel.is_cancelled() {
                return Some((
                    Err(io::Error::new(
                        io::ErrorKind::Interrupted,
                        "upload cancelled",
                    )),
                    len,
                ));
            }
            if !network.can_continue_stream(&iface) {
                return Some((Err(io::Error::other("interface epoch changed")), len));
            }
            let want = usize::try_from((len - sent).min(STREAM_CHUNK_BYTES as u64))
                .unwrap_or(STREAM_CHUNK_BYTES);
            let offset = start + sent;
            let res = tokio::task::spawn_blocking(move || {
                let mut buf = vec![0u8; want];
                let mut filled = 0usize;
                while filled < want {
                    match file.read_at(&mut buf[filled..], offset + filled as u64) {
                        Ok(0) => break,
                        Ok(n) => filled += n,
                        Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                        Err(err) => return Err(err),
                    }
                }
                buf.truncate(filled);
                Ok(buf)
            })
            .await;
            match res {
                Ok(Ok(buf)) if buf.is_empty() => Some((
                    Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "unexpected EOF in upload file",
                    )),
                    len,
                )),
                Ok(Ok(buf)) => {
                    let n = buf.len() as u64;
                    network.add_bytes(&iface, n, 0);
                    Some((Ok(buf), sent + n))
                }
                Ok(Err(err)) => Some((Err(err), len)),
                Err(_) => Some((Err(io::Error::other("upload read task failed")), len)),
            }
        }
    });
    Body::wrap_stream(stream)
}

fn header_etag(response: &Response) -> String {
    response
        .headers()
        .get(header::ETAG)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .unwrap_or("")
        .to_string()
}

fn split_multipart_parts(
    total_bytes: u64,
    urls: Vec<Url>,
    explicit_part_size: Option<u64>,
) -> Result<Vec<(usize, u64, u64, Url)>, String> {
    let n = urls.len() as u64;
    if n == 0 {
        return Err("at least one presigned part URL is required".into());
    }
    if total_bytes < n {
        return Err(format!(
            "file size ({total_bytes} B) is smaller than part count ({n})"
        ));
    }
    let mut out = Vec::with_capacity(urls.len());
    if let Some(part_size) = explicit_part_size {
        if part_size == 0 {
            return Err("part_size_bytes must be > 0".into());
        }
        if total_bytes.div_ceil(part_size) != n {
            return Err(format!(
                "part_urls count ({n}) does not match expected parts ({}) for part_size_bytes ({part_size})",
                total_bytes.div_ceil(part_size)
            ));
        }
        let mut offset = 0u64;
        for (idx, url) in urls.into_iter().enumerate() {
            let len = part_size.min(total_bytes - offset);
            out.push((idx + 1, offset, len, url));
            offset += len;
        }
        return Ok(out);
    }
    let ceil_part = total_bytes.div_ceil(n);
    if (n - 1) * ceil_part < total_bytes {
        let mut offset = 0u64;
        for (idx, url) in urls.into_iter().enumerate() {
            let len = ceil_part.min(total_bytes - offset);
            out.push((idx + 1, offset, len, url));
            offset += len;
        }
    } else {
        let base = total_bytes / n;
        let rem = total_bytes % n;
        let mut offset = 0u64;
        for (idx, url) in urls.into_iter().enumerate() {
            let len = base + u64::from((idx as u64) < rem);
            out.push((idx + 1, offset, len, url));
            offset += len;
        }
    }
    Ok(out)
}

pub async fn upload_multipart(
    network: &Arc<Network>,
    req: MultipartUploadRequest,
    cancel: CancellationToken,
) -> Result<UploadReport, String> {
    if req.part_urls.is_empty() {
        return Err("at least one presigned part URL is required".into());
    }
    let mut parsed_urls = Vec::with_capacity(req.part_urls.len());
    for raw in &req.part_urls {
        parsed_urls.push(validate_upload_url(raw, req.allow_loopback_http)?);
    }
    let (file, total_bytes, sha256) = inspect_and_hash_file(&req.file).await?;
    let parts_plan = split_multipart_parts(total_bytes, parsed_urls, req.part_size_bytes)?;
    let queue = Arc::new(Mutex::new(VecDeque::from(parts_plan)));
    let results = Arc::new(Mutex::new(Vec::<UploadedPart>::with_capacity(
        req.part_urls.len(),
    )));
    let per_iface = Arc::new(Mutex::new(BTreeMap::<String, u64>::new()));
    let streams = req.streams.clamp(1, 16).min(req.part_urls.len());
    let started = Instant::now();
    let abort = cancel.child_token();

    let mut initial_leases = Vec::new();
    let mut excluded = Vec::new();
    for _ in 0..streams {
        if let Some(lease) = network.acquire("bandwidth", true, &excluded) {
            excluded.push(lease.iface.name.clone());
            initial_leases.push(Some(lease));
        } else {
            break;
        }
    }
    while initial_leases.len() < streams {
        initial_leases.push(network.acquire("bandwidth", true, &[]));
    }

    let mut workers = futures_util::stream::FuturesUnordered::new();
    for initial_lease in initial_leases {
        let network = network.clone();
        let file = file.clone();
        let queue = queue.clone();
        let results = results.clone();
        let per_iface = per_iface.clone();
        let cancel = cancel.clone();
        let abort = abort.clone();
        workers.push(async move {
            let mut lease_slot = initial_lease;
            loop {
                if cancel.is_cancelled() || abort.is_cancelled() {
                    return Err("upload cancelled".into());
                }
                let Some((part_number, start, len, url)) = queue.lock().unwrap().pop_front() else {
                    return Ok(());
                };
                let mut excluded = Vec::new();
                let mut last_err = "no admitted healthy interface".to_string();
                let mut uploaded = None;
                for attempt in 0..ATTEMPTS {
                    if cancel.is_cancelled() || abort.is_cancelled() {
                        return Err("upload cancelled".into());
                    }
                    let candidate = lease_slot
                        .take()
                        .filter(|l| network.validate(&l.iface, true) && !excluded.contains(&l.iface.name));
                    let lease = match candidate {
                        Some(l) => l,
                        None => {
                            acquire_or_wait_upload_path(&network, &mut excluded, attempt, &abort)
                                .await?
                        }
                    };
                    let iface = lease.iface.clone();
                    let res: Result<UploadedPart, String> = async {
                        let client = build_bound_client(&network, &abort, &url, &iface).await?;
                        let body = stream_file_slice(
                            file.clone(),
                            start,
                            len,
                            network.clone(),
                            iface.clone(),
                            abort.clone(),
                        );
                        let req_builder = client
                            .put(url.clone())
                            .header(header::CONTENT_LENGTH, len.to_string())
                            .body(body);
                        let response = tokio::select! {
                            biased;
                            _ = cancel.cancelled() => return Err("upload cancelled".into()),
                            _ = abort.cancelled() => return Err("upload cancelled".into()),
                            res = req_builder.send() => res.map_err(|e| format!("transport: part {part_number} PUT failed: {e}"))?,
                        };
                        if !network.can_continue_stream(&iface) {
                            return Err("interface epoch changed during part upload".into());
                        }
                        if !response.status().is_success() {
                            return Err(format!(
                                "part {part_number} upload rejected with HTTP {}",
                                response.status()
                            ));
                        }
                        let etag = header_etag(&response);
                        Ok(UploadedPart {
                            part_number,
                            etag,
                            bytes: len,
                            iface: iface.name.clone(),
                        })
                    }
                    .await;
                    match res {
                        Ok(part) => {
                            network.connected(&iface);
                            *per_iface.lock().unwrap().entry(iface.name.clone()).or_insert(0) += len;
                            uploaded = Some(part);
                            break;
                        }
                        Err(err) => {
                            if err.starts_with("transport") && !cancel.is_cancelled() {
                                network.failed(
                                    &iface,
                                    url.host_str().unwrap_or_default(),
                                    &io::Error::new(
                                        io::ErrorKind::ConnectionAborted,
                                        "multipart part upload transport failed",
                                    ),
                                );
                            }
                            last_err = err;
                            excluded.push(iface.name.clone());
                        }
                    }
                }
                match uploaded {
                    Some(part) => results.lock().unwrap().push(part),
                    None => {
                        abort.cancel();
                        return Err(last_err);
                    }
                }
            }
        });
    }

    let mut first_error = None;
    while let Some(res) = workers.next().await {
        if let Err(err) = res
            && first_error.is_none()
        {
            first_error = Some(err);
            abort.cancel();
        }
    }
    if let Some(err) = first_error {
        return Err(err);
    }

    let mut parts = std::mem::take(&mut *results.lock().unwrap());
    parts.sort_by_key(|p| p.part_number);
    let per_interface_bytes = std::mem::take(&mut *per_iface.lock().unwrap());
    let elapsed_ms = started.elapsed().as_millis() as u64;
    let secs = started.elapsed().as_secs_f64().max(0.001);
    Ok(UploadReport {
        protocol: "multipart".into(),
        file: req.file.to_string_lossy().into_owned(),
        total_bytes,
        sha256,
        elapsed_ms,
        speed_mbps: total_bytes as f64 * 8.0 / secs / 1e6,
        per_interface_bytes,
        parts,
    })
}

fn parse_tus_offset(response: &Response, total_bytes: u64) -> Result<Option<u64>, String> {
    let Some(raw) = response.headers().get("Upload-Offset") else {
        return Ok(None);
    };
    let text = raw
        .to_str()
        .map_err(|_| "invalid non-UTF8 Upload-Offset header".to_string())?;
    let val = text
        .trim()
        .parse::<u64>()
        .map_err(|_| "invalid numeric Upload-Offset header".to_string())?;
    if val > total_bytes {
        return Err(format!(
            "server returned Upload-Offset {val} exceeding file size {total_bytes}"
        ));
    }
    Ok(Some(val))
}

async fn tus_head_offset(
    network: &Arc<Network>,
    url: &Url,
    total_bytes: u64,
    cancel: &CancellationToken,
) -> Result<u64, String> {
    let mut excluded = Vec::new();
    let mut last_err = "no admitted healthy interface".to_string();
    for attempt in 0..ATTEMPTS {
        let lease = acquire_or_wait_upload_path(network, &mut excluded, attempt, cancel).await?;
        let iface = lease.iface.clone();
        let res: Result<u64, String> = async {
            let client = build_bound_client(network, cancel, url, &iface).await?;
            let response = tokio::select! {
                biased;
                _ = cancel.cancelled() => return Err("upload cancelled".into()),
                res = client
                    .head(url.clone())
                    .header("Tus-Resumable", "1.0.0")
                    .send() => res.map_err(|e| format!("transport: tus HEAD failed: {e}"))?,
            };
            if !response.status().is_success() {
                return Err(format!("tus HEAD rejected with HTTP {}", response.status()));
            }
            Ok(parse_tus_offset(&response, total_bytes)?.unwrap_or(0))
        }
        .await;
        match res {
            Ok(offset) => {
                network.connected(&iface);
                return Ok(offset);
            }
            Err(err) => {
                if err.starts_with("transport") && !cancel.is_cancelled() {
                    network.failed(
                        &iface,
                        url.host_str().unwrap_or_default(),
                        &io::Error::new(
                            io::ErrorKind::ConnectionAborted,
                            "tus HEAD transport failed",
                        ),
                    );
                }
                last_err = err;
                excluded.push(iface.name.clone());
            }
        }
    }
    Err(last_err)
}

pub async fn upload_tus(
    network: &Arc<Network>,
    req: TusUploadRequest,
    cancel: CancellationToken,
) -> Result<UploadReport, String> {
    let url = validate_upload_url(&req.url, req.allow_loopback_http)?;
    let (file, total_bytes, sha256) = inspect_and_hash_file(&req.file).await?;
    let chunk_size = if req.chunk_bytes == 0 {
        DEFAULT_TUS_CHUNK_BYTES
    } else {
        req.chunk_bytes
            .clamp(MIN_TUS_CHUNK_BYTES, MAX_TUS_CHUNK_BYTES)
    };
    let started = Instant::now();
    let mut offset = tus_head_offset(network, &url, total_bytes, &cancel).await?;
    let mut per_interface_bytes = BTreeMap::new();
    let mut parts = Vec::new();
    let mut chunk_index = 0usize;
    let mut consecutive_conflicts: u32 = 0;
    const MAX_TUS_CONFLICTS: u32 = 5;

    while offset < total_bytes {
        chunk_index += 1;
        let len = chunk_size.min(total_bytes - offset);
        let mut excluded = Vec::new();
        let mut last_err = "no admitted healthy interface".to_string();
        let mut synced = false;
        for attempt in 0..ATTEMPTS {
            let lease =
                acquire_or_wait_upload_path(network, &mut excluded, attempt, &cancel).await?;
            let iface = lease.iface.clone();
            enum PatchOutcome {
                Advanced(u64),
                Conflict,
            }
            let res: Result<PatchOutcome, String> = async {
                let client = build_bound_client(network, &cancel, &url, &iface).await?;
                let body = stream_file_slice(
                    file.clone(),
                    offset,
                    len,
                    network.clone(),
                    iface.clone(),
                    cancel.clone(),
                );
                let req_builder = client
                    .patch(url.clone())
                    .header("Tus-Resumable", "1.0.0")
                    .header(header::CONTENT_TYPE, "application/offset+octet-stream")
                    .header("Upload-Offset", offset.to_string())
                    .header(header::CONTENT_LENGTH, len.to_string())
                    .body(body);
                let response = tokio::select! {
                    biased;
                    _ = cancel.cancelled() => return Err("upload cancelled".into()),
                    res = req_builder.send() => res.map_err(|e| format!("transport: tus PATCH failed: {e}"))?,
                };
                if !network.can_continue_stream(&iface) {
                    return Err("interface epoch changed during tus PATCH".into());
                }
                if response.status() == StatusCode::CONFLICT {
                    return Ok(PatchOutcome::Conflict);
                }
                if !response.status().is_success() {
                    return Err(format!("tus PATCH rejected with HTTP {}", response.status()));
                }
                let expected_end = offset + len;
                let ack = parse_tus_offset(&response, total_bytes)?
                    .ok_or_else(|| "tus PATCH response missing Upload-Offset".to_string())?;
                if ack != expected_end {
                    return Err(format!(
                        "tus PATCH returned unexpected Upload-Offset {ack} (expected {expected_end})"
                    ));
                }
                Ok(PatchOutcome::Advanced(ack))
            }
            .await;

            match res {
                Ok(PatchOutcome::Advanced(new_offset)) => {
                    network.connected(&iface);
                    *per_interface_bytes.entry(iface.name.clone()).or_insert(0) += len;
                    parts.push(UploadedPart {
                        part_number: chunk_index,
                        etag: String::new(),
                        bytes: len,
                        iface: iface.name.clone(),
                    });
                    offset = new_offset;
                    consecutive_conflicts = 0;
                    synced = true;
                    break;
                }
                Ok(PatchOutcome::Conflict) => {
                    consecutive_conflicts = consecutive_conflicts.saturating_add(1);
                    if consecutive_conflicts > MAX_TUS_CONFLICTS {
                        return Err(format!(
                            "tus PATCH repeated HTTP 409 Conflict ({MAX_TUS_CONFLICTS} times without progress)"
                        ));
                    }
                    excluded.push(iface.name.clone());
                    let new_offset = tus_head_offset(network, &url, total_bytes, &cancel).await?;
                    if new_offset > offset {
                        consecutive_conflicts = 0;
                    }
                    offset = new_offset;
                    synced = true;
                    break;
                }
                Err(err) => {
                    if err.starts_with("transport") && !cancel.is_cancelled() {
                        network.failed(
                            &iface,
                            url.host_str().unwrap_or_default(),
                            &io::Error::new(
                                io::ErrorKind::ConnectionAborted,
                                "tus PATCH transport failed",
                            ),
                        );
                    }
                    last_err = err;
                    excluded.push(iface.name.clone());
                    if let Ok(head_off) = tus_head_offset(network, &url, total_bytes, &cancel).await
                        && head_off > offset
                    {
                        offset = head_off;
                        synced = true;
                        break;
                    }
                }
            }
        }
        if !synced {
            return Err(last_err);
        }
    }

    let elapsed_ms = started.elapsed().as_millis() as u64;
    let secs = started.elapsed().as_secs_f64().max(0.001);
    Ok(UploadReport {
        protocol: "tus".into(),
        file: req.file.to_string_lossy().into_owned(),
        total_bytes,
        sha256,
        elapsed_ms,
        speed_mbps: total_bytes as f64 * 8.0 / secs / 1e6,
        per_interface_bytes,
        parts,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::NetworkConfig;
    use axum::{
        Router,
        body::Bytes,
        extract::{Path as AxumPath, State},
        http::HeaderMap,
        response::IntoResponse,
        routing::{head, put},
    };
    use std::sync::atomic::{AtomicBool, Ordering};

    fn loopback() -> Interface {
        let name = if cfg!(target_os = "macos") {
            "lo0"
        } else {
            "lo"
        };
        let c_name = std::ffi::CString::new(name).unwrap();
        // SAFETY: `c_name` stays live and NUL-terminated during `if_nametoindex`.
        let index = unsafe { libc::if_nametoindex(c_name.as_ptr()) };
        assert_ne!(index, 0);
        Interface {
            name: name.into(),
            hardware_port: "controlled".into(),
            index,
            ipv4: "127.0.0.1".into(),
            ipv6: vec![],
            gateway: String::new(),
            dns: vec![],
            network: String::new(),
            epoch: 0,
            cellular: false,
        }
    }

    fn two_path_network(dir: &Path) -> Arc<Network> {
        let mut a = loopback();
        a.name = "uplink_a".into();
        let mut b = loopback();
        b.name = "uplink_b".into();
        let mut cfg = NetworkConfig::new(dir.into());
        cfg.allow_loopback_tests = true;
        cfg.fixed_interfaces = Some(vec![a, b]);
        Network::new(cfg).unwrap()
    }

    #[tokio::test]
    async fn multipart_parallel_upload_with_failover_and_sha256() {
        #[derive(Clone)]
        struct SrvState {
            parts: Arc<Mutex<BTreeMap<usize, Vec<u8>>>>,
            fail_part2_once: Arc<AtomicBool>,
        }
        async fn put_part(
            State(st): State<SrvState>,
            AxumPath(idx): AxumPath<usize>,
            body: Bytes,
        ) -> impl IntoResponse {
            if idx == 2 && st.fail_part2_once.swap(false, Ordering::SeqCst) {
                return StatusCode::INTERNAL_SERVER_ERROR.into_response();
            }
            st.parts.lock().unwrap().insert(idx, body.to_vec());
            let etag = format!("\"part-{idx}-etag\"");
            (StatusCode::OK, [(header::ETAG, etag)]).into_response()
        }

        let dir = tempfile::tempdir().unwrap();
        let network = two_path_network(dir.path());
        let src_path = dir.path().join("payload.bin");
        let payload: Vec<u8> = (0..(256 * 1024 + 777)).map(|i| (i % 251) as u8).collect();
        std::fs::write(&src_path, &payload).unwrap();
        let expected_sha = format!("{:x}", Sha256::digest(&payload));

        let st = SrvState {
            parts: Arc::new(Mutex::new(BTreeMap::new())),
            fail_part2_once: Arc::new(AtomicBool::new(true)),
        };
        let app = Router::new()
            .route("/parts/{idx}", put(put_part))
            .with_state(st.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let srv = tokio::spawn(async move { axum::serve(listener, app).await });

        let part_urls = (1..=4).map(|i| format!("{base}/parts/{i}")).collect();
        let report = upload_multipart(
            &network,
            MultipartUploadRequest {
                file: src_path,
                part_urls,
                part_size_bytes: None,
                streams: 4,
                allow_loopback_http: true,
            },
            CancellationToken::new(),
        )
        .await
        .unwrap();

        srv.abort();
        assert_eq!(report.protocol, "multipart");
        assert_eq!(report.total_bytes, payload.len() as u64);
        assert_eq!(report.sha256, expected_sha);
        assert_eq!(report.parts.len(), 4);
        assert_eq!(report.parts[1].etag, "\"part-2-etag\"");
        let sum_ifaces: u64 = report.per_interface_bytes.values().sum();
        assert_eq!(sum_ifaces, payload.len() as u64);

        let mut reconstructed = Vec::new();
        for idx in 1..=4 {
            reconstructed.extend_from_slice(&st.parts.lock().unwrap()[&idx]);
        }
        assert_eq!(reconstructed, payload);
    }

    #[tokio::test]
    async fn tus_resumable_upload_from_nonzero_offset_with_retry() {
        #[derive(Clone)]
        struct TusState {
            buf: Arc<Mutex<Vec<u8>>>,
            fail_once: Arc<AtomicBool>,
        }
        async fn head_tus(State(st): State<TusState>, headers: HeaderMap) -> impl IntoResponse {
            assert_eq!(headers.get("Tus-Resumable").unwrap(), "1.0.0");
            let offset = st.buf.lock().unwrap().len();
            (
                StatusCode::OK,
                [
                    ("Tus-Resumable", "1.0.0".to_string()),
                    ("Upload-Offset", offset.to_string()),
                ],
            )
        }
        async fn patch_tus(
            State(st): State<TusState>,
            headers: HeaderMap,
            body: Bytes,
        ) -> impl IntoResponse {
            assert_eq!(headers.get("Tus-Resumable").unwrap(), "1.0.0");
            if st.fail_once.swap(false, Ordering::SeqCst) {
                return StatusCode::SERVICE_UNAVAILABLE.into_response();
            }
            let req_offset: usize = headers
                .get("Upload-Offset")
                .unwrap()
                .to_str()
                .unwrap()
                .parse()
                .unwrap();
            let mut buf = st.buf.lock().unwrap();
            if req_offset != buf.len() {
                return StatusCode::CONFLICT.into_response();
            }
            buf.extend_from_slice(&body);
            (
                StatusCode::NO_CONTENT,
                [
                    ("Tus-Resumable", "1.0.0".to_string()),
                    ("Upload-Offset", buf.len().to_string()),
                ],
            )
                .into_response()
        }

        let dir = tempfile::tempdir().unwrap();
        let network = two_path_network(dir.path());
        let src_path = dir.path().join("tus.bin");
        let payload: Vec<u8> = (0..(200 * 1024 + 123)).map(|i| (i % 239) as u8).collect();
        std::fs::write(&src_path, &payload).unwrap();
        let expected_sha = format!("{:x}", Sha256::digest(&payload));

        let pre_uploaded = 64 * 1024;
        let st = TusState {
            buf: Arc::new(Mutex::new(payload[..pre_uploaded].to_vec())),
            fail_once: Arc::new(AtomicBool::new(true)),
        };
        let app = Router::new()
            .route("/upload", head(head_tus).patch(patch_tus))
            .with_state(st.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/upload", listener.local_addr().unwrap());
        let srv = tokio::spawn(async move { axum::serve(listener, app).await });

        let report = upload_tus(
            &network,
            TusUploadRequest {
                file: src_path,
                url,
                chunk_bytes: 64 * 1024,
                allow_loopback_http: true,
            },
            CancellationToken::new(),
        )
        .await
        .unwrap();

        srv.abort();
        assert_eq!(report.protocol, "tus");
        assert_eq!(report.sha256, expected_sha);
        assert_eq!(report.total_bytes, payload.len() as u64);
        let uploaded_sum: u64 = report.per_interface_bytes.values().sum();
        assert_eq!(uploaded_sum, (payload.len() - pre_uploaded) as u64);
        assert_eq!(*st.buf.lock().unwrap(), payload);
    }
}
