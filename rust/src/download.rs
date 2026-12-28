//! Cancellable, interface-bound artifact downloads. Only verified ranges become progress.
use crate::{
    dns,
    model::Interface,
    network::{Network, PathLease},
};
use futures_util::{StreamExt, stream::FuturesUnordered};
use reqwest::{Client, Response, StatusCode, header};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    fs::{File, OpenOptions},
    io,
    net::{IpAddr, SocketAddr},
    os::unix::fs::{FileExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore};
use tokio_util::sync::CancellationToken;
use url::Url;

const CHUNK_BYTES: u64 = 1024 * 1024;
const EARLY_PROBE_BYTES: u64 = 64 * 1024;
const EARLY_PROBE_TIMEOUT: Duration = Duration::from_secs(1);
const ATTEMPTS: usize = 4;
const IO_TIMEOUT: Duration = Duration::from_secs(5);
pub const DEFAULT_MAX_ACTIVE_JOBS: usize = 3;
const MAX_JOBS: usize = 128;
const MAX_FINISHED_HISTORY: usize = 50;
const TAIL_HEDGE_DELAY: Duration = Duration::from_secs(2);
const MAX_CLIENTS: usize = 32;
const CLIENT_TTL: Duration = Duration::from_secs(30);
const PATH_RECOVERY_TIMEOUT: Duration = Duration::from_secs(30);
const PATH_RECHECK_INTERVAL: Duration = Duration::from_millis(100);

fn default_streams() -> usize {
    8
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DownloadRequest {
    pub url: String,
    pub output: String,
    #[serde(default = "default_streams")]
    pub streams: usize,
    #[serde(default)]
    pub sha256: Option<String>,
    /// Optional identity observed by a trusted caller in the original
    /// identity-encoded response. Omission preserves the existing API.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_representation: Option<ExpectedRepresentation>,
    #[serde(default)]
    pub resumable: bool,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct ExpectedRepresentation {
    pub etag: String,
    pub length: u64,
}

impl std::fmt::Debug for ExpectedRepresentation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExpectedRepresentation")
            .field("etag", &"<redacted>")
            .field("length", &self.length)
            .finish()
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct InterfaceProgress {
    pub completed_bytes: u64,
    pub network_bytes: u64,
    pub retry_bytes: u64,
    pub speed_mbps: f64,
    pub network_speed_mbps: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobStatus {
    pub id: String,
    pub state: String,
    pub url_host: String,
    pub output: String,
    pub total_bytes: u64,
    pub completed_bytes: u64,
    pub network_bytes: u64,
    pub retry_bytes: u64,
    pub speed_mbps: f64,
    pub per_interface: BTreeMap<String, InterfaceProgress>,
    pub error: Option<String>,
    pub sha256: Option<String>,
    pub transfer_mode: String,
    #[serde(default)]
    pub hedged_chunks: u64,
    #[serde(default)]
    pub resumed_bytes: u64,
}

#[derive(Debug, Clone, Default)]
struct ResumeMeta {
    total_bytes: u64,
    etag: Option<String>,
    last_modified: Option<String>,
}

type RangeSet = BTreeSet<(u64, u64)>;

struct SidecarResume {
    part: PathBuf,
    file: File,
    meta: ResumeMeta,
    ranges: RangeSet,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ResumeManifest {
    version: u32,
    url: String,
    output: String,
    part_name: String,
    total_bytes: u64,
    chunk_bytes: u64,
    #[serde(default)]
    etag: Option<String>,
    #[serde(default)]
    last_modified: Option<String>,
    #[serde(default)]
    sha256: Option<String>,
    streams: usize,
    #[serde(default)]
    completed_ranges: Vec<(u64, u64)>,
}

struct Job {
    status: Mutex<JobStatus>,
    started: Instant,
    ended: Mutex<Option<Instant>>,
    cancel: CancellationToken,
    pause: Mutex<CancellationToken>,
    pause_notify: Arc<Notify>,
    clients: tokio::sync::Mutex<BTreeMap<ClientKey, CachedClient>>,
    publication: Mutex<Publication>,
    request: DownloadRequest,
    url: Url,
    part_path: PathBuf,
    output_path: PathBuf,
    completed_ranges: Mutex<BTreeSet<(u64, u64)>>,
    resume_meta: Mutex<Option<ResumeMeta>>,
}
#[derive(PartialEq, Eq)]
enum Publication {
    Open,
    Publishing,
    Finished,
}
struct PreparedArtifact {
    output: PathBuf,
    part: PathBuf,
    file: Option<File>,
    cleanup: bool,
}
impl Drop for PreparedArtifact {
    fn drop(&mut self) {
        if self.cleanup {
            let _ = std::fs::remove_file(&self.part);
        }
    }
}
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
struct ClientKey {
    name: String,
    index: u32,
    epoch: u64,
    host: String,
    port: u16,
    families: u8,
}
struct CachedClient {
    created: Instant,
    client: Arc<tokio::sync::OnceCell<Client>>,
}
struct BoundClient {
    http: Client,
    families: u8,
}
impl Job {
    fn pause_token(&self) -> CancellationToken {
        self.pause.lock().unwrap().clone()
    }
    fn reset_pause_token(&self) -> CancellationToken {
        let token = CancellationToken::new();
        *self.pause.lock().unwrap() = token.clone();
        token
    }
    fn request_pause(&self) -> bool {
        let publication = self.publication.lock().unwrap();
        if *publication != Publication::Open {
            return false;
        }
        let mut status = self.status.lock().unwrap();
        if matches!(status.state.as_str(), "queued" | "running") {
            self.pause.lock().unwrap().cancel();
            self.clear_idle_clients();
            status.state = "pausing".into();
            return true;
        }
        false
    }
    fn request_cancel(&self) -> bool {
        // This lock only arbitrates the decision. Native filesystem operations
        // never hold it, and snapshots never acquire it.
        let mut remove_paths: Option<(PathBuf, PathBuf)> = None;
        let cancelled = {
            let publication = self.publication.lock().unwrap();
            if *publication != Publication::Open {
                return false;
            }
            let mut status = self.status.lock().unwrap();
            if status.state == "paused" {
                self.cancel.cancel();
                self.clear_idle_clients();
                status.state = "cancelled".into();
                status.error = Some("download cancelled".into());
                *self.ended.lock().unwrap() = Some(Instant::now());
                remove_paths = Some((self.part_path.clone(), sidecar_path(&self.output_path)));
                true
            } else if matches!(
                status.state.as_str(),
                "queued" | "running" | "pausing" | "verifying" | "cancelling"
            ) {
                let fresh = !self.cancel.is_cancelled();
                self.cancel.cancel();
                self.clear_idle_clients();
                status.state = "cancelling".into();
                fresh
            } else {
                false
            }
        };
        if let Some((part, sidecar)) = remove_paths {
            if tokio::runtime::Handle::try_current().is_ok() {
                tokio::task::spawn_blocking(move || {
                    let _ = std::fs::remove_file(part);
                    let _ = std::fs::remove_file(sidecar);
                });
            } else {
                let _ = std::fs::remove_file(part);
                let _ = std::fs::remove_file(sidecar);
            }
        }
        cancelled
    }
    fn build_manifest(&self) -> Option<ResumeManifest> {
        let meta = self.resume_meta.lock().unwrap().clone()?;
        let part_name = self.part_path.file_name()?.to_string_lossy().into_owned();
        let completed_ranges: Vec<(u64, u64)> = self
            .completed_ranges
            .lock()
            .unwrap()
            .iter()
            .copied()
            .collect();
        Some(ResumeManifest {
            version: 1,
            url: self.request.url.clone(),
            output: self.output_path.to_string_lossy().into_owned(),
            part_name,
            total_bytes: meta.total_bytes,
            chunk_bytes: CHUNK_BYTES,
            etag: meta.etag,
            last_modified: meta.last_modified,
            sha256: self.request.sha256.clone(),
            streams: self.request.streams,
            completed_ranges,
        })
    }
    async fn invalidate_client(&self, iface: &Interface) {
        self.clients
            .lock()
            .await
            .retain(|key, _| key.name != iface.name);
    }
    fn clear_idle_clients(&self) {
        if let Ok(mut clients) = self.clients.try_lock() {
            clients.clear();
        }
    }
    fn snapshot(&self) -> JobStatus {
        let mut status = self.status.lock().unwrap().clone();
        let end = self.ended.lock().unwrap().unwrap_or_else(Instant::now);
        let seconds = end.duration_since(self.started).as_secs_f64().max(0.001);
        status.speed_mbps = status.completed_bytes as f64 * 8.0 / seconds / 1e6;
        for path in status.per_interface.values_mut() {
            path.speed_mbps = path.completed_bytes as f64 * 8.0 / seconds / 1e6;
            path.network_speed_mbps = path.network_bytes as f64 * 8.0 / seconds / 1e6;
        }
        status
    }
    fn received(&self, iface: &Interface, bytes: u64) {
        let mut status = self.status.lock().unwrap();
        status.network_bytes += bytes;
        status
            .per_interface
            .entry(iface.name.clone())
            .or_default()
            .network_bytes += bytes;
    }
    fn retried(&self, iface: &Interface, bytes: u64) {
        let mut status = self.status.lock().unwrap();
        status.retry_bytes += bytes;
        status
            .per_interface
            .entry(iface.name.clone())
            .or_default()
            .retry_bytes += bytes;
    }
    fn record_chunk_range(&self, start: u64, end: u64, hedged: bool) {
        self.completed_ranges.lock().unwrap().insert((start, end));
        if hedged {
            self.status.lock().unwrap().hedged_chunks += 1;
        }
    }
    fn committed(&self, iface: &Interface, bytes: u64) {
        let mut status = self.status.lock().unwrap();
        status.completed_bytes += bytes;
        status
            .per_interface
            .entry(iface.name.clone())
            .or_default()
            .completed_bytes += bytes;
    }
}

pub struct DownloadManager {
    network: Arc<Network>,
    jobs: Mutex<JobRegistry>,
    active_slots: Arc<Semaphore>,
    call_shield: Mutex<Option<Arc<crate::callshield::CallShield>>>,
    budgets: Mutex<Option<Arc<crate::budgets::BudgetManager>>>,
    #[cfg(test)]
    before_admission: Mutex<Option<Arc<std::sync::Barrier>>>,
    #[cfg(test)]
    publication_delay: Mutex<Duration>,
    #[cfg(test)]
    tail_hedge_delay: Mutex<Duration>,
}
struct JobRegistry {
    accepting: bool,
    jobs: BTreeMap<String, Arc<Job>>,
}
impl DownloadManager {
    pub fn new(network: Arc<Network>) -> Arc<Self> {
        Self::with_max_active_jobs(network, DEFAULT_MAX_ACTIVE_JOBS)
    }
    pub fn with_max_active_jobs(network: Arc<Network>, max_active: usize) -> Arc<Self> {
        Arc::new(Self {
            network,
            jobs: Mutex::new(JobRegistry {
                accepting: true,
                jobs: BTreeMap::new(),
            }),
            active_slots: Arc::new(Semaphore::new(max_active.max(1))),
            call_shield: Mutex::new(None),
            budgets: Mutex::new(None),
            #[cfg(test)]
            before_admission: Mutex::new(None),
            #[cfg(test)]
            publication_delay: Mutex::new(Duration::ZERO),
            #[cfg(test)]
            tail_hedge_delay: Mutex::new(TAIL_HEDGE_DELAY),
        })
    }
    pub fn attach_policies(
        &self,
        call_shield: Arc<crate::callshield::CallShield>,
        budgets: Arc<crate::budgets::BudgetManager>,
    ) {
        *self.call_shield.lock().unwrap() = Some(call_shield);
        *self.budgets.lock().unwrap() = Some(budgets);
    }
    fn bulk_policy_exclusions(&self) -> (Vec<String>, Vec<String>) {
        let mut hard_excluded = Vec::new();
        let mut soft_avoid = Vec::new();
        let budgets = self.budgets.lock().unwrap().clone();
        if let Some(b) = budgets {
            let links = self.network.snapshot();
            let ssid = self.network.ssid();
            let policy = self.network.cellular_policy();
            let (hard, soft) = b.exclusions_for(&links, &ssid, policy, true, false);
            hard_excluded.extend(hard);
            soft_avoid.extend(soft);
        }
        let call_shield = self.call_shield.lock().unwrap().clone();
        if let Some(cs) = call_shield
            && let Some(avoid) = cs.bulk_avoid_iface()
            && !hard_excluded.contains(&avoid)
            && !soft_avoid.contains(&avoid)
        {
            soft_avoid.push(avoid);
        }
        (hard_excluded, soft_avoid)
    }
    fn hedge_delay(&self) -> Duration {
        #[cfg(test)]
        {
            *self.tail_hedge_delay.lock().unwrap()
        }
        #[cfg(not(test))]
        {
            TAIL_HEDGE_DELAY
        }
    }
    pub async fn start(
        self: &Arc<Self>,
        mut request: DownloadRequest,
    ) -> Result<JobStatus, String> {
        if !self.jobs.lock().unwrap().accepting {
            return Err("download manager is shutting down".into());
        }
        let url = validate_url(&request.url, self.network.allow_loopback_tests())?;
        if !(1..=16).contains(&request.streams) {
            return Err("streams must be between 1 and 16".into());
        }
        if let Some(hash) = &mut request.sha256 {
            if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err("sha256 must contain 64 hexadecimal characters".into());
            }
            *hash = hash.to_ascii_lowercase();
        }
        if let Some(expected) = &request.expected_representation
            && (!is_strong_etag(&expected.etag) || expected.length == 0)
        {
            return Err("expected representation needs a nonempty length and strong ETag".into());
        }
        let id = uuid::Uuid::new_v4().to_string();
        let requested_output = request.output.clone();
        let file_id = id.clone();
        let resumable = request.resumable;
        let req_url = url.to_string();
        let req_sha = request.sha256.clone();
        let mut prepared = tokio::task::spawn_blocking(move || {
            let output = absolute_output(&requested_output)?;
            if output.symlink_metadata().is_ok() {
                return Err("output already exists; choose a new filename".to_string());
            }
            if resumable
                && let Some(found) =
                    try_open_resume_from_sidecar(&output, &req_url, req_sha.as_deref())
            {
                return Ok::<_, String>(PreparedStart {
                    artifact: PreparedArtifact {
                        output,
                        part: found.part,
                        file: Some(found.file),
                        cleanup: false,
                    },
                    resumed: Some((found.meta, found.ranges)),
                });
            }
            let part = output.with_file_name(format!(
                ".{}.{}.part",
                output.file_name().unwrap().to_string_lossy(),
                file_id
            ));
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&part)
                .map_err(|_| "cannot create partial file in output directory".to_string())?;
            Ok(PreparedStart {
                artifact: PreparedArtifact {
                    output,
                    part,
                    file: Some(file),
                    cleanup: true,
                },
                resumed: None,
            })
        })
        .await
        .map_err(|_| "artifact preparation task failed".to_string())??;
        let output = prepared.artifact.output.clone();
        let part = prepared.artifact.part.clone();
        let (initial_meta, initial_ranges, resumed_bytes) = match prepared.resumed.take() {
            Some((meta, ranges)) => {
                let bytes = unique_range_bytes(&ranges);
                (Some(meta), ranges, bytes)
            }
            None => (None, BTreeSet::new(), 0),
        };
        let pause = CancellationToken::new();
        let job = Arc::new(Job {
            status: Mutex::new(JobStatus {
                id: id.clone(),
                state: "queued".into(),
                url_host: url.host_str().unwrap_or_default().into(),
                output: output.to_string_lossy().into(),
                total_bytes: initial_meta.as_ref().map_or(0, |m| m.total_bytes),
                completed_bytes: resumed_bytes,
                network_bytes: 0,
                retry_bytes: 0,
                speed_mbps: 0.0,
                per_interface: BTreeMap::new(),
                error: None,
                sha256: None,
                transfer_mode: "probing".into(),
                hedged_chunks: 0,
                resumed_bytes,
            }),
            started: Instant::now(),
            ended: Mutex::new(None),
            cancel: CancellationToken::new(),
            pause: Mutex::new(pause.clone()),
            pause_notify: Arc::new(Notify::new()),
            clients: tokio::sync::Mutex::new(BTreeMap::new()),
            publication: Mutex::new(Publication::Open),
            request: request.clone(),
            url: url.clone(),
            part_path: part.clone(),
            output_path: output.clone(),
            completed_ranges: Mutex::new(initial_ranges),
            resume_meta: Mutex::new(initial_meta.clone()),
        });
        // Unit-only scheduling seam reproduces shutdown after file preparation
        // and before admission without changing production timing or doing I/O.
        #[cfg(test)]
        if let Some(barrier) = self.before_admission.lock().unwrap().clone() {
            barrier.wait();
            barrier.wait();
        }
        let admission_error = {
            let mut jobs = self.jobs.lock().unwrap();
            let output_str = output.to_string_lossy();
            let conflict = jobs.jobs.values().any(|existing| {
                let st = existing.status.lock().unwrap();
                st.output == output_str
                    && matches!(
                        st.state.as_str(),
                        "queued" | "running" | "pausing" | "paused" | "verifying" | "publishing"
                    )
            });
            // This final admission check shares the shutdown lock: even a start
            // already preparing its file cannot escape the cancellation sweep.
            if !jobs.accepting {
                Some("download manager is shutting down")
            } else if conflict {
                Some("a download for this output is already active or paused")
            } else if jobs.jobs.len() >= MAX_JOBS {
                let old = jobs
                    .jobs
                    .iter()
                    .filter(|(_, j)| j.ended.lock().unwrap().is_some())
                    .min_by_key(|(_, j)| j.started)
                    .map(|(id, _)| id.clone());
                if let Some(old) = old {
                    jobs.jobs.remove(&old);
                    jobs.jobs.insert(id, job.clone());
                    None
                } else {
                    Some("download queue is full")
                }
            } else {
                jobs.jobs.insert(id, job.clone());
                None
            }
        };
        if let Some(error) = admission_error {
            let _ = tokio::task::spawn_blocking(move || drop(prepared.artifact)).await;
            return Err(error.into());
        }
        let file = prepared.artifact.file.take().unwrap();
        prepared.artifact.cleanup = false;
        let status = job.snapshot();
        self.spawn_job_task(job, file, pause, initial_meta);
        Ok(status)
    }

    fn spawn_job_task(
        self: &Arc<Self>,
        job: Arc<Job>,
        file: File,
        pause: CancellationToken,
        expected_resume: Option<ResumeMeta>,
    ) {
        let manager = self.clone();
        struct TaskPartGuard {
            path: PathBuf,
            disarm: bool,
        }
        impl Drop for TaskPartGuard {
            fn drop(&mut self) {
                if !self.disarm {
                    let _ = std::fs::remove_file(&self.path);
                }
            }
        }
        tokio::spawn(async move {
            let mut part_guard = TaskPartGuard {
                path: job.part_path.clone(),
                disarm: false,
            };
            let permit: Option<OwnedSemaphorePermit> = tokio::select! {
                biased;
                _ = job.cancel.cancelled() => None,
                _ = pause.cancelled() => None,
                acquired = manager.active_slots.clone().acquire_owned() => acquired.ok(),
            };
            let result = if job.cancel.is_cancelled() {
                Err("download cancelled".into())
            } else if pause.is_cancelled() {
                Err("download paused".into())
            } else if let Some(_permit) = permit {
                {
                    let mut status = job.status.lock().unwrap();
                    if !job.cancel.is_cancelled() && !pause.is_cancelled() {
                        status.state = "running".into();
                    }
                }
                manager
                    .execute(&job, Arc::new(file), expected_resume.as_ref())
                    .await
            } else {
                Err("download queue closed".into())
            };
            job.clients.lock().await.clear();
            let paused = !job.cancel.is_cancelled() && pause.is_cancelled() && result.is_err();
            let keep_partial_on_error = !job.cancel.is_cancelled()
                && (paused || (job.request.resumable && result.is_err()));
            part_guard.disarm = true;
            if result.is_ok() {
                let sidecar = sidecar_path(&job.output_path);
                let _ = tokio::task::spawn_blocking(move || std::fs::remove_file(sidecar)).await;
            } else if keep_partial_on_error {
                if let Some(manifest) = job.build_manifest() {
                    let sidecar = sidecar_path(&job.output_path);
                    let _ =
                        tokio::task::spawn_blocking(move || write_manifest(&sidecar, &manifest))
                            .await;
                }
            } else {
                let cleanup = job.part_path.clone();
                let sidecar = sidecar_path(&job.output_path);
                let _ = tokio::task::spawn_blocking(move || {
                    let _ = std::fs::remove_file(cleanup);
                    let _ = std::fs::remove_file(sidecar);
                })
                .await;
            }
            // Once committed, cancellation must not turn a verified published artifact into an error.
            {
                let mut status = job.status.lock().unwrap();
                match result {
                    Ok(hash) => {
                        status.state = "completed".into();
                        status.sha256 = Some(hash);
                        *job.ended.lock().unwrap() = Some(Instant::now());
                    }
                    Err(_) if paused => {
                        status.state = "paused".into();
                        status.error = None;
                        job.pause_notify.notify_waiters();
                    }
                    Err(error) => {
                        status.state = if job.cancel.is_cancelled() {
                            "cancelled"
                        } else {
                            "failed"
                        }
                        .into();
                        status.error = Some(error);
                        *job.ended.lock().unwrap() = Some(Instant::now());
                    }
                }
            }
            {
                let mut jobs = manager.jobs.lock().unwrap();
                prune_finished_jobs(&mut jobs.jobs, MAX_FINISHED_HISTORY);
            }
            let network = manager.network.clone();
            let _ = tokio::task::spawn_blocking(move || network.persist()).await;
        });
    }

    pub fn list(&self) -> Vec<JobStatus> {
        let mut jobs: Vec<_> = self.jobs.lock().unwrap().jobs.values().cloned().collect();
        jobs.sort_by_key(|job| job.started);
        jobs.into_iter().map(|job| job.snapshot()).collect()
    }
    pub fn get(&self, id: &str) -> Option<JobStatus> {
        let job = self.jobs.lock().unwrap().jobs.get(id).cloned();
        job.map(|job| job.snapshot())
    }
    pub fn cancel(&self, id: &str) -> bool {
        let job = self.jobs.lock().unwrap().jobs.get(id).cloned();
        job.is_some_and(|job| job.request_cancel())
    }
    pub fn pause(&self, id: &str) -> bool {
        let job = self.jobs.lock().unwrap().jobs.get(id).cloned();
        job.is_some_and(|job| job.request_pause())
    }
    pub async fn resume(self: &Arc<Self>, id: &str) -> Result<JobStatus, String> {
        let job = {
            let registry = self.jobs.lock().unwrap();
            if !registry.accepting {
                return Err("download manager is shutting down".into());
            }
            registry
                .jobs
                .get(id)
                .cloned()
                .ok_or_else(|| "download job not found".to_string())?
        };
        // If pause() was just called, wait briefly for task unwind and manifest flush.
        {
            let notified = job.pause_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if job.status.lock().unwrap().state == "pausing" {
                let _ = tokio::time::timeout(Duration::from_secs(2), notified).await;
            }
        }
        {
            let publication = job.publication.lock().unwrap();
            if *publication != Publication::Open {
                return Err("download is already publishing or finished".into());
            }
            let mut status = job.status.lock().unwrap();
            if status.state != "paused" {
                return Err(format!(
                    "download cannot be resumed from state {}",
                    status.state
                ));
            }
            status.state = "resuming".into();
        }
        let restore_paused = || {
            let mut status = job.status.lock().unwrap();
            if status.state == "resuming" {
                status.state = "paused".into();
            }
        };
        let part_path = job.part_path.clone();
        let output_path = job.output_path.clone();
        let req_url = job.request.url.clone();
        let loaded = tokio::task::spawn_blocking(
            move || -> Result<(File, Option<(ResumeMeta, RangeSet)>), String> {
                use std::os::unix::fs::OpenOptionsExt;
                let file = OpenOptions::new()
                    .read(true)
                    .write(true)
                    .custom_flags(libc::O_NOFOLLOW)
                    .open(&part_path)
                    .map_err(|_| "partial file is missing; cannot resume".to_string())?;
                let sidecar = sidecar_path(&output_path);
                let from_disk = if sidecar.is_file() {
                    let manifest: ResumeManifest = serde_json::from_slice(
                        &std::fs::read(&sidecar)
                            .map_err(|_| "cannot read resume manifest".to_string())?,
                    )
                    .map_err(|_| "corrupt resume manifest".to_string())?;
                    if manifest.version != 1
                        || manifest.url != req_url
                        || manifest.chunk_bytes != CHUNK_BYTES
                    {
                        return Err("resume manifest does not match download".into());
                    }
                    let ranges: RangeSet = manifest.completed_ranges.into_iter().collect();
                    Some((
                        ResumeMeta {
                            total_bytes: manifest.total_bytes,
                            etag: manifest.etag,
                            last_modified: manifest.last_modified,
                        },
                        ranges,
                    ))
                } else {
                    None
                };
                Ok((file, from_disk))
            },
        )
        .await
        .map_err(|_| {
            restore_paused();
            "resume preparation task failed".to_string()
        })?
        .inspect_err(|_| {
            restore_paused();
        })?;
        let (file, disk_resume) = loaded;
        let resumed_bytes = {
            let mut status = job.status.lock().unwrap();
            if status.state != "resuming" {
                return Err(format!(
                    "download cannot be resumed from state {}",
                    status.state
                ));
            }
            if let Some((meta, ranges)) = disk_resume {
                *job.completed_ranges.lock().unwrap() = ranges;
                *job.resume_meta.lock().unwrap() = Some(meta.clone());
                let bytes = unique_range_bytes(&job.completed_ranges.lock().unwrap());
                status.state = "queued".into();
                status.error = None;
                status.completed_bytes = bytes;
                status.resumed_bytes = bytes;
                *job.ended.lock().unwrap() = None;
                (Some(meta), bytes)
            } else {
                let meta = job.resume_meta.lock().unwrap().clone();
                let bytes = unique_range_bytes(&job.completed_ranges.lock().unwrap());
                status.state = "queued".into();
                status.error = None;
                status.completed_bytes = bytes;
                status.resumed_bytes = bytes;
                *job.ended.lock().unwrap() = None;
                (meta, bytes)
            }
        };
        let (expected_meta, _) = resumed_bytes;
        let pause = job.reset_pause_token();
        let snap = job.snapshot();
        self.spawn_job_task(job, file, pause, expected_meta);
        Ok(snap)
    }

    /// Permanently close admission atomically with `start` and cancel every job
    /// whose irrevocable publication has not begun. Call before draining API
    /// requests and persisting usage; a publishing job is drained, not cancelled.
    pub fn close_and_cancel_all(&self) -> usize {
        let jobs: Vec<_> = {
            let mut registry = self.jobs.lock().unwrap();
            registry.accepting = false;
            registry.jobs.values().cloned().collect()
        };
        jobs.iter().filter(|job| job.request_cancel()).count()
    }

    async fn execute(
        &self,
        job: &Arc<Job>,
        file: Arc<File>,
        expected_resume: Option<&ResumeMeta>,
    ) -> Result<String, String> {
        let request = &job.request;
        let url = &job.url;
        let part = &job.part_path;
        let output = &job.output_path;
        let metadata = self.probe(job, url).await?;
        if let Some(expected) = &request.expected_representation
            && (!metadata.ranges
                || metadata.total != Some(expected.length)
                || !matches!(&metadata.identity, Identity::Strong(etag) if etag == &expected.etag))
        {
            return Err(
                "original response representation was not confirmed; artifact was not committed"
                    .into(),
            );
        }
        let resumed_ranges = if let Some(prev) = expected_resume {
            if !metadata.ranges || metadata.total != Some(prev.total_bytes) {
                return Err("resume rejected: remote object size or range support changed".into());
            }
            let identity_ok = match (&prev.etag, &metadata.identity) {
                (Some(old_etag), Identity::Strong(new_etag)) => old_etag == new_etag,
                (Some(_), _) => false,
                (None, Identity::Strong(_)) => false,
                (None, Identity::Modified(new_mod)) => {
                    request.sha256.is_some()
                        && prev
                            .last_modified
                            .as_ref()
                            .is_some_and(|old| old == new_mod)
                }
                (None, Identity::None) => request.sha256.is_some(),
            };
            if !identity_ok {
                return Err("resume rejected: remote ETag or representation changed".into());
            }
            let total = prev.total_bytes;
            let file_len = file
                .metadata()
                .map_err(|_| "cannot inspect partial file".to_string())?
                .len();
            let valid_ranges: BTreeSet<(u64, u64)> = job
                .completed_ranges
                .lock()
                .unwrap()
                .iter()
                .copied()
                .filter(|&(s, e)| s <= e && e < total && e < file_len)
                .collect();
            *job.completed_ranges.lock().unwrap() = valid_ranges.clone();
            valid_ranges
        } else {
            BTreeSet::new()
        };
        let (etag, last_modified) = match &metadata.identity {
            Identity::Strong(v) => (Some(v.clone()), None),
            Identity::Modified(v) => (None, Some(v.clone())),
            Identity::None => (None, None),
        };
        if let Some(total) = metadata.total {
            *job.resume_meta.lock().unwrap() = Some(ResumeMeta {
                total_bytes: total,
                etag,
                last_modified,
            });
        }
        {
            let resumed_bytes = unique_range_bytes(&resumed_ranges);
            let mut status = job.status.lock().unwrap();
            status.total_bytes = metadata.total.unwrap_or(0);
            status.completed_bytes = resumed_bytes;
            status.resumed_bytes = resumed_bytes;
            status.transfer_mode =
                if metadata.ranges && (metadata.identity.is_strong() || request.sha256.is_some()) {
                    "parallel_ranges"
                } else if metadata.ranges {
                    "single_stream_no_strong_validator"
                } else {
                    "single_stream_server_no_ranges"
                }
                .into();
        }
        if metadata.ranges && (metadata.identity.is_strong() || request.sha256.is_some()) {
            self.parallel(job, request, url, &metadata, file.clone(), resumed_ranges)
                .await?;
        } else {
            if !resumed_ranges.is_empty() {
                return Err("resume requires parallel range support".into());
            }
            self.single(job, url, &metadata, file.clone()).await?;
        }
        check_cancel(job)?;
        job.status.lock().unwrap().state = "verifying".into();
        let hash_file = file.clone();
        let cancel = job.cancel.clone();
        let hash = tokio::task::spawn_blocking(move || -> Result<String, String> {
            hash_file.sync_all().map_err(|_| "cannot sync artifact")?;
            let mut hash = Sha256::new();
            let mut buffer = vec![0; 256 * 1024];
            let mut offset = 0;
            loop {
                if cancel.is_cancelled() {
                    return Err("download cancelled".into());
                }
                let count = hash_file
                    .read_at(&mut buffer, offset)
                    .map_err(|_| "cannot hash artifact")?;
                if count == 0 {
                    break;
                }
                hash.update(&buffer[..count]);
                offset += count as u64;
            }
            Ok(format!("{:x}", hash.finalize()))
        })
        .await
        .map_err(|_| "artifact verification task failed")??;
        if request
            .sha256
            .as_ref()
            .is_some_and(|expected| *expected != hash)
        {
            return Err("SHA-256 mismatch; artifact was not committed".into());
        }
        {
            let mut publication = job.publication.lock().unwrap();
            check_cancel(job)?;
            *publication = Publication::Publishing;
            job.status.lock().unwrap().state = "publishing".into();
        }
        // Publication is the irrevocable phase: cancel returns false once it has
        // begun. A slow native permission/filesystem call must not own an async
        // worker or any status/registry lock used by the API.
        let source = part.to_path_buf();
        let destination = output.to_path_buf();
        #[cfg(test)]
        let delay = *self.publication_delay.lock().unwrap();
        let result = tokio::task::spawn_blocking(move || {
            #[cfg(test)]
            std::thread::sleep(delay);
            publish_no_replace(&source, &destination)
        })
        .await
        .map_err(|_| "artifact publication task failed".to_string())?;
        *job.publication.lock().unwrap() = Publication::Finished;
        result.map_err(|_| "cannot commit artifact; output may already exist")?;
        Ok(hash)
    }

    async fn probe(&self, job: &Job, url: &Url) -> Result<Metadata, String> {
        let mut excluded = Vec::new();
        let mut last = "no admitted healthy interface".to_string();
        for attempt in 0..ATTEMPTS {
            check_cancel(job)?;
            let lease = self
                .wait_for_path(job, &mut excluded, attempt, None)
                .await
                .map_err(|error| format!("{last}; {error}"))?;
            let iface = &lease.iface;
            let before = self.path_network_bytes(job, iface);
            let result: Result<Metadata, String> = async {
                let client = self.client(job, url, iface).await?;
                let response = self
                    .send(
                        job,
                        client
                            .http
                            .get(url.clone())
                            .header(header::RANGE, "bytes=0-0")
                            .header(header::ACCEPT_ENCODING, "identity"),
                        iface,
                        client.families,
                    )
                    .await?;
                reject_redirect(&response)?;
                if response.status() == StatusCode::OK {
                    ensure_identity_encoding(&response)?;
                    return Ok(Metadata {
                        total: content_length(&response)?,
                        identity: Identity::from_response(&response),
                        ranges: false,
                    });
                }
                if response.status() == StatusCode::RANGE_NOT_SATISFIABLE
                    && header_text(&response, header::CONTENT_RANGE) == Some("bytes */0")
                {
                    return Ok(Metadata {
                        total: Some(0),
                        identity: Identity::from_response(&response),
                        ranges: false,
                    });
                }
                if response.status() != StatusCode::PARTIAL_CONTENT {
                    return Err("server rejected range discovery".into());
                }
                ensure_identity_encoding(&response)?;
                let (start, end, total) = parse_content_range(
                    header_text(&response, header::CONTENT_RANGE).ok_or("missing Content-Range")?,
                )?;
                if start != 0 || end != 0 || total == 0 || content_length(&response)? != Some(1) {
                    return Err("invalid discovery range or length".into());
                }
                let identity = Identity::from_response(&response);
                self.read_range(job, response, iface, 1).await?;
                Ok(Metadata {
                    total: Some(total),
                    identity,
                    ranges: true,
                })
            }
            .await;
            match result {
                Ok(metadata) => return Ok(metadata),
                Err(error) => {
                    self.failed_attempt(
                        job,
                        iface,
                        before,
                        url.host_str().unwrap_or_default(),
                        &error,
                    )
                    .await;
                    last = error;
                    excluded.push(iface.name.clone());
                }
            }
        }
        Err(last)
    }

    fn choose(
        &self,
        excluded: &mut Vec<String>,
        attempt: usize,
        early_probe_backlog: Option<u64>,
    ) -> Option<PathLease> {
        let (hard_excluded, soft_avoid) = self.bulk_policy_exclusions();
        let acquire_with = |combined: &[String]| {
            if let Some(backlog) = early_probe_backlog {
                self.network
                    .acquire_for_range(combined, backlog, EARLY_PROBE_TIMEOUT)
            } else {
                self.network.acquire("bandwidth", true, combined)
            }
        };
        let try_once = |runtime_excluded: &[String]| {
            let mut combined: Vec<String> = runtime_excluded.to_vec();
            for h in &hard_excluded {
                if !combined.contains(h) {
                    combined.push(h.clone());
                }
            }
            if !soft_avoid.is_empty() {
                let mut with_soft = combined.clone();
                for s in &soft_avoid {
                    if !with_soft.contains(s) {
                        with_soft.push(s.clone());
                    }
                }
                if let Some(lease) = acquire_with(&with_soft) {
                    return Some(lease);
                }
            }
            acquire_with(&combined)
        };
        try_once(excluded).or_else(|| {
            if attempt > 0 {
                excluded.clear();
                try_once(excluded)
            } else {
                None
            }
        })
    }
    async fn wait_for_path(
        &self,
        job: &Job,
        excluded: &mut Vec<String>,
        attempt: usize,
        abort: Option<&CancellationToken>,
    ) -> Result<PathLease, String> {
        let deadline = tokio::time::Instant::now() + PATH_RECOVERY_TIMEOUT;
        self.wait_for_path_until(
            job,
            excluded,
            attempt,
            abort,
            deadline,
            PATH_RECHECK_INTERVAL,
        )
        .await
    }
    async fn wait_for_path_until(
        &self,
        job: &Job,
        excluded: &mut Vec<String>,
        attempt: usize,
        abort: Option<&CancellationToken>,
        deadline: tokio::time::Instant,
        recheck: Duration,
    ) -> Result<PathLease, String> {
        let mut changes = None;
        let pause = job.pause_token();
        loop {
            check_cancel(job)?;
            if abort.is_some_and(CancellationToken::is_cancelled) {
                return Err("download worker cancelled".into());
            }
            if tokio::time::Instant::now() >= deadline {
                return Err("no healthy admitted path recovered within 30 seconds".into());
            }
            if let Some(lease) = self.choose(excluded, attempt, None) {
                return Ok(lease);
            }
            // Subscribe only when actually waiting, then recheck admission.
            // The watch version closes the race between that check and sleep.
            if changes.is_none() {
                changes = Some(self.network.subscribe_admission_changes());
                continue;
            }
            // Waiting does not consume an HTTP retry or admit a stale epoch. A
            // recovered path still has to pass Network.acquire before any I/O.
            tokio::select! {
                biased;
                _ = job.cancel.cancelled() => return Err("download cancelled".into()),
                _ = pause.cancelled() => return Err("download paused".into()),
                _ = async { if let Some(abort) = abort { abort.cancelled().await; } else { std::future::pending::<()>().await; } } => return Err("download worker cancelled".into()),
                _ = tokio::time::sleep_until(deadline) => return Err("no healthy admitted path recovered within 30 seconds".into()),
                _ = changes.as_mut().expect("subscribed before waiting").changed() => {},
                // Recheck conditions that do not emit an admission event.
                _ = tokio::time::sleep(recheck) => {},
            }
        }
    }
    fn path_network_bytes(&self, job: &Job, iface: &Interface) -> u64 {
        job.status
            .lock()
            .unwrap()
            .per_interface
            .get(&iface.name)
            .map_or(0, |p| p.network_bytes)
    }
    async fn failed_attempt(
        &self,
        job: &Job,
        iface: &Interface,
        before: u64,
        host: &str,
        error: &str,
    ) {
        job.invalidate_client(iface).await;
        // Concurrent attempts on one interface need attempt-local byte counts; callers which
        // run parallel use their own counters instead of this discovery/single helper.
        let bytes = self.path_network_bytes(job, iface).saturating_sub(before);
        job.retried(iface, bytes);
        if !job.cancel.is_cancelled()
            && !job.pause_token().is_cancelled()
            && error.starts_with("transport")
        {
            self.network.failed(
                iface,
                host,
                &io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "artifact transport failed",
                ),
            );
        }
    }

    async fn parallel(
        &self,
        job: &Arc<Job>,
        request: &DownloadRequest,
        url: &Url,
        metadata: &Metadata,
        file: Arc<File>,
        initial_done: BTreeSet<(u64, u64)>,
    ) -> Result<(), String> {
        struct ChunkAttempt {
            id: u64,
            started: Instant,
            iface: String,
            cancel: CancellationToken,
        }
        struct ActiveChunk {
            end: u64,
            attempts: Vec<ChunkAttempt>,
        }
        struct ChunkPlan {
            gaps: VecDeque<(u64, u64)>,
            active: BTreeMap<u64, ActiveChunk>,
            done: BTreeSet<u64>,
            next_attempt_id: u64,
        }
        let total = metadata.total.ok_or("missing range object size")?;
        let gaps = missing_gaps(total, &initial_done);
        if gaps.is_empty() {
            return Ok(());
        }
        let chunks = total.div_ceil(CHUNK_BYTES);
        let worker_count = request
            .streams
            .min(usize::try_from(chunks.saturating_mul(2)).unwrap_or(usize::MAX))
            .max(1);
        let plan = Arc::new(Mutex::new(ChunkPlan {
            gaps,
            active: BTreeMap::new(),
            done: BTreeSet::new(),
            next_attempt_id: 0,
        }));
        let chunk_notify = Arc::new(Notify::new());
        let hedge_delay = self.hedge_delay();
        let pause = job.pause_token();
        let (hard_excluded, soft_avoid) = self.bulk_policy_exclusions();
        let mut initial_excluded: Vec<String> = hard_excluded
            .iter()
            .chain(soft_avoid.iter())
            .cloned()
            .collect();
        let soft_and_hard = initial_excluded.clone();
        let mut initial = Vec::new();
        // Prime each admitted bulk path once before adding a second worker to any path.
        for _ in 0..worker_count {
            let lease = self.network.acquire("bandwidth", true, &initial_excluded);
            if let Some(lease) = lease {
                initial_excluded.push(lease.iface.name.clone());
                initial.push(Some(lease));
            } else {
                break;
            }
        }
        while initial.len() < worker_count {
            let lease = self
                .network
                .acquire("bandwidth", true, &soft_and_hard)
                .or_else(|| self.network.acquire("bandwidth", true, &hard_excluded));
            initial.push(lease);
        }
        let abort = CancellationToken::new();
        let mut workers = futures_util::stream::FuturesUnordered::new();
        for lease in initial {
            let plan = plan.clone();
            let file = file.clone();
            let abort = abort.clone();
            let pause = pause.clone();
            let chunk_notify = chunk_notify.clone();
            workers.push(async move {
                let mut initial = lease;
                loop {
                    if abort.is_cancelled() {
                        return Ok(());
                    }
                    check_cancel(job)?;
                    let notified = chunk_notify.notified();
                    tokio::pin!(notified);
                    notified.as_mut().enable();
                    let (has_gaps, all_done, probe_backlog, tail_hedge, wait_until) = {
                        let p = plan.lock().unwrap();
                        let remaining: u64 = p.gaps.iter().map(|(s, e)| e - s + 1).sum();
                        let backlog = (remaining >= CHUNK_BYTES * (worker_count as u64 + 1))
                            .then_some(remaining);
                        let has_gaps = !p.gaps.is_empty();
                        let all_done = p.gaps.is_empty() && p.active.is_empty();
                        let mut eligible_hedge = None;
                        let mut next_hedge_at: Option<Instant> = None;
                        if p.gaps.is_empty() && !p.active.is_empty() {
                            for (&s, chunk) in &p.active {
                                if p.done.contains(&s) || chunk.attempts.len() >= 2 {
                                    continue;
                                }
                                if let Some((first_started, first_iface)) = chunk
                                    .attempts
                                    .iter()
                                    .min_by_key(|a| a.started)
                                    .map(|a| (a.started, a.iface.clone()))
                                {
                                    if first_started.elapsed() >= hedge_delay {
                                        let in_flight_ifaces: Vec<String> = chunk
                                            .attempts
                                            .iter()
                                            .map(|a| a.iface.clone())
                                            .collect();
                                        eligible_hedge =
                                            Some((s, chunk.end, first_iface, in_flight_ifaces));
                                        break;
                                    } else {
                                        let due = first_started + hedge_delay;
                                        next_hedge_at =
                                            Some(next_hedge_at.map_or(due, |prev| prev.min(due)));
                                    }
                                }
                            }
                        }
                        (has_gaps, all_done, backlog, eligible_hedge, next_hedge_at)
                    };
                    if all_done {
                        return Ok(());
                    }
                    if !has_gaps && tail_hedge.is_none() {
                        // Release any unused initial lease before waiting so idle paths stay unpinned.
                        initial = None;
                        if let Some(due) = wait_until {
                            let sleep_dur = due.saturating_duration_since(Instant::now());
                            tokio::select! {
                                biased;
                                _ = abort.cancelled() => return Ok(()),
                                _ = job.cancel.cancelled() => return Err("download cancelled".into()),
                                _ = pause.cancelled() => return Err("download paused".into()),
                                _ = notified => {},
                                _ = tokio::time::sleep(sleep_dur) => {},
                            }
                        } else {
                            tokio::select! {
                                biased;
                                _ = abort.cancelled() => return Ok(()),
                                _ = job.cancel.cancelled() => return Err("download cancelled".into()),
                                _ = pause.cancelled() => return Err("download paused".into()),
                                _ = notified => {},
                            }
                        }
                        continue;
                    }
                    let mut excluded = Vec::new();
                    if let Some((_, _, _, ref in_flight)) = tail_hedge {
                        for name in in_flight {
                            if !name.is_empty() {
                                excluded.push(name.clone());
                            }
                        }
                    }
                    let lease = initial
                        .take()
                        .filter(|l| {
                            self.network.validate(&l.iface, true)
                                && !excluded.contains(&l.iface.name)
                        })
                        .or_else(|| self.choose(&mut excluded, 0, probe_backlog));
                    if !has_gaps && lease.is_none() {
                        // No alternate admitted bulk path right now: wait cleanly without busy spinning.
                        let notified = chunk_notify.notified();
                        let mut changes = self.network.subscribe_admission_changes();
                        tokio::select! {
                            biased;
                            _ = abort.cancelled() => return Ok(()),
                            _ = job.cancel.cancelled() => return Err("download cancelled".into()),
                            _ = pause.cancelled() => return Err("download paused".into()),
                            _ = notified => {},
                            _ = changes.changed() => {},
                            _ = tokio::time::sleep(PATH_RECHECK_INTERVAL) => {},
                        }
                        continue;
                    }
                    let chunk_bytes = if lease.as_ref().is_some_and(|lease| lease.early_bulk_probe)
                    {
                        EARLY_PROBE_BYTES
                    } else {
                        CHUNK_BYTES
                    };
                    let chunk_cancel = abort.child_token();
                    let (start, end, is_hedge, attempt_id) = {
                        let mut p = plan.lock().unwrap();
                        if let Some((gap_start, gap_end)) = p.gaps.pop_front() {
                            let end = gap_start.saturating_add(chunk_bytes - 1).min(gap_end);
                            if end < gap_end {
                                p.gaps.push_front((end + 1, gap_end));
                            }
                            let iface_name = lease
                                .as_ref()
                                .map(|l| l.iface.name.clone())
                                .unwrap_or_default();
                            p.next_attempt_id += 1;
                            let id = p.next_attempt_id;
                            p.active.insert(
                                gap_start,
                                ActiveChunk {
                                    end,
                                    attempts: vec![ChunkAttempt {
                                        id,
                                        started: Instant::now(),
                                        iface: iface_name,
                                        cancel: chunk_cancel.clone(),
                                    }],
                                },
                            );
                            (gap_start, end, false, id)
                        } else if let Some((h_start, h_end, _, _)) = tail_hedge {
                            if p.done.contains(&h_start) {
                                continue;
                            }
                            p.next_attempt_id += 1;
                            let id = p.next_attempt_id;
                            let iface_name = lease
                                .as_ref()
                                .map(|l| l.iface.name.clone())
                                .unwrap_or_default();
                            if let Some(chunk) = p.active.get_mut(&h_start)
                                && chunk.attempts.len() < 2
                            {
                                chunk.attempts.push(ChunkAttempt {
                                    id,
                                    started: Instant::now(),
                                    iface: iface_name,
                                    cancel: chunk_cancel.clone(),
                                });
                                (h_start, h_end, true, id)
                            } else {
                                continue;
                            }
                        } else {
                            continue;
                        }
                    };
                    let mut last = "no admitted healthy interface".to_string();
                    let mut pending_lease = lease;
                    let mut success = false;
                    for attempt in 0..ATTEMPTS {
                        check_cancel(job)?;
                        if abort.is_cancelled()
                            || chunk_cancel.is_cancelled()
                            || plan.lock().unwrap().done.contains(&start)
                        {
                            success = true;
                            break;
                        }
                        let lease = pending_lease
                            .take()
                            .filter(|l| self.network.validate(&l.iface, true));
                        let lease = match lease {
                            Some(lease) => lease,
                            None => match self
                                .wait_for_path(job, &mut excluded, attempt, Some(&chunk_cancel))
                                .await
                            {
                                Ok(lease) => lease,
                                Err(error) => {
                                    if plan.lock().unwrap().done.contains(&start) {
                                        success = true;
                                        break;
                                    }
                                    last = format!("{last}; {error}");
                                    break;
                                }
                            },
                        };
                        let iface = &lease.iface;
                        let started = Instant::now();
                        let bytes_before = Arc::new(std::sync::atomic::AtomicU64::new(0));
                        let read = async {
                            let client = self.client_cancellable(job, url, iface, Some(&chunk_cancel)).await?;
                            let builder = metadata.identity.apply(
                                client
                                    .http
                                    .get(url.clone())
                                    .header(header::RANGE, format!("bytes={start}-{end}"))
                                    .header(header::ACCEPT_ENCODING, "identity"),
                            );
                            let response = self
                                .send_cancellable(
                                    job,
                                    builder,
                                    iface,
                                    client.families,
                                    Some(&chunk_cancel),
                                )
                                .await?;
                            validate_range_response(
                                &response,
                                start,
                                end,
                                total,
                                &metadata.identity,
                            )?;
                            self.read_range_counted(
                                job,
                                response,
                                iface,
                                end - start + 1,
                                &bytes_before,
                                Some(&chunk_cancel),
                            )
                            .await
                        };
                        // Only the new, small exploratory request has a total
                        // deadline. A slow sample is retried on another path;
                        // it cannot quarantine that path or cancel existing work.
                        let body = if lease.early_bulk_probe {
                            tokio::time::timeout(EARLY_PROBE_TIMEOUT, read)
                                .await
                                .unwrap_or_else(|_| {
                                    Err("early range sample exceeded deadline".into())
                                })
                        } else {
                            read.await
                        };
                        let result = async {
                            let body = body?;
                            if !self.network.can_continue_stream(iface) {
                                return Err("interface epoch changed".into());
                            }
                            let length = body.len() as u64;
                            let (claimed, stale_tokens) = {
                                let mut p = plan.lock().unwrap();
                                let fresh = p.done.insert(start);
                                let mut tokens = Vec::new();
                                if fresh && let Some(chunk) = p.active.remove(&start) {
                                    for a in chunk.attempts {
                                        if a.id != attempt_id {
                                            tokens.push(a.cancel);
                                        }
                                    }
                                }
                                (fresh, tokens)
                            };
                            for tok in stale_tokens {
                                tok.cancel();
                            }
                            if !claimed {
                                chunk_notify.notify_waiters();
                                return Ok::<(), String>(());
                            }
                            let destination = file.clone();
                            let write_res = tokio::task::spawn_blocking(move || {
                                write_all_at(&destination, &body, start)
                            })
                            .await
                            .map_err(|_| "artifact write task failed".to_string())
                            .and_then(|r| r.map_err(|_| "cannot write partial artifact".to_string()));
                            if let Err(err) = write_res {
                                plan.lock().unwrap().done.remove(&start);
                                chunk_notify.notify_waiters();
                                return Err(format!("fatal_io:{err}"));
                            }
                            job.committed(iface, length);
                            job.record_chunk_range(start, end, is_hedge);
                            chunk_notify.notify_waiters();
                            if lease.early_bulk_probe && length == EARLY_PROBE_BYTES {
                                self.network.record_early_range_sample(
                                    iface,
                                    length,
                                    started.elapsed(),
                                );
                            }
                            self.network
                                .record_capacity(iface, length, started.elapsed());
                            Ok::<(), String>(())
                        }
                        .await;
                        match result {
                            Ok(()) => {
                                success = true;
                                break;
                            }
                            Err(error) => {
                                if let Some(msg) = error.strip_prefix("fatal_io:") {
                                    return Err(msg.to_string());
                                }
                                if plan.lock().unwrap().done.contains(&start) {
                                    success = true;
                                    break;
                                }
                                job.invalidate_client(iface).await;
                                job.retried(
                                    iface,
                                    bytes_before.load(std::sync::atomic::Ordering::Relaxed),
                                );
                                if !job.cancel.is_cancelled()
                                    && !pause.is_cancelled()
                                    && !abort.is_cancelled()
                                    && !chunk_cancel.is_cancelled()
                                    && error.starts_with("transport")
                                {
                                    self.network.failed(
                                        iface,
                                        url.host_str().unwrap_or_default(),
                                        &io::Error::new(
                                            io::ErrorKind::ConnectionAborted,
                                            "artifact transport failed",
                                        ),
                                    );
                                }
                                last = error;
                                excluded.push(iface.name.clone());
                            }
                        }
                    }
                    if !success {
                        let remaining_other = {
                            let mut p = plan.lock().unwrap();
                            if let Some(chunk) = p.active.get_mut(&start) {
                                chunk.attempts.retain(|a| a.id != attempt_id);
                                if chunk.attempts.is_empty() {
                                    p.active.remove(&start);
                                    false
                                } else {
                                    true
                                }
                            } else {
                                false
                            }
                        };
                        chunk_notify.notify_waiters();
                        if plan.lock().unwrap().done.contains(&start) || remaining_other {
                            continue;
                        }
                        return Err(last);
                    }
                }
            });
        }
        let mut first_error = None;
        while let Some(result) = workers.next().await {
            if let Err(error) = result
                && first_error.is_none()
            {
                first_error = Some(error);
                abort.cancel();
                chunk_notify.notify_waiters();
            }
        }
        if let Some(error) = first_error {
            return Err(error);
        }
        if job.status.lock().unwrap().completed_bytes != total {
            return Err("committed range total does not match object size".into());
        }
        Ok(())
    }

    async fn single(
        &self,
        job: &Job,
        url: &Url,
        metadata: &Metadata,
        file: Arc<File>,
    ) -> Result<(), String> {
        let mut excluded = Vec::new();
        let mut last = "no admitted healthy interface".to_string();
        for attempt in 0..ATTEMPTS {
            check_cancel(job)?;
            let lease = self
                .wait_for_path(job, &mut excluded, attempt, None)
                .await
                .map_err(|error| format!("{last}; {error}"))?;
            let iface = &lease.iface;
            let before = self.path_network_bytes(job, iface);
            let started = Instant::now();
            let result = async {
                let reset = file.clone();
                tokio::task::spawn_blocking(move || reset.set_len(0))
                    .await
                    .map_err(|_| "artifact reset task failed")?
                    .map_err(|_| "cannot reset partial artifact")?;
                let client = self.client(job, url, iface).await?;
                let response = self
                    .send(
                        job,
                        metadata.identity.apply(
                            client
                                .http
                                .get(url.clone())
                                .header(header::ACCEPT_ENCODING, "identity"),
                        ),
                        iface,
                        client.families,
                    )
                    .await?;
                reject_redirect(&response)?;
                if response.status() != StatusCode::OK {
                    return Err("server rejected complete artifact request".into());
                }
                ensure_identity_encoding(&response)?;
                metadata.identity.validate(&response)?;
                let response_length = content_length(&response)?;
                if metadata.total.is_some()
                    && response_length.is_some()
                    && metadata.total != response_length
                {
                    return Err("complete artifact size changed".into());
                }
                let expected = metadata.total.or(response_length);
                let mut stream = response.bytes_stream();
                let mut received = 0u64;
                while let Some(bytes) = self.next_bytes(job, &mut stream, iface, None).await? {
                    self.account(job, iface, bytes.len() as u64);
                    received = received
                        .checked_add(bytes.len() as u64)
                        .ok_or("artifact size overflow")?;
                    if expected.is_some_and(|size| received > size) {
                        return Err("complete artifact exceeded declared size".into());
                    }
                    if !self.network.can_continue_stream(iface) {
                        return Err("interface epoch changed".into());
                    }
                    let destination = file.clone();
                    let offset = received - bytes.len() as u64;
                    tokio::task::spawn_blocking(move || write_all_at(&destination, &bytes, offset))
                        .await
                        .map_err(|_| "artifact write task failed")?
                        .map_err(|_| "cannot write partial artifact")?;
                }
                if expected.is_some_and(|size| received != size) {
                    return Err("complete artifact body is truncated".into());
                }
                if !self.network.can_continue_stream(iface) {
                    return Err("interface epoch changed".into());
                }
                job.status.lock().unwrap().total_bytes = received;
                job.committed(iface, received);
                self.network
                    .record_capacity(iface, received, started.elapsed());
                Ok::<(), String>(())
            }
            .await;
            match result {
                Ok(()) => return Ok(()),
                Err(error) => {
                    self.failed_attempt(
                        job,
                        iface,
                        before,
                        url.host_str().unwrap_or_default(),
                        &error,
                    )
                    .await;
                    last = error;
                    excluded.push(iface.name.clone());
                }
            }
        }
        Err(last)
    }

    fn admitted_families(&self, iface: &Interface) -> u8 {
        let mut families = 0;
        if let Ok(ip) = iface.ipv4.parse::<std::net::Ipv4Addr>()
            && self
                .network
                .validate_addr(iface, SocketAddr::new(ip.into(), 0), true)
        {
            families |= 1;
        }
        if iface
            .ipv6
            .iter()
            .filter_map(|value| value.split('%').next()?.parse::<std::net::Ipv6Addr>().ok())
            .any(|ip| {
                self.network
                    .validate_addr(iface, SocketAddr::new(ip.into(), 0), true)
            })
        {
            families |= 2;
        }
        families
    }

    fn is_public_routable_ip(ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => {
                let o = v4.octets();
                !v4.is_loopback()
                    && !v4.is_private()
                    && !v4.is_link_local()
                    && !v4.is_broadcast()
                    && !v4.is_multicast()
                    && !v4.is_unspecified()
                    && !v4.is_documentation()
                    && !(o[0] == 100 && (64..=127).contains(&o[1]))
            }
            IpAddr::V6(v6) => {
                !v6.is_loopback()
                    && !v6.is_multicast()
                    && !v6.is_unspecified()
                    && !v6.is_unicast_link_local()
                    && !v6.is_unique_local()
            }
        }
    }

    async fn resolve_admitted(
        &self,
        cancel: &CancellationToken,
        iface: &Interface,
        host: &str,
        port: u16,
    ) -> Result<Vec<SocketAddr>, String> {
        // Query each admitted family independently. An early unusable A answer
        // must not cancel a later AAAA response on a healthy IPv6 path.
        let families = self.admitted_families(iface);
        let mut pending = FuturesUnordered::new();
        for ipv6 in [false, true]
            .into_iter()
            .filter(|ipv6| families & if *ipv6 { 2 } else { 1 } != 0)
        {
            pending.push(dns::resolve_on_interface_family(
                iface, host, port, IO_TIMEOUT, ipv6,
            ));
        }
        let mut addresses = Vec::new();
        while let Some(result) = tokio::select! {
            biased;
            _ = cancel.cancelled() => return Err("download cancelled".into()),
            value = pending.next() => value,
        } {
            match result {
                Ok(found) => {
                    let allow_local = self.network.allow_loopback_tests();
                    addresses.extend(found.into_iter().filter(|addr| {
                        (allow_local || Self::is_public_routable_ip(addr.ip()))
                            && self.network.validate_addr(iface, *addr, true)
                    }));
                }
                Err(error) if dns::is_sinkhole(&error) => {
                    return Err("transport: interface DNS blocked the artifact hostname".into());
                }
                Err(_) => {}
            }
        }
        addresses.sort_unstable();
        addresses.dedup();
        if addresses.is_empty() {
            return Err("transport: no address on an admitted interface family".into());
        }
        Ok(addresses)
    }

    async fn client(&self, job: &Job, url: &Url, iface: &Interface) -> Result<BoundClient, String> {
        self.client_cancellable(job, url, iface, None).await
    }
    async fn client_cancellable(
        &self,
        job: &Job,
        url: &Url,
        iface: &Interface,
        abort: Option<&CancellationToken>,
    ) -> Result<BoundClient, String> {
        check_cancel(job)?;
        if abort.is_some_and(CancellationToken::is_cancelled) {
            return Err("download worker cancelled".into());
        }
        if !self.network.validate(iface, true) {
            return Err("interface epoch or health changed".into());
        }
        bound_interface_name(iface, self.network.allow_loopback_tests())?;
        let host = url
            .host_str()
            .ok_or("URL has no hostname")?
            .trim_matches(['[', ']']);
        let port = url.port_or_known_default().ok_or("URL has no port")?;
        let families = self.admitted_families(iface);
        let key = ClientKey {
            name: iface.name.clone(),
            index: iface.index,
            epoch: iface.epoch,
            host: host.into(),
            port,
            families,
        };
        let cell = {
            let mut cache = job.clients.lock().await;
            cache.retain(|cached_key, entry| {
                entry.created.elapsed() < CLIENT_TTL
                    && (cached_key.name != iface.name || *cached_key == key)
            });
            if !cache.contains_key(&key) {
                if cache.len() >= MAX_CLIENTS
                    && let Some(oldest) = cache
                        .iter()
                        .min_by_key(|(_, entry)| entry.created)
                        .map(|(key, _)| key.clone())
                {
                    cache.remove(&oldest);
                }
                cache.insert(
                    key.clone(),
                    CachedClient {
                        created: Instant::now(),
                        client: Arc::new(tokio::sync::OnceCell::new()),
                    },
                );
            }
            cache[&key].client.clone()
        };
        let pause = job.pause_token();
        let client = tokio::select! {
            biased;
            _ = job.cancel.cancelled() => return Err("download cancelled".into()),
            _ = pause.cancelled() => return Err("download paused".into()),
            _ = async { if let Some(a) = abort { a.cancelled().await; } else { std::future::pending::<()>().await; } } => return Err("download worker cancelled".into()),
            result = cell.get_or_try_init(|| self.build_client(job, url, iface)) => result?.clone(),
        };
        if self.admitted_families(iface) != families || !self.network.validate(iface, true) {
            job.invalidate_client(iface).await;
            return Err("interface epoch, health or family admission changed".into());
        }
        bound_interface_name(iface, self.network.allow_loopback_tests())?;
        Ok(BoundClient {
            http: client,
            families,
        })
    }

    async fn build_client(
        &self,
        job: &Job,
        url: &Url,
        iface: &Interface,
    ) -> Result<Client, String> {
        let bound_name = bound_interface_name(iface, self.network.allow_loopback_tests())?;
        let host = url
            .host_str()
            .ok_or("URL has no hostname")?
            .trim_matches(['[', ']']);
        let port = url.port_or_known_default().ok_or("URL has no port")?;
        let addrs = self
            .resolve_admitted(&job.cancel, iface, host, port)
            .await?;
        if url.scheme() == "http" && addrs.iter().any(|addr| !addr.ip().is_loopback()) {
            return Err("HTTP fixture resolved outside loopback".into());
        }
        let mut builder = Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .interface(&bound_name)
            .resolve_to_addrs(host, &addrs)
            .connect_timeout(IO_TIMEOUT)
            .read_timeout(IO_TIMEOUT)
            .http1_only()
            .pool_max_idle_per_host(16)
            .pool_idle_timeout(Duration::from_secs(10))
            .tls_built_in_webpki_certs(true)
            .user_agent("SmartLB/3 artifact-client");
        #[cfg(test)]
        if self.network.allow_loopback_tests()
            && url.scheme() == "http"
            && addrs.iter().all(|addr| addr.ip().is_loopback())
        {
            // Controlled plaintext fixtures never use a TLS trust store. Keep
            // their timing independent of native certificate enumeration.
            builder = builder.tls_built_in_root_certs(false);
        }
        // Explicit test source addresses let fixtures distinguish paths; production uses
        // the physical interface binding, including IPv6 scope, without a global resolver.
        if self.network.allow_loopback_tests() {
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
        crate::platform::build_http_client(builder)
            .await
            .map_err(|error| format!("tls: cannot build bound HTTPS client: {error}"))
    }
    async fn send(
        &self,
        job: &Job,
        builder: reqwest::RequestBuilder,
        iface: &Interface,
        families: u8,
    ) -> Result<Response, String> {
        self.send_cancellable(job, builder, iface, families, None)
            .await
    }
    async fn send_cancellable(
        &self,
        job: &Job,
        builder: reqwest::RequestBuilder,
        iface: &Interface,
        families: u8,
        abort: Option<&CancellationToken>,
    ) -> Result<Response, String> {
        if self.admitted_families(iface) != families || !self.network.validate(iface, true) {
            return Err("interface epoch, health or family admission changed".into());
        }
        bound_interface_name(iface, self.network.allow_loopback_tests())?;
        // Bound DNS/dial/headers and each idle body read, rather than the total
        // response duration: a healthy slower admitted path must finish useful work.
        let pause = job.pause_token();
        let response = tokio::select! {
            biased;
            _ = job.cancel.cancelled() => return Err("download cancelled".into()),
            _ = pause.cancelled() => return Err("download paused".into()),
            _ = async { if let Some(a) = abort { a.cancelled().await; } else { std::future::pending::<()>().await; } } => return Err("download worker cancelled".into()),
            result = tokio::time::timeout(IO_TIMEOUT, builder.send()) => {
                result.map_err(|_| "transport: artifact response headers stalled".to_string())?
                    .map_err(|error| {
                        if is_tls_reqwest_error(&error) {
                            format!("tls: bound artifact TLS verification failed: {error}")
                        } else {
                            format!("transport: bound artifact request failed: {error}")
                        }
                    })?
            }
        };
        bound_interface_name(iface, self.network.allow_loopback_tests())?;
        let remote = response
            .remote_addr()
            .ok_or("transport: missing bound artifact peer address")?;
        if !self.network.validate_addr(iface, remote, true) {
            return Err("interface epoch or health changed".into());
        }
        self.network.connected(iface);
        Ok(response)
    }
    fn account(&self, job: &Job, iface: &Interface, bytes: u64) {
        self.network.add_bytes(iface, 0, bytes);
        job.received(iface, bytes);
    }
    async fn read_range(
        &self,
        job: &Job,
        response: Response,
        iface: &Interface,
        expected: u64,
    ) -> Result<Vec<u8>, String> {
        self.read_range_counted(
            job,
            response,
            iface,
            expected,
            &std::sync::atomic::AtomicU64::new(0),
            None,
        )
        .await
    }
    async fn read_range_counted(
        &self,
        job: &Job,
        response: Response,
        iface: &Interface,
        expected: u64,
        count: &std::sync::atomic::AtomicU64,
        abort: Option<&CancellationToken>,
    ) -> Result<Vec<u8>, String> {
        let mut buffer = Vec::with_capacity(
            usize::try_from(expected).map_err(|_| "range exceeds memory bound")?,
        );
        let mut stream = response.bytes_stream();
        while let Some(bytes) = self.next_bytes(job, &mut stream, iface, abort).await? {
            self.account(job, iface, bytes.len() as u64);
            count.fetch_add(bytes.len() as u64, std::sync::atomic::Ordering::Relaxed);
            if buffer.len() as u64 + bytes.len() as u64 > expected {
                return Err("range body exceeds declared range".into());
            }
            if !self.network.can_continue_stream(iface) {
                return Err("interface epoch changed".into());
            }
            buffer.extend_from_slice(&bytes);
        }
        if buffer.len() as u64 != expected {
            return Err("range body is truncated".into());
        }
        Ok(buffer)
    }
    async fn next_bytes<S, B>(
        &self,
        job: &Job,
        stream: &mut S,
        iface: &Interface,
        abort: Option<&CancellationToken>,
    ) -> Result<Option<B>, String>
    where
        S: futures_util::Stream<Item = Result<B, reqwest::Error>> + Unpin,
    {
        let deadline = tokio::time::Instant::now() + IO_TIMEOUT;
        let mut continuation = tokio::time::interval(Duration::from_millis(100));
        let pause = job.pause_token();
        loop {
            tokio::select! {
                biased;
                _ = job.cancel.cancelled() => return Err("download cancelled".into()),
                _ = pause.cancelled() => return Err("download paused".into()),
                _ = async { if let Some(abort) = abort { abort.cancelled().await; } else { std::future::pending::<()>().await; } } => return Err("download worker cancelled".into()),
                _ = tokio::time::sleep_until(deadline) => return Err("transport: artifact body stalled".into()),
                // Admission was checked before the request and when its
                // response arrived. Later negative proofs cannot by themselves
                // interrupt useful bytes already arriving on this socket.
                _ = continuation.tick() => { if !self.network.can_continue_stream(iface) { return Err("interface epoch changed".into()); } },
                value = stream.next() => return value.transpose().map_err(|_| "transport: artifact body transfer failed".into()),
            }
        }
    }
}

#[derive(Clone)]
enum Identity {
    Strong(String),
    Modified(String),
    None,
}
fn is_strong_etag(value: &str) -> bool {
    let bytes = value.as_bytes();
    (2..=1024).contains(&bytes.len())
        && bytes.first() == Some(&b'"')
        && bytes.last() == Some(&b'"')
        && bytes[1..bytes.len() - 1]
            .iter()
            .all(|byte| *byte == 0x21 || (0x23..=0x7e).contains(byte))
}
impl Identity {
    fn from_response(response: &Response) -> Self {
        if let Some(etag) = header_text(response, header::ETAG).filter(|v| is_strong_etag(v)) {
            Self::Strong(etag.into())
        } else if let Some(modified) = header_text(response, header::LAST_MODIFIED) {
            Self::Modified(modified.into())
        } else {
            Self::None
        }
    }
    fn is_strong(&self) -> bool {
        matches!(self, Self::Strong(_))
    }
    fn apply(&self, builder: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        match self {
            Self::Strong(v) => builder.header(header::IF_MATCH, v),
            Self::Modified(v) => builder.header(header::IF_UNMODIFIED_SINCE, v),
            Self::None => builder,
        }
    }
    fn validate(&self, response: &Response) -> Result<(), String> {
        let valid = match self {
            Self::Strong(v) => header_text(response, header::ETAG) == Some(v),
            Self::Modified(v) => header_text(response, header::LAST_MODIFIED) == Some(v),
            Self::None => true,
        };
        if valid {
            Ok(())
        } else {
            Err("artifact representation changed".into())
        }
    }
}
struct Metadata {
    total: Option<u64>,
    identity: Identity,
    ranges: bool,
}
fn prune_finished_jobs(jobs: &mut BTreeMap<String, Arc<Job>>, max_finished: usize) {
    let mut finished: Vec<(Instant, String)> = jobs
        .iter()
        .filter(|(_, job)| job.ended.lock().unwrap().is_some())
        .map(|(id, job)| (job.started, id.clone()))
        .collect();
    if finished.len() <= max_finished {
        return;
    }
    finished.sort_by_key(|(started, _)| *started);
    let excess = finished.len() - max_finished;
    for (_, id) in finished.into_iter().take(excess) {
        jobs.remove(&id);
    }
}

struct PreparedStart {
    artifact: PreparedArtifact,
    resumed: Option<(ResumeMeta, BTreeSet<(u64, u64)>)>,
}

fn sidecar_path(output: &Path) -> PathBuf {
    let name = output
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "download".into());
    output.with_file_name(format!(".{name}.smartlb-dl.json"))
}

fn write_manifest(path: &Path, manifest: &ResumeManifest) -> io::Result<()> {
    use std::io::Write;
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::other("missing manifest dir"))?;
    let stage = parent.join(format!(".smartlb-dl-{}.stage", uuid::Uuid::new_v4()));
    let json = serde_json::to_vec(manifest).map_err(io::Error::other)?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&stage)?;
    let res = (|| -> io::Result<()> {
        file.write_all(&json)?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&stage, path)?;
        Ok(())
    })();
    if res.is_err() {
        let _ = std::fs::remove_file(&stage);
    }
    res
}

fn try_open_resume_from_sidecar(
    output: &Path,
    url: &str,
    req_sha: Option<&str>,
) -> Option<SidecarResume> {
    let sidecar = sidecar_path(output);
    let data = std::fs::read(&sidecar).ok()?;
    let manifest: ResumeManifest = serde_json::from_slice(&data).ok()?;
    if manifest.version != 1
        || manifest.url != url
        || manifest.output != output.to_string_lossy()
        || manifest.chunk_bytes != CHUNK_BYTES
        || manifest.part_name.is_empty()
        || manifest.part_name.contains('/')
        || manifest.part_name.contains('\\')
        || manifest.sha256.as_deref() != req_sha
    {
        return None;
    }
    let part = output.with_file_name(&manifest.part_name);
    let meta_fs = std::fs::symlink_metadata(&part).ok()?;
    if meta_fs.file_type().is_symlink() || !meta_fs.is_file() {
        return None;
    }
    let file = OpenOptions::new().read(true).write(true).open(&part).ok()?;
    let ranges: RangeSet = manifest
        .completed_ranges
        .into_iter()
        .filter(|&(s, e)| s <= e && e < manifest.total_bytes)
        .collect();
    Some(SidecarResume {
        part,
        file,
        meta: ResumeMeta {
            total_bytes: manifest.total_bytes,
            etag: manifest.etag,
            last_modified: manifest.last_modified,
        },
        ranges,
    })
}

fn unique_range_bytes(done: &BTreeSet<(u64, u64)>) -> u64 {
    let mut total = 0u64;
    let mut cursor = 0u64;
    for &(s, e) in done {
        let start = s.max(cursor);
        if start <= e {
            total = total.saturating_add(e - start + 1);
            cursor = e.saturating_add(1);
        }
    }
    total
}

fn missing_gaps(total: u64, done: &BTreeSet<(u64, u64)>) -> VecDeque<(u64, u64)> {
    let mut gaps = VecDeque::new();
    if total == 0 {
        return gaps;
    }
    let mut cursor = 0u64;
    for &(s, e) in done {
        let start = s.max(cursor);
        if start > cursor && cursor < total {
            gaps.push_back((cursor, start.min(total) - 1));
        }
        cursor = cursor.max(e.saturating_add(1)).min(total);
    }
    if cursor < total {
        gaps.push_back((cursor, total - 1));
    }
    gaps
}

fn check_cancel(job: &Job) -> Result<(), String> {
    if job.cancel.is_cancelled() {
        Err("download cancelled".into())
    } else if job.pause_token().is_cancelled() {
        Err("download paused".into())
    } else {
        Ok(())
    }
}
fn validate_url(value: &str, allow_loopback: bool) -> Result<Url, String> {
    let mut url = Url::parse(value).map_err(|_| "invalid download URL")?;
    if url.host_str().is_none() || !url.username().is_empty() || url.password().is_some() {
        return Err("URL must have a hostname and no embedded credentials".into());
    }
    let loopback = url
        .host_str()
        .and_then(|h| h.trim_matches(['[', ']']).parse::<IpAddr>().ok())
        .is_some_and(|ip| ip.is_loopback());
    if url.scheme() != "https" && !(allow_loopback && url.scheme() == "http" && loopback) {
        return Err("HTTPS required; HTTP is limited to explicit loopback fixtures".into());
    }
    url.set_fragment(None);
    Ok(url)
}
fn absolute_output(value: &str) -> Result<PathBuf, String> {
    if value.is_empty() {
        return Err("output filename is required".into());
    }
    let path = PathBuf::from(value);
    let path = if path.is_absolute() {
        path
    } else {
        std::env::current_dir()
            .map_err(|_| "cannot resolve output directory")?
            .join(path)
    };
    if path.file_name().is_none() || !path.parent().is_some_and(Path::is_dir) {
        return Err("output directory must already exist".into());
    }
    Ok(path)
}
fn header_text(response: &Response, name: header::HeaderName) -> Option<&str> {
    response.headers().get(name)?.to_str().ok()
}
fn content_length(response: &Response) -> Result<Option<u64>, String> {
    header_text(response, header::CONTENT_LENGTH)
        .map(|v| v.parse().map_err(|_| "invalid Content-Length".into()))
        .transpose()
}
fn ensure_identity_encoding(response: &Response) -> Result<(), String> {
    let all_encodings = response.headers().get_all(header::CONTENT_ENCODING);
    let mut encodings = all_encodings.iter();
    let first = encodings.next();
    if encodings.next().is_some()
        || first.is_some_and(|value| {
            !value
                .to_str()
                .is_ok_and(|encoding| encoding.trim().eq_ignore_ascii_case("identity"))
        })
    {
        return Err("encoded artifact representation is unsupported".into());
    }
    Ok(())
}
fn reject_redirect(response: &Response) -> Result<(), String> {
    if response.status().is_redirection() {
        Err("redirect refused; supply the final HTTPS artifact URL".into())
    } else {
        Ok(())
    }
}
fn parse_content_range(value: &str) -> Result<(u64, u64, u64), String> {
    let invalid = || "invalid Content-Range".to_string();
    let value = value.strip_prefix("bytes ").ok_or_else(invalid)?;
    let (range, total) = value.split_once('/').ok_or_else(invalid)?;
    let (start, end) = range.split_once('-').ok_or_else(invalid)?;
    let (start, end, total): (u64, u64, u64) = (
        start.parse().map_err(|_| invalid())?,
        end.parse().map_err(|_| invalid())?,
        total.parse().map_err(|_| invalid())?,
    );
    if start > end || end >= total {
        return Err(invalid());
    }
    Ok((start, end, total))
}
fn validate_range_response(
    response: &Response,
    start: u64,
    end: u64,
    total: u64,
    identity: &Identity,
) -> Result<(), String> {
    reject_redirect(response)?;
    if response.status() != StatusCode::PARTIAL_CONTENT {
        return Err("range request requires HTTP 206; full response was refused".into());
    }
    ensure_identity_encoding(response)?;
    if parse_content_range(
        header_text(response, header::CONTENT_RANGE).ok_or("missing Content-Range")?,
    )? != (start, end, total)
        || content_length(response)? != Some(end - start + 1)
    {
        return Err("range response does not match requested bytes and total".into());
    }
    identity.validate(response)
}
fn write_all_at(file: &File, mut bytes: &[u8], mut offset: u64) -> io::Result<()> {
    while !bytes.is_empty() {
        match file.write_at(bytes, offset) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "short artifact write",
                ));
            }
            Ok(n) => {
                bytes = &bytes[n..];
                offset += n as u64;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}
fn publish_no_replace(part: &Path, output: &Path) -> io::Result<()> {
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::ffi::OsStrExt;
        let source =
            std::ffi::CString::new(part.as_os_str().as_bytes()).map_err(io::Error::other)?;
        let destination =
            std::ffi::CString::new(output.as_os_str().as_bytes()).map_err(io::Error::other)?;
        // SAFETY: the owned CStrings stay live and NUL-terminated for this call;
        // renamex_np does not retain their pointers. EXCL prevents replacement,
        // and the native return value is checked before declaring success.
        if unsafe { libc::renamex_np(source.as_ptr(), destination.as_ptr(), libc::RENAME_EXCL) }
            != 0
        {
            return Err(io::Error::last_os_error());
        }
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::ffi::OsStrExt;
        let source =
            std::ffi::CString::new(part.as_os_str().as_bytes()).map_err(io::Error::other)?;
        let destination =
            std::ffi::CString::new(output.as_os_str().as_bytes()).map_err(io::Error::other)?;
        // SAFETY: these live CStrings are valid NUL-terminated paths borrowed
        // only for the syscall. NOREPLACE preserves the target; errors are checked.
        if unsafe {
            libc::renameat2(
                libc::AT_FDCWD,
                source.as_ptr(),
                libc::AT_FDCWD,
                destination.as_ptr(),
                libc::RENAME_NOREPLACE,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        std::fs::hard_link(part, output)?;
        let _ = std::fs::remove_file(part);
    }
    if let Some(parent) = output.parent()
        && let Ok(directory) = File::open(parent)
    {
        let _ = directory.sync_all();
    }
    Ok(())
}
fn bound_interface_name(iface: &Interface, fixture: bool) -> Result<String, String> {
    let controlled_alias = fixture && iface.network == "smartlb-controlled-loopback";
    if !controlled_alias {
        let name =
            std::ffi::CString::new(iface.name.as_str()).map_err(|_| "invalid interface name")?;
        // SAFETY: CString owns a live NUL-terminated name and libc only reads it.
        // Zero and any mapping different from the lease index are rejected.
        if iface.index == 0 || unsafe { libc::if_nametoindex(name.as_ptr()) } != iface.index {
            return Err("interface name or index changed before artifact binding".into());
        }
        return Ok(iface.name.clone());
    }
    let mut name = [0i8; libc::IF_NAMESIZE];
    // Test aliases retain a real loopback index. The binding still targets that index's
    // actual interface rather than weakening the bind for simulated path names.
    // SAFETY: the live writable buffer has IF_NAMESIZE elements as libc requires.
    // A null result is checked before the initialized output is interpreted.
    let result = unsafe { libc::if_indextoname(iface.index, name.as_mut_ptr()) };
    if result.is_null() {
        return Err("fixture interface index is invalid".into());
    }
    // SAFETY: successful if_indextoname wrote a terminating NUL in this live
    // IF_NAMESIZE buffer; the string is copied before the buffer is dropped.
    Ok(unsafe { std::ffi::CStr::from_ptr(name.as_ptr()) }
        .to_string_lossy()
        .into())
}
fn is_tls_reqwest_error(error: &reqwest::Error) -> bool {
    if error.is_builder() {
        return true;
    }
    let mut parts = vec![error.to_string()];
    let mut source = std::error::Error::source(error);
    while let Some(part) = source {
        parts.push(part.to_string());
        source = part.source();
    }
    parts.into_iter().any(|part| {
        let lower = part.to_ascii_lowercase();
        ["certificate", "tls", "ssl", "handshake", "issuer"]
            .iter()
            .any(|word| lower.contains(word))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::NetworkConfig;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    fn loopback() -> Interface {
        let name = if cfg!(target_os = "macos") {
            "lo0"
        } else {
            "lo"
        };
        let c_name = std::ffi::CString::new(name).unwrap();
        // SAFETY: c_name remains live and NUL-terminated; libc only borrows it.
        let index = unsafe { libc::if_nametoindex(c_name.as_ptr()) };
        assert_ne!(index, 0);
        Interface {
            name: name.into(),
            hardware_port: "controlled".into(),
            index,
            ipv4: String::new(),
            ipv6: vec!["::1".into()],
            gateway: String::new(),
            dns: vec![],
            network: String::new(),
            epoch: 0,
            cellular: false,
        }
    }
    fn controlled_network(dir: &Path) -> Arc<Network> {
        let mut iface = loopback();
        iface.ipv4 = "127.0.0.1".into();
        iface.ipv6.clear();
        let mut other = iface.clone();
        iface.name = "first".into();
        other.name = "late".into();
        let mut config = NetworkConfig::new(dir.into());
        config.allow_loopback_tests = true;
        config.fixed_interfaces = Some(vec![iface, other]);
        Network::new(config).unwrap()
    }
    async fn wait_terminal(manager: &DownloadManager, id: &str) -> JobStatus {
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let status = manager.get(id).unwrap();
                if matches!(status.state.as_str(), "completed" | "failed" | "cancelled") {
                    return status;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("job did not finish")
    }
    fn waiting_job() -> Arc<Job> {
        Arc::new(Job {
            status: Mutex::new(JobStatus {
                id: "controlled-wait".into(),
                state: "running".into(),
                url_host: "localhost".into(),
                output: String::new(),
                total_bytes: 0,
                completed_bytes: 0,
                network_bytes: 0,
                retry_bytes: 0,
                speed_mbps: 0.0,
                per_interface: BTreeMap::new(),
                error: None,
                sha256: None,
                transfer_mode: "probing".into(),
                hedged_chunks: 0,
                resumed_bytes: 0,
            }),
            started: Instant::now(),
            ended: Mutex::new(None),
            cancel: CancellationToken::new(),
            pause: Mutex::new(CancellationToken::new()),
            pause_notify: Arc::new(Notify::new()),
            clients: tokio::sync::Mutex::new(BTreeMap::new()),
            publication: Mutex::new(Publication::Open),
            request: DownloadRequest {
                url: "https://localhost/unused".into(),
                output: "/tmp/unused".into(),
                streams: 1,
                sha256: None,
                expected_representation: None,
                resumable: false,
            },
            url: Url::parse("https://localhost/unused").unwrap(),
            part_path: PathBuf::from("/tmp/.unused.part"),
            output_path: PathBuf::from("/tmp/unused"),
            completed_ranges: Mutex::new(BTreeSet::new()),
            resume_meta: Mutex::new(None),
        })
    }
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn slow_publication_keeps_http_status_health_and_cancel_responsive_without_clobber() {
        let dir = tempfile::tempdir().unwrap();
        let network = controlled_network(dir.path());
        let manager = DownloadManager::new(network.clone());
        *manager.publication_delay.lock().unwrap() = Duration::from_secs(3);
        let artifact_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let artifact_url = format!(
            "http://{}/publication-fixture",
            artifact_listener.local_addr().unwrap()
        );
        let data = Arc::new(vec![0x93; 32 * 1024]);
        let served = data.clone();
        let artifact_server = tokio::spawn(async move {
            loop {
                let (mut socket, _) = artifact_listener.accept().await.unwrap();
                let data = served.clone();
                tokio::spawn(async move {
                    let mut request = Vec::new();
                    while !request.windows(4).any(|value| value == b"\r\n\r\n") {
                        let mut buffer = [0; 1024];
                        let Ok(count) = socket.read(&mut buffer).await else {
                            return;
                        };
                        if count == 0 || request.len() > 16384 {
                            return;
                        }
                        request.extend_from_slice(&buffer[..count]);
                    }
                    let request = String::from_utf8_lossy(&request).to_string();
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
                        "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {start}-{end}/{}\r\nContent-Length: {}\r\nETag: \"stable-publication\"\r\nConnection: close\r\n\r\n",
                        data.len(),
                        end - start + 1
                    );
                    if socket.write_all(headers.as_bytes()).await.is_ok() {
                        let _ = socket.write_all(&data[start..=end]).await;
                    }
                });
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api = format!("http://{}", listener.local_addr().unwrap());
        let token = Arc::new("publication-fixture-token-keep-private".to_string());
        let router = crate::api::router(crate::api::ApiState {
            network,
            downloads: manager.clone(),
            stats: crate::telemetry::Telemetry::new(),
            token: token.clone(),
            config_dir: dir.path().into(),
            socks_addr: None,
            http_proxy_addr: None,
            call_shield: None,
            budgets: None,
            speedtest: None,
            pairing: Default::default(),
        });
        let api_server = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        let client = crate::platform::build_http_client(
            Client::builder().no_proxy().tls_built_in_root_certs(false),
        )
        .await
        .unwrap();
        for conflict in [false, true] {
            let output = dir.path().join(if conflict {
                "racing.bin"
            } else {
                "published.bin"
            });
            let job: JobStatus = client
                .post(format!("{api}/downloads"))
                .bearer_auth(&*token)
                .json(&DownloadRequest {
                    url: artifact_url.clone(),
                    output: output.to_string_lossy().into(),
                    streams: 2,
                    sha256: Some(format!("{:x}", Sha256::digest(&*data))),
                    expected_representation: None,
                    resumable: false,
                })
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    if manager.get(&job.id).unwrap().state == "publishing" {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .unwrap();
            assert!(!output.exists());
            let started = Instant::now();
            let mut polls = FuturesUnordered::new();
            for _ in 0..4 {
                polls.push(
                    client
                        .get(format!("{api}/downloads/{}", job.id))
                        .bearer_auth(&*token)
                        .timeout(Duration::from_millis(500))
                        .send(),
                );
            }
            let health = client
                .get(format!("{api}/healthz"))
                .timeout(Duration::from_millis(500))
                .send();
            let list = client
                .get(format!("{api}/downloads"))
                .bearer_auth(&*token)
                .timeout(Duration::from_millis(500))
                .send();
            let poll_results = async {
                while let Some(result) = polls.next().await {
                    assert_eq!(result.unwrap().status(), StatusCode::OK);
                }
            };
            let (_, health, list) = tokio::join!(poll_results, health, list);
            assert_eq!(health.unwrap().status(), StatusCode::OK);
            assert_eq!(list.unwrap().status(), StatusCode::OK);
            assert!(started.elapsed() < Duration::from_secs(1));
            let cancelled = client
                .post(format!("{api}/downloads/{}/cancel", job.id))
                .bearer_auth(&*token)
                .timeout(Duration::from_millis(500))
                .send()
                .await
                .unwrap();
            assert_eq!(
                cancelled.status(),
                StatusCode::NOT_FOUND,
                "publication already began; cancellation must not be accepted"
            );
            if conflict {
                std::fs::write(&output, b"user-owned-file").unwrap();
            }
            let done = wait_terminal(&manager, &job.id).await;
            assert_eq!(
                done.state,
                if conflict { "failed" } else { "completed" },
                "{:?}",
                done.error
            );
            assert_eq!(
                std::fs::read(&output).unwrap(),
                if conflict {
                    b"user-owned-file".to_vec()
                } else {
                    data.to_vec()
                }
            );
            if !conflict {
                assert_eq!(done.sha256, Some(format!("{:x}", Sha256::digest(&*data))));
            }
        }
        artifact_server.abort();
        api_server.abort();
    }
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn recovered_unknown_path_is_sampled_without_stalling_a_download() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        for slow in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let network = controlled_network(dir.path());
            assert!(network.set_fixture_admitted("late", false));
            assert!(network.set_fixture_capacities_for_test("first", 20.0, 20.0));
            let manager = DownloadManager::new(network.clone());
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("http://{}/late-path", listener.local_addr().unwrap());
            let data = Arc::new(vec![0x3a; 8 * 1024 * 1024]);
            let server_data = data.clone();
            let gated = Arc::new(tokio::sync::Semaphore::new(0));
            let data_requests = Arc::new(AtomicUsize::new(0));
            let small_request = Arc::new(AtomicBool::new(false));
            let server_gated = gated.clone();
            let server_requests = data_requests.clone();
            let server_small = small_request.clone();
            let server = tokio::spawn(async move {
                loop {
                    let (mut socket, _) = listener.accept().await.unwrap();
                    let data = server_data.clone();
                    let gated = server_gated.clone();
                    let data_requests = server_requests.clone();
                    let small_request = server_small.clone();
                    tokio::spawn(async move {
                        let mut request = Vec::new();
                        while request.len() < 16384 && !request.windows(4).any(|v| v == b"\r\n\r\n")
                        {
                            let mut buffer = [0; 1024];
                            let Ok(count) = socket.read(&mut buffer).await else {
                                return;
                            };
                            if count == 0 {
                                return;
                            }
                            request.extend_from_slice(&buffer[..count]);
                        }
                        let request = String::from_utf8_lossy(&request).to_ascii_lowercase();
                        let range = request
                            .lines()
                            .find_map(|line| line.strip_prefix("range: bytes="))
                            .unwrap();
                        let (start, end) = range.trim().split_once('-').unwrap();
                        let (start, end) = (
                            start.parse::<usize>().unwrap(),
                            end.parse::<usize>().unwrap(),
                        );
                        let length = end - start + 1;
                        let header = format!(
                            "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {start}-{end}/{}\r\nContent-Length: {length}\r\nETag: \"stable-late-path\"\r\nConnection: close\r\n\r\n",
                            data.len()
                        );
                        if socket.write_all(header.as_bytes()).await.is_err() {
                            return;
                        }
                        if length > 1 && data_requests.fetch_add(1, Ordering::SeqCst) < 2 {
                            let Ok(permit) = gated.acquire().await else {
                                return;
                            };
                            permit.forget();
                        }
                        if length == 64 * 1024 {
                            small_request.store(true, Ordering::SeqCst);
                            if slow {
                                let _ = socket.write_all(&data[start..start + 4096]).await;
                                tokio::time::sleep(Duration::from_secs(2)).await;
                                let _ = socket.write_all(&data[start + 4096..=end]).await;
                                return;
                            }
                        }
                        let _ = socket.write_all(&data[start..=end]).await;
                    });
                }
            });
            let output = dir.path().join("recovered-range.bin");
            let job = manager
                .start(DownloadRequest {
                    url,
                    output: output.to_string_lossy().into(),
                    streams: 2,
                    sha256: Some(format!("{:x}", Sha256::digest(&*data))),
                    expected_representation: None,
                    resumable: false,
                })
                .await
                .unwrap();
            tokio::time::timeout(Duration::from_secs(3), async {
                while data_requests.load(Ordering::SeqCst) < 2 {
                    tokio::time::sleep(Duration::from_millis(5)).await
                }
            })
            .await
            .expect("initial ranges did not start");
            let first = network
                .interfaces()
                .into_iter()
                .find(|iface| iface.name == "first")
                .unwrap();
            // Simulate aggregate traffic already filling the known first path.
            network.add_bytes(&first, 0, 6 * 1024 * 1024);
            assert!(network.set_fixture_admitted("late", true));
            gated.add_permits(1);
            tokio::time::timeout(Duration::from_secs(3), async {
                while !small_request.load(Ordering::SeqCst) {
                    tokio::time::sleep(Duration::from_millis(5)).await
                }
            })
            .await
            .expect("the recovered unknown path was not sampled with a small range");
            if !slow {
                tokio::time::timeout(Duration::from_secs(2), async {
                    while manager
                        .get(&job.id)
                        .unwrap()
                        .per_interface
                        .get("late")
                        .is_none_or(|progress| {
                            progress.completed_bytes < CHUNK_BYTES + EARLY_PROBE_BYTES
                        })
                    {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                })
                .await
                .expect("a fast recovered path did not receive useful follow-up work");
            }
            gated.add_permits(1);
            let done = wait_terminal(&manager, &job.id).await;
            server.abort();
            assert_eq!(done.state, "completed", "{:?}", done.error);
            assert_eq!(std::fs::read(output).unwrap(), *data);
            assert!(
                network
                    .snapshot()
                    .iter()
                    .find(|path| path.iface.name == "late")
                    .unwrap()
                    .automatic_eligible,
                "a slow sample must not quarantine its path"
            );
            let late = &done.per_interface["late"];
            if slow {
                assert!(
                    late.retry_bytes >= 4096,
                    "the slow probe should be retried elsewhere"
                );
                assert_eq!(late.completed_bytes, 0);
            } else {
                assert!(late.completed_bytes >= 64 * 1024);
            }
        }
    }
    #[tokio::test]
    async fn temporary_loss_of_all_admission_waits_then_retries_on_recovered_path() {
        let dir = tempfile::tempdir().unwrap();
        let network = controlled_network(dir.path());
        let manager = DownloadManager::new(network.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/recovery-fixture", listener.local_addr().unwrap());
        let payload = Arc::new(vec![0x6d; 128 * 1024]);
        let data = payload.clone();
        let first_body = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let fail_socket = Arc::new(tokio::sync::Notify::new());
        let server_failure = fail_socket.clone();
        let server = tokio::spawn(async move {
            loop {
                let (mut socket, _) = listener.accept().await.unwrap();
                let body = data.clone();
                let first_body = first_body.clone();
                let fail_socket = server_failure.clone();
                tokio::spawn(async move {
                    let mut request = Vec::new();
                    while !request.windows(4).any(|value| value == b"\r\n\r\n") {
                        let mut buffer = [0; 1024];
                        let Ok(count) = socket.read(&mut buffer).await else {
                            return;
                        };
                        if count == 0 || request.len() > 16384 {
                            return;
                        }
                        request.extend_from_slice(&buffer[..count]);
                    }
                    let request = String::from_utf8_lossy(&request).to_string();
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
                    let response = format!(
                        "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {start}-{end}/{}\r\nContent-Length: {}\r\nETag: \"stable-recovery\"\r\nConnection: close\r\n\r\n",
                        body.len(),
                        end - start + 1
                    );
                    if socket.write_all(response.as_bytes()).await.is_err() {
                        return;
                    }
                    if end > 0 && first_body.swap(false, std::sync::atomic::Ordering::SeqCst) {
                        let _ = socket.write_all(&body[start..start + 8192]).await;
                        // A real truncated response, not a negative health
                        // observation, is what forces this retry.
                        fail_socket.notified().await;
                    } else {
                        let _ = socket.write_all(&body[start..=end]).await;
                    }
                });
            }
        });
        let output = dir.path().join("recovered.bin");
        let job = manager
            .start(DownloadRequest {
                url,
                output: output.to_string_lossy().into(),
                streams: 2,
                sha256: Some(format!("{:x}", Sha256::digest(&*payload))),
                expected_representation: None,
                resumable: false,
            })
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            while manager.get(&job.id).unwrap().network_bytes <= 1 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        assert!(network.set_fixture_admitted("first", false));
        assert!(network.set_fixture_admitted("late", false));
        assert!(network.acquire("bandwidth", true, &[]).is_none());
        fail_socket.notify_one();
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let status = manager.get(&job.id).unwrap();
                assert_eq!(
                    status.state, "running",
                    "job failed instead of waiting: {:?}",
                    status.error
                );
                if status.retry_bytes > 0 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(manager.get(&job.id).unwrap().state, "running");
        assert!(!output.exists());
        assert!(network.set_fixture_admitted("late", true));
        let done = wait_terminal(&manager, &job.id).await;
        server.abort();
        assert_eq!(done.state, "completed", "{:?}", done.error);
        assert_eq!(done.completed_bytes, payload.len() as u64);
        assert_eq!(
            done.per_interface["late"].completed_bytes,
            payload.len() as u64
        );
        assert!(done.retry_bytes >= 8192);
        assert_eq!(std::fs::read(output).unwrap(), *payload);
    }
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn established_download_finishes_after_health_loss_without_readmitting_new_work() {
        for ranges in [true, false] {
            let dir = tempfile::tempdir().unwrap();
            let network = controlled_network(dir.path());
            let manager = DownloadManager::new(network.clone());
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("http://{}/continuation", listener.local_addr().unwrap());
            let payload = Arc::new(vec![0x7d; 128 * 1024]);
            let expected = format!("{:x}", Sha256::digest(&*payload));
            let resume = Arc::new(tokio::sync::Notify::new());
            let server_body = payload.clone();
            let server_resume = resume.clone();
            let server = tokio::spawn(async move {
                loop {
                    let (mut socket, _) = listener.accept().await.unwrap();
                    let body = server_body.clone();
                    let resume = server_resume.clone();
                    tokio::spawn(async move {
                        let mut request = Vec::new();
                        while !request.windows(4).any(|value| value == b"\r\n\r\n") {
                            let mut buffer = [0; 1024];
                            let Ok(count) = socket.read(&mut buffer).await else {
                                return;
                            };
                            if count == 0 || request.len() > 16384 {
                                return;
                            }
                            request.extend_from_slice(&buffer[..count]);
                        }
                        let request = String::from_utf8_lossy(&request).to_ascii_lowercase();
                        let discovery = request.contains("range: bytes=0-0");
                        let response = if ranges {
                            let (start, end) = if discovery {
                                (0, 0)
                            } else {
                                (0, body.len() - 1)
                            };
                            format!(
                                "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {start}-{end}/{}\r\nContent-Length: {}\r\nETag: \"stable-continuation\"\r\nConnection: close\r\n\r\n",
                                body.len(),
                                end - start + 1
                            )
                        } else {
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nETag: \"stable-continuation\"\r\nConnection: close\r\n\r\n",
                                body.len()
                            )
                        };
                        if socket.write_all(response.as_bytes()).await.is_err() {
                            return;
                        }
                        if discovery {
                            if ranges {
                                let _ = socket.write_all(&body[..1]).await;
                            }
                            return;
                        }
                        if socket.write_all(&body[..8192]).await.is_err() {
                            return;
                        }
                        resume.notified().await;
                        let _ = socket.write_all(&body[8192..]).await;
                    });
                }
            });
            let output = dir.path().join("continuation.bin");
            let job = manager
                .start(DownloadRequest {
                    url,
                    output: output.to_string_lossy().into(),
                    streams: 2,
                    sha256: Some(expected.clone()),
                    expected_representation: None,
                    resumable: false,
                })
                .await
                .unwrap();
            tokio::time::timeout(Duration::from_secs(5), async {
                while manager.get(&job.id).unwrap().network_bytes < 8192 {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .unwrap();
            assert!(network.set_fixture_admitted("first", false));
            assert!(network.set_fixture_admitted("late", false));
            assert!(network.acquire("bandwidth", true, &[]).is_none());
            tokio::time::sleep(Duration::from_millis(250)).await;
            assert_eq!(
                manager.get(&job.id).unwrap().retry_bytes,
                0,
                "an established response was discarded after a health change"
            );
            resume.notify_one();
            let done =
                tokio::time::timeout(Duration::from_secs(2), wait_terminal(&manager, &job.id))
                    .await
                    .unwrap();
            server.abort();
            assert_eq!(done.state, "completed", "ranges={ranges}: {:?}", done.error);
            assert_eq!(done.sha256.as_deref(), Some(expected.as_str()));
            assert_eq!(done.retry_bytes, 0);
            assert!(network.acquire("bandwidth", true, &[]).is_none());
            assert_eq!(std::fs::read(output).unwrap(), *payload);
        }
    }
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn changed_interface_epoch_still_stops_an_established_download() {
        let dir = tempfile::tempdir().unwrap();
        let network = controlled_network(dir.path());
        assert!(network.set_fixture_admitted("late", false));
        let manager = DownloadManager::new(network.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/epoch-change", listener.local_addr().unwrap());
        let stop = CancellationToken::new();
        let server_stop = stop.clone();
        let server = tokio::spawn(async move {
            loop {
                let (mut socket, _) = tokio::select! {
                    _ = server_stop.cancelled() => break,
                    incoming = listener.accept() => incoming.unwrap(),
                };
                let stop = server_stop.clone();
                tokio::spawn(async move {
                    let mut request = Vec::new();
                    while !request.windows(4).any(|value| value == b"\r\n\r\n") {
                        let mut buffer = [0; 1024];
                        let Ok(count) = socket.read(&mut buffer).await else {
                            return;
                        };
                        if count == 0 || request.len() > 16384 {
                            return;
                        }
                        request.extend_from_slice(&buffer[..count]);
                    }
                    let request = String::from_utf8_lossy(&request).to_ascii_lowercase();
                    let discovery = request.contains("range: bytes=0-0");
                    let end = if discovery { 0 } else { 128 * 1024 - 1 };
                    let header = format!(
                        "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-{end}/{}\r\nContent-Length: {}\r\nETag: \"stable-epoch\"\r\nConnection: close\r\n\r\n",
                        128 * 1024,
                        end + 1
                    );
                    if socket.write_all(header.as_bytes()).await.is_err() {
                        return;
                    }
                    if discovery {
                        let _ = socket.write_all(&[0x7d]).await;
                    } else if socket.write_all(&[0x7d; 8192]).await.is_ok() {
                        stop.cancelled().await;
                    }
                });
            }
        });
        let output = dir.path().join("epoch-change.bin");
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
        tokio::time::timeout(Duration::from_secs(5), async {
            while manager.get(&job.id).unwrap().network_bytes < 8192 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        let mut replacement = network.interfaces();
        let changed = replacement
            .iter_mut()
            .find(|iface| iface.name == "first")
            .unwrap();
        let old = changed.clone();
        changed.dns.push("127.0.0.53".into());
        network.replace_interfaces_for_test(replacement);
        assert!(!network.can_continue_stream(&old));
        tokio::time::timeout(Duration::from_secs(2), async {
            while manager.get(&job.id).unwrap().retry_bytes < 8192 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("old epoch response continued after the interface changed");
        assert!(manager.cancel(&job.id));
        let done = wait_terminal(&manager, &job.id).await;
        stop.cancel();
        server.abort();
        assert_eq!(done.state, "cancelled");
        assert!(!output.exists());
    }
    #[tokio::test]
    async fn waiting_for_admission_is_immediately_cancellable() {
        let dir = tempfile::tempdir().unwrap();
        let network = controlled_network(dir.path());
        assert!(network.set_fixture_admitted("first", false));
        assert!(network.set_fixture_admitted("late", false));
        let manager = DownloadManager::new(network);
        let output = dir.path().join("cancel-wait.bin");
        let job = manager
            .start(DownloadRequest {
                url: "http://127.0.0.1:9/never-requested".into(),
                output: output.to_string_lossy().into(),
                streams: 2,
                sha256: None,
                expected_representation: None,
                resumable: false,
            })
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(25)).await;
        assert!(manager.cancel(&job.id));
        let done =
            tokio::time::timeout(Duration::from_millis(500), wait_terminal(&manager, &job.id))
                .await
                .unwrap();
        assert_eq!(done.state, "cancelled");
        assert_eq!(done.network_bytes, 0);
        assert!(!output.exists());
    }
    #[tokio::test]
    async fn recovered_path_wakes_downloads_without_waiting_for_the_next_poll() {
        let dir = tempfile::tempdir().unwrap();
        let network = controlled_network(dir.path());
        assert!(network.set_fixture_admitted("first", false));
        assert!(network.set_fixture_admitted("late", false));
        let manager = DownloadManager::new(network.clone());
        let job = waiting_job();
        let mut tasks = tokio::task::JoinSet::new();
        for _ in 0..3 {
            let manager = manager.clone();
            let job = job.clone();
            tasks.spawn(async move {
                manager
                    .wait_for_path_until(
                        &job,
                        &mut Vec::new(),
                        0,
                        None,
                        tokio::time::Instant::now() + Duration::from_secs(3),
                        Duration::from_secs(2),
                    )
                    .await
            });
        }
        tokio::time::timeout(Duration::from_secs(1), async {
            while network.admission_waiters_for_test() < 3 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("downloads did not subscribe to admission changes");
        let resumed = Instant::now();
        assert!(network.set_fixture_admitted("late", true));
        while let Some(result) = tokio::time::timeout(Duration::from_secs(1), tasks.join_next())
            .await
            .expect("download waited for its two-second fallback poll")
        {
            assert_eq!(result.unwrap().unwrap().iface.name, "late");
        }
        println!(
            "controlled_admission_wake_ms={:.3}",
            resumed.elapsed().as_secs_f64() * 1000.0
        );
        assert!(network.snapshot().iter().all(|path| path.active_flows == 0));
    }
    #[tokio::test]
    async fn admission_notification_does_not_bypass_an_excluded_path() {
        let dir = tempfile::tempdir().unwrap();
        let network = controlled_network(dir.path());
        assert!(network.set_fixture_admitted("first", false));
        assert!(network.set_fixture_admitted("late", false));
        let manager = DownloadManager::new(network.clone());
        let job = waiting_job();
        let mut task = tokio::spawn(async move {
            manager
                .wait_for_path_until(
                    &job,
                    &mut vec!["late".into()],
                    0,
                    None,
                    tokio::time::Instant::now() + Duration::from_secs(3),
                    Duration::from_secs(2),
                )
                .await
        });
        tokio::time::timeout(Duration::from_secs(1), async {
            while network.admission_waiters_for_test() < 1 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(network.set_fixture_admitted("late", true));
        assert!(
            tokio::time::timeout(Duration::from_millis(40), &mut task)
                .await
                .is_err()
        );
        assert!(network.snapshot().iter().all(|path| path.active_flows == 0));
        assert!(network.set_fixture_admitted("first", true));
        let lease = tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(lease.iface.name, "first");
    }
    #[tokio::test]
    async fn recovery_wait_honors_its_fixed_deadline_without_sending_anything() {
        let dir = tempfile::tempdir().unwrap();
        let network = controlled_network(dir.path());
        assert!(network.set_fixture_admitted("first", false));
        assert!(network.set_fixture_admitted("late", false));
        let manager = DownloadManager::new(network);
        let job = manager
            .start(DownloadRequest {
                url: "http://127.0.0.1:9/never-requested".into(),
                output: dir.path().join("deadline.bin").to_string_lossy().into(),
                streams: 1,
                sha256: None,
                expected_representation: None,
                resumable: false,
            })
            .await
            .unwrap();
        let internal = manager.jobs.lock().unwrap().jobs[&job.id].clone();
        let started = tokio::time::Instant::now();
        let result = tokio::time::timeout(
            Duration::from_millis(500),
            manager.wait_for_path_until(
                &internal,
                &mut Vec::new(),
                0,
                None,
                started + Duration::from_millis(120),
                PATH_RECHECK_INTERVAL,
            ),
        )
        .await
        .unwrap();
        assert!(result.is_err());
        assert!(started.elapsed() >= Duration::from_millis(100));
        assert!(manager.cancel(&job.id));
        assert_eq!(wait_terminal(&manager, &job.id).await.network_bytes, 0);
    }
    #[test]
    fn binding_rejects_a_missing_or_recycled_interface_name() {
        let mut iface = loopback();
        assert_eq!(bound_interface_name(&iface, false).unwrap(), iface.name);
        iface.index += 1;
        assert!(bound_interface_name(&iface, false).is_err());
        iface.name = "smartlb-missing-interface".into();
        assert!(bound_interface_name(&iface, false).is_err());
        iface.name = "bad\0name".into();
        assert!(bound_interface_name(&iface, false).is_err());
    }
    #[test]
    fn encoding_lists_and_repeated_fields_are_rejected_conservatively() {
        for encodings in [vec![], vec!["identity"], vec!["Identity"]] {
            let mut builder = axum::http::Response::builder();
            for encoding in encodings {
                builder = builder.header(header::CONTENT_ENCODING, encoding);
            }
            let response = Response::from(builder.body("body").unwrap());
            assert!(ensure_identity_encoding(&response).is_ok());
        }
        for encodings in [
            vec!["gzip"],
            vec!["identity, gzip"],
            vec!["identity", "gzip"],
            vec!["identity", "identity"],
            vec!["identity, identity"],
            vec![""],
        ] {
            let mut builder = axum::http::Response::builder();
            for encoding in encodings {
                builder = builder.header(header::CONTENT_ENCODING, encoding);
            }
            let response = Response::from(builder.body("body").unwrap());
            assert!(ensure_identity_encoding(&response).is_err());
        }
    }
    #[test]
    fn shutdown_rejects_a_start_already_past_its_initial_admission_check() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = NetworkConfig::new(dir.path().into());
        config.allow_loopback_tests = true;
        config.fixed_interfaces = Some(vec![loopback()]);
        let manager = DownloadManager::new(Network::new(config).unwrap());
        let barrier = Arc::new(std::sync::Barrier::new(2));
        *manager.before_admission.lock().unwrap() = Some(barrier.clone());
        let starter = manager.clone();
        let output = dir.path().join("never-published.bin");
        let request = DownloadRequest {
            url: "http://[::1]:9/unused-fixture".into(),
            output: output.to_string_lossy().into(),
            streams: 1,
            sha256: None,
            expected_representation: None,
            resumable: false,
        };
        let thread = std::thread::spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(starter.start(request))
        });
        barrier.wait();
        assert!(std::fs::read_dir(dir.path()).unwrap().any(|entry| {
            entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .ends_with(".part")
        }));
        assert_eq!(manager.close_and_cancel_all(), 0);
        barrier.wait();
        assert!(
            thread
                .join()
                .unwrap()
                .unwrap_err()
                .contains("shutting down")
        );
        assert!(manager.list().is_empty());
        assert!(!output.exists());
        assert!(!std::fs::read_dir(dir.path()).unwrap().any(|entry| {
            entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .ends_with(".part")
        }));
    }
    #[tokio::test]
    async fn an_unadmitted_fast_a_cannot_hide_a_later_admitted_aaaa() {
        let udp = tokio::net::UdpSocket::bind("[::1]:0").await.unwrap();
        let mut iface = loopback();
        iface.dns = vec![udp.local_addr().unwrap().to_string()];
        let server = tokio::spawn(async move {
            let mut query = [0; 512];
            let (count, peer) = udp.recv_from(&mut query).await.unwrap();
            assert_eq!(
                u16::from_be_bytes([query[count - 4], query[count - 3]]),
                28,
                "unadmitted IPv4 must not be queried"
            );
            tokio::time::sleep(Duration::from_millis(120)).await;
            let mut answer = query[..count].to_vec();
            answer[2] = 0x81;
            answer[3] = 0x80;
            answer[6] = 0;
            answer[7] = 1;
            answer.extend_from_slice(&[0xc0, 0x0c, 0, 28, 0, 1, 0, 0, 0, 60, 0, 16]);
            answer.extend_from_slice(&std::net::Ipv6Addr::LOCALHOST.octets());
            udp.send_to(&answer, peer).await.unwrap();
        });
        let dir = tempfile::tempdir().unwrap();
        let mut config = NetworkConfig::new(dir.path().into());
        config.allow_loopback_tests = true;
        config.fixed_interfaces = Some(vec![iface]);
        let network = Network::new(config).unwrap();
        let iface = network.interfaces().pop().unwrap();
        let manager = DownloadManager::new(network);
        let addresses = manager
            .resolve_admitted(
                &CancellationToken::new(),
                &iface,
                "download-delay.local",
                443,
            )
            .await
            .unwrap();
        assert_eq!(addresses, vec!["[::1]:443".parse::<SocketAddr>().unwrap()]);
        server.await.unwrap();
    }
    #[tokio::test]
    async fn tls_verification_error_preserves_cause_and_does_not_penalize_healthy_iface() {
        let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
        let server_cert = cert.cert.der().clone();
        let key = tokio_rustls::rustls::pki_types::PrivatePkcs8KeyDer::from(
            cert.signing_key.serialize_der(),
        );
        let config = tokio_rustls::rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![server_cert], key.into())
            .unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let server = tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let _ = acceptor.accept(tcp).await;
                });
            }
        });
        let dir = tempfile::tempdir().unwrap();
        let mut iface = loopback();
        iface.ipv4 = "127.0.0.1".into();
        iface.ipv6.clear();
        let mut cfg = NetworkConfig::new(dir.path().into());
        cfg.allow_loopback_tests = true;
        cfg.fixed_interfaces = Some(vec![iface]);
        let network = Network::new(cfg).unwrap();
        let manager = DownloadManager::new(network.clone());
        let output = dir.path().join("untrusted.bin");
        let job = manager
            .start(DownloadRequest {
                url: format!("https://127.0.0.1:{port}/file.bin"),
                output: output.to_string_lossy().into(),
                streams: 2,
                sha256: None,
                expected_representation: None,
                resumable: false,
            })
            .await
            .unwrap();
        let final_status = wait_terminal(&manager, &job.id).await;
        assert_eq!(final_status.state, "failed");
        let err = final_status.error.unwrap_or_default();
        assert!(err.starts_with("tls:"), "unexpected error: {err}");
        let snap = network.snapshot();
        assert!(!snap[0].quarantined);
        assert_eq!(snap[0].health, "active");
        server.abort();
    }
    #[test]
    fn strong_etag_validation_and_finished_history_cap() {
        assert!(is_strong_etag("\"abc-123\""));
        assert!(!is_strong_etag("W/\"weak\""));
        assert!(!is_strong_etag("\"bad etag space\""));

        let now = Instant::now();
        let mut jobs = BTreeMap::new();
        for i in 0..(MAX_FINISHED_HISTORY + 5) {
            let id = format!("job-{i:03}");
            let job = Arc::new(Job {
                status: Mutex::new(JobStatus {
                    id: id.clone(),
                    url_host: "example.test".into(),
                    output: "/tmp/out".into(),
                    state: "completed".into(),
                    total_bytes: 0,
                    completed_bytes: 0,
                    network_bytes: 0,
                    retry_bytes: 0,
                    speed_mbps: 0.0,
                    per_interface: BTreeMap::new(),
                    error: None,
                    sha256: None,
                    transfer_mode: "single".into(),
                    hedged_chunks: 0,
                    resumed_bytes: 0,
                }),
                started: now + Duration::from_secs(i as u64),
                ended: Mutex::new(Some(now)),
                cancel: CancellationToken::new(),
                pause: Mutex::new(CancellationToken::new()),
                pause_notify: Arc::new(Notify::new()),
                clients: tokio::sync::Mutex::new(BTreeMap::new()),
                publication: Mutex::new(Publication::Finished),
                request: DownloadRequest {
                    url: "https://example.test/out".into(),
                    output: "/tmp/out".into(),
                    streams: 1,
                    sha256: None,
                    expected_representation: None,
                    resumable: false,
                },
                url: Url::parse("https://example.test/out").unwrap(),
                part_path: PathBuf::from("/tmp/.out.part"),
                output_path: PathBuf::from("/tmp/out"),
                completed_ranges: Mutex::new(BTreeSet::new()),
                resume_meta: Mutex::new(None),
            });
            jobs.insert(id, job);
        }
        prune_finished_jobs(&mut jobs, MAX_FINISHED_HISTORY);
        assert_eq!(jobs.len(), MAX_FINISHED_HISTORY);
        assert!(!jobs.contains_key("job-000"));
        assert!(jobs.contains_key(&format!("job-{:03}", MAX_FINISHED_HISTORY + 4)));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn tail_chunk_stealing_hedges_slow_chunk_and_cancels_loser() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        let dir = tempfile::tempdir().unwrap();
        let network = controlled_network(dir.path());
        let manager = DownloadManager::new(network);
        *manager.tail_hedge_delay.lock().unwrap() = Duration::from_millis(120);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/tail-hedge", listener.local_addr().unwrap());
        let payload = Arc::new(vec![0x42; 512 * 1024]);
        let expected = format!("{:x}", Sha256::digest(&*payload));
        let data_reqs = Arc::new(AtomicUsize::new(0));
        let loser_aborted = Arc::new(AtomicBool::new(false));
        let data_reqs_srv = data_reqs.clone();
        let loser_aborted_srv = loser_aborted.clone();
        let served = payload.clone();
        let server = tokio::spawn(async move {
            loop {
                let (mut socket, _) = listener.accept().await.unwrap();
                let data = served.clone();
                let reqs = data_reqs_srv.clone();
                let aborted = loser_aborted_srv.clone();
                tokio::spawn(async move {
                    let mut req = Vec::new();
                    while !req.windows(4).any(|v| v == b"\r\n\r\n") {
                        let mut b = [0u8; 512];
                        let Ok(n) = socket.read(&mut b).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        req.extend_from_slice(&b[..n]);
                    }
                    let text = String::from_utf8_lossy(&req).to_ascii_lowercase();
                    let range = text
                        .lines()
                        .find_map(|l| l.strip_prefix("range: bytes="))
                        .unwrap();
                    let (s, e) = range.trim().split_once('-').unwrap();
                    let (s, e): (usize, usize) = (s.parse().unwrap(), e.parse().unwrap());
                    let hdr = format!(
                        "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {s}-{e}/{}\r\nContent-Length: {}\r\nETag: \"tail-etag\"\r\nConnection: close\r\n\r\n",
                        data.len(),
                        e - s + 1
                    );
                    if socket.write_all(hdr.as_bytes()).await.is_err() {
                        return;
                    }
                    if e == 0 {
                        let _ = socket.write_all(&data[..1]).await;
                        return;
                    }
                    let req_no = reqs.fetch_add(1, Ordering::SeqCst);
                    if req_no == 0 {
                        // First attempt sends a small prefix and stalls; hedge must win and cancel it.
                        if socket.write_all(&data[s..s + 1024]).await.is_err() {
                            return;
                        }
                        let mut b = [0u8; 64];
                        let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
                        loop {
                            let step = tokio::time::timeout_at(deadline, socket.read(&mut b)).await;
                            match step {
                                Ok(Ok(0)) | Ok(Err(_)) => {
                                    aborted.store(true, Ordering::SeqCst);
                                    return;
                                }
                                Err(_) => return,
                                Ok(Ok(_)) => {}
                            }
                        }
                    } else {
                        let _ = socket.write_all(&data[s..=e]).await;
                    }
                });
            }
        });
        let output = dir.path().join("hedged.bin");
        let job = manager
            .start(DownloadRequest {
                url,
                output: output.to_string_lossy().into(),
                streams: 2,
                sha256: Some(expected.clone()),
                expected_representation: None,
                resumable: false,
            })
            .await
            .unwrap();
        let done = wait_terminal(&manager, &job.id).await;
        server.abort();
        assert_eq!(done.state, "completed", "{:?}", done.error);
        assert!(done.hedged_chunks >= 1, "expected hedge win: {done:?}");
        assert!(data_reqs.load(Ordering::SeqCst) >= 2);
        assert!(
            loser_aborted.load(Ordering::SeqCst),
            "slow losing request was not aborted"
        );
        assert_eq!(std::fs::read(&output).unwrap(), *payload);
        assert_eq!(done.sha256.as_deref(), Some(expected.as_str()));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn pause_preserves_partial_and_resume_completes_with_matching_sha256() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        let dir = tempfile::tempdir().unwrap();
        let network = controlled_network(dir.path());
        let manager = DownloadManager::new(network);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/resumable", listener.local_addr().unwrap());
        let payload = Arc::new(vec![0x5b; 2 * 1024 * 1024 + 50_000]); // 3 chunks
        let expected = format!("{:x}", Sha256::digest(&*payload));
        let hold_second = Arc::new(AtomicBool::new(true));
        let release_second = Arc::new(Notify::new());
        let chunk_requests = Arc::new(AtomicUsize::new(0));
        let served = payload.clone();
        let hold_srv = hold_second.clone();
        let rel_srv = release_second.clone();
        let reqs_srv = chunk_requests.clone();
        let server = tokio::spawn(async move {
            loop {
                let (mut socket, _) = listener.accept().await.unwrap();
                let data = served.clone();
                let hold = hold_srv.clone();
                let rel = rel_srv.clone();
                let reqs = reqs_srv.clone();
                tokio::spawn(async move {
                    let mut req = Vec::new();
                    while !req.windows(4).any(|v| v == b"\r\n\r\n") {
                        let mut b = [0u8; 512];
                        let Ok(n) = socket.read(&mut b).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        req.extend_from_slice(&b[..n]);
                    }
                    let text = String::from_utf8_lossy(&req).to_ascii_lowercase();
                    let range = text
                        .lines()
                        .find_map(|l| l.strip_prefix("range: bytes="))
                        .unwrap();
                    let (s, e) = range.trim().split_once('-').unwrap();
                    let (s, e): (usize, usize) = (s.parse().unwrap(), e.parse().unwrap());
                    let hdr = format!(
                        "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {s}-{e}/{}\r\nContent-Length: {}\r\nETag: \"resume-v1\"\r\nConnection: close\r\n\r\n",
                        data.len(),
                        e - s + 1
                    );
                    if socket.write_all(hdr.as_bytes()).await.is_err() {
                        return;
                    }
                    if e == 0 {
                        let _ = socket.write_all(&data[..1]).await;
                        return;
                    }
                    reqs.fetch_add(1, Ordering::SeqCst);
                    if s >= CHUNK_BYTES as usize && hold.load(Ordering::SeqCst) {
                        rel.notified().await;
                    }
                    let _ = socket.write_all(&data[s..=e]).await;
                });
            }
        });
        let output = dir.path().join("resumed.bin");
        let job = manager
            .start(DownloadRequest {
                url,
                output: output.to_string_lossy().into(),
                streams: 2,
                sha256: Some(expected.clone()),
                expected_representation: None,
                resumable: true,
            })
            .await
            .unwrap();
        // Wait until first chunk commits (>= 1 MiB) while later chunk is blocked.
        tokio::time::timeout(Duration::from_secs(5), async {
            while manager.get(&job.id).unwrap().completed_bytes < CHUNK_BYTES {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        assert!(manager.pause(&job.id));
        release_second.notify_waiters();
        hold_second.store(false, Ordering::SeqCst);
        let paused_status = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let st = manager.get(&job.id).unwrap();
                if st.state == "paused" {
                    return st;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        assert!(paused_status.completed_bytes >= CHUNK_BYTES);
        let sidecar = sidecar_path(&output);
        assert!(sidecar.is_file(), "sidecar manifest missing after pause");
        let reqs_before_resume = chunk_requests.load(Ordering::SeqCst);

        let resumed = manager.resume(&job.id).await.unwrap();
        assert!(resumed.resumed_bytes >= CHUNK_BYTES);
        let done = wait_terminal(&manager, &job.id).await;
        server.abort();
        assert_eq!(done.state, "completed", "{:?}", done.error);
        assert_eq!(done.sha256.as_deref(), Some(expected.as_str()));
        assert!(done.resumed_bytes >= CHUNK_BYTES);
        assert!(!sidecar.exists(), "sidecar should be deleted after publish");
        assert_eq!(std::fs::read(&output).unwrap(), *payload);
        // Chunk 0 wasn't re-fetched after resume (only missing chunks <= 2).
        let reqs_after = chunk_requests.load(Ordering::SeqCst) - reqs_before_resume;
        assert!(
            reqs_after <= 2,
            "unexpected chunk refetch count={reqs_after}"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn resume_rejects_mismatched_etag() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let dir = tempfile::tempdir().unwrap();
        let network = controlled_network(dir.path());
        let manager = DownloadManager::new(network);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/etag-change", listener.local_addr().unwrap());
        let payload = Arc::new(vec![0x77; 2 * 1024 * 1024]);
        let changed = Arc::new(AtomicBool::new(false));
        let hold = Arc::new(AtomicBool::new(true));
        let rel = Arc::new(Notify::new());
        let served = payload.clone();
        let changed_srv = changed.clone();
        let hold_srv = hold.clone();
        let rel_srv = rel.clone();
        let server = tokio::spawn(async move {
            loop {
                let (mut socket, _) = listener.accept().await.unwrap();
                let data = served.clone();
                let changed = changed_srv.clone();
                let hold = hold_srv.clone();
                let rel = rel_srv.clone();
                tokio::spawn(async move {
                    let mut req = Vec::new();
                    while !req.windows(4).any(|v| v == b"\r\n\r\n") {
                        let mut b = [0u8; 512];
                        let Ok(n) = socket.read(&mut b).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        req.extend_from_slice(&b[..n]);
                    }
                    let text = String::from_utf8_lossy(&req).to_ascii_lowercase();
                    let range = text
                        .lines()
                        .find_map(|l| l.strip_prefix("range: bytes="))
                        .unwrap();
                    let (s, e) = range.trim().split_once('-').unwrap();
                    let (s, e): (usize, usize) = (s.parse().unwrap(), e.parse().unwrap());
                    let etag = if changed.load(Ordering::SeqCst) {
                        "\"etag-v2\""
                    } else {
                        "\"etag-v1\""
                    };
                    let hdr = format!(
                        "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {s}-{e}/{}\r\nContent-Length: {}\r\nETag: {etag}\r\nConnection: close\r\n\r\n",
                        data.len(),
                        e - s + 1
                    );
                    if socket.write_all(hdr.as_bytes()).await.is_err() {
                        return;
                    }
                    if e == 0 {
                        let _ = socket.write_all(&data[..1]).await;
                        return;
                    }
                    if s >= CHUNK_BYTES as usize && hold.load(Ordering::SeqCst) {
                        rel.notified().await;
                    }
                    let _ = socket.write_all(&data[s..=e]).await;
                });
            }
        });
        let output = dir.path().join("mismatch.bin");
        let job = manager
            .start(DownloadRequest {
                url,
                output: output.to_string_lossy().into(),
                streams: 2,
                sha256: None,
                expected_representation: None,
                resumable: true,
            })
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            while manager.get(&job.id).unwrap().completed_bytes < CHUNK_BYTES {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        assert!(manager.pause(&job.id));
        rel.notify_waiters();
        hold.store(false, Ordering::SeqCst);
        tokio::time::timeout(Duration::from_secs(5), async {
            while manager.get(&job.id).unwrap().state != "paused" {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();

        changed.store(true, Ordering::SeqCst);
        manager.resume(&job.id).await.unwrap();
        let done = wait_terminal(&manager, &job.id).await;
        server.abort();
        assert_eq!(done.state, "failed");
        assert!(
            done.error.as_deref().is_some_and(|e| e.contains("ETag")),
            "{:?}",
            done.error
        );
        assert!(!output.exists());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrency_queue_limits_simultaneous_running_jobs() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let dir = tempfile::tempdir().unwrap();
        let network = controlled_network(dir.path());
        let manager = DownloadManager::with_max_active_jobs(network, 1);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/queued", listener.local_addr().unwrap());
        let gate = Arc::new(Notify::new());
        let released = Arc::new(AtomicBool::new(false));
        let gate_srv = gate.clone();
        let rel_srv = released.clone();
        let server = tokio::spawn(async move {
            loop {
                let (mut socket, _) = listener.accept().await.unwrap();
                let gate = gate_srv.clone();
                let rel = rel_srv.clone();
                tokio::spawn(async move {
                    let mut req = Vec::new();
                    while !req.windows(4).any(|v| v == b"\r\n\r\n") {
                        let mut b = [0u8; 512];
                        let Ok(n) = socket.read(&mut b).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        req.extend_from_slice(&b[..n]);
                    }
                    let text = String::from_utf8_lossy(&req).to_ascii_lowercase();
                    let discovery = text.contains("range: bytes=0-0");
                    let total = 4096usize;
                    let (s, e) = if discovery { (0, 0) } else { (0, total - 1) };
                    let hdr = format!(
                        "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {s}-{e}/{total}\r\nContent-Length: {}\r\nETag: \"queue-etag\"\r\nConnection: close\r\n\r\n",
                        e - s + 1
                    );
                    if socket.write_all(hdr.as_bytes()).await.is_err() {
                        return;
                    }
                    if discovery {
                        let _ = socket.write_all(&[0x33]).await;
                        return;
                    }
                    if !rel.load(Ordering::SeqCst) {
                        gate.notified().await;
                    }
                    let _ = socket.write_all(&vec![0x33u8; total]).await;
                });
            }
        });
        let j1 = manager
            .start(DownloadRequest {
                url: url.clone(),
                output: dir.path().join("q1.bin").to_string_lossy().into(),
                streams: 1,
                sha256: None,
                expected_representation: None,
                resumable: false,
            })
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(3), async {
            while manager.get(&j1.id).unwrap().state != "running" {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        let j2 = manager
            .start(DownloadRequest {
                url,
                output: dir.path().join("q2.bin").to_string_lossy().into(),
                streams: 1,
                sha256: None,
                expected_representation: None,
                resumable: false,
            })
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert_eq!(manager.get(&j1.id).unwrap().state, "running");
        assert_eq!(manager.get(&j2.id).unwrap().state, "queued");

        released.store(true, Ordering::SeqCst);
        gate.notify_waiters();
        let d1 = wait_terminal(&manager, &j1.id).await;
        let d2 = wait_terminal(&manager, &j2.id).await;
        server.abort();
        assert_eq!(d1.state, "completed", "{:?}", d1.error);
        assert_eq!(d2.state, "completed", "{:?}", d2.error);
    }

    #[test]
    fn bulk_policy_exclusions_hard_skip_budgeted_cellular_and_softly_avoid_call_link() {
        use crate::budgets::{BudgetConfig, BudgetLimit, BudgetManager};
        use crate::callshield::{CallShield, CallShieldMode};
        let dir = tempfile::tempdir().unwrap();
        let lo_idx = unsafe { libc::if_nametoindex(c"lo0".as_ptr()) };
        let wifi = crate::model::Interface {
            name: "en0".into(),
            hardware_port: "Wi-Fi".into(),
            index: lo_idx,
            ipv4: "127.0.0.1".into(),
            ipv6: vec![],
            gateway: String::new(),
            dns: vec![],
            network: String::new(),
            epoch: 0,
            cellular: false,
        };
        let cell = crate::model::Interface {
            name: "en7".into(),
            hardware_port: "iPhone USB".into(),
            index: lo_idx,
            ipv4: "127.0.0.1".into(),
            ipv6: vec![],
            gateway: String::new(),
            dns: vec![],
            network: String::new(),
            epoch: 0,
            cellular: true,
        };
        let mut cfg = crate::model::NetworkConfig::new(dir.path().to_path_buf());
        cfg.allow_loopback_tests = true;
        cfg.fixed_interfaces = Some(vec![wifi.clone(), cell.clone()]);
        let net = Network::new(cfg).unwrap();
        net.set_fixture_admitted("en0", true);
        net.set_fixture_admitted("en7", true);

        let budgets = BudgetManager::load(dir.path().into(), None);
        budgets
            .replace_config(BudgetConfig {
                rules: BTreeMap::from([(
                    "cellular".into(),
                    BudgetLimit {
                        daily_limit_bytes: Some(1_000),
                        pause_bulk_pct: 90,
                        hard_pause_bulk: true,
                        ..BudgetLimit::default()
                    },
                )]),
            })
            .unwrap();
        budgets.record_bytes(&cell, "", crate::network::CellularPolicy::Normal, 950);

        let cs = CallShield::new(dir.path().into(), net.clone(), None);
        cs.set_mode(CallShieldMode::Off).unwrap();

        let mgr = DownloadManager::new(net);
        mgr.attach_policies(cs, budgets);

        let mut runtime_excluded = Vec::new();
        let lease = mgr.choose(&mut runtime_excluded, 1, None).unwrap();
        assert_eq!(lease.iface.name, "en0");
    }
}
