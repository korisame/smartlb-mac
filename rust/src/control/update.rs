//! GitHub Releases updater with ETag 304 caching, streaming SHA-256, atomic rollback, and 1-click self-update.
use crate::control::logfile;
use chrono::Local;
use reqwest::StatusCode;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{self, Write},
    os::unix::{
        fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
        process::CommandExt,
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

pub const REPO_SLUG: &str = "korisame/smartlb-mac";
pub const LATEST_RELEASE_API: &str =
    "https://api.github.com/repos/korisame/smartlb-mac/releases/latest";
pub const RELEASES_PAGE_URL: &str = "https://github.com/korisame/smartlb-mac/releases/latest";
pub const KOFI_URL: &str = "https://ko-fi.com/shaungori";
const HEALTHZ_URL: &str = "http://127.0.0.1:8473/healthz";
const PROGRESS_STALE_SECS: u64 = 300;
const UPDATE_LOG_MAX_BYTES: u64 = 2 << 20;

/// Check GitHub Releases at most once every 24 hours in the background.
pub const UPDATE_CHECK_INTERVAL_SECS: u64 = 86_400;

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct ReleaseAsset {
    pub name: String,
    pub browser_download_url: String,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct ReleaseInfo {
    pub tag_name: String,
    pub html_url: String,
    #[serde(default)]
    pub draft: bool,
    #[serde(default)]
    pub prerelease: bool,
    #[serde(default)]
    pub assets: Vec<ReleaseAsset>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FetchOutcome {
    Updated(ReleaseInfo, Option<String>),
    NotModified,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct UpdateCheckState {
    pub last_checked_at: u64,
    pub latest_tag: Option<String>,
    pub html_url: Option<String>,
    /// HTTP ETag of the last 200 response from `/releases/latest` for conditional 304 polling.
    pub etag: Option<String>,
    /// Ensures at most one macOS notification banner per release tag.
    pub notified_tag: Option<String>,
    /// Popover banner dismissal; menu bar indicator continues showing the dot.
    pub dismissed_tag: Option<String>,
    #[serde(default = "default_true")]
    pub auto_check_enabled: bool,
}

impl Default for UpdateCheckState {
    fn default() -> Self {
        Self {
            last_checked_at: 0,
            latest_tag: None,
            html_url: None,
            etag: None,
            notified_tag: None,
            dismissed_tag: None,
            auto_check_enabled: true,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum UpdateStage {
    #[default]
    Idle,
    Checking,
    Downloading,
    Verifying,
    Installing,
    VerifyingHealth,
    Done,
    Failed,
}

impl UpdateStage {
    pub fn is_active(self) -> bool {
        matches!(
            self,
            Self::Checking
                | Self::Downloading
                | Self::Verifying
                | Self::Installing
                | Self::VerifyingHealth
        )
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct UpdateProgress {
    pub stage: UpdateStage,
    pub target_tag: Option<String>,
    pub detail: Option<String>,
    pub updated_at: u64,
    pub pid: u32,
}

pub fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub fn state_path(state_dir: &Path) -> PathBuf {
    state_dir.join("update_check.json")
}

pub fn progress_path(state_dir: &Path) -> PathBuf {
    state_dir.join("update_progress.json")
}

pub fn update_log_path() -> PathBuf {
    logfile::dir().join("smartlb-update.log")
}

pub fn append_update_log(msg: &str) {
    let dir = logfile::dir();
    if !dir.exists() && fs::create_dir_all(&dir).is_ok() {
        let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
    }
    if let Ok(mut writer) = logfile::Writer::open(update_log_path(), UPDATE_LOG_MAX_BYTES) {
        let line = format!("[{}] {}\n", Local::now().to_rfc3339(), msg.trim_end());
        let _ = writer.write_all(line.as_bytes());
        let _ = writer.flush();
    }
}

fn read_json_or_default<T: Default + DeserializeOwned>(path: &Path) -> T {
    let Ok(bytes) = fs::read(path) else {
        return T::default();
    };
    serde_json::from_slice(&bytes).unwrap_or_default()
}

fn write_json_atomic<T: Serialize>(path: &Path, val: &T) -> io::Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::other("missing parent directory"))?;
    fs::create_dir_all(parent)?;
    let tmp = parent.join(format!(
        ".{}.{}.{}.tmp",
        path.file_name().and_then(|s| s.to_str()).unwrap_or("json"),
        std::process::id(),
        uuid::Uuid::new_v4().simple()
    ));
    let json = serde_json::to_vec_pretty(val).map_err(io::Error::other)?;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)?;
    let result = (|| -> io::Result<()> {
        file.write_all(&json)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, path)?;
        if let Ok(dir) = fs::File::open(parent) {
            let _ = dir.sync_all();
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

pub fn load_state(state_dir: &Path) -> UpdateCheckState {
    read_json_or_default(&state_path(state_dir))
}

pub fn save_state(state_dir: &Path, st: &UpdateCheckState) -> io::Result<()> {
    write_json_atomic(&state_path(state_dir), st)
}

fn pid_is_dead(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    // SAFETY: kill with signal 0 queries process existence without sending a signal.
    let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
    rc != 0 && io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
}

pub fn load_progress_at(state_dir: &Path, now: u64) -> UpdateProgress {
    let prog: UpdateProgress = read_json_or_default(&progress_path(state_dir));
    if prog.stage.is_active()
        && (now.saturating_sub(prog.updated_at) > PROGRESS_STALE_SECS || pid_is_dead(prog.pid))
    {
        return UpdateProgress::default();
    }
    prog
}

pub fn load_progress(state_dir: &Path) -> UpdateProgress {
    load_progress_at(state_dir, now_secs())
}

pub fn save_progress(state_dir: &Path, prog: &UpdateProgress) -> io::Result<()> {
    write_json_atomic(&progress_path(state_dir), prog)
}

fn set_progress(
    state_dir: &Path,
    stage: UpdateStage,
    target_tag: Option<&str>,
    detail: Option<&str>,
) {
    let _ = save_progress(
        state_dir,
        &UpdateProgress {
            stage,
            target_tag: target_tag.map(str::to_string),
            detail: detail.map(str::to_string),
            updated_at: now_secs(),
            pid: std::process::id(),
        },
    );
}

pub fn should_check_now(st: &UpdateCheckState, now: u64) -> bool {
    st.auto_check_enabled
        && (st.last_checked_at == 0
            || now.saturating_sub(st.last_checked_at) >= UPDATE_CHECK_INTERVAL_SECS)
}

fn is_valid_release_tag(raw: &str) -> bool {
    let s = raw.trim();
    if s.is_empty() || s.len() > 64 {
        return false;
    }
    let body = s.strip_prefix(['v', 'V']).unwrap_or(s);
    let (core, pre) = match body.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (body, None),
    };
    let mut parts = core.split('.');
    let major = parts
        .next()
        .is_some_and(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()));
    let minor = parts
        .next()
        .is_some_and(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()));
    let patch = parts
        .next()
        .is_none_or(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()));
    if !major || !minor || !patch || parts.next().is_some() {
        return false;
    }
    if let Some(p) = pre
        && (p.is_empty()
            || !p
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')))
    {
        return false;
    }
    true
}

fn parse_semver(raw: &str) -> Option<(u64, u64, u64)> {
    if !is_valid_release_tag(raw) {
        return None;
    }
    let cleaned = raw
        .trim()
        .trim_start_matches(['v', 'V'])
        .split('-')
        .next()?;
    let mut parts = cleaned.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    let patch = parts.next().unwrap_or("0").parse().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

pub fn is_newer_version(current: &str, latest: &str) -> bool {
    match (parse_semver(current), parse_semver(latest)) {
        (Some(c), Some(l)) => l > c,
        _ => false,
    }
}

fn is_allowed_release_page_url(raw: &str) -> bool {
    raw.starts_with("https://github.com/korisame/smartlb-mac/")
}

fn is_allowed_github_download_url(raw: &str) -> bool {
    let Ok(url) = url::Url::parse(raw) else {
        return false;
    };
    if url.scheme() != "https" || !url.username().is_empty() || url.password().is_some() {
        return false;
    }
    matches!(
        url.host_str().map(|h| h.to_ascii_lowercase()).as_deref(),
        Some(
            "github.com"
                | "api.github.com"
                | "objects.githubusercontent.com"
                | "release-assets.githubusercontent.com"
        )
    )
}

fn is_safe_asset_filename(name: &str) -> bool {
    if name.is_empty() || name.len() > 160 || name.contains('/') || name.contains('\\') {
        return false;
    }
    let mut comps = Path::new(name).components();
    matches!(comps.next(), Some(std::path::Component::Normal(_))) && comps.next().is_none()
}

/// Returns `Some((tag, html_url))` when the persisted check state knows about a release
/// strictly newer than `current_version`. Automatically clears once upgraded.
pub fn cached_available_update_for(
    st: &UpdateCheckState,
    current_version: &str,
    include_dismissed: bool,
) -> Option<(String, String)> {
    let tag = st.latest_tag.as_deref()?;
    if !is_newer_version(current_version, tag) {
        return None;
    }
    if !include_dismissed && st.dismissed_tag.as_deref() == Some(tag) {
        return None;
    }
    let url = st
        .html_url
        .clone()
        .filter(|u| is_allowed_release_page_url(u))
        .unwrap_or_else(|| RELEASES_PAGE_URL.to_string());
    Some((tag.to_string(), url))
}

pub fn cached_available_update(
    state_dir: &Path,
    include_dismissed: bool,
) -> Option<(String, String)> {
    let st = load_state(state_dir);
    cached_available_update_for(&st, env!("CARGO_PKG_VERSION"), include_dismissed)
}

pub fn record_check_outcome(
    state_dir: &Path,
    rel: Option<(&ReleaseInfo, Option<String>)>,
    now: u64,
) -> io::Result<UpdateCheckState> {
    let mut st = load_state(state_dir);
    st.last_checked_at = now;
    if let Some((info, etag)) = rel
        && !info.draft
        && !info.prerelease
    {
        st.latest_tag = Some(info.tag_name.clone());
        st.html_url = Some(info.html_url.clone());
        if let Some(tag) = etag {
            st.etag = Some(tag);
        }
    }
    save_state(state_dir, &st)?;
    Ok(st)
}

pub fn record_check_result(
    state_dir: &Path,
    rel: &ReleaseInfo,
    now: u64,
) -> io::Result<UpdateCheckState> {
    record_check_outcome(state_dir, Some((rel, None)), now)
}

pub fn mark_notified(state_dir: &Path, tag: &str) {
    let mut st = load_state(state_dir);
    st.notified_tag = Some(tag.to_string());
    let _ = save_state(state_dir, &st);
}

pub fn dismiss_tag(state_dir: &Path, tag: &str) {
    let mut st = load_state(state_dir);
    st.dismissed_tag = Some(tag.to_string());
    let _ = save_state(state_dir, &st);
}

pub fn clear_dismissed(state_dir: &Path) {
    let mut st = load_state(state_dir);
    if st.dismissed_tag.take().is_some() {
        let _ = save_state(state_dir, &st);
    }
}

pub fn set_auto_check_enabled(state_dir: &Path, enabled: bool) -> UpdateCheckState {
    let mut st = load_state(state_dir);
    st.auto_check_enabled = enabled;
    let _ = save_state(state_dir, &st);
    st
}

pub fn find_expected_sha256(checksums: &str, asset_name: &str) -> Option<String> {
    for line in checksums.lines() {
        let mut parts = line.split_whitespace();
        let Some(hash) = parts.next() else { continue };
        let Some(file) = parts.next() else { continue };
        let trimmed_file = file
            .trim_start_matches('*')
            .rsplit('/')
            .next()
            .unwrap_or(file);
        if trimmed_file == asset_name
            && hash.len() == 64
            && hash.chars().all(|c| c.is_ascii_hexdigit())
        {
            return Some(hash.to_ascii_lowercase());
        }
    }
    None
}

pub fn select_macos_asset(rel: &ReleaseInfo) -> Option<&ReleaseAsset> {
    rel.assets
        .iter()
        .find(|a| is_safe_asset_filename(&a.name) && a.name.ends_with("-macos-universal.tar.gz"))
        .or_else(|| {
            rel.assets.iter().find(|a| {
                is_safe_asset_filename(&a.name) && a.name.ends_with("-macos-arm64.tar.gz")
            })
        })
}

fn webpki_client(timeout: Duration) -> io::Result<reqwest::Client> {
    let policy = reqwest::redirect::Policy::custom(|attempt| {
        if attempt.previous().len() >= 8 {
            return attempt.error("too many redirects");
        }
        if !is_allowed_github_download_url(attempt.url().as_str()) {
            return attempt.error("redirect target not on allowed HTTPS GitHub host");
        }
        attempt.follow()
    });
    reqwest::Client::builder()
        .no_proxy()
        .https_only(true)
        .redirect(policy)
        .tls_built_in_webpki_certs(true)
        .min_tls_version(reqwest::tls::Version::TLS_1_2)
        .timeout(timeout)
        .build()
        .map_err(io::Error::other)
}

fn plain_local_client(timeout: Duration) -> io::Result<reqwest::Client> {
    reqwest::Client::builder()
        .no_proxy()
        .tls_built_in_root_certs(false)
        .timeout(timeout)
        .build()
        .map_err(io::Error::other)
}

pub async fn fetch_latest_release_conditional(
    url: &str,
    etag: Option<&str>,
) -> Result<FetchOutcome, String> {
    let client = webpki_client(Duration::from_secs(10)).map_err(|e| e.to_string())?;
    fetch_latest_release_conditional_with_client(&client, url, etag).await
}

async fn fetch_latest_release_conditional_with_client(
    client: &reqwest::Client,
    url: &str,
    etag: Option<&str>,
) -> Result<FetchOutcome, String> {
    let mut req = client
        .get(url)
        .header(reqwest::header::ACCEPT, "application/vnd.github+json")
        .header(
            reqwest::header::USER_AGENT,
            format!("smartlb/{}", env!("CARGO_PKG_VERSION")),
        );
    if let Some(tag) = etag.map(str::trim).filter(|s| !s.is_empty()) {
        req = req.header(reqwest::header::IF_NONE_MATCH, tag);
    }
    let response = req
        .send()
        .await
        .map_err(|e| format!("GitHub release check failed: {e}"))?;
    if response.status() == StatusCode::NOT_MODIFIED {
        return Ok(FetchOutcome::NotModified);
    }
    if !response.status().is_success() {
        return Err(format!("GitHub API returned HTTP {}", response.status()));
    }
    let next_etag = response
        .headers()
        .get(reqwest::header::ETAG)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let rel: ReleaseInfo = response
        .json()
        .await
        .map_err(|e| format!("invalid GitHub release JSON: {e}"))?;
    if rel.draft || rel.prerelease {
        return Err("latest GitHub release is draft or prerelease".into());
    }
    Ok(FetchOutcome::Updated(rel, next_etag))
}

pub async fn fetch_latest_release_from(url: &str) -> Result<ReleaseInfo, String> {
    match fetch_latest_release_conditional(url, None).await? {
        FetchOutcome::Updated(rel, _) => Ok(rel),
        FetchOutcome::NotModified => Err("unexpected 304 Not Modified without ETag".into()),
    }
}

pub async fn fetch_latest_release() -> Result<ReleaseInfo, String> {
    fetch_latest_release_from(LATEST_RELEASE_API).await
}

pub fn send_notification(title: &str, body: &str) {
    let script =
        "on run argv\ndisplay notification (item 2 of argv) with title (item 1 of argv)\nend run";
    let _ = Command::new("/usr/bin/osascript")
        .args(["-e", script, "--", title, body])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

/// Checks GitHub Releases (respecting 24h interval and ETag 304 caching when `!manual`)
/// and returns updated cache state.
pub async fn check_updates_once(
    state_dir: &Path,
    manual: bool,
) -> Result<UpdateCheckState, String> {
    let current = load_state(state_dir);
    let now = now_secs();
    if !manual && !should_check_now(&current, now) {
        return Ok(current);
    }
    let cond_etag = if !manual {
        current.etag.as_deref()
    } else {
        None
    };
    let outcome = match fetch_latest_release_conditional(LATEST_RELEASE_API, cond_etag).await {
        Ok(o) => o,
        Err(err) => {
            append_update_log(&format!("release check failed (manual={manual}): {err}"));
            if manual {
                send_notification("SmartLB", "Update check failed (offline?)");
            }
            return Err(err);
        }
    };
    let updated = match outcome {
        FetchOutcome::NotModified => {
            record_check_outcome(state_dir, None, now).map_err(|e| e.to_string())?
        }
        FetchOutcome::Updated(rel, next_etag) => {
            record_check_outcome(state_dir, Some((&rel, next_etag)), now)
                .map_err(|e| e.to_string())?
        }
    };
    let current_ver = env!("CARGO_PKG_VERSION");
    if let Some(tag) = updated
        .latest_tag
        .as_deref()
        .filter(|tag| is_newer_version(current_ver, tag))
    {
        if updated.notified_tag.as_deref() != Some(tag) {
            mark_notified(state_dir, tag);
            append_update_log(&format!(
                "detected new release {tag} (installed v{current_ver})"
            ));
            send_notification(
                "SmartLB",
                &format!(
                    "Version {tag} is available (installed v{current_ver}). Open SmartLB to install in one click."
                ),
            );
        } else if manual {
            send_notification(
                "SmartLB",
                &format!("Version {tag} is available for install."),
            );
        }
    } else if manual {
        send_notification("SmartLB", &format!("You are up to date (v{current_ver})."));
    }
    Ok(load_state(state_dir))
}

fn is_homebrew_path(path: &Path) -> bool {
    let canonical = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let s = canonical.to_string_lossy();
    s.contains("/Cellar/smartlb/")
        || s.starts_with("/opt/homebrew/")
        || s.starts_with("/usr/local/Cellar/smartlb/")
}

/// Resolves `(brew_bin, smartlbctl_brew_bin)` when SmartLB is managed by Homebrew.
pub fn detect_installed_homebrew_smartlb() -> Option<(PathBuf, PathBuf)> {
    let mut candidates = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        candidates.push(exe);
    }
    candidates.push(PathBuf::from("/opt/homebrew/bin/smartlbctl"));
    candidates.push(PathBuf::from("/usr/local/bin/smartlbctl"));
    for candidate in candidates {
        if candidate.is_file() && is_homebrew_path(&candidate) {
            let brew = [
                candidate.parent().map(|p| p.join("brew")),
                Some(PathBuf::from("/opt/homebrew/bin/brew")),
                Some(PathBuf::from("/usr/local/bin/brew")),
            ]
            .into_iter()
            .flatten()
            .find(|p| p.is_file())
            .unwrap_or_else(|| PathBuf::from("brew"));
            return Some((brew, candidate));
        }
    }
    None
}

/// Launches `smartlbctl update --notify` in its own detached session (`setsid`) so
/// restarting the daemon and menu bar app during upgrade never cancels the updater.
pub fn spawn_detached_self_update(ctl_path: &Path) -> Result<(), String> {
    let exe = detect_installed_homebrew_smartlb()
        .map(|(_, brew_ctl)| brew_ctl)
        .filter(|p| p.is_file())
        .unwrap_or_else(|| ctl_path.to_path_buf());
    if !exe.is_file() {
        return Err(format!("cannot locate smartlbctl at {}", exe.display()));
    }
    let mut cmd = Command::new(&exe);
    cmd.args(["update", "--notify"])
        .env(
            "PATH",
            "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin",
        )
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    // SAFETY: pre_exec executes setsid() after fork and before exec to detach session.
    unsafe {
        cmd.pre_exec(|| {
            libc::setsid();
            Ok(())
        });
    }
    cmd.spawn()
        .map_err(|e| format!("failed to launch updater {}: {e}", exe.display()))?;
    Ok(())
}

pub fn sha256_bytes(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

fn sha256_hex_digest(digest: &[u8]) -> String {
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

/// Streams a remote archive directly to disk while computing SHA-256 incrementally
/// in constant memory (< 64 KiB heap usage regardless of archive size).
pub async fn download_verified_streaming(
    client: &reqwest::Client,
    url: &str,
    dst: &Path,
    expected_sha256: &str,
) -> Result<String, String> {
    let mut resp = client
        .get(url)
        .header(
            reqwest::header::USER_AGENT,
            format!("smartlb/{}", env!("CARGO_PKG_VERSION")),
        )
        .send()
        .await
        .map_err(|e| format!("archive download failed: {e}"))?
        .error_for_status()
        .map_err(|e| format!("archive HTTP error: {e}"))?;

    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(dst)
        .map_err(|e| format!("cannot create staging archive: {e}"))?;
    let mut hasher = Sha256::new();

    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| format!("archive stream failed: {e}"))?
    {
        file.write_all(&chunk)
            .map_err(|e| format!("archive write failed: {e}"))?;
        hasher.update(&chunk);
    }
    file.sync_all()
        .map_err(|e| format!("archive sync failed: {e}"))?;

    let actual_hash = sha256_hex_digest(&hasher.finalize());
    if !actual_hash.eq_ignore_ascii_case(expected_sha256.trim()) {
        let _ = fs::remove_file(dst);
        return Err(format!(
            "SHA-256 mismatch: expected {}, got {actual_hash}",
            expected_sha256.trim()
        ));
    }
    Ok(actual_hash)
}

fn copy_file_0755(src: &Path, dst: &Path) -> io::Result<()> {
    let mut input = fs::OpenOptions::new().read(true).open(src)?;
    let parent = dst
        .parent()
        .ok_or_else(|| io::Error::other("destination has no parent"))?;
    fs::create_dir_all(parent)?;
    let tmp = parent.join(format!(".smartlb-upd-{}", uuid::Uuid::new_v4().simple()));
    let mut output = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)?;
    let res = (|| -> io::Result<()> {
        io::copy(&mut input, &mut output)?;
        output.set_permissions(fs::Permissions::from_mode(0o755))?;
        output.sync_all()?;
        drop(output);
        fs::rename(&tmp, dst)?;
        Ok(())
    })();
    if res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    res
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> io::Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let ty = entry.file_type()?;
        let from = entry.path();
        let to = dst.join(entry.file_name());
        if ty.is_dir() {
            copy_dir_recursive(&from, &to)?;
        } else if ty.is_file() {
            let mode = fs::metadata(&from)
                .map(|m| m.permissions().mode() & 0o777)
                .unwrap_or(0o644);
            let mut input = fs::OpenOptions::new().read(true).open(&from)?;
            let mut output = fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(mode)
                .open(&to)?;
            io::copy(&mut input, &mut output)?;
            output.set_permissions(fs::Permissions::from_mode(mode | 0o200))?;
            output.sync_all()?;
        }
    }
    Ok(())
}

fn validate_tar_listing(listing: &str) -> Result<(), String> {
    for line in listing.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let kind = trimmed.chars().next().unwrap_or('?');
        if matches!(kind, 'l' | 'h' | 'b' | 'c' | 'p' | 's') {
            return Err(format!(
                "archive contains disallowed link/special entry: {trimmed}"
            ));
        }
        // `tar -tzvf` format: perms links owner group size month day time path
        let mut fields = trimmed.split_whitespace();
        let path_part = fields.nth(8).unwrap_or("");
        if path_part.is_empty() {
            continue;
        }
        let path_field = trimmed
            .find(path_part)
            .map(|idx| &trimmed[idx..])
            .unwrap_or(path_part);
        validate_tar_path(path_field)?;
    }
    Ok(())
}

fn validate_tar_path(path_field: &str) -> Result<(), String> {
    if path_field.starts_with('/') {
        return Err(format!(
            "archive contains absolute path entry: {path_field}"
        ));
    }
    if Path::new(path_field)
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(format!(
            "archive contains parent traversal entry: {path_field}"
        ));
    }
    Ok(())
}

fn validate_tar_plain_paths(paths: &str) -> Result<(), String> {
    for line in paths.lines() {
        if !line.is_empty() {
            validate_tar_path(line)?;
        }
    }
    Ok(())
}

fn verify_not_symlink(path: &Path) -> Result<(), String> {
    let meta = fs::symlink_metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!(
            "refusing symlink in extracted bundle: {}",
            path.display()
        ));
    }
    Ok(())
}

fn find_extracted_root(staging: &Path) -> Result<PathBuf, String> {
    if staging.join("bin/smartlbctl").is_file() {
        verify_not_symlink(staging)?;
        return Ok(staging.to_path_buf());
    }
    if let Ok(entries) = fs::read_dir(staging) {
        for entry in entries.flatten() {
            let p = entry.path();
            if entry.file_type().is_ok_and(|t| t.is_dir()) && p.join("bin/smartlbctl").is_file() {
                verify_not_symlink(&p)?;
                return Ok(p);
            }
        }
    }
    Err("extracted release archive does not contain bin/smartlbctl".into())
}

/// Verifies every critical binary and the native menu bar app exist in the extracted archive
/// before touching any running system service or live directory.
pub fn validate_extracted_bundle(root: &Path) -> Result<(), String> {
    verify_not_symlink(root)?;
    for top in ["bin", "menubar", "SmartLB.app"] {
        let p = root.join(top);
        if p.exists() {
            verify_not_symlink(&p)?;
        }
    }
    let required = [
        "bin/smartlbd",
        "bin/smartlbctl",
        "bin/smartlb-guard",
        "bin/smartlb-maintenance",
        "SmartLB.app/Contents/MacOS/SmartLB",
    ];
    for rel in required {
        let full = root.join(rel);
        verify_not_symlink(&full)?;
        if !full.is_file() {
            return Err(format!("extracted bundle missing required artifact: {rel}"));
        }
    }
    Ok(())
}

fn resolve_install_base() -> PathBuf {
    if let Some(dir) = std::env::var_os("SMARTLB_BASE_DIR") {
        let p = PathBuf::from(dir);
        if p.join("bin").is_dir() {
            return p;
        }
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(root) = exe
            .ancestors()
            .skip(1)
            .find(|p| p.join("bin/smartlb-maintenance").is_file())
    {
        return root.to_path_buf();
    }
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_default();
    home.join(".local/share/smartlb")
}

fn refresh_local_bin_symlinks(target_base: &Path) {
    let Some(home) = std::env::var_os("HOME").map(PathBuf::from) else {
        return;
    };
    let local_bin = home.join(".local/bin");
    if !local_bin.is_dir() {
        return;
    }
    for cli in ["smartlbctl", "smartlb-dl", "smartlb-maintenance"] {
        let link = local_bin.join(cli);
        let new_target = target_base.join("bin").join(cli);
        if !new_target.is_file() {
            continue;
        }
        if let Ok(meta) = fs::symlink_metadata(&link)
            && meta.file_type().is_symlink()
            && let Ok(dest) = fs::read_link(&link)
            && dest.starts_with(target_base)
        {
            let _ = fs::remove_file(&link);
            let _ = std::os::unix::fs::symlink(&new_target, &link);
        }
    }
}

pub async fn verify_health_at(url: &str, timeout: Duration) -> Result<(), String> {
    let client = plain_local_client(Duration::from_secs(2)).map_err(|e| e.to_string())?;
    let deadline = Instant::now() + timeout;
    loop {
        let last_err = match client.get(url).send().await {
            Ok(resp) if resp.status().is_success() => {
                match resp.json::<serde_json::Value>().await {
                    Ok(v) if v.get("ok").and_then(|x| x.as_bool()) == Some(true) => return Ok(()),
                    Ok(v) => format!("healthz returned non-ok JSON: {v}"),
                    Err(e) => format!("healthz JSON error: {e}"),
                }
            }
            Ok(resp) => format!("healthz HTTP {}", resp.status()),
            Err(e) => e.to_string(),
        };
        if Instant::now() >= deadline {
            return Err(format!("daemon health verification timed out: {last_err}"));
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

fn run_logged_command(cmd: &mut Command, label: &str) -> Result<(), String> {
    let out = cmd
        .output()
        .map_err(|e| format!("{label} failed to spawn: {e}"))?;
    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
    if !stdout.is_empty() {
        append_update_log(&format!("{label} stdout: {stdout}"));
    }
    if !stderr.is_empty() {
        append_update_log(&format!("{label} stderr: {stderr}"));
    }
    if !out.status.success() {
        let code = out
            .status
            .code()
            .map(|c| c.to_string())
            .unwrap_or_else(|| "signal".into());
        let detail = if stderr.is_empty() { stdout } else { stderr };
        return Err(format!("{label} exited with {code}: {detail}"));
    }
    Ok(())
}

pub async fn run_update(check_only: bool, notify: bool) -> Result<(), String> {
    let state_dir = super::proxyctl::default_dir();
    if !check_only {
        append_update_log(&format!(
            "starting update (current v{}, notify={notify})",
            env!("CARGO_PKG_VERSION")
        ));
    }
    let res = run_update_inner(&state_dir, check_only).await;
    if !check_only {
        match &res {
            Ok(Some(tag)) => {
                clear_dismissed(&state_dir);
                set_progress(&state_dir, UpdateStage::Done, Some(tag), None);
                append_update_log(&format!("update succeeded: {tag}"));
            }
            Ok(None) => {
                set_progress(&state_dir, UpdateStage::Idle, None, None);
            }
            Err(err) => {
                set_progress(&state_dir, UpdateStage::Failed, None, Some(err));
                append_update_log(&format!("update failed: {err}"));
            }
        }
    }
    if notify {
        match &res {
            Ok(Some(tag)) => {
                send_notification("SmartLB", &format!("Updated to {tag} and restarted."))
            }
            Ok(None) => send_notification(
                "SmartLB",
                &format!("Already up to date (v{}).", env!("CARGO_PKG_VERSION")),
            ),
            Err(err) => {
                eprintln!("smartlb update error: {err}");
                send_notification(
                    "SmartLB",
                    "Update failed. Run 'smartlbctl update' or check ~/Library/Logs/smartlb/smartlb-update.log.",
                );
            }
        }
    }
    res.map(|_| ())
}

async fn run_update_inner(state_dir: &Path, check_only: bool) -> Result<Option<String>, String> {
    let current = env!("CARGO_PKG_VERSION");
    println!("Current version: v{current}");
    if check_only {
        let cached = load_state(state_dir);
        let cond_etag = cached.latest_tag.as_ref().and(cached.etag.as_deref());
        let (tag_name, html_url, not_modified) =
            match fetch_latest_release_conditional(LATEST_RELEASE_API, cond_etag).await? {
                FetchOutcome::NotModified => {
                    let _ = record_check_outcome(state_dir, None, now_secs());
                    let tag = cached.latest_tag.unwrap_or_else(|| format!("v{current}"));
                    let url = cached
                        .html_url
                        .unwrap_or_else(|| RELEASES_PAGE_URL.to_string());
                    (tag, url, true)
                }
                FetchOutcome::Updated(rel, etag) => {
                    let _ = record_check_outcome(state_dir, Some((&rel, etag)), now_secs());
                    (rel.tag_name, rel.html_url, false)
                }
            };
        if not_modified {
            println!("Latest release:  {tag_name} ({html_url}) [304 Not Modified]");
        } else {
            println!("Latest release:  {tag_name} ({html_url})");
        }
        if !is_newer_version(current, &tag_name) {
            println!("Already up to date.");
        } else {
            println!("Update available! Run `smartlbctl update` to install {tag_name}.");
        }
        return Ok(None);
    }

    set_progress(state_dir, UpdateStage::Checking, None, None);
    let (rel, etag) = match fetch_latest_release_conditional(LATEST_RELEASE_API, None).await? {
        FetchOutcome::Updated(rel, etag) => (rel, etag),
        FetchOutcome::NotModified => return Err("unexpected 304 Not Modified without ETag".into()),
    };
    let _ = record_check_outcome(state_dir, Some((&rel, etag)), now_secs());
    println!("Latest release:  {} ({})", rel.tag_name, rel.html_url);

    if !is_newer_version(current, &rel.tag_name) {
        println!("Already up to date.");
        return Ok(None);
    }

    if let Some((brew_bin, _)) = detect_installed_homebrew_smartlb() {
        let target_tag = rel.tag_name.as_str();
        set_progress(state_dir, UpdateStage::Installing, Some(target_tag), None);
        println!("Homebrew installation detected; upgrading via brew...");
        if let Err(warn_msg) = run_logged_command(
            Command::new(&brew_bin).args(["update", "--quiet"]),
            "brew update",
        ) {
            append_update_log(&format!("non-fatal brew update warning: {warn_msg}"));
        }
        run_logged_command(
            Command::new(&brew_bin).args(["upgrade", "korisame/tap/smartlb"]),
            "brew upgrade",
        )?;
        for maint in [
            PathBuf::from("/opt/homebrew/opt/smartlb/libexec/bin/smartlb-maintenance"),
            PathBuf::from("/usr/local/opt/smartlb/libexec/bin/smartlb-maintenance"),
        ] {
            if maint.is_file() {
                let brew_base = maint
                    .parent()
                    .and_then(|p| p.parent())
                    .unwrap_or_else(|| Path::new("/opt/homebrew/opt/smartlb/libexec"));
                run_logged_command(
                    Command::new(&maint)
                        .arg("install")
                        .env("SMARTLB_BASE_DIR", brew_base),
                    "smartlb-maintenance install (brew)",
                )?;
                break;
            }
        }
        set_progress(
            state_dir,
            UpdateStage::VerifyingHealth,
            Some(target_tag),
            None,
        );
        verify_health_at(HEALTHZ_URL, Duration::from_secs(8)).await?;
        return Ok(Some(rel.tag_name));
    }

    let archive = select_macos_asset(&rel)
        .ok_or_else(|| format!("release {} has no macOS archive asset", rel.tag_name))?;
    if !is_safe_asset_filename(&archive.name) {
        return Err(format!("unsafe release asset filename: {}", archive.name));
    }
    if !is_allowed_github_download_url(&archive.browser_download_url) {
        return Err(format!(
            "release asset URL not on allowed HTTPS GitHub host: {}",
            archive.browser_download_url
        ));
    }
    let checksums_asset = rel
        .assets
        .iter()
        .find(|a| a.name == "checksums-sha256.txt" || a.name == "SHA256SUMS.txt")
        .ok_or_else(|| format!("release {} is missing checksums-sha256.txt", rel.tag_name))?;
    if !is_allowed_github_download_url(&checksums_asset.browser_download_url) {
        return Err(format!(
            "checksum asset URL not on allowed HTTPS GitHub host: {}",
            checksums_asset.browser_download_url
        ));
    }

    let target_tag = rel.tag_name.as_str();
    let client = webpki_client(Duration::from_secs(120)).map_err(|e| e.to_string())?;
    set_progress(
        state_dir,
        UpdateStage::Downloading,
        Some(target_tag),
        Some(&archive.name),
    );
    println!("Downloading {}...", checksums_asset.name);
    let checksums_txt = client
        .get(&checksums_asset.browser_download_url)
        .header(
            reqwest::header::USER_AGENT,
            format!("smartlb/{}", env!("CARGO_PKG_VERSION")),
        )
        .send()
        .await
        .map_err(|e| format!("checksum download failed: {e}"))?
        .error_for_status()
        .map_err(|e| format!("checksum HTTP error: {e}"))?
        .text()
        .await
        .map_err(|e| format!("checksum read failed: {e}"))?;
    let expected_hash = find_expected_sha256(&checksums_txt, &archive.name)
        .ok_or_else(|| format!("no SHA-256 entry for {}", archive.name))?;

    let staging = std::env::temp_dir().join(format!(
        "smartlb-update-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4().simple()
    ));
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&staging)
        .map_err(|e| e.to_string())?;

    let tgz = staging.join(&archive.name);
    println!("Downloading {}...", archive.name);
    let dl_res =
        download_verified_streaming(&client, &archive.browser_download_url, &tgz, &expected_hash)
            .await;
    let actual_hash = match dl_res {
        Ok(h) => h,
        Err(e) => {
            let _ = fs::remove_dir_all(&staging);
            return Err(e);
        }
    };
    set_progress(
        state_dir,
        UpdateStage::Verifying,
        Some(target_tag),
        Some("SHA-256"),
    );
    println!("SHA-256 verified ({actual_hash}).");

    let unpack = staging.join("unpacked");
    let extract_res: Result<PathBuf, String> = (|| {
        let listing = Command::new("/usr/bin/tar")
            .args(["-tzvf"])
            .arg(&tgz)
            .output()
            .map_err(|e| format!("tar inspect failed: {e}"))?;
        if !listing.status.success() {
            return Err("tar inspect returned nonzero status".into());
        }
        validate_tar_listing(&String::from_utf8_lossy(&listing.stdout))?;
        let plain = Command::new("/usr/bin/tar")
            .args(["-tzf"])
            .arg(&tgz)
            .output()
            .map_err(|e| format!("tar path inspect failed: {e}"))?;
        if !plain.status.success() {
            return Err("tar path inspect returned nonzero status".into());
        }
        validate_tar_plain_paths(&String::from_utf8_lossy(&plain.stdout))?;
        fs::create_dir_all(&unpack).map_err(|e| e.to_string())?;
        run_logged_command(
            Command::new("/usr/bin/tar")
                .args(["-xzf"])
                .arg(&tgz)
                .arg("-C")
                .arg(&unpack),
            "tar extract",
        )?;
        let extracted = find_extracted_root(&unpack)?;
        validate_extracted_bundle(&extracted)?;
        // Verify code signatures before removing quarantine or executing any binary.
        for entry in fs::read_dir(extracted.join("bin")).map_err(|e| e.to_string())? {
            let entry = entry.map_err(|e| e.to_string())?;
            if entry.file_type().is_ok_and(|t| t.is_file()) {
                let p = entry.path();
                let ok = Command::new("/usr/bin/codesign")
                    .args(["--verify", "--strict"])
                    .arg(&p)
                    .output()
                    .is_ok_and(|o| o.status.success());
                if !ok {
                    return Err(format!(
                        "extracted binary failed codesign verification: {}",
                        p.display()
                    ));
                }
            }
        }
        let app_valid = Command::new("/usr/bin/codesign")
            .args(["--verify", "--deep", "--strict"])
            .arg(extracted.join("SmartLB.app"))
            .output()
            .is_ok_and(|o| o.status.success());
        if !app_valid {
            return Err("extracted SmartLB.app failed codesign verification".into());
        }
        let _ = Command::new("/usr/bin/xattr")
            .args(["-dr", "com.apple.quarantine"])
            .arg(&extracted)
            .status();
        Ok(extracted)
    })();
    let extracted = match extract_res {
        Ok(p) => p,
        Err(e) => {
            let _ = fs::remove_dir_all(&staging);
            return Err(e);
        }
    };

    let target_base = resolve_install_base();
    fs::create_dir_all(target_base.join("bin")).map_err(|e| e.to_string())?;

    set_progress(state_dir, UpdateStage::Installing, Some(target_tag), None);
    let rollback_bin = target_base.join(".bin.rollback");
    let rollback_menubar = target_base.join(".menubar.rollback");
    let _ = fs::remove_dir_all(&rollback_bin);
    let _ = fs::remove_dir_all(&rollback_menubar);
    if target_base.join("bin").is_dir() {
        copy_dir_recursive(&target_base.join("bin"), &rollback_bin)
            .map_err(|e| format!("failed to create bin rollback backup: {e}"))?;
    }
    if target_base.join("menubar").is_dir() {
        copy_dir_recursive(&target_base.join("menubar"), &rollback_menubar)
            .map_err(|e| format!("failed to create menubar rollback backup: {e}"))?;
    }

    // Gracefully unload running UI before disabling proxy and updating binaries.
    // SAFETY: getuid reads current user ID with no side effects.
    let uid = unsafe { libc::getuid() };
    for label in [
        "io.github.korisame.smartlb-menubar",
        "com.shaun.smartlb-menubar",
    ] {
        let _ = Command::new("/bin/launchctl")
            .args(["bootout", &format!("gui/{uid}/{label}")])
            .status();
    }
    let ctl_existing = target_base.join("bin/smartlbctl");
    if ctl_existing.is_file() {
        let _ = Command::new(&ctl_existing)
            .args(["sysproxy-off", "--mode", "auto", "--reason", "self_update"])
            .status();
    }
    for label in [
        "io.github.korisame.smartlb-guard",
        "io.github.korisame.smartlbd",
        "com.shaun.smartlb-guard",
        "com.shaun.smartlbd",
    ] {
        let _ = Command::new("/bin/launchctl")
            .args(["bootout", &format!("gui/{uid}/{label}")])
            .status();
    }

    let app_dst = target_base.join("SmartLB.app");
    let app_stage = target_base.join(".SmartLB.app.new");
    let app_old = target_base.join(".SmartLB.app.old");
    let swap_res: Result<(), String> = (|| {
        if let Ok(entries) = fs::read_dir(extracted.join("bin")) {
            for entry in entries.flatten() {
                if entry.file_type().is_ok_and(|t| t.is_file()) {
                    let dst = target_base.join("bin").join(entry.file_name());
                    copy_file_0755(&entry.path(), &dst).map_err(|e| e.to_string())?;
                }
            }
        }
        if extracted.join("menubar").is_dir() {
            copy_dir_recursive(&extracted.join("menubar"), &target_base.join("menubar"))
                .map_err(|e| e.to_string())?;
        }
        let _ = fs::remove_dir_all(&app_stage);
        let _ = fs::remove_dir_all(&app_old);
        copy_dir_recursive(&extracted.join("SmartLB.app"), &app_stage)
            .map_err(|e| e.to_string())?;
        let bin_dst = app_stage.join("Contents/MacOS/SmartLB");
        if bin_dst.is_file() {
            let _ = fs::set_permissions(&bin_dst, fs::Permissions::from_mode(0o755));
        }
        let staged_valid = Command::new("/usr/bin/codesign")
            .args(["--verify", "--deep", "--strict"])
            .arg(&app_stage)
            .output()
            .is_ok_and(|o| o.status.success());
        if !staged_valid {
            return Err("staged SmartLB.app failed codesign verification".into());
        }
        if app_dst.exists() {
            fs::rename(&app_dst, &app_old).map_err(|e| e.to_string())?;
        }
        if let Err(e) = fs::rename(&app_stage, &app_dst) {
            if app_old.exists() {
                let _ = fs::rename(&app_old, &app_dst);
            }
            return Err(e.to_string());
        }
        refresh_local_bin_symlinks(&target_base);
        let maint = target_base.join("bin/smartlb-maintenance");
        run_logged_command(
            Command::new(&maint)
                .arg("install")
                .env("SMARTLB_BASE_DIR", &target_base),
            "smartlb-maintenance install",
        )?;
        Ok(())
    })();

    let _ = fs::remove_dir_all(&staging);
    let final_res = match swap_res {
        Ok(()) => {
            set_progress(
                state_dir,
                UpdateStage::VerifyingHealth,
                Some(target_tag),
                None,
            );
            verify_health_at(HEALTHZ_URL, Duration::from_secs(8)).await
        }
        Err(e) => Err(e),
    };
    if let Err(err) = final_res {
        append_update_log(&format!(
            "install/health step failed ({err}); attempting rollback"
        ));
        let _ = fs::remove_dir_all(&app_stage);
        if app_old.exists() {
            let _ = fs::remove_dir_all(&app_dst);
            let _ = fs::rename(&app_old, &app_dst);
        }
        if rollback_bin.is_dir()
            && let Ok(entries) = fs::read_dir(&rollback_bin)
        {
            for entry in entries.flatten() {
                if entry.file_type().is_ok_and(|t| t.is_file()) {
                    let dst = target_base.join("bin").join(entry.file_name());
                    let _ = copy_file_0755(&entry.path(), &dst);
                }
            }
        }
        if rollback_menubar.is_dir() {
            let _ = fs::remove_dir_all(target_base.join("menubar"));
            let _ = copy_dir_recursive(&rollback_menubar, &target_base.join("menubar"));
        }
        let old_maint = target_base.join("bin/smartlb-maintenance");
        if old_maint.is_file() {
            let _ = Command::new(&old_maint)
                .arg("install")
                .env("SMARTLB_BASE_DIR", &target_base)
                .status();
        }
        let _ = fs::remove_dir_all(&rollback_bin);
        let _ = fs::remove_dir_all(&rollback_menubar);
        return Err(err);
    }

    let _ = fs::remove_dir_all(&rollback_bin);
    let _ = fs::remove_dir_all(&rollback_menubar);
    let _ = fs::remove_dir_all(&app_old);
    Ok(Some(rel.tag_name))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    #[test]
    fn semver_comparison_handles_v_prefix_prerelease_and_invalid_tags() {
        assert!(is_newer_version("4.1.0", "v4.1.1"));
        assert!(is_newer_version("4.1.0", "4.2.0"));
        assert!(is_newer_version("4.1.0", "v5.0.0"));
        assert!(!is_newer_version("4.1.0", "v4.1.0"));
        assert!(!is_newer_version("4.1.0", "v4.0.9"));
        assert!(!is_newer_version("4.1.0", "not-a-version"));
        assert!(is_newer_version("4.1", "v4.2.0"));
    }

    #[test]
    fn throttle_and_auto_clear_on_upgrade() {
        let dir = tempfile::tempdir().unwrap();
        let rel = ReleaseInfo {
            tag_name: "v4.2.0".into(),
            html_url: "https://github.com/korisame/smartlb-mac/releases/tag/v4.2.0".into(),
            draft: false,
            prerelease: false,
            assets: vec![],
        };
        let st =
            record_check_outcome(dir.path(), Some((&rel, Some("\"e1\"".into()))), 1000).unwrap();
        assert_eq!(st.etag.as_deref(), Some("\"e1\""));
        assert!(!should_check_now(&st, 1000 + 3600));
        assert!(should_check_now(&st, 1000 + UPDATE_CHECK_INTERVAL_SECS));
        assert!(cached_available_update_for(&st, "4.1.0", false).is_some());
        assert!(cached_available_update_for(&st, "4.2.0", false).is_none());

        // Conditional 304 keeps ETag and latest_tag while bumping timestamp
        let st2 = record_check_outcome(dir.path(), None, 2000).unwrap();
        assert_eq!(st2.last_checked_at, 2000);
        assert_eq!(st2.etag.as_deref(), Some("\"e1\""));
        assert_eq!(st2.latest_tag.as_deref(), Some("v4.2.0"));

        dismiss_tag(dir.path(), "v4.2.0");
        assert!(cached_available_update_for(&load_state(dir.path()), "4.1.0", false).is_none());
        assert!(cached_available_update_for(&load_state(dir.path()), "4.1.0", true).is_some());
        clear_dismissed(dir.path());
        assert!(cached_available_update_for(&load_state(dir.path()), "4.1.0", false).is_some());
    }

    #[test]
    fn draft_and_prerelease_do_not_overwrite_latest_tag() {
        let dir = tempfile::tempdir().unwrap();
        let draft = ReleaseInfo {
            tag_name: "v9.9.9".into(),
            html_url: RELEASES_PAGE_URL.into(),
            draft: true,
            prerelease: false,
            assets: vec![],
        };
        let st = record_check_result(dir.path(), &draft, 500).unwrap();
        assert!(st.latest_tag.is_none());
        assert_eq!(st.last_checked_at, 500);
    }

    #[test]
    fn checksum_lookup_and_sha256_match() {
        let payload = b"smartlb release archive payload";
        let digest = sha256_bytes(payload);
        let sums = format!(
            "{digest}  smartlb-v4.2.0-macos-universal.tar.gz\n\
             deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef  *other.tar.gz\n"
        );
        assert_eq!(
            find_expected_sha256(&sums, "smartlb-v4.2.0-macos-universal.tar.gz"),
            Some(digest)
        );
        assert_eq!(find_expected_sha256(&sums, "missing.tar.gz"), None);
    }

    #[test]
    fn progress_auto_resets_when_stale_or_dead_pid() {
        let dir = tempfile::tempdir().unwrap();
        let p = UpdateProgress {
            stage: UpdateStage::Downloading,
            target_tag: Some("v4.2.0".into()),
            detail: Some("test".into()),
            updated_at: 10_000,
            pid: std::process::id(),
        };
        save_progress(dir.path(), &p).unwrap();
        assert_eq!(
            load_progress_at(dir.path(), 10_050).stage,
            UpdateStage::Downloading
        );
        assert_eq!(
            load_progress_at(dir.path(), 10_000 + PROGRESS_STALE_SECS + 1).stage,
            UpdateStage::Idle
        );

        let mut dead_child = Command::new("/usr/bin/true").spawn().unwrap();
        let dead_pid = dead_child.id();
        let _ = dead_child.wait();
        let dead = UpdateProgress {
            stage: UpdateStage::Installing,
            target_tag: Some("v4.2.0".into()),
            detail: None,
            updated_at: 10_000,
            pid: dead_pid,
        };
        save_progress(dir.path(), &dead).unwrap();
        assert_eq!(
            load_progress_at(dir.path(), 10_005).stage,
            UpdateStage::Idle
        );
    }

    #[test]
    fn bundle_validation_requires_all_core_artifacts() {
        let dir = tempfile::tempdir().unwrap();
        assert!(validate_extracted_bundle(dir.path()).is_err());
        for rel in [
            "bin/smartlbd",
            "bin/smartlbctl",
            "bin/smartlb-guard",
            "bin/smartlb-maintenance",
            "SmartLB.app/Contents/MacOS/SmartLB",
        ] {
            let path = dir.path().join(rel);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, b"x").unwrap();
        }
        assert!(validate_extracted_bundle(dir.path()).is_ok());
    }

    #[tokio::test]
    async fn conditional_fetch_handles_etag_304_and_streaming_sha256() {
        let payload = b"smartlb streaming payload test 123456";
        let digest = sha256_bytes(payload);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            for _ in 0..5 {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap();
                let req = String::from_utf8_lossy(&buf[..n]);
                if req.contains("GET /release") {
                    if req.to_ascii_lowercase().contains("if-none-match: \"v42\"") {
                        let resp = "HTTP/1.1 304 Not Modified\r\nContent-Length: 0\r\n\r\n";
                        sock.write_all(resp.as_bytes()).await.unwrap();
                    } else {
                        let body = r#"{"tag_name":"v4.2.0","html_url":"https://example.invalid/v4.2.0","draft":false,"prerelease":false,"assets":[]}"#;
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nETag: \"v42\"\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        sock.write_all(resp.as_bytes()).await.unwrap();
                    }
                } else if req.contains("GET /archive") {
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
                        payload.len()
                    );
                    sock.write_all(resp.as_bytes()).await.unwrap();
                    sock.write_all(payload).await.unwrap();
                } else {
                    let body = r#"{"ok":true}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    sock.write_all(resp.as_bytes()).await.unwrap();
                }
            }
        });

        let rel_url = format!("http://{addr}/release");
        let local_client = plain_local_client(Duration::from_secs(5)).unwrap();
        let first = fetch_latest_release_conditional_with_client(&local_client, &rel_url, None)
            .await
            .unwrap();
        let etag = match first {
            FetchOutcome::Updated(rel, Some(e)) => {
                assert_eq!(rel.tag_name, "v4.2.0");
                e
            }
            other => panic!("unexpected first outcome: {other:?}"),
        };
        assert_eq!(etag, "\"v42\"");

        let second =
            fetch_latest_release_conditional_with_client(&local_client, &rel_url, Some(&etag))
                .await
                .unwrap();
        assert_eq!(second, FetchOutcome::NotModified);

        let dir = tempfile::tempdir().unwrap();
        let archive_url = format!("http://{addr}/archive");
        let client = plain_local_client(Duration::from_secs(5)).unwrap();
        let good = download_verified_streaming(
            &client,
            &archive_url,
            &dir.path().join("good.tar.gz"),
            &digest,
        )
        .await
        .unwrap();
        assert_eq!(good, digest);
        assert_eq!(fs::read(dir.path().join("good.tar.gz")).unwrap(), payload);

        let bad = download_verified_streaming(
            &client,
            &archive_url,
            &dir.path().join("bad.tar.gz"),
            &"0".repeat(64),
        )
        .await;
        assert!(bad.is_err());
        assert!(!dir.path().join("bad.tar.gz").exists());

        verify_health_at(&format!("http://{addr}/healthz"), Duration::from_secs(2))
            .await
            .unwrap();
        server.await.unwrap();
    }

    #[test]
    fn release_url_tag_asset_and_tar_validation_reject_unsafe_inputs() {
        assert!(is_valid_release_tag("v5.2.0"));
        assert!(is_valid_release_tag("5.2.0-rc.1"));
        assert!(!is_valid_release_tag("v5.2.0\ninjected"));
        assert!(!is_valid_release_tag("v5.2.0\";do shell script \"x"));
        assert!(is_allowed_release_page_url(
            "https://github.com/korisame/smartlb-mac/releases/tag/v5.2.0"
        ));
        assert!(!is_allowed_release_page_url("https://evil.example/v5.2.0"));
        assert!(is_allowed_github_download_url(
            "https://objects.githubusercontent.com/github-production-release-asset/123"
        ));
        assert!(!is_allowed_github_download_url(
            "http://github.com/korisame/smartlb-mac/releases/download/v5.2.0/a.tar.gz"
        ));
        assert!(!is_allowed_github_download_url(
            "https://evil.example/a.tar.gz"
        ));
        assert!(is_safe_asset_filename(
            "smartlb-v5.2.0-macos-universal.tar.gz"
        ));
        assert!(!is_safe_asset_filename("../evil-macos-universal.tar.gz"));
        assert!(!is_safe_asset_filename("/tmp/evil-macos-universal.tar.gz"));
        assert!(!is_safe_asset_filename("sub/evil-macos-universal.tar.gz"));
        assert!(
            validate_tar_listing(
                "-rwxr-xr-x  0 root   wheel  1024 Dec 28 12:00 smartlb-v5.2.0/bin/smartlbd\n"
            )
            .is_ok()
        );
        assert!(
            validate_tar_listing(
                "lrwxr-xr-x  0 root   wheel     0 Dec 28 12:00 smartlb-v5.2.0/bin -> /etc\n"
            )
            .is_err()
        );
        assert!(
            validate_tar_listing("-rw-r--r--  0 root   wheel    10 Dec 28 12:00 ../escape\n")
                .is_err()
        );
        assert!(
            validate_tar_listing("-rw-r--r--  0 root   wheel    10 Dec 28 12:00 /etc/passwd\n")
                .is_err()
        );
        assert!(webpki_client(Duration::from_secs(5)).is_ok());
    }
}
