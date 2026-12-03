//! GitHub Releases updater with 24h throttling, SHA-256 verification, and 1-click self-update.
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{self, Write},
    os::unix::{
        fs::{OpenOptionsExt, PermissionsExt},
        process::CommandExt,
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

pub const REPO_SLUG: &str = "korisame/smartlb-mac";
pub const LATEST_RELEASE_API: &str =
    "https://api.github.com/repos/korisame/smartlb-mac/releases/latest";
pub const RELEASES_PAGE_URL: &str = "https://github.com/korisame/smartlb-mac/releases/latest";
pub const KOFI_URL: &str = "https://ko-fi.com/shaungori";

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

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct UpdateCheckState {
    pub last_checked_at: u64,
    pub latest_tag: Option<String>,
    pub html_url: Option<String>,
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
            notified_tag: None,
            dismissed_tag: None,
            auto_check_enabled: true,
        }
    }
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

pub fn load_state(state_dir: &Path) -> UpdateCheckState {
    let Ok(bytes) = fs::read(state_path(state_dir)) else {
        return UpdateCheckState::default();
    };
    serde_json::from_slice(&bytes).unwrap_or_default()
}

pub fn save_state(state_dir: &Path, st: &UpdateCheckState) -> io::Result<()> {
    fs::create_dir_all(state_dir)?;
    let path = state_path(state_dir);
    let tmp = state_dir.join(format!(
        ".update_check.{}.{}.tmp",
        std::process::id(),
        uuid::Uuid::new_v4().simple()
    ));
    let json = serde_json::to_vec_pretty(st).map_err(io::Error::other)?;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)?;
    let result = (|| -> io::Result<()> {
        file.write_all(&json)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, &path)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

pub fn should_check_now(st: &UpdateCheckState, now: u64) -> bool {
    st.auto_check_enabled
        && (st.last_checked_at == 0
            || now.saturating_sub(st.last_checked_at) >= UPDATE_CHECK_INTERVAL_SECS)
}

fn parse_semver(raw: &str) -> Option<(u64, u64, u64)> {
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
        .filter(|u| u.starts_with("https://"))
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

pub fn record_check_result(
    state_dir: &Path,
    rel: &ReleaseInfo,
    now: u64,
) -> io::Result<UpdateCheckState> {
    let mut st = load_state(state_dir);
    st.last_checked_at = now;
    if !rel.draft && !rel.prerelease {
        st.latest_tag = Some(rel.tag_name.clone());
        st.html_url = Some(rel.html_url.clone());
    }
    save_state(state_dir, &st)?;
    Ok(st)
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
        .find(|a| a.name.ends_with("-macos-universal.tar.gz"))
        .or_else(|| {
            rel.assets
                .iter()
                .find(|a| a.name.ends_with("-macos-arm64.tar.gz"))
        })
}

fn webpki_client(timeout: Duration) -> io::Result<reqwest::Client> {
    reqwest::Client::builder()
        .no_proxy()
        .tls_built_in_native_certs(false)
        .tls_built_in_webpki_certs(true)
        .min_tls_version(reqwest::tls::Version::TLS_1_2)
        .timeout(timeout)
        .build()
        .map_err(io::Error::other)
}

pub async fn fetch_latest_release_from(url: &str) -> Result<ReleaseInfo, String> {
    let client = webpki_client(Duration::from_secs(10)).map_err(|e| e.to_string())?;
    let response = client
        .get(url)
        .header(reqwest::header::ACCEPT, "application/vnd.github+json")
        .header(
            reqwest::header::USER_AGENT,
            format!("smartlb/{}", env!("CARGO_PKG_VERSION")),
        )
        .send()
        .await
        .map_err(|e| format!("GitHub release check failed: {e}"))?;
    if !response.status().is_success() {
        return Err(format!("GitHub API returned HTTP {}", response.status()));
    }
    let rel: ReleaseInfo = response
        .json()
        .await
        .map_err(|e| format!("invalid GitHub release JSON: {e}"))?;
    if rel.draft || rel.prerelease {
        return Err("latest GitHub release is draft or prerelease".into());
    }
    Ok(rel)
}

pub async fn fetch_latest_release() -> Result<ReleaseInfo, String> {
    fetch_latest_release_from(LATEST_RELEASE_API).await
}

pub fn send_notification(title: &str, body: &str) {
    let esc_title = title.replace('\\', "\\\\").replace('"', "\\\"");
    let esc_body = body.replace('\\', "\\\\").replace('"', "\\\"");
    let script = format!("display notification \"{esc_body}\" with title \"{esc_title}\"");
    let _ = Command::new("/usr/bin/osascript")
        .args(["-e", &script])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

/// Checks GitHub Releases (respecting 24h interval when `!manual`) and returns
/// updated cache state plus whether a newer release is available.
pub async fn check_updates_once(
    state_dir: &Path,
    manual: bool,
) -> Result<UpdateCheckState, String> {
    let current = load_state(state_dir);
    let now = now_secs();
    if !manual && !should_check_now(&current, now) {
        return Ok(current);
    }
    let rel = match fetch_latest_release().await {
        Ok(r) => r,
        Err(err) => {
            if manual {
                send_notification("SmartLB", "Update check failed (offline?)");
            }
            return Err(err);
        }
    };
    let updated = record_check_result(state_dir, &rel, now).map_err(|e| e.to_string())?;
    let current_ver = env!("CARGO_PKG_VERSION");
    if is_newer_version(current_ver, &rel.tag_name) {
        if updated.notified_tag.as_deref() != Some(rel.tag_name.as_str()) {
            mark_notified(state_dir, &rel.tag_name);
            send_notification(
                "SmartLB",
                &format!(
                    "Version {} is available (installed v{}). Open SmartLB to install in one click.",
                    rel.tag_name, current_ver
                ),
            );
        } else if manual {
            send_notification(
                "SmartLB",
                &format!("Version {} is available for install.", rel.tag_name),
            );
        }
    } else if manual {
        send_notification(
            "SmartLB",
            &format!("You are up to date (v{}).", current_ver),
        );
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

fn find_extracted_root(staging: &Path) -> Result<PathBuf, String> {
    if staging.join("bin/smartlbctl").is_file() {
        return Ok(staging.to_path_buf());
    }
    if let Ok(entries) = fs::read_dir(staging) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() && p.join("bin/smartlbctl").is_file() {
                return Ok(p);
            }
        }
    }
    Err("extracted release archive does not contain bin/smartlbctl".into())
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

pub async fn run_update(check_only: bool, notify: bool) -> Result<(), String> {
    let state_dir = super::proxyctl::default_dir();
    let res = run_update_inner(&state_dir, check_only).await;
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
                    "Update failed. Run 'smartlbctl update' in Terminal for details.",
                );
            }
        }
    }
    res.map(|_| ())
}

async fn run_update_inner(state_dir: &Path, check_only: bool) -> Result<Option<String>, String> {
    let current = env!("CARGO_PKG_VERSION");
    println!("Current version: v{current}");
    let rel = fetch_latest_release().await?;
    let _ = record_check_result(state_dir, &rel, now_secs());
    println!("Latest release:  {} ({})", rel.tag_name, rel.html_url);

    if !is_newer_version(current, &rel.tag_name) {
        println!("Already up to date.");
        return Ok(None);
    }
    if check_only {
        println!(
            "Update available! Run `smartlbctl update` to install {}.",
            rel.tag_name
        );
        return Ok(None);
    }

    if let Some((brew_bin, _)) = detect_installed_homebrew_smartlb() {
        println!("Homebrew installation detected; upgrading via brew...");
        let upd = Command::new(&brew_bin)
            .args(["update", "--quiet"])
            .status()
            .map_err(|e| format!("failed to run brew update: {e}"))?;
        if !upd.success() {
            return Err("brew update failed".into());
        }
        let upg = Command::new(&brew_bin)
            .args(["upgrade", "korisame/tap/smartlb"])
            .status()
            .map_err(|e| format!("failed to run brew upgrade: {e}"))?;
        if !upg.success() {
            return Err("brew upgrade failed".into());
        }
        for maint in [
            PathBuf::from("/opt/homebrew/opt/smartlb/libexec/bin/smartlb-maintenance"),
            PathBuf::from("/usr/local/opt/smartlb/libexec/bin/smartlb-maintenance"),
        ] {
            if maint.is_file() {
                let status = Command::new(&maint)
                    .arg("install")
                    .status()
                    .map_err(|e| format!("failed to run smartlb-maintenance install: {e}"))?;
                if !status.success() {
                    return Err("smartlb-maintenance install failed after brew upgrade".into());
                }
                break;
            }
        }
        return Ok(Some(rel.tag_name));
    }

    let archive = select_macos_asset(&rel)
        .ok_or_else(|| format!("release {} has no macOS archive asset", rel.tag_name))?;
    let checksums_asset = rel
        .assets
        .iter()
        .find(|a| a.name == "checksums-sha256.txt" || a.name == "SHA256SUMS.txt")
        .ok_or_else(|| format!("release {} is missing checksums-sha256.txt", rel.tag_name))?;

    let client = webpki_client(Duration::from_secs(120)).map_err(|e| e.to_string())?;
    println!("Downloading {}...", checksums_asset.name);
    let checksums_txt = client
        .get(&checksums_asset.browser_download_url)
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

    println!("Downloading {}...", archive.name);
    let bytes = client
        .get(&archive.browser_download_url)
        .send()
        .await
        .map_err(|e| format!("archive download failed: {e}"))?
        .error_for_status()
        .map_err(|e| format!("archive HTTP error: {e}"))?
        .bytes()
        .await
        .map_err(|e| format!("archive read failed: {e}"))?;
    let actual_hash = sha256_bytes(&bytes);
    if actual_hash != expected_hash {
        return Err(format!(
            "SHA-256 mismatch for {}: expected {expected_hash}, got {actual_hash}",
            archive.name
        ));
    }
    println!("SHA-256 verified ({actual_hash}).");

    let staging = std::env::temp_dir().join(format!("smartlb-update-{}", std::process::id()));
    let _ = fs::remove_dir_all(&staging);
    fs::create_dir_all(&staging).map_err(|e| e.to_string())?;
    let result = (|| -> Result<(), String> {
        let tgz = staging.join(&archive.name);
        fs::write(&tgz, &bytes).map_err(|e| e.to_string())?;
        let unpack = staging.join("unpacked");
        fs::create_dir_all(&unpack).map_err(|e| e.to_string())?;
        let tar_ok = Command::new("/usr/bin/tar")
            .args(["-xzf"])
            .arg(&tgz)
            .arg("-C")
            .arg(&unpack)
            .status()
            .map_err(|e| format!("tar failed: {e}"))?;
        if !tar_ok.success() {
            return Err("failed to extract release archive".into());
        }
        let extracted = find_extracted_root(&unpack)?;
        let target_base = resolve_install_base();
        fs::create_dir_all(target_base.join("bin")).map_err(|e| e.to_string())?;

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
        if extracted.join("SmartLB.app").is_dir() {
            let app_dst = target_base.join("SmartLB.app");
            let app_stage = target_base.join(".SmartLB.app.new");
            let app_old = target_base.join(".SmartLB.app.old");
            let _ = fs::remove_dir_all(&app_stage);
            let _ = fs::remove_dir_all(&app_old);
            copy_dir_recursive(&extracted.join("SmartLB.app"), &app_stage)
                .map_err(|e| e.to_string())?;
            let bin_dst = app_stage.join("Contents/MacOS/SmartLB");
            if bin_dst.is_file() {
                let _ = fs::set_permissions(&bin_dst, fs::Permissions::from_mode(0o755));
            }
            let _ = Command::new("/usr/bin/xattr")
                .args(["-dr", "com.apple.quarantine"])
                .arg(&app_stage)
                .status();
            let _ = Command::new("/usr/bin/codesign")
                .args(["--force", "--sign", "-"])
                .arg(&app_stage)
                .status();
            if app_dst.exists() {
                fs::rename(&app_dst, &app_old).map_err(|e| e.to_string())?;
            }
            if let Err(e) = fs::rename(&app_stage, &app_dst) {
                if app_old.exists() {
                    let _ = fs::rename(&app_old, &app_dst);
                }
                return Err(e.to_string());
            }
            let _ = fs::remove_dir_all(&app_old);
        }

        let maint = target_base.join("bin/smartlb-maintenance");
        if maint.is_file() {
            let status = Command::new(&maint)
                .arg("install")
                .status()
                .map_err(|e| format!("smartlb-maintenance install failed: {e}"))?;
            if !status.success() {
                return Err("smartlb-maintenance install returned non-zero".into());
            }
        }
        Ok(())
    })();
    let _ = fs::remove_dir_all(&staging);
    result?;
    Ok(Some(rel.tag_name))
}

#[cfg(test)]
mod tests {
    use super::*;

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
        let st = record_check_result(dir.path(), &rel, 1000).unwrap();
        assert!(!should_check_now(&st, 1000 + 3600));
        assert!(should_check_now(&st, 1000 + UPDATE_CHECK_INTERVAL_SECS));
        assert!(cached_available_update_for(&st, "4.1.0", false).is_some());
        assert!(cached_available_update_for(&st, "4.2.0", false).is_none());

        dismiss_tag(dir.path(), "v4.2.0");
        assert!(cached_available_update_for(&load_state(dir.path()), "4.1.0", false).is_none());
        assert!(cached_available_update_for(&load_state(dir.path()), "4.1.0", true).is_some());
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
}
