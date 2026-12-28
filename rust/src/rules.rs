//! Flow rules compatible with the former Go rules.json format.
use crate::control;
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, HashSet},
    io,
    net::SocketAddr,
    path::Path,
    sync::Mutex,
    time::{Duration, Instant},
};
use tokio::process::Command;

#[cfg(target_os = "macos")]
mod mac_classifier;

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Rule {
    #[serde(default)]
    pub app: String,
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub port: u16,
    #[serde(default)]
    pub strategy: String,
    #[serde(default)]
    pub category: String,
    #[serde(default)]
    pub block_on_cellular: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pin_iface: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct RuleSet {
    #[serde(default)]
    pub default: String,
    #[serde(default)]
    pub rules: Vec<Rule>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleDecision {
    pub strategy: String,
    pub category: String,
    pub block_on_cellular: bool,
    pub pin_iface: Option<String>,
}

fn valid_strategy(s: &str) -> bool {
    matches!(s, "latency" | "bandwidth" | "stability" | "balanced")
}

fn normalize_pin_iface(raw: Option<&str>) -> Option<String> {
    raw.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn normalize_user_ruleset(mut user: RuleSet) -> RuleSet {
    user.rules.retain_mut(|r| {
        r.app = r.app.trim().to_lowercase();
        r.host = r.host.trim().to_lowercase();
        r.strategy = r.strategy.trim().to_lowercase();
        r.category = r.category.trim().to_lowercase();
        r.pin_iface = normalize_pin_iface(r.pin_iface.as_deref());
        valid_strategy(&r.strategy)
            || (r.strategy.is_empty() && (r.block_on_cellular || r.pin_iface.is_some()))
    });
    user.default = user.default.trim().to_lowercase();
    if !valid_strategy(&user.default) {
        user.default.clear();
    }
    user
}

fn has_control_chars(s: &str) -> bool {
    s.chars().any(char::is_control)
}

fn valid_iface_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 32
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

impl RuleSet {
    pub fn load(dir: &Path) -> Self {
        Self::load_with_mtime(dir).0
    }
    pub fn load_user_only(dir: &Path) -> Self {
        let path = dir.join("rules.json");
        let user: Self = std::fs::read(&path)
            .ok()
            .and_then(|v| serde_json::from_slice(&v).ok())
            .unwrap_or_default();
        normalize_user_ruleset(user)
    }
    pub fn validate(&self) -> Result<(), String> {
        if self.rules.len() > 128 {
            return Err("rules list exceeds 128 entries".into());
        }
        let default = self.default.trim().to_lowercase();
        if !default.is_empty() && !valid_strategy(&default) {
            return Err("invalid default rule strategy".into());
        }
        for (idx, r) in self.rules.iter().enumerate() {
            let app = r.app.trim();
            let host = r.host.trim();
            let strat = r.strategy.trim().to_lowercase();
            let cat = r.category.trim();
            if app.len() > 128 || host.len() > 128 || cat.len() > 64 {
                return Err(format!("rule {idx}: string field exceeds max length"));
            }
            if has_control_chars(app) || has_control_chars(host) || has_control_chars(cat) {
                return Err(format!("rule {idx}: control characters are not allowed"));
            }
            if app.is_empty() && host.is_empty() && r.port == 0 {
                return Err(format!(
                    "rule {idx}: at least one matcher (app, host, or port) is required"
                ));
            }
            if !strat.is_empty() && !valid_strategy(&strat) {
                return Err(format!("rule {idx}: invalid strategy {strat:?}"));
            }
            if let Some(pin) = r
                .pin_iface
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                && !valid_iface_name(pin)
            {
                return Err(format!("rule {idx}: invalid pin_iface {pin:?}"));
            }
            if strat.is_empty()
                && !r.block_on_cellular
                && r.pin_iface.as_deref().is_none_or(|s| s.trim().is_empty())
            {
                return Err(format!(
                    "rule {idx}: must specify strategy, block_on_cellular, or pin_iface"
                ));
            }
        }
        Ok(())
    }
    pub fn save_user(dir: &Path, user: &RuleSet) -> io::Result<()> {
        user.validate()
            .map_err(|msg| io::Error::new(io::ErrorKind::InvalidInput, msg))?;
        let normalized = normalize_user_ruleset(user.clone());
        control::write_private_json_atomic(dir, "rules.json", &normalized)
    }
    pub fn rules_mtime(dir: &Path) -> Option<std::time::SystemTime> {
        std::fs::metadata(dir.join("rules.json"))
            .ok()
            .and_then(|m| m.modified().ok())
    }
    pub fn load_with_mtime(dir: &Path) -> (Self, Option<std::time::SystemTime>) {
        let path = dir.join("rules.json");
        let mtime = std::fs::metadata(&path)
            .ok()
            .and_then(|m| m.modified().ok());
        let mut user = normalize_user_ruleset(
            std::fs::read(&path)
                .ok()
                .and_then(|v| serde_json::from_slice(&v).ok())
                .unwrap_or_default(),
        );
        let mut add = |app: &str, host: &str, port, strategy: &str, category: &str| {
            user.rules.push(Rule {
                app: app.to_lowercase(),
                host: host.to_lowercase(),
                port,
                strategy: strategy.to_owned(),
                category: category.to_owned(),
                block_on_cellular: false,
                pin_iface: None,
            })
        };
        for h in [
            "speedtest",
            "ookla",
            "fast.com",
            "speed.cloudflare.com",
            "speedcheck",
            "measurementlab",
            "nperf",
        ] {
            add("", h, 0, "bandwidth", "speedtest");
        }
        for a in [
            "zoom",
            "facetime",
            "webex",
            "teams",
            "discord",
            "skype",
            "meet",
            "callservice",
        ] {
            add(a, "", 0, "latency", "call");
        }
        for h in ["zoom.us", "whatsapp"] {
            add("", h, 0, "latency", "call");
        }
        add("", "", 3478, "latency", "call");
        for a in [
            "transmission",
            "steam",
            "curl",
            "wget",
            "aria2c",
            "com.apple.appstored",
            "softwareupdated",
        ] {
            add(a, "", 0, "bandwidth", "bulk");
        }
        for h in ["cdn", "download", "dl."] {
            add("", h, 0, "bandwidth", "bulk");
        }
        add("ssh", "", 0, "stability", "critical");
        for p in [22, 993] {
            add("", "", p, "stability", "critical");
        }
        for h in ["icloud", "push.apple", "bank"] {
            add("", h, 0, "stability", "critical");
        }
        (user, mtime)
    }
    /// Evaluate matching flow rule and preserve base strategy when rule leaves strategy blank.
    pub fn evaluate(&self, app: &str, host: &str, port: u16, base: &str) -> RuleDecision {
        let app = app.to_lowercase();
        let host = host.to_lowercase();
        let matched = self.rules.iter().find(|r| {
            (r.app.is_empty() || app.contains(&r.app))
                && (r.host.is_empty() || host.contains(&r.host))
                && (r.port == 0 || r.port == port)
        });
        let strategy = matched
            .and_then(|r| (!r.strategy.is_empty()).then_some(r.strategy.as_str()))
            .or_else(|| (!self.default.is_empty()).then_some(self.default.as_str()))
            .unwrap_or(base)
            .to_owned();
        RuleDecision {
            strategy,
            category: matched.map(|r| r.category.clone()).unwrap_or_default(),
            block_on_cellular: matched.is_some_and(|r| r.block_on_cellular),
            pin_iface: matched.and_then(|r| r.pin_iface.clone()),
        }
    }
    /// Missing rule/default preserves the live profile's base strategy.
    pub fn select(&self, app: &str, host: &str, port: u16, base: &str) -> String {
        self.evaluate(app, host, port, base).strategy
    }
}

/// A bounded snapshot plus a targeted lookup on a new flow. The complete
/// socket pair avoids assigning an unrelated process that reused a port.
type Flow = (SocketAddr, SocketAddr);
pub struct Classifier {
    state: Mutex<ClassState>,
    pending: Mutex<HashSet<Flow>>,
    refresh: tokio::sync::Mutex<()>,
}
struct ClassState {
    flows: HashMap<Flow, (String, Instant)>,
}
struct PendingFlowGuard<'a> {
    pending: &'a Mutex<HashSet<Flow>>,
    key: Flow,
}
impl Drop for PendingFlowGuard<'_> {
    fn drop(&mut self) {
        self.pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.key);
    }
}
impl Default for Classifier {
    fn default() -> Self {
        Self {
            state: Mutex::new(ClassState {
                flows: HashMap::new(),
            }),
            pending: Mutex::new(HashSet::new()),
            refresh: tokio::sync::Mutex::new(()),
        }
    }
}
fn socket_address(value: &str) -> Option<SocketAddr> {
    value.parse().ok().or_else(|| {
        let (ip, port) = value.rsplit_once(':')?;
        Some(SocketAddr::new(ip.parse().ok()?, port.parse().ok()?))
    })
}
fn parse_lsof(text: &str) -> HashMap<Flow, String> {
    let mut flows = HashMap::new();
    let mut app = String::new();
    for line in text.lines() {
        if let Some(cmd) = line.strip_prefix('c') {
            app = cmd.to_lowercase();
        }
        if let Some(addr) = line.strip_prefix('n') {
            if app.starts_with("smartlbd") {
                continue;
            }
            if let Some((local, remote)) = addr
                .split_once("->")
                .and_then(|(local, remote)| Some((socket_address(local)?, socket_address(remote)?)))
            {
                flows.insert((local, remote), app.clone());
            }
        }
    }
    flows
}
async fn lsof_port(port: u16) -> std::io::Result<std::process::Output> {
    let mut command = Command::new("/usr/sbin/lsof");
    command.args(["-nP", "+c0", "-a", "-sTCP:ESTABLISHED", "-Fpcn"]);
    command.arg(format!("-iTCP:{port}"));
    command.kill_on_drop(true).output().await
}
async fn lsof_snapshot(
    peer: SocketAddr,
    listener: SocketAddr,
) -> std::io::Result<HashMap<Flow, String>> {
    let out = lsof_port(listener.port()).await?;
    let out = if out.stdout.is_empty() || out.stdout.len() > 2 * 1024 * 1024 {
        lsof_port(peer.port()).await?
    } else {
        out
    };
    if out.stdout.len() > 2 * 1024 * 1024 {
        return Ok(HashMap::new());
    }
    Ok(parse_lsof(&String::from_utf8_lossy(&out.stdout)))
}

#[cfg(target_os = "macos")]
async fn hedged_snapshot<F, S>(
    key: Flow,
    fast: F,
    slow: S,
    delay: Duration,
) -> std::io::Result<HashMap<Flow, String>>
where
    F: std::future::Future<Output = std::io::Result<HashMap<Flow, String>>>,
    S: std::future::Future<Output = std::io::Result<HashMap<Flow, String>>>,
{
    tokio::pin!(fast, slow);
    let early = tokio::select! {
        result = &mut fast => Some(result),
        _ = tokio::time::sleep(delay) => None,
    };
    if let Some(result) = early {
        return match result {
            Ok(flows) if flows.contains_key(&key) => Ok(flows),
            _ => slow.await,
        };
    }
    tokio::select! {
        result = &mut fast => match result {
            Ok(flows) if flows.contains_key(&key) => Ok(flows),
            _ => slow.await,
        },
        result = &mut slow => result,
    }
}
impl Classifier {
    fn cache_lookup(&self, key: Flow, ttl: Duration) -> Option<String> {
        let s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((app, at)) = s.flows.get(&key)
            && at.elapsed() < ttl
        {
            return Some(app.clone());
        }
        None
    }
    fn cache_merge(&self, flows: HashMap<Flow, String>, ttl: Duration) {
        if flows.is_empty() {
            return;
        }
        let now = Instant::now();
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        s.flows
            .retain(|_, (_, at)| now.saturating_duration_since(*at) < ttl);
        for (flow, app) in flows {
            if s.flows.len() >= 4096
                && !s.flows.contains_key(&flow)
                && let Some(old) = s
                    .flows
                    .iter()
                    .min_by_key(|(_, (_, at))| *at)
                    .map(|(k, _)| *k)
            {
                s.flows.remove(&old);
            }
            s.flows.insert(flow, (app, now));
        }
    }
    pub async fn process(&self, peer: SocketAddr, listener: SocketAddr) -> String {
        let key = (peer, listener);
        let ttl = Duration::from_secs(2);
        if let Some(app) = self.cache_lookup(key, ttl) {
            return app;
        }
        // Fast path: check recently active proxy-client PIDs in-process via
        // libproc (< 1 ms, zero fork/exec, zero contention on refresh mutex).
        #[cfg(target_os = "macos")]
        if let Some(flows) = mac_classifier::fast_lookup(key).await {
            let answer = flows.get(&key).cloned().unwrap_or_default();
            self.cache_merge(flows, ttl);
            if !answer.is_empty() {
                return answer;
            }
        }
        // Register as waiting so a concurrent snapshot can batch our PID too.
        self.pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(key);
        let _pending_guard = PendingFlowGuard {
            pending: &self.pending,
            key,
        };
        // At most one snapshot runs at a time. Waiting for an in-progress
        // lookup is bounded and lets concurrent flows reuse cached results.
        let Ok(_guard) =
            tokio::time::timeout(Duration::from_millis(300), self.refresh.lock()).await
        else {
            return String::new();
        };
        if let Some(app) = self.cache_lookup(key, ttl) {
            return app;
        }
        #[cfg(target_os = "macos")]
        if let Some(flows) = mac_classifier::fast_lookup(key).await {
            let answer = flows.get(&key).cloned().unwrap_or_default();
            self.cache_merge(flows, ttl);
            if !answer.is_empty() {
                return answer;
            }
        }
        #[cfg(target_os = "macos")]
        let extras: Vec<Flow> = self
            .pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .copied()
            .filter(|f| *f != key && f.1 == listener)
            .collect();
        // Every client in a burst shares the listener port. On macOS, verify
        // only the target flow's PID (plus waiting batch peers) through libproc;
        // fall back to lsof if missing or slow.
        let flows = tokio::time::timeout(Duration::from_millis(300), async {
            #[cfg(target_os = "macos")]
            {
                hedged_snapshot(
                    key,
                    mac_classifier::snapshot(key, extras),
                    lsof_snapshot(peer, listener),
                    Duration::from_millis(25),
                )
                .await
            }
            #[cfg(not(target_os = "macos"))]
            {
                lsof_snapshot(peer, listener).await
            }
        })
        .await;
        let flows = match flows {
            Ok(Ok(flows)) => flows,
            _ => HashMap::new(),
        };
        let answer = flows.get(&key).cloned().unwrap_or_default();
        self.cache_merge(flows, ttl);
        answer
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn slow_or_incomplete_native_lookup_keeps_the_lsof_fallback_available() {
        let key = (
            "127.0.0.1:40001".parse().unwrap(),
            "127.0.0.1:1080".parse().unwrap(),
        );
        let expected = HashMap::from([(key, "nc".to_string())]);
        let fallback = tokio::time::timeout(
            Duration::from_secs(1),
            hedged_snapshot(
                key,
                std::future::pending(),
                async { Ok(expected.clone()) },
                Duration::from_millis(10),
            ),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(fallback, expected);
        let missing = tokio::time::timeout(
            Duration::from_millis(200),
            hedged_snapshot(
                key,
                async { Ok(HashMap::new()) },
                async { Ok(expected.clone()) },
                Duration::from_secs(1),
            ),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(missing, expected);
        let result = tokio::time::timeout(
            Duration::from_millis(200),
            hedged_snapshot(
                key,
                async { Ok(expected.clone()) },
                std::future::pending(),
                Duration::from_secs(1),
            ),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(result, expected);
    }
    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn classifier_attributes_sequential_real_clients() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let classifier = Classifier::default();
        let mut times = Vec::new();
        for _ in 0..12 {
            let mut child = Command::new("/usr/bin/nc")
                .args(["127.0.0.1", &address.port().to_string()])
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .kill_on_drop(true)
                .spawn()
                .unwrap();
            let (server, peer) = tokio::time::timeout(Duration::from_secs(3), listener.accept())
                .await
                .unwrap()
                .unwrap();
            let start = Instant::now();
            let name = classifier.process(peer, address).await;
            times.push(start.elapsed().as_micros());
            assert_eq!(name, "nc", "the live socket must be assigned to its owner");
            child.kill().await.unwrap();
            let _ = child.wait().await;
            drop(server);
        }
        times.sort_unstable();
        println!(
            "12 sequential local clients: median_us={}",
            (times[5] + times[6]) / 2
        );
    }
    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn long_names_fall_back_to_the_existing_complete_socket_lookup() {
        let dir = tempfile::tempdir().unwrap();
        let command = dir
            .path()
            .join("smartlb-guard-very-long-process-name-fixture");
        std::fs::copy(std::env::current_exe().unwrap(), &command).unwrap();
        // Warm the OS's first-launch executable validation outside the socket deadline.
        assert!(
            tokio::time::timeout(
                Duration::from_secs(10),
                Command::new(&command)
                    .arg("--list")
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .kill_on_drop(true)
                    .status(),
            )
            .await
            .unwrap()
            .unwrap()
            .success()
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let mut child = Command::new(&command)
            .args([
                "--exact",
                "proxy::tests::loopback_probe_fixture_client_process",
                "--nocapture",
            ])
            .env("SMARTLB_TEST_PROBE_ADDRESS", address.to_string())
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let (server, peer) = tokio::time::timeout(Duration::from_secs(3), listener.accept())
            .await
            .unwrap()
            .unwrap();
        let lsof = lsof_port(address.port()).await.unwrap();
        let expected = parse_lsof(&String::from_utf8_lossy(&lsof.stdout))
            .remove(&(peer, address))
            .expect("fixture must be visible to lsof");
        assert!(expected.starts_with("smartlb-guard"));
        assert_eq!(
            expected.len(),
            31,
            "fixture must exercise truncated-name fallback"
        );
        let attributed = Classifier::default().process(peer, address).await;
        // proc_pidpath resolves the complete executable name without lsof's 31-byte cap.
        assert_eq!(attributed, "smartlb-guard-very-long-process-name-fixture");
        assert!(attributed.starts_with(&expected));
        child.kill().await.unwrap();
        let _ = child.wait().await;
        drop(server);
    }
    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn classifier_batches_new_flows_without_mixing_apps() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let warm_client = tokio::net::TcpStream::connect(address).await.unwrap();
        let (warm_server, warm_peer) = listener.accept().await.unwrap();
        let classifier = Classifier::default();
        let warm_app = classifier.process(warm_peer, address).await;
        assert!(!warm_app.is_empty());
        let mut open = vec![(warm_client, warm_server, warm_peer)];
        for _ in 0..24 {
            let client = tokio::net::TcpStream::connect(address).await.unwrap();
            let (server, peer) = listener.accept().await.unwrap();
            open.push((client, server, peer));
        }
        let mut other_app = Command::new("/usr/bin/nc")
            .args(["127.0.0.1", &address.port().to_string()])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let (other_server, other_peer) =
            tokio::time::timeout(Duration::from_secs(3), listener.accept())
                .await
                .unwrap()
                .unwrap();
        let start = Instant::now();
        let apps = futures_util::future::join_all(
            open.iter()
                .skip(1)
                .map(|(_, _, peer)| classifier.process(*peer, address))
                .chain(std::iter::once(classifier.process(other_peer, address))),
        )
        .await;
        let matched = apps[..24].iter().filter(|app| **app == warm_app).count();
        println!(
            "local burst: matched={matched}/24 elapsed_ms={}",
            start.elapsed().as_millis()
        );
        assert_eq!(matched, 24);
        assert_eq!(apps[24], "nc");
        assert_ne!(apps[24], warm_app);
        other_app.kill().await.unwrap();
        drop(other_server);
    }
    #[test]
    fn classifier_matches_complete_socket_and_never_daemon() {
        let flows = parse_lsof(
            "p42\ncSafari\nn127.0.0.1:50000->127.0.0.1:1080\np43\ncsmartlbd-rust\nn127.0.0.1:1080->127.0.0.1:50000\np44\ncZoom\nn[::1]:50000->[::1]:1080\n",
        );
        assert_eq!(flows.len(), 2);
        assert_eq!(
            flows[&(
                "127.0.0.1:50000".parse().unwrap(),
                "127.0.0.1:1080".parse().unwrap()
            )],
            "safari"
        );
        assert_eq!(
            flows[&(
                "[::1]:50000".parse().unwrap(),
                "[::1]:1080".parse().unwrap()
            )],
            "zoom"
        );
    }
    #[test]
    fn base_survives_missing_rule_and_user_wins() {
        let dir = tempfile::tempdir().unwrap();
        let set = RuleSet::load(dir.path());
        assert_eq!(
            set.select("Safari", "example.org", 443, "stability"),
            "stability"
        );
        assert_eq!(
            set.select("Zoom", "example.org", 443, "balanced"),
            "latency"
        );
        std::fs::write(
            dir.path().join("rules.json"),
            r#"{"rules":[{"host":"cdn","strategy":"latency"}],"default":"stability"}"#,
        )
        .unwrap();
        let set = RuleSet::load(dir.path());
        assert_eq!(set.select("", "cdn.test", 443, "balanced"), "latency");
        assert_eq!(set.select("", "example.org", 443, "balanced"), "stability");
    }
    #[test]
    fn invalid_defaults_do_not_override_profile_and_user_rule_beats_builtin_app() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("rules.json"),r#"{"default":"broken","rules":[{"app":"zoom","strategy":"stability"},{"host":"example","strategy":"invalid"}]}"#).unwrap();
        let set = RuleSet::load(dir.path());
        assert_eq!(
            set.select("Zoom", "cdn.example.org", 443, "bandwidth"),
            "stability"
        );
        assert_eq!(
            set.select("Safari", "example.org", 443, "latency"),
            "latency"
        );
    }

    #[test]
    fn evaluate_supports_cellular_block_and_pin_iface_and_persists_privately() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let user = RuleSet {
            default: String::new(),
            rules: vec![
                Rule {
                    app: "backup".into(),
                    host: String::new(),
                    port: 0,
                    strategy: String::new(),
                    category: "bulk".into(),
                    block_on_cellular: true,
                    pin_iface: Some(" en0 ".into()),
                },
                Rule {
                    app: "meet".into(),
                    host: String::new(),
                    port: 0,
                    strategy: "latency".into(),
                    category: "call".into(),
                    block_on_cellular: false,
                    pin_iface: None,
                },
            ],
        };
        RuleSet::save_user(dir.path(), &user).unwrap();
        let mode = std::fs::metadata(dir.path().join("rules.json"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);

        let loaded_only = RuleSet::load_user_only(dir.path());
        assert_eq!(loaded_only.rules.len(), 2);
        assert_eq!(loaded_only.rules[0].pin_iface.as_deref(), Some("en0"));

        let loaded = RuleSet::load(dir.path());
        let decision = loaded.evaluate("BackupAgent", "cdn.example.com", 443, "balanced");
        assert_eq!(decision.strategy, "balanced");
        assert!(decision.block_on_cellular);
        assert_eq!(decision.pin_iface.as_deref(), Some("en0"));

        let bad = RuleSet {
            default: "bogus".into(),
            rules: vec![],
        };
        assert!(bad.validate().is_err());

        let empty_rule = RuleSet {
            default: String::new(),
            rules: vec![Rule {
                app: String::new(),
                host: String::new(),
                port: 0,
                strategy: "balanced".into(),
                ..Rule::default()
            }],
        };
        assert!(empty_rule.validate().is_err());
    }
}
