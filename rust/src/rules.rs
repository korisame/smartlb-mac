//! Flow rules compatible with the former Go rules.json format.
use serde::Deserialize;
use std::{
    collections::HashMap,
    net::SocketAddr,
    path::Path,
    sync::Mutex,
    time::{Duration, Instant},
};
use tokio::process::Command;

#[cfg(target_os = "macos")]
mod mac_classifier;

#[derive(Clone, Debug, Deserialize)]
pub struct Rule {
    #[serde(default)]
    pub app: String,
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub port: u16,
    pub strategy: String,
}
#[derive(Clone, Default, Deserialize)]
pub struct RuleSet {
    #[serde(default)]
    pub default: String,
    #[serde(default)]
    pub rules: Vec<Rule>,
}
fn valid_strategy(s: &str) -> bool {
    matches!(s, "latency" | "bandwidth" | "stability" | "balanced")
}
impl RuleSet {
    pub fn load(dir: &Path) -> Self {
        Self::load_with_mtime(dir).0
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
        let mut user: Self = std::fs::read(&path)
            .ok()
            .and_then(|v| serde_json::from_slice(&v).ok())
            .unwrap_or_default();
        user.rules.retain(|r| valid_strategy(&r.strategy));
        for rule in &mut user.rules {
            rule.app = rule.app.to_lowercase();
            rule.host = rule.host.to_lowercase();
            rule.strategy = rule.strategy.to_lowercase();
        }
        if valid_strategy(&user.default) {
            user.default = user.default.to_lowercase();
        } else {
            user.default.clear();
        }
        let mut add = |app: &str, host: &str, port, strategy: &str| {
            user.rules.push(Rule {
                app: app.to_lowercase(),
                host: host.to_lowercase(),
                port,
                strategy: strategy.to_owned(),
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
            add("", h, 0, "bandwidth");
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
            add(a, "", 0, "latency");
        }
        for h in ["zoom.us", "whatsapp"] {
            add("", h, 0, "latency");
        }
        add("", "", 3478, "latency");
        for a in [
            "transmission",
            "steam",
            "curl",
            "wget",
            "aria2c",
            "com.apple.appstored",
            "softwareupdated",
        ] {
            add(a, "", 0, "bandwidth");
        }
        for h in ["cdn", "download", "dl."] {
            add("", h, 0, "bandwidth");
        }
        add("ssh", "", 0, "stability");
        for p in [22, 993] {
            add("", "", p, "stability");
        }
        for h in ["icloud", "push.apple", "bank"] {
            add("", h, 0, "stability");
        }
        (user, mtime)
    }
    /// Missing rule/default preserves the live profile's base strategy.
    pub fn select(&self, app: &str, host: &str, port: u16, base: &str) -> String {
        let app = app.to_lowercase();
        let host = host.to_lowercase();
        self.rules
            .iter()
            .find(|r| {
                (r.app.is_empty() || app.contains(&r.app))
                    && (r.host.is_empty() || host.contains(&r.host))
                    && (r.port == 0 || r.port == port)
            })
            .map(|r| r.strategy.as_str())
            .or_else(|| (!self.default.is_empty()).then_some(self.default.as_str()))
            .unwrap_or(base)
            .to_owned()
    }
}

/// A bounded snapshot plus a targeted lookup on a new flow. The complete
/// socket pair avoids assigning an unrelated process that reused a port.
type Flow = (SocketAddr, SocketAddr);
pub struct Classifier {
    state: Mutex<ClassState>,
    refresh: tokio::sync::Mutex<()>,
}
struct ClassState {
    at: Option<Instant>,
    flows: HashMap<Flow, String>,
}
impl Default for Classifier {
    fn default() -> Self {
        Self {
            state: Mutex::new(ClassState {
                at: None,
                flows: HashMap::new(),
            }),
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
    pub async fn process(&self, peer: SocketAddr, listener: SocketAddr) -> String {
        let key = (peer, listener);
        {
            let s = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if s.at.is_some_and(|t| t.elapsed() < Duration::from_secs(2))
                && let Some(app) = s.flows.get(&key)
            {
                return app.clone();
            }
        }
        // At most one lsof process runs at a time. Waiting for an in-progress
        // snapshot is bounded and lets the first concurrent flows share it.
        let Ok(_guard) =
            tokio::time::timeout(Duration::from_millis(300), self.refresh.lock()).await
        else {
            return String::new();
        };
        let expired = {
            let s = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let expired = s.at.is_none_or(|t| t.elapsed() >= Duration::from_secs(2));
            if !expired && let Some(app) = s.flows.get(&key) {
                return app.clone();
            }
            expired
        };
        // Every client in a burst shares the listener port. On macOS, try a
        // bounded TCP snapshot and independently verify each candidate's full
        // socket pair through libproc. Any uncertainty falls back to lsof.
        // A slow fast-path gets a short head start before lsof starts in
        // parallel. The common deadline covers both; dropped children are killed.
        let flows = tokio::time::timeout(Duration::from_millis(300), async {
            #[cfg(target_os = "macos")]
            {
                hedged_snapshot(
                    key,
                    mac_classifier::snapshot(listener),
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
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if expired || s.flows.len() >= 4096 {
            *s = ClassState {
                at: (!flows.is_empty()).then(Instant::now),
                flows,
            };
        } else if !flows.is_empty() {
            s.flows.retain(|(_, dst), _| *dst != listener);
            s.flows.extend(flows);
            s.at = Some(Instant::now());
        }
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
        assert_eq!(Classifier::default().process(peer, address).await, expected);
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
}
