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
        let mut user: Self = std::fs::read(dir.join("rules.json"))
            .ok()
            .and_then(|v| serde_json::from_slice(&v).ok())
            .unwrap_or_default();
        user.rules.retain(|r| valid_strategy(&r.strategy));
        if !valid_strategy(&user.default) {
            user.default.clear();
        }
        let mut add = |app: &str, host: &str, port, strategy: &str| {
            user.rules.push(Rule {
                app: app.into(),
                host: host.into(),
                port,
                strategy: strategy.into(),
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
        user
    }
    /// Missing rule/default preserves the live profile's base strategy.
    pub fn select(&self, app: &str, host: &str, port: u16, base: &str) -> String {
        let app = app.to_lowercase();
        let host = host.to_lowercase();
        self.rules
            .iter()
            .find(|r| {
                (r.app.is_empty() || app.contains(&r.app.to_lowercase()))
                    && (r.host.is_empty() || host.contains(&r.host.to_lowercase()))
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
        // Every client in a burst shares the listener port. One snapshot can
        // classify all of them while the complete socket pair remains the key.
        // Retain a narrow lookup when that snapshot is empty or oversized.
        // The common deadline covers both calls, and kill_on_drop terminates a
        // stalled child when this timeout fires.
        let out = tokio::time::timeout(Duration::from_millis(300), async {
            let out = lsof_port(listener.port()).await?;
            if out.stdout.is_empty() || out.stdout.len() > 2 * 1024 * 1024 {
                lsof_port(peer.port()).await
            } else {
                Ok(out)
            }
        })
        .await;
        let flows = match out {
            Ok(Ok(out)) if out.stdout.len() <= 2 * 1024 * 1024 => {
                parse_lsof(&String::from_utf8_lossy(&out.stdout))
            }
            _ => HashMap::new(),
        };
        let answer = flows.get(&key).cloned().unwrap_or_default();
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if expired || s.flows.len() >= 4096 {
            *s = ClassState {
                at: Some(Instant::now()),
                flows,
            };
        } else {
            s.flows.extend(flows);
        }
        answer
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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
