//! Privacy-safe persistent EWMA capacity cache keyed by hashed network identity.
//! Plaintext SSIDs and gateway addresses are never written to disk.
use crate::{control, model::Interface};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs, io,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

const CACHE_FILE: &str = "capacity-cache.json";
const MAX_ENTRIES: usize = 64;
const MAX_AGE_SECS: u64 = 14 * 24 * 3600;
const FULL_TRUST_SECS: u64 = 24 * 3600;
const MIN_PERSIST_MBPS: f64 = 2.0;
const MAX_PERSIST_MBPS: f64 = 10_000.0;

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub(super) struct CapacityEntry {
    #[serde(default)]
    pub down_mbps: f64,
    #[serde(default)]
    pub up_mbps: f64,
    #[serde(default)]
    pub updated_unix: u64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub(super) struct CapacityCache {
    #[serde(default)]
    pub entries: BTreeMap<String, CapacityEntry>,
    #[serde(skip)]
    dirty: bool,
}

pub(super) fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub(super) fn network_capacity_key(iface: &Interface, ssid: Option<&str>) -> String {
    let mut hasher = Sha256::new();
    if let Some(ssid) = ssid.map(str::trim).filter(|s| !s.is_empty()) {
        hasher.update(b"wifi|");
        hasher.update(ssid.as_bytes());
        hasher.update(b"|");
        hasher.update(iface.gateway.trim().as_bytes());
    } else {
        hasher.update(b"link|");
        hasher.update(iface.hardware_port.trim().as_bytes());
        hasher.update(b"|");
        hasher.update(iface.gateway.trim().as_bytes());
        hasher.update(b"|");
        hasher.update(if iface.cellular { b"1" } else { b"0" });
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(16);
    for byte in &digest[..8] {
        hex.push_str(&format!("{byte:02x}"));
    }
    hex
}

fn valid_mbps(val: f64) -> Option<f64> {
    (val.is_finite() && (MIN_PERSIST_MBPS..=MAX_PERSIST_MBPS).contains(&val)).then_some(val)
}

impl CapacityCache {
    pub fn load(dir: &Path) -> Self {
        let Ok(bytes) = fs::read(dir.join(CACHE_FILE)) else {
            return Self::default();
        };
        let Ok(mut cache) = serde_json::from_slice::<Self>(&bytes) else {
            return Self::default();
        };
        let now = now_unix();
        cache.prune(now);
        cache.dirty = false;
        cache
    }

    pub fn is_dirty(&self) -> bool {
        self.dirty
    }

    pub fn mark_saved(&mut self) {
        self.dirty = false;
    }

    pub fn restore_unsaved(&mut self, older: BTreeMap<String, CapacityEntry>) {
        for (k, v) in older {
            self.entries.entry(k).or_insert(v);
        }
        self.dirty = true;
    }

    pub fn save(&self, dir: &Path) -> io::Result<()> {
        control::write_private_json_atomic(dir, CACHE_FILE, self)
    }

    fn prune(&mut self, now_unix: u64) {
        self.entries.retain(|_, e| {
            let age = now_unix.saturating_sub(e.updated_unix);
            age <= MAX_AGE_SECS
                && ((e.down_mbps.is_finite() && e.down_mbps >= MIN_PERSIST_MBPS)
                    || (e.up_mbps.is_finite() && e.up_mbps >= MIN_PERSIST_MBPS))
        });
        while self.entries.len() > MAX_ENTRIES {
            let Some(oldest) = self
                .entries
                .iter()
                .min_by_key(|(_, e)| e.updated_unix)
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            self.entries.remove(&oldest);
        }
    }

    pub fn get(&self, key: &str, now_unix: u64) -> Option<(Option<f64>, Option<f64>)> {
        let entry = self.entries.get(key)?;
        let age = now_unix.saturating_sub(entry.updated_unix);
        if age > MAX_AGE_SECS {
            return None;
        }
        let decay = if age <= FULL_TRUST_SECS {
            1.0
        } else {
            let span = (MAX_AGE_SECS - FULL_TRUST_SECS) as f64;
            let frac = (age - FULL_TRUST_SECS) as f64 / span;
            (1.0 - 0.35 * frac).clamp(0.65, 1.0)
        };
        let down = valid_mbps(entry.down_mbps).map(|v| v * decay);
        let up = valid_mbps(entry.up_mbps).map(|v| v * decay);
        (down.is_some() || up.is_some()).then_some((down, up))
    }

    /// Passive traffic only acts as a lower bound so quiet background flows
    /// never drag down a real speedtest or saturated download estimate.
    pub fn update_passive(
        &mut self,
        key: &str,
        down_mbps: Option<f64>,
        up_mbps: Option<f64>,
        now_unix: u64,
    ) {
        let down = down_mbps.and_then(valid_mbps);
        let up = up_mbps.and_then(valid_mbps);
        if down.is_none() && up.is_none() {
            return;
        }
        let mut changed = false;
        let entry = self.entries.entry(key.to_owned()).or_default();
        if let Some(d) = down
            && valid_mbps(entry.down_mbps).is_none_or(|existing| d > existing)
        {
            entry.down_mbps = d;
            changed = true;
        }
        if let Some(u) = up
            && valid_mbps(entry.up_mbps).is_none_or(|existing| u > existing)
        {
            entry.up_mbps = u;
            changed = true;
        }
        if changed {
            entry.updated_unix = now_unix;
            self.prune(now_unix);
            self.dirty = true;
        }
    }

    /// Authoritative measurements (speedtests and saturated downloads) blend
    /// via EWMA so real throughput gains or drops are reflected smoothly.
    pub fn update_authoritative(
        &mut self,
        key: &str,
        down_mbps: Option<f64>,
        up_mbps: Option<f64>,
        now_unix: u64,
    ) {
        let down = down_mbps.and_then(valid_mbps);
        let up = up_mbps.and_then(valid_mbps);
        if down.is_none() && up.is_none() {
            return;
        }
        let entry = self.entries.entry(key.to_owned()).or_default();
        if let Some(d) = down {
            entry.down_mbps = if valid_mbps(entry.down_mbps).is_some() {
                entry.down_mbps * 0.65 + d * 0.35
            } else {
                d
            };
        }
        if let Some(u) = up {
            entry.up_mbps = if valid_mbps(entry.up_mbps).is_some() {
                entry.up_mbps * 0.65 + u * 0.35
            } else {
                u
            };
        }
        entry.updated_unix = now_unix;
        self.prune(now_unix);
        self.dirty = true;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn sample_iface() -> Interface {
        Interface {
            name: "en0".into(),
            hardware_port: "Wi-Fi".into(),
            index: 1,
            ipv4: "192.168.1.50".into(),
            ipv6: vec![],
            gateway: "192.168.1.1".into(),
            dns: vec![],
            network: "sig".into(),
            epoch: 1,
            cellular: false,
        }
    }

    #[test]
    fn key_hashes_ssid_and_gateway_without_exposing_plaintext() {
        let iface = sample_iface();
        let key = network_capacity_key(&iface, Some("PrivateHomeWiFi"));
        assert_eq!(key.len(), 16);
        assert!(key.chars().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(key, network_capacity_key(&iface, Some("OfficeWiFi")));

        let dir = tempfile::tempdir().unwrap();
        let mut cache = CapacityCache::default();
        cache.update_authoritative(&key, Some(120.0), Some(30.0), 1000);
        cache.save(dir.path()).unwrap();
        let raw = fs::read_to_string(dir.path().join(CACHE_FILE)).unwrap();
        assert!(!raw.contains("PrivateHomeWiFi"));
        assert!(!raw.contains("192.168.1.1"));
        assert_eq!(
            fs::metadata(dir.path().join(CACHE_FILE))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }

    #[test]
    fn ewma_ignores_idle_trickle_and_decays_after_full_trust() {
        let now = now_unix();
        let mut cache = CapacityCache::default();
        cache.update_authoritative("k1", Some(100.0), None, now);
        cache.update_authoritative("k1", Some(0.5), Some(1.2), now + 10);
        let (down, up) = cache.get("k1", now + 20).unwrap();
        assert_eq!(down, Some(100.0));
        assert_eq!(up, None);

        cache.update_authoritative("k1", Some(200.0), None, now + 30);
        let (down2, _) = cache.get("k1", now + 30).unwrap();
        assert!((down2.unwrap() - 135.0).abs() < 0.01);

        let (decayed, _) = cache.get("k1", now + 30 + MAX_AGE_SECS - 10).unwrap();
        assert!(decayed.unwrap() < 135.0 && decayed.unwrap() > 85.0);
        assert!(cache.get("k1", now + 30 + MAX_AGE_SECS + 10).is_none());
    }

    #[test]
    fn passive_traffic_never_lowers_authoritative_speedtest_capacity() {
        let now = now_unix();
        let mut cache = CapacityCache::default();
        cache.update_authoritative("k1", Some(80.0), Some(30.0), now);
        cache.mark_saved();
        cache.update_passive("k1", Some(6.5), Some(4.0), now + 5);
        assert!(!cache.is_dirty());
        assert_eq!(cache.get("k1", now + 5), Some((Some(80.0), Some(30.0))));

        cache.update_passive("k1", Some(120.0), None, now + 10);
        assert!(cache.is_dirty());
        assert_eq!(cache.get("k1", now + 10), Some((Some(120.0), Some(30.0))));

        cache.update_authoritative("k1", Some(50.0), None, now + 20);
        let (down, up) = cache.get("k1", now + 20).unwrap();
        assert!((down.unwrap() - 95.5).abs() < 0.01);
        assert_eq!(up, Some(30.0));
    }

    #[test]
    fn corrupt_cache_file_loads_empty_without_error() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join(CACHE_FILE), "{not json").unwrap();
        let loaded = CapacityCache::load(dir.path());
        assert!(loaded.entries.is_empty());
    }
}
