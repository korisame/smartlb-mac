//! Read-only SSID discovery and per-network strategy profiles.
use super::util;
use serde::Deserialize;
use std::{collections::BTreeMap, time::Duration};
pub async fn ssid() -> String {
    if let Ok(out) = util::command(
        "/usr/sbin/networksetup",
        &["-getairportnetwork", "en0"],
        Duration::from_secs(3),
    )
    .await
        && let Some((_, name)) = out.trim().split_once(": ")
    {
        let name = name.trim();
        if !name.is_empty() && !name.to_lowercase().contains("not associated") {
            return name.into();
        }
    }
    if let Ok(out) = util::command(
        "/usr/sbin/ipconfig",
        &["getsummary", "en0"],
        Duration::from_secs(3),
    )
    .await
    {
        for line in out.lines() {
            if let Some((key, value)) = line.trim().split_once(':')
                && key.trim() == "SSID"
                && !value.trim().is_empty()
            {
                return value.trim().into();
            }
        }
    }
    if let Ok(out) = util::command(
        "/usr/sbin/system_profiler",
        &["SPAirPortDataType"],
        Duration::from_secs(10),
    )
    .await
    {
        let mut lines = out.lines();
        while let Some(line) = lines.next() {
            if line.trim() == "Current Network Information:"
                && let Some(next) = lines.next()
            {
                let name = next.trim().trim_end_matches(':');
                if !name.is_empty() {
                    return name.into();
                }
            }
        }
    }
    String::new()
}
#[derive(Clone, Debug, Deserialize)]
pub struct Profile {
    pub strategy: String,
}
pub fn profile_for(ssid: &str) -> Option<Profile> {
    if ssid.is_empty() {
        return None;
    }
    let bytes = std::fs::read(util::state_dir().join("profiles.json")).ok()?;
    let mut all: BTreeMap<String, Profile> = serde_json::from_slice(&bytes).ok()?;
    all.remove(ssid)
}
