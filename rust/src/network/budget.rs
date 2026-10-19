use chrono::Local;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{self, Write},
    os::{
        fd::AsRawFd,
        unix::fs::{OpenOptionsExt, PermissionsExt},
    },
    path::Path,
};

#[derive(Clone, Default, Serialize, Deserialize)]
pub(super) struct Budget {
    #[serde(default)]
    pub month: String,
    #[serde(default)]
    pub used: BTreeMap<String, u64>,
    #[serde(default)]
    pub caps: BTreeMap<String, u64>,
}

impl Budget {
    pub fn load(dir: &Path) -> io::Result<(Self, File)> {
        if !dir.exists() {
            fs::create_dir_all(dir)?;
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
        }
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .mode(0o600)
            .open(dir.join("usage-rust.lock"))?;
        // The lock lives for the entire Network lifetime. Go must be stopped by
        // the coordinator before production starts; it does not honor this lock.
        // SAFETY: lock owns a valid descriptor for this call; flock borrows it,
        // and its OS lock is released when the File is dropped or process exits.
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "usage file already owned by a Rust daemon",
            ));
        }
        let mut budget = match fs::read(dir.join("usage.json")) {
            Ok(data) => serde_json::from_slice::<Self>(&data).map_err(|e| {
                io::Error::new(io::ErrorKind::InvalidData, format!("usage.json: {e}"))
            })?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => Self::default(),
            Err(error) => return Err(error),
        };
        budget.roll(&Self::current_month());
        Ok((budget, lock))
    }
    pub fn current_month() -> String {
        Local::now().format("%Y-%m").to_string()
    }
    pub fn roll(&mut self, month: &str) {
        if self.month != month {
            self.month = month.into();
            self.used.clear();
        }
    }
    pub fn over(&self, name: &str) -> bool {
        let cap = self.caps.get(name).copied().unwrap_or(0);
        cap > 0 && self.used.get(name).copied().unwrap_or(0) >= cap
    }
    pub fn add(&mut self, name: &str, amount: u64) {
        let value = self.used.entry(name.into()).or_default();
        *value = value.saturating_add(amount);
    }
    pub fn save(&self, dir: &Path) -> io::Result<()> {
        let path = dir.join(format!(".usage-{}.tmp", uuid::Uuid::new_v4()));
        let result = (|| {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)?;
            file.write_all(&serde_json::to_vec_pretty(self).map_err(io::Error::other)?)?;
            file.write_all(b"\n")?;
            file.sync_all()?;
            fs::rename(&path, dir.join("usage.json"))?;
            File::open(dir)?.sync_all()
        })();
        if result.is_err() {
            let _ = fs::remove_file(path);
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn preserves_go_caps_and_resets_old_month_before_add() {
        let d = tempfile::tempdir().unwrap();
        fs::write(
            d.path().join("usage.json"),
            r#"{"month":"2001-01","used":{"en7":99999},"caps":{"en7":100000}}"#,
        )
        .unwrap();
        let (mut b, _lock) = Budget::load(d.path()).unwrap();
        assert_eq!(b.used.get("en7"), None);
        assert_eq!(b.caps["en7"], 100000);
        b.add("en7", 500);
        b.save(d.path()).unwrap();
        let p: Budget =
            serde_json::from_slice(&fs::read(d.path().join("usage.json")).unwrap()).unwrap();
        assert_eq!(p.used["en7"], 500);
        assert_eq!(p.month, Budget::current_month());
        assert_eq!(
            fs::metadata(d.path().join("usage.json"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert!(Budget::load(d.path()).is_err());
    }
    #[test]
    fn cap_and_reset_are_saturating_and_atomic() {
        let mut b = Budget::default();
        b.roll("2026-10");
        b.caps.insert("en7".into(), 2);
        b.add("en7", u64::MAX);
        b.add("en7", 1);
        assert!(b.over("en7"));
        b.roll("2026-11");
        assert!(!b.over("en7"));
        assert_eq!(b.caps["en7"], 2);
    }
    #[test]
    fn corrupt_usage_is_preserved() {
        let d = tempfile::tempdir().unwrap();
        fs::write(d.path().join("usage.json"), "broken").unwrap();
        assert!(Budget::load(d.path()).is_err());
        assert_eq!(
            fs::read_to_string(d.path().join("usage.json")).unwrap(),
            "broken"
        );
    }
    #[test]
    fn current_month_migration_preserves_used_and_caps() {
        let d = tempfile::tempdir().unwrap();
        let current = Budget::current_month();
        let data = serde_json::json!({"month":current,"used":{"en7":1729},"caps":{"en7":4096}});
        fs::write(
            d.path().join("usage.json"),
            serde_json::to_vec(&data).unwrap(),
        )
        .unwrap();
        let (b, _lock) = Budget::load(d.path()).unwrap();
        assert_eq!(b.used["en7"], 1729);
        assert_eq!(b.caps["en7"], 4096);
        assert_eq!(b.month, current);
    }
}
