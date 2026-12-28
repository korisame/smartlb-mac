//! Shared proxy authority, CLI and one-way safety guard.
pub mod cli;
pub mod connectivity;
pub mod guard;
pub mod logfile;
pub mod obs;
pub mod proxyctl;
mod sysproxy;
pub mod update;

use std::{
    fs::{self, DirBuilder, File, OpenOptions},
    io::{self, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::Path,
};

pub(crate) fn write_private_json_atomic<T: serde::Serialize>(
    dir: &Path,
    filename: &str,
    value: &T,
) -> io::Result<()> {
    if !dir.exists() {
        DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
    }
    let tmp = dir.join(format!(".{filename}-{}.tmp", uuid::Uuid::new_v4()));
    let result = (|| {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&tmp)?;
        let encoded = serde_json::to_vec_pretty(value).map_err(io::Error::other)?;
        file.write_all(&encoded)?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, dir.join(filename))?;
        File::open(dir)?.sync_all()
    })();
    if result.is_err() {
        let _ = fs::remove_file(tmp);
    }
    result
}

/// Read-only check whether any physical macOS network service has SOCKS5 enabled.
#[cfg(feature = "native-ui")]
pub(crate) async fn any_socks_enabled() -> std::io::Result<bool> {
    sysproxy::any_socks_enabled().await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn write_private_json_atomic_creates_private_dir_and_file_without_tmp_leaks() {
        let dir = tempfile::tempdir().unwrap();
        let nested = dir.path().join("private");
        write_private_json_atomic(&nested, "cfg.json", &serde_json::json!({"ok": 1})).unwrap();
        assert_eq!(
            fs::metadata(&nested).unwrap().permissions().mode() & 0o777,
            0o700
        );
        let file = nested.join("cfg.json");
        assert_eq!(
            fs::metadata(&file).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(fs::read_dir(&nested).unwrap().count(), 1);
    }

    #[test]
    fn write_private_json_atomic_preserves_existing_file_on_serialize_failure() {
        struct BadSerialize;
        impl serde::Serialize for BadSerialize {
            fn serialize<S: serde::Serializer>(&self, _: S) -> Result<S::Ok, S::Error> {
                Err(serde::ser::Error::custom("boom"))
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("cfg.json");
        fs::write(&target, b"{\"keep\":true}\n").unwrap();
        assert!(write_private_json_atomic(dir.path(), "cfg.json", &BadSerialize).is_err());
        assert_eq!(fs::read_to_string(&target).unwrap(), "{\"keep\":true}\n");
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }
}
