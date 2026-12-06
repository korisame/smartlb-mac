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
    fs::{self, File, OpenOptions},
    io::{self, Write},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::Path,
};

pub(crate) fn write_private_json_atomic<T: serde::Serialize>(
    dir: &Path,
    filename: &str,
    value: &T,
) -> io::Result<()> {
    if !dir.exists() {
        fs::create_dir_all(dir)?;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    let tmp = dir.join(format!(".{filename}-{}.tmp", uuid::Uuid::new_v4()));
    let result = (|| {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        let encoded = serde_json::to_vec_pretty(value).map_err(io::Error::other)?;
        file.write_all(&encoded)?;
        file.write_all(b"\n")?;
        file.sync_all()?;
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
