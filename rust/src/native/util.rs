use std::{
    ffi::CStr,
    fs::{self, File, OpenOptions},
    io::{self, Write},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    os::unix::{
        fs::{DirBuilderExt, OpenOptionsExt},
        io::AsRawFd,
    },
    path::Path,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

pub async fn command(path: &str, args: &[&str], limit: Duration) -> io::Result<String> {
    let name = Path::new(path)
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .into_owned();
    let mut cmd = tokio::process::Command::new(path);
    cmd.args(args)
        .kill_on_drop(true)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    let mut child = cmd.spawn()?;
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let read_out = tokio::spawn(async move {
        use tokio::io::AsyncReadExt;
        let mut buf = Vec::new();
        if let Some(out) = stdout {
            let _ = out.take(1 << 20).read_to_end(&mut buf).await;
        }
        buf
    });
    let read_err = tokio::spawn(async move {
        use tokio::io::AsyncReadExt;
        let mut buf = Vec::new();
        if let Some(err) = stderr {
            let _ = err.take(1 << 20).read_to_end(&mut buf).await;
        }
        buf
    });
    let status = match tokio::time::timeout(limit, child.wait()).await {
        Ok(res) => res?,
        Err(_) => {
            let _ = child.kill().await;
            let _ = child.wait().await;
            read_out.abort();
            read_err.abort();
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("network helper {name} deadline ({}ms)", limit.as_millis()),
            ));
        }
    };
    let out_bytes = read_out.await.unwrap_or_default();
    let err_bytes = read_err.await.unwrap_or_default();
    if !status.success() {
        let err_msg = String::from_utf8_lossy(&err_bytes).trim().to_owned();
        return Err(io::Error::other(if err_msg.is_empty() {
            format!("network helper {name} failed ({status})")
        } else {
            format!("network helper {name} failed ({status}): {err_msg}")
        }));
    }
    String::from_utf8(out_bytes).map_err(io::Error::other)
}
pub fn private_dir(path: &Path) -> io::Result<()> {
    // Match MkdirAll(0700): new directories are private; an existing parent
    // keeps the mode chosen by its owner (including a relative caller's cwd).
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
}

/// Lock files remain in place: deleting them would let a second inode bypass
/// an already-held flock. O_NOFOLLOW excludes lock-path symlinks.
pub struct FileLock(File);
impl FileLock {
    pub fn singleton(dir: &Path, name: &str) -> io::Result<Self> {
        private_dir(dir)?;
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(dir.join(format!("{name}.lock")))?;
        // SAFETY: the file descriptor remains owned by FileLock until drop.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(file))
    }
}
impl Drop for FileLock {
    fn drop(&mut self) {
        // SAFETY: self still owns the descriptor.
        unsafe {
            libc::flock(self.0.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

fn atomic_write_inner(path: &Path, bytes: &[u8], sync: bool) -> io::Result<()> {
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    private_dir(dir)?;
    let mut random = [0u8; 8];
    random_bytes(&mut random)?;
    let temp = dir.join(format!(
        ".smartlb-{}-{:x}.tmp",
        std::process::id(),
        u64::from_ne_bytes(random)
    ));
    let result = (|| {
        let mut f = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&temp)?;
        f.write_all(bytes)?;
        if sync {
            f.sync_all()?;
        }
        drop(f);
        fs::rename(&temp, path)?;
        if sync {
            File::open(dir)?.sync_all()?;
        }
        Ok(())
    })();
    let _ = fs::remove_file(temp);
    result
}
pub fn atomic_write(path: &Path, bytes: &[u8]) -> io::Result<()> {
    atomic_write_inner(path, bytes, true)
}
pub fn atomic_write_no_sync(path: &Path, bytes: &[u8]) -> io::Result<()> {
    atomic_write_inner(path, bytes, false)
}
pub fn random_bytes(out: &mut [u8]) -> io::Result<()> {
    use std::io::Read;
    File::open("/dev/urandom")?.read_exact(out)
}
pub fn unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Address {
    pub name: String,
    pub index: u32,
    pub flags: u32,
    pub ip: IpAddr,
    pub mask: IpAddr,
}
pub fn addresses() -> io::Result<Vec<Address>> {
    let mut first: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: libc returns an owned list, released exactly once below.
    if unsafe { libc::getifaddrs(&mut first) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let mut result = Vec::new();
    let mut cur = first;
    while !cur.is_null() {
        // SAFETY: each node/name/address is live until freeifaddrs.
        let a = unsafe { &*cur };
        if !a.ifa_addr.is_null() && !a.ifa_netmask.is_null() && !a.ifa_name.is_null() {
            let family = unsafe { (*a.ifa_addr).sa_family as i32 };
            let pair = if family == libc::AF_INET {
                let ip = unsafe { &*a.ifa_addr.cast::<libc::sockaddr_in>() };
                let mask = unsafe { &*a.ifa_netmask.cast::<libc::sockaddr_in>() };
                Some((
                    IpAddr::V4(Ipv4Addr::from(ip.sin_addr.s_addr.to_ne_bytes())),
                    IpAddr::V4(Ipv4Addr::from(mask.sin_addr.s_addr.to_ne_bytes())),
                ))
            } else if family == libc::AF_INET6 {
                let ip = unsafe { &*a.ifa_addr.cast::<libc::sockaddr_in6>() };
                let mask = unsafe { &*a.ifa_netmask.cast::<libc::sockaddr_in6>() };
                Some((
                    IpAddr::V6(Ipv6Addr::from(ip.sin6_addr.s6_addr)),
                    IpAddr::V6(Ipv6Addr::from(mask.sin6_addr.s6_addr)),
                ))
            } else {
                None
            };
            if let Some((ip, mask)) = pair {
                result.push(Address {
                    name: unsafe { CStr::from_ptr(a.ifa_name) }
                        .to_string_lossy()
                        .into_owned(),
                    index: unsafe { libc::if_nametoindex(a.ifa_name) },
                    flags: a.ifa_flags,
                    ip,
                    mask,
                });
            }
        }
        cur = a.ifa_next;
    }
    // SAFETY: this is the exact head returned by successful getifaddrs.
    unsafe {
        libc::freeifaddrs(first);
    }
    Ok(result)
}
pub fn up(a: &Address) -> bool {
    a.flags & libc::IFF_UP as u32 != 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    #[test]
    fn singleton_preserves_inode_and_releases() {
        let d = tempfile::tempdir().unwrap();
        let first = FileLock::singleton(d.path(), "native").unwrap();
        assert!(FileLock::singleton(d.path(), "native").is_err());
        drop(first);
        assert!(FileLock::singleton(d.path(), "native").is_ok());
    }
    #[test]
    fn atomic_state_is_private_and_complete() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("state");
        atomic_write(&p, b"one").unwrap();
        atomic_write(&p, b"two").unwrap();
        assert_eq!(fs::read(&p).unwrap(), b"two");
        assert_eq!(fs::metadata(p).unwrap().permissions().mode() & 0o777, 0o600);
    }
    #[test]
    fn directories_preserve_existing_modes_and_create_private_parents() {
        let d = tempfile::tempdir().unwrap();
        let existing = d.path().join("existing");
        fs::create_dir(&existing).unwrap();
        fs::set_permissions(&existing, fs::Permissions::from_mode(0o750)).unwrap();
        private_dir(&existing).unwrap();
        assert_eq!(
            fs::metadata(&existing).unwrap().permissions().mode() & 0o777,
            0o750
        );
        let child = existing.join("new/nested");
        private_dir(&child).unwrap();
        assert_eq!(
            fs::metadata(&child).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(child.parent().unwrap())
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
    }
    #[test]
    fn atomic_write_accepts_bare_relative_filename() {
        let file = tempfile::Builder::new()
            .prefix(".smartlb-native-relative-")
            .tempfile_in(".")
            .unwrap();
        let name = file.path().file_name().unwrap();
        let relative = Path::new(name);
        atomic_write(relative, b"relative").unwrap();
        assert_eq!(fs::read(file.path()).unwrap(), b"relative");
    }
}
