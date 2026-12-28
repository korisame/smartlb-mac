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
/// Extract an IPv4 or IPv6 address from a BSD `sockaddr` pointer without
/// assuming full `sockaddr_in`/`sockaddr_in6` allocation length (Darwin trims
/// `RTAX_NETMASK` sockaddrs to the last nonzero byte).
///
/// # Safety
/// `sa` must be non-null and point to a valid, live `libc::sockaddr` readable
/// for at least `sa_len` bytes (when `is_netmask` is true) or the full
/// family address field.
pub(crate) unsafe fn read_sockaddr_ip(
    sa: *const libc::sockaddr,
    family: i32,
    is_netmask: bool,
) -> Option<IpAddr> {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    let sa_len = unsafe { (*sa).sa_len as usize };
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    )))]
    let sa_len = if family == libc::AF_INET {
        std::mem::size_of::<libc::sockaddr_in>()
    } else if family == libc::AF_INET6 {
        std::mem::size_of::<libc::sockaddr_in6>()
    } else {
        return None;
    };
    let bytes = sa.cast::<u8>();
    if family == libc::AF_INET {
        let offset = std::mem::offset_of!(libc::sockaddr_in, sin_addr);
        if !is_netmask && sa_len < offset + 4 {
            return None;
        }
        let mut octets = [0u8; 4];
        let avail = sa_len.saturating_sub(offset).min(4);
        if avail > 0 {
            // SAFETY: caller guarantees `sa` is readable for `sa_len` bytes;
            // `offset + avail <= sa_len` and `avail <= octets.len()`.
            unsafe {
                std::ptr::copy_nonoverlapping(bytes.add(offset), octets.as_mut_ptr(), avail);
            }
        }
        Some(IpAddr::V4(Ipv4Addr::from(octets)))
    } else if family == libc::AF_INET6 {
        let offset = std::mem::offset_of!(libc::sockaddr_in6, sin6_addr);
        if !is_netmask && sa_len < offset + 16 {
            return None;
        }
        let mut octets = [0u8; 16];
        let avail = sa_len.saturating_sub(offset).min(16);
        if avail > 0 {
            // SAFETY: caller guarantees `sa` is readable for `sa_len` bytes;
            // `offset + avail <= sa_len` and `avail <= octets.len()`.
            unsafe {
                std::ptr::copy_nonoverlapping(bytes.add(offset), octets.as_mut_ptr(), avail);
            }
        }
        Some(IpAddr::V6(Ipv6Addr::from(octets)))
    } else {
        None
    }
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
            // SAFETY: `ifa_addr` is non-null and live for the traversal.
            let family = unsafe { (*a.ifa_addr).sa_family as i32 };
            // SAFETY: both pointers are non-null and live until `freeifaddrs`;
            // Darwin netmasks are copied strictly within `sa_len`.
            let ip = unsafe { read_sockaddr_ip(a.ifa_addr, family, false) };
            let mask = unsafe { read_sockaddr_ip(a.ifa_netmask, family, true) };
            if let (Some(ip), Some(mask)) = (ip, mask) {
                result.push(Address {
                    // SAFETY: `ifa_name` is non-null, NUL-terminated, and live.
                    name: unsafe { CStr::from_ptr(a.ifa_name) }
                        .to_string_lossy()
                        .into_owned(),
                    // SAFETY: same live NUL-terminated interface name.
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

    #[cfg(target_os = "macos")]
    #[test]
    fn read_sockaddr_ip_handles_truncated_darwin_netmasks() {
        // Darwin trims RTAX_NETMASK to the last nonzero byte.
        // /8 netmask: sa_len=5, family=AF_INET, port=0, addr=[255]
        let v4_slash8: [u8; 5] = [5, libc::AF_INET as u8, 0, 0, 255];
        let parsed = unsafe { read_sockaddr_ip(v4_slash8.as_ptr().cast(), libc::AF_INET, true) };
        assert_eq!(parsed, Some(IpAddr::V4(Ipv4Addr::new(255, 0, 0, 0))));
        // Non-netmask sockaddr with truncated sa_len must be rejected.
        assert_eq!(
            unsafe { read_sockaddr_ip(v4_slash8.as_ptr().cast(), libc::AF_INET, false) },
            None
        );

        // /24 netmask: sa_len=7, addr=[255, 255, 255]
        let v4_slash24: [u8; 7] = [7, libc::AF_INET as u8, 0, 0, 255, 255, 255];
        assert_eq!(
            unsafe { read_sockaddr_ip(v4_slash24.as_ptr().cast(), libc::AF_INET, true) },
            Some(IpAddr::V4(Ipv4Addr::new(255, 255, 255, 0)))
        );

        // /0 netmask: sa_len=0
        let zero_mask: [u8; 4] = [0, libc::AF_INET as u8, 0, 0];
        assert_eq!(
            unsafe { read_sockaddr_ip(zero_mask.as_ptr().cast(), libc::AF_INET, true) },
            Some(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
        );

        // Compressed IPv6 /64 netmask: sa_len=16 (8B header + 8B prefix bytes)
        let mut v6_slash64 = [0u8; 16];
        v6_slash64[0] = 16;
        v6_slash64[1] = libc::AF_INET6 as u8;
        v6_slash64[8..16].fill(0xff);
        assert_eq!(
            unsafe { read_sockaddr_ip(v6_slash64.as_ptr().cast(), libc::AF_INET6, true) },
            Some(IpAddr::V6(Ipv6Addr::new(
                0xffff, 0xffff, 0xffff, 0xffff, 0, 0, 0, 0
            )))
        );
    }
}
