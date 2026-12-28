//! A deliberately narrow privileged protocol: physical NIC ranks only, with a
//! seven second lease. No request accepts commands, paths or persistent settings.
use super::util;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    io,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{UnixListener, UnixStream},
    sync::{Semaphore, mpsc, oneshot},
    time::timeout,
};
use tokio_util::sync::CancellationToken;
pub const FIRST: u32 = 1;
// macOS Never excludes default traffic while preserving ordinary subnet-local
// access. Scoped (4) would also require every LAN client to bind its interface,
// breaking diagnostic adapters, NAS access and captive-portal discovery.
// https://github.com/apple-oss-distributions/configd/blob/main/SystemConfiguration.fproj/SCNetworkConfigurationPrivate.h
pub const NEVER: u32 = 3;
pub const LEASE_TIME: Duration = Duration::from_secs(7);
#[derive(Clone, Debug, Default, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Plan {
    #[serde(
        default,
        deserialize_with = "nullable_string",
        skip_serializing_if = "String::is_empty"
    )]
    pub fallback: String,
    #[serde(
        default,
        deserialize_with = "nullable_strings",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub failed: Vec<String>,
}
fn nullable_string<'de, D: serde::Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    Ok(Option::<String>::deserialize(d)?.unwrap_or_default())
}
fn nullable_strings<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
    Ok(Option::<Vec<String>>::deserialize(d)?.unwrap_or_default())
}
#[derive(Deserialize, Serialize)]
struct Response {
    ok: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    error: String,
}
pub trait Assertion {
    fn set(&mut self, rank: u32) -> io::Result<()>;
    fn matches_rank(&self, _rank: u32) -> bool {
        true
    }
    fn close(&mut self) -> io::Result<()>;
}
struct Held {
    assertion: Box<dyn Assertion>,
    rank: u32,
}
pub struct Lease<F: FnMut(&str, u32) -> io::Result<Box<dyn Assertion>>> {
    open: F,
    held: BTreeMap<String, Held>,
    deadline: Option<Instant>,
}
impl<F: FnMut(&str, u32) -> io::Result<Box<dyn Assertion>>> Lease<F> {
    pub fn new(open: F) -> Self {
        Self {
            open,
            held: BTreeMap::new(),
            deadline: None,
        }
    }
    pub fn renew(&mut self, plan: Plan, now: Instant) -> io::Result<()> {
        if plan.failed.len() > 32
            || plan.failed.is_empty() != plan.fallback.is_empty()
            || plan.failed.contains(&plan.fallback)
        {
            return Err(io::Error::other("invalid interface rank plan"));
        }
        let mut target = BTreeMap::new();
        let mut order = Vec::new();
        if !plan.fallback.is_empty() {
            target.insert(plan.fallback.clone(), FIRST);
            order.push(plan.fallback);
        }
        for device in plan.failed {
            if device.is_empty() || target.insert(device.clone(), NEVER).is_some() {
                return Err(io::Error::other("duplicate or empty interface"));
            }
            order.push(device);
        }
        self.apply(target, order, now)
    }
    fn apply(
        &mut self,
        target: BTreeMap<String, u32>,
        order: Vec<String>,
        now: Instant,
    ) -> io::Result<()> {
        let mut added: BTreeMap<String, Held> = BTreeMap::new();
        let mut changed = Vec::new();
        let applying_new_plan = !target.is_empty();
        for device in order {
            let rank = target[&device];
            let result = if let Some(old) = self.held.get_mut(&device) {
                if old.rank != rank || !old.assertion.matches_rank(rank) {
                    old.assertion.set(rank).map(|_| {
                        changed.push(device.clone());
                    })
                } else {
                    Ok(())
                }
            } else {
                (self.open)(&device, rank).map(|assertion| {
                    added.insert(device.clone(), Held { assertion, rank });
                    changed.push(device.clone());
                })
            };
            if let Err(cause) = result {
                let mut errors = vec![cause.to_string()];
                for dev in changed.iter().rev() {
                    let undo = if let Some(old) = self.held.get_mut(dev) {
                        old.assertion.set(old.rank)
                    } else {
                        added.get_mut(dev).unwrap().assertion.close()
                    };
                    if let Err(e) = undo {
                        errors.push(e.to_string());
                    }
                }
                return Err(io::Error::other(errors.join("; ")));
            }
        }
        let mut errors = Vec::new();
        for dev in self.held.keys().cloned().collect::<Vec<_>>() {
            if !target.contains_key(&dev)
                && let Err(e) = self.held.remove(&dev).unwrap().assertion.close()
            {
                if applying_new_plan {
                    eprintln!(
                        "routeassert: ignoring obsolete assertion close error for {dev}: {e}"
                    );
                } else {
                    errors.push(e.to_string());
                }
            }
        }
        for (dev, rank) in target {
            if let Some(old) = self.held.get_mut(&dev) {
                old.rank = rank;
            } else {
                self.held.insert(dev.clone(), added.remove(&dev).unwrap());
            }
        }
        self.deadline = if self.held.is_empty() {
            None
        } else {
            Some(now + LEASE_TIME)
        };
        if errors.is_empty() {
            Ok(())
        } else {
            Err(io::Error::other(errors.join("; ")))
        }
    }
    pub fn expire(&mut self, now: Instant) -> io::Result<()> {
        if self.deadline.is_some_and(|d| now >= d) {
            self.close()
        } else {
            Ok(())
        }
    }
    pub fn close(&mut self) -> io::Result<()> {
        self.apply(BTreeMap::new(), Vec::new(), Instant::now())
    }
}
impl<F: FnMut(&str, u32) -> io::Result<Box<dyn Assertion>>> Drop for Lease<F> {
    fn drop(&mut self) {
        let _ = self.close();
    }
}
pub fn socket_path(uid: u32) -> PathBuf {
    PathBuf::from(format!(
        "/var/run/io.github.korisame.smartlb-route-{uid}.sock"
    ))
}
pub fn legacy_socket_path(uid: u32) -> PathBuf {
    PathBuf::from(format!("/var/run/com.shaun.smartlb-route-{uid}.sock"))
}
pub fn active_socket_path(uid: u32) -> PathBuf {
    let primary = socket_path(uid);
    if primary.exists() {
        return primary;
    }
    let legacy = legacy_socket_path(uid);
    if legacy.exists() {
        return legacy;
    }
    primary
}
pub async fn client(plan: Plan) -> io::Result<()> {
    // SAFETY: getuid reads the caller's real UID and has no pointer arguments.
    client_at(&active_socket_path(unsafe { libc::getuid() }), plan).await
}
pub async fn client_at(path: &Path, plan: Plan) -> io::Result<()> {
    let mut conn = timeout(Duration::from_millis(500), UnixStream::connect(path))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "rank helper connect timeout"))??;
    timeout(Duration::from_secs(1), async {
        let mut data = serde_json::to_vec(&plan)?;
        data.push(b'\n');
        conn.write_all(&data).await?;
        let response: Response = serde_json::from_slice(&read_line(&mut conn).await?)?;
        if response.ok {
            Ok(())
        } else {
            Err(io::Error::other(format!("rank helper: {}", response.error)))
        }
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "rank helper request timeout"))?
}
const MAX_LINE: usize = 4096;
const MAX_CONCURRENT_CLIENTS: usize = 16;

pub async fn read_line<R: tokio::io::AsyncRead + Unpin>(reader: &mut R) -> io::Result<Vec<u8>> {
    let mut result = Vec::new();
    let mut limited = BufReader::with_capacity(1024, reader).take((MAX_LINE + 1) as u64);
    let n = limited.read_until(b'\n', &mut result).await?;
    if n == 0 || !result.ends_with(b"\n") {
        if result.len() >= MAX_LINE {
            return Err(io::Error::other("request too large"));
        }
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "unexpected eof",
        ));
    }
    result.pop();
    if result.len() >= MAX_LINE {
        return Err(io::Error::other("request too large"));
    }
    Ok(result)
}
async fn serve_connection(
    mut conn: UnixStream,
    tx: mpsc::Sender<(Plan, oneshot::Sender<io::Result<()>>)>,
    stop: CancellationToken,
) {
    let result = timeout(Duration::from_secs(1), async {
        let data = read_line(&mut conn).await?;
        serde_json::from_slice::<Plan>(&data).map_err(io::Error::other)
    })
    .await;
    let error = match result {
        Ok(Ok(plan)) => {
            let (reply_tx, reply_rx) = oneshot::channel();
            tokio::select! {
                _ = stop.cancelled() => "helper shutting down".into(),
                sent = timeout(Duration::from_secs(1), tx.send((plan, reply_tx))) => match sent {
                    Ok(Ok(())) => match timeout(Duration::from_secs(1), reply_rx).await {
                        Ok(Ok(Ok(()))) => String::new(),
                        Ok(Ok(Err(e))) => e.to_string(),
                        Ok(Err(_)) => "helper lease loop stopped".into(),
                        Err(_) => "request deadline".into(),
                    },
                    Ok(Err(_)) => "helper lease loop stopped".into(),
                    Err(_) => "request deadline".into(),
                }
            }
        }
        Ok(Err(e)) => e.to_string(),
        Err(_) => "request deadline".into(),
    };
    let response = Response {
        ok: error.is_empty(),
        error,
    };
    if let Ok(mut data) = serde_json::to_vec(&response) {
        data.push(b'\n');
        let _ = timeout(Duration::from_millis(100), conn.write_all(&data)).await;
    }
}
pub async fn handle<F: FnMut(&str, u32) -> io::Result<Box<dyn Assertion>>>(
    mut conn: UnixStream,
    lease: &mut Lease<F>,
) {
    let result = timeout(Duration::from_secs(1), async {
        let data = read_line(&mut conn).await?;
        let plan: Plan = serde_json::from_slice(&data)?;
        lease.renew(plan, Instant::now())
    })
    .await;
    let error = match result {
        Ok(Ok(())) => String::new(),
        Ok(Err(e)) => e.to_string(),
        Err(_) => "request deadline".into(),
    };
    let response = Response {
        ok: error.is_empty(),
        error,
    };
    if let Ok(mut data) = serde_json::to_vec(&response) {
        data.push(b'\n');
        let _ = timeout(Duration::from_millis(100), conn.write_all(&data)).await;
    }
}

pub async fn serve(uid: u32) -> io::Result<()> {
    // SAFETY: geteuid reads process credentials without touching any memory.
    if unsafe { libc::geteuid() } != 0 || uid < 501 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "requires root and a regular user UID",
        ));
    }
    let path = socket_path(uid);
    let stop = CancellationToken::new();
    let signal_stop = stop.clone();
    tokio::spawn(async move {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("SIGTERM handler");
        tokio::select! {_=term.recv()=>{},_=tokio::signal::ctrl_c()=>{}}
        signal_stop.cancel();
    });
    serve_at(&path, Some(uid), native_open, stop).await
}
struct SocketCleanup {
    path: PathBuf,
    dev: u64,
    ino: u64,
}
impl Drop for SocketCleanup {
    fn drop(&mut self) {
        use std::os::unix::fs::MetadataExt;
        if std::fs::symlink_metadata(&self.path)
            .is_ok_and(|m| m.dev() == self.dev && m.ino() == self.ino)
        {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}
pub async fn serve_at<F: FnMut(&str, u32) -> io::Result<Box<dyn Assertion>>>(
    path: &Path,
    owner: Option<u32>,
    open: F,
    stop: CancellationToken,
) -> io::Result<()> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
    // A separate stable inode excludes concurrent root instances even while a
    // stale socket is being tested and replaced.
    let lock_dir = path
        .parent()
        .ok_or_else(|| io::Error::other("socket has no parent"))?;
    let lock_name = path.file_name().unwrap().to_string_lossy();
    // /var/run's permissions must never be changed by a helper.
    let lock_path = lock_dir.join(format!("{lock_name}.lock"));
    use std::os::unix::{fs::OpenOptionsExt, io::AsRawFd};
    let lock = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(lock_path)?;
    // SAFETY: lock owns this live descriptor until serve_at returns. A stable
    // inode preserves mutual exclusion across stale-socket replacement.
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(io::Error::other("helper already active"));
    }
    match std::fs::symlink_metadata(path) {
        Ok(m) => {
            if !m.file_type().is_socket() {
                return Err(io::Error::other("refusing non-socket path"));
            }
            if timeout(Duration::from_millis(200), UnixStream::connect(path))
                .await
                .is_ok_and(|r| r.is_ok())
            {
                return Err(io::Error::other("helper already active"));
            }
            std::fs::remove_file(path)?;
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    // No await occurs inside this small process-global umask window. The
    // helper's other task handles signals only and never creates files.
    struct Umask(libc::mode_t);
    impl Drop for Umask {
        fn drop(&mut self) {
            // SAFETY: restore the exact mask saved for this synchronous scope.
            unsafe {
                libc::umask(self.0);
            }
        }
    }
    let listener = {
        // SAFETY: umask takes a mode value, retains no pointers.
        let mask = Umask(unsafe { libc::umask(0o077) });
        let result = UnixListener::bind(path);
        drop(mask);
        result?
    };
    let m = std::fs::symlink_metadata(path)?;
    let _cleanup = SocketCleanup {
        path: path.into(),
        dev: m.dev(),
        ino: m.ino(),
    };
    if let Some(uid) = owner {
        let path_c = std::ffi::CString::new(path.as_os_str().as_encoded_bytes())
            .map_err(io::Error::other)?; // SAFETY: the NUL-terminated path remains live; gid -1 preserves the group.
        if unsafe { libc::chown(path_c.as_ptr(), uid, u32::MAX) } != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    let mut lease = Lease::new(open);
    let mut tick = tokio::time::interval(Duration::from_millis(250));
    let semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_CLIENTS));
    let (tx_plan, mut rx_plan) =
        mpsc::channel::<(Plan, oneshot::Sender<io::Result<()>>)>(MAX_CONCURRENT_CLIENTS);
    loop {
        tokio::select! {
            _ = stop.cancelled() => return lease.close(),
            _ = tick.tick() => {
                if let Err(e) = lease.expire(Instant::now()) {
                    eprintln!("lease cleanup: {e}");
                }
            }
            Some((plan, reply)) = rx_plan.recv() => {
                let res = lease.renew(plan, Instant::now());
                let _ = reply.send(res);
            }
            accepted = listener.accept() => {
                let (conn, _) = match accepted {
                    Ok(pair) => pair,
                    Err(e) => {
                        match e.raw_os_error() {
                            Some(
                                libc::ECONNABORTED
                                    | libc::ECONNRESET
                                    | libc::ENOTCONN
                                    | libc::EINTR,
                            ) => {}
                            Some(libc::EMFILE | libc::ENFILE) => {
                                eprintln!("route helper accept resource limit: {e}");
                                tokio::time::sleep(Duration::from_millis(50)).await;
                            }
                            _ => {
                                eprintln!("route helper accept error: {e}");
                                tokio::time::sleep(Duration::from_millis(10)).await;
                            }
                        }
                        continue;
                    }
                };
                if let Some(uid) = owner {
                    match conn.peer_cred() {
                        Ok(cred) if cred.uid() == uid => {}
                        Ok(_) => continue,
                        Err(e) => {
                            if !matches!(
                                e.raw_os_error(),
                                Some(libc::ENOTCONN | libc::ECONNRESET | libc::ECONNABORTED)
                            ) {
                                eprintln!("route helper peer_cred error: {e}");
                            }
                            continue;
                        }
                    }
                    if !peer_executable_allowed(&conn) {
                        eprintln!("route helper rejected unauthorized peer executable");
                        continue;
                    }
                }
                let Ok(permit) = semaphore.clone().try_acquire_owned() else {
                    continue;
                };
                let tx = tx_plan.clone();
                let stop_conn = stop.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    serve_connection(conn, tx, stop_conn).await;
                });
            }
        }
    }
}

#[cfg(target_os = "macos")]
fn peer_executable_allowed(conn: &UnixStream) -> bool {
    use std::os::unix::{ffi::OsStrExt, io::AsRawFd};
    const SOL_LOCAL: libc::c_int = 0;
    const LOCAL_PEERPID: libc::c_int = 0x002;
    let mut pid: libc::pid_t = 0;
    let mut len = std::mem::size_of::<libc::pid_t>() as libc::socklen_t;
    // SAFETY: `pid` and `len` are valid initialized stack storage matching `socklen_t`.
    let rc = unsafe {
        libc::getsockopt(
            conn.as_raw_fd(),
            SOL_LOCAL,
            LOCAL_PEERPID,
            (&mut pid as *mut libc::pid_t).cast(),
            &mut len,
        )
    };
    if rc != 0 || pid <= 0 {
        return false;
    }
    let mut buf = [0u8; 4096];
    // SAFETY: `buf` is valid writable storage of `buf.len()` bytes.
    let n = unsafe { libc::proc_pidpath(pid, buf.as_mut_ptr().cast(), buf.len() as u32) };
    if n <= 0 || n as usize > buf.len() {
        return false;
    }
    let path = Path::new(std::ffi::OsStr::from_bytes(&buf[..n as usize]));
    #[cfg(test)]
    if let Ok(self_exe) = std::env::current_exe()
        && path == self_exe
    {
        return true;
    }
    matches!(
        path.file_name().and_then(|s| s.to_str()),
        Some("smartlb-native-supervisor" | "smartlbctl")
    )
}

#[cfg(not(target_os = "macos"))]
fn peer_executable_allowed(_conn: &UnixStream) -> bool {
    true
}

fn validate_device(device: &str, rank: u32) -> io::Result<()> {
    if rank != FIRST && rank != NEVER {
        return Err(io::Error::other("invalid rank"));
    }
    if device.is_empty()
        || device.len() >= libc::IF_NAMESIZE
        || device.bytes().any(|c| !c.is_ascii_alphanumeric())
    {
        return Err(io::Error::other("invalid physical interface"));
    }
    if [
        "lo", "utun", "ppp", "ipsec", "gif", "stf", "awdl", "llw", "anpi", "ap", "vmnet", "vmenet",
        "vboxnet", "bridge", "feth", "vlan", "bond", "pktap", "iptap",
    ]
    .iter()
    .any(|p| device.starts_with(p))
    {
        return Err(io::Error::other("virtual interface denied"));
    }
    let addressed = util::addresses()?.iter().any(|a| {
        a.name == device
            && util::up(a)
            && a.flags & libc::IFF_LOOPBACK as u32 == 0
            && matches!(a.ip,std::net::IpAddr::V4(ip) if !ip.is_link_local())
    });
    if !addressed {
        return Err(io::Error::other("DHCP interface not ready"));
    }
    Ok(())
}
pub fn native_open(device: &str, rank: u32) -> io::Result<Box<dyn Assertion>> {
    validate_device(device, rank)?;
    native::open(device, rank)
}
#[cfg(target_os = "macos")]
mod native {
    use super::*;
    use std::ffi::{CStr, c_char, c_void};
    type Ref = *const c_void;
    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        fn CFArrayGetCount(a: Ref) -> isize;
        fn CFArrayGetValueAtIndex(a: Ref, n: isize) -> Ref;
        fn CFStringGetCString(a: Ref, b: *mut c_char, n: isize, encoding: u32) -> u8;
        fn CFRetain(a: Ref) -> Ref;
        fn CFRelease(a: Ref);
    }
    #[link(name = "SystemConfiguration", kind = "framework")]
    unsafe extern "C" {
        fn SCNetworkInterfaceCopyAll() -> Ref;
        fn SCNetworkInterfaceGetBSDName(a: Ref) -> Ref;
        fn SCNetworkInterfaceSetPrimaryRank(a: Ref, rank: u32) -> u8;
        fn SCNetworkInterfaceGetPrimaryRank(a: Ref) -> u32;
    }
    struct Native {
        device: String,
        reference: Ref,
    }
    impl Assertion for Native {
        fn set(&mut self, rank: u32) -> io::Result<()> {
            if rank != 0 {
                validate_device(&self.device, rank)?;
            }
            // SAFETY: reference is retained until close; the SPI changes only this assertion.
            if self.reference.is_null()
                || unsafe {
                    SCNetworkInterfaceSetPrimaryRank(self.reference, rank) == 0
                        || SCNetworkInterfaceGetPrimaryRank(self.reference) != rank
                }
            {
                return Err(io::Error::other(
                    "macOS rejected interface rank assertion (root required)",
                ));
            }
            Ok(())
        }
        fn matches_rank(&self, rank: u32) -> bool {
            !self.reference.is_null()
                && unsafe { SCNetworkInterfaceGetPrimaryRank(self.reference) == rank }
        }
        fn close(&mut self) -> io::Result<()> {
            if self.reference.is_null() {
                return Ok(());
            }
            let result = self.set(0);
            unsafe {
                CFRelease(self.reference);
            }
            self.reference = std::ptr::null();
            if result.is_err()
                && util::addresses()
                    .map(|addrs| !addrs.iter().any(|a| a.name == self.device))
                    .unwrap_or(false)
            {
                eprintln!(
                    "routeassert: cleared vanished interface {} rank reference",
                    self.device
                );
                return Ok(());
            }
            result.map_err(|_| io::Error::other("rank clear failed; assertion reference released"))
        }
    }
    impl Drop for Native {
        fn drop(&mut self) {
            let _ = self.close();
        }
    }
    pub fn open(device: &str, rank: u32) -> io::Result<Box<dyn Assertion>> {
        // SAFETY: Copy returns a retained CFArray; borrowed elements remain
        // valid during traversal and the selected element is separately retained.
        let all = unsafe { SCNetworkInterfaceCopyAll() };
        if all.is_null() {
            return Err(io::Error::other("physical interface not found"));
        }
        let mut found = std::ptr::null();
        for n in 0..unsafe { CFArrayGetCount(all) } {
            let interface = unsafe { CFArrayGetValueAtIndex(all, n) };
            let name = unsafe { SCNetworkInterfaceGetBSDName(interface) };
            let mut buffer = [0i8; 128];
            if !name.is_null()
                && unsafe { CFStringGetCString(name, buffer.as_mut_ptr(), 128, 0x08000100) } != 0
                && unsafe { CStr::from_ptr(buffer.as_ptr()) }.to_bytes() == device.as_bytes()
            {
                found = unsafe { CFRetain(interface) };
                break;
            }
        }
        unsafe {
            CFRelease(all);
        }
        if found.is_null() {
            return Err(io::Error::other("physical interface not found"));
        }
        // SAFETY: `found` is retained from SCNetworkInterfaceCopyAll; apply the
        // initial rank before wrapping it in `Native` so Drop never clears an
        // unowned existing assertion if the initial set fails.
        let status = unsafe { SCNetworkInterfaceSetPrimaryRank(found, rank) };
        if status == 0 {
            unsafe {
                CFRelease(found);
            }
            return Err(io::Error::other("initial rank assertion failed"));
        }
        Ok(Box::new(Native {
            device: device.into(),
            reference: found,
        }))
    }
}
#[cfg(not(target_os = "macos"))]
mod native {
    use super::*;
    pub fn open(_: &str, _: u32) -> io::Result<Box<dyn Assertion>> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "macOS interface ranks unavailable",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{cell::RefCell, rc::Rc};
    #[derive(Default)]
    struct Record {
        events: Vec<(String, u32)>,
    }
    struct Fake {
        device: String,
        record: Rc<RefCell<Record>>,
    }
    impl Assertion for Fake {
        fn set(&mut self, r: u32) -> io::Result<()> {
            self.record
                .borrow_mut()
                .events
                .push((self.device.clone(), r));
            Ok(())
        }
        fn close(&mut self) -> io::Result<()> {
            self.set(0)
        }
    }
    #[test]
    fn transaction_order_rollback_and_expiry() {
        let r = Rc::new(RefCell::new(Record::default()));
        let records = r.clone();
        let mut l = Lease::new(move |d, r| {
            if d == "denied" {
                return Err(io::Error::other("denied"));
            }
            records.borrow_mut().events.push((d.into(), r));
            Ok(Box::new(Fake {
                device: d.into(),
                record: records.clone(),
            }) as Box<dyn Assertion>)
        });
        let now = Instant::now();
        l.renew(
            Plan {
                fallback: "wifi".into(),
                failed: vec!["phone".into()],
            },
            now,
        )
        .unwrap();
        assert_eq!(
            r.borrow().events,
            vec![("wifi".into(), FIRST), ("phone".into(), NEVER)]
        );
        assert!(
            l.renew(
                Plan {
                    fallback: "phone".into(),
                    failed: vec!["wifi".into(), "new".into(), "denied".into()]
                },
                now + Duration::from_secs(1)
            )
            .is_err()
        );
        assert_eq!(l.deadline, Some(now + LEASE_TIME));
        assert_eq!(l.held["wifi"].rank, FIRST);
        assert_eq!(l.held["phone"].rank, NEVER);
        assert!(r.borrow().events.contains(&("new".into(), 0)));
        l.expire(now + LEASE_TIME - Duration::from_nanos(1))
            .unwrap();
        assert_eq!(l.held.len(), 2);
        l.expire(now + LEASE_TIME).unwrap();
        assert!(l.held.is_empty());
    }
    #[test]
    fn invalid_plans_and_strict_wire_never_mutate() {
        let mut l = Lease::new(|_, _| panic!("invalid plan reached opener"));
        for p in [
            Plan {
                fallback: "wifi".into(),
                failed: vec![],
            },
            Plan {
                fallback: String::new(),
                failed: vec!["p".into()],
            },
            Plan {
                fallback: "wifi".into(),
                failed: vec!["wifi".into()],
            },
            Plan {
                fallback: "wifi".into(),
                failed: vec!["p".into(), "p".into()],
            },
            Plan {
                fallback: "wifi".into(),
                failed: vec![String::new()],
            },
        ] {
            assert!(l.renew(p, Instant::now()).is_err());
        }
        for data in [b"{\"command\":\"shell\"}".as_slice(), b"{} {}"] {
            assert!(serde_json::from_slice::<Plan>(data).is_err());
        }
    }
    #[tokio::test]
    async fn quarantine_wire_plan_preserves_unbound_subnet_access() {
        let records = Rc::new(RefCell::new(Record::default()));
        let observed = records.clone();
        let mut lease = Lease::new(move |device, rank| {
            observed.borrow_mut().events.push((device.into(), rank));
            Ok(Box::new(Fake {
                device: device.into(),
                record: observed.clone(),
            }) as Box<dyn Assertion>)
        });
        let (server, mut client) = UnixStream::pair().unwrap();
        let request = async {
            // A healthy tether carries WAN traffic while Wi-Fi and a local
            // diagnostic Ethernet network have failed Internet probes.
            client
                .write_all(b"{\"fallback\":\"en7\",\"failed\":[\"en0\",\"en8\"]}\n")
                .await
                .unwrap();
            let response = read_line(&mut client).await.unwrap();
            assert!(serde_json::from_slice::<Response>(&response).unwrap().ok);
        };
        tokio::join!(handle(server, &mut lease), request);
        // Independent macOS SPI contract: First=1 selects the WAN fallback;
        // Never=3 excludes default traffic but preserves unbound subnet access.
        // Scoped=4 would also hide the local network from ordinary applications.
        assert_eq!(
            records.borrow().events,
            vec![("en7".into(), 1), ("en0".into(), 3), ("en8".into(), 3)]
        );
        records.borrow_mut().events.clear();
        lease.expire(Instant::now() + LEASE_TIME).unwrap();
        assert_eq!(
            records.borrow().events,
            vec![("en0".into(), 0), ("en7".into(), 0), ("en8".into(), 0)]
        );
    }
    #[tokio::test]
    async fn bounded_socket_requests() {
        for request in [
            "{\"command\":\"shell\"}\n".into(),
            "{} {}\n".into(),
            format!("{}\n", "a".repeat(4096)),
        ] {
            let (server, mut client) = UnixStream::pair().unwrap();
            let mut lease = Lease::new(|_, _| panic!("bad request mutated ranks"));
            let test = async {
                client.write_all(request.as_bytes()).await.unwrap();
                let b = read_line(&mut client).await.unwrap();
                assert!(!serde_json::from_slice::<Response>(&b).unwrap().ok);
            };
            tokio::join!(handle(server, &mut lease), test);
        }
    }
    #[tokio::test]
    async fn socket_singleton_and_inode_cleanup_are_owned() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir_in("/tmp").unwrap();
        let path = d.path().join("rank.sock");
        let stop = CancellationToken::new();
        let server = serve_at(
            &path,
            None,
            |_, _| panic!("empty plan never opens ranks"),
            stop.clone(),
        );
        let client = async {
            for _ in 0..100 {
                if path.exists() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            assert_eq!(
                std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
            client_at(&path, Plan::default()).await.unwrap();
            assert!(
                serve_at(
                    &path,
                    None,
                    |_, _| panic!("second helper opened ranks"),
                    CancellationToken::new()
                )
                .await
                .is_err()
            );
            std::fs::remove_file(&path).unwrap();
            let replacement = UnixListener::bind(&path).unwrap();
            stop.cancel();
            replacement
        };
        let (result, replacement) = tokio::join!(server, client);
        result.unwrap();
        assert!(path.exists(), "cleanup removed a replacement socket inode");
        drop(replacement);
    }
    #[tokio::test]
    async fn owner_filter_premature_disconnects_and_stalled_clients_do_not_starve_or_crash() {
        use std::sync::{Arc as StdArc, Mutex as StdMutex};
        let d = tempfile::tempdir_in("/tmp").unwrap();
        let path = d.path().join("resilient.sock");
        let stop = CancellationToken::new();
        let uid = unsafe { libc::geteuid() };
        let events = StdArc::new(StdMutex::new(Vec::<(String, u32)>::new()));
        struct SharedFake {
            device: String,
            events: StdArc<StdMutex<Vec<(String, u32)>>>,
        }
        impl Assertion for SharedFake {
            fn set(&mut self, r: u32) -> io::Result<()> {
                self.events.lock().unwrap().push((self.device.clone(), r));
                Ok(())
            }
            fn close(&mut self) -> io::Result<()> {
                self.set(0)
            }
        }
        let opener_events = events.clone();
        let server = serve_at(
            &path,
            Some(uid),
            move |dev, rank| {
                opener_events.lock().unwrap().push((dev.into(), rank));
                Ok(Box::new(SharedFake {
                    device: dev.into(),
                    events: opener_events.clone(),
                }))
            },
            stop.clone(),
        );
        let client = async {
            for _ in 0..100 {
                if path.exists() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            // Stalled client that connects, writes partial JSON, and sits silent.
            let mut stalled = UnixStream::connect(&path).await.unwrap();
            stalled.write_all(b"{\"fallback\":").await.unwrap();
            // 25 premature disconnects (connect and immediately drop/abort).
            for _ in 0..25 {
                if let Ok(s) = UnixStream::connect(&path).await {
                    drop(s);
                }
            }
            // Valid owned request must still succeed while stalled client is open.
            client_at(
                &path,
                Plan {
                    fallback: "en0".into(),
                    failed: vec!["en7".into()],
                },
            )
            .await
            .unwrap();
            drop(stalled);
            stop.cancel();
        };
        let (result, _) = tokio::join!(server, client);
        result.unwrap();
        let log = events.lock().unwrap().clone();
        assert!(log.contains(&("en0".into(), FIRST)));
        assert!(log.contains(&("en7".into(), NEVER)));
        assert!(log.contains(&("en0".into(), 0)));
        assert!(log.contains(&("en7".into(), 0)));
    }
    #[test]
    fn wake_rank_drift_vanished_close_and_virtual_device_rejection() {
        use std::cell::Cell;
        struct FlakyRankFake {
            device: String,
            fail_close: bool,
            drifted: Rc<Cell<bool>>,
            record: Rc<RefCell<Record>>,
        }
        impl Assertion for FlakyRankFake {
            fn set(&mut self, r: u32) -> io::Result<()> {
                self.record
                    .borrow_mut()
                    .events
                    .push((self.device.clone(), r));
                if r != 0 {
                    self.drifted.set(false);
                }
                Ok(())
            }
            fn matches_rank(&self, _rank: u32) -> bool {
                !self.drifted.get()
            }
            fn close(&mut self) -> io::Result<()> {
                if self.fail_close {
                    Err(io::Error::new(io::ErrorKind::NotFound, "device unplugged"))
                } else {
                    self.set(0)
                }
            }
        }
        let records = Rc::new(RefCell::new(Record::default()));
        let drifted = Rc::new(Cell::new(false));
        let rec_clone = records.clone();
        let drift_clone = drifted.clone();
        let mut lease = Lease::new(move |d, r| {
            rec_clone.borrow_mut().events.push((d.into(), r));
            Ok(Box::new(FlakyRankFake {
                device: d.into(),
                fail_close: d == "en8",
                drifted: if d == "en7" {
                    drift_clone.clone()
                } else {
                    Rc::new(Cell::new(false))
                },
                record: rec_clone.clone(),
            }) as Box<dyn Assertion>)
        });
        let now = Instant::now();
        lease
            .renew(
                Plan {
                    fallback: "en0".into(),
                    failed: vec!["en7".into(), "en8".into()],
                },
                now,
            )
            .unwrap();
        // Simulate sleep/wake resetting OS rank without Lease losing ownership.
        drifted.set(true);
        records.borrow_mut().events.clear();
        // Also remove vanished "en8" whose close fails; committed new plan must succeed!
        lease
            .renew(
                Plan {
                    fallback: "en0".into(),
                    failed: vec!["en7".into()],
                },
                now + Duration::from_secs(1),
            )
            .unwrap();
        assert_eq!(records.borrow().events, vec![("en7".into(), NEVER)]);
        assert!(!drifted.get());

        for dev in ["feth0", "vmenet0", "vlan0", "bond0", "pktap0", "iptap0"] {
            assert!(validate_device(dev, FIRST).is_err(), "{dev} must be denied");
        }
    }
}
