//! Fast, conservative macOS process attribution. Unrecognized output, denied
//! process inspection, ABI changes and ambiguous sockets fall back to lsof.
use super::Flow;
use std::{
    collections::{HashMap, HashSet, VecDeque},
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    process::Stdio,
    sync::{Arc, Mutex, OnceLock},
    time::{Duration, Instant},
};
use tokio::{io::AsyncReadExt, process::Command, sync::Semaphore};

const MAX_OUTPUT: u64 = 2 * 1024 * 1024;
const MAX_FLOWS: usize = 512;
#[cfg(test)]
const MAX_PROCESSES: usize = 128;
const MAX_FDS: usize = 4096;
const MAX_RECENT_PIDS: usize = 16;
const MAX_UID_PIDS: usize = 4096;
const PROC_UID_ONLY: u32 = 4;
const VERIFY_BUDGET: Duration = Duration::from_millis(60);
const FAST_LOOKUP_BUDGET: Duration = Duration::from_millis(8);

unsafe extern "C" {
    fn proc_listpids(
        r#type: u32,
        typeinfo: u32,
        buffer: *mut libc::c_void,
        buffersize: libc::c_int,
    ) -> libc::c_int;
}

static RECENT_PIDS: OnceLock<Mutex<VecDeque<i32>>> = OnceLock::new();

fn recent_pids() -> &'static Mutex<VecDeque<i32>> {
    RECENT_PIDS.get_or_init(|| Mutex::new(VecDeque::new()))
}

fn record_recent_pid(pid: i32) {
    if pid <= 0 {
        return;
    }
    let mut list = recent_pids().lock().unwrap_or_else(|e| e.into_inner());
    list.retain(|&p| p != pid);
    list.push_front(pid);
    while list.len() > MAX_RECENT_PIDS {
        list.pop_back();
    }
}

fn remove_recent_pid(pid: i32) {
    let mut list = recent_pids().lock().unwrap_or_else(|e| e.into_inner());
    list.retain(|&p| p != pid);
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Candidate {
    pid: i32,
    name_prefix: String,
}

fn address(value: &str) -> Option<SocketAddr> {
    let (ip, port) = value.rsplit_once('.')?;
    Some(SocketAddr::new(ip.parse().ok()?, port.parse().ok()?))
}

fn candidates(text: &str, listener: SocketAddr) -> HashMap<Flow, Candidate> {
    // Older macOS versions use a different verbose format. Never guess at it.
    if !text.lines().any(|line| line.contains("process:pid")) {
        return HashMap::new();
    }
    let mut result = HashMap::new();
    let mut ambiguous = HashSet::new();
    for line in text.lines() {
        let fields: Vec<_> = line.split_whitespace().collect();
        if fields.len() < 19
            || !matches!(fields[0], "tcp4" | "tcp6" | "tcp46")
            || fields[5] != "ESTABLISHED"
        {
            continue;
        }
        let Some(local) = address(fields[3]) else {
            continue;
        };
        let Some(remote) = address(fields[4]) else {
            continue;
        };
        if remote != listener || !local.ip().is_loopback() {
            continue;
        }
        let Some((end, pid)) = fields[10..].iter().enumerate().find_map(|(i, field)| {
            let (_, pid) = field.rsplit_once(':')?;
            let pid: i32 = pid.parse().ok()?;
            (pid > 0).then_some((i + 10, pid))
        }) else {
            continue;
        };
        // Eight fixed numeric/options fields follow the process column.
        if end + 9 != fields.len() {
            continue;
        }
        let label = fields[10..=end].join(" ");
        let Some((prefix, _)) = label.rsplit_once(':') else {
            continue;
        };
        if prefix.is_empty() || prefix == "?" || prefix.chars().any(char::is_control) {
            continue;
        }
        let flow = (local, remote);
        let candidate = Candidate {
            pid,
            name_prefix: prefix.into(),
        };
        if let Some(previous) = result.get(&flow)
            && previous != &candidate
        {
            result.remove(&flow);
            ambiguous.insert(flow);
        } else if !ambiguous.contains(&flow) {
            result.insert(flow, candidate);
        }
        if result.len() > MAX_FLOWS {
            return HashMap::new();
        }
    }
    result
}

async fn socket_snapshot() -> io::Result<Vec<u8>> {
    let mut child = Command::new("/usr/sbin/netstat")
        .args(["-anvW", "-p", "tcp"])
        .env("LC_ALL", "C")
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| io::Error::other("missing netstat output"))?;
    let mut output = Vec::new();
    stdout.take(MAX_OUTPUT + 1).read_to_end(&mut output).await?;
    if output.len() as u64 > MAX_OUTPUT || !child.wait().await?.success() {
        return Err(io::Error::other(
            "netstat snapshot unavailable or oversized",
        ));
    }
    Ok(output)
}

fn native_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(
        bytes.get(offset..offset + 4)?.try_into().ok()?,
    ))
}

// The following offsets and length are the public 64-bit macOS SDK layout of
// socket_fdinfo / socket_info / tcp_sockinfo in <sys/proc_info.h>. A changed
// length or any unfamiliar family/kind fails closed to the existing lsof path.
// Only byte slices are read; no Rust reference aliases the kernel-filled data.
fn socket_flow(bytes: &[u8]) -> Option<Flow> {
    if bytes.len() != 792 || native_u32(bytes, 256)? != 2 || native_u32(bytes, 344)? != 4 {
        return None;
    }
    let family = native_u32(bytes, 184)? as i32;
    let flags = *bytes.get(288)?;
    let read_ip = |offset| match family {
        libc::AF_INET if flags & 1 != 0 => Some(IpAddr::V4(Ipv4Addr::from(
            <[u8; 4]>::try_from(bytes.get(offset + 12..offset + 16)?).ok()?,
        ))),
        libc::AF_INET6 if flags & 2 != 0 => Some(IpAddr::V6(Ipv6Addr::from(
            <[u8; 16]>::try_from(bytes.get(offset..offset + 16)?).ok()?,
        ))),
        _ => None,
    };
    let port = |offset| {
        let raw = native_u32(bytes, offset)?;
        u16::try_from(raw).ok().map(u16::from_be)
    };
    Some((
        SocketAddr::new(read_ip(312)?, port(268)?),
        SocketAddr::new(read_ip(296)?, port(264)?),
    ))
}

fn process_name(pid: i32) -> Option<String> {
    let mut name = [0u8; 64];
    // SAFETY: the buffer is writable and remains live for the call. proc_name
    // copies the process's BSD name and does not retain the pointer.
    let len = unsafe { libc::proc_name(pid, name.as_mut_ptr().cast(), name.len() as u32) };
    let resolved = if (1..31).contains(&len) {
        std::str::from_utf8(&name[..len as usize])
            .ok()?
            .to_lowercase()
    } else {
        // proc_name's BSD name is capped at 31 bytes; fall back to proc_pidpath
        // basename before resorting to external lsof.
        let mut path_buf = [0u8; 4096];
        // SAFETY: path_buf owns 4096 writable bytes (`PROC_PIDPATHINFO_MAXSIZE`
        // on macOS) and does not outlive this synchronous libc call.
        let path_len =
            unsafe { libc::proc_pidpath(pid, path_buf.as_mut_ptr().cast(), path_buf.len() as u32) };
        if !(1..=path_buf.len() as i32).contains(&path_len) {
            return None;
        }
        let full_path = std::str::from_utf8(&path_buf[..path_len as usize]).ok()?;
        std::path::Path::new(full_path)
            .file_name()?
            .to_str()?
            .to_lowercase()
    };
    (!resolved.starts_with("smartlbd")).then_some(resolved)
}

fn verify_pid_flows(
    pid: i32,
    flows: Vec<(Flow, String)>,
    target: Option<Flow>,
    deadline: Instant,
    result: &mut HashMap<Flow, String>,
) {
    let started = Instant::now();
    let Some(name) = process_name(pid) else {
        return;
    };
    let wanted: HashSet<_> = flows
        .into_iter()
        .filter(|(_, prefix)| name.starts_with(&prefix.to_lowercase()))
        .map(|(flow, _)| flow)
        .collect();
    if wanted.is_empty() {
        return;
    }
    let mut fds: Vec<libc::proc_fdinfo> = (0..MAX_FDS)
        .map(|_| libc::proc_fdinfo {
            proc_fd: 0,
            proc_fdtype: 0,
        })
        .collect();
    let capacity = std::mem::size_of_val(fds.as_slice());
    // SAFETY: the vector owns capacity bytes of initialized writable
    // proc_fdinfo storage. The kernel does not retain its pointer.
    let length = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDLISTFDS,
            0,
            fds.as_mut_ptr().cast(),
            capacity as i32,
        )
    };
    if length <= 0
        || length as usize >= capacity
        || !(length as usize).is_multiple_of(std::mem::size_of::<libc::proc_fdinfo>())
    {
        return;
    }
    let mut matched = HashSet::new();
    for fd in fds
        .iter()
        .take(length as usize / std::mem::size_of::<libc::proc_fdinfo>())
    {
        if Instant::now() >= deadline {
            break;
        }
        if fd.proc_fdtype != libc::PROX_FDTYPE_SOCKET as u32 {
            continue;
        }
        let mut buffer = [0u64; 128];
        // SAFETY: buffer has 1024 aligned writable bytes; proc_pidfdinfo
        // copies data into it synchronously without retaining the pointer.
        let length = unsafe {
            libc::proc_pidfdinfo(
                pid,
                fd.proc_fd,
                3,
                buffer.as_mut_ptr().cast(),
                std::mem::size_of_val(&buffer) as i32,
            )
        };
        if length != 792 {
            continue;
        }
        // SAFETY: the kernel initialized exactly length bytes in buffer;
        // the byte view cannot outlive or mutate the owned buffer.
        let bytes =
            unsafe { std::slice::from_raw_parts(buffer.as_ptr().cast::<u8>(), length as usize) };
        if let Some(flow) = socket_flow(bytes)
            && wanted.contains(&flow)
            && matched.insert(flow)
            && (matched.len() == wanted.len()
                || (target == Some(flow) && started.elapsed() >= Duration::from_millis(10)))
        {
            break;
        }
    }
    // A PID may be recycled while the descriptor list is inspected.
    // Re-read its name before publishing any of this process's matches.
    if !matched.is_empty() && process_name(pid).as_deref() == Some(name.as_str()) {
        for flow in matched {
            result.insert(flow, name.clone());
        }
    }
}

fn inspect_pid_listener_flows(
    pid: i32,
    listener: SocketAddr,
    target: Flow,
    deadline: Instant,
) -> Option<(String, HashMap<Flow, String>, bool)> {
    let name = process_name(pid)?;
    let mut fds: Vec<libc::proc_fdinfo> = (0..MAX_FDS)
        .map(|_| libc::proc_fdinfo {
            proc_fd: 0,
            proc_fdtype: 0,
        })
        .collect();
    let capacity = std::mem::size_of_val(fds.as_slice());
    // SAFETY: the vector owns capacity bytes of initialized writable
    // proc_fdinfo storage. The kernel does not retain its pointer.
    let length = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDLISTFDS,
            0,
            fds.as_mut_ptr().cast(),
            capacity as i32,
        )
    };
    if length <= 0
        || length as usize >= capacity
        || !(length as usize).is_multiple_of(std::mem::size_of::<libc::proc_fdinfo>())
    {
        return Some((name, HashMap::new(), true));
    }
    let mut matched = Vec::new();
    let mut found_target = false;
    for fd in fds
        .iter()
        .take(length as usize / std::mem::size_of::<libc::proc_fdinfo>())
    {
        if Instant::now() >= deadline {
            break;
        }
        if fd.proc_fdtype != libc::PROX_FDTYPE_SOCKET as u32 {
            continue;
        }
        let mut buffer = [0u64; 128];
        // SAFETY: buffer has 1024 aligned writable bytes; proc_pidfdinfo
        // copies data into it synchronously without retaining the pointer.
        let length = unsafe {
            libc::proc_pidfdinfo(
                pid,
                fd.proc_fd,
                3,
                buffer.as_mut_ptr().cast(),
                std::mem::size_of_val(&buffer) as i32,
            )
        };
        if length != 792 {
            continue;
        }
        // SAFETY: the kernel initialized exactly length bytes in buffer;
        // the byte view cannot outlive or mutate the owned buffer.
        let bytes =
            unsafe { std::slice::from_raw_parts(buffer.as_ptr().cast::<u8>(), length as usize) };
        if let Some(flow) = socket_flow(bytes)
            && flow.1 == listener
            && flow.0.ip().is_loopback()
        {
            if flow == target {
                found_target = true;
            }
            matched.push(flow);
            if matched.len() >= MAX_FLOWS {
                break;
            }
        }
    }
    if !found_target {
        return Some((name, HashMap::new(), true));
    }
    // Re-read name before publishing matches to guard against PID recycling.
    if process_name(pid).as_deref() != Some(name.as_str()) {
        return None;
    }
    let mut flows = HashMap::with_capacity(matched.len());
    for flow in matched {
        flows.insert(flow, name.clone());
    }
    Some((name, flows, true))
}

pub(super) async fn fast_lookup(target: Flow) -> Option<HashMap<Flow, String>> {
    let pids: Vec<i32> = recent_pids()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .copied()
        .collect();
    if pids.is_empty() {
        return None;
    }
    static FAST_SLOT: OnceLock<Arc<Semaphore>> = OnceLock::new();
    let permit = FAST_SLOT
        .get_or_init(|| Arc::new(Semaphore::new(2)))
        .clone()
        .try_acquire_owned()
        .ok()?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let deadline = Instant::now() + FAST_LOOKUP_BUDGET;
        for pid in pids {
            if Instant::now() >= deadline {
                break;
            }
            match inspect_pid_listener_flows(pid, target.1, target, deadline) {
                None => {
                    remove_recent_pid(pid);
                }
                Some((_, flows, _)) if flows.contains_key(&target) => {
                    record_recent_pid(pid);
                    return Some(flows);
                }
                Some(_) => {}
            }
        }
        None
    })
    .await
    .ok()
    .flatten()
}

fn verified_for_targets(
    candidates: HashMap<Flow, Candidate>,
    target: Flow,
    extra_targets: &[Flow],
) -> HashMap<Flow, String> {
    let Some(target_candidate) = candidates.get(&target) else {
        return HashMap::new();
    };
    let deadline = Instant::now() + VERIFY_BUDGET;
    let mut target_pids = Vec::new();
    target_pids.push((target_candidate.pid, Some(target)));
    let mut seen_pids = HashSet::new();
    seen_pids.insert(target_candidate.pid);
    for extra in extra_targets {
        if let Some(cand) = candidates.get(extra)
            && seen_pids.insert(cand.pid)
        {
            target_pids.push((cand.pid, Some(*extra)));
        }
    }
    let mut by_pid: HashMap<i32, Vec<(Flow, String)>> = HashMap::new();
    for (flow, candidate) in candidates {
        if seen_pids.contains(&candidate.pid) {
            by_pid
                .entry(candidate.pid)
                .or_default()
                .push((flow, candidate.name_prefix));
        }
    }
    let mut result = HashMap::new();
    for (pid, primary_flow) in target_pids {
        if Instant::now() >= deadline {
            break;
        }
        if let Some(flows) = by_pid.remove(&pid) {
            let before = result.len();
            verify_pid_flows(pid, flows, primary_flow, deadline, &mut result);
            if result.len() > before {
                record_recent_pid(pid);
            }
        }
    }
    result
}

#[cfg(test)]
fn verified_for(candidates: HashMap<Flow, Candidate>, target: Flow) -> HashMap<Flow, String> {
    verified_for_targets(candidates, target, &[])
}

#[cfg(test)]
fn verified(candidates: HashMap<Flow, Candidate>) -> HashMap<Flow, String> {
    let deadline = Instant::now() + VERIFY_BUDGET;
    let mut by_pid: HashMap<i32, Vec<(Flow, String)>> = HashMap::new();
    for (flow, candidate) in candidates {
        by_pid
            .entry(candidate.pid)
            .or_default()
            .push((flow, candidate.name_prefix));
    }
    if by_pid.len() > MAX_PROCESSES {
        return HashMap::new();
    }
    let mut result = HashMap::new();
    for (pid, flows) in by_pid {
        if Instant::now() >= deadline {
            break;
        }
        verify_pid_flows(pid, flows, None, deadline, &mut result);
    }
    result
}

fn inspect_pid_for_targets(
    pid: i32,
    listener: SocketAddr,
    wanted: &HashSet<Flow>,
    deadline: Instant,
) -> Option<(String, HashMap<Flow, String>)> {
    let name = process_name(pid)?;
    let mut fds: Vec<libc::proc_fdinfo> = (0..MAX_FDS)
        .map(|_| libc::proc_fdinfo {
            proc_fd: 0,
            proc_fdtype: 0,
        })
        .collect();
    let capacity = std::mem::size_of_val(fds.as_slice());
    // SAFETY: the vector owns capacity bytes of initialized writable
    // proc_fdinfo storage. The kernel does not retain its pointer.
    let length = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDLISTFDS,
            0,
            fds.as_mut_ptr().cast(),
            capacity as i32,
        )
    };
    if length <= 0
        || length as usize >= capacity
        || !(length as usize).is_multiple_of(std::mem::size_of::<libc::proc_fdinfo>())
    {
        return None;
    }
    let mut matched = Vec::new();
    let mut hit_wanted = false;
    for fd in fds
        .iter()
        .take(length as usize / std::mem::size_of::<libc::proc_fdinfo>())
    {
        if Instant::now() >= deadline {
            break;
        }
        if fd.proc_fdtype != libc::PROX_FDTYPE_SOCKET as u32 {
            continue;
        }
        let mut buffer = [0u64; 128];
        // SAFETY: buffer has 1024 aligned writable bytes; proc_pidfdinfo
        // copies data into it synchronously without retaining the pointer.
        let length = unsafe {
            libc::proc_pidfdinfo(
                pid,
                fd.proc_fd,
                3,
                buffer.as_mut_ptr().cast(),
                std::mem::size_of_val(&buffer) as i32,
            )
        };
        if length != 792 {
            continue;
        }
        // SAFETY: the kernel initialized exactly length bytes in buffer;
        // the byte view cannot outlive or mutate the owned buffer.
        let bytes =
            unsafe { std::slice::from_raw_parts(buffer.as_ptr().cast::<u8>(), length as usize) };
        if let Some(flow) = socket_flow(bytes)
            && flow.1 == listener
            && flow.0.ip().is_loopback()
        {
            if wanted.contains(&flow) {
                hit_wanted = true;
            }
            matched.push(flow);
            if matched.len() >= MAX_FLOWS {
                break;
            }
        }
    }
    if !hit_wanted {
        return None;
    }
    // Guard against PID recycling while the descriptor table was inspected.
    if process_name(pid).as_deref() != Some(name.as_str()) {
        return None;
    }
    let mut flows = HashMap::with_capacity(matched.len());
    for flow in matched {
        flows.insert(flow, name.clone());
    }
    Some((name, flows))
}

fn scan_uid_processes(
    target: Flow,
    extra_targets: &[Flow],
    deadline: Instant,
) -> HashMap<Flow, String> {
    let mut pids = vec![0i32; MAX_UID_PIDS];
    let capacity = std::mem::size_of_val(pids.as_slice());
    // SAFETY: pids owns `capacity` writable bytes; getuid has no preconditions;
    // proc_listpids writes synchronously and does not retain the buffer pointer.
    let bytes = unsafe {
        proc_listpids(
            PROC_UID_ONLY,
            libc::getuid(),
            pids.as_mut_ptr().cast(),
            capacity as libc::c_int,
        )
    };
    if bytes <= 0 {
        return HashMap::new();
    }
    let count = (bytes as usize / std::mem::size_of::<i32>()).min(MAX_UID_PIDS);
    let self_pid = std::process::id() as i32;
    let mut wanted: HashSet<Flow> = HashSet::with_capacity(1 + extra_targets.len());
    wanted.insert(target);
    for &extra in extra_targets {
        if extra.1 == target.1 {
            wanted.insert(extra);
        }
    }
    let mut result = HashMap::new();
    // Kernel orders PROC_UID_ONLY newest PID first, so newly spawned clients
    // like curl/python are typically matched on the first iteration.
    for &pid in &pids[..count] {
        if wanted.is_empty() || Instant::now() >= deadline {
            break;
        }
        if pid <= 0 || pid == self_pid {
            continue;
        }
        if let Some((_, flows)) = inspect_pid_for_targets(pid, target.1, &wanted, deadline) {
            record_recent_pid(pid);
            for flow in flows.keys() {
                wanted.remove(flow);
            }
            result.extend(flows);
        }
    }
    result
}

pub(super) async fn snapshot(
    target: Flow,
    extra_targets: Vec<Flow>,
) -> io::Result<HashMap<Flow, String>> {
    // If an earlier blocking kernel query is still alive after its caller's
    // deadline, do not accumulate more background workers.
    static SLOT: OnceLock<Arc<Semaphore>> = OnceLock::new();
    let permit = SLOT
        .get_or_init(|| Arc::new(Semaphore::new(1)))
        .clone()
        .try_acquire_owned()
        .map_err(|_| io::Error::other("native attribution busy"))?;
    let extras_for_uid = extra_targets.clone();
    let uid_result = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        scan_uid_processes(target, &extras_for_uid, Instant::now() + VERIFY_BUDGET)
    })
    .await
    .map_err(|_| io::Error::other("native attribution task failed"))?;
    if uid_result.contains_key(&target) {
        return Ok(uid_result);
    }
    // Fallback for processes owned by another UID (or unreadable via libproc).
    let raw = socket_snapshot().await?;
    let text = std::str::from_utf8(&raw).map_err(|_| io::Error::other("invalid netstat output"))?;
    let candidates = candidates(text, target.1);
    if !candidates.contains_key(&target) {
        return Ok(HashMap::new());
    }
    let permit = SLOT
        .get_or_init(|| Arc::new(Semaphore::new(1)))
        .clone()
        .try_acquire_owned()
        .map_err(|_| io::Error::other("native attribution busy"))?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        verified_for_targets(candidates, target, &extra_targets)
    })
    .await
    .map_err(|_| io::Error::other("native attribution task failed"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_complete_established_loopback_pairs_with_unambiguous_pid_are_candidates() {
        let header = "Proto Recv-Q Send-Q Local Address Foreign Address (state) rxbytes txbytes rhiwat shiwat process:pid state options gencnt flags flags1 usecnt rtncnt fltrs\n";
        let row = |local: &str, remote: &str, state: &str, name: &str| {
            format!("tcp4 0 0 {local} {remote} {state} 1 2 3 4 {name} 00102 08 00 00 00 1 0 0\n")
        };
        let listener = "127.0.0.1:1080".parse().unwrap();
        let good = row(
            "127.0.0.1.40001",
            "127.0.0.1.1080",
            "ESTABLISHED",
            "App Name:123",
        );
        let unrelated = row("127.0.0.1.40002", "127.0.0.1.1081", "ESTABLISHED", "nc:124");
        let closed = row("127.0.0.1.40003", "127.0.0.1.1080", "CLOSE_WAIT", "nc:125");
        let parsed = candidates(&format!("{header}{good}{unrelated}{closed}"), listener);
        assert_eq!(parsed.len(), 1);
        let key = ("127.0.0.1:40001".parse().unwrap(), listener);
        assert_eq!(
            parsed[&key],
            Candidate {
                pid: 123,
                name_prefix: "App Name".into()
            }
        );
        let conflicting = row(
            "127.0.0.1.40001",
            "127.0.0.1.1080",
            "ESTABLISHED",
            "other:456",
        );
        assert!(candidates(&format!("{header}{good}{conflicting}{good}"), listener).is_empty());
        assert!(candidates(&good, listener).is_empty());
    }

    #[tokio::test]
    async fn native_pid_claim_must_still_own_the_exact_socket_in_both_families() {
        for (bind, host, family_option) in
            [("127.0.0.1:0", "127.0.0.1", "-4"), ("[::1]:0", "::1", "-6")]
        {
            let listener = match tokio::net::TcpListener::bind(bind).await {
                Ok(listener) => listener,
                Err(_) if family_option == "-6" => continue,
                Err(error) => panic!("IPv4 loopback test listener unavailable: {error}"),
            };
            let address = listener.local_addr().unwrap();
            let mut child = Command::new("/usr/bin/nc")
                .args([family_option, host, &address.port().to_string()])
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .kill_on_drop(true)
                .spawn()
                .unwrap();
            let (server, peer) = tokio::time::timeout(Duration::from_secs(3), listener.accept())
                .await
                .unwrap()
                .unwrap();
            let flow = (peer, address);
            let candidate = Candidate {
                pid: child.id().unwrap() as i32,
                name_prefix: "nc".into(),
            };
            let claims = HashMap::from([(flow, candidate.clone())]);
            assert_eq!(
                verified(claims.clone()).get(&flow).map(String::as_str),
                Some("nc")
            );
            let mut other = Command::new("/usr/bin/nc")
                .args([family_option, host, &address.port().to_string()])
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .kill_on_drop(true)
                .spawn()
                .unwrap();
            let (other_server, _) = tokio::time::timeout(Duration::from_secs(3), listener.accept())
                .await
                .unwrap()
                .unwrap();
            let incorrect = Candidate {
                pid: other.id().unwrap() as i32,
                name_prefix: "nc".into(),
            };
            assert!(verified(HashMap::from([(flow, incorrect)])).is_empty());
            other.kill().await.unwrap();
            let _ = other.wait().await;
            drop(other_server);
            child.kill().await.unwrap();
            let _ = child.wait().await;
            drop(server);
            assert!(
                verified(claims).is_empty(),
                "a stale PID cannot authorize a reused socket"
            );
        }
    }

    #[tokio::test]
    async fn verified_for_checks_only_target_pid_without_scanning_unrelated_processes() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let mut child = Command::new("/usr/bin/nc")
            .args(["-4", "127.0.0.1", &address.port().to_string()])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let (server, peer) = tokio::time::timeout(Duration::from_secs(3), listener.accept())
            .await
            .unwrap()
            .unwrap();
        let target = (peer, address);
        let mut map = HashMap::new();
        map.insert(
            target,
            Candidate {
                pid: child.id().unwrap() as i32,
                name_prefix: "nc".into(),
            },
        );
        // Exceed MAX_PROCESSES with unrelated bogus PIDs; verified_for must
        // still inspect and verify only target's PID.
        for idx in 0..(MAX_PROCESSES + 10) {
            let fake_peer: SocketAddr = format!("127.0.0.1:{}", 50000 + idx).parse().unwrap();
            map.insert(
                (fake_peer, address),
                Candidate {
                    pid: 900_000 + idx as i32,
                    name_prefix: "bogus".into(),
                },
            );
        }
        let out = verified_for(map, target);
        assert_eq!(out.get(&target).map(String::as_str), Some("nc"));
        assert_eq!(out.len(), 1);
        child.kill().await.unwrap();
        let _ = child.wait().await;
        drop(server);
    }

    #[tokio::test]
    async fn fast_lookup_resolves_recent_pid_in_process_without_netstat() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let mut child = Command::new("/usr/bin/nc")
            .args(["-4", "127.0.0.1", &address.port().to_string()])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let pid = child.id().unwrap() as i32;
        let (server, peer) = tokio::time::timeout(Duration::from_secs(3), listener.accept())
            .await
            .unwrap()
            .unwrap();
        let target = (peer, address);
        record_recent_pid(pid);
        let found = fast_lookup(target).await;
        assert_eq!(
            found
                .as_ref()
                .and_then(|m| m.get(&target))
                .map(String::as_str),
            Some("nc")
        );
        child.kill().await.unwrap();
        let _ = child.wait().await;
        drop(server);
        assert!(fast_lookup(target).await.is_none());
    }

    #[tokio::test]
    async fn verified_for_targets_resolves_target_and_concurrent_waiter_pids() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let mut c1 = Command::new("/usr/bin/nc")
            .args(["-4", "127.0.0.1", &address.port().to_string()])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let (s1, p1) = tokio::time::timeout(Duration::from_secs(3), listener.accept())
            .await
            .unwrap()
            .unwrap();
        let mut c2 = Command::new("/usr/bin/nc")
            .args(["-4", "127.0.0.1", &address.port().to_string()])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let (s2, p2) = tokio::time::timeout(Duration::from_secs(3), listener.accept())
            .await
            .unwrap()
            .unwrap();
        let t1 = (p1, address);
        let t2 = (p2, address);
        let mut map = HashMap::new();
        map.insert(
            t1,
            Candidate {
                pid: c1.id().unwrap() as i32,
                name_prefix: "nc".into(),
            },
        );
        map.insert(
            t2,
            Candidate {
                pid: c2.id().unwrap() as i32,
                name_prefix: "nc".into(),
            },
        );
        for idx in 0..(MAX_PROCESSES + 10) {
            let fake_peer: SocketAddr = format!("127.0.0.1:{}", 50000 + idx).parse().unwrap();
            map.insert(
                (fake_peer, address),
                Candidate {
                    pid: 900_000 + idx as i32,
                    name_prefix: "bogus".into(),
                },
            );
        }
        let out = verified_for_targets(map, t1, &[t2]);
        assert_eq!(out.get(&t1).map(String::as_str), Some("nc"));
        assert_eq!(out.get(&t2).map(String::as_str), Some("nc"));
        assert_eq!(out.len(), 2);
        c1.kill().await.unwrap();
        c2.kill().await.unwrap();
        let _ = c1.wait().await;
        let _ = c2.wait().await;
        drop((s1, s2));
    }

    #[test]
    fn unfamiliar_socket_abi_and_malformed_records_fail_closed() {
        assert!(socket_flow(&[0; 791]).is_none());
        assert!(socket_flow(&[0; 792]).is_none());
        assert!(address("127.0.0.1.invalid").is_none());
        assert!(address("::1.1234").is_some());
    }

    #[tokio::test]
    async fn uid_scan_finds_new_process_without_netstat_or_recent_cache() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let mut child = Command::new("/usr/bin/nc")
            .args(["-4", "127.0.0.1", &address.port().to_string()])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let (server, peer) = tokio::time::timeout(Duration::from_secs(3), listener.accept())
            .await
            .unwrap()
            .unwrap();
        let target = (peer, address);
        let out = scan_uid_processes(target, &[], Instant::now() + VERIFY_BUDGET);
        assert_eq!(out.get(&target).map(String::as_str), Some("nc"));
        child.kill().await.unwrap();
        let _ = child.wait().await;
        drop(server);
    }

    #[test]
    fn proc_socket_offsets_match_the_current_macos_sdk() {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("socket-layout.c");
        let executable = dir.path().join("SmartLB-Socket-Layout-Test");
        std::fs::write(
            &source,
            r#"
#include <stddef.h>
#include <stdio.h>
#include <sys/proc_info.h>
int main(void) {
    printf("%zu %zu %zu %zu %zu %zu %zu %zu %zu %zu %u",
        sizeof(struct socket_fdinfo),
        offsetof(struct socket_fdinfo, psi.soi_family),
        offsetof(struct socket_fdinfo, psi.soi_kind),
        offsetof(struct socket_fdinfo, psi.soi_proto.pri_tcp.tcpsi_ini.insi_fport),
        offsetof(struct socket_fdinfo, psi.soi_proto.pri_tcp.tcpsi_ini.insi_lport),
        offsetof(struct socket_fdinfo, psi.soi_proto.pri_tcp.tcpsi_ini.insi_vflag),
        offsetof(struct socket_fdinfo, psi.soi_proto.pri_tcp.tcpsi_ini.insi_faddr),
        offsetof(struct socket_fdinfo, psi.soi_proto.pri_tcp.tcpsi_ini.insi_laddr),
        offsetof(struct socket_fdinfo, psi.soi_proto.pri_tcp.tcpsi_state),
        sizeof(struct proc_fdinfo),
        (unsigned)PROC_UID_ONLY);
}
"#,
        )
        .unwrap();
        let status = std::process::Command::new("/usr/bin/cc")
            .arg(&source)
            .arg("-o")
            .arg(&executable)
            .status()
            .unwrap();
        assert!(status.success());
        let output = std::process::Command::new(executable).output().unwrap();
        assert!(output.status.success());
        assert_eq!(
            String::from_utf8(output.stdout).unwrap(),
            "792 184 256 264 268 288 296 312 344 8 4"
        );
    }
}
