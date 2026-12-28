//! Fast, conservative macOS process attribution. Unrecognized output, denied
//! process inspection, ABI changes and ambiguous sockets fall back to lsof.
use super::Flow;
use std::{
    collections::{HashMap, HashSet},
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    process::Stdio,
    sync::{Arc, OnceLock},
    time::{Duration, Instant},
};
use tokio::{io::AsyncReadExt, process::Command, sync::Semaphore};

const MAX_OUTPUT: u64 = 2 * 1024 * 1024;
const MAX_FLOWS: usize = 512;
#[cfg(test)]
const MAX_PROCESSES: usize = 128;
const MAX_FDS: usize = 4096;
const VERIFY_BUDGET: Duration = Duration::from_millis(60);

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
        if path_len <= 0 {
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

fn verified_for(candidates: HashMap<Flow, Candidate>, target: Flow) -> HashMap<Flow, String> {
    let Some(target_candidate) = candidates.get(&target) else {
        return HashMap::new();
    };
    let target_pid = target_candidate.pid;
    let flows: Vec<(Flow, String)> = candidates
        .into_iter()
        .filter(|(_, c)| c.pid == target_pid)
        .map(|(flow, c)| (flow, c.name_prefix))
        .collect();
    let mut result = HashMap::new();
    verify_pid_flows(
        target_pid,
        flows,
        Some(target),
        Instant::now() + VERIFY_BUDGET,
        &mut result,
    );
    result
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

pub(super) async fn snapshot(target: Flow) -> io::Result<HashMap<Flow, String>> {
    let raw = socket_snapshot().await?;
    let text = std::str::from_utf8(&raw).map_err(|_| io::Error::other("invalid netstat output"))?;
    let candidates = candidates(text, target.1);
    if !candidates.contains_key(&target) {
        return Ok(HashMap::new());
    }
    // If an earlier blocking kernel query is still alive after its caller's
    // deadline, do not accumulate more background workers.
    static SLOT: OnceLock<Arc<Semaphore>> = OnceLock::new();
    let permit = SLOT
        .get_or_init(|| Arc::new(Semaphore::new(1)))
        .clone()
        .try_acquire_owned()
        .map_err(|_| io::Error::other("native attribution busy"))?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        verified_for(candidates, target)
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

    #[test]
    fn unfamiliar_socket_abi_and_malformed_records_fail_closed() {
        assert!(socket_flow(&[0; 791]).is_none());
        assert!(socket_flow(&[0; 792]).is_none());
        assert!(address("127.0.0.1.invalid").is_none());
        assert!(address("::1.1234").is_some());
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
    printf("%zu %zu %zu %zu %zu %zu %zu %zu %zu %zu",
        sizeof(struct socket_fdinfo),
        offsetof(struct socket_fdinfo, psi.soi_family),
        offsetof(struct socket_fdinfo, psi.soi_kind),
        offsetof(struct socket_fdinfo, psi.soi_proto.pri_tcp.tcpsi_ini.insi_fport),
        offsetof(struct socket_fdinfo, psi.soi_proto.pri_tcp.tcpsi_ini.insi_lport),
        offsetof(struct socket_fdinfo, psi.soi_proto.pri_tcp.tcpsi_ini.insi_vflag),
        offsetof(struct socket_fdinfo, psi.soi_proto.pri_tcp.tcpsi_ini.insi_faddr),
        offsetof(struct socket_fdinfo, psi.soi_proto.pri_tcp.tcpsi_ini.insi_laddr),
        offsetof(struct socket_fdinfo, psi.soi_proto.pri_tcp.tcpsi_state),
        sizeof(struct proc_fdinfo));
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
            "792 184 256 264 268 288 296 312 344 8"
        );
    }
}
