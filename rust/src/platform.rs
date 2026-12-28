//! Read-only discovery and explicitly scoped sockets. This module never changes
//! routes, DNS, interface state or the system proxy.
use crate::model::Interface;
use std::{
    collections::BTreeMap,
    ffi::{CStr, CString},
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    os::fd::{AsRawFd, RawFd},
    time::Duration,
};
use tokio::{
    net::{TcpSocket, TcpStream},
    process::Command,
    time::timeout,
};

/// Build native TLS clients away from Tokio workers. A cancelled waiter cannot
/// release the permit while certificate/Keychain work still owns its thread.
pub async fn build_http_client(builder: reqwest::ClientBuilder) -> io::Result<reqwest::Client> {
    build_on_blocking(move || builder.build().map_err(io::Error::other)).await
}
async fn build_on_blocking<F, T>(build: F) -> io::Result<T>
where
    F: FnOnce() -> io::Result<T> + Send + 'static,
    T: Send + 'static,
{
    static BUILDERS: std::sync::OnceLock<std::sync::Arc<tokio::sync::Semaphore>> =
        std::sync::OnceLock::new();
    let permit = BUILDERS
        .get_or_init(|| std::sync::Arc::new(tokio::sync::Semaphore::new(4)))
        .clone()
        .acquire_owned()
        .await
        .map_err(io::Error::other)?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        build()
    })
    .await
    .map_err(io::Error::other)?
}

pub fn bind_socket(fd: RawFd, index: u32, ipv6: bool) -> io::Result<()> {
    if index == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "interface index must be nonzero",
        ));
    }
    #[cfg(target_os = "macos")]
    {
        let (level, option) = if ipv6 {
            (libc::IPPROTO_IPV6, 125)
        } else {
            (libc::IPPROTO_IP, 25)
        };
        let value = index as libc::c_uint;
        // SAFETY: the descriptor is borrowed, never closed here. `value` is a
        // live, aligned c_uint and the supplied size matches it; setsockopt
        // copies these bytes synchronously and retains no pointer to the stack.
        if unsafe {
            libc::setsockopt(
                fd,
                level,
                option,
                (&value as *const libc::c_uint).cast(),
                std::mem::size_of_val(&value) as libc::socklen_t,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
    #[cfg(target_os = "linux")]
    {
        let _ = ipv6;
        let mut name = [0 as libc::c_char; libc::IF_NAMESIZE];
        // SAFETY: this writable c_char buffer has IF_NAMESIZE bytes, as required
        // by if_indextoname, and remains live for the complete synchronous call.
        if unsafe { libc::if_indextoname(index, name.as_mut_ptr()) }.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: successful if_indextoname wrote a NUL-terminated name within
        // the live IF_NAMESIZE buffer; its storage has not been modified.
        let bytes = unsafe { CStr::from_ptr(name.as_ptr()) }.to_bytes_with_nul();
        // SAFETY: the borrowed descriptor is not closed here and `bytes` is a
        // live NUL-terminated interface name. Its exact byte length is passed;
        // setsockopt copies the buffer synchronously and cannot retain it.
        if unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_BINDTODEVICE,
                bytes.as_ptr().cast(),
                bytes.len() as libc::socklen_t,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = (fd, ipv6);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "interface socket binding unsupported",
        ))
    }
}

pub async fn connect_bound(
    iface: &Interface,
    mut addr: SocketAddr,
    deadline: Duration,
) -> io::Result<TcpStream> {
    let name = CString::new(iface.name.as_str())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid interface name"))?;
    // Refuse a recycled name/index rather than connecting on a different NIC.
    let controlled_alias = iface.network == "smartlb-controlled-loopback"
        && addr.ip().is_loopback()
        && (iface
            .ipv4
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
            || iface
                .ipv6
                .iter()
                .filter_map(|s| s.split('%').next()?.parse::<IpAddr>().ok())
                .any(|ip| ip.is_loopback()));
    // SAFETY: CString owns a valid NUL-terminated name through this call;
    // if_nametoindex only reads it and retains no pointer.
    if !controlled_alias && unsafe { libc::if_nametoindex(name.as_ptr()) } != iface.index {
        return Err(io::Error::from_raw_os_error(libc::ENXIO));
    }
    let socket = if addr.is_ipv6() {
        TcpSocket::new_v6()?
    } else {
        TcpSocket::new_v4()?
    };
    bind_socket(socket.as_raw_fd(), iface.index, addr.is_ipv6())?;
    let source = if addr.is_ipv4() {
        iface.ipv4.parse::<IpAddr>().ok()
    } else if let IpAddr::V6(dst_v6) = addr.ip() {
        select_ipv6_source(&iface.ipv6, dst_v6)
    } else {
        None
    };
    if let Some(source) = source {
        socket.bind(SocketAddr::new(source, 0))?;
    }
    if let SocketAddr::V6(v6) = &mut addr
        && v6.ip().is_unicast_link_local()
        && v6.scope_id() == 0
    {
        v6.set_scope_id(iface.index);
    }
    timeout(deadline, socket.connect(addr))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "bound connect timeout"))?
}

/// Create a non-blocking UDP socket bound strictly to `iface` (and its source IP
/// when available) so QUIC/WebRTC/UDP flows never leak onto another interface.
pub fn bind_udp_bound(iface: &Interface, ipv6: bool) -> io::Result<tokio::net::UdpSocket> {
    let name = CString::new(iface.name.as_str())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid interface name"))?;
    let controlled_alias = iface.network == "smartlb-controlled-loopback"
        && (iface
            .ipv4
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
            || iface
                .ipv6
                .iter()
                .filter_map(|s| s.split('%').next()?.parse::<IpAddr>().ok())
                .any(|ip| ip.is_loopback()));
    // SAFETY: CString owns a valid NUL-terminated name through this call;
    // if_nametoindex only reads it and retains no pointer.
    if !controlled_alias && unsafe { libc::if_nametoindex(name.as_ptr()) } != iface.index {
        return Err(io::Error::from_raw_os_error(libc::ENXIO));
    }
    let domain = if ipv6 {
        socket2::Domain::IPV6
    } else {
        socket2::Domain::IPV4
    };
    let sock = socket2::Socket::new(domain, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))?;
    bind_socket(sock.as_raw_fd(), iface.index, ipv6)?;
    let bind_addr = if ipv6 {
        let probe_dst = if controlled_alias {
            Ipv6Addr::LOCALHOST
        } else {
            Ipv6Addr::new(0x2606, 0x4700, 0, 0, 0, 0, 0, 1)
        };
        let ip =
            select_ipv6_source(&iface.ipv6, probe_dst).unwrap_or(IpAddr::V6(Ipv6Addr::UNSPECIFIED));
        SocketAddr::new(ip, 0)
    } else {
        let ip = iface
            .ipv4
            .parse::<IpAddr>()
            .ok()
            .filter(|ip| ip.is_ipv4())
            .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        SocketAddr::new(ip, 0)
    };
    sock.bind(&bind_addr.into())?;
    sock.set_nonblocking(true)?;
    tokio::net::UdpSocket::from_std(sock.into())
}

fn select_ipv6_source(candidates: &[String], dst: Ipv6Addr) -> Option<IpAddr> {
    let parsed: Vec<Ipv6Addr> = candidates
        .iter()
        .filter_map(|s| s.split('%').next()?.parse::<Ipv6Addr>().ok())
        .collect();
    if dst.is_unicast_link_local() {
        return parsed
            .iter()
            .copied()
            .find(|ip| ip.is_unicast_link_local())
            .or_else(|| parsed.first().copied())
            .map(IpAddr::V6);
    }
    if dst.is_unique_local() {
        return parsed
            .iter()
            .copied()
            .find(|ip| ip.is_unique_local())
            .or_else(|| {
                parsed.iter().copied().find(|ip| {
                    !ip.is_unicast_link_local() && !ip.is_loopback() && !ip.is_unspecified()
                })
            })
            .map(IpAddr::V6);
    }
    parsed
        .iter()
        .copied()
        .find(|ip| {
            !ip.is_unicast_link_local()
                && !ip.is_unique_local()
                && !ip.is_loopback()
                && !ip.is_unspecified()
        })
        .or_else(|| parsed.iter().copied().find(|ip| ip.is_unique_local()))
        .map(IpAddr::V6)
}

#[derive(Default)]
struct Addresses {
    index: u32,
    v4: Vec<Ipv4Addr>,
    v6: Vec<Ipv6Addr>,
    masks: Vec<String>,
    flags: u32,
}
impl Addresses {
    fn has_address(&self) -> bool {
        !self.v4.is_empty() || self.v6.iter().any(|ip| !ip.is_unicast_link_local())
    }
}

fn addresses() -> io::Result<BTreeMap<String, Addresses>> {
    let mut first: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: `first` is a valid writable output pointer. On success libc owns
    // the returned list and its address/name storage until the single matching
    // freeifaddrs below; this function does not await or expose those pointers.
    if unsafe { libc::getifaddrs(&mut first) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let mut out: BTreeMap<String, Addresses> = BTreeMap::new();
    let mut cur = first;
    while !cur.is_null() {
        // SAFETY: cur is a non-null node obtained from this still-live list;
        // following ifa_next preserves the allocation and alignment guarantee.
        let i = unsafe { &*cur };
        if !i.ifa_addr.is_null() && i.ifa_flags & libc::IFF_LOOPBACK as u32 == 0 {
            // SAFETY: each getifaddrs node supplies a valid NUL-terminated
            // ifa_name that remains allocated until freeifaddrs below.
            let name = unsafe { CStr::from_ptr(i.ifa_name) }
                .to_string_lossy()
                .into_owned();
            // SAFETY: the same live, NUL-terminated libc name is read only for
            // the duration of this call; if_nametoindex retains no pointer.
            let index = unsafe { libc::if_nametoindex(i.ifa_name) };
            let entry = out.entry(name).or_default();
            entry.index = index;
            // An attached USB phone can be present without an active data
            // link. Keep its identity for diagnostics, never its old addresses.
            let required = (libc::IFF_RUNNING | libc::IFF_UP) as u32;
            if i.ifa_flags & required != required {
                cur = i.ifa_next;
                continue;
            }
            entry.flags |= required;
            // SAFETY: ifa_addr was checked non-null and points to libc-owned,
            // aligned sockaddr storage live for the whole list traversal.
            let family = unsafe { (*i.ifa_addr).sa_family as i32 };
            if !i.ifa_netmask.is_null() {
                if family == libc::AF_INET {
                    // SAFETY: getifaddrs supplies a netmask compatible with
                    // this AF_INET address in aligned sockaddr_in storage;
                    // the non-null allocation stays live until freeifaddrs.
                    let mask = unsafe { &*i.ifa_netmask.cast::<libc::sockaddr_in>() };
                    entry.masks.push(format!(
                        "v4mask={}",
                        Ipv4Addr::from(mask.sin_addr.s_addr.to_ne_bytes())
                    ));
                } else if family == libc::AF_INET6 {
                    // SAFETY: the associated AF_INET6 netmask has correctly
                    // aligned sockaddr_in6 storage owned by this live list;
                    // ifa_netmask was checked non-null above.
                    let mask = unsafe { &*i.ifa_netmask.cast::<libc::sockaddr_in6>() };
                    entry
                        .masks
                        .push(format!("v6mask={}", Ipv6Addr::from(mask.sin6_addr.s6_addr)));
                }
            }

            if family == libc::AF_INET {
                // SAFETY: the checked AF_INET discriminator identifies a full,
                // aligned sockaddr_in in the live libc address allocation.
                let sa = unsafe { &*i.ifa_addr.cast::<libc::sockaddr_in>() };
                let ip = Ipv4Addr::from(sa.sin_addr.s_addr.to_ne_bytes());
                if !ip.is_unspecified() && !ip.is_link_local() && !ip.is_loopback() {
                    entry.v4.push(ip);
                }
            } else if family == libc::AF_INET6 {
                // SAFETY: the checked AF_INET6 discriminator identifies a full,
                // aligned sockaddr_in6 in the live libc address allocation.
                let sa = unsafe { &*i.ifa_addr.cast::<libc::sockaddr_in6>() };
                let ip = Ipv6Addr::from(sa.sin6_addr.s6_addr);
                if !ip.is_unspecified() && !ip.is_loopback() && !ip.is_multicast() {
                    entry.v6.push(ip);
                }
            }
        }
        cur = i.ifa_next;
    }
    // SAFETY: first is exactly the head returned by successful getifaddrs,
    // freed once after the final use of every borrowed node/name/address.
    unsafe {
        libc::freeifaddrs(first);
    }
    for a in out.values_mut() {
        a.masks.sort();
        a.masks.dedup();
        let mut seen_v4 = std::collections::HashSet::new();
        a.v4.retain(|ip| seen_v4.insert(*ip));
        a.v6.sort();
        a.v6.dedup();
    }
    Ok(out)
}

#[derive(Debug)]
struct CommandFailure {
    exit_code: Option<i32>,
}
impl std::fmt::Display for CommandFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.exit_code {
            Some(code) => write!(f, "discovery command exited with code {code}"),
            None => f.write_str("discovery command terminated without an exit code"),
        }
    }
}
impl std::error::Error for CommandFailure {}

async fn read_command(command: &str, args: &[&str]) -> io::Result<String> {
    let output = timeout(
        Duration::from_secs(2),
        Command::new(command).args(args).kill_on_drop(true).output(),
    )
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "discovery command timeout"))??;
    parse_command_output(output)
}

fn parse_command_output(output: std::process::Output) -> io::Result<String> {
    if !output.status.success() {
        return Err(io::Error::other(CommandFailure {
            exit_code: output.status.code(),
        }));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn optional_command_output(result: io::Result<String>) -> io::Result<String> {
    match result {
        // route get can report no route for an absent address family, and
        // ipconfig getsummary can report no configured service. Only a normal
        // completed command's nonzero exit may mean this optional absence.
        Err(error)
            if error.kind() == io::ErrorKind::Other
                && error
                    .get_ref()
                    .and_then(|cause| cause.downcast_ref::<CommandFailure>())
                    .is_some_and(|failure| failure.exit_code.is_some()) =>
        {
            Ok(String::new())
        }
        other => other,
    }
}

async fn collect_discovery(
    mut tasks: tokio::task::JoinSet<io::Result<Interface>>,
) -> io::Result<Vec<Interface>> {
    let mut out = Vec::new();
    while let Some(result) = tasks.join_next().await {
        out.push(result.map_err(io::Error::other)??);
    }
    // A transient metadata read failure aborts the entire snapshot instead of
    // publishing empty identity attributes or a partially discovered vector.
    // Network retains its previous snapshot; independent health proofs still
    // expire normally and no interface gains admission from this fallback.
    out.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(out)
}

fn hardware_ports(text: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let mut port = "";
    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with("VLAN Configurations") {
            port = "";
            continue;
        }
        if let Some(p) = line.strip_prefix("Hardware Port:") {
            port = p.trim();
        } else if let Some(name) = line.strip_prefix("Device:") {
            let dev = name.trim();
            if !port.is_empty() && !dev.is_empty() && dev != "(null)" {
                out.insert(dev.to_owned(), port.to_owned());
            }
            port = "";
        }
    }
    out
}

/// Each resolver block is attributed only to its actual interface. Unscoped
/// resolvers are retained as a bounded fallback by the DNS module, not silently
/// advertised as a DHCP resolver of every NIC.
fn scoped_dns(text: &str) -> BTreeMap<u32, Vec<String>> {
    let mut out: BTreeMap<u32, Vec<String>> = BTreeMap::new();
    let mut index = None;
    let mut skip_block = false;
    let mut servers = Vec::new();
    let flush = |index: Option<u32>,
                 skip_block: bool,
                 servers: &mut Vec<String>,
                 out: &mut BTreeMap<u32, Vec<String>>| {
        if let Some(index) = index
            && !skip_block
        {
            out.entry(index).or_default().append(servers);
        } else {
            servers.clear();
        }
    };
    for line in text
        .lines()
        .map(str::trim)
        .chain(std::iter::once("resolver #end"))
    {
        if line.starts_with("resolver #") || line.starts_with("DNS configuration") {
            flush(index, skip_block, &mut servers, &mut out);
            index = None;
            skip_block = false;
        } else if line.contains("mdns")
            || line.starts_with("domain:")
            || line.contains("Not Reachable")
        {
            if line.contains("mdns") {
                skip_block = true;
            }
        } else if line.starts_with("if_index") {
            index = line
                .split(':')
                .nth(1)
                .and_then(|s| s.split_whitespace().next())
                .and_then(|s| s.parse().ok());
        } else if line.starts_with("nameserver[")
            && let Some(value) = line.split_once(':').map(|(_, s)| s.trim())
            && !value.is_empty()
            && value
                .split('%')
                .next()
                .is_some_and(|v| v.parse::<IpAddr>().is_ok())
        {
            servers.push(value.to_owned());
        }
    }
    for servers in out.values_mut() {
        let mut seen = std::collections::HashSet::new();
        servers.retain(|s| seen.insert(s.clone()));
    }
    out
}

fn gateway_for(text: &str, expected_iface: Option<&str>) -> String {
    if let Some(expected) = expected_iface
        && let Some(actual) = text
            .lines()
            .find_map(|l| l.trim().strip_prefix("interface:").map(str::trim))
        && actual != expected
    {
        return String::new();
    }
    let candidate = text
        .lines()
        .find_map(|l| l.trim().strip_prefix("gateway:").map(str::trim))
        .unwrap_or("");
    if candidate
        .split('%')
        .next()
        .is_some_and(|ip| ip.parse::<IpAddr>().is_ok())
    {
        candidate.to_owned()
    } else {
        String::new()
    }
}
fn network_summary(text: &str) -> String {
    // Address/DHCP changes, BSSID and SSID matter even when the IP is reused.
    text.lines()
        .map(str::trim)
        .filter(|l| {
            [
                "SSID :",
                "BSSID :",
                "Router :",
                "ServerIdentifier :",
                "server_identifier (ip):",
                "LeaseStartTime :",
                "domain_name_server (ip_mult):",
                "NetworkID :",
                "ConnectionID :",
            ]
            .iter()
            .any(|key| l.starts_with(key))
                && !l.contains("<redacted>")
        })
        .collect::<Vec<_>>()
        .join(";")
}

fn summary_hints_tether_or_expensive(text: &str) -> bool {
    text.lines().map(str::trim).any(|l| {
        (l.starts_with("IsTethered") || l.starts_with("IsExpensive"))
            && l.split_once(':')
                .is_some_and(|(_, v)| v.trim().eq_ignore_ascii_case("true"))
    })
}

#[cfg(target_os = "macos")]
async fn cached_hardware_ports(
    addrs: &BTreeMap<String, Addresses>,
) -> io::Result<BTreeMap<String, String>> {
    use std::sync::{Mutex, OnceLock};
    use std::time::Instant;
    type PortsCache = (Instant, Vec<(String, u32, u32)>, BTreeMap<String, String>);
    static CACHE: OnceLock<Mutex<Option<PortsCache>>> = OnceLock::new();
    let topo: Vec<_> = addrs
        .iter()
        .map(|(n, a)| (n.clone(), a.index, a.flags))
        .collect();
    if let Some((at, cached_topo, map)) = CACHE
        .get_or_init(|| Mutex::new(None))
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
        && *cached_topo == topo
        && at.elapsed() < Duration::from_secs(60)
    {
        return Ok(map.clone());
    }
    let output = read_command("/usr/sbin/networksetup", &["-listallhardwareports"]).await?;
    let map = hardware_ports(&output);
    *CACHE
        .get_or_init(|| Mutex::new(None))
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = Some((Instant::now(), topo, map.clone()));
    Ok(map)
}

#[cfg(target_os = "macos")]
async fn optional_nic_metadata(
    iface: &str,
    cmd: &str,
    result: io::Result<String>,
) -> io::Result<String> {
    match optional_command_output(result) {
        Ok(value) => Ok(value),
        Err(error) if error.kind() == io::ErrorKind::TimedOut => {
            eprintln!("smartlbd-rust ev=discovery_metadata_timeout iface={iface} cmd={cmd}");
            Ok(String::new())
        }
        Err(error) => Err(error),
    }
}

#[derive(Default)]
pub(crate) struct Discovery {
    pub interfaces: Vec<Interface>,
    pub iphone_usb_without_address: bool,
}
impl From<Vec<Interface>> for Discovery {
    fn from(interfaces: Vec<Interface>) -> Self {
        Self {
            interfaces,
            ..Self::default()
        }
    }
}

fn iphone_usb_without_address(
    ports: &BTreeMap<String, String>,
    addrs: &BTreeMap<String, Addresses>,
) -> bool {
    ports.iter().any(|(name, port)| {
        let label = port.to_ascii_lowercase();
        label.contains("iphone")
            && label.contains("usb")
            && addrs
                .get(name)
                .is_some_and(|a| a.index != 0 && !a.has_address())
    })
}

pub async fn discover() -> io::Result<Vec<Interface>> {
    Ok(discover_with_diagnostics().await?.interfaces)
}

pub(crate) async fn discover_with_diagnostics() -> io::Result<Discovery> {
    let addrs = addresses()?;
    #[cfg(target_os = "macos")]
    {
        let (ports, dns) = tokio::join!(
            cached_hardware_ports(&addrs),
            read_command("/usr/sbin/scutil", &["--dns"])
        );
        let ports = ports?;
        let iphone_usb_without_address = iphone_usb_without_address(&ports, &addrs);
        let dns = scoped_dns(&dns?);
        let mut tasks = tokio::task::JoinSet::new();
        for (name, a) in addrs {
            let Some(port) = ports.get(&name).cloned() else {
                continue;
            };
            if a.index == 0 || !a.has_address() || is_virtual(&name) {
                continue;
            }
            let resolvers = dns.get(&a.index).cloned().unwrap_or_default();
            tasks.spawn(async move {
                let v4_args = ["-n", "get", "-ifscope", &name, "default"];
                let v6_args = ["-n", "get", "-inet6", "-ifscope", &name, "default"];
                let summary_args = ["getsummary", &name];
                let (v4, v6, summary) = tokio::join!(
                    read_command("/sbin/route", &v4_args),
                    read_command("/sbin/route", &v6_args),
                    read_command("/usr/sbin/ipconfig", &summary_args)
                );
                let v4 = gateway_for(
                    &optional_nic_metadata(&name, "route_v4", v4).await?,
                    Some(&name),
                );
                let v6 = gateway_for(
                    &optional_nic_metadata(&name, "route_v6", v6).await?,
                    Some(&name),
                );
                let summary = optional_nic_metadata(&name, "ipconfig_getsummary", summary).await?;
                let gateway = match (v4.is_empty(), v6.is_empty()) {
                    (false, false) => format!("v4={v4};v6={v6}"),
                    (false, true) => v4,
                    _ => v6,
                };
                let port_lower = port.to_lowercase();
                let cellular = port_lower.contains("iphone")
                    || port_lower.contains("cellular")
                    || port_lower.contains("android")
                    || port_lower.contains("ipad")
                    || port_lower.contains("bluetooth pan")
                    || port_lower.contains("modem")
                    || summary_hints_tether_or_expensive(&summary);
                let extra_v4 =
                    a.v4.iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join(",");
                Ok(Interface {
                    name,
                    hardware_port: port,
                    index: a.index,
                    ipv4: a.v4.first().map(ToString::to_string).unwrap_or_default(),
                    ipv6: a.v6.iter().map(ToString::to_string).collect(),
                    gateway,
                    dns: resolvers,
                    network: format!(
                        "{};ipv4={extra_v4};{};link_flags={}",
                        network_summary(&summary),
                        a.masks.join(";"),
                        a.flags
                    ),
                    epoch: 0,
                    cellular,
                })
            });
        }
        Ok(Discovery {
            interfaces: collect_discovery(tasks).await?,
            iphone_usb_without_address,
        })
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = addrs;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "physical discovery requires macOS; use explicit fixed loopback fixtures",
        ))
    }
}

fn is_virtual(name: &str) -> bool {
    [
        "lo", "utun", "awdl", "llw", "anpi", "ap", "bridge", "gif", "stf", "vmnet", "vboxnet",
        "ipsec", "ppp",
    ]
    .iter()
    .any(|p| name.starts_with(p))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn usb_hint_requires_a_present_iphone_port_without_an_address() {
        let mut addrs = BTreeMap::new();
        for label in ["iPhone USB", "USB iPhone"] {
            let ports = hardware_ports(&format!("Hardware Port: {label}\nDevice: en42\n"));
            assert!(!iphone_usb_without_address(&ports, &addrs));
            addrs.insert(
                "en42".into(),
                Addresses {
                    index: 42,
                    ..Default::default()
                },
            );
            assert!(iphone_usb_without_address(&ports, &addrs));
            addrs
                .get_mut("en42")
                .unwrap()
                .v6
                .push("fe80::1".parse().unwrap());
            assert!(iphone_usb_without_address(&ports, &addrs));
            addrs
                .get_mut("en42")
                .unwrap()
                .v4
                .push(Ipv4Addr::new(192, 0, 2, 1));
            assert!(!iphone_usb_without_address(&ports, &addrs));
            addrs.get_mut("en42").unwrap().v4.clear();
            addrs
                .get_mut("en42")
                .unwrap()
                .v6
                .push("2001:db8::1".parse().unwrap());
            assert!(!iphone_usb_without_address(&ports, &addrs));
            addrs.clear();
        }
        addrs.insert(
            "en42".into(),
            Addresses {
                index: 42,
                ..Default::default()
            },
        );
        for label in ["Wi-Fi", "USB Ethernet", "iPhone Bluetooth"] {
            let ports = hardware_ports(&format!("Hardware Port: {label}\nDevice: en42\n"));
            assert!(!iphone_usb_without_address(&ports, &addrs));
        }
    }
    #[test]
    fn optional_metadata_accepts_normal_absence_but_preserves_transient_failures() {
        let route = "route to: default\n gateway: fe80::1%en7\n";
        assert_eq!(optional_command_output(Ok(route.into())).unwrap(), route);
        assert_eq!(
            optional_command_output(Err(io::Error::other(CommandFailure { exit_code: Some(1) })))
                .unwrap(),
            ""
        );
        for kind in [
            io::ErrorKind::TimedOut,
            io::ErrorKind::Interrupted,
            io::ErrorKind::NotFound,
            io::ErrorKind::PermissionDenied,
            io::ErrorKind::Other,
        ] {
            let error =
                optional_command_output(Err(io::Error::new(kind, "read failed"))).unwrap_err();
            assert_eq!(error.kind(), kind);
            assert_eq!(error.to_string(), "read failed");
        }
        let signal =
            optional_command_output(Err(io::Error::other(CommandFailure { exit_code: None })))
                .unwrap_err();
        assert!(signal.get_ref().unwrap().is::<CommandFailure>());
    }
    #[tokio::test]
    async fn command_exit_failure_is_distinct_from_spawn_failure() {
        use std::os::unix::process::ExitStatusExt;
        // Parse a completed output directly so loaded-host process scheduling
        // cannot turn the regression fixture into an unrelated timeout.
        let completed = parse_command_output(std::process::Output {
            status: std::process::ExitStatus::from_raw(7 << 8),
            stdout: Vec::new(),
            stderr: Vec::new(),
        })
        .unwrap_err();
        assert_eq!(completed.kind(), io::ErrorKind::Other);
        assert_eq!(
            completed
                .get_ref()
                .unwrap()
                .downcast_ref::<CommandFailure>()
                .unwrap()
                .exit_code,
            Some(7)
        );
        // Required discovery commands retain this error; only explicitly
        // optional metadata reads may reinterpret the completed exit.
        assert_eq!(optional_command_output(Err(completed)).unwrap(), "");
        let spawned = read_command("/smartlb-test-missing-discovery-command", &[])
            .await
            .unwrap_err();
        assert_eq!(spawned.kind(), io::ErrorKind::NotFound);
        assert_eq!(
            optional_command_output(Err(spawned)).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
    }
    fn discovery_fixture(name: &str) -> Interface {
        Interface {
            name: name.into(),
            hardware_port: "fixture".into(),
            index: 1,
            ipv4: "127.0.0.1".into(),
            ipv6: vec![],
            gateway: "127.0.0.2".into(),
            dns: vec![],
            network: "SSID : fixture".into(),
            epoch: 0,
            cellular: false,
        }
    }
    #[tokio::test]
    async fn discovery_snapshot_requires_every_interface_metadata_read_to_succeed() {
        let mut tasks = tokio::task::JoinSet::new();
        tasks.spawn(async { Ok(discovery_fixture("first-complete")) });
        tasks.spawn(async {
            tokio::task::yield_now().await;
            Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "other interface metadata timeout",
            ))
        });
        assert_eq!(
            collect_discovery(tasks).await.unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        let mut complete = tokio::task::JoinSet::new();
        complete.spawn(async { Ok(discovery_fixture("two")) });
        complete.spawn(async { Ok(discovery_fixture("one")) });
        let snapshot = collect_discovery(complete).await.unwrap();
        assert_eq!(snapshot.len(), 2);
        assert_eq!(snapshot[0].name, "one");
        assert_eq!(snapshot[1].name, "two");
        assert_eq!(snapshot[0].gateway, "127.0.0.2");
        assert_eq!(snapshot[0].network, "SSID : fixture");
    }
    #[test]
    fn resolver_blocks_remain_scoped() {
        let dns = scoped_dns(
            "resolver #1\n nameserver[0] : 9.9.9.9\nresolver #2\n nameserver[0] : 192.168.1.1\n if_index : 4 (en0)\nresolver #3\n if_index : 9 (en7)\n nameserver[0] : fe80::1%en7\n",
        );
        assert_eq!(dns[&4], ["192.168.1.1"]);
        assert_eq!(dns[&9], ["fe80::1%en7"]);
        assert_eq!(dns.len(), 2);
    }
    #[tokio::test]
    async fn nonexistent_interface_never_falls_back() {
        let i = Interface {
            name: "smartlb-missing".into(),
            hardware_port: "fixture".into(),
            index: u32::MAX,
            ipv4: "127.0.0.1".into(),
            ipv6: vec![],
            gateway: "".into(),
            dns: vec![],
            network: "".into(),
            epoch: 1,
            cellular: false,
        };
        assert!(
            connect_bound(
                &i,
                "127.0.0.1:9".parse().unwrap(),
                Duration::from_millis(100)
            )
            .await
            .is_err()
        );
        assert!(bind_socket(-1, 0, false).is_err());
    }
    #[tokio::test]
    async fn explicit_loopback_alias_binds_real_index_for_both_families() {
        #[cfg(target_os = "macos")]
        let name = "lo0";
        #[cfg(target_os = "linux")]
        let name = "lo";
        // SAFETY: the temporary CString remains live through this complete
        // expression; if_nametoindex reads the NUL-terminated name synchronously.
        let index = unsafe { libc::if_nametoindex(CString::new(name).unwrap().as_ptr()) };
        assert!(index > 0);
        for address in ["127.0.0.1:0", "[::1]:0"] {
            let listener = tokio::net::TcpListener::bind(address).await.unwrap();
            let addr = listener.local_addr().unwrap();
            let iface = Interface {
                name: "controlled-alias".into(),
                hardware_port: "fixture".into(),
                index,
                ipv4: if addr.is_ipv4() {
                    "127.0.0.1".into()
                } else {
                    String::new()
                },
                ipv6: if addr.is_ipv6() {
                    vec!["::1".into()]
                } else {
                    vec![]
                },
                gateway: String::new(),
                dns: vec![],
                network: "smartlb-controlled-loopback".into(),
                epoch: 1,
                cellular: false,
            };
            let stream = connect_bound(&iface, addr, Duration::from_secs(1))
                .await
                .unwrap();
            assert_eq!(stream.peer_addr().unwrap(), addr);
            let (_, remote) = listener.accept().await.unwrap();
            assert!(remote.ip().is_loopback());
        }
    }
    #[tokio::test]
    async fn cancelled_tls_build_waiters_keep_blocking_capacity_reserved_until_actual_completion() {
        use std::sync::{
            Arc,
            atomic::{AtomicBool, AtomicUsize, Ordering},
        };
        struct Release(Arc<AtomicBool>);
        impl Drop for Release {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }
        let gate = Arc::new(AtomicBool::new(false));
        let _release = Release(gate.clone());
        let started = Arc::new(AtomicUsize::new(0));
        let mut tasks = Vec::new();
        for _ in 0..4 {
            let gate = gate.clone();
            let started = started.clone();
            tasks.push(tokio::spawn(build_on_blocking(move || {
                started.fetch_add(1, Ordering::SeqCst);
                while !gate.load(Ordering::SeqCst) {
                    std::thread::sleep(Duration::from_millis(2));
                }
                Ok(())
            })));
        }
        tokio::time::timeout(Duration::from_secs(3), async {
            while started.load(Ordering::SeqCst) < 4 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        for task in tasks {
            task.abort();
            let _ = task.await;
        }
        let replacement = {
            let started = started.clone();
            tokio::spawn(build_on_blocking(move || {
                started.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }))
        };
        tokio::time::sleep(Duration::from_millis(40)).await;
        let before_release = started.load(Ordering::SeqCst);
        gate.store(true, Ordering::SeqCst);
        replacement.await.unwrap().unwrap();
        assert_eq!(before_release, 4);
        assert_eq!(started.load(Ordering::SeqCst), 5);
    }
    #[test]
    fn parsers_preserve_dns_order_skip_redacted_and_isolate_vlan_blocks() {
        let ports = hardware_ports(
            "Hardware Port: Wi-Fi\nDevice: en0\nEthernet Address: aa:bb\n\nVLAN Configurations\nVLAN Configuration\nDevice: vlan0\n",
        );
        assert_eq!(ports.get("en0").map(String::as_str), Some("Wi-Fi"));
        assert!(!ports.contains_key("vlan0"));

        let dns = scoped_dns(
            "resolver #1\n if_index : 4 (en0)\n nameserver[0] : 9.9.9.9\n nameserver[1] : 1.1.1.1\n nameserver[2] : Not Reachable\nresolver #2\n if_index : 4 (en0)\n options : mdns\n nameserver[0] : 224.0.0.251\n",
        );
        assert_eq!(dns[&4], vec!["9.9.9.9", "1.1.1.1"]);

        assert_eq!(
            gateway_for("interface: en9\n gateway: 192.168.1.1\n", Some("en0")),
            ""
        );
        assert_eq!(
            gateway_for("interface: en0\n gateway: link#4\n", Some("en0")),
            ""
        );
        assert_eq!(
            gateway_for("interface: en0\n gateway: fe80::1%en0\n", Some("en0")),
            "fe80::1%en0"
        );

        let summary = network_summary(
            "SSID : <redacted>\nRouter : 192.168.1.1\nserver_identifier (ip): 192.168.1.1\nConnectionID : 42\nIsTethered : TRUE\n",
        );
        assert!(!summary.contains("<redacted>"));
        assert!(summary.contains("server_identifier (ip): 192.168.1.1"));
        assert!(summary.contains("ConnectionID : 42"));
        assert!(summary_hints_tether_or_expensive("IsTethered : TRUE\n"));

        let ula = "fd12:3456:789a::1".parse::<Ipv6Addr>().unwrap();
        let glob = "2001:db8::2".parse::<Ipv6Addr>().unwrap();
        let srcs = vec![
            "fe80::1%en0".into(),
            "fd12:3456:789a::9".into(),
            "2001:db8::9".into(),
        ];
        assert_eq!(
            select_ipv6_source(&srcs, ula),
            Some(IpAddr::V6("fd12:3456:789a::9".parse().unwrap()))
        );
        assert_eq!(
            select_ipv6_source(&srcs, glob),
            Some(IpAddr::V6("2001:db8::9".parse().unwrap()))
        );
    }
}
