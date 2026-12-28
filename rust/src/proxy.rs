//! SOCKS5 CONNECT relay with bounded, staggered, interface-bound failover.
use crate::{
    budgets::BudgetManager,
    callshield::CallShield,
    dns,
    model::Interface,
    network::{FlowDirection, Network, PathLease},
    platform,
    rules::{Classifier, RuleSet},
    telemetry::{Outcome, Telemetry},
    traffic::{Observation, TrafficMemory},
};
use futures_util::{StreamExt, stream::FuturesUnordered};
use std::{
    collections::{HashMap, HashSet},
    future::Future,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::PathBuf,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::{Semaphore, mpsc},
    task::{JoinHandle, JoinSet},
};
use tokio_util::sync::CancellationToken;

const MAX_ACTIVE_FLOWS: usize = 1024;
const DESCRIPTOR_RESERVE: usize = 128;
const DESCRIPTORS_PER_FLOW: usize = 4;
const MAX_PENDING_CONNECTS: usize = 64;
const MAX_ACTIVE_UDP_ASSOCS: usize = 64;
const MAX_UDP_SESSIONS_PER_ASSOC: usize = 32;
const MAX_UDP_DATAGRAM: usize = 65507;
const UDP_ASSOC_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const UDP_SESSION_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const UDP_DNS_CACHE_TTL: Duration = Duration::from_secs(30);
const UDP_DNS_CACHE_MAX: usize = 128;
const DIAL_BUDGET: Duration = Duration::from_secs(5);
const READMISSION_GRACE: Duration = Duration::from_secs(2);
const ACCEPT_BACKOFF_MIN: Duration = Duration::from_millis(100);
const ACCEPT_BACKOFF_MAX: Duration = Duration::from_secs(1);
const ADDRESS_STAGGER: Duration = Duration::from_millis(60);
const BULK_UPLOAD_WINDOW: Duration = Duration::from_secs(1);
const BULK_UPLOAD_BYTES: u64 = 256 * 1024;
const HALF_CLOSE_DRAIN: Duration = Duration::from_secs(30);
const MAX_CONNECT_HEADER_BYTES: usize = 8192;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ProxyProtocol {
    Socks5,
    HttpConnect,
}

struct PrefixedReader<R> {
    prefix: Vec<u8>,
    offset: usize,
    inner: R,
}

impl<R: AsyncRead + Unpin> AsyncRead for PrefixedReader<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.offset < self.prefix.len() {
            let remaining = &self.prefix[self.offset..];
            let take = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..take]);
            self.offset += take;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

fn configure_tcp_keepalive(stream: &TcpStream) {
    let sock = socket2::SockRef::from(stream);
    let keepalive = socket2::TcpKeepalive::new()
        .with_time(Duration::from_secs(30))
        .with_interval(Duration::from_secs(10))
        .with_retries(3);
    let _ = sock.set_tcp_keepalive(&keepalive);
}

#[derive(Debug)]
struct PolicyBlocked(&'static str);

impl std::fmt::Display for PolicyBlocked {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for PolicyBlocked {}

fn is_policy_blocked(err: &io::Error) -> bool {
    err.get_ref()
        .is_some_and(|e| e.downcast_ref::<PolicyBlocked>().is_some())
}

#[derive(Clone, Default)]
struct FlowPolicy {
    hard_excluded: Vec<String>,
    soft_avoid: Vec<String>,
    preferred_pin: Option<String>,
}

pub struct ProxyConfig {
    pub bind: SocketAddr,
    pub network: Arc<Network>,
    pub config_dir: PathBuf,
    pub stats: Arc<Telemetry>,
    pub call_shield: Option<Arc<CallShield>>,
    pub budgets: Option<Arc<BudgetManager>>,
}
pub struct ProxyServer {
    inner: Arc<Server>,
    flow_slots: Arc<Semaphore>,
}

impl ProxyServer {
    pub fn new(config: ProxyConfig) -> Self {
        let flow_limit = active_flow_limit();
        Self {
            inner: Arc::new(Server::new(config)),
            flow_slots: Arc::new(Semaphore::new(flow_limit)),
        }
    }
}

struct Server {
    network: Arc<Network>,
    config_dir: PathBuf,
    stats: Arc<Telemetry>,
    call_shield: Option<Arc<CallShield>>,
    budgets: Option<Arc<BudgetManager>>,
    classifier: Classifier,
    rules: Mutex<(Instant, Option<std::time::SystemTime>, Arc<RuleSet>)>,
    traffic: Arc<TrafficMemory>,
    connect_slots: Arc<Semaphore>,
    udp_slots: Arc<Semaphore>,
    #[cfg(test)]
    legacy_loopback_wan_fixture: std::sync::atomic::AtomicBool,
    #[cfg(test)]
    connect_pause: Mutex<Option<Arc<ConnectPause>>>,
}
// A per-server test boundary for an in-flight connect. Kernel accept-queue
// overflow can reject a socket instead of leaving its handshake pending.
#[cfg(test)]
struct ConnectPause {
    iface: String,
    address: SocketAddr,
    entered: std::sync::atomic::AtomicBool,
    release: tokio::sync::Notify,
}
impl Server {
    fn new(c: ProxyConfig) -> Self {
        let (rules, mtime) = RuleSet::load_with_mtime(&c.config_dir);
        Self {
            network: c.network,
            config_dir: c.config_dir,
            stats: c.stats,
            call_shield: c.call_shield,
            budgets: c.budgets,
            classifier: Classifier::default(),
            rules: Mutex::new((Instant::now(), mtime, Arc::new(rules))),
            traffic: Arc::new(TrafficMemory::default()),
            connect_slots: Arc::new(Semaphore::new(
                active_flow_limit().min(MAX_PENDING_CONNECTS),
            )),
            udp_slots: Arc::new(Semaphore::new(MAX_ACTIVE_UDP_ASSOCS)),
            #[cfg(test)]
            legacy_loopback_wan_fixture: std::sync::atomic::AtomicBool::new(false),
            #[cfg(test)]
            connect_pause: Mutex::new(None),
        }
    }
    fn rules(&self) -> Arc<RuleSet> {
        let mut r = self.rules.lock().unwrap_or_else(|e| e.into_inner());
        if r.0.elapsed() > Duration::from_secs(2) {
            let current_mtime = RuleSet::rules_mtime(&self.config_dir);
            if current_mtime != r.1 {
                let (rules, mtime) = RuleSet::load_with_mtime(&self.config_dir);
                *r = (Instant::now(), mtime, Arc::new(rules));
            } else {
                r.0 = Instant::now();
            }
        }
        r.2.clone()
    }
}
pub async fn serve_socks_with_server(
    listener: TcpListener,
    proxy: Arc<ProxyServer>,
    cancel: CancellationToken,
) -> io::Result<()> {
    serve_listener_with_protocol_and_slots(
        listener,
        proxy.inner.clone(),
        proxy.flow_slots.clone(),
        ProxyProtocol::Socks5,
        cancel,
    )
    .await
}
pub async fn serve_http_connect_with_server(
    listener: TcpListener,
    proxy: Arc<ProxyServer>,
    cancel: CancellationToken,
) -> io::Result<()> {
    serve_listener_with_protocol_and_slots(
        listener,
        proxy.inner.clone(),
        proxy.flow_slots.clone(),
        ProxyProtocol::HttpConnect,
        cancel,
    )
    .await
}
pub async fn serve(config: ProxyConfig, cancel: CancellationToken) -> io::Result<()> {
    let listener = TcpListener::bind(config.bind).await?;
    serve_socks_listener(listener, config, cancel).await
}
pub async fn serve_socks_listener(
    listener: TcpListener,
    config: ProxyConfig,
    cancel: CancellationToken,
) -> io::Result<()> {
    let proxy = ProxyServer::new(config);
    serve_listener_with_protocol_and_slots(
        listener,
        proxy.inner,
        proxy.flow_slots,
        ProxyProtocol::Socks5,
        cancel,
    )
    .await
}
pub async fn serve_http_connect(config: ProxyConfig, cancel: CancellationToken) -> io::Result<()> {
    let listener = TcpListener::bind(config.bind).await?;
    serve_http_connect_listener(listener, config, cancel).await
}
pub async fn serve_http_connect_listener(
    listener: TcpListener,
    config: ProxyConfig,
    cancel: CancellationToken,
) -> io::Result<()> {
    let proxy = ProxyServer::new(config);
    serve_listener_with_protocol_and_slots(
        listener,
        proxy.inner,
        proxy.flow_slots,
        ProxyProtocol::HttpConnect,
        cancel,
    )
    .await
}
fn active_flow_limit() -> usize {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: getrlimit writes one correctly aligned, live rlimit value and
    // changes no process or system limit. Startup owns the optional soft raise.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } != 0 {
        return 32;
    }
    let soft = limit
        .rlim_cur
        .min((MAX_ACTIVE_FLOWS * DESCRIPTORS_PER_FLOW + DESCRIPTOR_RESERVE) as libc::rlim_t)
        as usize;
    (soft.saturating_sub(DESCRIPTOR_RESERVE) / DESCRIPTORS_PER_FLOW).clamp(1, MAX_ACTIVE_FLOWS)
}
async fn accept_reserved(
    listener: &TcpListener,
    slots: Arc<Semaphore>,
) -> io::Result<(TcpStream, SocketAddr, tokio::sync::OwnedSemaphorePermit)> {
    let permit = slots
        .acquire_owned()
        .await
        .map_err(|_| io::Error::other("proxy admission closed"))?;
    let (stream, peer) = listener.accept().await?;
    Ok((stream, peer, permit))
}
#[cfg_attr(not(test), allow(dead_code))]
async fn serve_listener(
    listener: TcpListener,
    server: Arc<Server>,
    cancel: CancellationToken,
) -> io::Result<()> {
    serve_listener_with_protocol(listener, server, ProxyProtocol::Socks5, cancel).await
}
async fn serve_listener_with_protocol(
    listener: TcpListener,
    server: Arc<Server>,
    protocol: ProxyProtocol,
    cancel: CancellationToken,
) -> io::Result<()> {
    let flow_limit = active_flow_limit();
    serve_listener_with_protocol_and_slots(
        listener,
        server,
        Arc::new(Semaphore::new(flow_limit)),
        protocol,
        cancel,
    )
    .await
}
async fn serve_listener_with_protocol_and_slots(
    listener: TcpListener,
    server: Arc<Server>,
    slots: Arc<Semaphore>,
    protocol: ProxyProtocol,
    cancel: CancellationToken,
) -> io::Result<()> {
    let flow_limit = active_flow_limit();
    if protocol == ProxyProtocol::Socks5 {
        eprintln!(
            "smartlbd-rust ev=proxy_resource_budget active_flows={flow_limit} pending_connects={}",
            flow_limit.min(MAX_PENDING_CONNECTS)
        );
    }
    let mut tasks = JoinSet::new();
    let mut accept_backoff = ACCEPT_BACKOFF_MIN;
    loop {
        tokio::select! {
            _=cancel.cancelled()=>break,
            Some(_)=tasks.join_next(),if !tasks.is_empty()=>{},
            accepted=accept_reserved(&listener, slots.clone())=>{
                match accepted {
                    Ok((stream,peer,permit)) => {
                        accept_backoff=ACCEPT_BACKOFF_MIN;
                        let server=server.clone();let cancel=cancel.clone();
                        tasks.spawn(async move {let _permit=permit;let _=server.handle_protocol(stream,peer,protocol,cancel).await;});
                    }
                    Err(error) if matches!(error.raw_os_error(),Some(libc::EMFILE | libc::ENFILE)) => {
                        eprintln!("smartlbd-rust ev=proxy_accept_resource_pressure errno={} retry_ms={}",error.raw_os_error().unwrap_or(0),accept_backoff.as_millis());
                        tokio::select! {_=cancel.cancelled()=>break,_=tokio::time::sleep(accept_backoff)=>{}}
                        accept_backoff=(accept_backoff*2).min(ACCEPT_BACKOFF_MAX);
                    }
                    Err(error) if matches!(error.kind(),io::ErrorKind::Interrupted|io::ErrorKind::ConnectionAborted) => {}
                    Err(error) => return Err(error),
                }
            }
        }
    }
    while tasks.join_next().await.is_some() {}
    Ok(())
}
struct Destination {
    host: String,
    port: u16,
}
fn canonical_address(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V6(v6) => v6
            .ip()
            .to_ipv4_mapped()
            .map_or(addr, |v4| SocketAddr::new(IpAddr::V4(v4), v6.port())),
        SocketAddr::V4(_) => addr,
    }
}
fn is_direct_lan_ip(ip: IpAddr) -> bool {
    match canonical_ip(ip) {
        IpAddr::V4(ip) => ip.is_private() || ip.is_loopback() || ip.is_link_local(),
        IpAddr::V6(ip) => ip.is_loopback() || ip.is_unique_local() || ip.is_unicast_link_local(),
    }
}
fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(ip) => ip.to_ipv4_mapped().map_or(IpAddr::V6(ip), IpAddr::V4),
        IpAddr::V4(_) => ip,
    }
}
fn system_dns_answers(addrs: impl IntoIterator<Item = SocketAddr>) -> io::Result<Vec<SocketAddr>> {
    let addrs: Vec<_> = addrs.into_iter().take(16).map(canonical_address).collect();
    if !addrs.is_empty() && addrs.iter().all(|addr| addr.ip().is_unspecified()) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            dns::Sinkhole,
        ));
    }
    Ok(addrs
        .into_iter()
        .filter(|addr| !addr.ip().is_unspecified())
        .collect())
}
fn dial_order(
    addrs: &[SocketAddr],
    prefer_ipv6: bool,
    mut admitted: impl FnMut(SocketAddr) -> bool,
) -> Vec<SocketAddr> {
    // Mapped IPv4 addresses use the IPv4 route, source and health admission.
    // Canonicalize before choosing a family and avoid racing the same endpoint
    // twice when both representations were returned.
    let mut seen = HashSet::new();
    let addrs: Vec<_> = addrs
        .iter()
        .copied()
        .map(canonical_address)
        .filter(|addr| seen.insert(*addr))
        .collect();
    let mut v4 = addrs.iter().filter(|addr| addr.is_ipv4());
    let mut v6 = addrs.iter().filter(|addr| addr.is_ipv6());
    let mut ordered = Vec::new();
    for _ in 0..4 {
        let choices = if prefer_ipv6 {
            [v6.next(), v4.next()]
        } else {
            [v4.next(), v6.next()]
        };
        for addr in choices.into_iter().flatten() {
            if admitted(*addr) {
                ordered.push(*addr);
            }
        }
    }
    ordered
}

/// Give a pending address a head start, but do not wait for its timer after
/// a definitive failure. In-flight alternatives remain eligible to win.
async fn race_addresses<T, Connect, Future, Validate, Failed>(
    addresses: Vec<SocketAddr>,
    stagger: Duration,
    mut connect: Connect,
    mut validate: Validate,
    mut failed: Failed,
) -> io::Result<T>
where
    Connect: FnMut(SocketAddr) -> Future,
    Future: std::future::Future<Output = (SocketAddr, io::Result<T>)>,
    Validate: FnMut(SocketAddr, &T) -> bool,
    Failed: FnMut(SocketAddr, &io::Error),
{
    let mut last = io::Error::new(
        io::ErrorKind::AddrNotAvailable,
        "no admitted address family",
    );
    let mut addresses = addresses.into_iter();
    let mut pending = FuturesUnordered::new();
    let Some(first) = addresses.next() else {
        return Err(last);
    };
    pending.push(connect(first));
    let mut next = addresses.next();
    let mut deadline = tokio::time::Instant::now() + stagger;
    loop {
        let result = tokio::select! {
            biased;
            result = pending.next(), if !pending.is_empty() => result,
            _ = tokio::time::sleep_until(deadline), if next.is_some() => None,
        };
        if let Some((addr, result)) = result {
            match result {
                Ok(stream) if validate(addr, &stream) => return Ok(stream),
                Ok(_) => {
                    last = io::Error::new(
                        io::ErrorKind::AddrNotAvailable,
                        "path changed during connect",
                    );
                }
                Err(error) => {
                    failed(addr, &error);
                    last = error;
                }
            }
        }
        if let Some(addr) = next.take() {
            pending.push(connect(addr));
            next = addresses.next();
            deadline = tokio::time::Instant::now() + stagger;
        }
        if pending.is_empty() {
            return Err(last);
        }
    }
}
enum SocksRequest {
    Connect(Destination),
    UdpAssociate(SocketAddr),
}

fn parse_socks5_udp_datagram(pkt: &[u8]) -> Option<(Destination, &[u8])> {
    if pkt.len() < 10 || pkt[0] != 0 || pkt[1] != 0 || pkt[2] != 0 {
        // RFC 1928: RSV must be 0 and FRAG != 0 is dropped.
        return None;
    }
    match pkt[3] {
        1 => {
            if pkt.len() < 10 {
                return None;
            }
            let ip = Ipv4Addr::new(pkt[4], pkt[5], pkt[6], pkt[7]);
            let port = u16::from_be_bytes([pkt[8], pkt[9]]);
            if port == 0 {
                return None;
            }
            Some((
                Destination {
                    host: ip.to_string(),
                    port,
                },
                &pkt[10..],
            ))
        }
        4 => {
            if pkt.len() < 22 {
                return None;
            }
            let octets: [u8; 16] = pkt[4..20].try_into().ok()?;
            let ip = Ipv6Addr::from(octets);
            let port = u16::from_be_bytes([pkt[20], pkt[21]]);
            if port == 0 {
                return None;
            }
            Some((
                Destination {
                    host: ip.to_string(),
                    port,
                },
                &pkt[22..],
            ))
        }
        3 => {
            let len = *pkt.get(4)? as usize;
            let end = 5usize.checked_add(len)?;
            let port_end = end.checked_add(2)?;
            if len == 0 || pkt.len() < port_end {
                return None;
            }
            let host = std::str::from_utf8(&pkt[5..end]).ok()?;
            if host.chars().any(|c| c.is_control() || c.is_whitespace()) {
                return None;
            }
            let port = u16::from_be_bytes([pkt[end], pkt[end + 1]]);
            if port == 0 {
                return None;
            }
            Some((
                Destination {
                    host: host.to_owned(),
                    port,
                },
                &pkt[port_end..],
            ))
        }
        _ => None,
    }
}

fn encode_socks5_udp_datagram(src: SocketAddr, payload: &[u8]) -> Option<Vec<u8>> {
    let header_len = match src.ip() {
        IpAddr::V4(_) => 10,
        IpAddr::V6(_) => 22,
    };
    if header_len + payload.len() > MAX_UDP_DATAGRAM {
        return None;
    }
    let mut out = Vec::with_capacity(header_len + payload.len());
    out.extend_from_slice(&[0, 0, 0]);
    match src.ip() {
        IpAddr::V4(ip) => {
            out.push(1);
            out.extend_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            out.push(4);
            out.extend_from_slice(&ip.octets());
        }
    }
    out.extend_from_slice(&src.port().to_be_bytes());
    out.extend_from_slice(payload);
    Some(out)
}

async fn socks5_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
) -> io::Result<SocksRequest> {
    let mut hello = [0u8; 2];
    stream.read_exact(&mut hello).await?;
    if hello[0] != 5 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "not SOCKS5"));
    }
    let mut methods = vec![0; hello[1] as usize];
    stream.read_exact(&mut methods).await?;
    if !methods.contains(&0) {
        stream.write_all(&[5, 255]).await?;
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "no supported SOCKS method",
        ));
    }
    stream.write_all(&[5, 0]).await?;
    let mut header = [0u8; 4];
    stream.read_exact(&mut header).await?;
    let failure = if header[0] != 5 || header[2] != 0 {
        Some(1)
    } else if !matches!(header[1], 1 | 3) {
        Some(7)
    } else if ![1, 3, 4].contains(&header[3]) {
        Some(8)
    } else {
        None
    };
    if let Some(code) = failure {
        reply(stream, code, None).await?;
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsupported SOCKS request",
        ));
    }
    let cmd = header[1];
    let host = match header[3] {
        1 => {
            let mut b = [0; 4];
            stream.read_exact(&mut b).await?;
            Ipv4Addr::from(b).to_string()
        }
        4 => {
            let mut b = [0; 16];
            stream.read_exact(&mut b).await?;
            Ipv6Addr::from(b).to_string()
        }
        3 => {
            let n = stream.read_u8().await? as usize;
            let mut b = vec![0; n];
            stream.read_exact(&mut b).await?;
            let host = String::from_utf8(b)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF8 SOCKS domain"))?;
            if host.is_empty() || host.chars().any(|c| c.is_control() || c.is_whitespace()) {
                reply(stream, 4, None).await?;
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid SOCKS domain",
                ));
            }
            host
        }
        _ => unreachable!(),
    };
    let port = stream.read_u16().await?;
    if cmd == 1 {
        if port == 0 {
            reply(stream, 4, None).await?;
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid destination port",
            ));
        }
        Ok(SocksRequest::Connect(Destination { host, port }))
    } else {
        // RFC 1928 UDP ASSOCIATE: client may send 0.0.0.0:0 or [::]:0.
        let hint = host
            .parse::<IpAddr>()
            .map(|ip| canonical_address(SocketAddr::new(ip, port)))
            .unwrap_or_else(|_| SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port));
        Ok(SocksRequest::UdpAssociate(hint))
    }
}

#[cfg_attr(not(test), allow(dead_code))]
async fn handshake<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S) -> io::Result<Destination> {
    match socks5_handshake(stream).await? {
        SocksRequest::Connect(dst) => Ok(dst),
        SocksRequest::UdpAssociate(_) => {
            reply(stream, 7, None).await?;
            Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "expected SOCKS CONNECT",
            ))
        }
    }
}
async fn reply<S: AsyncWrite + Unpin>(
    s: &mut S,
    code: u8,
    bound: Option<SocketAddr>,
) -> io::Result<()> {
    let bound = bound.unwrap_or_else(|| SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0));
    let mut b = vec![5, code, 0];
    match bound.ip() {
        IpAddr::V4(ip) => {
            b.push(1);
            b.extend_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            b.push(4);
            b.extend_from_slice(&ip.octets());
        }
    }
    b.extend_from_slice(&bound.port().to_be_bytes());
    s.write_all(&b).await
}
fn parse_connect_authority(target: &str) -> Option<(String, u16)> {
    let (host, port_str) = if let Some(rest) = target.strip_prefix('[') {
        let (addr, after) = rest.split_once(']')?;
        let port_str = after.strip_prefix(':')?;
        (addr, port_str)
    } else {
        let (host, port_str) = target.rsplit_once(':')?;
        if host.contains(':') {
            return None;
        }
        (host, port_str)
    };
    if host.is_empty()
        || host.contains('[')
        || host.contains(']')
        || host
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || c == '/')
    {
        return None;
    }
    let port = port_str.parse::<u16>().ok().filter(|p| *p > 0)?;
    Some((host.to_string(), port))
}
async fn write_http_status(stream: &mut TcpStream, status: &str) {
    let payload = format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    let _ = stream.write_all(payload.as_bytes()).await;
}
async fn http_connect_handshake(client: &mut TcpStream) -> io::Result<(Destination, Vec<u8>)> {
    let mut buf = Vec::with_capacity(512);
    let mut tmp = [0u8; 2048];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            if pos > MAX_CONNECT_HEADER_BYTES {
                write_http_status(client, "431 Request Header Fields Too Large").await;
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "CONNECT headers exceed limit",
                ));
            }
            break pos;
        }
        if buf.len() >= MAX_CONNECT_HEADER_BYTES {
            write_http_status(client, "431 Request Header Fields Too Large").await;
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "CONNECT headers exceed limit",
            ));
        }
        let n = client.read(&mut tmp).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "unexpected EOF during HTTP CONNECT",
            ));
        }
        buf.extend_from_slice(&tmp[..n]);
    };
    let header_text = std::str::from_utf8(&buf[..header_end])
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF8 HTTP CONNECT header"))?;
    let request_line = header_text.split("\r\n").next().unwrap_or("");
    let parts: Vec<&str> = request_line.split(' ').collect();
    if parts.len() != 3 {
        write_http_status(client, "400 Bad Request").await;
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "malformed HTTP CONNECT request line",
        ));
    }
    let (method, target, version) = (parts[0], parts[1], parts[2]);
    if !matches!(version, "HTTP/1.1" | "HTTP/1.0") {
        let status = if version.starts_with("HTTP/") {
            "505 HTTP Version Not Supported"
        } else {
            "400 Bad Request"
        };
        write_http_status(client, status).await;
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "unsupported HTTP version",
        ));
    }
    if method != "CONNECT" {
        write_http_status(client, "405 Method Not Allowed").await;
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "only CONNECT is supported",
        ));
    }
    let Some((host, port)) = parse_connect_authority(target) else {
        write_http_status(client, "400 Bad Request").await;
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid CONNECT target",
        ));
    };
    let leftover = buf[header_end + 4..].to_vec();
    Ok((Destination { host, port }, leftover))
}
async fn send_reply(
    protocol: ProxyProtocol,
    client: &mut TcpStream,
    code: u8,
    timed_out: bool,
    bound: Option<SocketAddr>,
) -> io::Result<()> {
    match protocol {
        ProxyProtocol::Socks5 => reply(client, code, bound).await,
        ProxyProtocol::HttpConnect => {
            if code == 0 {
                client
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await
            } else {
                let status = if code == 2 {
                    "403 Forbidden"
                } else if timed_out {
                    "504 Gateway Timeout"
                } else {
                    "502 Bad Gateway"
                };
                write_http_status(client, status).await;
                Ok(())
            }
        }
    }
}
fn probe_app(app: &str) -> bool {
    let app = app.trim().to_lowercase();
    matches!(
        app.as_str(),
        "smartlb" | "smartlb-ui" | "smartlbd" | "smartlbd-rust"
    ) || app.contains("smartlbguard")
        || app.contains("smartlb-guard")
        || app.contains("smartlbctl")
}
impl Server {
    #[cfg_attr(not(test), allow(dead_code))]
    async fn handle(
        &self,
        client: TcpStream,
        peer: SocketAddr,
        cancel: CancellationToken,
    ) -> io::Result<()> {
        self.handle_protocol(client, peer, ProxyProtocol::Socks5, cancel)
            .await
    }

    async fn handle_protocol(
        &self,
        mut client: TcpStream,
        peer: SocketAddr,
        protocol: ProxyProtocol,
        cancel: CancellationToken,
    ) -> io::Result<()> {
        configure_tcp_keepalive(&client);
        let (request, leftover) = match protocol {
            ProxyProtocol::Socks5 => {
                let req = tokio::select! {
                    _ = cancel.cancelled() => return Ok(()),
                    r = tokio::time::timeout(Duration::from_secs(5), socks5_handshake(&mut client)) =>
                        r.map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SOCKS handshake deadline"))??
                };
                match req {
                    SocksRequest::Connect(dst) => (dst, Vec::new()),
                    SocksRequest::UdpAssociate(hint) => {
                        return self.handle_udp_associate(client, peer, hint, cancel).await;
                    }
                }
            }
            ProxyProtocol::HttpConnect => tokio::select! {
                _ = cancel.cancelled() => return Ok(()),
                r = tokio::time::timeout(Duration::from_secs(5), http_connect_handshake(&mut client)) =>
                    r.map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "CONNECT handshake deadline"))??
            },
        };
        let listener = if peer.ip().is_loopback() && !self.network.allow_loopback_tests() {
            Some(client.local_addr()?)
        } else {
            None
        };
        let classify = async {
            match listener {
                Some(listener) => self.classifier.process(peer, listener).await,
                None => String::new(),
            }
        };
        self.handle_request_with_protocol(
            client,
            &request,
            protocol,
            leftover,
            cancel,
            classify,
            self.system_addresses(&request),
        )
        .await
    }

    #[cfg_attr(not(test), allow(dead_code))]
    async fn handle_request<C, R>(
        &self,
        client: TcpStream,
        request: &Destination,
        cancel: CancellationToken,
        classify: C,
        resolve: R,
    ) -> io::Result<()>
    where
        C: Future<Output = String>,
        R: Future<Output = io::Result<Vec<SocketAddr>>>,
    {
        self.handle_request_with_protocol(
            client,
            request,
            ProxyProtocol::Socks5,
            Vec::new(),
            cancel,
            classify,
            resolve,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_request_with_protocol<C, R>(
        &self,
        mut client: TcpStream,
        request: &Destination,
        protocol: ProxyProtocol,
        leftover: Vec<u8>,
        cancel: CancellationToken,
        classify: C,
        resolve: R,
    ) -> io::Result<()>
    where
        C: Future<Output = String>,
        R: Future<Output = io::Result<Vec<SocketAddr>>>,
    {
        if let Ok(ip) = request.host.parse::<IpAddr>()
            && is_direct_lan_ip(ip)
            && !self.is_legacy_loopback_wan_fixture(ip)
        {
            return self
                .handle_direct_lan_addrs_with_protocol(
                    client,
                    &[SocketAddr::new(canonical_ip(ip), request.port)],
                    None,
                    protocol,
                    leftover,
                    cancel,
                )
                .await;
        }
        // The app decides the strategy, and DNS can veto a connection. Run
        // these independent checks together, but don't acquire a path or dial
        // until both have finished. A changed network invalidates early DNS.
        let incarnations = self.network.incarnations();
        let (app, (system, resolution_elapsed)) = tokio::select! {
            biased;
            _ = cancel.cancelled() => return Ok(()),
            preflight = async {
                tokio::join!(classify, async {
                    let started = Instant::now();
                    let result = resolve.await;
                    (result, started.elapsed())
                })
            } => preflight,
        };
        let probe = probe_app(&app);
        let started = Instant::now();
        // A brief outage can leave every link between its first and third
        // successful proof. Hold only new WAN requests, with no socket lease
        // or connect permit. Apply policy and recheck DNS epochs after waking.
        if !probe
            && system
                .as_ref()
                .is_ok_and(|addrs| !self.direct_lan_only(addrs))
            && !self.network.has_usable_interface()
        {
            let mut changes = self.network.subscribe_admission_changes();
            let grace = READMISSION_GRACE.min(DIAL_BUDGET.saturating_sub(resolution_elapsed));
            let deadline = tokio::time::sleep(grace);
            tokio::pin!(deadline);
            // Subscribe before checking again so an admission cannot be lost.
            while !self.network.has_usable_interface() {
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => return Ok(()),
                    _ = &mut deadline => break,
                    changed = changes.changed() => if changed.is_err() { break; },
                }
            }
        }
        let decision =
            self.rules()
                .evaluate(&app, &request.host, request.port, &self.network.strategy());
        let strategy = decision.strategy;
        let bulk = strategy == "bandwidth";
        let is_critical = !probe
            && (matches!(strategy.as_str(), "latency" | "stability")
                || matches!(decision.category.as_str(), "call" | "critical")
                || matches!(request.port, 22 | 993 | 3478));
        let policy = if probe {
            FlowPolicy::default()
        } else {
            let mut hard_excluded = Vec::new();
            let mut soft_avoid = Vec::new();
            let mut preferred_pin = None;
            let links = self.network.snapshot();
            if decision.block_on_cellular {
                for l in &links {
                    if l.iface.cellular {
                        hard_excluded.push(l.iface.name.clone());
                    }
                }
            }
            if let Some(budgets) = &self.budgets {
                let ssid = self.network.ssid();
                let cell_policy = self.network.cellular_policy();
                let (hard, soft) =
                    budgets.exclusions_for(&links, &ssid, cell_policy, bulk, is_critical);
                for h in hard {
                    if !hard_excluded.contains(&h) {
                        hard_excluded.push(h);
                    }
                }
                for s in soft {
                    if !soft_avoid.contains(&s) && !hard_excluded.contains(&s) {
                        soft_avoid.push(s);
                    }
                }
            }
            if let Some(pin) = decision.pin_iface
                && !hard_excluded.contains(&pin)
            {
                preferred_pin = Some(pin);
            }
            if let Some(cs) = &self.call_shield
                && let Some(pref) = cs.preferred_call_iface()
            {
                if preferred_pin.is_none()
                    && (strategy == "latency" || decision.category == "call")
                    && !hard_excluded.contains(&pref)
                {
                    preferred_pin = Some(pref.clone());
                }
                if bulk
                    && preferred_pin.as_deref() != Some(pref.as_str())
                    && !hard_excluded.contains(&pref)
                    && !soft_avoid.contains(&pref)
                {
                    soft_avoid.push(pref);
                }
            }
            FlowPolicy {
                hard_excluded,
                soft_avoid,
                preferred_pin,
            }
        };
        let direction = self.traffic.direction(&app, &request.host, request.port);
        self.stats.begin(probe, &strategy);
        // A changed interface invalidates the answer, not the time already
        // spent resolving it. Re-resolution shares the original deadline.
        let credited = resolution_elapsed;
        let resolved = if incarnations != self.network.incarnations() {
            let resolve_budget = DIAL_BUDGET.saturating_sub(credited + started.elapsed());
            tokio::select! {
                _ = cancel.cancelled() => {
                    self.stats.outcome(probe, Outcome::Cancelled, None, credited + started.elapsed());
                    return Ok(());
                }
                r = tokio::time::timeout(resolve_budget, self.system_addresses(request)) => {
                    r.unwrap_or_else(|_| Err(io::Error::new(io::ErrorKind::TimedOut, "SOCKS dial deadline")))
                }
            }
        } else {
            system
        };
        let result = match resolved {
            Ok(addrs) if self.direct_lan_only(&addrs) => {
                return self
                    .handle_direct_lan_addrs_with_protocol(
                        client,
                        &addrs,
                        Some((probe, credited + started.elapsed())),
                        protocol,
                        leftover,
                        cancel,
                    )
                    .await;
            }
            Ok(addrs) => {
                let budget = DIAL_BUDGET.saturating_sub(credited + started.elapsed());
                let dial =
                    self.dial_resolved(request, &strategy, direction, bulk, probe, &policy, &addrs);
                tokio::select! {
                    _ = cancel.cancelled() => {
                        self.stats.outcome(probe, Outcome::Cancelled, None, credited + started.elapsed());
                        return Ok(());
                    }
                    r = tokio::time::timeout(budget, dial) => {
                        r.unwrap_or_else(|_| Err(io::Error::new(io::ErrorKind::TimedOut, "SOCKS dial deadline")))
                    }
                }
            }
            Err(e) => Err(e),
        };
        let (mut upstream, lease, outcome) = match result {
            Ok(ok) => ok,
            Err(e) => {
                let blocked = dns::is_sinkhole(&e) || is_policy_blocked(&e);
                self.stats.outcome(
                    probe,
                    if blocked {
                        Outcome::Blocked
                    } else {
                        Outcome::Failure
                    },
                    None,
                    credited + started.elapsed(),
                );
                if blocked && !probe && !app.is_empty() {
                    self.stats.record_app_blocked(&app);
                }
                let code = if e.kind() == io::ErrorKind::ConnectionRefused {
                    5
                } else if blocked {
                    2
                } else {
                    4
                };
                let _ = send_reply(
                    protocol,
                    &mut client,
                    code,
                    e.kind() == io::ErrorKind::TimedOut,
                    None,
                )
                .await;
                return Err(e);
            }
        };
        if let Err(error) =
            send_reply(protocol, &mut client, 0, false, upstream.local_addr().ok()).await
        {
            self.stats.outcome(
                probe,
                Outcome::Cancelled,
                None,
                credited + started.elapsed(),
            );
            return Err(error);
        }
        self.stats.outcome(
            probe,
            outcome,
            Some(&lease.iface.name),
            credited + started.elapsed(),
        );
        if !probe && !app.is_empty() {
            self.stats.record_app_connection(&app);
        }
        self.network.connected(&lease.iface);
        // The owning lease remains here until BOTH copy directions complete.
        // A FIN from the client must not release the path while its response
        // is still downloading, or terminate that response prematurely.
        let observation = (!probe).then(|| self.traffic.observe(&app, &request.host, request.port));
        relay_with_prefix(
            &mut client,
            leftover,
            &mut upstream,
            &lease.iface,
            &self.network,
            &self.stats,
            probe,
            &app,
            observation.as_ref(),
            cancel,
        )
        .await
    }

    fn direct_lan_only(&self, addrs: &[SocketAddr]) -> bool {
        !addrs.is_empty()
            && addrs.iter().all(|addr| {
                is_direct_lan_ip(addr.ip()) && !self.is_legacy_loopback_wan_fixture(addr.ip())
            })
    }

    fn is_legacy_loopback_wan_fixture(&self, ip: IpAddr) -> bool {
        #[cfg(test)]
        {
            canonical_ip(ip).is_loopback()
                && self
                    .legacy_loopback_wan_fixture
                    .load(std::sync::atomic::Ordering::Relaxed)
        }
        #[cfg(not(test))]
        {
            let _ = ip;
            false
        }
    }

    async fn handle_direct_lan_addrs_with_protocol(
        &self,
        mut client: TcpStream,
        addrs: &[SocketAddr],
        telemetry: Option<(bool, Duration)>,
        protocol: ProxyProtocol,
        leftover: Vec<u8>,
        cancel: CancellationToken,
    ) -> io::Result<()> {
        let target_addrs: Vec<_> = addrs.iter().copied().map(canonical_address).collect();
        let connect = async {
            let _permit = self
                .connect_slots
                .clone()
                .acquire_owned()
                .await
                .map_err(|_| io::Error::other("proxy connect admission closed"))?;
            let mut last = io::Error::new(io::ErrorKind::NotConnected, "no LAN address");
            for addr in target_addrs {
                match TcpStream::connect(addr).await {
                    Ok(stream) => return Ok(stream),
                    Err(err) => last = err,
                }
            }
            Err(last)
        };
        let result = tokio::select! {
            _ = cancel.cancelled() => {
                if let Some((probe, elapsed)) = telemetry {
                    self.stats.outcome(probe, Outcome::Cancelled, None, elapsed);
                }
                return Ok(());
            }
            result = tokio::time::timeout(Duration::from_secs(5), connect) =>
                result.unwrap_or_else(|_| Err(io::Error::new(io::ErrorKind::TimedOut, "LAN connect deadline"))),
        };
        let mut upstream = match result {
            Ok(stream) => {
                configure_tcp_keepalive(&stream);
                let _ = stream.set_nodelay(true);
                stream
            }
            Err(error) => {
                if let Some((probe, elapsed)) = telemetry {
                    self.stats.outcome(probe, Outcome::Failure, None, elapsed);
                }
                let code = if error.kind() == io::ErrorKind::ConnectionRefused {
                    5
                } else {
                    4
                };
                let _ = send_reply(
                    protocol,
                    &mut client,
                    code,
                    error.kind() == io::ErrorKind::TimedOut,
                    None,
                )
                .await;
                return Err(error);
            }
        };
        if let Err(error) =
            send_reply(protocol, &mut client, 0, false, upstream.local_addr().ok()).await
        {
            if let Some((probe, elapsed)) = telemetry {
                self.stats.outcome(probe, Outcome::Cancelled, None, elapsed);
            }
            return Err(error);
        }
        if let Some((probe, elapsed)) = telemetry {
            self.stats.outcome(probe, Outcome::Success, None, elapsed);
        }
        let (cr, mut cw) = client.split();
        let mut cr = PrefixedReader {
            prefix: leftover,
            offset: 0,
            inner: cr,
        };
        let (mut ur, mut uw) = upstream.split();
        let upload = async {
            tokio::io::copy(&mut cr, &mut uw).await?;
            uw.shutdown().await
        };
        let download = async {
            tokio::io::copy(&mut ur, &mut cw).await?;
            cw.shutdown().await
        };
        drive_half_close_relay(upload, download, cancel).await
    }

    fn build_flow_policy(
        &self,
        decision: &crate::rules::RuleDecision,
        strategy: &str,
        bulk: bool,
        is_critical: bool,
        probe: bool,
    ) -> FlowPolicy {
        if probe {
            return FlowPolicy::default();
        }
        let mut hard_excluded = Vec::new();
        let mut soft_avoid = Vec::new();
        let mut preferred_pin = None;
        let links = self.network.snapshot();
        if decision.block_on_cellular {
            for l in &links {
                if l.iface.cellular {
                    hard_excluded.push(l.iface.name.clone());
                }
            }
        }
        if let Some(budgets) = &self.budgets {
            let ssid = self.network.ssid();
            let cell_policy = self.network.cellular_policy();
            let (hard, soft) =
                budgets.exclusions_for(&links, &ssid, cell_policy, bulk, is_critical);
            for h in hard {
                if !hard_excluded.contains(&h) {
                    hard_excluded.push(h);
                }
            }
            for s in soft {
                if !soft_avoid.contains(&s) && !hard_excluded.contains(&s) {
                    soft_avoid.push(s);
                }
            }
        }
        if let Some(ref pin) = decision.pin_iface
            && !hard_excluded.contains(pin)
        {
            preferred_pin = Some(pin.clone());
        }
        if let Some(cs) = &self.call_shield
            && let Some(pref) = cs.preferred_call_iface()
        {
            if preferred_pin.is_none()
                && (strategy == "latency" || decision.category == "call")
                && !hard_excluded.contains(&pref)
            {
                preferred_pin = Some(pref.clone());
            }
            if bulk
                && preferred_pin.as_deref() != Some(pref.as_str())
                && !hard_excluded.contains(&pref)
                && !soft_avoid.contains(&pref)
            {
                soft_avoid.push(pref);
            }
        }
        FlowPolicy {
            hard_excluded,
            soft_avoid,
            preferred_pin,
        }
    }

    async fn handle_udp_associate(
        &self,
        mut client: TcpStream,
        peer: SocketAddr,
        hint: SocketAddr,
        cancel: CancellationToken,
    ) -> io::Result<()> {
        let Ok(_udp_permit) = self.udp_slots.clone().try_acquire_owned() else {
            let _ = reply(&mut client, 1, None).await;
            return Err(io::Error::other("UDP association limit reached"));
        };
        let local_addr = client.local_addr()?;
        let relay_ip = if local_addr.ip().is_loopback() {
            canonical_ip(local_addr.ip())
        } else {
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        };
        let relay = Arc::new(UdpSocket::bind(SocketAddr::new(relay_ip, 0)).await?);
        let relay_addr = relay.local_addr()?;
        let listener = if peer.ip().is_loopback() && !self.network.allow_loopback_tests() {
            Some(local_addr)
        } else {
            None
        };
        let app = match listener {
            Some(l) => tokio::select! {
                biased;
                _ = cancel.cancelled() => return Ok(()),
                found = self.classifier.process(peer, l) => found,
            },
            None => String::new(),
        };
        let probe = probe_app(&app);
        reply(&mut client, 0, Some(relay_addr)).await?;

        let expected_client_ip = canonical_ip(peer.ip());
        let initial_client = if !hint.ip().is_unspecified()
            && hint.port() != 0
            && canonical_ip(hint.ip()) == expected_client_ip
        {
            Some(canonical_address(hint))
        } else {
            None
        };
        let client_udp: Arc<Mutex<Option<SocketAddr>>> = Arc::new(Mutex::new(initial_client));
        let assoc_epoch = Instant::now();
        let assoc_last_ms = Arc::new(std::sync::atomic::AtomicU64::new(0));

        struct UdpSession {
            socket: Arc<UdpSocket>,
            lease: Option<PathLease>,
            bulk: bool,
            last_used_ms: Arc<std::sync::atomic::AtomicU64>,
            task: JoinHandle<()>,
        }
        impl Drop for UdpSession {
            fn drop(&mut self) {
                self.task.abort();
            }
        }

        let mut sessions: HashMap<SocketAddr, UdpSession> = HashMap::new();
        let mut dns_cache: HashMap<(String, u16), (Vec<SocketAddr>, Instant)> = HashMap::new();
        let mut recv_buf = vec![0u8; MAX_UDP_DATAGRAM];
        let mut tcp_eof = [0u8; 1];

        loop {
            let last_ms = assoc_last_ms.load(std::sync::atomic::Ordering::Relaxed);
            let now_ms = assoc_epoch.elapsed().as_millis() as u64;
            let remaining = UDP_ASSOC_IDLE_TIMEOUT
                .saturating_sub(Duration::from_millis(now_ms.saturating_sub(last_ms)));
            if remaining.is_zero() {
                break;
            }
            let idle_deadline = tokio::time::Instant::now() + remaining;
            tokio::select! {
                biased;
                _ = cancel.cancelled() => break,
                res = client.read(&mut tcp_eof) => {
                    // RFC 1928: UDP association terminates when TCP control closes.
                    if matches!(res, Ok(0) | Err(_)) {
                        break;
                    }
                }
                _ = tokio::time::sleep_until(idle_deadline) => {
                    let latest = assoc_last_ms.load(std::sync::atomic::Ordering::Relaxed);
                    if assoc_epoch.elapsed().as_millis() as u64 >= latest.saturating_add(UDP_ASSOC_IDLE_TIMEOUT.as_millis() as u64) {
                        break;
                    }
                    continue;
                }
                res = relay.recv_from(&mut recv_buf) => {
                    let Ok((n, src)) = res else {
                        break;
                    };
                    let src = canonical_address(src);
                    if src.ip() != expected_client_ip {
                        continue;
                    }
                    {
                        let mut lock = client_udp.lock().unwrap_or_else(|e| e.into_inner());
                        match *lock {
                            Some(locked) if locked != src => continue,
                            Some(_) => {}
                            None => *lock = Some(src),
                        }
                    }
                    let tick_ms = assoc_epoch.elapsed().as_millis() as u64;
                    assoc_last_ms.store(tick_ms, std::sync::atomic::Ordering::Relaxed);
                    let Some((dst, payload)) = parse_socks5_udp_datagram(&recv_buf[..n]) else {
                        continue;
                    };
                    sessions.retain(|_, s| {
                        tick_ms.saturating_sub(s.last_used_ms.load(std::sync::atomic::Ordering::Relaxed))
                            < UDP_SESSION_IDLE_TIMEOUT.as_millis() as u64
                    });
                    let decision = self
                        .rules()
                        .evaluate(&app, &dst.host, dst.port, &self.network.strategy());
                    let strategy = decision.strategy.clone();
                    let bulk = strategy == "bandwidth";
                    let is_critical = !probe
                        && (matches!(strategy.as_str(), "latency" | "stability")
                            || matches!(decision.category.as_str(), "call" | "critical")
                            || matches!(dst.port, 22 | 993 | 3478 | 53));
                    let addrs = if let Ok(ip) = dst.host.parse::<IpAddr>() {
                        vec![canonical_address(SocketAddr::new(ip, dst.port))]
                    } else {
                        let key = (dst.host.to_ascii_lowercase(), dst.port);
                        if let Some((cached, at)) = dns_cache.get(&key)
                            && at.elapsed() < UDP_DNS_CACHE_TTL
                        {
                            cached.clone()
                        } else {
                            let dns_res = tokio::select! {
                                biased;
                                _ = cancel.cancelled() => break,
                                r = self.system_addresses(&dst) => r,
                            };
                            let resolved = match dns_res {
                                Ok(found) if !found.is_empty() => found,
                                Err(e) if dns::is_sinkhole(&e) => {
                                    self.stats.begin(probe, &strategy);
                                    self.stats.outcome(probe, Outcome::Blocked, None, Duration::ZERO);
                                    if !probe && !app.is_empty() {
                                        self.stats.record_app_blocked(&app);
                                    }
                                    continue;
                                }
                                _ => {
                                    let mut scoped = Vec::new();
                                    let snapshot = self.network.snapshot();
                                    for link in snapshot.into_iter().filter(|l| l.eligible).take(2) {
                                        if let Ok(found) = tokio::select! {
                                            biased;
                                            _ = cancel.cancelled() => break,
                                            r = dns::resolve_on_interface(&link.iface, &dst.host, dst.port, Duration::from_millis(600)) => r,
                                        } {
                                            scoped.extend(found);
                                            if !scoped.is_empty() {
                                                break;
                                            }
                                        }
                                    }
                                    scoped
                                }
                            };
                            if !resolved.is_empty() {
                                if dns_cache.len() >= UDP_DNS_CACHE_MAX
                                    && let Some(oldest) = dns_cache
                                        .iter()
                                        .min_by_key(|(_, (_, at))| *at)
                                        .map(|(k, _)| k.clone())
                                {
                                    dns_cache.remove(&oldest);
                                }
                                dns_cache.insert(key, (resolved.clone(), Instant::now()));
                            }
                            resolved
                        }
                    };
                    if addrs.is_empty() {
                        continue;
                    }
                    let direct_lan = self.direct_lan_only(&addrs);
                    let mut chosen_remote = addrs.iter().copied().find(|a| sessions.contains_key(a));
                    if let Some(remote) = chosen_remote
                        && let Some(existing) = sessions.get_mut(&remote)
                    {
                        let still_valid = match &existing.lease {
                            None => true,
                            Some(lease) => self.network.validate_addr(&lease.iface, remote, existing.bulk),
                        };
                        if still_valid {
                            existing.last_used_ms.store(tick_ms, std::sync::atomic::Ordering::Relaxed);
                            if existing.socket.send_to(payload, remote).await.is_ok()
                                && let Some(lease) = &existing.lease
                            {
                                let n = payload.len() as u64;
                                self.network.add_bytes(&lease.iface, n, 0);
                                self.stats.add_bytes_for_app(probe, &lease.iface.name, lease.iface.cellular, &app, n, 0);
                            }
                            continue;
                        } else {
                            sessions.remove(&remote);
                            chosen_remote = None;
                        }
                    }
                    let _ = chosen_remote;
                    if sessions.len() >= MAX_UDP_SESSIONS_PER_ASSOC
                        && let Some(lru) = sessions
                            .iter()
                            .min_by_key(|(_, s)| s.last_used_ms.load(std::sync::atomic::Ordering::Relaxed))
                            .map(|(k, _)| *k)
                    {
                        sessions.remove(&lru);
                    }
                    let (socket, lease, remote) = if direct_lan {
                        let remote = addrs[0];
                        let bind_ip = if remote.is_ipv6() {
                            IpAddr::V6(Ipv6Addr::UNSPECIFIED)
                        } else {
                            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
                        };
                        let Ok(sock) = UdpSocket::bind(SocketAddr::new(bind_ip, 0)).await else {
                            continue;
                        };
                        (Arc::new(sock), None, remote)
                    } else {
                        let mut policy = self.build_flow_policy(&decision, &strategy, bulk, is_critical, probe);
                        if !bulk
                            && !probe
                            && policy.preferred_pin.is_none()
                            && let Some(cs) = &self.call_shield
                            && let Some(pref) = cs.preferred_call_iface()
                            && !policy.hard_excluded.contains(&pref)
                        {
                            policy.preferred_pin = Some(pref);
                        }
                        let acquire_with_policy = || {
                            if !probe
                                && let Some(ref pin) = policy.preferred_pin
                                && !policy.hard_excluded.contains(pin)
                                && let Some(pinned) = self.network.acquire_named(pin, bulk)
                            {
                                return Some(pinned);
                            }
                            if !policy.soft_avoid.is_empty() {
                                let mut with_soft = policy.hard_excluded.clone();
                                with_soft.extend(policy.soft_avoid.iter().cloned());
                                if let Some(l) = self.network.acquire_for(&strategy, FlowDirection::Unknown, &with_soft) {
                                    return Some(l);
                                }
                            }
                            self.network.acquire_for(&strategy, FlowDirection::Unknown, &policy.hard_excluded)
                        };
                        let Some(lease) = acquire_with_policy() else {
                            if !probe && !policy.hard_excluded.is_empty() && !app.is_empty() {
                                self.stats.record_app_blocked(&app);
                            }
                            continue;
                        };
                        let order = dial_order(&addrs, self.network.prefer_ipv6(&lease.iface), |a| {
                            self.network.validate_addr(&lease.iface, a, bulk)
                        });
                        let Some(remote) = order.into_iter().next() else {
                            continue;
                        };
                        let Ok(sock) = platform::bind_udp_bound(&lease.iface, remote.is_ipv6()) else {
                            continue;
                        };
                        self.stats.begin(probe, &strategy);
                        self.stats.outcome(probe, Outcome::Success, Some(&lease.iface.name), Duration::ZERO);
                        if !probe && !app.is_empty() {
                            self.stats.record_app_connection(&app);
                        }
                        self.network.connected(&lease.iface);
                        (Arc::new(sock), Some(lease), remote)
                    };
                    if socket.send_to(payload, remote).await.is_err() {
                        continue;
                    }
                    if let Some(ref lease) = lease {
                        let n = payload.len() as u64;
                        self.network.add_bytes(&lease.iface, n, 0);
                        self.stats.add_bytes_for_app(probe, &lease.iface.name, lease.iface.cellular, &app, n, 0);
                    }
                    let rx_sock = socket.clone();
                    let rx_relay = relay.clone();
                    let rx_client = client_udp.clone();
                    let rx_net = self.network.clone();
                    let rx_stats = self.stats.clone();
                    let rx_iface = lease.as_ref().map(|l| l.iface.clone());
                    let rx_app = app.clone();
                    let rx_cancel = cancel.clone();
                    let rx_assoc_last = assoc_last_ms.clone();
                    let sess_last_ms = Arc::new(std::sync::atomic::AtomicU64::new(tick_ms));
                    let rx_sess_last = sess_last_ms.clone();
                    let mut rx_changes = self.network.subscribe_admission_changes();
                    let task = tokio::spawn(async move {
                        let mut buf = vec![0u8; MAX_UDP_DATAGRAM];
                        loop {
                            tokio::select! {
                                biased;
                                _ = rx_cancel.cancelled() => break,
                                _ = rx_changes.changed(), if rx_iface.is_some() => {
                                    if let Some(ref iface) = rx_iface
                                        && !rx_net.can_continue_stream(iface)
                                    {
                                        break;
                                    }
                                }
                                res = rx_sock.recv_from(&mut buf) => {
                                    let Ok((len, from)) = res else { break; };
                                    let now_ms = assoc_epoch.elapsed().as_millis() as u64;
                                    rx_assoc_last.store(now_ms, std::sync::atomic::Ordering::Relaxed);
                                    rx_sess_last.store(now_ms, std::sync::atomic::Ordering::Relaxed);
                                    let from = canonical_address(from);
                                    let target = *rx_client.lock().unwrap_or_else(|e| e.into_inner());
                                    let Some(target) = target else { continue; };
                                    if let Some(encoded) = encode_socks5_udp_datagram(from, &buf[..len])
                                        && rx_relay.send_to(&encoded, target).await.is_ok()
                                        && let Some(ref iface) = rx_iface
                                    {
                                        rx_net.add_bytes(iface, 0, len as u64);
                                        rx_stats.add_bytes_for_app(probe, &iface.name, iface.cellular, &rx_app, 0, len as u64);
                                    }
                                }
                            }
                        }
                    });
                    sessions.insert(
                        remote,
                        UdpSession {
                            socket,
                            lease,
                            bulk,
                            last_used_ms: sess_last_ms,
                            task,
                        },
                    );
                }
            }
        }
        drop(sessions);
        Ok(())
    }
    async fn system_addresses(&self, dst: &Destination) -> io::Result<Vec<SocketAddr>> {
        Ok(if let Ok(ip) = dst.host.parse::<IpAddr>() {
            vec![canonical_address(SocketAddr::new(ip, dst.port))]
        } else {
            let limit = if self.stats.dns_degraded() {
                Duration::from_millis(200)
            } else {
                Duration::from_millis(500)
            };
            match tokio::time::timeout(
                limit,
                tokio::net::lookup_host((dst.host.as_str(), dst.port)),
            )
            .await
            {
                Ok(Ok(found)) => {
                    self.stats.record_dns_success();
                    system_dns_answers(found)?
                }
                Ok(Err(_)) => Vec::new(),
                Err(_) => {
                    self.stats.record_dns_timeout();
                    Vec::new()
                }
            }
        })
    }

    #[cfg(test)]
    async fn dial(
        &self,
        dst: &Destination,
        strategy: &str,
        direction: FlowDirection,
        bulk: bool,
    ) -> io::Result<(TcpStream, PathLease, Outcome)> {
        let system = self.system_addresses(dst).await?;
        self.dial_resolved(
            dst,
            strategy,
            direction,
            bulk,
            false,
            &FlowPolicy::default(),
            &system,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn dial_resolved(
        &self,
        dst: &Destination,
        strategy: &str,
        direction: FlowDirection,
        bulk: bool,
        probe: bool,
        policy: &FlowPolicy,
        system: &[SocketAddr],
    ) -> io::Result<(TcpStream, PathLease, Outcome)> {
        let mut excluded = Vec::new();
        let acquire = |excluded: &[String]| {
            if !probe
                && let Some(ref pin) = policy.preferred_pin
                && !excluded.contains(pin)
                && !policy.hard_excluded.contains(pin)
                && let Some(pinned) = self.network.acquire_named(pin, bulk)
            {
                return Some(pinned);
            }
            let mut combined: Vec<String> = excluded.to_vec();
            combined.extend(policy.hard_excluded.iter().cloned());
            let try_acquire = |exc: &[String]| {
                if probe {
                    self.network.acquire_probe(strategy, direction, exc)
                } else {
                    self.network.acquire_for(strategy, direction, exc)
                }
            };
            if !policy.soft_avoid.is_empty() {
                let mut with_soft = combined.clone();
                with_soft.extend(policy.soft_avoid.iter().cloned());
                if let Some(lease) = try_acquire(&with_soft) {
                    return Some(lease);
                }
            }
            try_acquire(&combined)
        };
        let primary = acquire(&excluded).ok_or_else(|| {
            if !probe && !policy.hard_excluded.is_empty() && self.network.has_usable_interface() {
                io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    PolicyBlocked("blocked by cellular or budget policy"),
                )
            } else {
                io::Error::new(
                    io::ErrorKind::NetworkUnreachable,
                    "no admitted network path",
                )
            }
        })?;
        let primary_name = primary.iface.name.clone();
        excluded.push(primary_name.clone());
        let mut pending = FuturesUnordered::new();
        // A scoped DNS result may start the next proven path while the first
        // path retries its addresses. Keep explicit DNS sinkholes authoritative.
        let (early_failure, mut early_failures) = mpsc::channel(8);
        let mut finished_failures = HashSet::new();
        pending.push(self.attempt(primary, dst, system, bulk, early_failure.clone()));
        let mut primary_failed = false;
        let mut last = io::Error::new(io::ErrorKind::NotConnected, "no usable network path");
        let mut exhausted = false;
        // Give a throughput-selected path a fair connection opportunity.
        // Otherwise low-latency handshakes can repeatedly defeat the scheduler.
        // An explicit error still starts the next path immediately.
        let hedge_delay = if strategy == "bandwidth" {
            Duration::from_millis(750)
        } else if strategy == "balanced" {
            Duration::from_millis(250)
        } else {
            Duration::from_millis(150)
        };
        let mut hedge =
            tokio::time::interval_at(tokio::time::Instant::now() + hedge_delay, hedge_delay);
        hedge.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            let mut advance = false;
            tokio::select! {
                biased;
                result = pending.next(), if !pending.is_empty() => {
                    if let Some((lease,result)) = result {
                        match result {
                            Ok(stream) => {
                                let outcome=if lease.iface.name==primary_name {Outcome::Success} else if primary_failed {Outcome::Recovered} else {Outcome::HedgeWin};
                                return Ok((stream,lease,outcome));
                            }
                            Err(e) => {
                                if dns::is_sinkhole(&e) {return Err(e);}
                                if lease.iface.name==primary_name {primary_failed=true;}
                                finished_failures.insert(lease.iface.name.clone());
                                advance=true;
                                last=e;
                            }
                        }
                    }
                },
                Some(name) = early_failures.recv(), if !exhausted => {
                    // A result can win the select before its queued signal.
                    // Do not advance a second time for that stale message.
                    advance = !finished_failures.contains(&name);
                },
                _ = hedge.tick(), if !exhausted => {advance=true;}
            }
            if advance && !exhausted {
                if excluded.len() < 8 {
                    if let Some(next) = acquire(&excluded) {
                        excluded.push(next.iface.name.clone());
                        pending.push(self.attempt(next, dst, system, bulk, early_failure.clone()));
                    } else {
                        exhausted = true;
                    }
                } else {
                    exhausted = true;
                }
            }
            if pending.is_empty() {
                return Err(last);
            }
        }
    }
    async fn attempt(
        &self,
        lease: PathLease,
        dst: &Destination,
        system: &[SocketAddr],
        bulk: bool,
        early_failure: mpsc::Sender<String>,
    ) -> (PathLease, io::Result<TcpStream>) {
        let mut result = self.connect_addresses(&lease.iface, system, bulk).await;
        if let Err(err) = result {
            result = if dst.host.parse::<IpAddr>().is_err() {
                match dns::resolve_on_interface(
                    &lease.iface,
                    &dst.host,
                    dst.port,
                    Duration::from_millis(1400),
                )
                .await
                {
                    Ok(addrs) => {
                        let tried: HashSet<SocketAddr> =
                            system.iter().copied().map(canonical_address).collect();
                        let fresh: Vec<SocketAddr> = addrs
                            .iter()
                            .copied()
                            .filter(|a| !tried.contains(&canonical_address(*a)))
                            .collect();
                        let retry_addrs = if fresh.is_empty() { addrs } else { fresh };
                        let _ = early_failure.try_send(lease.iface.name.clone());
                        self.connect_addresses(&lease.iface, &retry_addrs, bulk)
                            .await
                    }
                    Err(e) => {
                        if !dns::is_sinkhole(&e) {
                            self.network.failed(&lease.iface, &dst.host, &e);
                        }
                        Err(e)
                    }
                }
            } else {
                Err(err)
            };
        }
        (lease, result)
    }
    async fn connect_addresses(
        &self,
        iface: &Interface,
        addrs: &[SocketAddr],
        bulk: bool,
    ) -> io::Result<TcpStream> {
        // Interleave admitted families, giving a proven family priority over a
        // suspect IPv6 path. Filtering before ordering ensures that an
        // unavailable family cannot delay the first usable address.
        let order = dial_order(addrs, self.network.prefer_ipv6(iface), |addr| {
            self.network.validate_addr(iface, addr, bulk)
        });
        let stream = race_addresses(
            order,
            ADDRESS_STAGGER,
            |addr| async move {
                // The caller's existing five-second dial deadline includes
                // this queue. Hold the permit only while a scoped connect can
                // own a pending socket; the accepted relay has its flow budget.
                let result = match self.connect_slots.clone().acquire_owned().await {
                    Ok(_permit) => {
                        #[cfg(test)]
                        {
                            let pause = self
                                .connect_pause
                                .lock()
                                .unwrap()
                                .as_ref()
                                .filter(|pause| pause.iface == iface.name && pause.address == addr)
                                .cloned();
                            if let Some(pause) = pause {
                                pause
                                    .entered
                                    .store(true, std::sync::atomic::Ordering::SeqCst);
                                pause.release.notified().await;
                            }
                        }
                        platform::connect_bound(iface, addr, Duration::from_millis(1600)).await
                    }
                    Err(_) => Err(io::Error::other("proxy connect admission closed")),
                };
                (addr, result)
            },
            |addr, _stream| self.network.validate_addr(iface, addr, bulk),
            |addr, error| self.network.failed(iface, &addr.ip().to_string(), error),
        )
        .await?;
        configure_tcp_keepalive(&stream);
        // Do not let Nagle hold a small forwarded write behind an unacked
        // segment. If the platform rejects the option, retain the usable
        // connection and its previous TCP behavior.
        let _ = stream.set_nodelay(true);
        Ok(stream)
    }
}
async fn drive_half_close_relay<U, D>(
    upload: U,
    download: D,
    cancel: CancellationToken,
) -> io::Result<()>
where
    U: Future<Output = io::Result<()>>,
    D: Future<Output = io::Result<()>>,
{
    tokio::pin!(upload);
    tokio::pin!(download);
    let first_is_upload = tokio::select! {
        _ = cancel.cancelled() => return Ok(()),
        res = &mut upload => {
            res?;
            true
        }
        res = &mut download => {
            res?;
            false
        }
    };
    let remaining = async {
        if first_is_upload {
            download.await
        } else {
            upload.await
        }
    };
    tokio::select! {
        _ = cancel.cancelled() => Ok(()),
        res = tokio::time::timeout(HALF_CLOSE_DRAIN, remaining) => {
            match res {
                Ok(inner) => inner,
                Err(_) => Ok(()),
            }
        }
    }
}
#[cfg_attr(not(test), allow(dead_code))]
#[allow(clippy::too_many_arguments)]
async fn relay(
    client: &mut TcpStream,
    upstream: &mut TcpStream,
    iface: &Interface,
    network: &Network,
    stats: &Telemetry,
    probe: bool,
    observation: Option<&Observation>,
    cancel: CancellationToken,
) -> io::Result<()> {
    relay_with_prefix(
        client,
        Vec::new(),
        upstream,
        iface,
        network,
        stats,
        probe,
        "",
        observation,
        cancel,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn relay_with_prefix(
    client: &mut TcpStream,
    leftover: Vec<u8>,
    upstream: &mut TcpStream,
    iface: &Interface,
    network: &Network,
    stats: &Telemetry,
    probe: bool,
    app: &str,
    observation: Option<&Observation>,
    cancel: CancellationToken,
) -> io::Result<()> {
    let (cr, cw) = client.split();
    let prefixed = PrefixedReader {
        prefix: leftover,
        offset: 0,
        inner: cr,
    };
    let (ur, uw) = upstream.split();
    let upload = copy_direction(
        prefixed,
        uw,
        iface,
        network,
        stats,
        probe,
        true,
        app,
        observation,
    );
    let download = copy_direction(
        ur,
        cw,
        iface,
        network,
        stats,
        probe,
        false,
        app,
        observation,
    );
    drive_half_close_relay(upload, download, cancel).await
}

/// Start with low latency, coalesce a sustained upload, then restore low
/// latency when the flow is idle or its upload rate has fallen. Decisions
/// change packetization only.
struct UploadCoalescing {
    enabled: bool,
    coalescing: bool,
    window_start: Instant,
    window_bytes: u64,
    last_write: Option<Instant>,
}
impl UploadCoalescing {
    fn new(now: Instant) -> Self {
        Self {
            enabled: true,
            coalescing: false,
            window_start: now,
            window_bytes: 0,
            last_write: None,
        }
    }
    fn before_write(&mut self, now: Instant) -> Option<bool> {
        if !self.enabled {
            return None;
        }
        let idle = self
            .last_write
            .is_some_and(|last| now.saturating_duration_since(last) >= BULK_UPLOAD_WINDOW);
        let expired = now.saturating_duration_since(self.window_start) >= BULK_UPLOAD_WINDOW;
        let slowed = expired && self.window_bytes < BULK_UPLOAD_BYTES;
        if idle || expired {
            self.window_start = now;
            self.window_bytes = 0;
        }
        ((idle || slowed) && self.coalescing).then_some(true)
    }
    fn after_write(&mut self, bytes: u64, now: Instant) -> Option<bool> {
        if !self.enabled {
            return None;
        }
        if now.saturating_duration_since(self.window_start) >= BULK_UPLOAD_WINDOW {
            self.window_start = now;
            self.window_bytes = 0;
        }
        self.last_write = Some(now);
        self.window_bytes = self.window_bytes.saturating_add(bytes);
        (!self.coalescing && self.window_bytes >= BULK_UPLOAD_BYTES).then_some(false)
    }
    fn applied(&mut self, nodelay: bool, success: bool) {
        if success {
            self.coalescing = !nodelay;
        } else {
            self.enabled = false;
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn copy_direction<R: AsyncRead + Unpin, W: AsyncWrite + Unpin + AsRef<TcpStream>>(
    mut read: R,
    mut write: W,
    iface: &Interface,
    network: &Network,
    stats: &Telemetry,
    probe: bool,
    upload: bool,
    app: &str,
    observation: Option<&Observation>,
) -> io::Result<()> {
    let mut buffer = vec![0u8; 64 * 1024];
    let mut tuning = (upload && write.as_ref().nodelay().unwrap_or(false))
        .then(|| UploadCoalescing::new(Instant::now()));
    let mut changes = network.subscribe_admission_changes();
    let mut watch_active = true;
    loop {
        let n = loop {
            tokio::select! {
                res = read.read(&mut buffer) => break res?,
                changed = changes.changed(), if watch_active => {
                    if !network.can_continue_stream(iface) {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "established stream interface epoch no longer valid",
                        ));
                    }
                    if changed.is_err() {
                        watch_active = false;
                    }
                }
            }
        };
        if n == 0 {
            write.shutdown().await?;
            return Ok(());
        }
        if let Some(policy) = &mut tuning
            && let Some(nodelay) = policy.before_write(Instant::now())
        {
            let success = write.as_ref().set_nodelay(nodelay).is_ok();
            policy.applied(nodelay, success);
        }
        let mut sent = 0;
        while sent < n {
            if !network.can_continue_stream(iface) {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "established stream interface epoch no longer valid",
                ));
            }
            let written = write.write(&buffer[sent..n]).await?;
            if written == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "SOCKS relay write zero",
                ));
            }
            let (up, down) = if upload {
                (written as u64, 0)
            } else {
                (0, written as u64)
            };
            if probe {
                network.add_probe_bytes(iface, up, down);
            } else {
                network.add_bytes(iface, up, down);
                if let Some(observation) = observation {
                    observation.add(upload, written as u64);
                }
            }
            stats.add_bytes_for_app(probe, &iface.name, iface.cellular, app, up, down);
            if let Some(policy) = &mut tuning
                && let Some(nodelay) = policy.after_write(written as u64, Instant::now())
            {
                let success = write.as_ref().set_nodelay(nodelay).is_ok();
                policy.applied(nodelay, success);
            }
            sent += written;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn upload_coalescing_is_limited_to_bursts_and_restores_latency_after_idle() {
        let now = Instant::now();
        let mut policy = UploadCoalescing::new(now);
        assert_eq!(policy.before_write(now), None);
        assert_eq!(policy.after_write(64 * 1024, now), None);
        assert_eq!(
            policy.after_write(192 * 1024, now + Duration::from_millis(200)),
            Some(false)
        );
        policy.applied(false, true);
        assert_eq!(policy.before_write(now + Duration::from_millis(400)), None);
        assert_eq!(
            policy.after_write(64 * 1024, now + Duration::from_millis(400)),
            None
        );
        assert_eq!(
            policy.before_write(now + Duration::from_millis(1500)),
            Some(true)
        );
        policy.applied(true, true);
        assert_eq!(
            policy.after_write(1, now + Duration::from_millis(1500)),
            None
        );
        assert_eq!(
            policy.after_write(200 * 1024, now + Duration::from_millis(2100)),
            None
        );
        assert_eq!(
            policy.after_write(100 * 1024, now + Duration::from_millis(2700)),
            None
        );
        assert_eq!(
            policy.after_write(200 * 1024, now + Duration::from_millis(2800)),
            Some(false)
        );
        policy.applied(false, false);
        assert_eq!(policy.before_write(now + Duration::from_secs(10)), None);
        assert_eq!(
            policy.after_write(1024 * 1024, now + Duration::from_secs(10)),
            None
        );
        let mut slowing = UploadCoalescing::new(now);
        assert_eq!(slowing.after_write(BULK_UPLOAD_BYTES, now), Some(false));
        slowing.applied(false, true);
        assert_eq!(
            slowing.after_write(1, now + Duration::from_millis(500)),
            None
        );
        assert_eq!(
            slowing.before_write(now + Duration::from_millis(1000)),
            None
        );
        assert_eq!(
            slowing.after_write(1, now + Duration::from_millis(1000)),
            None
        );
        assert_eq!(
            slowing.before_write(now + Duration::from_millis(1500)),
            None
        );
        assert_eq!(
            slowing.after_write(1, now + Duration::from_millis(1500)),
            None
        );
        assert_eq!(
            slowing.before_write(now + Duration::from_millis(2000)),
            Some(true)
        );
    }
    #[test]
    fn dial_order_never_delays_the_first_admitted_family() {
        let v6a: SocketAddr = "[::1]:443".parse().unwrap();
        let v6b: SocketAddr = "[::2]:443".parse().unwrap();
        let v4a: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let v4b: SocketAddr = "127.0.0.2:443".parse().unwrap();
        let addrs = [v6a, v6b, v4a, v4b];
        assert_eq!(
            dial_order(&addrs, true, |addr| addr.is_ipv4()),
            vec![v4a, v4b]
        );
        assert_eq!(
            dial_order(&addrs, false, |_| true),
            vec![v4a, v6a, v4b, v6b]
        );
        assert_eq!(dial_order(&addrs, true, |_| true), vec![v6a, v4a, v6b, v4b]);
        assert_eq!(
            dial_order(&addrs, false, |addr| addr.is_ipv6()),
            vec![v6a, v6b]
        );
        assert!(dial_order(&addrs, true, |_| false).is_empty());
    }
    #[test]
    fn mapped_ipv4_addresses_are_dialed_as_ipv4_and_deduplicated() {
        let mapped: SocketAddr = "[::ffff:127.0.0.1]:443".parse().unwrap();
        let v4: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let v6: SocketAddr = "[::1]:443".parse().unwrap();
        assert_eq!(
            dial_order(&[mapped], false, |addr| addr.is_ipv4()),
            vec![v4]
        );
        assert_eq!(dial_order(&[mapped, v4, v6], false, |_| true), vec![v4, v6]);
    }
    #[test]
    fn mapped_unspecified_system_dns_answers_do_not_bypass_sinkholes() {
        let blocked: SocketAddr = "[::ffff:0.0.0.0]:443".parse().unwrap();
        let allowed: SocketAddr = "[::ffff:127.0.0.1]:443".parse().unwrap();
        assert!(dns::is_sinkhole(
            &system_dns_answers([blocked]).unwrap_err()
        ));
        assert_eq!(
            system_dns_answers([blocked, allowed]).unwrap(),
            vec!["127.0.0.1:443".parse().unwrap()]
        );
    }
    #[tokio::test]
    async fn refused_address_starts_next_without_waiting_for_hedge() {
        let first: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let second: SocketAddr = "127.0.0.1:2".parse().unwrap();
        let (first_tx, first_rx) = tokio::sync::oneshot::channel();
        let (second_tx, second_rx) = tokio::sync::oneshot::channel();
        let (started_tx, mut started_rx) = mpsc::unbounded_channel();
        let failures = Arc::new(Mutex::new(Vec::new()));
        let observed_failures = failures.clone();
        let task = tokio::spawn(async move {
            let mut responses =
                std::collections::HashMap::from([(first, first_rx), (second, second_rx)]);
            race_addresses(
                vec![first, second],
                Duration::from_secs(5),
                |addr| {
                    let response = responses.remove(&addr).unwrap();
                    let started = started_tx.clone();
                    async move {
                        started.send(addr).unwrap();
                        (addr, response.await.unwrap())
                    }
                },
                |_, _value: &u8| true,
                |addr, _| observed_failures.lock().unwrap().push(addr),
            )
            .await
        });
        assert_eq!(started_rx.recv().await, Some(first));
        first_tx
            .send(Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                "fixture",
            )))
            .unwrap();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), started_rx.recv())
                .await
                .unwrap(),
            Some(second),
            "the next address must not wait for the five-second test hedge"
        );
        second_tx.send(Ok(7)).unwrap();
        assert_eq!(task.await.unwrap().unwrap(), 7);
        assert_eq!(*failures.lock().unwrap(), vec![first]);
    }
    #[tokio::test]
    async fn pending_address_gets_a_head_start_and_can_still_win() {
        let first: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let second: SocketAddr = "127.0.0.1:2".parse().unwrap();
        let (first_tx, first_rx) = tokio::sync::oneshot::channel();
        let (second_tx, second_rx) = tokio::sync::oneshot::channel();
        let (started_tx, mut started_rx) = mpsc::unbounded_channel();
        let task = tokio::spawn(async move {
            let mut responses =
                std::collections::HashMap::from([(first, first_rx), (second, second_rx)]);
            race_addresses(
                vec![first, second],
                Duration::from_millis(150),
                |addr| {
                    let response = responses.remove(&addr).unwrap();
                    let started = started_tx.clone();
                    async move {
                        started.send(addr).unwrap();
                        (addr, response.await.unwrap())
                    }
                },
                |_, _value: &u8| true,
                |_, _| panic!("unexpected connection failure"),
            )
            .await
        });
        assert_eq!(started_rx.recv().await, Some(first));
        assert!(
            tokio::time::timeout(Duration::from_millis(50), started_rx.recv())
                .await
                .is_err()
        );
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), started_rx.recv())
                .await
                .unwrap(),
            Some(second)
        );
        first_tx.send(Ok(9)).unwrap();
        assert_eq!(task.await.unwrap().unwrap(), 9);
        assert!(
            second_tx.send(Ok(10)).is_err(),
            "losing connect must be dropped"
        );
    }
    #[test]
    fn descriptor_exhaustion_recovers_and_cancels_in_an_isolated_process() {
        const CHILD: &str = "SMARTLB_TEST_FD_PRESSURE_CHILD";
        if std::env::var_os(CHILD).is_some() {
            let mut limit = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            // SAFETY: only this disposable child changes its own soft limit.
            assert_eq!(
                unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) },
                0
            );
            limit.rlim_cur = 64.min(limit.rlim_max);
            assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limit) }, 0);
            assert_eq!(active_flow_limit(), 1);
            fn exhaust_descriptors() -> Vec<std::fs::File> {
                let mut files = Vec::new();
                loop {
                    match std::fs::File::open("/dev/null") {
                        Ok(file) => files.push(file),
                        Err(error) => {
                            assert_eq!(error.raw_os_error(), Some(libc::EMFILE));
                            assert!(files.len() > 8);
                            return files;
                        }
                    }
                }
            }
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async {
                    let (_dir, _network, _stats, server) = fixture(vec![loopback_iface("fixture")]);
                    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                    let address = listener.local_addr().unwrap();
                    let pending = TcpStream::connect(address).await.unwrap();
                    let files = exhaust_descriptors();
                    let cancel = CancellationToken::new();
                    let task = tokio::spawn(serve_listener(listener, server, cancel.clone()));
                    tokio::time::sleep(Duration::from_millis(150)).await;
                    assert!(
                        !task.is_finished(),
                        "EMFILE must not stop the SOCKS listener"
                    );
                    drop(files);
                    // BSD may consume/reset a queued connection when accept
                    // cannot allocate its descriptor. Recovery must service a
                    // fresh connection; replaying that old socket is invalid.
                    drop(pending);
                    let mut client = TcpStream::connect(address).await.unwrap();
                    client.write_all(&[5, 1, 0]).await.unwrap();
                    let mut greeting = [0; 2];
                    tokio::time::timeout(Duration::from_secs(2), client.read_exact(&mut greeting))
                        .await
                        .unwrap()
                        .unwrap();
                    assert_eq!(
                        greeting,
                        [5, 0],
                        "SOCKS must accept after descriptors are released"
                    );
                    drop(client);
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    // Do not yield between queueing this connection and
                    // exhausting descriptors: accept must observe pressure,
                    // rather than acquire the socket before the test fills FD.
                    let _pending = std::net::TcpStream::connect(address).unwrap();
                    let files = exhaust_descriptors();
                    tokio::time::sleep(Duration::from_millis(150)).await;
                    assert!(!task.is_finished());
                    cancel.cancel();
                    tokio::time::timeout(Duration::from_millis(300), task)
                        .await
                        .unwrap()
                        .unwrap()
                        .unwrap();
                    drop(files);
                });
            println!("isolated-emfile-recovery-and-cancellation");
            return;
        }
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "proxy::tests::descriptor_exhaustion_recovers_and_cancels_in_an_isolated_process",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(CHILD, "1")
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let started = Instant::now();
        while child.try_wait().unwrap().is_none() {
            if started.elapsed() > Duration::from_secs(10) {
                let _ = child.kill();
                let _ = child.wait();
                panic!("isolated descriptor-pressure fixture did not finish");
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let output = child.wait_with_output().unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{stdout}\n{stderr}");
        assert!(stdout.contains("isolated-emfile-recovery-and-cancellation"));
        assert!(stderr.contains("ev=proxy_accept_resource_pressure"));
    }
    #[tokio::test]
    async fn unavailable_ipv6_does_not_block_an_ipv4_loopback_connection() {
        let (_dir, network, _stats, server) = fixture(vec![loopback_iface("fixture")]);
        let iface = network.interfaces().remove(0);
        network.failed(
            &iface,
            "::1",
            &io::Error::from_raw_os_error(libc::ENETUNREACH),
        );
        let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let v4 = backend.local_addr().unwrap();
        let v6 = SocketAddr::new(Ipv6Addr::LOCALHOST.into(), v4.port());
        assert!(!network.validate_addr(&iface, v6, false));
        assert!(network.validate_addr(&iface, v4, false));
        let mut samples = Vec::new();
        for _ in 0..5 {
            let started = Instant::now();
            let stream = server
                .connect_addresses(&iface, &[v6, v4], false)
                .await
                .unwrap();
            samples.push(started.elapsed().as_millis());
            let (_accepted, _) = backend.accept().await.unwrap();
            assert_eq!(stream.peer_addr().unwrap(), v4);
        }
        println!("controlled_ipv4_connect_ms={samples:?}");
    }
    #[tokio::test]
    async fn refused_first_address_falls_through_to_working_loopback_address() {
        let (_dir, network, _stats, server) = fixture(vec![loopback_iface("fixture")]);
        let iface = network.interfaces().remove(0);
        let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let v4 = backend.local_addr().unwrap();
        // Ensure the corresponding IPv6 port is free; the first connect then
        // receives a real refusal, while the IPv4 listener retains the port.
        let closed = socket2::Socket::new(
            socket2::Domain::IPV6,
            socket2::Type::STREAM,
            Some(socket2::Protocol::TCP),
        )
        .unwrap();
        closed.set_only_v6(true).unwrap();
        let v6 = SocketAddr::new(Ipv6Addr::LOCALHOST.into(), v4.port());
        closed.bind(&v6.into()).unwrap();
        drop(closed);
        let direct_error = platform::connect_bound(&iface, v6, Duration::from_secs(1))
            .await
            .unwrap_err();
        assert_eq!(direct_error.kind(), io::ErrorKind::ConnectionRefused);
        let mut samples = Vec::new();
        for _ in 0..5 {
            let started = Instant::now();
            let mut stream = server
                .connect_addresses(&iface, &[v6, v4], false)
                .await
                .unwrap();
            samples.push(started.elapsed().as_millis());
            let (mut accepted, _) = backend.accept().await.unwrap();
            assert_eq!(stream.peer_addr().unwrap(), v4);
            assert!(stream.nodelay().unwrap());
            stream.write_all(b"SmartLB").await.unwrap();
            let mut payload = [0; 7];
            accepted.read_exact(&mut payload).await.unwrap();
            assert_eq!(&payload, b"SmartLB");
        }
        println!("controlled_refused_address_fallback_ms={samples:?}");
    }
    #[tokio::test]
    async fn pending_connect_gate_is_cancel_safe_and_releases_after_connect() {
        let (_dir, network, _stats, server) = fixture(vec![loopback_iface("fixture")]);
        let iface = network.interfaces().remove(0);
        let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let destination = backend.local_addr().unwrap();
        let capacity = server.connect_slots.available_permits();
        let occupied = server
            .connect_slots
            .clone()
            .acquire_many_owned(capacity as u32)
            .await
            .unwrap();
        assert!(
            tokio::time::timeout(
                Duration::from_millis(30),
                server.connect_addresses(&iface, &[destination], false)
            )
            .await
            .is_err()
        );
        assert_eq!(server.connect_slots.available_permits(), 0);
        drop(occupied);
        let stream = tokio::time::timeout(
            Duration::from_secs(1),
            server.connect_addresses(&iface, &[destination], false),
        )
        .await
        .unwrap()
        .unwrap();
        let (_accepted, _) = backend.accept().await.unwrap();
        assert_eq!(stream.peer_addr().unwrap(), destination);
        assert_eq!(
            server.connect_slots.available_permits(),
            capacity,
            "a live relay must not retain a pending-connect permit"
        );
    }
    #[tokio::test]
    async fn protocol_rejects_reserved_byte_and_unsupported_command() {
        for (cmd, rsv, atyp, code) in [(2, 0, 1, 7), (1, 1, 1, 1), (1, 0, 2, 8)] {
            let (mut client, mut server) = tokio::io::duplex(1024);
            let task = tokio::spawn(async move { handshake(&mut server).await.is_err() });
            client.write_all(&[5, 1, 0]).await.unwrap();
            let mut choice = [0; 2];
            client.read_exact(&mut choice).await.unwrap();
            assert_eq!(choice, [5, 0]);
            client.write_all(&[5, cmd, rsv, atyp]).await.unwrap();
            let mut response = [0; 10];
            client.read_exact(&mut response).await.unwrap();
            assert_eq!(response[1], code);
            assert!(task.await.unwrap());
        }
    }
    #[tokio::test]
    async fn protocol_accepts_ipv4_ipv6_domain() {
        for (atyp, address, expected) in [
            (1, vec![127, 0, 0, 1], "127.0.0.1"),
            (4, Ipv6Addr::LOCALHOST.octets().to_vec(), "::1"),
            (3, [vec![9], b"host.test".to_vec()].concat(), "host.test"),
        ] {
            let (mut client, mut server) = tokio::io::duplex(1024);
            let task = tokio::spawn(async move { handshake(&mut server).await.unwrap() });
            let mut packet = vec![5, 1, 0, 5, 1, 0, atyp];
            packet.extend(address);
            packet.extend([1, 187]);
            client.write_all(&packet).await.unwrap();
            let dst = task.await.unwrap();
            assert_eq!(dst.host, expected);
            assert_eq!(dst.port, 443);
        }
    }
    #[tokio::test]
    async fn protocol_rejects_auth_empty_domain_and_zero_port() {
        let (mut client, mut server) = tokio::io::duplex(64);
        let task = tokio::spawn(async move { handshake(&mut server).await.is_err() });
        client.write_all(&[5, 1, 2]).await.unwrap();
        let mut choice = [0; 2];
        client.read_exact(&mut choice).await.unwrap();
        assert_eq!(choice, [5, 255]);
        assert!(task.await.unwrap());
        for address in [vec![3, 0, 1, 187], vec![1, 127, 0, 0, 1, 0, 0]] {
            let (mut client, mut server) = tokio::io::duplex(64);
            let task = tokio::spawn(async move { handshake(&mut server).await.is_err() });
            let mut request = vec![5, 1, 0, 5, 1, 0];
            request.extend(address);
            client.write_all(&request).await.unwrap();
            let mut choice = [0; 2];
            client.read_exact(&mut choice).await.unwrap();
            let mut response = [0; 10];
            client.read_exact(&mut response).await.unwrap();
            assert_eq!(response[1], 4);
            assert!(task.await.unwrap());
        }
    }
    #[tokio::test]
    async fn ipv6_reply_preserves_bound_address_family() {
        let (mut client, mut server) = tokio::io::duplex(64);
        reply(&mut server, 0, Some("[::1]:1080".parse().unwrap()))
            .await
            .unwrap();
        let mut response = [0; 22];
        client.read_exact(&mut response).await.unwrap();
        assert_eq!(&response[..4], &[5, 0, 0, 4]);
        assert_eq!(&response[4..20], &Ipv6Addr::LOCALHOST.octets());
        assert_eq!(&response[20..], &1080u16.to_be_bytes());
    }
    fn loopback_iface(name: &str) -> Interface {
        let osname = if cfg!(target_os = "macos") {
            "lo0"
        } else {
            "lo"
        };
        let c = std::ffi::CString::new(osname).unwrap();
        Interface {
            name: name.into(),
            hardware_port: "fixture".into(),
            index: unsafe { libc::if_nametoindex(c.as_ptr()) },
            ipv4: "127.0.0.1".into(),
            ipv6: vec!["::1".into()],
            gateway: String::new(),
            dns: vec![],
            network: "smartlb-controlled-loopback".into(),
            epoch: 0,
            cellular: false,
        }
    }
    fn fixture(
        ifaces: Vec<Interface>,
    ) -> (tempfile::TempDir, Arc<Network>, Arc<Telemetry>, Arc<Server>) {
        let dir = tempfile::tempdir().unwrap();
        let mut config = crate::model::NetworkConfig::new(dir.path().into());
        config.fixed_interfaces = Some(ifaces);
        config.allow_loopback_tests = true;
        let network = Network::new(config).unwrap();
        let stats = Telemetry::new();
        let server = Arc::new(Server::new(ProxyConfig {
            bind: "127.0.0.1:0".parse().unwrap(),
            network: network.clone(),
            config_dir: dir.path().into(),
            stats: stats.clone(),
            call_shield: None,
            budgets: None,
        }));
        // Existing routing tests use host loopback as a stand-in for WAN
        // interfaces. Opt that fixture into the legacy route path explicitly.
        server
            .legacy_loopback_wan_fixture
            .store(true, std::sync::atomic::Ordering::Relaxed);
        (dir, network, stats, server)
    }
    async fn establish_with_preflight<C, R>(
        server: Arc<Server>,
        host: &str,
        port: u16,
        cancel: CancellationToken,
        classify: C,
        resolve: R,
    ) -> (TcpStream, tokio::task::JoinHandle<io::Result<()>>)
    where
        C: Future<Output = String> + Send + 'static,
        R: Future<Output = io::Result<Vec<SocketAddr>>> + Send + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (mut stream, _) = listener.accept().await.unwrap();
        let task = tokio::spawn(async move {
            let request = handshake(&mut stream).await?;
            server
                .handle_request(stream, &request, cancel, classify, resolve)
                .await
        });
        let mut packet = vec![5, 1, 0, 5, 1, 0, 3, host.len() as u8];
        packet.extend_from_slice(host.as_bytes());
        packet.extend_from_slice(&port.to_be_bytes());
        client.write_all(&packet).await.unwrap();
        let mut choice = [0; 2];
        client.read_exact(&mut choice).await.unwrap();
        assert_eq!(choice, [5, 0]);
        (client, task)
    }
    #[tokio::test]
    async fn literal_lan_ip_bypasses_wan_admission_and_dns_rewrite() {
        let (_dir, network, server) = direct_fixture();
        let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = backend.local_addr().unwrap().port();
        let (mut client, task) = establish_with_preflight(
            server,
            "::ffff:127.0.0.1",
            port,
            CancellationToken::new(),
            async { panic!("LAN literal must skip application classification") },
            async { panic!("LAN literal must skip DNS resolution") },
        )
        .await;
        let (mut upstream, _) = backend.accept().await.unwrap();
        read_ipv4_reply(&mut client, 0).await;
        client.write_all(b"request").await.unwrap();
        client.shutdown().await.unwrap();
        let mut request = Vec::new();
        tokio::time::timeout(Duration::from_secs(1), upstream.read_to_end(&mut request))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(request, b"request");
        upstream.write_all(b"response").await.unwrap();
        upstream.shutdown().await.unwrap();
        let mut response = Vec::new();
        tokio::time::timeout(Duration::from_secs(1), client.read_to_end(&mut response))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(response, b"response");
        task.await.unwrap().unwrap();
        assert!(network.snapshot().is_empty());
    }
    fn direct_fixture() -> (tempfile::TempDir, Arc<Network>, Arc<Server>) {
        let dir = tempfile::tempdir().unwrap();
        let mut config = crate::model::NetworkConfig::new(dir.path().into());
        config.fixed_interfaces = Some(vec![]);
        config.allow_loopback_tests = true;
        let network = Network::new(config).unwrap();
        let stats = Telemetry::new();
        let server = Arc::new(Server::new(ProxyConfig {
            bind: "127.0.0.1:0".parse().unwrap(),
            network: network.clone(),
            config_dir: dir.path().into(),
            stats,
            call_shield: None,
            budgets: None,
        }));
        (dir, network, server)
    }
    #[test]
    fn direct_lan_classifier_covers_private_local_and_link_local_only() {
        for ip in [
            "10.1.2.3",
            "172.31.255.1",
            "192.168.16.5",
            "127.0.0.1",
            "169.254.1.2",
            "::1",
            "fc00::1",
            "fe80::1",
            "::ffff:192.168.16.5",
            "::ffff:127.0.0.1",
        ] {
            assert!(is_direct_lan_ip(ip.parse().unwrap()), "{ip}");
        }
        for ip in [
            "8.8.8.8",
            "172.32.0.1",
            "192.167.1.1",
            "0.0.0.0",
            "255.255.255.255",
            "224.0.0.1",
            "2001:4860:4860::8888",
            "::",
            "ff02::1",
        ] {
            assert!(!is_direct_lan_ip(ip.parse().unwrap()), "{ip}");
        }
    }
    #[tokio::test]
    async fn refused_direct_lan_connection_returns_socks_refused_reply() {
        let (_dir, _network, server) = direct_fixture();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let (mut client, task) = establish_with_preflight(
            server,
            "127.0.0.1",
            port,
            CancellationToken::new(),
            async { panic!("LAN literal must skip classification") },
            async { panic!("LAN literal must skip DNS") },
        )
        .await;
        read_ipv4_reply(&mut client, 5).await;
        assert!(task.await.unwrap().is_err());
    }
    #[tokio::test]
    async fn cancellation_closes_direct_lan_relay() {
        let (_dir, _network, server) = direct_fixture();
        let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = backend.local_addr().unwrap().port();
        let cancel = CancellationToken::new();
        let (mut client, task) = establish_with_preflight(
            server,
            "127.0.0.1",
            port,
            cancel.clone(),
            async { panic!("LAN literal must skip classification") },
            async { panic!("LAN literal must skip DNS") },
        )
        .await;
        let (mut upstream, _) = backend.accept().await.unwrap();
        read_ipv4_reply(&mut client, 0).await;
        cancel.cancel();
        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let mut byte = [0];
        assert_eq!(client.read(&mut byte).await.unwrap(), 0);
        let _ = upstream.shutdown().await;
    }
    async fn read_ipv4_reply(client: &mut TcpStream, code: u8) {
        let mut reply = [0; 10];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply[..4], &[5, code, 0, 1]);
    }
    async fn wait_for_pending_request(
        network: &Network,
        task: &tokio::task::JoinHandle<io::Result<()>>,
    ) {
        tokio::time::timeout(Duration::from_secs(1), async {
            while network.admission_waiters_for_test() == 0 {
                assert!(
                    !task.is_finished(),
                    "proxy rejected the request before readmission"
                );
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn last_link_recovery_preserves_pending_socks_request() {
        let (_dir, network, stats, server) = fixture(vec![loopback_iface("wifi")]);
        assert!(network.set_fixture_admitted("wifi", false));
        let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dest = backend.local_addr().unwrap();
        let (mut client, task) = establish_with_preflight(
            server,
            "controlled.test",
            dest.port(),
            CancellationToken::new(),
            async { "browser".into() },
            async move { Ok(vec![dest]) },
        )
        .await;
        tokio::time::timeout(Duration::from_secs(2), async {
            wait_for_pending_request(&network, &task).await;
            assert_eq!(network.snapshot()[0].active_flows, 0);
            assert!(
                tokio::time::timeout(Duration::from_millis(40), backend.accept())
                    .await
                    .is_err()
            );
            assert!(network.set_fixture_admitted("wifi", true));
            read_ipv4_reply(&mut client, 0).await;
            let (mut upstream, _) = backend.accept().await.unwrap();
            client.write_all(b"resumed").await.unwrap();
            client.shutdown().await.unwrap();
            let mut received = Vec::new();
            upstream.read_to_end(&mut received).await.unwrap();
            assert_eq!(received, b"resumed");
            upstream.shutdown().await.unwrap();
            task.await.unwrap().unwrap();
        })
        .await
        .unwrap();
        assert_eq!(stats.snapshot()["successes"], 1);
        assert_eq!(network.admission_waiters_for_test(), 0);
    }
    #[tokio::test]
    async fn last_link_recovery_enforces_cellular_rules_on_the_new_interface() {
        let (dir, network, stats, server) = fixture(vec![loopback_iface("wifi")]);
        assert!(network.set_fixture_admitted("wifi", false));
        std::fs::write(
            dir.path().join("rules.json"),
            r#"{"rules":[{"app":"heavyapp","strategy":"bandwidth","block_on_cellular":true}]}"#,
        )
        .unwrap();
        server.rules.lock().unwrap().0 = Instant::now() - Duration::from_secs(3);
        let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dest = backend.local_addr().unwrap();
        let (mut client, task) = establish_with_preflight(
            server,
            "127.0.0.1",
            dest.port(),
            CancellationToken::new(),
            async { "heavyapp".into() },
            async move { Ok(vec![dest]) },
        )
        .await;
        wait_for_pending_request(&network, &task).await;
        let mut phone = loopback_iface("phone");
        phone.cellular = true;
        network.replace_interfaces_for_test(vec![phone]);
        tokio::time::timeout(Duration::from_secs(1), read_ipv4_reply(&mut client, 2))
            .await
            .unwrap();
        assert!(is_policy_blocked(&task.await.unwrap().unwrap_err()));
        assert_eq!(stats.snapshot()["blocked"], 1);
        assert_eq!(network.admission_waiters_for_test(), 0);
        assert!(
            tokio::time::timeout(Duration::from_millis(40), backend.accept())
                .await
                .is_err()
        );
    }
    #[tokio::test]
    async fn last_link_recovery_is_bounded_cancellable_and_skips_probes_and_blocks() {
        let (_dir, network, stats, server) = fixture(vec![loopback_iface("wifi")]);
        assert!(network.set_fixture_admitted("wifi", false));
        for case in ["probe", "sinkhole", "cancel", "offline"] {
            let cancel = CancellationToken::new();
            let (mut client, task) = establish_with_preflight(
                server.clone(),
                "controlled.test",
                443,
                cancel.clone(),
                async move {
                    if case == "probe" {
                        "smartlbctl".into()
                    } else {
                        "browser".into()
                    }
                },
                async move {
                    if case == "sinkhole" {
                        Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            dns::Sinkhole,
                        ))
                    } else {
                        Ok(vec!["127.0.0.1:443".parse().unwrap()])
                    }
                },
            )
            .await;
            if case == "cancel" || case == "offline" {
                wait_for_pending_request(&network, &task).await;
            }
            if case == "cancel" {
                cancel.cancel();
                tokio::time::timeout(Duration::from_secs(1), task)
                    .await
                    .unwrap()
                    .unwrap()
                    .unwrap();
            } else {
                let limit = if case == "offline" {
                    Duration::from_secs(4)
                } else {
                    Duration::from_secs(1)
                };
                let code = if case == "sinkhole" { 2 } else { 4 };
                tokio::time::timeout(limit, read_ipv4_reply(&mut client, code))
                    .await
                    .unwrap();
                let error = task.await.unwrap().unwrap_err();
                assert_eq!(dns::is_sinkhole(&error), case == "sinkhole");
            }
            assert_eq!(network.admission_waiters_for_test(), 0);
            assert_eq!(network.snapshot()[0].active_flows, 0);
        }
        assert_eq!(stats.snapshot()["probes"]["failures"], 1);
        assert_eq!(stats.snapshot()["blocked"], 1);
        assert_eq!(stats.snapshot()["failures"], 1);
    }
    #[tokio::test]
    async fn parallel_preflight_waits_for_app_rules_before_connecting() {
        let (_dir, network, stats, server) = fixture(vec![loopback_iface("fixture")]);
        let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let destination = backend.local_addr().unwrap();
        let (events, mut received) = mpsc::unbounded_channel();
        let classifier_events = events.clone();
        let (release_classifier, wait_classifier) = tokio::sync::oneshot::channel();
        let classify = async move {
            classifier_events.send("classifier started").unwrap();
            wait_classifier.await.unwrap();
            "ssh".to_string()
        };
        let resolve = async move {
            events.send("resolver started").unwrap();
            events.send("resolver finished").unwrap();
            Ok(vec![destination])
        };
        let (mut client, task) = establish_with_preflight(
            server,
            "controlled.test",
            destination.port(),
            CancellationToken::new(),
            classify,
            resolve,
        )
        .await;
        let mut seen = HashSet::new();
        for _ in 0..3 {
            seen.insert(
                tokio::time::timeout(Duration::from_secs(1), received.recv())
                    .await
                    .unwrap()
                    .unwrap(),
            );
        }
        assert_eq!(seen.len(), 3, "both preflight operations must start");
        assert!(
            tokio::time::timeout(Duration::from_millis(40), backend.accept())
                .await
                .is_err(),
            "DNS alone must not bypass application rules"
        );
        assert!(network.snapshot().iter().all(|s| s.active_flows == 0));
        release_classifier.send(()).unwrap();
        let (mut accepted, _) = tokio::time::timeout(Duration::from_secs(1), backend.accept())
            .await
            .unwrap()
            .unwrap();
        read_ipv4_reply(&mut client, 0).await;
        assert_eq!(
            stats.snapshot()["effective_strategy_counts"]["stability"],
            1
        );
        client.write_all(b"parallel preflight").await.unwrap();
        let mut payload = [0; 18];
        accepted.read_exact(&mut payload).await.unwrap();
        accepted.write_all(&payload).await.unwrap();
        let mut echoed = [0; 18];
        client.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"parallel preflight");
        client.shutdown().await.unwrap();
        accepted.shutdown().await.unwrap();
        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(network.snapshot().iter().all(|s| s.active_flows == 0));
    }
    #[tokio::test]
    async fn parallel_preflight_keeps_system_dns_sinkholes_authoritative() {
        let (_dir, network, stats, server) = fixture(vec![loopback_iface("fixture")]);
        let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (resolver_started, started) = tokio::sync::oneshot::channel();
        let (release_resolver, wait_resolver) = tokio::sync::oneshot::channel();
        let (mut client, task) = establish_with_preflight(
            server,
            "controlled.test",
            backend.local_addr().unwrap().port(),
            CancellationToken::new(),
            async { "ssh".to_string() },
            async {
                resolver_started.send(()).unwrap();
                wait_resolver.await.unwrap();
                Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    dns::Sinkhole,
                ))
            },
        )
        .await;
        tokio::time::timeout(Duration::from_secs(1), started)
            .await
            .unwrap()
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(40), backend.accept())
                .await
                .is_err(),
            "application classification must not bypass DNS"
        );
        release_resolver.send(()).unwrap();
        read_ipv4_reply(&mut client, 2).await;
        assert!(dns::is_sinkhole(&task.await.unwrap().unwrap_err()));
        assert_eq!(stats.snapshot()["blocked"], 1);
        assert!(network.snapshot().iter().all(|s| s.active_flows == 0));
        assert!(
            tokio::time::timeout(Duration::from_millis(40), backend.accept())
                .await
                .is_err()
        );
    }
    #[tokio::test]
    async fn network_change_discards_early_dns_and_resolves_again() {
        let (_dir, network, _stats, server) = fixture(vec![loopback_iface("fixture")]);
        let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (started, mut events) = mpsc::unbounded_channel();
        let classifier_started = started.clone();
        let (release_classifier, wait_classifier) = tokio::sync::oneshot::channel();
        let classify = async move {
            classifier_started.send(()).unwrap();
            wait_classifier.await.unwrap();
            "ssh".to_string()
        };
        let resolve = async move {
            started.send(()).unwrap();
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                dns::Sinkhole,
            ))
        };
        let (mut client, task) = establish_with_preflight(
            server,
            "localhost",
            backend.local_addr().unwrap().port(),
            CancellationToken::new(),
            classify,
            resolve,
        )
        .await;
        for _ in 0..2 {
            tokio::time::timeout(Duration::from_secs(1), events.recv())
                .await
                .unwrap()
                .unwrap();
        }
        let mut replacement = network.interfaces().remove(0);
        let old_epoch = replacement.epoch;
        replacement.dns.push("127.0.0.53".into());
        network.replace_interfaces_for_test(vec![replacement]);
        assert_ne!(network.interfaces()[0].epoch, old_epoch);
        release_classifier.send(()).unwrap();
        let (mut accepted, _) = tokio::time::timeout(Duration::from_secs(1), backend.accept())
            .await
            .unwrap()
            .unwrap();
        read_ipv4_reply(&mut client, 0).await;
        client.write_all(b"current network").await.unwrap();
        let mut payload = [0; 15];
        accepted.read_exact(&mut payload).await.unwrap();
        assert_eq!(&payload, b"current network");
        client.shutdown().await.unwrap();
        accepted.shutdown().await.unwrap();
        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }
    #[tokio::test]
    async fn cancellation_drops_both_pending_preflight_operations() {
        let (_dir, network, stats, server) = fixture(vec![loopback_iface("fixture")]);
        let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (events, mut received) = mpsc::unbounded_channel();
        let classifier_events = events.clone();
        let classify = async move {
            classifier_events.send(()).unwrap();
            std::future::pending::<String>().await
        };
        let resolve = async move {
            events.send(()).unwrap();
            std::future::pending::<io::Result<Vec<SocketAddr>>>().await
        };
        let cancel = CancellationToken::new();
        let (mut client, task) = establish_with_preflight(
            server,
            "controlled.test",
            backend.local_addr().unwrap().port(),
            cancel.clone(),
            classify,
            resolve,
        )
        .await;
        for _ in 0..2 {
            tokio::time::timeout(Duration::from_secs(1), received.recv())
                .await
                .unwrap()
                .unwrap();
        }
        cancel.cancel();
        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
        assert_eq!(stats.snapshot()["attempts"], 0);
        assert!(network.snapshot().iter().all(|s| s.active_flows == 0));
        assert!(
            tokio::time::timeout(Duration::from_millis(40), backend.accept())
                .await
                .is_err()
        );
    }
    #[tokio::test]
    async fn bulk_upload_then_idle_restores_low_latency_without_losing_payload() {
        let (_dir, network, stats, server) = fixture(vec![loopback_iface("fixture")]);
        let iface = network.interfaces().remove(0);
        let inbound = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut source = TcpStream::connect(inbound.local_addr().unwrap())
            .await
            .unwrap();
        let (mut incoming, _) = inbound.accept().await.unwrap();
        let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut upstream = server
            .connect_addresses(&iface, &[backend.local_addr().unwrap()], false)
            .await
            .unwrap();
        let (mut sink, _) = backend.accept().await.unwrap();
        assert!(upstream.nodelay().unwrap());
        let (reader, _writer) = incoming.split();
        let (upstream_reader, upstream_writer) = upstream.split();
        let copy = copy_direction(
            reader,
            upstream_writer,
            &iface,
            &network,
            &stats,
            false,
            true,
            "",
            None,
        );
        let client = async {
            let data = vec![0x6b; BULK_UPLOAD_BYTES as usize];
            let mut received = vec![0; data.len()];
            let (sent, read) =
                tokio::join!(source.write_all(&data), sink.read_exact(&mut received));
            sent.unwrap();
            read.unwrap();
            assert_eq!(received, data);
            tokio::time::timeout(Duration::from_secs(2), async {
                while upstream_reader.as_ref().nodelay().unwrap() {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .expect("bulk upload did not enable coalescing");
            tokio::time::sleep(BULK_UPLOAD_WINDOW + Duration::from_millis(100)).await;
            source.write_all(b"interactive").await.unwrap();
            let mut tail = [0; 11];
            sink.read_exact(&mut tail).await.unwrap();
            assert_eq!(&tail, b"interactive");
            assert!(upstream_reader.as_ref().nodelay().unwrap());
            source.shutdown().await.unwrap();
        };
        let (result, ()) = tokio::join!(copy, client);
        result.unwrap();
    }
    async fn establish(
        server: Arc<Server>,
        destination: SocketAddr,
        cancel: CancellationToken,
    ) -> (TcpStream, tokio::task::JoinHandle<io::Result<()>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (stream, peer) = listener.accept().await.unwrap();
        let task = tokio::spawn(async move { server.handle(stream, peer, cancel).await });
        let mut request = vec![5, 1, 0, 5, 1, 0];
        match destination.ip() {
            IpAddr::V4(ip) => {
                request.push(1);
                request.extend(ip.octets());
            }
            IpAddr::V6(ip) => {
                request.push(4);
                request.extend(ip.octets());
            }
        }
        request.extend(destination.port().to_be_bytes());
        client.write_all(&request).await.unwrap();
        let mut choice = [0; 2];
        client.read_exact(&mut choice).await.unwrap();
        assert_eq!(choice, [5, 0]);
        let mut header = [0; 4];
        client.read_exact(&mut header).await.unwrap();
        assert_eq!(&header[..3], &[5, 0, 0]);
        let size = match header[3] {
            1 => 6,
            4 => 18,
            _ => panic!("unexpected reply family"),
        };
        let mut tail = vec![0; size];
        client.read_exact(&mut tail).await.unwrap();
        (client, task)
    }
    #[tokio::test]
    async fn half_close_keeps_lease_and_complete_response_for_both_families() {
        for address in ["127.0.0.1:0", "[::1]:0"] {
            let (_dir, network, stats, server) = fixture(vec![loopback_iface("fixture")]);
            let backend = TcpListener::bind(address).await.unwrap();
            let destination = backend.local_addr().unwrap();
            let (mut client, task) = establish(server, destination, CancellationToken::new()).await;
            let (mut upstream, _) = backend.accept().await.unwrap();
            client.write_all(b"upload").await.unwrap();
            client.shutdown().await.unwrap();
            let mut request = Vec::new();
            tokio::time::timeout(Duration::from_secs(1), upstream.read_to_end(&mut request))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(request, b"upload");
            assert_eq!(network.snapshot()[0].active_flows, 1);
            let payload = vec![0x5au8; 256 * 1024 + 7];
            let expected = payload.clone();
            let writer = tokio::spawn(async move {
                upstream.write_all(&payload).await.unwrap();
                upstream.shutdown().await.unwrap();
            });
            let mut response = Vec::new();
            tokio::time::timeout(Duration::from_secs(2), client.read_to_end(&mut response))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(response, expected);
            writer.await.unwrap();
            task.await.unwrap().unwrap();
            assert_eq!(network.snapshot()[0].active_flows, 0);
            let snapshot = stats.snapshot();
            assert_eq!(snapshot["successes"], 1);
            assert_eq!(snapshot["up_bytes"], 6);
            assert_eq!(snapshot["down_bytes"], expected.len() as u64);
            assert_eq!(snapshot["failures"], 0);
        }
    }
    #[tokio::test]
    async fn mapped_ipv4_socks_request_uses_the_admitted_ipv4_path() {
        let mut iface = loopback_iface("fixture");
        iface.ipv6.clear();
        let (_dir, network, stats, server) = fixture(vec![iface]);
        let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = backend.local_addr().unwrap().port();
        let mapped = SocketAddr::new(IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped()), port);
        let (mut client, task) = establish(server, mapped, CancellationToken::new()).await;
        let (mut upstream, _) = backend.accept().await.unwrap();
        client.write_all(b"mapped request").await.unwrap();
        let mut request = [0; 14];
        upstream.read_exact(&mut request).await.unwrap();
        assert_eq!(&request, b"mapped request");
        upstream.write_all(b"mapped response").await.unwrap();
        let mut response = [0; 15];
        client.read_exact(&mut response).await.unwrap();
        assert_eq!(&response, b"mapped response");
        client.shutdown().await.unwrap();
        upstream.shutdown().await.unwrap();
        task.await.unwrap().unwrap();
        assert_eq!(stats.snapshot()["successes"], 1);
        assert!(network.snapshot().iter().all(|path| path.active_flows == 0));
    }
    #[tokio::test]
    async fn mapped_dns_answer_uses_ipv4_after_application_rules() {
        let mut iface = loopback_iface("fixture");
        iface.ipv6.clear();
        let (_dir, network, stats, server) = fixture(vec![iface]);
        let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = backend.local_addr().unwrap().port();
        let mapped = SocketAddr::new(IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped()), port);
        let (mut client, task) = establish_with_preflight(
            server,
            "mapped.example",
            port,
            CancellationToken::new(),
            async { "curl".to_string() },
            async move { Ok(vec![mapped]) },
        )
        .await;
        let (mut upstream, _) = tokio::time::timeout(Duration::from_secs(1), backend.accept())
            .await
            .unwrap()
            .unwrap();
        read_ipv4_reply(&mut client, 0).await;
        client.write_all(b"payload").await.unwrap();
        let mut payload = [0; 7];
        upstream.read_exact(&mut payload).await.unwrap();
        assert_eq!(&payload, b"payload");
        upstream.write_all(&payload).await.unwrap();
        let mut echoed = [0; 7];
        client.read_exact(&mut echoed).await.unwrap();
        assert_eq!(echoed, payload);
        client.shutdown().await.unwrap();
        upstream.shutdown().await.unwrap();
        task.await.unwrap().unwrap();
        assert_eq!(
            stats.snapshot()["effective_strategy_counts"]["bandwidth"],
            1
        );
        assert!(network.snapshot().iter().all(|path| path.active_flows == 0));
    }
    #[tokio::test]
    async fn mapped_ipv4_cannot_bypass_ipv4_admission_via_healthy_ipv6() {
        let mut iface = loopback_iface("fixture");
        iface.ipv4.clear();
        let (_dir, network, _stats, server) = fixture(vec![iface]);
        let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dst = Destination {
            host: "::ffff:127.0.0.1".into(),
            port: backend.local_addr().unwrap().port(),
        };
        assert!(
            server
                .dial(&dst, "balanced", FlowDirection::Unknown, false)
                .await
                .is_err()
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(50), backend.accept())
                .await
                .is_err()
        );
        assert!(network.snapshot().iter().all(|path| path.active_flows == 0));
    }
    #[tokio::test]
    async fn established_relay_survives_last_path_failure_while_new_admission_is_denied() {
        use sha2::{Digest, Sha256};
        let (_dir, network, stats, server) = fixture(vec![loopback_iface("fixture")]);
        let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (mut client, task) = establish(
            server,
            backend.local_addr().unwrap(),
            CancellationToken::new(),
        )
        .await;
        let (mut upstream, _) = backend.accept().await.unwrap();
        let iface = network.interfaces().remove(0);
        client.write_all(b"ready").await.unwrap();
        let mut ready = [0; 5];
        upstream.read_exact(&mut ready).await.unwrap();
        assert_eq!(&ready, b"ready");
        network.failed(
            &iface,
            "independent-proof.example",
            &io::Error::from_raw_os_error(libc::ENETDOWN),
        );
        assert_eq!(network.snapshot()[0].health, "suspect");
        assert!(!network.can_transfer(&iface));
        assert!(
            network
                .acquire_for("balanced", FlowDirection::Unknown, &[])
                .is_none()
        );
        let uploaded = vec![0x6cu8; 384 * 1024 + 19];
        let downloaded = vec![0xa7u8; 256 * 1024 + 7];
        let upload_hash = Sha256::digest(&uploaded);
        let download_hash = Sha256::digest(&downloaded);
        let backend_task = tokio::spawn(async move {
            let mut bytes = Vec::new();
            upstream.read_to_end(&mut bytes).await.unwrap();
            assert_eq!(Sha256::digest(bytes), upload_hash);
            upstream.write_all(&downloaded).await.unwrap();
            upstream.shutdown().await.unwrap();
        });
        tokio::time::timeout(Duration::from_secs(2), async {
            client.write_all(&uploaded).await.unwrap();
            client.shutdown().await.unwrap();
            let mut bytes = Vec::new();
            client.read_to_end(&mut bytes).await.unwrap();
            assert_eq!(Sha256::digest(bytes), download_hash);
            backend_task.await.unwrap();
            task.await.unwrap().unwrap();
        })
        .await
        .unwrap();
        assert_eq!(network.snapshot()[0].active_flows, 0);
        assert!(
            network
                .acquire_for("balanced", FlowDirection::Unknown, &[])
                .is_none()
        );
        assert_eq!(stats.snapshot()["up_bytes"], uploaded.len() as u64 + 5);
    }
    #[tokio::test]
    async fn generic_tcp_transfers_use_both_paths_automatically_and_learn_upload() {
        use sha2::{Digest, Sha256};
        let (_dir, network, stats, server) =
            fixture(vec![loopback_iface("one"), loopback_iface("two")]);
        let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let destination = backend.local_addr().unwrap();
        let payload = vec![0xa7; 256 * 1024 + 19];
        let digest = Sha256::digest(&payload);
        // A generic host, arbitrary port, empty app: no bandwidth rule and no
        // dedicated downloader. Serial transfers also exercise exploration.
        for _ in 0..32 {
            let (mut client, task) =
                establish(server.clone(), destination, CancellationToken::new()).await;
            let (mut upstream, _) = backend.accept().await.unwrap();
            let expected = digest;
            let body = payload.clone();
            let backend_task = tokio::spawn(async move {
                let mut uploaded = Vec::new();
                upstream.read_to_end(&mut uploaded).await.unwrap();
                assert_eq!(Sha256::digest(&uploaded), expected);
                upstream.write_all(&body).await.unwrap();
                upstream.shutdown().await.unwrap();
            });
            client.write_all(&payload).await.unwrap();
            client.shutdown().await.unwrap();
            let mut downloaded = Vec::new();
            tokio::time::timeout(Duration::from_secs(3), client.read_to_end(&mut downloaded))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(Sha256::digest(&downloaded), digest);
            backend_task.await.unwrap();
            task.await.unwrap().unwrap();
        }
        let links = network.snapshot();
        assert!(
            links
                .iter()
                .all(|link| link.up_bytes > 0 && link.down_bytes > 0)
        );
        assert!(links.iter().all(|link| link.active_flows == 0));
        assert_eq!(stats.snapshot()["successes"], 32);
        assert_eq!(stats.snapshot()["failures"], 0);
        // A predominantly uploading generic flow supplies a hint while it is
        // still open, before a response or the flow's completion.
        let (mut client, task) =
            establish(server.clone(), destination, CancellationToken::new()).await;
        let (mut upstream, _) = backend.accept().await.unwrap();
        client.write_all(&payload).await.unwrap();
        let mut uploaded = vec![0; payload.len()];
        upstream.read_exact(&mut uploaded).await.unwrap();
        assert!(matches!(
            server
                .traffic
                .direction("", &destination.ip().to_string(), destination.port()),
            FlowDirection::Upload
        ));
        client.shutdown().await.unwrap();
        upstream.shutdown().await.unwrap();
        client.read_to_end(&mut Vec::new()).await.unwrap();
        task.await.unwrap().unwrap();
    }
    #[tokio::test]
    async fn new_unknown_path_carries_a_flow_when_the_first_path_is_busy() {
        let (_dir, network, stats, server) =
            fixture(vec![loopback_iface("fast"), loopback_iface("new")]);
        assert!(network.set_fixture_capacities_for_test("fast", 20.0, 20.0));
        let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let destination = backend.local_addr().unwrap();
        let (mut first, first_task) =
            establish(server.clone(), destination, CancellationToken::new()).await;
        let (mut first_upstream, _) = backend.accept().await.unwrap();
        first.write_all(b"before").await.unwrap();
        let mut before = [0; 6];
        first_upstream.read_exact(&mut before).await.unwrap();
        assert_eq!(&before, b"before");
        let bulk = vec![0x5b; 5_500_000];
        let mut received = vec![0; bulk.len()];
        tokio::try_join!(
            first_upstream.write_all(&bulk),
            first.read_exact(&mut received)
        )
        .unwrap();
        assert_eq!(received, bulk);
        tokio::time::timeout(Duration::from_secs(1), async {
            while network
                .snapshot()
                .iter()
                .find(|path| path.iface.name == "fast")
                .unwrap()
                .down_bytes
                < bulk.len() as u64
            {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(matches!(
            server
                .traffic
                .direction("", &destination.ip().to_string(), destination.port()),
            FlowDirection::Download
        ));
        let (mut second, second_task) =
            establish(server, destination, CancellationToken::new()).await;
        let (mut second_upstream, _) = backend.accept().await.unwrap();
        second.write_all(b"second").await.unwrap();
        let mut payload = [0; 6];
        second_upstream.read_exact(&mut payload).await.unwrap();
        assert_eq!(&payload, b"second");
        second_upstream.write_all(&payload).await.unwrap();
        second.read_exact(&mut payload).await.unwrap();
        assert_eq!(&payload, b"second");
        first_upstream.write_all(b"after").await.unwrap();
        let mut after = [0; 5];
        first.read_exact(&mut after).await.unwrap();
        assert_eq!(&after, b"after");
        first.shutdown().await.unwrap();
        first_upstream.shutdown().await.unwrap();
        second.shutdown().await.unwrap();
        second_upstream.shutdown().await.unwrap();
        first_task.await.unwrap().unwrap();
        second_task.await.unwrap().unwrap();
        let paths = network.snapshot();
        assert!(paths.iter().all(|path| path.up_bytes > 0));
        assert!(paths.iter().all(|path| path.active_flows == 0));
        assert_eq!(stats.snapshot()["successes"], 2);
        assert_eq!(stats.snapshot()["failures"], 0);
    }
    #[tokio::test]
    async fn failed_primary_recovers_on_alternate_and_releases_all_leases() {
        let good = loopback_iface("good");
        let mut bad = loopback_iface("z-bad");
        bad.index = u32::MAX;
        let (_dir, network, stats, server) = fixture(vec![good, bad]);
        let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (mut client, task) = establish(
            server,
            backend.local_addr().unwrap(),
            CancellationToken::new(),
        )
        .await;
        let (mut upstream, _) = backend.accept().await.unwrap();
        client.shutdown().await.unwrap();
        upstream.shutdown().await.unwrap();
        let mut sink = Vec::new();
        client.read_to_end(&mut sink).await.unwrap();
        task.await.unwrap().unwrap();
        let snapshot = stats.snapshot();
        assert_eq!(snapshot["recovered"], 1);
        assert_eq!(snapshot["successes"], 1);
        assert_eq!(snapshot["failures"], 0);
        assert!(network.snapshot().iter().all(|s| s.active_flows == 0));
    }
    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn scoped_retry_does_not_hold_up_a_healthy_alternate() {
        let mut elapsed = Vec::new();
        for _ in 0..3 {
            let dns = tokio::net::UdpSocket::bind("[::1]:0").await.unwrap();
            let dns_address = dns.local_addr().unwrap();
            let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = backend.local_addr().unwrap().port();
            let mut good = loopback_iface("good");
            good.ipv6.clear();
            let mut bad = loopback_iface("z-bad");
            bad.ipv4.clear();
            bad.dns = vec![dns_address.to_string()];
            let (_dir, network, stats, server) = fixture(vec![good, bad]);
            let pause = Arc::new(ConnectPause {
                iface: "z-bad".into(),
                address: SocketAddr::new(Ipv6Addr::LOCALHOST.into(), port),
                entered: std::sync::atomic::AtomicBool::new(false),
                release: tokio::sync::Notify::new(),
            });
            let retry_pause = pause.clone();
            let retry_server = server.clone();
            let responder = tokio::spawn(async move {
                let mut query = [0u8; 512];
                let (first_len, first_peer) = dns.recv_from(&mut query).await.unwrap();
                let first = (query[..first_len].to_vec(), first_peer);

                // The actual system-address connect has failed. Pause only
                // the scoped IPv6 retry before its socket connect; DNS and
                // the healthy IPv4 path still use real loopback sockets.
                *retry_server.connect_pause.lock().unwrap() = Some(retry_pause);
                let mut first = Some(first);
                loop {
                    let (query, peer) = if let Some(first) = first.take() {
                        first
                    } else {
                        let (n, peer) = dns.recv_from(&mut query).await.unwrap();
                        (query[..n].to_vec(), peer)
                    };
                    if query.len() < 16 {
                        continue;
                    }
                    let mut answer = query.clone();
                    answer[2] = 0x81;
                    answer[3] = 0x80;
                    if query[query.len() - 4..query.len() - 2] == [0, 28] {
                        answer[7] = 1;
                        answer.extend_from_slice(&[0xc0, 12, 0, 28, 0, 1, 0, 0, 0, 30, 0, 16]);
                        answer.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
                    }
                    dns.send_to(&answer, peer).await.unwrap();
                }
            });
            let client_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let mut old_client = TcpStream::connect(client_listener.local_addr().unwrap())
                .await
                .unwrap();
            let (mut relay_client, _) = client_listener.accept().await.unwrap();
            let old_backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let mut relay_upstream = TcpStream::connect(old_backend.local_addr().unwrap())
                .await
                .unwrap();
            let (mut old_upstream, _) = old_backend.accept().await.unwrap();
            let old_lease = network
                .acquire_for("balanced", FlowDirection::Unknown, &["z-bad".into()])
                .unwrap();
            let old_iface = old_lease.iface.clone();
            let old_network = network.clone();
            let cancel = CancellationToken::new();
            let old_cancel = cancel.clone();
            let existing_relay = tokio::spawn(async move {
                let _lease = old_lease;
                relay(
                    &mut relay_client,
                    &mut relay_upstream,
                    &old_iface,
                    &old_network,
                    &stats,
                    false,
                    None,
                    old_cancel,
                )
                .await
            });
            old_client.write_all(b"before").await.unwrap();
            let mut before = [0; 6];
            old_upstream.read_exact(&mut before).await.unwrap();
            assert_eq!(&before, b"before");
            let destination = Destination {
                host: "localhost".into(),
                port,
            };
            let connect_slots = server.connect_slots.available_permits();
            let started = Instant::now();
            let (mut stream, lease, outcome) = tokio::time::timeout(
                Duration::from_millis(650),
                server.dial(&destination, "balanced", FlowDirection::Unknown, false),
            )
            .await
            .unwrap()
            .unwrap();
            elapsed.push(started.elapsed().as_millis());
            assert!(pause.entered.load(std::sync::atomic::Ordering::SeqCst));
            assert_eq!(server.connect_slots.available_permits(), connect_slots);
            assert_eq!(lease.iface.name, "good");
            assert!(matches!(outcome, Outcome::HedgeWin));
            let (mut accepted, _) = backend.accept().await.unwrap();
            stream.write_all(b"SmartLB failover").await.unwrap();
            let mut payload = [0; 16];
            accepted.read_exact(&mut payload).await.unwrap();
            assert_eq!(&payload, b"SmartLB failover");
            accepted.write_all(&payload).await.unwrap();
            let mut echoed = [0; 16];
            stream.read_exact(&mut echoed).await.unwrap();
            assert_eq!(echoed, payload);
            drop((stream, accepted, lease));
            old_upstream.write_all(b"after").await.unwrap();
            let mut after = [0; 5];
            old_client.read_exact(&mut after).await.unwrap();
            assert_eq!(&after, b"after");
            cancel.cancel();
            existing_relay.await.unwrap().unwrap();
            assert!(network.snapshot().iter().all(|s| s.active_flows == 0));
            responder.abort();
            let _ = responder.await;
        }
        println!("controlled_failover_ms={elapsed:?}");
    }
    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn scoped_sinkhole_blocks_before_a_healthy_alternate_is_attempted() {
        let dns = tokio::net::UdpSocket::bind("[::1]:0").await.unwrap();
        let dns_address = dns.local_addr().unwrap();
        let responder = tokio::spawn(async move {
            loop {
                let mut query = [0u8; 512];
                let (n, peer) = dns.recv_from(&mut query).await.unwrap();
                if n < 16 || query[n - 4..n - 2] != [0, 1] {
                    continue;
                }
                tokio::time::sleep(Duration::from_millis(180)).await;
                let mut answer = query[..n].to_vec();
                answer[2] = 0x81;
                answer[3] = 0x80;
                answer[7] = 1;
                answer.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 0, 0, 0, 0]);
                dns.send_to(&answer, peer).await.unwrap();
                break;
            }
        });
        let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut good = loopback_iface("good");
        good.ipv6.clear();
        let mut bad = loopback_iface("z-bad");
        bad.ipv4.clear();
        bad.dns = vec![dns_address.to_string()];
        let (_dir, network, _stats, server) = fixture(vec![good, bad]);
        let destination = Destination {
            host: "localhost".into(),
            port: backend.local_addr().unwrap().port(),
        };
        let result = tokio::time::timeout(
            Duration::from_secs(2),
            server.dial(&destination, "balanced", FlowDirection::Unknown, false),
        )
        .await
        .unwrap();
        match result {
            Err(error) => assert!(dns::is_sinkhole(&error)),
            Ok(_) => panic!("scoped DNS sinkhole was bypassed"),
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(50), backend.accept())
                .await
                .is_err()
        );
        assert!(network.snapshot().iter().all(|s| s.active_flows == 0));
        responder.await.unwrap();
    }
    #[tokio::test]
    async fn early_failure_keeps_scoped_dns_fallback_and_sinkhole_protection() {
        for (host, ip, blocked) in [
            ("smartlb-valid.local", [127, 0, 0, 1], false),
            ("smartlb-blocked.local", [0, 0, 0, 0], true),
        ] {
            let dns = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let dns_address = dns.local_addr().unwrap();
            let responder = tokio::spawn(async move {
                loop {
                    let mut query = [0u8; 512];
                    let (n, peer) = dns.recv_from(&mut query).await.unwrap();
                    if n < 16 || query[n - 4..n - 2] != [0, 1] {
                        continue;
                    }
                    let mut answer = query[..n].to_vec();
                    answer[2] = 0x81;
                    answer[3] = 0x80;
                    answer[7] = 1;
                    answer.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4]);
                    answer.extend_from_slice(&ip);
                    dns.send_to(&answer, peer).await.unwrap();
                }
            });
            let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let mut iface = loopback_iface("fixture");
            iface.ipv6.clear();
            iface.dns = vec![dns_address.to_string()];
            let (_dir, network, _stats, server) = fixture(vec![iface]);
            let lease = network
                .acquire_for("balanced", FlowDirection::Unknown, &[])
                .unwrap();
            let destination = Destination {
                host: host.into(),
                port: backend.local_addr().unwrap().port(),
            };
            let (tx, mut rx) = mpsc::channel(8);
            let (lease, result) = tokio::time::timeout(
                Duration::from_secs(2),
                server.attempt(lease, &destination, &[], false, tx),
            )
            .await
            .unwrap();
            if blocked {
                assert!(rx.try_recv().is_err());
                assert!(dns::is_sinkhole(&result.unwrap_err()));
            } else {
                assert_eq!(rx.try_recv().unwrap(), "fixture");
                let stream = result.unwrap();
                let (accepted, _) = backend.accept().await.unwrap();
                drop((stream, accepted));
            }
            drop(lease);
            assert!(network.snapshot().iter().all(|s| s.active_flows == 0));
            responder.abort();
            let _ = responder.await;
        }
    }
    #[tokio::test]
    async fn cancellation_closes_idle_relay_without_path_failure() {
        let (_dir, network, stats, server) = fixture(vec![loopback_iface("fixture")]);
        let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let cancel = CancellationToken::new();
        let (_client, task) =
            establish(server, backend.local_addr().unwrap(), cancel.clone()).await;
        let (_upstream, _) = backend.accept().await.unwrap();
        cancel.cancel();
        tokio::time::timeout(Duration::from_millis(300), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(stats.snapshot()["failures"], 0);
        assert_eq!(network.snapshot()[0].active_flows, 0);
    }
    #[cfg(target_os = "macos")]
    #[test]
    fn loopback_probe_fixture_client_process() {
        use std::io::Read;
        let Ok(address) = std::env::var("SMARTLB_TEST_PROBE_ADDRESS") else {
            return;
        };
        let address = address.parse::<SocketAddr>().unwrap();
        assert!(address.ip().is_loopback());
        let _connection = std::net::TcpStream::connect(address).unwrap();
        // The parent owns the stdin pipe and keeps this socket alive until its
        // real lsof attribution completes. No shell or external utility runs.
        let mut byte = [0];
        let _ = std::io::stdin().read(&mut byte);
    }
    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn complete_lsof_names_attribute_real_loopback_probes_without_user_counters() {
        let dir = tempfile::tempdir().unwrap();
        let telemetry = Telemetry::new();
        for (position, name) in ["smartlbctl", "smartlb-guard", "smartlbguard"]
            .into_iter()
            .enumerate()
        {
            let command = dir.path().join(name);
            // Copy our ordinary test executable rather than a sealed Apple
            // platform binary. Its original signature remains valid, without
            // nc re-signing, amfid revalidation or native trust-store work.
            std::fs::copy(std::env::current_exe().unwrap(), &command).unwrap();
            // macOS validates a newly copied executable before its first
            // instruction (observed cold 2.02 s, warm 0.02 s). Let that normal
            // OS check finish outside the socket/classifier deadlines. This
            // test measures attribution, not first-launch code validation.
            let checked = tokio::time::timeout(
                Duration::from_secs(10),
                tokio::process::Command::new(&command)
                    .arg("--list")
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .kill_on_drop(true)
                    .status(),
            )
            .await
            .unwrap()
            .unwrap();
            assert!(checked.success());
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let mut child = tokio::process::Command::new(command)
                .args([
                    "--exact",
                    "proxy::tests::loopback_probe_fixture_client_process",
                    "--nocapture",
                ])
                .env("SMARTLB_TEST_PROBE_ADDRESS", address.to_string())
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .kill_on_drop(true)
                .spawn()
                .unwrap();
            let (_connection, peer) =
                tokio::time::timeout(Duration::from_secs(2), listener.accept())
                    .await
                    .unwrap()
                    .unwrap();
            // First-launch OS validation of lsof is fixture setup too. Use a
            // real full snapshot, without injecting its output into Classifier.
            let warmed = tokio::time::timeout(
                Duration::from_secs(10),
                tokio::process::Command::new("/usr/sbin/lsof")
                    .args(["-nP", "+c0", "-a", "-sTCP:ESTABLISHED", "-Fpcn", "-iTCP"])
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .kill_on_drop(true)
                    .status(),
            )
            .await
            .unwrap()
            .unwrap();
            assert!(warmed.success());
            let mut app = String::new();
            // An overloaded host may legitimately exhaust the production
            // 300 ms budget and return Unknown. This test proves complete-name
            // attribution, so require exact real evidence from a bounded set
            // of fresh production calls; never seed or reuse a cached answer.
            for attempt in 1..=5 {
                let classifier = Classifier::default();
                let started = Instant::now();
                let observed = classifier.process(peer, address).await;
                assert!(
                    observed.is_empty() || observed == name,
                    "lsof attributed {name} to unrelated process {observed}"
                );
                if !observed.is_empty() {
                    app = observed;
                    break;
                }
                eprintln!(
                    "probe attribution fixture: {name} attempt={attempt} unknown elapsed_ms={}",
                    started.elapsed().as_millis()
                );
                if attempt < 5 {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
            child.kill().await.unwrap();
            let _ = child.wait().await;
            assert_eq!(app, name, "lsof must retain the complete process name");
            let probe = probe_app(&app);
            assert!(probe);
            telemetry.begin(probe, "balanced");
            telemetry.outcome(
                probe,
                if position == 1 {
                    Outcome::Failure
                } else {
                    Outcome::Success
                },
                Some("fixture"),
                Duration::ZERO,
            );
            telemetry.add_bytes(probe, "fixture", 7, 13);
        }
        let status = telemetry.snapshot();
        assert_eq!(status["attempts"], 0);
        assert_eq!(status["successes"], 0);
        assert_eq!(status["failures"], 0);
        assert_eq!(status["up_bytes"], 0);
        assert_eq!(status["down_bytes"], 0);
        assert_eq!(status["probes"]["attempts"], 3);
        assert_eq!(status["probes"]["successes"], 2);
        assert_eq!(status["probes"]["failures"], 1);
        assert_eq!(status["probes"]["up_bytes"], 21);
        assert_eq!(status["probes"]["down_bytes"], 39);
        assert!(!probe_app("Safari"));
        assert!(!probe_app("curl"));
        assert!(probe_app("SmartLB"));
        assert!(probe_app("smartlb-ui"));
        assert!(!probe_app("smartlb-dl"));
        assert!(!probe_app("smartlb-dl-rust"));
    }
    #[tokio::test]
    async fn hostname_resolved_lan_bypasses_wan_admission() {
        let (_dir, _network, server) = direct_fixture();
        let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend_addr = backend.local_addr().unwrap();
        let (mut client, task) = establish_with_preflight(
            server.clone(),
            "printer.local",
            backend_addr.port(),
            CancellationToken::new(),
            async { "Safari".to_string() },
            async move { Ok(vec![backend_addr]) },
        )
        .await;
        let (mut upstream, _) = backend.accept().await.unwrap();
        read_ipv4_reply(&mut client, 0).await;
        client.write_all(b"lan-hello").await.unwrap();
        let mut buf = [0; 9];
        upstream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"lan-hello");
        upstream.shutdown().await.unwrap();
        client.shutdown().await.unwrap();
        task.await.unwrap().unwrap();
        assert_eq!(server.stats.snapshot()["successes"], 1);
    }
    #[tokio::test]
    async fn attempt_connect_retry_does_not_mark_dns_fallback() {
        let dns = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dns_address = dns.local_addr().unwrap();
        let responder = tokio::spawn(async move {
            loop {
                let mut query = [0u8; 512];
                let (n, peer) = dns.recv_from(&mut query).await.unwrap();
                if n < 16 || query[n - 4..n - 2] != [0, 1] {
                    continue;
                }
                let mut answer = query[..n].to_vec();
                answer[2] = 0x81;
                answer[3] = 0x80;
                answer[7] = 1;
                answer.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4]);
                answer.extend_from_slice(&[127, 0, 0, 1]);
                dns.send_to(&answer, peer).await.unwrap();
            }
        });
        let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = closed.local_addr().unwrap().port();
        drop(closed);
        let mut iface = loopback_iface("fixture");
        iface.ipv6.clear();
        iface.dns = vec![dns_address.to_string()];
        let (_dir, network, stats, server) = fixture(vec![iface]);
        let lease = network
            .acquire_for("balanced", FlowDirection::Unknown, &[])
            .unwrap();
        let destination = Destination {
            host: "retry-no-degrade.local".into(),
            port,
        };
        let (tx, _rx) = mpsc::channel(8);
        let (_lease, result) = server
            .attempt(
                lease,
                &destination,
                &[SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)],
                false,
                tx,
            )
            .await;
        assert!(result.is_err());
        assert!(!stats.dns_degraded());
        responder.abort();
        let _ = responder.await;
    }
    #[tokio::test]
    async fn system_dns_lookup_error_does_not_mark_dns_degraded() {
        let (_dir, _network, stats, server) = fixture(vec![loopback_iface("fixture")]);
        let dst = Destination {
            host: "nonexistent.invalid".into(),
            port: 443,
        };
        let addrs = server.system_addresses(&dst).await.unwrap();
        assert!(addrs.is_empty());
        assert!(!stats.dns_degraded());
    }
    #[tokio::test]
    async fn idle_relay_wakes_and_closes_when_interface_is_removed() {
        let (_dir, network, _stats, server) = fixture(vec![loopback_iface("fixture")]);
        let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = backend.local_addr().unwrap().port();
        let (client, task) = establish(
            server,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
            CancellationToken::new(),
        )
        .await;
        let (_upstream, _) = backend.accept().await.unwrap();
        tokio::time::sleep(Duration::from_millis(25)).await;
        network.replace_interfaces_for_test(vec![]);
        let err = tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("idle relay must wake on admission change")
            .unwrap()
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        drop(client);
    }

    #[tokio::test]
    async fn http_connect_relays_traffic_and_pipelined_bytes() {
        http_connect_round_trip(false).await;
    }

    #[tokio::test]
    async fn last_link_recovery_preserves_http_connect_pipelined_bytes() {
        tokio::time::timeout(Duration::from_secs(3), http_connect_round_trip(true))
            .await
            .unwrap();
    }

    async fn http_connect_round_trip(recovering: bool) {
        let (_dir, network, _stats, server) = fixture(vec![loopback_iface("fixture")]);
        if recovering {
            assert!(network.set_fixture_admitted("fixture", false));
        }
        let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend_port = backend.local_addr().unwrap().port();
        let echo = tokio::spawn(async move {
            let (mut s, _) = backend.accept().await.unwrap();
            let mut buf = [0u8; 4];
            s.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"PING");
            s.write_all(b"PONG").await.unwrap();
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = listener.local_addr().unwrap();
        let cancel = CancellationToken::new();
        let proxy_task = tokio::spawn(serve_listener_with_protocol(
            listener,
            server,
            ProxyProtocol::HttpConnect,
            cancel.clone(),
        ));
        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        let req = format!(
            "CONNECT 127.0.0.1:{backend_port} HTTP/1.1\r\nHost: 127.0.0.1:{backend_port}\r\n\r\nPING"
        );
        client.write_all(req.as_bytes()).await.unwrap();
        if recovering {
            wait_for_pending_request(&network, &proxy_task).await;
            assert!(!echo.is_finished());
            assert!(network.set_fixture_admitted("fixture", true));
        }
        let mut resp = Vec::new();
        let mut byte = [0u8; 1];
        while !resp.ends_with(b"\r\n\r\n") {
            assert_eq!(client.read(&mut byte).await.unwrap(), 1);
            resp.push(byte[0]);
        }
        assert!(
            String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 200 "),
            "{}",
            String::from_utf8_lossy(&resp)
        );
        let mut pong = [0u8; 4];
        client.read_exact(&mut pong).await.unwrap();
        assert_eq!(&pong, b"PONG");
        echo.await.unwrap();
        cancel.cancel();
        proxy_task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn http_connect_rejects_non_connect_with_405() {
        let (_dir, _network, _stats, server) = fixture(vec![loopback_iface("fixture")]);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = listener.local_addr().unwrap();
        let cancel = CancellationToken::new();
        let proxy_task = tokio::spawn(serve_listener_with_protocol(
            listener,
            server,
            ProxyProtocol::HttpConnect,
            cancel.clone(),
        ));
        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
            .await
            .unwrap();
        let mut resp = String::new();
        client.read_to_string(&mut resp).await.unwrap();
        assert!(resp.starts_with("HTTP/1.1 405 "), "{resp}");
        cancel.cancel();
        proxy_task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn http_connect_supports_bracketed_ipv6_and_direct_lan() {
        let (_dir, _network, _stats, server) = fixture(vec![loopback_iface("fixture")]);
        let backend = TcpListener::bind("[::1]:0").await.unwrap();
        let backend_port = backend.local_addr().unwrap().port();
        let echo = tokio::spawn(async move {
            let (mut s, _) = backend.accept().await.unwrap();
            let mut buf = [0u8; 2];
            s.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"v6");
            s.write_all(b"ok").await.unwrap();
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = listener.local_addr().unwrap();
        let cancel = CancellationToken::new();
        let proxy_task = tokio::spawn(serve_listener_with_protocol(
            listener,
            server,
            ProxyProtocol::HttpConnect,
            cancel.clone(),
        ));
        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        let req = format!(
            "CONNECT [::1]:{backend_port} HTTP/1.1\r\nHost: [::1]:{backend_port}\r\n\r\nv6"
        );
        client.write_all(req.as_bytes()).await.unwrap();
        let mut resp = Vec::new();
        let mut byte = [0u8; 1];
        while !resp.ends_with(b"\r\n\r\n") {
            assert_eq!(client.read(&mut byte).await.unwrap(), 1);
            resp.push(byte[0]);
        }
        assert!(String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 200 "));
        let mut ok = [0u8; 2];
        client.read_exact(&mut ok).await.unwrap();
        assert_eq!(&ok, b"ok");
        echo.await.unwrap();
        cancel.cancel();
        proxy_task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn http_connect_returns_403_on_sinkhole() {
        let mut iface = loopback_iface("fixture");
        iface.dns = vec![];
        let (_dir, _network, _stats, server) = fixture(vec![iface]);
        server
            .legacy_loopback_wan_fixture
            .store(true, std::sync::atomic::Ordering::Relaxed);
        let sink_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let sink_addr = sink_listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            let (s_stream, _) = sink_listener.accept().await.unwrap();
            let dst = Destination {
                host: "sinkhole.example".into(),
                port: 443,
            };
            server
                .handle_request_with_protocol(
                    s_stream,
                    &dst,
                    ProxyProtocol::HttpConnect,
                    Vec::new(),
                    CancellationToken::new(),
                    std::future::ready(String::new()),
                    std::future::ready(Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        dns::Sinkhole,
                    ))),
                )
                .await
        });
        let mut client = TcpStream::connect(sink_addr).await.unwrap();
        let mut resp = String::new();
        client.read_to_string(&mut resp).await.unwrap();
        assert!(resp.starts_with("HTTP/1.1 403 "), "{resp}");
        assert!(server_task.await.unwrap().is_err());
    }

    #[tokio::test]
    async fn block_on_cellular_and_pin_iface_enforce_policy() {
        let lo_idx = unsafe { libc::if_nametoindex(c"lo0".as_ptr()) };
        let mut cell = Interface {
            name: "cell0".into(),
            hardware_port: "iPhone USB".into(),
            index: lo_idx,
            ipv4: "127.0.0.1".into(),
            ipv6: vec![],
            gateway: String::new(),
            dns: vec![],
            network: String::new(),
            epoch: 0,
            cellular: true,
        };
        cell.index = lo_idx;
        let dir1 = tempfile::tempdir().unwrap();
        std::fs::write(
            dir1.path().join("rules.json"),
            r#"{"rules":[{"app":"heavyapp","strategy":"bandwidth","block_on_cellular":true}]}"#,
        )
        .unwrap();
        let mut cfg1 = crate::model::NetworkConfig::new(dir1.path().into());
        cfg1.allow_loopback_tests = true;
        cfg1.fixed_interfaces = Some(vec![cell]);
        let network = Network::new(cfg1).unwrap();
        network.set_fixture_admitted("cell0", true);
        let stats = Telemetry::new();
        let server = Arc::new(Server::new(ProxyConfig {
            bind: "127.0.0.1:0".parse().unwrap(),
            network: network.clone(),
            config_dir: dir1.path().into(),
            stats: stats.clone(),
            call_shield: None,
            budgets: None,
        }));
        server
            .legacy_loopback_wan_fixture
            .store(true, std::sync::atomic::Ordering::Relaxed);

        let sink_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let sink_addr = sink_listener.local_addr().unwrap();
        let srv = server.clone();
        let blocked_task = tokio::spawn(async move {
            let (s_stream, _) = sink_listener.accept().await.unwrap();
            let dst = Destination {
                host: "example.com".into(),
                port: 443,
            };
            srv.handle_request_with_protocol(
                s_stream,
                &dst,
                ProxyProtocol::HttpConnect,
                Vec::new(),
                CancellationToken::new(),
                std::future::ready("heavyapp".into()),
                std::future::ready(Ok(vec!["203.0.113.1:443".parse().unwrap()])),
            )
            .await
        });
        let mut client = TcpStream::connect(sink_addr).await.unwrap();
        let mut resp = String::new();
        client.read_to_string(&mut resp).await.unwrap();
        assert!(resp.starts_with("HTTP/1.1 403 "), "{resp}");
        assert!(blocked_task.await.unwrap().is_err());
        let snap = stats.snapshot();
        assert_eq!(snap["blocked"], 1);
        assert_eq!(snap["top_apps"][0]["app"], "heavyapp");
        assert_eq!(snap["top_apps"][0]["blocked"], 1);

        // Now add a non-cellular interface pinned by rule and confirm policy permits and selects pin_iface.
        let wifi = Interface {
            name: "wifi0".into(),
            hardware_port: "Wi-Fi".into(),
            index: lo_idx,
            ipv4: "127.0.0.1".into(),
            ipv6: vec![],
            gateway: String::new(),
            dns: vec![],
            network: "SSID : Home".into(),
            epoch: 0,
            cellular: false,
        };
        let mut cfg = crate::model::NetworkConfig::new(network.config_dir().to_path_buf());
        cfg.allow_loopback_tests = true;
        cfg.fixed_interfaces = Some(vec![
            Interface {
                name: "cell0".into(),
                hardware_port: "iPhone USB".into(),
                index: lo_idx,
                ipv4: "127.0.0.1".into(),
                ipv6: vec![],
                gateway: String::new(),
                dns: vec![],
                network: String::new(),
                epoch: 0,
                cellular: true,
            },
            wifi,
        ]);
        let dir2 = tempfile::tempdir().unwrap();
        cfg.config_dir = dir2.path().to_path_buf();
        let net2 = Network::new(cfg).unwrap();
        net2.set_fixture_admitted("cell0", true);
        net2.set_fixture_admitted("wifi0", true);
        std::fs::write(
            dir2.path().join("rules.json"),
            r#"{"rules":[{"app":"pinapp","strategy":"balanced","pin_iface":"cell0"}]}"#,
        )
        .unwrap();
        let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend_addr = backend.local_addr().unwrap();
        let server2 = Arc::new(Server::new(ProxyConfig {
            bind: "127.0.0.1:0".parse().unwrap(),
            network: net2.clone(),
            config_dir: dir2.path().into(),
            stats: Telemetry::new(),
            call_shield: None,
            budgets: None,
        }));
        server2
            .legacy_loopback_wan_fixture
            .store(true, std::sync::atomic::Ordering::Relaxed);
        let policy = FlowPolicy {
            hard_excluded: vec![],
            soft_avoid: vec![],
            preferred_pin: Some("cell0".into()),
        };
        let (_stream, lease, _outcome) = server2
            .dial_resolved(
                &Destination {
                    host: "example.com".into(),
                    port: backend_addr.port(),
                },
                "balanced",
                FlowDirection::Download,
                false,
                false,
                &policy,
                &[backend_addr],
            )
            .await
            .unwrap();
        assert_eq!(lease.iface.name, "cell0");
    }

    #[tokio::test]
    async fn call_shield_softly_steers_bulk_away_from_call_link_with_single_link_fallback() {
        let dir = tempfile::tempdir().unwrap();
        let lo_idx = unsafe { libc::if_nametoindex(c"lo0".as_ptr()) };
        let mk = |name: &str| Interface {
            name: name.into(),
            hardware_port: name.into(),
            index: lo_idx,
            ipv4: "127.0.0.1".into(),
            ipv6: vec![],
            gateway: String::new(),
            dns: vec![],
            network: String::new(),
            epoch: 0,
            cellular: false,
        };
        let mut cfg = crate::model::NetworkConfig::new(dir.path().to_path_buf());
        cfg.allow_loopback_tests = true;
        cfg.fixed_interfaces = Some(vec![mk("en0"), mk("en1")]);
        let net = Network::new(cfg).unwrap();
        net.set_fixture_admitted("en0", true);
        net.set_fixture_admitted("en1", true);

        let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend_addr = backend.local_addr().unwrap();
        let srv = Arc::new(Server::new(ProxyConfig {
            bind: "127.0.0.1:0".parse().unwrap(),
            network: net.clone(),
            config_dir: dir.path().into(),
            stats: Telemetry::new(),
            call_shield: None,
            budgets: None,
        }));
        srv.legacy_loopback_wan_fixture
            .store(true, std::sync::atomic::Ordering::Relaxed);

        let soft_policy = FlowPolicy {
            hard_excluded: vec![],
            soft_avoid: vec!["en0".into()],
            preferred_pin: None,
        };
        let (_s1, lease1, _) = srv
            .dial_resolved(
                &Destination {
                    host: "cdn.example.com".into(),
                    port: backend_addr.port(),
                },
                "bandwidth",
                FlowDirection::Download,
                true,
                false,
                &soft_policy,
                &[backend_addr],
            )
            .await
            .unwrap();
        assert_eq!(lease1.iface.name, "en1");

        // When only en0 is admitted, soft_avoid must fall back to en0 rather than failing.
        net.set_fixture_admitted("en1", false);
        let (_s2, lease2, _) = srv
            .dial_resolved(
                &Destination {
                    host: "cdn.example.com".into(),
                    port: backend_addr.port(),
                },
                "bandwidth",
                FlowDirection::Download,
                true,
                false,
                &soft_policy,
                &[backend_addr],
            )
            .await
            .unwrap();
        assert_eq!(lease2.iface.name, "en0");
    }

    #[test]
    fn socks5_udp_datagram_roundtrip_and_frag_rejection() {
        let v4: SocketAddr = "1.1.1.1:53".parse().unwrap();
        let enc = encode_socks5_udp_datagram(v4, b"hello").unwrap();
        let (dst, payload) = parse_socks5_udp_datagram(&enc).unwrap();
        assert_eq!(dst.host, "1.1.1.1");
        assert_eq!(dst.port, 53);
        assert_eq!(payload, b"hello");

        let v6: SocketAddr = "[2606:4700:4700::1111]:443".parse().unwrap();
        let enc6 = encode_socks5_udp_datagram(v6, b"quic").unwrap();
        let (dst6, payload6) = parse_socks5_udp_datagram(&enc6).unwrap();
        assert_eq!(dst6.host, "2606:4700:4700::1111");
        assert_eq!(dst6.port, 443);
        assert_eq!(payload6, b"quic");

        // Domain ATYP 3 roundtrip.
        let mut dom = vec![0, 0, 0, 3, 11];
        dom.extend_from_slice(b"example.com");
        dom.extend_from_slice(&443u16.to_be_bytes());
        dom.extend_from_slice(b"ping");
        let (dd, dp) = parse_socks5_udp_datagram(&dom).unwrap();
        assert_eq!(dd.host, "example.com");
        assert_eq!(dd.port, 443);
        assert_eq!(dp, b"ping");

        // Non-zero FRAG must be rejected.
        let mut frag = enc.clone();
        frag[2] = 1;
        assert!(parse_socks5_udp_datagram(&frag).is_none());

        // Zero port must be rejected.
        let mut zero_port = enc;
        zero_port[8] = 0;
        zero_port[9] = 0;
        assert!(parse_socks5_udp_datagram(&zero_port).is_none());
    }

    #[tokio::test]
    async fn socks5_udp_associate_relays_datagrams_and_tears_down_on_tcp_close() {
        let dir = tempfile::tempdir().unwrap();
        let mk = |name: &str| Interface {
            name: name.into(),
            hardware_port: name.into(),
            index: 1,
            ipv4: "127.0.0.1".into(),
            ipv6: vec![],
            gateway: String::new(),
            dns: vec![],
            network: String::new(),
            epoch: 0,
            cellular: false,
        };
        let mut cfg = crate::model::NetworkConfig::new(dir.path().to_path_buf());
        cfg.allow_loopback_tests = true;
        cfg.fixed_interfaces = Some(vec![mk("en0")]);
        let net = Network::new(cfg).unwrap();
        net.set_fixture_admitted("en0", true);
        let stats = Telemetry::new();

        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            let mut buf = [0u8; 256];
            let (n, peer) = echo.recv_from(&mut buf).await.unwrap();
            let mut reply = b"echo:".to_vec();
            reply.extend_from_slice(&buf[..n]);
            echo.send_to(&reply, peer).await.unwrap();
        });

        let srv = Arc::new(Server::new(ProxyConfig {
            bind: "127.0.0.1:0".parse().unwrap(),
            network: net.clone(),
            config_dir: dir.path().into(),
            stats: stats.clone(),
            call_shield: None,
            budgets: None,
        }));
        srv.legacy_loopback_wan_fixture
            .store(true, std::sync::atomic::Ordering::Relaxed);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = listener.local_addr().unwrap();
        let cancel = CancellationToken::new();
        let server_task = tokio::spawn(serve_listener(listener, srv, cancel.clone()));

        let mut tcp = TcpStream::connect(proxy_addr).await.unwrap();
        tcp.write_all(&[5, 1, 0]).await.unwrap();
        let mut method = [0u8; 2];
        tcp.read_exact(&mut method).await.unwrap();
        assert_eq!(method, [5, 0]);
        // UDP ASSOCIATE with 0.0.0.0:0
        tcp.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
            .await
            .unwrap();
        let mut resp = [0u8; 10];
        tcp.read_exact(&mut resp).await.unwrap();
        assert_eq!(resp[1], 0);
        let relay_ip = Ipv4Addr::new(resp[4], resp[5], resp[6], resp[7]);
        let relay_port = u16::from_be_bytes([resp[8], resp[9]]);
        let relay_addr = SocketAddr::new(IpAddr::V4(relay_ip), relay_port);
        assert!(relay_ip.is_loopback());

        let client_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let pkt = encode_socks5_udp_datagram(echo_addr, b"quic-test").unwrap();
        client_udp.send_to(&pkt, relay_addr).await.unwrap();
        let mut rbuf = [0u8; 512];
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), client_udp.recv_from(&mut rbuf))
            .await
            .unwrap()
            .unwrap();
        let (src, payload) = parse_socks5_udp_datagram(&rbuf[..n]).unwrap();
        assert_eq!(src.host, "127.0.0.1");
        assert_eq!(src.port, echo_addr.port());
        assert_eq!(payload, b"echo:quic-test");

        drop(tcp);
        tokio::time::sleep(Duration::from_millis(50)).await;
        cancel.cancel();
        let _ = server_task.await;
        let _ = echo_task.await;
    }

    #[tokio::test]
    async fn socks5_udp_associate_ignores_non_client_source_and_distributes_across_two_links() {
        let dir = tempfile::tempdir().unwrap();
        let mk = |name: &str| Interface {
            name: name.into(),
            hardware_port: name.into(),
            index: 1,
            ipv4: "127.0.0.1".into(),
            ipv6: vec![],
            gateway: String::new(),
            dns: vec![],
            network: String::new(),
            epoch: 0,
            cellular: false,
        };
        let mut cfg = crate::model::NetworkConfig::new(dir.path().to_path_buf());
        cfg.allow_loopback_tests = true;
        cfg.fixed_interfaces = Some(vec![mk("en0"), mk("en1")]);
        let net = Network::new(cfg).unwrap();
        net.set_fixture_admitted("en0", true);
        net.set_fixture_admitted("en1", true);
        let stats = Telemetry::new();

        let echo1 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo2 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let a1 = echo1.local_addr().unwrap();
        let a2 = echo2.local_addr().unwrap();
        let t1 = tokio::spawn(async move {
            let mut buf = [0u8; 256];
            for _ in 0..2 {
                let (n, peer) = echo1.recv_from(&mut buf).await.unwrap();
                echo1.send_to(&buf[..n], peer).await.unwrap();
            }
        });
        let t2 = tokio::spawn(async move {
            let mut buf = [0u8; 256];
            let (n, peer) = echo2.recv_from(&mut buf).await.unwrap();
            echo2.send_to(&buf[..n], peer).await.unwrap();
        });

        let srv = Arc::new(Server::new(ProxyConfig {
            bind: "127.0.0.1:0".parse().unwrap(),
            network: net.clone(),
            config_dir: dir.path().into(),
            stats: stats.clone(),
            call_shield: None,
            budgets: None,
        }));
        srv.legacy_loopback_wan_fixture
            .store(true, std::sync::atomic::Ordering::Relaxed);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = listener.local_addr().unwrap();
        let cancel = CancellationToken::new();
        let server_task = tokio::spawn(serve_listener(listener, srv, cancel.clone()));

        let mut tcp = TcpStream::connect(proxy_addr).await.unwrap();
        tcp.write_all(&[5, 1, 0]).await.unwrap();
        let mut method = [0u8; 2];
        tcp.read_exact(&mut method).await.unwrap();
        // Bind client socket first and declare exact port hint so spoofed port is dropped.
        let client_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client_addr = client_udp.local_addr().unwrap();
        let mut assoc = vec![5, 3, 0, 1, 127, 0, 0, 1];
        assoc.extend_from_slice(&client_addr.port().to_be_bytes());
        tcp.write_all(&assoc).await.unwrap();
        let mut resp = [0u8; 10];
        tcp.read_exact(&mut resp).await.unwrap();
        assert_eq!(resp[1], 0);
        let relay_addr = SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(resp[4], resp[5], resp[6], resp[7])),
            u16::from_be_bytes([resp[8], resp[9]]),
        );

        // Unauthorized UDP sender port must be ignored silently.
        let rogue_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let rogue_pkt = encode_socks5_udp_datagram(a1, b"rogue").unwrap();
        rogue_udp.send_to(&rogue_pkt, relay_addr).await.unwrap();
        let mut rbuf = [0u8; 512];
        assert!(
            tokio::time::timeout(Duration::from_millis(120), rogue_udp.recv_from(&mut rbuf))
                .await
                .is_err()
        );

        // Authorized client sends to echo1 twice (sticky session) and once to echo2 (second link).
        for (dst, msg) in [
            (a1, b"first".as_slice()),
            (a1, b"again".as_slice()),
            (a2, b"other".as_slice()),
        ] {
            let pkt = encode_socks5_udp_datagram(dst, msg).unwrap();
            client_udp.send_to(&pkt, relay_addr).await.unwrap();
            let (n, _) =
                tokio::time::timeout(Duration::from_secs(2), client_udp.recv_from(&mut rbuf))
                    .await
                    .unwrap()
                    .unwrap();
            let (_, payload) = parse_socks5_udp_datagram(&rbuf[..n]).unwrap();
            assert_eq!(payload, msg);
        }
        let snaps = net.snapshot();
        let used_links = snaps
            .iter()
            .filter(|l| l.up_bytes > 0 && l.down_bytes > 0)
            .count();
        assert_eq!(
            used_links, 2,
            "expected UDP flows distributed across both admitted links"
        );

        drop(tcp);
        cancel.cancel();
        let _ = server_task.await;
        let _ = t1.await;
        let _ = t2.await;
    }
}
