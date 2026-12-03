//! Small scoped DNS resolver. All wire lookups bind to their physical NIC;
//! neither a stale cache entry nor a result from a different NIC is reused.
use crate::{model::Interface, platform};
use futures_util::{StreamExt, stream::FuturesUnordered};
use socket2::{Domain, Protocol, Socket, Type};
use std::{
    collections::{HashMap, HashSet},
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6},
    os::fd::AsRawFd,
    sync::{Mutex, OnceLock},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UdpSocket,
};

#[derive(Debug)]
pub struct Sinkhole;
impl std::fmt::Display for Sinkhole {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("explicit DNS sinkhole")
    }
}
impl std::error::Error for Sinkhole {}
pub fn is_sinkhole(e: &io::Error) -> bool {
    e.get_ref().is_some_and(|e| e.is::<Sinkhole>())
}
fn invalid(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}
fn blocked() -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, Sinkhole)
}
type CacheKey = (String, u32, u64, String, Option<bool>);
struct Cached {
    until: Instant,
    ips: Vec<IpAddr>,
}
#[derive(Clone)]
struct InflightError {
    kind: io::ErrorKind,
    sinkhole: bool,
    message: String,
}
impl InflightError {
    fn from_io(err: &io::Error) -> Self {
        Self {
            kind: err.kind(),
            sinkhole: is_sinkhole(err),
            message: err.to_string(),
        }
    }
    fn into_io(self) -> io::Error {
        if self.sinkhole {
            blocked()
        } else {
            io::Error::new(self.kind, self.message)
        }
    }
}
type InflightResult = Result<(Vec<IpAddr>, u32), InflightError>;
type InflightSender = tokio::sync::watch::Sender<Option<InflightResult>>;
static CACHE: OnceLock<Mutex<HashMap<CacheKey, Cached>>> = OnceLock::new();
static INFLIGHT: OnceLock<Mutex<HashMap<CacheKey, InflightSender>>> = OnceLock::new();

struct InflightGuard<'a> {
    inflight: &'a Mutex<HashMap<CacheKey, InflightSender>>,
    key: CacheKey,
    tx: Option<InflightSender>,
}
impl Drop for InflightGuard<'_> {
    fn drop(&mut self) {
        let mut guard = self.inflight.lock().unwrap_or_else(|e| e.into_inner());
        guard.remove(&self.key);
        drop(self.tx.take());
    }
}

pub async fn resolve_on_interface(
    iface: &Interface,
    host: &str,
    port: u16,
    timeout: Duration,
) -> io::Result<Vec<SocketAddr>> {
    resolve(iface, host, port, timeout, None).await
}
/// An authenticated family proof must not lose AAAA merely because an A answer
/// happened to arrive first. Cache entries remain separate for each family.
pub async fn resolve_on_interface_family(
    iface: &Interface,
    host: &str,
    port: u16,
    timeout: Duration,
    ipv6: bool,
) -> io::Result<Vec<SocketAddr>> {
    resolve(iface, host, port, timeout, Some(ipv6)).await
}
async fn resolve(
    iface: &Interface,
    host: &str,
    port: u16,
    timeout: Duration,
    family: Option<bool>,
) -> io::Result<Vec<SocketAddr>> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return if family.is_none_or(|ipv6| ip.is_ipv6() == ipv6) {
            Ok(vec![SocketAddr::new(ip, port)])
        } else {
            Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "DNS literal has different address family",
            ))
        };
    }
    let host = match url::Host::parse(host.trim_end_matches('.'))
        .map_err(|_| invalid("invalid DNS host"))?
    {
        url::Host::Domain(h) => h,
        _ => return Err(invalid("invalid DNS host")),
    };
    let key: CacheKey = (
        iface.name.clone(),
        iface.index,
        iface.epoch,
        host.clone(),
        family,
    );
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let inflight = INFLIGHT.get_or_init(|| Mutex::new(HashMap::new()));
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(hit) = cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&key)
            .filter(|v| v.until > Instant::now())
        {
            return Ok(hit
                .ips
                .iter()
                .copied()
                .map(|ip| SocketAddr::new(ip, port))
                .collect());
        }
        enum Role {
            Leader(InflightSender),
            Follower(tokio::sync::watch::Receiver<Option<InflightResult>>),
        }
        let role = {
            let mut guard = inflight.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(tx) = guard.get(&key) {
                Role::Follower(tx.subscribe())
            } else {
                let (tx, _) = tokio::sync::watch::channel(None);
                guard.insert(key.clone(), tx.clone());
                Role::Leader(tx)
            }
        };
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "scoped DNS deadline",
            ));
        }
        match role {
            Role::Follower(mut rx) => {
                let waited = tokio::time::timeout(remaining, rx.wait_for(|v| v.is_some()))
                    .await
                    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "scoped DNS deadline"))?;
                match waited {
                    Ok(result) => {
                        let outcome = result.as_ref().expect("wait_for ensured Some").clone();
                        drop(result);
                        let (ips, _) = outcome.map_err(InflightError::into_io)?;
                        return Ok(ips
                            .into_iter()
                            .map(|ip| SocketAddr::new(ip, port))
                            .collect());
                    }
                    Err(_) => continue,
                }
            }
            Role::Leader(tx) => {
                let guard = InflightGuard {
                    inflight,
                    key: key.clone(),
                    tx: Some(tx),
                };
                let outcome =
                    tokio::time::timeout(remaining, resolve_uncached(iface, &host, family))
                        .await
                        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "scoped DNS deadline"))
                        .and_then(|res| res);
                let result = match outcome {
                    Ok((ips, ttl)) => {
                        if ttl > 0 {
                            let mut c = cache.lock().unwrap_or_else(|e| e.into_inner());
                            c.retain(|_, v| v.until > Instant::now());
                            if c.len() >= 512
                                && let Some(old) = c
                                    .iter()
                                    .min_by_key(|(_, v)| v.until)
                                    .map(|(k, _)| k.clone())
                            {
                                c.remove(&old);
                            }
                            c.insert(
                                key.clone(),
                                Cached {
                                    until: Instant::now() + Duration::from_secs(ttl.min(60) as u64),
                                    ips: ips.clone(),
                                },
                            );
                        }
                        if let Some(tx) = guard.tx.as_ref() {
                            let _ = tx.send(Some(Ok((ips.clone(), ttl))));
                        }
                        Ok(ips
                            .into_iter()
                            .map(|ip| SocketAddr::new(ip, port))
                            .collect())
                    }
                    Err(err) => {
                        if let Some(tx) = guard.tx.as_ref() {
                            let _ = tx.send(Some(Err(InflightError::from_io(&err))));
                        }
                        Err(err)
                    }
                };
                drop(guard);
                return result;
            }
        }
    }
}
fn resolver_addr(server: &str, index: u32) -> Option<SocketAddr> {
    if let Ok(addr) = server.parse::<SocketAddr>() {
        return Some(addr);
    }
    if let Ok(ip) = server.parse::<IpAddr>() {
        return Some(SocketAddr::new(ip, 53));
    }
    if let Some((ip, scope)) = server.rsplit_once('%')
        && let Ok(ip) = ip.parse::<Ipv6Addr>()
    {
        return Some(SocketAddr::V6(SocketAddrV6::new(
            ip,
            53,
            0,
            scope.parse().unwrap_or(index),
        )));
    }
    None
}
fn local_name(host: &str) -> bool {
    host == "localhost"
        || host.ends_with(".localhost")
        || host.ends_with(".local")
        || !host.contains('.')
}
fn has_global_ipv6(iface: &Interface) -> bool {
    iface.ipv6.iter().any(|raw| {
        raw.split('%')
            .next()
            .and_then(|s| s.parse::<Ipv6Addr>().ok())
            .is_some_and(|ip| {
                !ip.is_unspecified()
                    && !ip.is_loopback()
                    && !ip.is_multicast()
                    && !ip.is_unicast_link_local()
                    && !ip.is_unique_local()
            })
    })
}
fn fallback_public_resolvers(
    iface: &Interface,
    host: &str,
    local: &[SocketAddr],
) -> Vec<SocketAddr> {
    let mut public = Vec::new();
    if !local_name(host) {
        if !iface.ipv4.is_empty() {
            public.extend([
                "1.1.1.1:53".parse::<SocketAddr>().unwrap(),
                "8.8.8.8:53".parse::<SocketAddr>().unwrap(),
            ]);
        }
        if has_global_ipv6(iface) {
            public.extend([
                "[2606:4700:4700::1111]:53".parse::<SocketAddr>().unwrap(),
                "[2001:4860:4860::8888]:53".parse::<SocketAddr>().unwrap(),
            ]);
        }
        let local_set: HashSet<SocketAddr> = local.iter().copied().collect();
        public.retain(|addr| !local_set.contains(addr));
    }
    public
}
async fn resolve_uncached(
    iface: &Interface,
    host: &str,
    family: Option<bool>,
) -> io::Result<(Vec<IpAddr>, u32)> {
    let mut local: Vec<_> = iface
        .dns
        .iter()
        .filter_map(|s| resolver_addr(s, iface.index))
        .filter(|s| {
            if s.is_ipv4() {
                !iface.ipv4.is_empty()
            } else {
                !iface.ipv6.is_empty()
            }
        })
        .take(6)
        .collect();
    local.sort();
    local.dedup();
    let public = fallback_public_resolvers(iface, host, &local);
    resolve_servers(iface, host, family, local, public).await
}
async fn resolve_servers(
    iface: &Interface,
    host: &str,
    family: Option<bool>,
    local: Vec<SocketAddr>,
    public: Vec<SocketAddr>,
) -> io::Result<(Vec<IpAddr>, u32)> {
    resolve_servers_with_delay(
        iface,
        host,
        family,
        local,
        public,
        Duration::from_millis(450),
    )
    .await
}
async fn resolve_servers_with_delay(
    iface: &Interface,
    host: &str,
    family: Option<bool>,
    local: Vec<SocketAddr>,
    public: Vec<SocketAddr>,
    fallback_delay: Duration,
) -> io::Result<(Vec<IpAddr>, u32)> {
    if local.is_empty() {
        return query_servers(iface, host, public, family).await;
    }
    if public.is_empty() {
        return query_servers(iface, host, local, family).await;
    }
    // Keep the head start while a scoped resolver is pending. Once all scoped
    // queries have definitively failed (without a sinkhole), there is no
    // useful result left to wait for and the existing fallback can start now.
    let scoped = query_servers(iface, host, local, family);
    let start_fallback = tokio::sync::Notify::new();
    let fallback = async {
        tokio::select! {
            _ = tokio::time::sleep(fallback_delay) => {},
            _ = start_fallback.notified() => {},
        }
        query_servers(iface, host, public, family).await
    };
    tokio::pin!(scoped, fallback);
    let mut scoped_done = false;
    let mut fallback_done = false;
    loop {
        let result = tokio::select! {
            result=&mut scoped,if !scoped_done=>{scoped_done=true;result},
            result=&mut fallback,if !fallback_done=>{fallback_done=true;result},
        };
        match result {
            Ok(found) => return Ok(found),
            Err(e) if is_sinkhole(&e) || scoped_done && fallback_done => return Err(e),
            Err(_) if scoped_done => start_fallback.notify_one(),
            Err(_) => {}
        }
    }
}

async fn query_servers(
    iface: &Interface,
    host: &str,
    servers: Vec<SocketAddr>,
    family: Option<bool>,
) -> io::Result<(Vec<IpAddr>, u32)> {
    let mut pending = FuturesUnordered::new();
    for server in servers {
        for qtype in [1, 28]
            .into_iter()
            .filter(|qtype| family.is_none_or(|v6| (*qtype == 28) == v6))
        {
            pending.push(async move { query(iface, server, host, qtype).await });
        }
    }
    let mut last = io::Error::new(io::ErrorKind::NotFound, "DNS returned no address");
    let mut ips = Vec::new();
    let mut ttl = u32::MAX;
    while let Some(result) = pending.next().await {
        match result {
            Ok((found, life)) => {
                ips.extend(found);
                ttl = ttl.min(life);
                if !ips.is_empty() {
                    break;
                }
            }
            Err(e) if is_sinkhole(&e) => return Err(e),
            Err(e) => last = e,
        }
    }
    if ips.is_empty() {
        return Err(last);
    }
    // Give the other address family a short head start without making an
    // unusable AAAA server delay every otherwise healthy IPv4 connection.
    let want_v4 = family != Some(true);
    let want_v6 = family != Some(false);
    let collect = async {
        while let Some(result) = pending.next().await {
            match result {
                Ok((found, life)) => {
                    ips.extend(found);
                    ttl = ttl.min(life);
                    let has_v4 = ips.iter().any(IpAddr::is_ipv4);
                    let has_v6 = ips.iter().any(IpAddr::is_ipv6);
                    if (!want_v4 || has_v4) && (!want_v6 || has_v6) {
                        break;
                    }
                }
                // The collection window still observes DNS answers. A
                // positive family must not hide an explicit blocking answer
                // that the other family or resolver delivered during it.
                Err(error) if is_sinkhole(&error) => return Err(error),
                Err(_) => {}
            }
        }
        Ok(())
    };
    if let Ok(result) = tokio::time::timeout(Duration::from_millis(40), collect).await {
        result?;
    }
    ips.sort();
    ips.dedup();
    Ok((ips, ttl))
}
fn make_query(host: &str, qtype: u16, id: u16) -> io::Result<Vec<u8>> {
    if host.is_empty() || host.len() > 253 {
        return Err(invalid("invalid DNS name length"));
    }
    let mut packet = vec![0u8; 12];
    packet[0..2].copy_from_slice(&id.to_be_bytes());
    packet[2] = 1;
    packet[5] = 1;
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 || !label.is_ascii() {
            return Err(invalid("invalid DNS label"));
        }
        packet.push(label.len() as u8);
        packet.extend_from_slice(label.as_bytes());
    }
    packet.push(0);
    packet.extend_from_slice(&qtype.to_be_bytes());
    packet.extend_from_slice(&1u16.to_be_bytes());
    Ok(packet)
}
async fn query(
    iface: &Interface,
    server: SocketAddr,
    host: &str,
    qtype: u16,
) -> io::Result<(Vec<IpAddr>, u32)> {
    let id = u16::from_ne_bytes(uuid::Uuid::new_v4().as_bytes()[..2].try_into().unwrap());
    let packet = make_query(host, qtype, id)?;
    let exchange = async {
        let raw = Socket::new(
            if server.is_ipv6() {
                Domain::IPV6
            } else {
                Domain::IPV4
            },
            Type::DGRAM,
            Some(Protocol::UDP),
        )?;
        platform::bind_socket(raw.as_raw_fd(), iface.index, server.is_ipv6())?;
        raw.set_nonblocking(true)?;
        raw.bind(
            &if server.is_ipv6() {
                SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
            } else {
                SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
            }
            .into(),
        )?;
        let udp = UdpSocket::from_std(raw.into())?;
        udp.connect(server).await?;
        udp.send(&packet).await?;
        let mut response = vec![0u8; 4096];
        let n =
            match tokio::time::timeout(Duration::from_millis(250), udp.recv(&mut response)).await {
                Ok(res) => res?,
                Err(_) => {
                    let _ = udp.send(&packet).await;
                    udp.recv(&mut response).await?
                }
            };
        response.truncate(n);
        if n < 12 || response[0..2] != id.to_be_bytes() {
            return Err(invalid("DNS response ID mismatch"));
        }
        // TC requires a bound TCP retry against the same resolver.
        if response[2] & 2 != 0 {
            let mut tcp =
                platform::connect_bound(iface, server, Duration::from_millis(650)).await?;
            tcp.write_all(&(packet.len() as u16).to_be_bytes()).await?;
            tcp.write_all(&packet).await?;
            let n = tcp.read_u16().await? as usize;
            if n < 12 {
                return Err(invalid("short DNS TCP frame"));
            }
            response.resize(n, 0);
            tcp.read_exact(&mut response).await?;
        }
        parse_response(&response, id, host, qtype)
    };
    tokio::time::timeout(Duration::from_millis(1800), exchange)
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "DNS query timeout"))?
}
fn u16_at(p: &[u8], at: usize) -> io::Result<u16> {
    p.get(at..at + 2)
        .map(|v| u16::from_be_bytes([v[0], v[1]]))
        .ok_or_else(|| invalid("truncated DNS field"))
}
fn read_name(p: &[u8], cursor: &mut usize) -> io::Result<String> {
    let mut at = *cursor;
    let mut jumped = false;
    let mut seen = HashSet::new();
    let mut labels = Vec::new();
    let mut length = 0;
    loop {
        if !seen.insert(at) || seen.len() > 128 {
            return Err(invalid("DNS compression loop"));
        }
        let n = *p.get(at).ok_or_else(|| invalid("truncated DNS name"))?;
        at += 1;
        if n & 0xc0 == 0xc0 {
            let low = *p.get(at).ok_or_else(|| invalid("truncated DNS pointer"))?;
            if !jumped {
                *cursor = at + 1;
                jumped = true;
            }
            at = (((n & 0x3f) as usize) << 8) | low as usize;
            continue;
        }
        if n & 0xc0 != 0 {
            return Err(invalid("invalid DNS label tag"));
        }
        if n == 0 {
            if !jumped {
                *cursor = at;
            }
            break;
        }
        let label = p
            .get(at..at + n as usize)
            .ok_or_else(|| invalid("truncated DNS label"))?;
        if !label.is_ascii() {
            return Err(invalid("non-ASCII DNS label"));
        }
        length += label.len() + 1;
        if length > 254 {
            return Err(invalid("oversized DNS name"));
        }
        labels.push(String::from_utf8_lossy(label).to_lowercase());
        at += n as usize;
    }
    Ok(labels.join("."))
}
fn parse_response(p: &[u8], id: u16, host: &str, qtype: u16) -> io::Result<(Vec<IpAddr>, u32)> {
    if p.len() < 12
        || u16_at(p, 0)? != id
        || p[2] & 0xf8 != 0x80
        || p[2] & 2 != 0
        || u16_at(p, 4)? != 1
    {
        return Err(invalid("invalid DNS response header"));
    }
    if p[3] & 15 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "DNS resolver rejected question",
        ));
    }
    let mut at = 12;
    let question = read_name(p, &mut at)?;
    if question != host.to_lowercase() || u16_at(p, at)? != qtype || u16_at(p, at + 2)? != 1 {
        return Err(invalid("DNS response question mismatch"));
    }
    at += 4;
    let mut records = Vec::new();
    for _ in 0..u16_at(p, 6)?.min(256) {
        let owner = read_name(p, &mut at)?;
        let kind = u16_at(p, at)?;
        let class = u16_at(p, at + 2)?;
        let ttl_bytes = p
            .get(at + 4..at + 8)
            .ok_or_else(|| invalid("truncated DNS TTL"))?;
        let ttl = u32::from_be_bytes(ttl_bytes.try_into().unwrap());
        let len = u16_at(p, at + 8)? as usize;
        at += 10;
        let data = p
            .get(at..at + len)
            .ok_or_else(|| invalid("truncated DNS rdata"))?;
        let value = if class == 1 && kind == 5 {
            let mut start = at;
            {
                let alias = read_name(p, &mut start)?;
                if start != at + len {
                    return Err(invalid("DNS CNAME length mismatch"));
                }
                Some((None, Some(alias)))
            }
        } else if class == 1 && kind == 1 && len == 4 {
            Some((
                Some(IpAddr::V4(Ipv4Addr::new(
                    data[0], data[1], data[2], data[3],
                ))),
                None,
            ))
        } else if class == 1 && kind == 28 && len == 16 {
            Some((
                Some(IpAddr::V6(Ipv6Addr::from(
                    <[u8; 16]>::try_from(data).unwrap(),
                ))),
                None,
            ))
        } else {
            None
        };
        if let Some((ip, alias)) = value {
            records.push((owner, ip, alias, ttl));
        }
        at += len;
    }
    let mut allowed = HashSet::from([host.to_lowercase()]);
    for _ in 0..16 {
        let before = allowed.len();
        for (owner, _, alias, _) in &records {
            if allowed.contains(owner)
                && let Some(alias) = alias
            {
                allowed.insert(alias.clone());
            }
        }
        if before == allowed.len() {
            break;
        }
    }
    let alias_ttl = records
        .iter()
        .filter(|(owner, _, alias, _)| allowed.contains(owner) && alias.is_some())
        .map(|(_, _, _, life)| *life)
        .min()
        .unwrap_or(u32::MAX);
    let mut ips = Vec::new();
    let mut ttl = alias_ttl;
    let mut sinkhole = false;
    for (owner, ip, _, life) in records {
        if !allowed.contains(&owner) {
            continue;
        }
        if let Some(ip) = ip
            && ((qtype == 1 && ip.is_ipv4()) || (qtype == 28 && ip.is_ipv6()))
        {
            if ip.to_canonical().is_unspecified() {
                sinkhole = true;
            } else {
                ips.push(ip);
                ttl = ttl.min(life);
            }
        }
    }
    // Private and loopback answers are legitimate LAN/application destinations.
    // Only an explicit all-zero DNS answer is treated as deliberate blocking.
    if ips.is_empty() && sinkhole {
        return Err(blocked());
    }
    Ok((ips, ttl))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn answer(host: &str, qtype: u16, ip: &[u8]) -> Vec<u8> {
        let mut p = make_query(host, qtype, 42).unwrap();
        p[2] = 0x81;
        p[3] = 0x80;
        p[7] = 1;
        p.extend_from_slice(&[0xc0, 12]);
        p.extend_from_slice(&qtype.to_be_bytes());
        p.extend_from_slice(&[0, 1, 0, 0, 0, 30]);
        p.extend_from_slice(&(ip.len() as u16).to_be_bytes());
        p.extend_from_slice(ip);
        p
    }
    #[test]
    fn validates_answers_and_preserves_lan() {
        let p = answer("lan.test", 1, &[127, 0, 0, 1]);
        assert_eq!(
            parse_response(&p, 42, "lan.test", 1).unwrap().0,
            ["127.0.0.1".parse::<IpAddr>().unwrap()]
        );
        assert!(parse_response(&p, 43, "lan.test", 1).is_err());
        assert!(parse_response(&p, 42, "other.test", 1).is_err());
        assert!(is_sinkhole(
            &parse_response(&answer("ad.test", 1, &[0, 0, 0, 0]), 42, "ad.test", 1).unwrap_err()
        ));
    }
    #[test]
    fn mapped_unspecified_ipv4_dns_answer_remains_a_sinkhole() {
        let mapped_zero = Ipv4Addr::UNSPECIFIED.to_ipv6_mapped().octets();
        let error = parse_response(
            &answer("blocked.test", 28, &mapped_zero),
            42,
            "blocked.test",
            28,
        )
        .unwrap_err();
        assert!(is_sinkhole(&error));
    }
    #[test]
    fn compression_loops_and_truncation_rejected() {
        let mut at = 0;
        assert!(read_name(&[0xc0, 0], &mut at).is_err());
        let mut p = answer("x.test", 28, &[1; 16]);
        p.pop();
        assert!(parse_response(&p, 42, "x.test", 28).is_err());
    }
    fn fixture_interface() -> Interface {
        let name = if cfg!(target_os = "macos") {
            "lo0"
        } else {
            "lo"
        };
        let c = std::ffi::CString::new(name).unwrap();
        let index = unsafe { libc::if_nametoindex(c.as_ptr()) };
        assert_ne!(index, 0);
        Interface {
            name: name.into(),
            hardware_port: "fixture".into(),
            index,
            ipv4: "127.0.0.1".into(),
            ipv6: vec!["::1".into()],
            gateway: String::new(),
            dns: vec![],
            network: "smartlb-controlled-loopback".into(),
            epoch: 1,
            cellular: false,
        }
    }
    #[test]
    fn cname_ttl_is_respected_and_rdata_length_is_validated() {
        let mut p = make_query("alias.local", 1, 42).unwrap();
        p[2] = 0x81;
        p[3] = 0x80;
        p[7] = 2;
        p.extend_from_slice(&[0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 2, 0, 8]);
        p.extend_from_slice(&[5, b't', b'a', b'r', b'g', b't', 0xc0, 18]);
        // alias.local starts at12; local label starts at18.
        p.extend_from_slice(&[
            5, b't', b'a', b'r', b'g', b't', 0xc0, 18, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 127, 0, 0, 1,
        ]);
        let result = parse_response(&p, 42, "alias.local", 1).unwrap();
        assert_eq!(result.1, 2);
        assert_eq!(result.0.len(), 1);
        let rdlength = make_query("alias.local", 1, 42).unwrap().len() + 10;
        p[rdlength] = 0;
        p[rdlength + 1] = 7;
        assert!(parse_response(&p, 42, "alias.local", 1).is_err());
    }
    #[tokio::test]
    async fn truncated_udp_retries_over_same_bound_tcp_resolver() {
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = udp.local_addr().unwrap();
        let tcp = tokio::net::TcpListener::bind(addr).await.unwrap();
        let fixture = tokio::spawn(async move {
            let mut request = [0u8; 512];
            let (n, peer) = udp.recv_from(&mut request).await.unwrap();
            let mut truncated = request[..n].to_vec();
            truncated[2] = 0x83;
            truncated[3] = 0x80;
            udp.send_to(&truncated, peer).await.unwrap();
            let (mut stream, _) = tcp.accept().await.unwrap();
            let n = stream.read_u16().await.unwrap() as usize;
            let mut query = vec![0; n];
            stream.read_exact(&mut query).await.unwrap();
            assert_eq!(query, request[..n]);
            let mut response = answer("fixture.local", 1, &[127, 0, 0, 7]);
            response[..2].copy_from_slice(&query[..2]);
            stream.write_u16(response.len() as u16).await.unwrap();
            stream.write_all(&response).await.unwrap();
        });
        let result = query(&fixture_interface(), addr, "fixture.local", 1)
            .await
            .unwrap();
        assert_eq!(result.0, ["127.0.0.7".parse::<IpAddr>().unwrap()]);
        fixture.await.unwrap();
    }
    #[tokio::test]
    async fn late_aaaa_family_proof_and_epoch_cache_are_independent() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = udp.local_addr().unwrap();
        let count = std::sync::Arc::new(AtomicUsize::new(0));
        let requests = count.clone();
        let fixture = tokio::spawn(async move {
            loop {
                let mut request = [0u8; 512];
                let (n, peer) = udp.recv_from(&mut request).await.unwrap();
                requests.fetch_add(1, Ordering::SeqCst);
                let qtype = u16_at(&request, n - 4).unwrap();
                if qtype == 28 {
                    tokio::time::sleep(Duration::from_millis(120)).await;
                }
                let ip = if qtype == 1 {
                    vec![127, 0, 0, 8]
                } else {
                    Ipv6Addr::LOCALHOST.octets().to_vec()
                };
                let mut response = answer("cache-fixture.local", qtype, &ip);
                response[..2].copy_from_slice(&request[..2]);
                udp.send_to(&response, peer).await.unwrap();
            }
        });
        let mut iface = fixture_interface();
        iface.dns = vec![addr.to_string()];
        let v4 = resolve_on_interface_family(
            &iface,
            "cache-fixture.local",
            443,
            Duration::from_secs(1),
            false,
        )
        .await
        .unwrap();
        assert!(v4.iter().all(SocketAddr::is_ipv4));
        let v6 = resolve_on_interface_family(
            &iface,
            "cache-fixture.local",
            443,
            Duration::from_secs(1),
            true,
        )
        .await
        .unwrap();
        assert_eq!(v6, ["[::1]:443".parse::<SocketAddr>().unwrap()]);
        assert_eq!(count.load(Ordering::SeqCst), 2);
        resolve_on_interface_family(
            &iface,
            "cache-fixture.local",
            443,
            Duration::from_secs(1),
            false,
        )
        .await
        .unwrap();
        assert_eq!(count.load(Ordering::SeqCst), 2);
        iface.epoch += 1;
        resolve_on_interface_family(
            &iface,
            "cache-fixture.local",
            443,
            Duration::from_secs(1),
            false,
        )
        .await
        .unwrap();
        assert_eq!(count.load(Ordering::SeqCst), 3);
        fixture.abort();
    }
    #[tokio::test]
    async fn late_family_sinkhole_overrides_a_positive_answer_but_other_errors_do_not() {
        for (positive_type, sinkhole) in [(1, true), (28, true), (1, false), (28, false)] {
            let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let addr = udp.local_addr().unwrap();
            let fixture = tokio::spawn(async move {
                let mut requests = Vec::new();
                for _ in 0..2 {
                    let mut request = [0u8; 512];
                    let (n, peer) = udp.recv_from(&mut request).await.unwrap();
                    requests.push((request[..n].to_vec(), peer));
                }
                requests.sort_by_key(|(request, _)| {
                    u16_at(request, request.len() - 4).unwrap() != positive_type
                });
                for (index, (request, peer)) in requests.into_iter().enumerate() {
                    let qtype = u16_at(&request, request.len() - 4).unwrap();
                    let mut response = if index == 0 || sinkhole {
                        let ip = match (qtype, index == 0) {
                            (1, true) => vec![127, 0, 0, 8],
                            (1, false) => vec![0; 4],
                            (28, true) => Ipv6Addr::LOCALHOST.octets().to_vec(),
                            (28, false) => vec![0; 16],
                            _ => unreachable!(),
                        };
                        answer("late-family.local", qtype, &ip)
                    } else {
                        let mut response = request.clone();
                        response[2] = 0x81;
                        response[3] = 0x83;
                        response
                    };
                    response[..2].copy_from_slice(&request[..2]);
                    if index == 1 {
                        // Let the positive response enter the ordinary 40 ms
                        // family-collection window before sending the veto.
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                    udp.send_to(&response, peer).await.unwrap();
                }
            });
            let result =
                query_servers(&fixture_interface(), "late-family.local", vec![addr], None).await;
            tokio::time::timeout(Duration::from_secs(2), fixture)
                .await
                .unwrap()
                .unwrap();
            if sinkhole {
                assert!(is_sinkhole(&result.unwrap_err()));
            } else {
                let expected = if positive_type == 1 {
                    IpAddr::V4(Ipv4Addr::new(127, 0, 0, 8))
                } else {
                    IpAddr::V6(Ipv6Addr::LOCALHOST)
                };
                assert_eq!(result.unwrap().0, [expected]);
            }
        }
    }
    #[tokio::test]
    async fn ipv6_udp_and_response_id_are_validated() {
        let udp = UdpSocket::bind("[::1]:0").await.unwrap();
        let addr = udp.local_addr().unwrap();
        let fixture = tokio::spawn(async move {
            let mut request = [0u8; 512];
            let (_, peer) = udp.recv_from(&mut request).await.unwrap();
            let mut response = answer("v6-fixture.local", 28, &Ipv6Addr::LOCALHOST.octets());
            response[..2].copy_from_slice(&request[..2]);
            udp.send_to(&response, peer).await.unwrap();
        });
        assert_eq!(
            query(&fixture_interface(), addr, "v6-fixture.local", 28)
                .await
                .unwrap()
                .0,
            [IpAddr::V6(Ipv6Addr::LOCALHOST)]
        );
        fixture.await.unwrap();
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = udp.local_addr().unwrap();
        let fixture = tokio::spawn(async move {
            let mut request = [0u8; 512];
            let (_, peer) = udp.recv_from(&mut request).await.unwrap();
            let mut response = answer("wrong-id.local", 1, &[127, 0, 0, 1]);
            let wrong = u16_at(&request, 0).unwrap().wrapping_add(1);
            response[..2].copy_from_slice(&wrong.to_be_bytes());
            udp.send_to(&response, peer).await.unwrap();
        });
        assert_eq!(
            query(&fixture_interface(), addr, "wrong-id.local", 1)
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
        fixture.await.unwrap();
    }
    #[tokio::test]
    async fn rejected_scoped_dns_can_use_a_working_fallback() {
        let iface = fixture_interface();
        let mut elapsed = Vec::new();
        for attempt in 0..6 {
            let local = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let public = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let local_addr = local.local_addr().unwrap();
            let public_addr = public.local_addr().unwrap();
            let local_task = tokio::spawn(async move {
                let mut request = [0u8; 512];
                let (n, peer) = local.recv_from(&mut request).await.unwrap();
                request[2] = 0x81;
                request[3] = 0x83; // NXDOMAIN: a definitive non-sinkhole error.
                local.send_to(&request[..n], peer).await.unwrap();
            });
            let fallback_task = tokio::spawn(async move {
                let mut request = [0u8; 512];
                let (_, peer) = public.recv_from(&mut request).await.unwrap();
                let mut response = answer("fallback-fixture.test", 1, &[127, 0, 0, 9]);
                response[..2].copy_from_slice(&request[..2]);
                public.send_to(&response, peer).await.unwrap();
            });
            let start = Instant::now();
            let result = if attempt == 5 {
                tokio::time::timeout(
                    Duration::from_secs(1),
                    resolve_servers_with_delay(
                        &iface,
                        "fallback-fixture.test",
                        Some(false),
                        vec![local_addr],
                        vec![public_addr],
                        Duration::from_secs(5),
                    ),
                )
                .await
                .expect("a definitive failure must not wait for the test head start")
            } else {
                resolve_servers(
                    &iface,
                    "fallback-fixture.test",
                    Some(false),
                    vec![local_addr],
                    vec![public_addr],
                )
                .await
            }
            .unwrap();
            if attempt < 5 {
                elapsed.push(start.elapsed().as_millis());
            }
            assert_eq!(result.0, ["127.0.0.9".parse::<IpAddr>().unwrap()]);
            local_task.await.unwrap();
            fallback_task.await.unwrap();
        }
        println!("controlled_scoped_dns_fallback_ms={elapsed:?}");
    }
    #[tokio::test]
    async fn explicit_scoped_sinkhole_does_not_start_public_fallback() {
        let rejected = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let local = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let public = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let rejected_addr = rejected.local_addr().unwrap();
        let local_addr = local.local_addr().unwrap();
        let public_addr = public.local_addr().unwrap();
        let rejected_task = tokio::spawn(async move {
            let mut request = [0u8; 512];
            let (n, peer) = rejected.recv_from(&mut request).await.unwrap();
            request[2] = 0x81;
            request[3] = 0x83;
            rejected.send_to(&request[..n], peer).await.unwrap();
        });
        let local_task = tokio::spawn(async move {
            let mut request = [0u8; 512];
            let (_, peer) = local.recv_from(&mut request).await.unwrap();
            // A fast negative from one resolver must not bypass another
            // scoped resolver that is still preparing a sinkhole answer.
            tokio::time::sleep(Duration::from_millis(100)).await;
            let mut response = answer("sinkhole-fixture.test", 1, &[0, 0, 0, 0]);
            response[..2].copy_from_slice(&request[..2]);
            local.send_to(&response, peer).await.unwrap();
        });
        let error = resolve_servers_with_delay(
            &fixture_interface(),
            "sinkhole-fixture.test",
            Some(false),
            vec![rejected_addr, local_addr],
            vec![public_addr],
            Duration::from_secs(5),
        )
        .await
        .unwrap_err();
        assert!(is_sinkhole(&error));
        let mut request = [0u8; 512];
        assert!(
            tokio::time::timeout(Duration::from_millis(100), public.recv_from(&mut request))
                .await
                .is_err(),
            "a scoped sinkhole must not trigger fallback"
        );
        rejected_task.await.unwrap();
        local_task.await.unwrap();
    }
    #[tokio::test]
    async fn slow_scoped_resolver_survives_public_fallback_and_fallback_is_staggered() {
        async fn responder(socket: UdpSocket, delay: Duration, ip: [u8; 4]) {
            let mut request = [0u8; 512];
            let (_, peer) = socket.recv_from(&mut request).await.unwrap();
            tokio::time::sleep(delay).await;
            let mut response = answer("slow-fixture.test", 1, &ip);
            response[..2].copy_from_slice(&request[..2]);
            socket.send_to(&response, peer).await.unwrap();
        }
        let iface = fixture_interface();
        for scoped_wins in [true, false] {
            let local = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let public = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let local_addr = local.local_addr().unwrap();
            let public_addr = public.local_addr().unwrap();
            let (response, blackhole) = if scoped_wins {
                (local, public)
            } else {
                (public, local)
            };
            let server = tokio::spawn(responder(
                response,
                if scoped_wins {
                    Duration::from_millis(950)
                } else {
                    Duration::ZERO
                },
                [127, 0, 0, 9],
            ));
            // An open UDP socket with no response models a blocked resolver;
            // keeping it alive avoids ICMP errors and any real WAN traffic.
            let _blackhole = blackhole;
            let start = Instant::now();
            let result = tokio::time::timeout(
                Duration::from_secs(5),
                resolve_servers(
                    &iface,
                    "slow-fixture.test",
                    Some(false),
                    vec![local_addr],
                    vec![public_addr],
                ),
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(result.0, ["127.0.0.9".parse::<IpAddr>().unwrap()]);
            if scoped_wins {
                assert!(start.elapsed() >= Duration::from_millis(950));
                assert!(start.elapsed() < Duration::from_millis(1600));
            } else {
                assert!(start.elapsed() >= Duration::from_millis(450));
                assert!(start.elapsed() < Duration::from_secs(1));
            }
            server.await.unwrap();
        }
    }
    #[tokio::test]
    async fn cache_shares_ports_coalesces_singleflight_and_filters_non_global_v6_dns() {
        let mut iface = fixture_interface();
        iface.ipv6 = vec!["fe80::1%en0".into(), "fd00::1".into()];
        let local = vec!["1.1.1.1:53".parse().unwrap()];
        let public = fallback_public_resolvers(&iface, "example.com", &local);
        assert_eq!(public, vec!["8.8.8.8:53".parse::<SocketAddr>().unwrap()]);

        iface.ipv6.push("2001:db8::2".into());
        let public_global = fallback_public_resolvers(&iface, "example.com", &local);
        assert!(public_global.iter().any(SocketAddr::is_ipv6));

        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dns_addr = udp.local_addr().unwrap();
        let queries = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = queries.clone();
        let responder = tokio::spawn(async move {
            loop {
                let mut req = [0u8; 512];
                let (n, peer) = udp.recv_from(&mut req).await.unwrap();
                count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(50)).await;
                if n >= 16 && req[n - 4..n - 2] == [0, 1] {
                    let mut resp = answer("singleflight.local", 1, &[127, 0, 0, 42]);
                    resp[..2].copy_from_slice(&req[..2]);
                    udp.send_to(&resp, peer).await.unwrap();
                }
            }
        });
        let mut scoped_iface = fixture_interface();
        scoped_iface.ipv6.clear();
        scoped_iface.dns = vec![dns_addr.to_string()];
        let (a, b) = tokio::join!(
            resolve_on_interface_family(
                &scoped_iface,
                "singleflight.local",
                443,
                Duration::from_secs(2),
                false
            ),
            resolve_on_interface_family(
                &scoped_iface,
                "singleflight.local",
                80,
                Duration::from_secs(2),
                false
            ),
        );
        assert_eq!(
            a.unwrap(),
            vec!["127.0.0.42:443".parse::<SocketAddr>().unwrap()]
        );
        assert_eq!(
            b.unwrap(),
            vec!["127.0.0.42:80".parse::<SocketAddr>().unwrap()]
        );
        assert_eq!(queries.load(std::sync::atomic::Ordering::SeqCst), 1);

        let c = resolve_on_interface_family(
            &scoped_iface,
            "singleflight.local",
            8443,
            Duration::from_secs(1),
            false,
        )
        .await
        .unwrap();
        assert_eq!(c, vec!["127.0.0.42:8443".parse::<SocketAddr>().unwrap()]);
        assert_eq!(queries.load(std::sync::atomic::Ordering::SeqCst), 1);
        responder.abort();
        let _ = responder.await;
    }
}
