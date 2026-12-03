//! Authenticated, short-lived, Wi-Fi-only portal SOCKS5 transport. DHCP
//! resolvers and every outbound socket stay bound to the selected NIC.
use super::util;
use serde::Serialize;
use std::{
    future::Future,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    os::fd::AsRawFd,
    pin::Pin,
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpSocket, TcpStream, UdpSocket},
    sync::Semaphore,
    task::JoinSet,
    time::timeout,
};
use tokio_util::sync::CancellationToken;

#[derive(Clone, Debug, Serialize)]
pub struct Endpoint {
    pub address: String,
    pub username: String,
    pub password: String,
}
pub type Dial = Arc<
    dyn Fn(String, u16) -> Pin<Box<dyn Future<Output = io::Result<TcpStream>> + Send>>
        + Send
        + Sync,
>;
pub struct Server {
    pub endpoint: Endpoint,
    pub dial: Dial,
    pub idle_timeout: Duration,
}
impl Server {
    pub fn new(dial: Dial) -> io::Result<Self> {
        let mut random = [0u8; 48];
        util::random_bytes(&mut random)?;
        let hex = |b: &[u8]| b.iter().map(|v| format!("{v:02x}")).collect::<String>();
        Ok(Self {
            endpoint: Endpoint {
                address: String::new(),
                username: hex(&random[..16]),
                password: hex(&random[16..]),
            },
            dial,
            idle_timeout: Duration::from_secs(60),
        })
    }
    pub async fn serve(
        self: Arc<Self>,
        listener: TcpListener,
        stop: CancellationToken,
    ) -> io::Result<()> {
        let cancellation = stop.child_token();
        let slots = Arc::new(Semaphore::new(64));
        let mut tasks = JoinSet::new();
        let result = loop {
            tokio::select! {
                _=cancellation.cancelled()=>break Ok(()),
                task=tasks.join_next(),if !tasks.is_empty()=>{let _=task;},
                accepted=listener.accept()=>{let(conn,_)=match accepted{Ok(v)=>v,Err(e)=>break Err(e)};let Ok(permit)=slots.clone().try_acquire_owned()else{continue;};let server=self.clone();let child=cancellation.clone();tasks.spawn(async move{let _permit=permit;tokio::select!{_=child.cancelled()=>{},_=server.handle(conn)=>{}}});}
            }
        };
        cancellation.cancel();
        drop(listener);
        while tasks.join_next().await.is_some() {}
        result
    }
    async fn authenticate<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        conn: &mut S,
    ) -> io::Result<()> {
        let version = conn.read_u8().await?;
        let n = conn.read_u8().await?;
        if version != 5 || n == 0 {
            return Err(io::Error::other("invalid greeting"));
        }
        let mut methods = vec![0; n as usize];
        conn.read_exact(&mut methods).await?;
        if !methods.contains(&2) {
            conn.write_all(&[5, 255]).await?;
            return Err(io::Error::other("authentication required"));
        }
        conn.write_all(&[5, 2]).await?;
        if conn.read_u8().await? != 1 {
            return Err(io::Error::other("invalid authentication"));
        }
        let n = conn.read_u8().await?;
        if n == 0 {
            return Err(io::Error::other("invalid authentication"));
        }
        let mut user = vec![0; n as usize];
        conn.read_exact(&mut user).await?;
        let n = conn.read_u8().await?;
        let mut password = vec![0; n as usize];
        conn.read_exact(&mut password).await?;
        let valid = constant_equal(&user, self.endpoint.username.as_bytes())
            & constant_equal(&password, self.endpoint.password.as_bytes());
        conn.write_all(&[1, if valid { 0 } else { 1 }]).await?;
        if valid {
            Ok(())
        } else {
            Err(io::Error::other("authentication failed"))
        }
    }
    async fn handle(&self, mut conn: TcpStream) {
        configure_tcp_keepalive(&conn);
        let handshake = timeout(Duration::from_secs(5), async {
            self.authenticate(&mut conn).await?;
            match read_request(&mut conn).await {
                Ok(request) => Ok(request),
                Err(e) => {
                    reply(&mut conn, 2).await;
                    Err(e)
                }
            }
        })
        .await;
        let Ok(Ok((host, port))) = handshake else {
            return;
        };
        let dial = timeout(Duration::from_secs(5), (self.dial)(host, port)).await;
        let Ok(Ok(mut upstream)) = dial else {
            reply(&mut conn, 4).await;
            return;
        };
        configure_tcp_keepalive(&upstream);
        reply(&mut conn, 0).await;
        let (mut cr, mut cw) = conn.split();
        let (mut ur, mut uw) = upstream.split();
        let drain = self.idle_timeout.min(Duration::from_secs(15));
        let upload = copy_idle(&mut cr, &mut uw, self.idle_timeout);
        let download = copy_idle(&mut ur, &mut cw, self.idle_timeout);
        tokio::pin!(upload);
        tokio::pin!(download);
        let first_upload = tokio::select! {
            res = &mut upload => {
                if res.is_err() {
                    return;
                }
                true
            }
            res = &mut download => {
                if res.is_err() {
                    return;
                }
                false
            }
        };
        let _ = if first_upload {
            timeout(drain, download).await
        } else {
            timeout(drain, upload).await
        };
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
fn constant_equal(a: &[u8], b: &[u8]) -> bool {
    let mut different = a.len() ^ b.len();
    for n in 0..a.len().max(b.len()) {
        different |= (a.get(n).copied().unwrap_or(0) ^ b.get(n).copied().unwrap_or(0)) as usize;
    }
    different == 0
}
async fn reply<S: AsyncWrite + Unpin>(conn: &mut S, status: u8) {
    let _ = timeout(
        Duration::from_secs(1),
        conn.write_all(&[5, status, 0, 1, 0, 0, 0, 0, 0, 0]),
    )
    .await;
}
async fn copy_idle<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    reader: &mut R,
    writer: &mut W,
    idle: Duration,
) -> io::Result<()> {
    let mut buf = vec![0; 32 * 1024];
    loop {
        let n = timeout(idle, reader.read(&mut buf))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "portal idle timeout"))??;
        if n == 0 {
            let _ = timeout(Duration::from_secs(1), writer.shutdown()).await;
            return Ok(());
        }
        timeout(idle, writer.write_all(&buf[..n]))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "portal write timeout"))??;
    }
}
pub async fn read_request<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<(String, u16)> {
    let mut h = [0u8; 4];
    r.read_exact(&mut h).await?;
    if h[..3] != [5, 1, 0] {
        return Err(io::Error::other("invalid request"));
    }
    let host = match h[3] {
        1 => {
            let mut b = [0; 4];
            r.read_exact(&mut b).await?;
            Ipv4Addr::from(b).to_string()
        }
        4 => {
            let mut b = [0; 16];
            r.read_exact(&mut b).await?;
            Ipv6Addr::from(b).to_string()
        }
        3 => {
            let n = r.read_u8().await?;
            if n == 0 {
                return Err(io::Error::other("empty host"));
            }
            let mut b = vec![0; n as usize];
            r.read_exact(&mut b).await?;
            String::from_utf8(b).map_err(io::Error::other)?
        }
        _ => return Err(io::Error::other("invalid address")),
    };
    let port = r.read_u16().await?;
    if port != 80 && port != 443 {
        return Err(io::Error::other("port prohibited"));
    }
    Ok((host, port))
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct LeaseIdentity {
    address: String,
    router: String,
    server: String,
    dns: String,
}
fn parse_lease_identity(packet: &str) -> io::Result<LeaseIdentity> {
    let mut id = LeaseIdentity {
        address: String::new(),
        router: String::new(),
        server: String::new(),
        dns: String::new(),
    };
    for line in packet.lines().map(str::trim) {
        if let Some(value) = line.strip_prefix("yiaddr = ") {
            id.address = value.trim().into();
            continue;
        }
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let mut ips = value
            .split(|c: char| c == '{' || c == '}' || c == ',' || c.is_whitespace())
            .filter_map(|s| s.parse::<IpAddr>().ok())
            .map(|ip| ip.to_string())
            .collect::<Vec<_>>();
        match key.trim() {
            "router (ip_mult)" => id.router = ips.first().cloned().unwrap_or_default(),
            "server_identifier (ip)" => id.server = ips.first().cloned().unwrap_or_default(),
            "domain_name_server (ip_mult)" => {
                ips.sort();
                id.dns = ips.join(",");
            }
            _ => {}
        }
    }
    if id.address.parse::<IpAddr>().is_err() || id.router.is_empty() || id.dns.is_empty() {
        return Err(io::Error::other("incomplete DHCP identity"));
    }
    Ok(id)
}
#[derive(Clone, Debug)]
pub struct Subnet {
    pub ip: IpAddr,
    pub mask: IpAddr,
}
impl Subnet {
    fn contains(&self, ip: IpAddr) -> bool {
        match (self.ip, self.mask, ip) {
            (IpAddr::V4(a), IpAddr::V4(mask), IpAddr::V4(b)) => {
                (u32::from(a) & u32::from(mask)) == (u32::from(b) & u32::from(mask))
            }
            (IpAddr::V6(a), IpAddr::V6(mask), IpAddr::V6(b)) => {
                (u128::from(a) & u128::from(mask)) == (u128::from(b) & u128::from(mask))
            }
            _ => false,
        }
    }
}
#[derive(Clone, Debug)]
pub struct WiFi {
    pub name: String,
    pub index: u32,
    pub ip: Ipv4Addr,
    pub subnet: Subnet,
    pub other_subnets: Vec<Subnet>,
    pub dns: Vec<Ipv4Addr>,
    pub gateway: IpAddr,
    lease: LeaseIdentity,
}
impl WiFi {
    pub async fn inspect(name: &str) -> io::Result<Self> {
        let output = util::command(
            "/usr/sbin/networksetup",
            &["-listallhardwareports"],
            Duration::from_secs(5),
        )
        .await?;
        let wifi = output.split("\n\n").any(|block| {
            block.lines().any(|s| s == "Hardware Port: Wi-Fi")
                && block.lines().any(|s| s == format!("Device: {name}"))
        });
        if !wifi {
            return Err(io::Error::other("interface is not Wi-Fi"));
        }
        let addresses = util::addresses()?;
        let source = addresses
            .iter()
            .find(|a| {
                a.name == name && util::up(a) && matches!(a.ip,IpAddr::V4(ip)if !ip.is_link_local())
            })
            .ok_or_else(|| io::Error::other("Wi-Fi has no IPv4 address"))?;
        let IpAddr::V4(ip) = source.ip else {
            unreachable!()
        };
        let packet = util::command(
            "/usr/sbin/ipconfig",
            &["getpacket", name],
            Duration::from_secs(5),
        )
        .await?;
        let lease = parse_lease_identity(&packet)?;
        if lease.address.parse::<IpAddr>().ok() != Some(source.ip) {
            return Err(io::Error::other("Wi-Fi DHCP identity unavailable"));
        }
        let dns = lease
            .dns
            .split(',')
            .filter_map(|s| s.parse::<Ipv4Addr>().ok())
            .filter(|ip| {
                !ip.is_loopback()
                    && !ip.is_unspecified()
                    && !ip.is_multicast()
                    && !ip.is_link_local()
            })
            .collect::<Vec<_>>();
        if dns.is_empty() {
            return Err(io::Error::other("Wi-Fi DHCP DNS unavailable"));
        }
        Ok(Self {
            name: name.into(),
            index: source.index,
            ip,
            subnet: Subnet {
                ip: source.ip,
                mask: source.mask,
            },
            other_subnets: addresses
                .iter()
                .filter(|a| a.index != source.index && util::up(a))
                .map(|a| Subnet {
                    ip: a.ip,
                    mask: a.mask,
                })
                .collect(),
            dns,
            gateway: lease.router.parse().map_err(io::Error::other)?,
            lease,
        })
    }
    pub fn still_valid(&self) -> bool {
        util::addresses().is_ok_and(|addresses| {
            addresses.iter().any(|a| {
                a.name == self.name
                    && a.index == self.index
                    && util::up(a)
                    && a.ip == IpAddr::V4(self.ip)
                    && a.mask == self.subnet.mask
            })
        })
    }
    pub async fn identity_valid(&self) -> bool {
        if !self.still_valid() {
            return false;
        }
        util::command(
            "/usr/sbin/ipconfig",
            &["getpacket", &self.name],
            Duration::from_millis(750),
        )
        .await
        .ok()
        .and_then(|p| parse_lease_identity(&p).ok())
        .is_some_and(|id| id == self.lease)
    }
    pub fn allowed(&self, ip: IpAddr) -> bool {
        let ip = match ip {
            IpAddr::V6(ip) => ip
                .to_ipv4_mapped()
                .map(IpAddr::V4)
                .unwrap_or(IpAddr::V6(ip)),
            ip => ip,
        };
        if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() || ip == IpAddr::V4(self.ip)
        {
            return false;
        }
        match ip {
            IpAddr::V4(ip) => {
                let b = ip.octets();
                if ip.is_link_local()
                    || ip.is_broadcast()
                    || ip == Ipv4Addr::new(168, 63, 129, 16)
                    || (b[0] == 100 && (64..=127).contains(&b[1]))
                {
                    return false;
                }
            }
            IpAddr::V6(ip) => {
                if ip.is_unicast_link_local() {
                    return false;
                }
            }
        }
        if ip == self.gateway {
            return true;
        }
        if self.subnet.contains(ip) {
            if let (IpAddr::V4(ip), IpAddr::V4(base), IpAddr::V4(mask)) =
                (ip, self.subnet.ip, self.subnet.mask)
            {
                let network = u32::from(base) & u32::from(mask);
                let broadcast = network | !u32::from(mask);
                return u32::from(ip) != network && u32::from(ip) != broadcast;
            }
            return false;
        }
        if self.other_subnets.iter().any(|n| n.contains(ip)) {
            return false;
        }
        match ip {
            IpAddr::V4(ip) => !ip.is_private(),
            IpAddr::V6(ip) => !ip.is_unique_local(),
        }
    }
    fn require_valid(&self) -> io::Result<()> {
        if self.still_valid() {
            Ok(())
        } else {
            Err(io::Error::other("Wi-Fi changed"))
        }
    }
    async fn tcp(&self, address: SocketAddr) -> io::Result<TcpStream> {
        self.require_valid()?;
        let socket = if address.is_ipv4() {
            TcpSocket::new_v4()?
        } else {
            TcpSocket::new_v6()?
        };
        crate::platform::bind_socket(socket.as_raw_fd(), self.index, address.is_ipv6())?;
        if address.is_ipv4() {
            socket.bind(SocketAddr::new(IpAddr::V4(self.ip), 0))?;
        }
        timeout(Duration::from_secs(3), socket.connect(address))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "Wi-Fi connect deadline"))?
    }
    pub async fn dial(&self, host: &str, port: u16) -> io::Result<TcpStream> {
        if port != 80 && port != 443 {
            return Err(io::Error::other("port prohibited"));
        }
        self.require_valid()?;
        let ips = if let Ok(ip) = host.parse::<IpAddr>() {
            vec![ip]
        } else {
            let mut ips = Vec::new();
            for dns in &self.dns {
                if let Ok(Ok(found)) =
                    timeout(Duration::from_millis(1500), self.resolve(host, *dns)).await
                    && !found.is_empty()
                {
                    ips = found;
                    break;
                }
            }
            ips
        };
        for ip in ips {
            if !self.allowed(ip) {
                continue;
            }
            if !self.still_valid() {
                break;
            }
            if let Ok(conn) = self.tcp(SocketAddr::new(ip, port)).await {
                return Ok(conn);
            }
        }
        Err(io::Error::other("Wi-Fi destination unavailable"))
    }
    async fn resolve(&self, host: &str, dns: Ipv4Addr) -> io::Result<Vec<IpAddr>> {
        let mut name =
            match url::Host::parse(host.trim_end_matches('.')).map_err(io::Error::other)? {
                url::Host::Domain(s) => s,
                _ => return Err(io::Error::other("invalid DNS host")),
            };
        for _ in 0..8 {
            self.require_valid()?;
            let mut random = [0; 2];
            util::random_bytes(&mut random)?;
            let id = u16::from_ne_bytes(random);
            let request = dns_query(&name, id)?;
            let std_socket = socket2::Socket::new(
                socket2::Domain::IPV4,
                socket2::Type::DGRAM,
                Some(socket2::Protocol::UDP),
            )?;
            crate::platform::bind_socket(std_socket.as_raw_fd(), self.index, false)?;
            std_socket.bind(&SocketAddr::new(IpAddr::V4(self.ip), 0).into())?;
            std_socket.set_nonblocking(true)?;
            let socket = UdpSocket::from_std(std_socket.into())?;
            socket.connect(SocketAddr::new(IpAddr::V4(dns), 53)).await?;
            socket.send(&request).await?;
            let mut data = vec![0; 4096];
            let n = socket.recv(&mut data).await?;
            data.truncate(n);
            if data.len() >= 4 && data[2] & 2 != 0 {
                let mut stream = self.tcp(SocketAddr::new(IpAddr::V4(dns), 53)).await?;
                stream.write_u16(request.len() as u16).await?;
                stream.write_all(&request).await?;
                let n = stream.read_u16().await? as usize;
                if n < 12 {
                    return Err(io::Error::other("invalid DNS response"));
                }
                data.resize(n, 0);
                stream.read_exact(&mut data).await?;
            }
            let result = dns_answer(&data, &name, id)?;
            if !result.0.is_empty() {
                return Ok(result.0);
            }
            if let Some(alias) = result.1 {
                name = alias;
            } else {
                break;
            }
        }
        Err(io::Error::other("Wi-Fi DNS unavailable"))
    }
}
fn dns_query(host: &str, id: u16) -> io::Result<Vec<u8>> {
    let mut data = vec![(id >> 8) as u8, id as u8, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    if host.len() > 253 {
        return Err(io::Error::other("invalid DNS name"));
    }
    for part in host.split('.') {
        if part.is_empty() || part.len() > 63 {
            return Err(io::Error::other("invalid DNS label"));
        }
        data.push(part.len() as u8);
        data.extend_from_slice(part.as_bytes());
    }
    data.extend_from_slice(&[0, 0, 1, 0, 1]);
    Ok(data)
}
fn dns_name(data: &[u8], offset: &mut usize) -> io::Result<String> {
    let mut position = *offset;
    let mut end = None;
    let mut names = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    let mut total = 0;
    loop {
        if !seen.insert(position) || seen.len() > 128 {
            return Err(io::Error::other("DNS pointer cycle"));
        }
        let n = *data
            .get(position)
            .ok_or_else(|| io::Error::other("short DNS name"))?;
        if n & 0xc0 == 0xc0 {
            let next = *data
                .get(position + 1)
                .ok_or_else(|| io::Error::other("short DNS pointer"))?;
            end.get_or_insert(position + 2);
            position = (((n & 63) as usize) << 8) | next as usize;
            continue;
        }
        if n & 0xc0 != 0 {
            return Err(io::Error::other("invalid DNS label"));
        }
        position += 1;
        if n == 0 {
            *offset = end.unwrap_or(position);
            break;
        }
        let label = data
            .get(position..position + n as usize)
            .ok_or_else(|| io::Error::other("short DNS label"))?;
        let label = std::str::from_utf8(label).map_err(io::Error::other)?;
        total += label.len() + 1;
        if total > 254 {
            return Err(io::Error::other("DNS name too long"));
        }
        names.push(label.to_ascii_lowercase());
        position += n as usize;
    }
    Ok(names.join("."))
}
fn dns_u16(data: &[u8], offset: usize) -> io::Result<u16> {
    let bytes = data
        .get(offset..offset + 2)
        .ok_or_else(|| io::Error::other("short DNS field"))?;
    Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
}
fn dns_answer(data: &[u8], host: &str, id: u16) -> io::Result<(Vec<IpAddr>, Option<String>)> {
    if data.len() < 12
        || dns_u16(data, 0)? != id
        || data[2] & 0x80 == 0
        || data[2] & 2 != 0
        || data[2] & 0x78 != 0
        || data[3] & 15 != 0
        || dns_u16(data, 4)? != 1
    {
        return Err(io::Error::other("invalid DNS response"));
    }
    let mut offset = 12;
    let question = dns_name(data, &mut offset)?;
    if !question.eq_ignore_ascii_case(host)
        || dns_u16(data, offset)? != 1
        || dns_u16(data, offset + 2)? != 1
    {
        return Err(io::Error::other("DNS question mismatch"));
    }
    offset += 4;
    let count = dns_u16(data, 6)? as usize;
    if count > 1024 {
        return Err(io::Error::other("oversized DNS response"));
    }
    let mut records = Vec::new();
    for _ in 0..count {
        let owner = dns_name(data, &mut offset)?;
        let kind = dns_u16(data, offset)?;
        let class = dns_u16(data, offset + 2)?;
        let n = dns_u16(data, offset + 8)? as usize;
        offset += 10;
        let end = offset
            .checked_add(n)
            .ok_or_else(|| io::Error::other("DNS length overflow"))?;
        let value = data
            .get(offset..end)
            .ok_or_else(|| io::Error::other("short DNS record"))?;
        if class == 1 {
            if kind == 1 && n == 4 {
                records.push((
                    owner,
                    Some(IpAddr::V4(Ipv4Addr::new(
                        value[0], value[1], value[2], value[3],
                    ))),
                    None,
                ));
            } else if kind == 5 {
                let mut p = offset;
                let alias = dns_name(data, &mut p)?;
                if p != end {
                    return Err(io::Error::other("invalid CNAME length"));
                }
                records.push((owner, None, Some(alias)));
            }
        }
        offset = end;
    }
    let mut target = host.to_ascii_lowercase();
    let mut alias = None;
    let mut seen_aliases = std::collections::BTreeSet::from([target.clone()]);
    for _ in 0..8 {
        let ips = records
            .iter()
            .filter(|(owner, _, _)| owner == &target)
            .filter_map(|(_, ip, _)| *ip)
            .collect::<Vec<_>>();
        if !ips.is_empty() {
            return Ok((ips, alias));
        }
        if let Some(next) = records
            .iter()
            .find(|(owner, _, c)| owner == &target && c.is_some())
            .and_then(|(_, _, c)| c.clone())
        {
            if !seen_aliases.insert(next.clone()) {
                return Err(io::Error::other("DNS CNAME cycle"));
            }
            target = next.clone();
            alias = Some(next);
        } else {
            break;
        }
    }
    Ok((Vec::new(), alias))
}

pub async fn run_proxy(interface: &str) -> io::Result<()> {
    let stop = CancellationToken::new();
    let deadline = stop.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(600)).await;
        deadline.cancel();
    });
    let eof = stop.clone();
    // Stdin is a parent lifetime pipe. A detached OS thread avoids Tokio's
    // uncancellable blocking-stdin task preventing runtime shutdown after a
    // Wi-Fi identity change, signal or session deadline.
    std::thread::Builder::new()
        .name("SmartLB Portal Parent Lifetime".into())
        .spawn(move || {
            let _ = std::io::copy(&mut std::io::stdin().lock(), &mut std::io::sink());
            eof.cancel();
        })?;
    let signals = stop.clone();
    tokio::spawn(async move {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("SIGTERM handler");
        tokio::select! {_=term.recv()=>{},_=tokio::signal::ctrl_c()=>{}}
        signals.cancel();
    });
    let wifi = Arc::new(tokio::select! {
        _=stop.cancelled()=>return Ok(()),
        result=timeout(Duration::from_secs(5), WiFi::inspect(interface))=>result
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "Wi-Fi inspection deadline"))??,
    });
    let dial_wifi = wifi.clone();
    let dial: Dial = Arc::new(move |host, port| {
        let wifi = dial_wifi.clone();
        Box::pin(async move { wifi.dial(&host, port).await })
    });
    let mut server = Server::new(dial)?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    server.endpoint.address = listener.local_addr()?.to_string();
    let mut json = serde_json::to_vec(&server.endpoint)?;
    json.push(b'\n');
    tokio::io::stdout().write_all(&json).await?;
    tokio::io::stdout().flush().await?;
    let monitor_stop = stop.clone();
    let monitor_wifi = wifi.clone();
    let monitor = tokio::spawn(async move {
        loop {
            tokio::select! {_=monitor_stop.cancelled()=>return,_=tokio::time::sleep(Duration::from_secs(1))=>{}}
            if !monitor_wifi.identity_valid().await {
                monitor_stop.cancel();
                return;
            }
        }
    });
    let result = Arc::new(server).serve(listener, stop.clone()).await;
    stop.cancel();
    let _ = monitor.await;
    result
}

/// Local-only synthetic helper for exercising the real WebKit coordinator and
/// authenticated SOCKS transport together. It never inspects a real NIC.
pub async fn run_fixture_helper(result_path: &std::path::Path) -> io::Result<()> {
    use axum::{
        Router,
        body::Bytes,
        extract::State,
        http::{Method, header},
        response::IntoResponse,
        routing::any,
    };
    use std::{path::PathBuf, sync::Mutex};
    #[derive(Clone)]
    struct Fixture {
        path: PathBuf,
        count: Arc<Mutex<u32>>,
        otp: bool,
        form: String,
    }
    async fn form(State(f): State<Fixture>) -> impl IntoResponse {
        ([(header::CONTENT_TYPE, "text/html; charset=utf-8")], f.form)
    }
    async fn login(State(f): State<Fixture>, method: Method, body: Bytes) -> impl IntoResponse {
        let fields = url::form_urlencoded::parse(&body)
            .into_owned()
            .collect::<std::collections::HashMap<_, _>>();
        let value = |key: &str| fields.get(key).map(String::as_str).unwrap_or("");
        let valid = !f.otp
            && method == Method::POST
            && value("name") == "Example Guest"
            && value("email") == "guest@example.invalid"
            && value("phone") == "+390000000000"
            && value("marketing").is_empty()
            && value("terms") == "on";
        let mut count = f.count.lock().unwrap_or_else(|e| e.into_inner());
        *count += 1;
        if let Ok(data) = serde_json::to_vec(&serde_json::json!({"valid":valid,"count":*count})) {
            let _ = util::atomic_write(&f.path, &data);
        }
        (
            [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
            "<html><body>Success</body></html>",
        )
    }
    if result_path.as_os_str().is_empty() {
        return Err(io::Error::other("fixture result path required"));
    }
    struct Stopped(PathBuf);
    impl Drop for Stopped {
        fn drop(&mut self) {
            let _ = util::atomic_write(
                &PathBuf::from(format!("{}.stopped", self.0.display())),
                b"stopped",
            );
        }
    }
    let _stopped = Stopped(result_path.into());
    let stop = CancellationToken::new();
    let eof = stop.clone();
    std::thread::Builder::new()
        .name("SmartLB Portal Fixture Parent".into())
        .spawn(move || {
            let _ = std::io::copy(&mut std::io::stdin().lock(), &mut std::io::sink());
            eof.cancel();
        })?;
    let signals = stop.clone();
    tokio::spawn(async move {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("SIGTERM handler");
        tokio::select! {_=term.recv()=>{},_=tokio::signal::ctrl_c()=>{}}
        signals.cancel();
    });
    let otp = result_path.to_string_lossy().contains("otp");
    let mut html = String::from(
        r#"<html><body><form method="POST" action="/login"><label>Name <input name="name" required></label><label>Email <input type="email" name="email" required></label><label>Phone <input type="tel" name="phone" required></label><label><input type="checkbox" name="marketing" checked>Newsletter</label><label><input type="checkbox" name="terms" required>Accept terms</label>"#,
    );
    if otp {
        html.push_str(r#"<label>OTP <input name="otp" required></label>"#);
    }
    html.push_str(r#"<button type="submit">Connect</button></form></body></html>"#);
    let state = Fixture {
        path: result_path.into(),
        count: Arc::new(Mutex::new(0)),
        otp,
        form: html,
    };
    let http = TcpListener::bind("127.0.0.1:0").await?;
    let address = http.local_addr()?;
    let router = Router::new()
        .route("/hotspot-detect.html", any(form))
        .route("/login", any(login))
        .with_state(state);
    let http_server = tokio::spawn(async move {
        let _ = axum::serve(http, router).await;
    });
    let dial: Dial = Arc::new(move |host, port| {
        Box::pin(async move {
            if host != "captive.apple.com" || port != 80 {
                return Err(io::Error::other("fixture destination denied"));
            }
            TcpStream::connect(address).await
        })
    });
    let mut server = Server::new(dial)?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    server.endpoint.address = listener.local_addr()?.to_string();
    let mut json = serde_json::to_vec(&server.endpoint)?;
    json.push(b'\n');
    tokio::io::stdout().write_all(&json).await?;
    tokio::io::stdout().flush().await?;
    let result = Arc::new(server).serve(listener, stop).await;
    http_server.abort();
    let _ = http_server.await;
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    fn wifi() -> WiFi {
        WiFi {
            name: "fixture".into(),
            index: 1,
            ip: "192.168.50.20".parse().unwrap(),
            subnet: Subnet {
                ip: "192.168.50.20".parse().unwrap(),
                mask: "255.255.255.0".parse().unwrap(),
            },
            other_subnets: vec![
                Subnet {
                    ip: "172.20.10.0".parse().unwrap(),
                    mask: "255.255.255.240".parse().unwrap(),
                },
                Subnet {
                    ip: "198.51.100.0".parse().unwrap(),
                    mask: "255.255.255.0".parse().unwrap(),
                },
            ],
            dns: vec![],
            gateway: "192.168.50.1".parse().unwrap(),
            lease: LeaseIdentity {
                address: String::new(),
                router: String::new(),
                server: String::new(),
                dns: String::new(),
            },
        }
    }
    #[test]
    fn address_policy_and_dhcp_identity() {
        let w = wifi();
        for (ip, ok) in [
            ("192.168.50.1", true),
            ("192.168.50.20", false),
            ("192.168.50.0", false),
            ("192.168.50.255", false),
            ("127.0.0.1", false),
            ("::1", false),
            ("169.254.169.254", false),
            ("100.100.100.200", false),
            ("10.0.0.1", false),
            ("172.20.10.1", false),
            ("198.51.100.10", false),
            ("203.0.113.10", true),
            ("0.0.0.0", false),
            ("224.0.0.1", false),
            ("fe80::1", false),
            ("fd00::1", false),
            ("2001:db8::1", true),
            ("::ffff:127.0.0.1", false),
        ] {
            assert_eq!(w.allowed(ip.parse().unwrap()), ok, "{ip}");
        }
        let p = "yiaddr = 192.168.50.20\nrouter (ip_mult): {192.168.50.1}\nserver_identifier (ip): 192.168.50.2\ndomain_name_server (ip_mult): {192.168.50.1, 203.0.113.53}\nhost_name (string): ignored";
        let id = parse_lease_identity(p).unwrap();
        assert_eq!(
            id,
            parse_lease_identity(
                &p.replace("192.168.50.1, 203.0.113.53", "203.0.113.53, 192.168.50.1")
            )
            .unwrap()
        );
        assert_eq!(
            id,
            parse_lease_identity(&p.replace("ignored", "different")).unwrap()
        );
        for (a, b) in [
            ("yiaddr = 192.168.50.20", "yiaddr = 192.168.50.21"),
            (
                "server_identifier (ip): 192.168.50.2",
                "server_identifier (ip): 192.168.50.3",
            ),
            ("203.0.113.53", "203.0.113.54"),
        ] {
            assert_ne!(id, parse_lease_identity(&p.replace(a, b)).unwrap());
        }
        assert!(parse_lease_identity("yiaddr = 192.168.50.20").is_err());
    }
    #[tokio::test]
    async fn authentication_and_request_bounds() {
        for (method, password, expected) in
            [(2, "secret", true), (2, "wrong", false), (0, "", false)]
        {
            let server = Server {
                endpoint: Endpoint {
                    address: String::new(),
                    username: "user".into(),
                    password: "secret".into(),
                },
                dial: Arc::new(|_, _| Box::pin(async { Err(io::Error::other("unused")) })),
                idle_timeout: Duration::from_secs(1),
            };
            let (mut a, mut b) = tokio::io::duplex(1024);
            let auth = server.authenticate(&mut a);
            let client = async {
                b.write_all(&[5, 1, method]).await.unwrap();
                let mut response = [0; 2];
                b.read_exact(&mut response).await.unwrap();
                if method == 2 {
                    let mut request = vec![1, 4];
                    request.extend_from_slice(b"user");
                    request.push(password.len() as u8);
                    request.extend_from_slice(password.as_bytes());
                    b.write_all(&request).await.unwrap();
                    b.read_exact(&mut response).await.unwrap();
                }
            };
            let (result, _) = tokio::join!(auth, client);
            assert_eq!(result.is_ok(), expected);
        }
        for p in [0u16, 22, 53, 80, 443, 8080] {
            let mut bytes = vec![5, 1, 0, 3, 7];
            bytes.extend_from_slice(b"example");
            bytes.extend_from_slice(&p.to_be_bytes());
            assert_eq!(
                read_request(&mut bytes.as_slice()).await.is_ok(),
                p == 80 || p == 443
            );
        }
    }
    #[tokio::test]
    async fn authenticated_tunnel_and_cancellation_close_both_sides() {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let dial: Dial = Arc::new(move |host, port| {
            assert_eq!((host.as_str(), port), ("example", 80));
            Box::pin(TcpStream::connect(upstream_addr))
        });
        let server = Arc::new(Server::new(dial).unwrap());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = CancellationToken::new();
        let run = tokio::spawn(server.clone().serve(listener, stop.clone()));
        let mut client = TcpStream::connect(addr).await.unwrap();
        client.write_all(&[5, 1, 2]).await.unwrap();
        let mut pair = [0; 2];
        client.read_exact(&mut pair).await.unwrap();
        let mut auth = vec![1, server.endpoint.username.len() as u8];
        auth.extend_from_slice(server.endpoint.username.as_bytes());
        auth.push(server.endpoint.password.len() as u8);
        auth.extend_from_slice(server.endpoint.password.as_bytes());
        client.write_all(&auth).await.unwrap();
        client.read_exact(&mut pair).await.unwrap();
        assert_eq!(pair, [1, 0]);
        client
            .write_all(&[
                5, 1, 0, 3, 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0, 80,
            ])
            .await
            .unwrap();
        let (mut remote, _) = upstream.accept().await.unwrap();
        let mut response = [0; 10];
        client.read_exact(&mut response).await.unwrap();
        assert_eq!(response[1], 0);
        client.write_all(b"GET").await.unwrap();
        let mut payload = [0; 3];
        remote.read_exact(&mut payload).await.unwrap();
        assert_eq!(&payload, b"GET");
        remote.write_all(b"OK!").await.unwrap();
        client.read_exact(&mut payload).await.unwrap();
        assert_eq!(&payload, b"OK!");
        stop.cancel();
        timeout(Duration::from_secs(1), run)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(remote.read(&mut payload).await.unwrap(), 0);
    }
    #[test]
    fn dns_rejects_mismatches_cycles_and_unrelated_addresses() {
        let id = 42;
        let mut data = dns_query("portal.example", id).unwrap();
        data[2] = 0x81;
        data[3] = 0x80;
        data[7] = 1;
        data.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 168, 50, 1]);
        assert_eq!(
            dns_answer(&data, "portal.example", id).unwrap().0,
            vec!["192.168.50.1".parse::<IpAddr>().unwrap()]
        );
        assert!(dns_answer(&data, "other.example", id).is_err());
        assert!(dns_answer(&data, "portal.example", id + 1).is_err());
        let mut offset = 0;
        assert!(dns_name(&[0xc0, 0], &mut offset).is_err());

        // CNAME cycle must reject immediately instead of spinning all alias steps.
        let mut cname_loop = dns_query("a.example", id).unwrap();
        cname_loop[2] = 0x81;
        cname_loop[3] = 0x80;
        cname_loop[7] = 1;
        cname_loop.extend_from_slice(&[0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, 2, 0xc0, 12]);
        assert!(dns_answer(&cname_loop, "a.example", id).is_err());
    }
    #[tokio::test]
    async fn client_half_close_still_receives_full_portal_response() {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let dial: Dial = Arc::new(move |_, _| Box::pin(TcpStream::connect(upstream_addr)));
        let server = Arc::new(Server::new(dial).unwrap());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = CancellationToken::new();
        let run = tokio::spawn(server.clone().serve(listener, stop.clone()));
        let mut client = TcpStream::connect(addr).await.unwrap();
        client.write_all(&[5, 1, 2]).await.unwrap();
        let mut pair = [0; 2];
        client.read_exact(&mut pair).await.unwrap();
        let mut auth = vec![1, server.endpoint.username.len() as u8];
        auth.extend_from_slice(server.endpoint.username.as_bytes());
        auth.push(server.endpoint.password.len() as u8);
        auth.extend_from_slice(server.endpoint.password.as_bytes());
        client.write_all(&auth).await.unwrap();
        client.read_exact(&mut pair).await.unwrap();
        client
            .write_all(&[
                5, 1, 0, 3, 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0, 80,
            ])
            .await
            .unwrap();
        let (mut remote, _) = upstream.accept().await.unwrap();
        let mut reply_buf = [0; 10];
        client.read_exact(&mut reply_buf).await.unwrap();
        client
            .write_all(b"POST /login HTTP/1.0\r\n\r\n")
            .await
            .unwrap();
        client.shutdown().await.unwrap();
        let mut req = Vec::new();
        remote.read_to_end(&mut req).await.unwrap();
        assert_eq!(&req, b"POST /login HTTP/1.0\r\n\r\n");
        tokio::time::sleep(Duration::from_millis(30)).await;
        remote
            .write_all(b"HTTP/1.0 200 OK\r\n\r\nSuccess")
            .await
            .unwrap();
        remote.shutdown().await.unwrap();
        let mut resp = Vec::new();
        client.read_to_end(&mut resp).await.unwrap();
        assert_eq!(&resp, b"HTTP/1.0 200 OK\r\n\r\nSuccess");
        stop.cancel();
        let _ = timeout(Duration::from_secs(1), run).await;
    }
}
