//! SOCKS5 CONNECT relay with bounded, staggered, interface-bound failover.
use crate::{
    dns,
    model::Interface,
    network::{Network, PathLease},
    platform,
    rules::{Classifier, RuleSet},
    telemetry::{Outcome, Telemetry},
};
use futures_util::{StreamExt, stream::FuturesUnordered};
use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::Semaphore,
    task::JoinSet,
};
use tokio_util::sync::CancellationToken;

pub struct ProxyConfig {
    pub bind: SocketAddr,
    pub network: Arc<Network>,
    pub config_dir: PathBuf,
    pub stats: Arc<Telemetry>,
}
struct Server {
    network: Arc<Network>,
    config_dir: PathBuf,
    stats: Arc<Telemetry>,
    classifier: Classifier,
    rules: Mutex<(Instant, Arc<RuleSet>)>,
}
impl Server {
    fn new(c: ProxyConfig) -> Self {
        let rules = RuleSet::load(&c.config_dir);
        Self {
            network: c.network,
            config_dir: c.config_dir,
            stats: c.stats,
            classifier: Classifier::default(),
            rules: Mutex::new((Instant::now(), Arc::new(rules))),
        }
    }
    fn rules(&self) -> Arc<RuleSet> {
        let mut r = self.rules.lock().unwrap_or_else(|e| e.into_inner());
        if r.0.elapsed() > Duration::from_secs(2) {
            *r = (Instant::now(), Arc::new(RuleSet::load(&self.config_dir)));
        }
        r.1.clone()
    }
}
pub async fn serve(config: ProxyConfig, cancel: CancellationToken) -> io::Result<()> {
    let listener = TcpListener::bind(config.bind).await?;
    let server = Arc::new(Server::new(config));
    let slots = Arc::new(Semaphore::new(4096));
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            _=cancel.cancelled()=>break,
            Some(_)=tasks.join_next(),if !tasks.is_empty()=>{},
            accepted=listener.accept()=>{let (stream,peer)=accepted?;let Ok(permit)=slots.clone().try_acquire_owned()else{drop(stream);continue;};let server=server.clone();let cancel=cancel.clone();tasks.spawn(async move {let _permit=permit;let _=server.handle(stream,peer,cancel).await;});}
        }
    }
    while tasks.join_next().await.is_some() {}
    Ok(())
}
struct Destination {
    host: String,
    port: u16,
}
async fn handshake<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S) -> io::Result<Destination> {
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
    } else if header[1] != 1 {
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
    if port == 0 {
        reply(stream, 4, None).await?;
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid destination port",
        ));
    }
    Ok(Destination { host, port })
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
fn probe_app(app: &str) -> bool {
    let app = app.to_lowercase();
    app.contains("smartlbguard") || app.contains("smartlb-guard") || app.contains("smartlbctl")
}
impl Server {
    async fn handle(
        &self,
        mut client: TcpStream,
        peer: SocketAddr,
        cancel: CancellationToken,
    ) -> io::Result<()> {
        let request = tokio::select! {_=cancel.cancelled()=>return Ok(()),r=tokio::time::timeout(Duration::from_secs(5),handshake(&mut client))=>r.map_err(|_|io::Error::new(io::ErrorKind::TimedOut,"SOCKS handshake deadline"))??};
        let app = if peer.ip().is_loopback() && !self.network.allow_loopback_tests() {
            self.classifier.process(peer, client.local_addr()?).await
        } else {
            String::new()
        };
        let probe = probe_app(&app);
        let strategy =
            self.rules()
                .select(&app, &request.host, request.port, &self.network.strategy());
        let bulk = strategy == "bandwidth";
        self.stats.begin(probe, &strategy);
        let started = Instant::now();
        let dial = self.dial(&request, &strategy, bulk);
        let result = tokio::select! {_=cancel.cancelled()=>{self.stats.outcome(probe,Outcome::Cancelled,None,started.elapsed());return Ok(());},r=tokio::time::timeout(Duration::from_secs(5),dial)=>r.unwrap_or_else(|_|Err(io::Error::new(io::ErrorKind::TimedOut,"SOCKS dial deadline")))};
        let (mut upstream, lease, outcome) = match result {
            Ok(ok) => ok,
            Err(e) => {
                self.stats.outcome(
                    probe,
                    if dns::is_sinkhole(&e) {
                        Outcome::Blocked
                    } else {
                        Outcome::Failure
                    },
                    None,
                    started.elapsed(),
                );
                let code = if e.kind() == io::ErrorKind::ConnectionRefused {
                    5
                } else if dns::is_sinkhole(&e) {
                    2
                } else {
                    4
                };
                let _ = reply(&mut client, code, None).await;
                return Err(e);
            }
        };
        self.stats
            .outcome(probe, outcome, Some(&lease.iface.name), started.elapsed());
        reply(&mut client, 0, upstream.local_addr().ok()).await?;
        self.network.connected(&lease.iface);
        // The owning lease remains here until BOTH copy directions complete.
        // A FIN from the client must not release the path while its response
        // is still downloading, or terminate that response prematurely.
        relay(
            &mut client,
            &mut upstream,
            &lease.iface,
            &self.network,
            &self.stats,
            probe,
            cancel,
        )
        .await
    }
    async fn dial(
        &self,
        dst: &Destination,
        strategy: &str,
        bulk: bool,
    ) -> io::Result<(TcpStream, PathLease, Outcome)> {
        let system = if let Ok(ip) = dst.host.parse::<IpAddr>() {
            vec![SocketAddr::new(ip, dst.port)]
        } else {
            let limit = if self.stats.dns_degraded() {
                Duration::from_millis(100)
            } else {
                Duration::from_millis(350)
            };
            match tokio::time::timeout(
                limit,
                tokio::net::lookup_host((dst.host.as_str(), dst.port)),
            )
            .await
            {
                Ok(Ok(found)) => {
                    let addrs: Vec<_> = found.take(16).collect();
                    if !addrs.is_empty() && addrs.iter().all(|a| a.ip().is_unspecified()) {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            dns::Sinkhole,
                        ));
                    }
                    addrs
                        .into_iter()
                        .filter(|a| !a.ip().is_unspecified())
                        .collect()
                }
                _ => {
                    self.stats.dns_fallback();
                    Vec::new()
                }
            }
        };
        let mut excluded = Vec::new();
        let primary = self
            .network
            .acquire(strategy, bulk, &excluded)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NetworkUnreachable,
                    "no admitted network path",
                )
            })?;
        let primary_name = primary.iface.name.clone();
        excluded.push(primary_name.clone());
        let mut pending = FuturesUnordered::new();
        pending.push(self.attempt(primary, dst, &system, bulk));
        let mut primary_failed = false;
        let mut last = io::Error::new(io::ErrorKind::NotConnected, "no usable network path");
        let mut exhausted = false;
        let mut hedge = tokio::time::interval_at(
            tokio::time::Instant::now() + Duration::from_millis(150),
            Duration::from_millis(150),
        );
        hedge.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            let mut advance = false;
            tokio::select! {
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
                                last=e;advance=true;
                            }
                        }
                    }
                },
                _ = hedge.tick(), if !exhausted => {advance=true;}
            }
            if advance && !exhausted {
                if excluded.len() < 8 {
                    if let Some(next) = self.network.acquire(strategy, bulk, &excluded) {
                        excluded.push(next.iface.name.clone());
                        pending.push(self.attempt(next, dst, &system, bulk));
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
    ) -> (PathLease, io::Result<TcpStream>) {
        let mut result = self.connect_addresses(&lease.iface, system, bulk).await;
        if result.is_err() && dst.host.parse::<IpAddr>().is_err() {
            self.stats.dns_fallback();
            result = match dns::resolve_on_interface(
                &lease.iface,
                &dst.host,
                dst.port,
                Duration::from_millis(1400),
            )
            .await
            {
                Ok(addrs) => self.connect_addresses(&lease.iface, &addrs, bulk).await,
                Err(e) => {
                    if !dns::is_sinkhole(&e) {
                        self.network.failed(&lease.iface, &dst.host, &e);
                    }
                    Err(e)
                }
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
        let mut pending = FuturesUnordered::new();
        let mut last = io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "no admitted address family",
        );
        // Interleave address families so a broken first AAAA cannot serialize
        // all IPv4 attempts. Each attempt is scoped; no unbound escape hatch.
        let mut v4 = addrs.iter().filter(|a| a.is_ipv4());
        let mut v6 = addrs.iter().filter(|a| a.is_ipv6());
        let mut ordered = Vec::new();
        for _ in 0..4 {
            if let Some(a) = v6.next() {
                ordered.push(*a);
            }
            if let Some(a) = v4.next() {
                ordered.push(*a);
            }
        }
        for (position, addr) in ordered.into_iter().enumerate() {
            if !self.network.validate_addr(iface, addr, bulk) {
                continue;
            }
            pending.push(async move {
                tokio::time::sleep(Duration::from_millis(position as u64 * 60)).await;
                let result =
                    platform::connect_bound(iface, addr, Duration::from_millis(1600)).await;
                (addr, result)
            });
        }
        while let Some((addr, result)) = pending.next().await {
            match result {
                Ok(stream) => {
                    if self.network.validate_addr(iface, addr, bulk) {
                        return Ok(stream);
                    }
                    last = io::Error::new(
                        io::ErrorKind::AddrNotAvailable,
                        "path changed during connect",
                    );
                }
                Err(e) => {
                    self.network.failed(iface, &addr.ip().to_string(), &e);
                    last = e;
                }
            }
        }
        Err(last)
    }
}
async fn relay(
    client: &mut TcpStream,
    upstream: &mut TcpStream,
    iface: &Interface,
    network: &Network,
    stats: &Telemetry,
    probe: bool,
    cancel: CancellationToken,
) -> io::Result<()> {
    let (cr, cw) = client.split();
    let (ur, uw) = upstream.split();
    let upload = copy_direction(cr, uw, iface, network, stats, probe, true);
    let download = copy_direction(ur, cw, iface, network, stats, probe, false);
    tokio::select! {_=cancel.cancelled()=>Ok(()),result=async{tokio::try_join!(upload,download)?;Ok(())}=>result}
}
async fn copy_direction<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    mut read: R,
    mut write: W,
    iface: &Interface,
    network: &Network,
    stats: &Telemetry,
    probe: bool,
    upload: bool,
) -> io::Result<()> {
    let mut buffer = vec![0u8; 64 * 1024];
    loop {
        let n = read.read(&mut buffer).await?;
        if n == 0 {
            write.shutdown().await?;
            return Ok(());
        }
        let mut sent = 0;
        while sent < n {
            if !network.can_transfer(iface) {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "path epoch or budget no longer admitted",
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
            }
            stats.add_bytes(probe, &iface.name, up, down);
            sent += written;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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
        }));
        (dir, network, stats, server)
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
    #[tokio::test]
    async fn complete_lsof_names_attribute_real_loopback_probes_without_user_counters() {
        let dir = tempfile::tempdir().unwrap();
        let classifier = Classifier::default();
        let telemetry = Telemetry::new();
        for (position, name) in ["smartlbctl", "smartlb-guard", "smartlbguard"]
            .into_iter()
            .enumerate()
        {
            let command = dir.path().join(name);
            use std::os::unix::fs::PermissionsExt;
            std::fs::write(&command, std::fs::read("/usr/bin/nc").unwrap()).unwrap();
            std::fs::set_permissions(&command, std::fs::Permissions::from_mode(0o755)).unwrap();
            // Apple platform binaries copied outside their sealed location are
            // killed by macOS until locally signed. Only this temp fixture is signed.
            let signed = tokio::process::Command::new("/usr/bin/codesign")
                .args(["--force", "--sign", "-"])
                .arg(&command)
                .output()
                .await
                .unwrap();
            assert!(signed.status.success());
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let mut child = tokio::process::Command::new(command)
                .args(["127.0.0.1", &address.port().to_string()])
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
            let app = classifier.process(peer, address).await;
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
    }
}
