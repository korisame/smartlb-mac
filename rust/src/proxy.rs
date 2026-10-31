//! SOCKS5 CONNECT relay with bounded, staggered, interface-bound failover.
use crate::{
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

const MAX_ACTIVE_FLOWS: usize = 1024;
const DESCRIPTOR_RESERVE: usize = 128;
const DESCRIPTORS_PER_FLOW: usize = 4;
const MAX_PENDING_CONNECTS: usize = 64;
const ACCEPT_BACKOFF_MIN: Duration = Duration::from_millis(100);
const ACCEPT_BACKOFF_MAX: Duration = Duration::from_secs(1);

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
    traffic: Arc<TrafficMemory>,
    connect_slots: Arc<Semaphore>,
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
            traffic: Arc::new(TrafficMemory::default()),
            connect_slots: Arc::new(Semaphore::new(
                active_flow_limit().min(MAX_PENDING_CONNECTS),
            )),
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
    serve_listener(listener, server, cancel).await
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
async fn serve_listener(
    listener: TcpListener,
    server: Arc<Server>,
    cancel: CancellationToken,
) -> io::Result<()> {
    let flow_limit = active_flow_limit();
    eprintln!(
        "smartlbd-rust ev=proxy_resource_budget active_flows={flow_limit} pending_connects={}",
        flow_limit.min(MAX_PENDING_CONNECTS)
    );
    let slots = Arc::new(Semaphore::new(flow_limit));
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
                        tasks.spawn(async move {let _permit=permit;let _=server.handle(stream,peer,cancel).await;});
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
fn dial_schedule(
    addrs: &[SocketAddr],
    prefer_ipv6: bool,
    mut admitted: impl FnMut(SocketAddr) -> bool,
) -> Vec<(SocketAddr, Duration)> {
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
        .into_iter()
        .enumerate()
        .map(|(position, addr)| (addr, Duration::from_millis(position as u64 * 60)))
        .collect()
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
        let direction = self.traffic.direction(&app, &request.host, request.port);
        self.stats.begin(probe, &strategy);
        let started = Instant::now();
        let dial = self.dial(&request, &strategy, direction, bulk);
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
        let observation = (!probe).then(|| self.traffic.observe(&app, &request.host, request.port));
        relay(
            &mut client,
            &mut upstream,
            &lease.iface,
            &self.network,
            &self.stats,
            probe,
            observation.as_ref(),
            cancel,
        )
        .await
    }
    async fn dial(
        &self,
        dst: &Destination,
        strategy: &str,
        direction: FlowDirection,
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
            .acquire_for(strategy, direction, &excluded)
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
        // Give a throughput-selected path a fair connection opportunity.
        // Otherwise low-latency handshakes can repeatedly defeat the scheduler.
        // An explicit error still starts the next path immediately.
        let hedge_delay = if matches!(strategy, "balanced" | "bandwidth") {
            Duration::from_millis(750)
        } else {
            Duration::from_millis(150)
        };
        let mut hedge =
            tokio::time::interval_at(tokio::time::Instant::now() + hedge_delay, hedge_delay);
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
                    if let Some(next) = self.network.acquire_for(strategy, direction, &excluded) {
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
        // Interleave admitted families, giving a proven family priority over a
        // suspect IPv6 path. Filtering before assigning delays ensures that an
        // unavailable family cannot delay the first usable address.
        let schedule = dial_schedule(addrs, self.network.prefer_ipv6(iface), |addr| {
            self.network.validate_addr(iface, addr, bulk)
        });
        for (addr, delay) in schedule {
            pending.push(async move {
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
                // The caller's existing five-second dial deadline includes
                // this queue. Hold the permit only while a scoped connect can
                // own a pending socket; the accepted relay has its flow budget.
                let result = match self.connect_slots.clone().acquire_owned().await {
                    Ok(_permit) => {
                        platform::connect_bound(iface, addr, Duration::from_millis(1600)).await
                    }
                    Err(_) => Err(io::Error::other("proxy connect admission closed")),
                };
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
    let (cr, cw) = client.split();
    let (ur, uw) = upstream.split();
    let upload = copy_direction(cr, uw, iface, network, stats, probe, true, observation);
    let download = copy_direction(ur, cw, iface, network, stats, probe, false, observation);
    tokio::select! {_=cancel.cancelled()=>Ok(()),result=async{tokio::try_join!(upload,download)?;Ok(())}=>result}
}
#[allow(clippy::too_many_arguments)]
async fn copy_direction<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    mut read: R,
    mut write: W,
    iface: &Interface,
    network: &Network,
    stats: &Telemetry,
    probe: bool,
    upload: bool,
    observation: Option<&Observation>,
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
            if !network.can_continue_stream(iface) {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "established stream interface epoch or budget no longer valid",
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
            stats.add_bytes(probe, &iface.name, up, down);
            sent += written;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn dial_schedule_never_delays_the_first_admitted_family() {
        let v6a: SocketAddr = "[::1]:443".parse().unwrap();
        let v6b: SocketAddr = "[::2]:443".parse().unwrap();
        let v4a: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let v4b: SocketAddr = "127.0.0.2:443".parse().unwrap();
        let addrs = [v6a, v6b, v4a, v4b];
        assert_eq!(
            dial_schedule(&addrs, true, |addr| addr.is_ipv4()),
            vec![(v4a, Duration::ZERO), (v4b, Duration::from_millis(60))]
        );
        assert_eq!(
            dial_schedule(&addrs, false, |_| true),
            vec![
                (v4a, Duration::ZERO),
                (v6a, Duration::from_millis(60)),
                (v4b, Duration::from_millis(120)),
                (v6b, Duration::from_millis(180)),
            ]
        );
        assert_eq!(
            dial_schedule(&addrs, true, |_| true),
            vec![
                (v6a, Duration::ZERO),
                (v4a, Duration::from_millis(60)),
                (v6b, Duration::from_millis(120)),
                (v4b, Duration::from_millis(180)),
            ]
        );
        assert_eq!(
            dial_schedule(&addrs, false, |addr| addr.is_ipv6()),
            vec![(v6a, Duration::ZERO), (v6b, Duration::from_millis(60))]
        );
        assert_eq!(dial_schedule(&addrs, true, |_| false), vec![]);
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
        fixture_with_cap(ifaces, None)
    }
    fn fixture_with_cap(
        ifaces: Vec<Interface>,
        cap: Option<(&str, u64)>,
    ) -> (tempfile::TempDir, Arc<Network>, Arc<Telemetry>, Arc<Server>) {
        let dir = tempfile::tempdir().unwrap();
        if let Some((name, bytes)) = cap {
            let caps = std::collections::BTreeMap::from([(name.to_owned(), bytes)]);
            let usage = serde_json::json!({"month": chrono::Local::now().format("%Y-%m").to_string(), "used": {}, "caps": caps});
            std::fs::write(
                dir.path().join("usage.json"),
                serde_json::to_vec(&usage).unwrap(),
            )
            .unwrap();
        }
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
    async fn established_relay_still_cuts_off_at_the_monthly_quota() {
        let (_dir, network, _stats, server) =
            fixture_with_cap(vec![loopback_iface("fixture")], Some(("fixture", 1)));
        let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (mut client, task) = establish(
            server,
            backend.local_addr().unwrap(),
            CancellationToken::new(),
        )
        .await;
        let (mut upstream, _) = backend.accept().await.unwrap();
        let iface = network.interfaces().remove(0);
        network.add_bytes(&iface, 1, 0);
        client.write_all(b"over quota").await.unwrap();
        let result = tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
        let mut byte = [0; 1];
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), upstream.read(&mut byte))
                .await
                .unwrap()
                .unwrap(),
            0
        );
        assert_eq!(network.snapshot()[0].used_bytes, 1);
        assert_eq!(network.snapshot()[0].active_flows, 0);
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
    }
}
