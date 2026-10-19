//! Epoch-isolated path admission, scoped authenticated proofs, fair leases and
//! a single durable monthly budget. No system network setting is modified.
mod budget;
mod health;
mod watch;

use crate::{
    dns,
    model::{Interface, LinkStatus, NetworkConfig},
    platform,
};
use budget::Budget;
use futures_util::{StreamExt, stream::FuturesUnordered};
use health::{Family, FamilyHealth, Phase};
use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    fs::File,
    io,
    net::{IpAddr, SocketAddr},
    path::Path,
    sync::{
        Arc, Mutex, MutexGuard, Weak,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
use tokio_util::sync::CancellationToken;

const CAPACITY_TTL: Duration = Duration::from_secs(300);
const RATE_WINDOW: Duration = Duration::from_secs(2);
const CONTROLLED_LOOPBACK: &str = "smartlb-controlled-loopback";
// DNS caches are process-wide; epochs must also be unique across isolated
// Network instances used by fixtures or an in-process engine restart.
static NEXT_EPOCH: AtomicU64 = AtomicU64::new(1);

pub struct Network {
    config: NetworkConfig,
    state: Mutex<State>,
    persist_lock: Mutex<()>,
    proof_clients: Mutex<BTreeMap<ProofClientKey, CachedProofClient>>,
    // Hold the exclusive usage owner lock throughout this engine's lifetime.
    _usage_lock: File,
}
type ProofClientKey = (String, u64, bool, String, Vec<SocketAddr>);
struct CachedProofClient {
    client: reqwest::Client,
    created: Instant,
}
#[derive(Debug)]
struct ProbeOutcome {
    successes: usize,
    total: usize,
    latency: f64,
    error: String,
}
impl ProbeOutcome {
    fn success(latency: f64) -> Self {
        Self {
            successes: 1,
            total: 1,
            latency,
            error: String::new(),
        }
    }
    fn failed(error: impl Into<String>) -> Self {
        Self {
            successes: 0,
            total: 1,
            latency: 0.0,
            error: error.into(),
        }
    }
}
#[derive(Debug)]
struct ProbeFailure(&'static str);
impl std::fmt::Display for ProbeFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}
impl std::error::Error for ProbeFailure {}
fn probe_failure(class: &'static str) -> io::Error {
    io::Error::new(
        if class == "timeout" {
            io::ErrorKind::TimedOut
        } else {
            io::ErrorKind::Other
        },
        ProbeFailure(class),
    )
}
fn probe_class(error: &io::Error) -> &'static str {
    error
        .get_ref()
        .and_then(|e| e.downcast_ref::<ProbeFailure>())
        .map_or(
            if error.kind() == io::ErrorKind::TimedOut {
                "timeout"
            } else {
                "interface"
            },
            |e| e.0,
        )
}
fn request_failure(error: reqwest::Error, body: bool) -> io::Error {
    if error.is_timeout() {
        return probe_failure("timeout");
    }
    let mut cause = std::error::Error::source(&error);
    while let Some(part) = cause {
        let text = part.to_string().to_ascii_lowercase();
        if ["certificate", "tls", "ssl", "handshake"]
            .iter()
            .any(|word| text.contains(word))
        {
            return probe_failure("tls");
        }
        cause = part.source();
    }
    probe_failure(if body || error.is_body() || error.is_decode() {
        "payload"
    } else {
        "interface"
    })
}
struct State {
    links: BTreeMap<String, Link>,
    budget: Budget,
    next_round: u64,
    sequence: u64,
    strategy: String,
    ssid: String,
}
struct Link {
    iface: Interface,
    fixture: bool,
    v4: FamilyHealth,
    v6: FamilyHealth,
    active: u64,
    connections: u64,
    up: u64,
    down: u64,
    bw_mbps: f64,
    capacity_at: Option<Instant>,
    rate_start: Instant,
    rate_bytes: u64,
    completed_start: Option<Instant>,
    completed_end: Option<Instant>,
    completed_bytes: u64,
    standby: bool,
    comparable_since: Option<Instant>,
}
impl Link {
    fn new(iface: Interface, fixture: bool, now: Instant) -> Self {
        let v4 = iface.ipv4.parse::<std::net::Ipv4Addr>().is_ok();
        let v6 = iface.ipv6.iter().any(|a| {
            a.split('%')
                .next()
                .and_then(|s| s.parse::<std::net::Ipv6Addr>().ok())
                .is_some_and(|a| !a.is_unicast_link_local())
        });
        Self {
            iface,
            fixture,
            v4: FamilyHealth::new(v4, fixture, now),
            v6: FamilyHealth::new(v6, fixture, now),
            active: 0,
            connections: 0,
            up: 0,
            down: 0,
            bw_mbps: 0.0,
            capacity_at: None,
            rate_start: now,
            rate_bytes: 0,
            completed_start: None,
            completed_end: None,
            completed_bytes: 0,
            standby: false,
            comparable_since: None,
        }
    }
    fn usable(&self, now: Instant) -> bool {
        self.v4.usable(now, self.fixture) || self.v6.usable(now, self.fixture)
    }
    fn family(&self, family: Family) -> &FamilyHealth {
        match family {
            Family::V4 => &self.v4,
            Family::V6 => &self.v6,
        }
    }
    fn family_mut(&mut self, family: Family) -> &mut FamilyHealth {
        match family {
            Family::V4 => &mut self.v4,
            Family::V6 => &mut self.v6,
        }
    }
    fn best_health(&self, now: Instant) -> &FamilyHealth {
        if self.v4.usable(now, self.fixture)
            && (!self.v6.usable(now, self.fixture) || self.v4.rtt() <= self.v6.rtt())
        {
            &self.v4
        } else if self.v6.usable(now, self.fixture) {
            &self.v6
        } else if self.v4.phase != Phase::Unavailable {
            &self.v4
        } else {
            &self.v6
        }
    }
    fn capacity(&self, now: Instant) -> Option<f64> {
        self.capacity_at
            .filter(|at| now.saturating_duration_since(*at) <= CAPACITY_TTL)
            .map(|_| self.bw_mbps)
    }
    fn measure_rate(&mut self, now: Instant) {
        let elapsed = now.saturating_duration_since(self.rate_start);
        if elapsed >= RATE_WINDOW {
            // Every flow contributes to one shared monotonic interval. Idle
            // samples do not pretend to measure a link's maximum capacity.
            if self.rate_bytes >= 64 * 1024 {
                self.set_capacity(
                    self.rate_bytes as f64 * 8.0 / elapsed.as_secs_f64() / 1e6,
                    now,
                );
            }
            self.rate_start = now;
            self.rate_bytes = 0;
        }
    }
    fn set_capacity(&mut self, mbps: f64, now: Instant) {
        if mbps.is_finite() && mbps > 0.0 {
            self.bw_mbps = if self.capacity(now).is_some() {
                self.bw_mbps * 0.65 + mbps * 0.35
            } else {
                mbps
            };
            self.capacity_at = Some(now);
        }
    }
}

/// Occupancy is owned by the caller until the entire flow/job work completes.
/// Dropping a stale incarnation can never decrement the replacement path.
pub struct PathLease {
    pub iface: Interface,
    owner: Weak<Network>,
}
impl Drop for PathLease {
    fn drop(&mut self) {
        if let Some(owner) = self.owner.upgrade()
            && let Some(link) = owner
                .lock()
                .links
                .get_mut(&self.iface.name)
                .filter(|l| l.iface.epoch == self.iface.epoch)
        {
            link.active = link.active.saturating_sub(1);
        }
    }
}

impl Network {
    pub fn new(config: NetworkConfig) -> io::Result<Arc<Self>> {
        if config.probe_timeout.is_zero()
            || config.probe_timeout > Duration::from_secs(30)
            || config.discovery_interval.is_zero()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid network timing",
            ));
        }
        if !valid_strategy(&config.strategy) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid network strategy",
            ));
        }
        let (budget, usage_lock) = Budget::load(&config.config_dir)?;
        let network = Arc::new(Self {
            state: Mutex::new(State {
                links: BTreeMap::new(),
                budget,
                next_round: 0,
                sequence: 0,
                strategy: config.strategy.clone(),
                ssid: String::new(),
            }),
            config,
            persist_lock: Mutex::new(()),
            proof_clients: Mutex::new(BTreeMap::new()),
            _usage_lock: usage_lock,
        });
        if let Some(interfaces) = &network.config.fixed_interfaces {
            network.refresh(interfaces.clone());
        }
        network.refresh_configuration();
        Ok(network)
    }
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
    }
    pub fn config_dir(&self) -> &Path {
        &self.config.config_dir
    }
    #[cfg(test)]
    pub(crate) fn set_fixture_admitted(&self, name: &str, admitted: bool) -> bool {
        let mut state = self.lock();
        let Some(link) = state.links.get_mut(name).filter(|l| l.fixture) else {
            return false;
        };
        let now = Instant::now();
        for h in [&mut link.v4, &mut link.v6] {
            if h.phase == Phase::Unavailable {
                continue;
            }
            h.admitted = admitted;
            h.phase = if admitted {
                Phase::Active
            } else {
                Phase::Probing
            };
            h.last_proof = admitted.then_some(now);
            h.last_checked = Some(now);
            h.inflight = false;
            h.reason = if admitted {
                "controlled fixture resumed"
            } else {
                "controlled fixture paused"
            }
            .into();
        }
        true
    }
    pub fn allow_loopback_tests(&self) -> bool {
        self.config.allow_loopback_tests
    }
    pub fn interfaces(&self) -> Vec<Interface> {
        self.lock()
            .links
            .values()
            .map(|l| l.iface.clone())
            .collect()
    }
    pub fn strategy(&self) -> String {
        self.lock().strategy.clone()
    }
    pub fn ssid(&self) -> String {
        self.lock().ssid.clone()
    }
    pub fn month(&self) -> String {
        let mut state = self.lock();
        state.budget.roll(&Budget::current_month());
        state.budget.month.clone()
    }
    pub fn persist(&self) -> io::Result<()> {
        // Serial saves keep snapshots ordered, without holding the shared path
        // state during fsync/rename or blocking health and transfer admission.
        let _writer = self.persist_lock.lock().unwrap_or_else(|p| p.into_inner());
        let budget = {
            let mut state = self.lock();
            state.budget.roll(&Budget::current_month());
            state.budget.clone()
        };
        budget.save(&self.config.config_dir)
    }
    fn refresh(&self, interfaces: Vec<Interface>) {
        let now = Instant::now();
        let mut state = self.lock();
        let mut names = HashSet::new();
        for mut iface in interfaces {
            if iface.index == 0 || iface.name.is_empty() || !names.insert(iface.name.clone()) {
                continue;
            }
            iface.dns.sort();
            iface.dns.dedup();
            iface.ipv6.sort();
            iface.ipv6.dedup();
            iface.epoch = 0;
            let fixture = self.config.allow_loopback_tests
                && self.config.fixed_interfaces.is_some()
                && loopback_interface(&iface);
            if loopback_interface(&iface) && !fixture {
                continue;
            }
            if fixture {
                iface.network = CONTROLLED_LOOPBACK.into();
            }
            let unchanged = state
                .links
                .get(&iface.name)
                .is_some_and(|current| same_incarnation(&current.iface, &iface));
            if unchanged {
                continue;
            }
            iface.epoch = NEXT_EPOCH.fetch_add(1, Ordering::Relaxed);
            state
                .links
                .insert(iface.name.clone(), Link::new(iface, fixture, now));
        }
        state.links.retain(|name, _| names.contains(name));
        state.ssid = state
            .links
            .values()
            .find_map(|l| ssid_from_signature(&l.iface.network))
            .unwrap_or_default();
        refresh_standby(&mut state, now);
        let live: HashSet<_> = state
            .links
            .values()
            .map(|l| (l.iface.name.clone(), l.iface.epoch))
            .collect();
        drop(state);
        self.proof_clients
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .retain(|(name, epoch, _, _, _), entry| {
                live.contains(&(name.clone(), *epoch))
                    && entry.created.elapsed() <= Duration::from_secs(300)
            });
    }
    fn refresh_configuration(&self) {
        let profiles = std::fs::read(self.config.config_dir.join("profiles.json"))
            .ok()
            .and_then(|b| serde_json::from_slice::<BTreeMap<String, serde_json::Value>>(&b).ok());
        let cap = std::fs::read_to_string(self.config.config_dir.join("cellcap-gb"))
            .ok()
            .and_then(|s| s.trim().parse::<f64>().ok())
            .filter(|v| v.is_finite() && *v >= 0.0)
            .map(|gb| (gb * 1024.0 * 1024.0 * 1024.0).min(u64::MAX as f64) as u64);
        let mut state = self.lock();
        state.budget.roll(&Budget::current_month());
        state.strategy = profiles
            .as_ref()
            .and_then(|all| all.get(&state.ssid))
            .and_then(|profile| profile.get("strategy"))
            .and_then(serde_json::Value::as_str)
            .filter(|strategy| valid_strategy(strategy))
            .unwrap_or(&self.config.strategy)
            .to_owned();
        // When absent, preserve migrated usage.json caps rather than silently
        // resetting an existing quota at startup.
        if let Some(cap) = cap {
            let names: Vec<_> = state
                .links
                .values()
                .filter(|l| l.iface.cellular)
                .map(|l| l.iface.name.clone())
                .collect();
            for name in names {
                state.budget.caps.insert(name, cap);
            }
        }
    }
    pub async fn run(self: Arc<Self>, cancel: CancellationToken) {
        let changed = Arc::new(tokio::sync::Notify::new());
        let watcher = self
            .config
            .fixed_interfaces
            .is_none()
            .then(|| tokio::spawn(watch::run(cancel.child_token(), changed.clone())));
        let fixed = self.config.fixed_interfaces.clone();
        self.run_inner(
            cancel.clone(),
            changed,
            move || {
                let fixed = fixed.clone();
                async move {
                    match fixed {
                        Some(interfaces) => Ok(interfaces),
                        None => platform::discover().await,
                    }
                }
            },
            |network, iface, family| async move { network.probe_round(&iface, family).await },
        )
        .await;
        if let Some(watcher) = watcher {
            let _ = watcher.await;
        }
    }
    async fn run_inner<D, DFut, P, PFut>(
        self: Arc<Self>,
        cancel: CancellationToken,
        changed: Arc<tokio::sync::Notify>,
        discover: D,
        probe: P,
    ) where
        D: Fn() -> DFut,
        DFut: std::future::Future<Output = io::Result<Vec<Interface>>> + Send + 'static,
        P: Fn(Arc<Network>, Interface, Family) -> PFut,
        PFut: std::future::Future<Output = ProbeOutcome> + Send + 'static,
    {
        let mut discovery = tokio::time::interval(self.config.discovery_interval);
        let mut tick = tokio::time::interval(Duration::from_millis(250));
        let mut persist = tokio::time::interval(Duration::from_secs(5));
        for timer in [&mut discovery, &mut tick, &mut persist] {
            timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        }
        let mut proofs = tokio::task::JoinSet::new();
        let mut discoveries = tokio::task::JoinSet::new();
        let mut saves = tokio::task::JoinSet::new();
        let mut discovery_requested = false;
        loop {
            tokio::select! {
                biased;
                _=cancel.cancelled()=>break,
                _=tick.tick()=> {
                    let now=Instant::now();
                    let work={
                        let mut state=self.lock(); state.budget.roll(&Budget::current_month());
                        for link in state.links.values_mut() {link.measure_rate(now);}
                        refresh_standby(&mut state,now);
                        let mut work=Vec::new();
                        let names:Vec<_>=state.links.keys().cloned().collect();
                        for name in names {
                            if state.budget.over(&name) {continue;}
                            for family in [Family::V4,Family::V6] {
                                let due=state.links.get(&name).is_some_and(|l|!l.fixture&&l.family(family).phase!=Phase::Unavailable&&!l.family(family).inflight&&l.family(family).next_probe<=now);
                                if !due {continue;}
                                state.next_round+=1; let round=state.next_round;
                                let link=state.links.get_mut(&name).unwrap(); link.family_mut(family).inflight=true;
                                work.push((link.iface.clone(),family,round));
                            }
                        }
                        work
                    };
                    for (iface,family,round) in work {
                        let check=probe(self.clone(),iface.clone(),family); let network=self.clone(); let child=cancel.child_token();
                        proofs.spawn(async move {let result=tokio::select! {biased; _=child.cancelled()=>None,result=check=>Some(result)}; if let Some(result)=result {network.observe(&iface,family,round,result,Instant::now());}});
                    }
                }
                _=persist.tick()=> {
                    if saves.is_empty() {let network=self.clone(); saves.spawn_blocking(move ||network.persist());}
                }
                Some(result)=saves.join_next(),if !saves.is_empty()=> {if !matches!(result,Ok(Ok(()))) {eprintln!("smartlbd-rust ev=usage_persist_failed");}}
                Some(_)=proofs.join_next(),if !proofs.is_empty()=>{}
                Some(_)=discoveries.join_next(),if !discoveries.is_empty()=>{}
                _=discovery.tick()=>{discovery_requested=true;}
                _=changed.notified()=>{discovery_requested=true;}
            }
            if discovery_requested && discoveries.is_empty() {
                discovery_requested = false;
                let read = discover();
                let network = self.clone();
                let child = cancel.child_token();
                discoveries.spawn(async move {
                    let result =
                        tokio::select! {biased; _=child.cancelled()=>return,result=read=>result};
                    let _ = tokio::task::spawn_blocking(move || {
                        if let Ok(interfaces) = result {
                            network.refresh(interfaces);
                        }
                        network.refresh_configuration();
                    })
                    .await;
                });
            }
        }
        discoveries.abort_all();
        proofs.abort_all();
        while discoveries.join_next().await.is_some() {}
        while proofs.join_next().await.is_some() {}
        while saves.join_next().await.is_some() {}
        let network = self.clone();
        let _ = tokio::task::spawn_blocking(move || network.persist()).await;
    }
    fn observe(
        &self,
        iface: &Interface,
        family: Family,
        round: u64,
        result: ProbeOutcome,
        now: Instant,
    ) {
        let ProbeOutcome {
            successes,
            total,
            latency,
            error,
        } = result;
        let mut state = self.lock();
        if let Some(link) = state
            .links
            .get_mut(&iface.name)
            .filter(|l| l.iface.epoch == iface.epoch)
        {
            let h = link.family_mut(family);
            if round > h.last_round && successes == 0 {
                h.last_probe_error = error;
            }
            h.observe(round, successes, total, latency, now);
        }
        refresh_standby(&mut state, now);
    }
    async fn probe_round(self: &Arc<Self>, iface: &Interface, family: Family) -> ProbeOutcome {
        let results = FuturesUnordered::new();
        for target in PROOF_TARGETS {
            results.push(self.proof(iface, family, target));
        }
        first_success(results).await
    }
    async fn proof(
        self: &Arc<Self>,
        iface: &Interface,
        family: Family,
        target: &ProofTarget,
    ) -> io::Result<f64> {
        let start = Instant::now();
        tokio::time::timeout(self.config.probe_timeout, async {
            let real_index = std::ffi::CString::new(iface.name.as_str())
                .ok()
                .map(|name| unsafe { libc::if_nametoindex(name.as_ptr()) })
                .unwrap_or(0);
            if real_index != iface.index {
                return Err(probe_failure("interface"));
            }
            let addrs = dns::resolve_on_interface_family(
                iface,
                target.host,
                443,
                self.config.probe_timeout,
                family == Family::V6,
            )
            .await
            .map_err(|error| {
                probe_failure(if error.kind() == io::ErrorKind::TimedOut {
                    "timeout"
                } else {
                    "dns"
                })
            })?;
            let addrs: Vec<_> = addrs
                .into_iter()
                .filter(|addr| {
                    public_internet_address(addr.ip()) && addr.is_ipv6() == (family == Family::V6)
                })
                .collect();
            if addrs.is_empty() {
                return Err(probe_failure("dns"));
            }
            let source = match family {
                Family::V4 => iface.ipv4.parse::<IpAddr>().ok(),
                Family::V6 => iface
                    .ipv6
                    .iter()
                    .filter_map(|s| s.split('%').next()?.parse::<IpAddr>().ok())
                    .find(|ip| public_internet_address(*ip)),
            };
            let client = self
                .proof_client(iface, family, target.host, addrs, source)
                .await?;
            let url = format!(
                "https://{}{}{}smartlb={}",
                target.host,
                target.path,
                if target.path.contains('?') { "&" } else { "?" },
                uuid::Uuid::new_v4().simple()
            );
            self.fetch_payload(iface, client, &url, target.body).await?;
            Ok(start.elapsed().as_secs_f64() * 1000.0)
        })
        .await
        .map_err(|_| probe_failure("timeout"))?
    }
    fn proof_client_builder(
        &self,
        iface: &Interface,
        host: &str,
        addrs: &[SocketAddr],
        source: Option<IpAddr>,
    ) -> reqwest::ClientBuilder {
        let mut builder = reqwest::Client::builder()
            .no_proxy()
            .interface(&iface.name)
            .resolve_to_addrs(host, addrs)
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(self.config.probe_timeout)
            .read_timeout(self.config.probe_timeout)
            .timeout(self.config.probe_timeout)
            .pool_max_idle_per_host(0)
            .http1_only()
            .min_tls_version(reqwest::tls::Version::TLS_1_2);
        if let Some(source) = source {
            builder = builder.local_address(source);
        }
        builder
    }
    async fn proof_client(
        self: &Arc<Self>,
        iface: &Interface,
        family: Family,
        host: &str,
        addrs: Vec<SocketAddr>,
        source: Option<IpAddr>,
    ) -> io::Result<reqwest::Client> {
        let key = (
            iface.name.clone(),
            iface.epoch,
            family == Family::V6,
            host.to_owned(),
            addrs.clone(),
        );
        if let Some(client) = self
            .proof_clients
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&key)
            .filter(|entry| entry.created.elapsed() <= Duration::from_secs(300))
            .map(|entry| entry.client.clone())
        {
            return Ok(client);
        }
        // Cache TLS configuration only. Scoped DNS, socket and authenticated
        // payload remain fresh; idle connection pooling is explicitly disabled.
        let client =
            platform::build_http_client(self.proof_client_builder(iface, host, &addrs, source))
                .await
                .map_err(|_| probe_failure("tls"))?;
        self.remember_proof_client(iface, key, client.clone());
        Ok(client)
    }
    fn remember_proof_client(
        &self,
        iface: &Interface,
        key: ProofClientKey,
        client: reqwest::Client,
    ) {
        let current = self
            .lock()
            .links
            .get(&iface.name)
            .is_some_and(|l| l.iface.epoch == iface.epoch);
        if !current {
            return;
        }
        let mut cache = self.proof_clients.lock().unwrap_or_else(|p| p.into_inner());
        cache.retain(|old, entry| {
            entry.created.elapsed() <= Duration::from_secs(300)
                && !(old.0 == key.0
                    && old.1 == key.1
                    && old.2 == key.2
                    && old.3 == key.3
                    && old.4 != key.4)
        });
        if cache.len() >= 32
            && let Some(old) = cache
                .iter()
                .min_by_key(|(_, entry)| entry.created)
                .map(|(key, _)| key.clone())
        {
            cache.remove(&old);
        }
        cache.insert(
            key,
            CachedProofClient {
                client,
                created: Instant::now(),
            },
        );
    }
    async fn fetch_payload(
        &self,
        iface: &Interface,
        client: reqwest::Client,
        url: &str,
        expected: &str,
    ) -> io::Result<()> {
        let mut response = client
            .get(url)
            .header("Accept-Encoding", "identity")
            .header("Cache-Control", "no-cache, no-store")
            .header("User-Agent", "smartlbd-health/3")
            .send()
            .await
            .map_err(|error| request_failure(error, false))?;
        if response.status() != reqwest::StatusCode::OK
            || response
                .headers()
                .get("Content-Encoding")
                .is_some_and(|v| v != "identity")
        {
            return Err(probe_failure("payload"));
        }
        let mut body = Vec::with_capacity(expected.len());
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|error| request_failure(error, true))?
        {
            self.add_probe_bytes(iface, 0, chunk.len() as u64);
            if body.len() + chunk.len() > expected.len() {
                return Err(probe_failure("payload"));
            }
            body.extend_from_slice(&chunk);
        }
        if body != expected.as_bytes() {
            return Err(probe_failure("payload"));
        }
        Ok(())
    }
    pub fn acquire(
        self: &Arc<Self>,
        strategy: &str,
        bulk: bool,
        excluded: &[String],
    ) -> Option<PathLease> {
        let now = Instant::now();
        let mut state = self.lock();
        state.budget.roll(&Budget::current_month());
        refresh_standby(&mut state, now);
        let strategy = if valid_strategy(strategy) {
            strategy
        } else {
            &state.strategy
        };
        let mut candidates: Vec<_> = state
            .links
            .values()
            .filter(|l| {
                l.usable(now)
                    && !state.budget.over(&l.iface.name)
                    && !excluded.contains(&l.iface.name)
                    && (bulk || !l.standby)
            })
            .map(|l| (l.iface.name.clone(), weight(l, strategy, now), l.active))
            .collect();
        // Standby is a quality preference. If all preferred paths are excluded
        // or unavailable, retain a proven healthy alternate for failover.
        if candidates.is_empty() && !bulk {
            candidates = state
                .links
                .values()
                .filter(|l| {
                    l.usable(now)
                        && !state.budget.over(&l.iface.name)
                        && !excluded.contains(&l.iface.name)
                })
                .map(|l| (l.iface.name.clone(), weight(l, strategy, now), l.active))
                .collect();
        }
        if candidates.is_empty() {
            return None;
        }
        // Unknown links receive bounded exploration weight, never zero. Weight
        // ratios are capped so no measured result starves an admitted path.
        let max = candidates.iter().map(|(_, w, _)| *w).fold(0.0, f64::max);
        for (_, w, _) in &mut candidates {
            *w = w.max(max / if bulk { 32.0 } else { 16.0 });
        }
        state.sequence = state.sequence.wrapping_add(1);
        let turn = state.sequence as usize % candidates.len();
        candidates.rotate_left(turn);
        let exploration = if state.sequence.is_multiple_of(16) {
            candidates
                .iter()
                .filter(|(name, _, _)| {
                    state
                        .links
                        .get(name)
                        .is_some_and(|link| link.capacity(now).is_none())
                })
                .min_by_key(|(_, _, active)| *active)
                .map(|(name, _, _)| name.clone())
        } else {
            None
        };
        let selected = exploration.or_else(|| {
            candidates
                .iter()
                .min_by(|a, b| ((a.2 as f64 + 1.0) / a.1).total_cmp(&((b.2 as f64 + 1.0) / b.1)))
                .map(|(name, _, _)| name.clone())
        })?;
        let link = state.links.get_mut(&selected)?;
        link.active += 1;
        link.connections += 1;
        Some(PathLease {
            iface: link.iface.clone(),
            owner: Arc::downgrade(self),
        })
    }
    pub fn validate(&self, iface: &Interface, _bulk: bool) -> bool {
        self.can_transfer(iface)
    }
    pub fn can_transfer(&self, iface: &Interface) -> bool {
        let mut state = self.lock();
        state.budget.roll(&Budget::current_month());
        !state.budget.over(&iface.name)
            && state
                .links
                .get(&iface.name)
                .is_some_and(|l| l.iface.epoch == iface.epoch && l.usable(Instant::now()))
    }
    pub fn validate_addr(&self, iface: &Interface, addr: SocketAddr, _bulk: bool) -> bool {
        let mut state = self.lock();
        state.budget.roll(&Budget::current_month());
        if state.budget.over(&iface.name) {
            return false;
        }
        state
            .links
            .get(&iface.name)
            .filter(|l| l.iface.epoch == iface.epoch)
            .is_some_and(|l| {
                l.family(if addr.is_ipv6() {
                    Family::V6
                } else {
                    Family::V4
                })
                .usable(Instant::now(), l.fixture)
            })
    }
    pub fn connected(&self, iface: &Interface) {
        if let Some(link) = self
            .lock()
            .links
            .get_mut(&iface.name)
            .filter(|l| l.iface.epoch == iface.epoch)
        {
            let now = Instant::now();
            link.v4.canary = Some(now);
            link.v6.canary = Some(now);
        }
    }
    pub fn failed(&self, iface: &Interface, dst: &str, error: &io::Error) {
        let now = Instant::now();
        let family = dst
            .parse::<IpAddr>()
            .ok()
            .map(|ip| if ip.is_ipv6() { Family::V6 } else { Family::V4 });
        let physical_hard = error
            .raw_os_error()
            .is_some_and(|e| [libc::ENETDOWN, libc::ENXIO].contains(&e));
        let family_hard = family.is_some()
            && (error
                .raw_os_error()
                .is_some_and(|e| [libc::ENETUNREACH, libc::EADDRNOTAVAIL].contains(&e))
                || error.kind() == io::ErrorKind::AddrNotAvailable);
        // A DNS transport failure has no destination family attribution and
        // cannot quarantine a separately proven family. Physical removal can.
        let hard = physical_hard || family_hard;
        let mut state = self.lock();
        let dispatched_round = state.next_round;
        if let Some(link) = state
            .links
            .get_mut(&iface.name)
            .filter(|l| l.iface.epoch == iface.epoch)
        {
            for f in [Family::V4, Family::V6] {
                if family.is_some_and(|known| known != f) {
                    continue;
                }
                let health = link.family_mut(f);
                if health.phase == Phase::Unavailable {
                    continue;
                }
                if hard {
                    if health.phase != Phase::Quarantined
                        || health.until.is_none_or(|until| now >= until)
                    {
                        health.last_round = health.last_round.max(dispatched_round);
                        health.last_probe_error = "interface".into();
                        health.quarantine(now, "hard local bound-path failure");
                    }
                } else {
                    if health.phase != Phase::Quarantined {
                        let earliest = health
                            .last_checked
                            .map_or(now, |last| last + Duration::from_secs(1));
                        health.next_probe = health.next_probe.min(now.max(earliest));
                    }
                    if !matches!(health.phase, Phase::Quarantined | Phase::Recovering) {
                        health.reason = "destination failure; independent proof requested".into();
                    }
                }
            }
        }
    }
    pub fn add_bytes(&self, iface: &Interface, up: u64, down: u64) {
        self.account(iface, up, down, false);
    }
    pub fn add_probe_bytes(&self, iface: &Interface, up: u64, down: u64) {
        self.account(iface, up, down, true);
    }
    fn account(&self, iface: &Interface, up: u64, down: u64, probe: bool) {
        let now = Instant::now();
        let mut state = self.lock();
        state.budget.roll(&Budget::current_month());
        // Physically consumed bytes remain chargeable even if an epoch changed
        // while an old flow completed. They must not affect new path capacity.
        state.budget.add(&iface.name, up.saturating_add(down));
        if let Some(link) = state
            .links
            .get_mut(&iface.name)
            .filter(|l| l.iface.epoch == iface.epoch)
            && !probe
        {
            link.up = link.up.saturating_add(up);
            link.down = link.down.saturating_add(down);
            link.rate_bytes = link.rate_bytes.saturating_add(up.saturating_add(down));
            link.measure_rate(now);
        }
    }
    pub fn record_capacity(&self, iface: &Interface, bytes: u64, elapsed: Duration) {
        if bytes == 0 || elapsed.is_zero() {
            return;
        }
        let now = Instant::now();
        let start = now.checked_sub(elapsed).unwrap_or(now);
        if let Some(link) = self
            .lock()
            .links
            .get_mut(&iface.name)
            .filter(|l| l.iface.epoch == iface.epoch)
        {
            link.completed_start = Some(link.completed_start.map_or(start, |old| old.min(start)));
            link.completed_end = Some(now);
            link.completed_bytes = link.completed_bytes.saturating_add(bytes);
            let common = now.saturating_duration_since(link.completed_start.unwrap());
            // Aggregate bytes across overlapping and staggered jobs over the
            // union interval, rather than adding per-stream rates.
            if common >= Duration::from_millis(500) {
                link.set_capacity(
                    link.completed_bytes as f64 * 8.0 / common.as_secs_f64() / 1e6,
                    now,
                );
                link.completed_start = None;
                link.completed_end = None;
                link.completed_bytes = 0;
            }
        }
    }
    pub fn snapshot(&self) -> Vec<LinkStatus> {
        let now = Instant::now();
        let mut state = self.lock();
        state.budget.roll(&Budget::current_month());
        refresh_standby(&mut state, now);
        let total_bytes: u64 = state
            .links
            .values()
            .map(|l| l.up.saturating_add(l.down))
            .fold(0, u64::saturating_add);
        let total_connections: u64 = state.links.values().map(|l| l.connections).sum();
        let total_weight: f64 = state
            .links
            .values()
            .filter(|l| l.usable(now) && !state.budget.over(&l.iface.name) && !l.standby)
            .map(|l| weight(l, &state.strategy, now))
            .sum();
        state.links.values().map(|link| {
            let h = link.best_health(now); let over = state.budget.over(&link.iface.name); let usable = link.usable(now); let eligible = usable && !over && !link.standby;
            let stale = h.admitted && !usable;
            let reason = if over { "monthly data cap reached".into() } else if stale { "authenticated payload proof expired; awaiting fresh round".into() } else if link.standby { "healthy standby: latency/jitter worse than preferred path; usable for bulk and failover".into() } else { h.reason.clone() };
            LinkStatus { iface: link.iface.clone(), health: if stale { "probing".into() } else { h.phase.label().into() }, reason,
                sample_age_ms: age(h.last_checked, now), proof_age_ms: age(h.last_proof, now), last_round_id: link.v4.last_round.max(link.v6.last_round), next_probe_ms: h.next_probe.saturating_duration_since(now).as_millis() as u64, retry_after_ms: h.until.map_or(0, |until| until.saturating_duration_since(now).as_millis() as u64),
                rtt_ms: h.rtt(), jitter_ms: h.jitter(), loss: h.loss(), score: weight(link, &state.strategy, now), samples: h.samples.len(), bw_mbps: link.capacity(now).unwrap_or(0.0), bandwidth_known: link.capacity(now).is_some(), bandwidth_age_ms: age(link.capacity_at, now),
                quarantined: !usable && (link.v4.phase == Phase::Quarantined || link.v6.phase == Phase::Quarantined), standby: link.standby, eligible, bulk_eligible: usable && !over, active_flows: link.active,
                used_bytes: state.budget.used.get(&link.iface.name).copied().unwrap_or(0), cap_bytes: state.budget.caps.get(&link.iface.name).copied().unwrap_or(0), up_bytes: link.up, down_bytes: link.down,
                share_pct: if eligible && total_weight > 0.0 {weight(link, &state.strategy, now) / total_weight * 100.0} else {0.0}, bytes_share_pct: (total_bytes > 0).then(|| (link.up.saturating_add(link.down)) as f64 / total_bytes as f64 * 100.0), conn_share_pct: (total_connections > 0).then(|| link.connections as f64 / total_connections as f64 * 100.0), ipv4_health: family_label(&link.v4, link.fixture, now), ipv6_health: family_label(&link.v6, link.fixture, now), ipv4_proof_age_ms: age(link.v4.last_proof, now), ipv6_proof_age_ms: age(link.v6.last_proof, now), ipv4_probe_error: link.v4.last_probe_error.clone(), ipv6_probe_error: link.v6.last_probe_error.clone() }
        }).collect()
    }
}
async fn first_success<F: std::future::Future<Output = io::Result<f64>>>(
    mut results: FuturesUnordered<F>,
) -> ProbeOutcome {
    let mut errors = BTreeSet::new();
    while let Some(result) = results.next().await {
        match result {
            Ok(latency) => return ProbeOutcome::success(latency),
            Err(error) => {
                errors.insert(probe_class(&error));
            }
        }
    }
    ProbeOutcome::failed(if errors.is_empty() {
        "interface".into()
    } else {
        errors.into_iter().collect::<Vec<_>>().join("+")
    })
}
fn valid_strategy(value: &str) -> bool {
    ["balanced", "bandwidth", "latency", "stability"].contains(&value)
}
fn family_label(h: &FamilyHealth, fixture: bool, now: Instant) -> String {
    if h.admitted && !h.usable(now, fixture) {
        "stale".into()
    } else {
        h.phase.label().into()
    }
}
fn age(value: Option<Instant>, now: Instant) -> i64 {
    value.map_or(-1, |at| {
        now.saturating_duration_since(at)
            .as_millis()
            .min(i64::MAX as u128) as i64
    })
}
fn same_incarnation(a: &Interface, b: &Interface) -> bool {
    let mut a = a.clone();
    a.epoch = 0;
    a == *b
}
fn loopback_interface(iface: &Interface) -> bool {
    let mut ips = iface
        .ipv6
        .iter()
        .filter_map(|s| s.split('%').next()?.parse::<IpAddr>().ok())
        .collect::<Vec<_>>();
    if let Ok(ip) = iface.ipv4.parse::<IpAddr>() {
        ips.push(ip);
    }
    !ips.is_empty() && ips.iter().all(IpAddr::is_loopback)
}
fn ssid_from_signature(signature: &str) -> Option<String> {
    signature
        .split(';')
        .find_map(|part| {
            part.trim()
                .strip_prefix("SSID :")
                .map(|s| s.trim().to_owned())
        })
        .filter(|s| !s.is_empty())
}
fn weight(link: &Link, strategy: &str, now: Instant) -> f64 {
    let h = link.best_health(now);
    let capacity = link.capacity(now).unwrap_or(2.0).clamp(0.1, 10000.0);
    let latency = h.rtt().max(5.0);
    let reliability = (1.0 - h.loss()).max(0.05);
    (match strategy {
        "bandwidth" => capacity,
        "latency" => 1000.0 / latency,
        "stability" => 1000.0 / (latency + h.jitter() * 2.0 + h.loss() * 1000.0),
        _ => capacity.sqrt() * (50.0 / latency).sqrt(),
    }) * reliability
}
fn refresh_standby(state: &mut State, now: Instant) {
    let healthy: Vec<_> = state
        .links
        .values()
        .filter(|l| l.usable(now) && !state.budget.over(&l.iface.name))
        .map(|l| {
            let h = l.best_health(now);
            (
                l.iface.name.clone(),
                h.rtt(),
                h.jitter(),
                h.rtt().max(5.0) + h.jitter() * 2.0 + h.loss() * 1000.0,
            )
        })
        .collect();
    let best = healthy
        .iter()
        .map(|(_, rtt, _, _)| *rtt)
        .filter(|rtt| *rtt > 0.0)
        .fold(f64::INFINITY, f64::min);
    // Absolute jitter thresholds and recovery hysteresis can otherwise bench
    // every usable link. Choose one current preferred path by measured quality,
    // and admit it immediately even if it was the previous standby. Quota and
    // authenticated health are already required by the candidate set.
    let preferred = healthy
        .iter()
        .min_by(|a, b| a.3.total_cmp(&b.3).then_with(|| a.1.total_cmp(&b.1)))
        .map(|(name, _, _, _)| name);
    for link in state.links.values_mut() {
        if healthy.len() < 2
            || !best.is_finite()
            || preferred.is_some_and(|name| *name == link.iface.name)
            || !healthy
                .iter()
                .any(|(name, _, _, _)| *name == link.iface.name)
        {
            link.standby = false;
            link.comparable_since = None;
            continue;
        }
        let h = link.best_health(now);
        let comparable = h.rtt() <= (best * 3.0).max(best + 120.0) && h.jitter() <= 250.0;
        if !comparable {
            link.standby = true;
            link.comparable_since = None;
        } else if link.standby {
            let since = link.comparable_since.get_or_insert(now);
            if now.saturating_duration_since(*since) >= Duration::from_secs(5) {
                link.standby = false;
                link.comparable_since = None;
            }
        }
    }
}
fn public_internet_address(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            !(v4.is_unspecified()
                || v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_documentation()
                || o[0] == 0
                || o[0] >= 240
                || (o[0] == 100 && (64..=127).contains(&o[1]))
                || (o[0] == 198 && (o[1] == 18 || o[1] == 19)))
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            !v6.is_unspecified()
                && !v6.is_loopback()
                && !v6.is_multicast()
                && !v6.is_unique_local()
                && !v6.is_unicast_link_local()
                && !(s[0] == 0x2001 && s[1] == 0xdb8)
                && s[0] & 0xffc0 != 0xfec0
                && v6.to_ipv4_mapped().is_none()
        }
    }
}
struct ProofTarget {
    host: &'static str,
    path: &'static str,
    body: &'static str,
}
const GOOGLE_BODY: &str = "Google is built by a large team of engineers, designers, researchers, robots, and others in many different sites across the globe. It is updated continuously, and built with more tools and technologies than we can shake a stick at. If you'd like to help us out, see careers.google.com.\n";
const ZERO_BODY: &str = concat!(
    "00000000000000000000000000000000",
    "00000000000000000000000000000000"
);
static PROOF_TARGETS: &[ProofTarget] = &[
    ProofTarget {
        host: "speed.cloudflare.com",
        path: "/__down?bytes=64",
        body: ZERO_BODY,
    },
    ProofTarget {
        host: "www.google.com",
        path: "/humans.txt",
        body: GOOGLE_BODY,
    },
];

#[cfg(test)]
mod tests {
    use super::*;
    fn iface(name: &str) -> Interface {
        Interface {
            name: name.into(),
            hardware_port: "controlled fixture".into(),
            index: 1,
            ipv4: "127.0.0.1".into(),
            ipv6: vec!["::1".into()],
            gateway: "".into(),
            dns: vec![],
            network: "".into(),
            epoch: 0,
            cellular: false,
        }
    }
    fn fixture(ifs: Vec<Interface>) -> (tempfile::TempDir, Arc<Network>) {
        let dir = tempfile::tempdir().unwrap();
        let mut config = NetworkConfig::new(dir.path().into());
        config.allow_loopback_tests = true;
        config.fixed_interfaces = Some(ifs);
        let network = Network::new(config).unwrap();
        (dir, network)
    }
    struct TlsFixture {
        url: String,
        cert: reqwest::Certificate,
        task: tokio::task::JoinHandle<()>,
        accepted: Arc<AtomicU64>,
    }
    impl Drop for TlsFixture {
        fn drop(&mut self) {
            self.task.abort();
        }
    }
    impl TlsFixture {
        async fn new() -> Self {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            use tokio_rustls::{
                TlsAcceptor,
                rustls::{
                    self,
                    pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer},
                },
            };
            let rcgen::CertifiedKey { cert, signing_key } =
                rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
            let trusted = reqwest::Certificate::from_der(cert.der()).unwrap();
            let config = rustls::ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(
                    vec![cert.der().clone()],
                    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(signing_key.serialize_der())),
                )
                .unwrap();
            let acceptor = TlsAcceptor::from(Arc::new(config));
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let accepted = Arc::new(AtomicU64::new(0));
            let counter = accepted.clone();
            let task = tokio::spawn(async move {
                let mut clients = tokio::task::JoinSet::new();
                loop {
                    tokio::select! {
                        result = listener.accept() => { let Ok((stream,_)) = result else {break}; counter.fetch_add(1,Ordering::SeqCst); let acceptor = acceptor.clone(); clients.spawn(async move {
                            let Ok(mut stream) = acceptor.accept(stream).await else {return};
                            loop { let mut request = vec![0; 8192]; let Ok(n) = stream.read(&mut request).await else {return}; if n==0 {return;} let path = String::from_utf8_lossy(&request[..n]); let keep=path.starts_with("GET /keep ");
                            let response = if path.starts_with("GET /blackhole ") { tokio::time::sleep(Duration::from_secs(10)).await; return; }
                            else if path.starts_with("GET /redirect ") { "HTTP/1.1 302 Found\r\nLocation: https://localhost/ok\r\nContent-Length: 0\r\nConnection: close\r\n\r\n" }
                            else if path.starts_with("GET /partial ") { "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\npr" }
                            else if path.starts_with("GET /wrong ") { "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nwrong" }
                            else if path.starts_with("GET /oversized ") { "HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nproofx" }
                            else if path.starts_with("GET /slow ") { let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\n").await; tokio::time::sleep(Duration::from_millis(2100)).await; "proof" }
                            else if keep { "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: keep-alive\r\n\r\nproof" }
                            else { "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nproof" };
                            if stream.write_all(response.as_bytes()).await.is_err() {return;}
                            if !keep {let _=stream.shutdown().await; return;} }
                        }); },
                        Some(_) = clients.join_next(), if !clients.is_empty() => {}
                    }
                }
            });
            Self {
                url: format!("https://localhost:{port}"),
                cert: trusted,
                task,
                accepted,
            }
        }
        fn client(&self, trusted: bool, deadline: Duration) -> reqwest::Client {
            let mut builder = reqwest::Client::builder()
                .no_proxy()
                .resolve(
                    "localhost",
                    SocketAddr::new("127.0.0.1".parse().unwrap(), 0),
                )
                .redirect(reqwest::redirect::Policy::none())
                .timeout(deadline)
                .http1_only()
                .pool_max_idle_per_host(0);
            #[cfg(target_os = "macos")]
            {
                builder = builder.interface("lo0");
            }
            #[cfg(target_os = "linux")]
            {
                builder = builder.interface("lo");
            }
            if trusted {
                builder = builder.add_root_certificate(self.cert.clone());
            }
            builder.build().unwrap()
        }
    }
    #[tokio::test]
    async fn cached_tls_configuration_still_uses_a_fresh_connection_for_each_payload() {
        let (_dir, n) = fixture(vec![iface("one")]);
        let one = n.interfaces().remove(0);
        let server = TlsFixture::new().await;
        let mut bound = one.clone();
        #[cfg(target_os = "macos")]
        {
            bound.name = "lo0".into();
        }
        #[cfg(target_os = "linux")]
        {
            bound.name = "lo".into();
        }
        let addr = SocketAddr::new(
            "127.0.0.1".parse().unwrap(),
            url::Url::parse(&server.url).unwrap().port().unwrap(),
        );
        let client = platform::build_http_client(
            n.proof_client_builder(&bound, "localhost", &[addr], Some(addr.ip()))
                .add_root_certificate(server.cert.clone()),
        )
        .await
        .unwrap();
        for expected in 1..=2 {
            n.fetch_payload(
                &one,
                client.clone(),
                &format!("{}/keep", server.url),
                "proof",
            )
            .await
            .unwrap();
            assert_eq!(server.accepted.load(Ordering::SeqCst), expected);
        }
        for host in 0..40 {
            n.remember_proof_client(
                &one,
                (
                    one.name.clone(),
                    one.epoch,
                    false,
                    format!("host{host}.fixture"),
                    vec![addr],
                ),
                client.clone(),
            );
        }
        assert_eq!(n.proof_clients.lock().unwrap().len(), 32);
        let key = (
            one.name.clone(),
            one.epoch,
            false,
            "replaced.fixture".into(),
            vec![addr],
        );
        n.remember_proof_client(&one, key.clone(), client.clone());
        let mut changed_key = key.clone();
        changed_key.4[0].set_port(if addr.port() == 65535 {
            65534
        } else {
            addr.port() + 1
        });
        n.remember_proof_client(&one, changed_key, client.clone());
        assert!(!n.proof_clients.lock().unwrap().contains_key(&key));
        {
            let mut cache = n.proof_clients.lock().unwrap();
            for entry in cache.values_mut() {
                entry.created = Instant::now() - Duration::from_secs(301);
            }
        }
        n.refresh(n.interfaces());
        assert!(n.proof_clients.lock().unwrap().is_empty());
        n.remember_proof_client(&one, key, client);
        let mut changed = one.clone();
        changed.dns.push("127.0.0.53".into());
        n.refresh(vec![changed]);
        assert!(n.proof_clients.lock().unwrap().is_empty());
    }
    #[tokio::test]
    async fn authenticated_complete_payload_accepts_between_two_and_five_seconds() {
        let (_dir, n) = fixture(vec![iface("one")]);
        let one = n.interfaces().remove(0);
        let server = TlsFixture::new().await;
        let start = Instant::now();
        n.fetch_payload(
            &one,
            server.client(true, Duration::from_secs(5)),
            &format!("{}/slow", server.url),
            "proof",
        )
        .await
        .unwrap();
        assert!(start.elapsed() >= Duration::from_secs(2));
        assert!(start.elapsed() < Duration::from_secs(5));
        assert_eq!(n.snapshot()[0].down_bytes, 0);
        assert_eq!(n.snapshot()[0].used_bytes, 5);
    }
    #[tokio::test]
    async fn tls_proof_rejects_untrusted_redirect_partial_wrong_and_blackhole() {
        let (_dir, n) = fixture(vec![iface("one")]);
        let one = n.interfaces().remove(0);
        let server = TlsFixture::new().await;
        for path in ["wrong", "partial", "redirect", "oversized", "blackhole"] {
            let start = Instant::now();
            let error = n
                .fetch_payload(
                    &one,
                    server.client(true, Duration::from_millis(350)),
                    &format!("{}/{path}", server.url),
                    "proof",
                )
                .await
                .unwrap_err();
            assert_eq!(
                probe_class(&error),
                if path == "blackhole" {
                    "timeout"
                } else {
                    "payload"
                },
                "{path}"
            );
            assert!(start.elapsed() < Duration::from_secs(2));
        }
        let error = n
            .fetch_payload(
                &one,
                server.client(false, Duration::from_secs(1)),
                &format!("{}/ok", server.url),
                "proof",
            )
            .await
            .unwrap_err();
        assert_eq!(probe_class(&error), "tls");
    }
    #[tokio::test]
    async fn one_authenticated_provider_admits_without_waiting_for_blackholed_peer() {
        let (_dir, n) = fixture(vec![iface("one")]);
        let one = n.interfaces().remove(0);
        let server = TlsFixture::new().await;
        let results = FuturesUnordered::new();
        for path in ["blackhole", "ok"] {
            let network = n.clone();
            let iface = one.clone();
            let url = format!("{}/{path}", server.url);
            let client = server.client(true, Duration::from_secs(5));
            results.push(async move {
                let start = Instant::now();
                network.fetch_payload(&iface, client, &url, "proof").await?;
                Ok(start.elapsed().as_secs_f64() * 1000.0)
            });
        }
        let start = Instant::now();
        let outcome = first_success(results).await;
        let (ok, total, latency) = (outcome.successes, outcome.total, outcome.latency);
        assert_eq!((ok, total), (1, 1));
        assert!(start.elapsed() < Duration::from_secs(1));
        let mut h = FamilyHealth::new(true, false, Instant::now());
        for round in 1..=3 {
            h.observe(round, ok, total, latency, Instant::now());
        }
        assert!(h.usable(Instant::now(), false));
        assert_eq!(h.bad, 0);
        assert_eq!(h.samples.len(), 3);
    }
    #[test]
    fn unknown_capacity_is_explored_without_claiming_zero_bandwidth_is_dead() {
        let (_dir, n) = fixture(vec![iface("known"), iface("unknown")]);
        {
            n.lock()
                .links
                .get_mut("known")
                .unwrap()
                .set_capacity(1000.0, Instant::now());
        }
        let mut unknown = 0;
        for _ in 0..64 {
            if n.acquire("bandwidth", true, &[]).unwrap().iface.name == "unknown" {
                unknown += 1;
            }
        }
        assert!((4..=8).contains(&unknown), "{unknown}");
        assert!(
            !n.snapshot()
                .iter()
                .find(|l| l.iface.name == "unknown")
                .unwrap()
                .bandwidth_known
        );
    }
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn slow_discovery_and_notification_bursts_do_not_starve_proofs_or_persistence() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        struct Active(Arc<AtomicUsize>);
        impl Drop for Active {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::SeqCst);
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let mut config = NetworkConfig::new(dir.path().into());
        config.fixed_interfaces = Some(vec![iface("controlled")]);
        config.allow_loopback_tests = true;
        config.discovery_interval = Duration::from_millis(30);
        let n = Network::new(config).unwrap();
        let one = n.interfaces().remove(0);
        {
            let mut state = n.lock();
            let link = state.links.get_mut("controlled").unwrap();
            link.fixture = false;
            link.v6.phase = Phase::Unavailable;
            link.v6.admitted = false;
            link.v4.last_proof = Some(Instant::now() - Duration::from_secs(24));
            link.v4.next_probe = Instant::now();
        }
        n.add_bytes(&one, 10, 20);
        let active = Arc::new(AtomicUsize::new(0));
        let maximum = Arc::new(AtomicUsize::new(0));
        let calls = Arc::new(AtomicUsize::new(0));
        let proofs = Arc::new(AtomicUsize::new(0));
        let cancel = CancellationToken::new();
        let changed = Arc::new(tokio::sync::Notify::new());
        let task = {
            let network = n.clone();
            let active = active.clone();
            let maximum = maximum.clone();
            let calls = calls.clone();
            let proofs = proofs.clone();
            let cancel = cancel.clone();
            let changed = changed.clone();
            tokio::spawn(network.run_inner(
                cancel,
                changed,
                move || {
                    let count = active.fetch_add(1, Ordering::SeqCst) + 1;
                    maximum.fetch_max(count, Ordering::SeqCst);
                    calls.fetch_add(1, Ordering::SeqCst);
                    let guard = Active(active.clone());
                    async move {
                        let _guard = guard;
                        tokio::time::sleep(Duration::from_secs(10)).await;
                        Ok(vec![])
                    }
                },
                move |_, _, _| {
                    proofs.fetch_add(1, Ordering::SeqCst);
                    async {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                        ProbeOutcome::success(10.0)
                    }
                },
            ))
        };
        let flood = {
            let cancel = cancel.clone();
            let changed = changed.clone();
            tokio::spawn(async move {
                loop {
                    tokio::select! {biased; _=cancel.cancelled()=>break,_=tokio::time::sleep(Duration::from_millis(2))=>changed.notify_one()}
                }
            })
        };
        tokio::time::sleep(Duration::from_millis(1300)).await;
        assert!(n.can_transfer(&one));
        assert!(n.snapshot()[0].ipv4_proof_age_ms < 2000);
        assert!(proofs.load(Ordering::SeqCst) >= 1);
        assert_eq!(maximum.load(Ordering::SeqCst), 1);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        let saved: serde_json::Value =
            serde_json::from_slice(&std::fs::read(dir.path().join("usage.json")).unwrap()).unwrap();
        assert_eq!(saved["used"]["controlled"], 30);
        cancel.cancel();
        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .unwrap()
            .unwrap();
        flood.await.unwrap();
        assert_eq!(active.load(Ordering::SeqCst), 0);
    }
    #[tokio::test]
    async fn failed_round_retains_only_redacted_cause_classes_per_family() {
        let results = FuturesUnordered::new();
        for class in ["dns", "timeout", "dns"] {
            results.push(async move { Err(probe_failure(class)) });
        }
        let result = first_success(results).await;
        assert_eq!(result.error, "dns+timeout");
        let (_dir, n) = fixture(vec![iface("one")]);
        let one = n.interfaces().remove(0);
        n.observe(&one, Family::V4, 1, result, Instant::now());
        assert_eq!(n.snapshot()[0].ipv4_probe_error, "dns+timeout");
        assert!(n.snapshot()[0].ipv6_probe_error.is_empty());
        n.observe(
            &one,
            Family::V4,
            1,
            ProbeOutcome::failed("tls"),
            Instant::now(),
        );
        assert_eq!(n.snapshot()[0].ipv4_probe_error, "dns+timeout");
        n.observe(
            &one,
            Family::V4,
            2,
            ProbeOutcome::success(10.0),
            Instant::now(),
        );
        assert_eq!(n.snapshot()[0].ipv4_probe_error, "dns+timeout");
        let mut changed = one.clone();
        changed.dns.push("127.0.0.53".into());
        n.refresh(vec![changed]);
        assert!(n.snapshot()[0].ipv4_probe_error.is_empty());
    }
    #[test]
    fn production_epoch_includes_signature_addresses_gateway_dns_and_index() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = NetworkConfig::new(dir.path().into());
        let mut path = iface("physical-fixture");
        path.ipv4 = "192.0.2.1".into();
        path.ipv6 = vec!["2001:db8::1".into()];
        config.fixed_interfaces = Some(vec![path]);
        let n = Network::new(config).unwrap();
        for attribute in 0..6 {
            let old = n.interfaces().remove(0);
            let mut changed = old.clone();
            match attribute {
                0 => {
                    changed.network =
                        "SSID : changed;BSSID : 02:00:00:00:00:01;v4mask=255.255.255.0".into()
                }
                1 => changed.ipv4 = "192.0.2.2".into(),
                2 => changed.ipv6.push("2001:db8::2".into()),
                3 => changed.gateway = "192.0.2.254".into(),
                4 => changed.dns.push("192.0.2.53".into()),
                _ => changed.index += 1,
            };
            n.refresh(vec![changed]);
            assert_ne!(old.epoch, n.interfaces()[0].epoch);
            n.observe(
                &old,
                Family::V4,
                999,
                ProbeOutcome::success(20.0),
                Instant::now(),
            );
            assert_eq!(n.snapshot()[0].last_round_id, 0);
        }
    }
    #[test]
    fn proof_ages_are_per_family_and_canary_is_not_authentication() {
        let (_dir, n) = fixture(vec![iface("one")]);
        let now = Instant::now();
        {
            let mut state = n.lock();
            let link = state.links.get_mut("one").unwrap();
            link.v4.last_proof = Some(now - Duration::from_secs(20));
            link.v6.last_proof = None;
        }
        let one = n.interfaces().remove(0);
        n.connected(&one);
        let status = &n.snapshot()[0];
        assert!(status.ipv4_proof_age_ms >= 20000);
        assert_eq!(status.ipv6_proof_age_ms, -1);
    }
    #[test]
    fn occupancy_lives_for_entire_lease_and_epoch_cannot_be_replayed() {
        let (_dir, n) = fixture(vec![iface("one"), iface("two")]);
        let a = n.acquire("balanced", false, &[]).unwrap();
        let b = n.acquire("balanced", false, &[]).unwrap();
        assert_ne!(a.iface.name, b.iface.name);
        assert_eq!(n.snapshot().iter().map(|l| l.active_flows).sum::<u64>(), 2);
        let old = a.iface.clone();
        let mut changed = n.interfaces();
        changed.iter_mut().find(|i| i.name == old.name).unwrap().dns = vec!["127.0.0.2".into()];
        n.refresh(changed);
        assert!(!n.validate(&old, false));
        n.observe(
            &old,
            Family::V4,
            999,
            ProbeOutcome::failed("payload"),
            Instant::now(),
        );
        drop(a);
        assert_eq!(
            n.snapshot()
                .iter()
                .find(|l| l.iface.name == old.name)
                .unwrap()
                .active_flows,
            0
        );
        drop(b);
        assert!(n.snapshot().iter().all(|l| l.active_flows == 0));
    }
    fn set_path_samples(n: &Network, name: &str, samples: &[f64]) {
        let mut state = n.lock();
        let link = state.links.get_mut(name).unwrap();
        for h in [&mut link.v4, &mut link.v6] {
            h.samples = samples.iter().map(|rtt| (true, *rtt)).collect();
        }
    }
    #[test]
    fn high_jitter_on_every_link_still_has_an_ordinary_preferred_path() {
        let (_dir, n) = fixture(vec![iface("wifi"), iface("phone")]);
        set_path_samples(&n, "wifi", &[1000.0, 1500.0]);
        set_path_samples(&n, "phone", &[1050.0, 1600.0]);
        let status = n.snapshot();
        assert_eq!(status.iter().filter(|l| l.eligible).count(), 1);
        assert!(status.iter().all(|l| l.bulk_eligible));
        assert_eq!(
            n.acquire("balanced", false, &[]).unwrap().iface.name,
            "wifi"
        );
        assert_eq!(
            n.acquire("bandwidth", true, &["wifi".into()])
                .unwrap()
                .iface
                .name,
            "phone"
        );
    }
    #[test]
    fn changing_preferred_path_clears_prior_standby_immediately_even_during_hysteresis() {
        let (_dir, n) = fixture(vec![iface("wifi"), iface("phone")]);
        set_path_samples(&n, "wifi", &[20.0, 20.0]);
        set_path_samples(&n, "phone", &[600.0, 600.0]);
        assert!(
            n.snapshot()
                .iter()
                .find(|l| l.iface.name == "phone")
                .unwrap()
                .standby
        );
        set_path_samples(&n, "wifi", &[1000.0, 2000.0]);
        set_path_samples(&n, "phone", &[100.0, 110.0]);
        let status = n.snapshot();
        assert!(
            status
                .iter()
                .find(|l| l.iface.name == "phone")
                .unwrap()
                .eligible
        );
        assert!(
            status
                .iter()
                .find(|l| l.iface.name == "wifi")
                .unwrap()
                .standby
        );
        assert_eq!(
            n.acquire("balanced", false, &[]).unwrap().iface.name,
            "phone"
        );
        {
            let mut state = n.lock();
            state.budget.caps.insert("phone".into(), 1);
            state.budget.used.insert("phone".into(), 1);
        }
        let status = n.snapshot();
        assert!(
            status
                .iter()
                .find(|l| l.iface.name == "wifi")
                .unwrap()
                .eligible
        );
        assert!(
            !status
                .iter()
                .find(|l| l.iface.name == "phone")
                .unwrap()
                .bulk_eligible
        );
    }
    #[test]
    fn both_families_and_bulk_standby_remain_independent() {
        let (_dir, n) = fixture(vec![iface("fast"), iface("slow")]);
        let now = Instant::now();
        {
            let mut state = n.lock();
            for (name, latency) in [("fast", 20.0), ("slow", 600.0)] {
                let link = state.links.get_mut(name).unwrap();
                link.v4.samples.push_back((true, latency));
                link.v6.samples.push_back((true, latency));
            }
            refresh_standby(&mut state, now);
        }
        let statuses = n.snapshot();
        assert!(
            statuses
                .iter()
                .find(|l| l.iface.name == "slow")
                .unwrap()
                .standby
        );
        assert_eq!(
            n.acquire("balanced", false, &[]).unwrap().iface.name,
            "fast"
        );
        assert_eq!(
            n.acquire("bandwidth", true, &["fast".into()])
                .unwrap()
                .iface
                .name,
            "slow"
        );
        let fast = n
            .interfaces()
            .into_iter()
            .find(|i| i.name == "fast")
            .unwrap();
        n.failed(
            &fast,
            "1.1.1.1",
            &io::Error::from_raw_os_error(libc::ENETDOWN),
        );
        assert!(!n.validate_addr(&fast, "1.1.1.1:443".parse().unwrap(), true));
        assert!(n.validate_addr(&fast, "[2606:4700::1111]:443".parse().unwrap(), true));
        n.connected(&fast);
        assert!(!n.validate_addr(&fast, "1.1.1.1:443".parse().unwrap(), true));
    }
    #[test]
    fn endpoint_error_requests_proof_without_quarantining_path() {
        let (_dir, n) = fixture(vec![iface("one")]);
        let one = n.interfaces().remove(0);
        n.failed(
            &one,
            "example.com",
            &io::Error::new(io::ErrorKind::ConnectionRefused, "remote refuses"),
        );
        assert!(n.validate(&one, false));
        assert!(!n.snapshot()[0].quarantined);
        n.failed(
            &one,
            "example.com",
            &io::Error::from_raw_os_error(libc::ENETUNREACH),
        );
        assert!(n.validate_addr(&one, "[::1]:443".parse().unwrap(), false));
    }
    #[test]
    fn budget_separates_user_and_probe_bytes_and_revalidates_live_cap() {
        let (dir, n) = fixture(vec![iface("one")]);
        let one = n.interfaces().remove(0);
        {
            n.lock().budget.caps.insert("one".into(), 100);
        }
        n.add_probe_bytes(&one, 5, 10);
        n.add_bytes(&one, 20, 30);
        let status = &n.snapshot()[0];
        assert_eq!(status.used_bytes, 65);
        assert_eq!(status.up_bytes, 20);
        assert_eq!(status.down_bytes, 30);
        n.add_bytes(&one, 0, 35);
        assert!(!n.can_transfer(&one));
        assert!(n.acquire("balanced", true, &[]).is_none());
        n.persist().unwrap();
        let value: serde_json::Value =
            serde_json::from_slice(&std::fs::read(dir.path().join("usage.json")).unwrap()).unwrap();
        assert_eq!(value["used"]["one"], 100);
    }
    #[test]
    fn every_network_attribute_invalidates_epoch() {
        let (_dir, n) = fixture(vec![iface("one")]);
        for mutate in [0, 1, 2, 3] {
            let old = n.interfaces().remove(0);
            let mut new = old.clone();
            match mutate {
                0 => new.gateway = "127.0.0.9".into(),
                1 => new.ipv6.push("::2".into()),
                2 => new.dns.push("127.0.0.53".into()),
                _ => new.index += 1,
            }
            n.refresh(vec![new]);
            assert!(!n.validate(&old, false));
        }
        let old = n.interfaces().remove(0);
        n.refresh(vec![]);
        n.refresh(vec![old.clone()]);
        assert!(!n.validate(&old, false));
    }
    #[test]
    fn production_does_not_admit_fixed_loopback_or_private_proof() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = NetworkConfig::new(dir.path().into());
        config.fixed_interfaces = Some(vec![iface("lo0")]);
        let n = Network::new(config).unwrap();
        assert!(n.interfaces().is_empty());
        for ip in [
            "127.0.0.1",
            "10.0.0.1",
            "100.64.0.1",
            "169.254.1.1",
            "198.18.0.1",
            "::1",
            "fe80::1",
            "fd00::1",
            "2001:db8::1",
            "::ffff:127.0.0.1",
            "::ffff:1.1.1.1",
            "fec0::1",
            "feff::1",
        ] {
            assert!(!public_internet_address(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["1.1.1.1", "8.8.8.8", "2606:4700:4700::1111"] {
            assert!(public_internet_address(ip.parse().unwrap()), "{ip}");
        }
    }
    #[test]
    fn common_capacity_window_does_not_sum_staggered_rates() {
        let (_dir, n) = fixture(vec![iface("one")]);
        let one = n.interfaces().remove(0);
        let now = Instant::now();
        {
            let mut state = n.lock();
            let link = state.links.get_mut("one").unwrap();
            link.completed_start = Some(now - Duration::from_secs(1));
            link.completed_bytes = 1_000_000;
        }
        n.record_capacity(&one, 1_000_000, Duration::from_millis(500));
        let mbps = n.snapshot()[0].bw_mbps;
        assert!((15.0..=16.1).contains(&mbps), "{mbps}");
    }
}
