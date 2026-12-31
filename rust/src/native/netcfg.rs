//! Native route protection with exact ownership and a write-ahead journal.
//! Temporary ranks are preferred; persistent split routes are used only when
//! the helper is unavailable and an independently verified fallback exists.
use super::{
    routeassert::{self, Plan},
    util,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    net::{IpAddr, Ipv4Addr},
    path::PathBuf,
    time::{Duration, Instant},
};

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Service {
    pub name: String,
    pub device: String,
    pub port: String,
    pub disabled: bool,
}
impl Service {
    pub fn tether(&self) -> bool {
        let hay = format!("{} {}", self.name, self.port).to_lowercase();
        ["iphone", "ipad", "cellular", "bluetooth pan", "modem"]
            .iter()
            .any(|s| hay.contains(s))
    }
}
pub fn parse_order(output: &str) -> Vec<Service> {
    let mut services: Vec<Service> = Vec::new();
    let mut cur = None;
    for line in output.lines().map(str::trim) {
        if let Some(body) = line.strip_prefix("(Hardware Port:") {
            if let Some(n) = cur.take() {
                let s: &mut Service = &mut services[n];
                for part in body.trim_end_matches(')').split(',').map(str::trim) {
                    if let Some(dev) = part.strip_prefix("Device:") {
                        s.device = dev.trim().into();
                    } else if s.port.is_empty() {
                        s.port = part.into();
                    }
                }
            }
        } else if line.starts_with('(')
            && let Some(end) = line.find(')')
        {
            let tag = &line[1..end];
            let name = line[end + 1..].trim();
            if !name.is_empty() {
                services.push(Service {
                    name: name.into(),
                    disabled: tag == "*",
                    ..Default::default()
                });
                cur = Some(services.len() - 1);
            }
        }
    }
    services
}
pub async fn list() -> io::Result<Vec<Service>> {
    Ok(parse_order(
        &util::command(
            "/usr/sbin/networksetup",
            &["-listnetworkserviceorder"],
            Duration::from_secs(3),
        )
        .await?,
    ))
}
fn is_iphone_tether(service: &Service, addrs: &[util::Address]) -> bool {
    let hay = format!("{} {}", service.name, service.port).to_ascii_lowercase();
    if hay.contains("iphone") {
        return true;
    }
    addrs.iter().any(|a| {
        a.name == service.device
            && matches!(a.ip, IpAddr::V4(ip) if ip.octets()[0..3] == [172, 20, 10])
    })
}
fn tether_resolvers_for(service: &Service, addrs: &[util::Address]) -> &'static [&'static str] {
    if is_iphone_tether(service, addrs) {
        &["1.1.1.1", "8.8.8.8", "172.20.10.1"]
    } else {
        &["1.1.1.1", "8.8.8.8"]
    }
}
pub async fn ensure_tether_resolvers() -> io::Result<Vec<String>> {
    let mut changed = Vec::new();
    let addrs = util::addresses().unwrap_or_default();
    for service in list().await? {
        if !service.tether() || service.disabled {
            continue;
        }
        if let Ok(out) = util::command(
            "/usr/sbin/networksetup",
            &["-getdnsservers", &service.name],
            Duration::from_secs(3),
        )
        .await
            && out.contains("aren't any DNS Servers")
        {
            let mut args = vec!["-setdnsservers", service.name.as_str()];
            args.extend_from_slice(tether_resolvers_for(&service, &addrs));
            if util::command("/usr/sbin/networksetup", &args, Duration::from_secs(3))
                .await
                .is_ok()
            {
                changed.push(service.name);
            }
        }
    }
    Ok(changed)
}
pub async fn default_route_iface_with_timeout(limit: Duration) -> String {
    util::command("/sbin/route", &["-n", "get", "default"], limit)
        .await
        .ok()
        .and_then(|out| {
            out.lines().find_map(|s| {
                s.trim()
                    .strip_prefix("interface:")
                    .map(|s| s.trim().to_owned())
            })
        })
        .unwrap_or_default()
}

#[derive(Clone, Debug, Default)]
pub struct RoutePath {
    pub device: String,
    pub epoch: u64,
    pub score: f64,
    pub tether: bool,
    pub verified: bool,
    pub recovery_until: Option<Instant>,
    pub provisional_fallback: bool,
    pub provisional_failure: bool,
    pub unusable: bool,
}
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct RouteGuardStatus {
    pub enabled: bool,
    pub active: bool,
    pub native_iface: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub fallback_iface: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub failed_iface: String,
    pub reason: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub mechanism: String,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Ipv4Route {
    #[serde(rename = "Destination")]
    pub destination: String,
    #[serde(rename = "Mask")]
    pub mask: String,
    #[serde(rename = "Gateway")]
    pub gateway: String,
}
fn nullable_vec<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
) -> Result<Vec<T>, D::Error> {
    Ok(Option::<Vec<T>>::deserialize(d)?.unwrap_or_default())
}
#[derive(Clone, Debug, Serialize, Deserialize)]
struct RouteJournal {
    version: u32,
    applied: bool,
    #[serde(default, deserialize_with = "nullable_vec")]
    original: Vec<Ipv4Route>,
    #[serde(default, deserialize_with = "nullable_vec")]
    managed: Vec<Ipv4Route>,
    #[serde(default, deserialize_with = "nullable_vec")]
    owned: Vec<Ipv4Route>,
    service: String,
    #[serde(default, rename = "failed_iface")]
    failed: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    phone: String,
    fallback: String,
}
pub fn bypass_routes(gateway: &str) -> Vec<Ipv4Route> {
    ["0.0.0.0", "128.0.0.0"]
        .iter()
        .map(|d| Ipv4Route {
            destination: (*d).into(),
            mask: "128.0.0.0".into(),
            gateway: gateway.into(),
        })
        .collect()
}
pub fn parse_routes(out: &str) -> io::Result<Vec<Ipv4Route>> {
    let mut routes = Vec::new();
    for line in out.lines().map(str::trim) {
        if line.is_empty() || line.starts_with("There are no additional IPv4 routes on ") {
            continue;
        }
        let f = line.split_whitespace().collect::<Vec<_>>();
        if f.len() != 3 || f.iter().any(|s| s.parse::<Ipv4Addr>().is_err()) {
            return Err(io::Error::other("invalid additional-route response"));
        }
        routes.push(Ipv4Route {
            destination: f[0].into(),
            mask: f[1].into(),
            gateway: f[2].into(),
        });
    }
    Ok(routes)
}
pub fn is_tunnel(device: &str) -> bool {
    ["utun", "ppp", "ipsec"]
        .iter()
        .any(|p| device.starts_with(p))
}
pub fn has_default_tunnel(out: &str) -> bool {
    out.lines().any(|line| {
        let f = line.split_whitespace().collect::<Vec<_>>();
        f.len() >= 4
            && [
                "default", "0/1", "128.0/1", "0/2", "64.0/2", "128.0/2", "192.0/2", "::/1",
                "8000::/1", "::/2", "4000::/2", "8000::/2", "c000::/2",
            ]
            .contains(&f[0])
            && !f[2].contains('I')
            && is_tunnel(f[3])
    })
}

/// Generic adapters keep all tests wholly separate from host routing and the
/// installed root helper. Callers serialize steps through &mut self.
#[allow(async_fn_in_trait)]
pub trait Backend {
    fn sync_topology(&mut self, _native: &str, _paths: &[RoutePath]) {}
    async fn list(&mut self) -> io::Result<Vec<Service>>;
    async fn read(&mut self, service: &str) -> io::Result<Vec<Ipv4Route>>;
    async fn apply(&mut self, service: &str, routes: &[Ipv4Route]) -> io::Result<()>;
    async fn gateway(&mut self, device: &str) -> io::Result<String>;
    async fn tunnel(&mut self) -> io::Result<bool>;
    /// None disables rank migration for controlled compatibility fixtures.
    async fn ranks(&mut self, plan: Plan) -> Option<io::Result<()>>;
}
#[derive(Clone, Debug)]
struct ListCache {
    fetched: Instant,
    topology_key: Option<(String, Vec<(String, u64)>)>,
    services: Vec<Service>,
}
#[derive(Clone, Default)]
pub struct SystemBackend {
    topology: Option<(String, Vec<(String, u64)>)>,
    cache: Option<ListCache>,
}
impl Backend for SystemBackend {
    fn sync_topology(&mut self, native: &str, paths: &[RoutePath]) {
        let mut active: Vec<_> = paths.iter().map(|p| (p.device.clone(), p.epoch)).collect();
        active.sort();
        let key = (native.to_owned(), active);
        if self.topology.as_ref() != Some(&key) {
            self.cache = None;
            self.topology = Some(key);
        }
    }
    async fn list(&mut self) -> io::Result<Vec<Service>> {
        if let Some(cached) = &self.cache
            && cached.fetched.elapsed() < Duration::from_secs(15)
            && cached.topology_key == self.topology
        {
            return Ok(cached.services.clone());
        }
        let services = list().await?;
        self.cache = Some(ListCache {
            fetched: Instant::now(),
            topology_key: self.topology.clone(),
            services: services.clone(),
        });
        Ok(services)
    }
    async fn read(&mut self, s: &str) -> io::Result<Vec<Ipv4Route>> {
        parse_routes(
            &util::command(
                "/usr/sbin/networksetup",
                &["-getadditionalroutes", s],
                Duration::from_secs(3),
            )
            .await?,
        )
    }
    async fn apply(&mut self, s: &str, routes: &[Ipv4Route]) -> io::Result<()> {
        let mut args = vec!["-setadditionalroutes", s];
        for r in routes {
            args.extend([r.destination.as_str(), r.mask.as_str(), r.gateway.as_str()]);
        }
        if !util::command("/usr/sbin/networksetup", &args, Duration::from_secs(3))
            .await?
            .trim()
            .is_empty()
        {
            return Err(io::Error::other(
                "additional-route helper rejected configuration",
            ));
        }
        Ok(())
    }
    async fn gateway(&mut self, device: &str) -> io::Result<String> {
        let out = util::command(
            "/sbin/route",
            &["-n", "get", "-ifscope", device, "default"],
            Duration::from_secs(3),
        )
        .await?;
        let mut gateway = String::new();
        let mut actual = String::new();
        for line in out.lines().map(str::trim) {
            if let Some(v) = line.strip_prefix("gateway:") {
                gateway = v.trim().into();
            }
            if let Some(v) = line.strip_prefix("interface:") {
                actual = v.trim().into();
            }
        }
        if actual != device
            || gateway
                .parse::<Ipv4Addr>()
                .map_or(true, |ip| ip.is_unspecified())
        {
            return Err(io::Error::other(
                "verified interface has no scoped IPv4 gateway",
            ));
        }
        Ok(gateway)
    }
    async fn tunnel(&mut self) -> io::Result<bool> {
        let out = util::command("/usr/sbin/netstat", &["-rn"], Duration::from_secs(3)).await?;
        if has_default_tunnel(&out) {
            return Ok(true);
        }
        if let Ok(v6) = util::command(
            "/sbin/route",
            &["-n", "get", "-inet6", "default"],
            Duration::from_secs(2),
        )
        .await
            && v6
                .lines()
                .find_map(|s| s.trim().strip_prefix("interface:").map(str::trim))
                .is_some_and(is_tunnel)
        {
            return Ok(true);
        }
        Ok(false)
    }
    async fn ranks(&mut self, p: Plan) -> Option<io::Result<()>> {
        Some(routeassert::client(p).await)
    }
}
pub struct RouteGuard<B: Backend = SystemBackend> {
    pub backend: B,
    path: PathBuf,
    journal: Option<RouteJournal>,
    suppressed: String,
    rank_active: bool,
    // Only an acknowledged plan confers ownership. It may be renewed through
    // provisional recovery in the same known epoch, but cannot authorize
    // scoping a new uncertain NIC or a replacement network on the same NIC.
    rank_plan: Option<Plan>,
    rank_recovery: bool,
    rank_epochs: BTreeMap<String, u64>,
    rank_provisional: BTreeSet<String>,
    status: RouteGuardStatus,
}
impl RouteGuard<SystemBackend> {
    pub fn new(path: impl Into<PathBuf>) -> io::Result<Self> {
        Self::with_backend(path, SystemBackend::default())
    }
}
impl<B: Backend> RouteGuard<B> {
    pub fn with_backend(path: impl Into<PathBuf>, backend: B) -> io::Result<Self> {
        let path = path.into();
        let journal = match std::fs::read(&path) {
            Ok(data) => {
                let mut j: RouteJournal = serde_json::from_slice(&data)
                    .map_err(|e| io::Error::other(format!("invalid route journal: {e}")))?;
                if j.version == 2 {
                    j.version = 3;
                    j.failed = std::mem::take(&mut j.phone);
                }
                let mut managed = j.original.clone();
                managed.extend(j.owned.clone());
                if j.version != 3
                    || j.service.is_empty()
                    || j.failed.is_empty()
                    || j.fallback.is_empty()
                    || j.owned.len() != 2
                    || j.owned != bypass_routes(&j.owned[0].gateway)
                    || j.managed != managed
                {
                    return Err(io::Error::other("invalid route journal contract"));
                }
                Some(j)
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => return Err(e),
        };
        Ok(Self {
            backend,
            path,
            journal,
            suppressed: String::new(),
            rank_active: false,
            rank_plan: None,
            rank_recovery: false,
            rank_epochs: BTreeMap::new(),
            rank_provisional: BTreeSet::new(),
            status: RouteGuardStatus {
                enabled: true,
                reason: "idle".into(),
                ..Default::default()
            },
        })
    }
    pub fn status(&self) -> RouteGuardStatus {
        self.status.clone()
    }
    fn save(&self, j: &RouteJournal) -> io::Result<()> {
        util::atomic_write(&self.path, &serde_json::to_vec(j)?)
    }
    fn clear(&mut self) -> io::Result<()> {
        match std::fs::remove_file(&self.path) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        self.journal = None;
        Ok(())
    }
    async fn release(&mut self) -> io::Result<()> {
        let Some(j) = self.journal.clone() else {
            return Ok(());
        };
        let current = self.backend.read(&j.service).await?;
        let keep = current
            .iter()
            .filter(|r| !j.owned.contains(r))
            .cloned()
            .collect::<Vec<_>>();
        if current != keep {
            self.backend.apply(&j.service, &keep).await?;
            if self.backend.read(&j.service).await? != keep {
                return Err(io::Error::other("route removal did not persist"));
            }
        }
        self.clear()
    }
    pub async fn close(&mut self) -> io::Result<()> {
        let mut rank_err = None;
        if self.rank_active {
            if let Some(Err(e)) = self.backend.ranks(Plan::default()).await {
                rank_err = Some(e);
            } else {
                self.rank_active = false;
                self.rank_plan = None;
                self.rank_recovery = false;
                self.rank_epochs.clear();
                self.rank_provisional.clear();
            }
        }
        let release_res = self.release().await;
        match (rank_err, release_res) {
            (None, Ok(())) => Ok(()),
            (Some(e), Ok(())) => Err(e),
            (None, Err(e)) => Err(e),
            (Some(e1), Err(e2)) => Err(io::Error::other(format!("{e1}; {e2}"))),
        }
    }
    pub async fn step(&mut self, paths: &[RoutePath], native: &str) -> io::Result<()> {
        self.backend.sync_topology(native, paths);
        if let Some(result) = self.step_ranks(paths, native).await {
            return result;
        }
        let mut st = RouteGuardStatus {
            enabled: true,
            native_iface: native.into(),
            reason: "idle".into(),
            ..Default::default()
        };
        let result = self.step_legacy(paths, native, &mut st).await;
        if let Err(e) = &result {
            st.error = e.to_string();
        }
        self.status = st;
        result
    }
    async fn renew_active_ranks(
        &mut self,
        native: &str,
        context: &str,
        err: io::Error,
    ) -> io::Result<()> {
        // A recovery-only preference must expire if we cannot revalidate it.
        if !self.rank_recovery
            && let Some(plan) = self.rank_plan.clone()
            && let Some(Err(re)) = self.backend.ranks(plan).await
        {
            self.status.native_iface = native.into();
            self.status.error = format!("{context}: {err}; renew: {re}");
            return Err(re);
        }
        self.status.native_iface = native.into();
        self.status.error = format!("{context}: {err}");
        Ok(())
    }
    async fn step_ranks(&mut self, paths: &[RoutePath], native: &str) -> Option<io::Result<()>> {
        let services = match self.backend.list().await {
            Ok(s) => s,
            Err(e) => {
                if self.rank_active {
                    return Some(self.renew_active_ranks(native, "transient list", e).await);
                }
                return None;
            }
        };
        let by = paths
            .iter()
            .map(|p| (p.device.clone(), p))
            .collect::<BTreeMap<_, _>>();
        let mut failed = Vec::new();
        let mut candidates = Vec::new();
        let mut uncertain = Vec::new();
        let mut provisional = Vec::new();
        let mut order_devices = Vec::new();
        for s in services {
            if s.disabled || is_tunnel(&s.device) {
                continue;
            }
            order_devices.push(s.device.clone());
            let Some(p) = by.get(&s.device) else {
                continue;
            };
            if p.verified && !p.unusable {
                candidates.push(s);
            } else if p.unusable {
                failed.push(s.device);
            } else {
                if p.provisional_failure {
                    provisional.push(s.device.clone());
                }
                uncertain.push(s.device);
            }
        }
        candidates
            .sort_by(|a, b| score(by[&b.device].score).total_cmp(&score(by[&a.device].score)));
        let tunnel = match self.backend.tunnel().await {
            Ok(t) => t,
            Err(e) => {
                if self.rank_active {
                    return Some(
                        self.renew_active_ranks(native, "transient tunnel check", e)
                            .await,
                    );
                }
                return None;
            }
        };
        let native_pos = order_devices.iter().position(|d| d == native);
        let failed_precedes_native = native_pos.is_some_and(|npos| {
            order_devices[..npos]
                .iter()
                .any(|d| failed.iter().any(|f| f == d))
        });
        let native_healthy_gw = !tunnel
            && !is_tunnel(native)
            && by
                .get(native)
                .is_some_and(|p| p.verified && !p.unusable && !p.provisional_failure)
            && self.backend.gateway(native).await.is_ok();
        if !self.rank_active && native_healthy_gw && native_pos.is_some() && !failed_precedes_native
        {
            return None;
        }
        let mut verified_fallback = None;
        let mut provisional_fallback = None;
        let needs_fallback = !failed.is_empty()
            || self.rank_active
            || provisional.iter().any(|device| device == native);
        if needs_fallback && !tunnel && !is_tunnel(native) {
            if failed_precedes_native && native_healthy_gw {
                verified_fallback = Some(native.to_owned());
                if by.get(native).is_some_and(|p| p.provisional_fallback) {
                    provisional_fallback = Some(native.to_owned());
                }
            }
            for service in candidates {
                if self.backend.gateway(&service.device).await.is_ok() {
                    if by[&service.device].provisional_fallback && provisional_fallback.is_none() {
                        provisional_fallback = Some(service.device.clone());
                    }
                    if verified_fallback.is_none() {
                        verified_fallback = Some(service.device);
                    }
                    if verified_fallback.is_some() && provisional_fallback.is_some() {
                        break;
                    }
                }
            }
        }
        // Retention is not a new negative verdict: a formerly failed NIC can
        // be recovering before the engine has admitted its positive proofs.
        // Preserve only assertions we already own, and never add uncertainty
        // from another NIC to the plan. A provisional preference is different:
        // it must be released if there is no longer a verified fallback.
        if let Some(previous) = self.rank_plan.as_ref().filter(|_| self.rank_active) {
            for device in &previous.failed {
                if uncertain.contains(device)
                    && !failed.contains(device)
                    && by.get(device).is_some_and(|p| self.same_rank_epoch(p))
                    && (!self.rank_provisional.contains(device)
                        || (provisional_fallback.is_some()
                            && by
                                .get(&previous.fallback)
                                .is_some_and(|p| self.same_rank_epoch(p))))
                {
                    failed.push(device.clone());
                }
            }
        }
        // A failed authenticated round on the current native default can leave
        // direct traffic timing out while confirmation is still running. Prefer
        // another freshly proven interface without quarantining this one. Do
        // not create provisional assertions for any other uncertain NIC.
        let mut new_provisional = BTreeSet::new();
        if provisional_fallback.is_some()
            && provisional.iter().any(|device| device == native)
            && !failed.iter().any(|device| device == native)
        {
            failed.push(native.to_owned());
            new_provisional.insert(native.to_owned());
        }
        let mut plan = Plan::default();
        if !tunnel && !is_tunnel(native) && !failed.is_empty() {
            let has_provisional = failed.iter().any(|device| {
                (new_provisional.contains(device) || self.rank_provisional.contains(device))
                    && by.get(device).is_some_and(|path| !path.unusable)
            });
            let selected_fallback = if has_provisional {
                provisional_fallback
            } else {
                verified_fallback
            };
            if let Some(fallback) = selected_fallback {
                plan.fallback = fallback;
                plan.failed = failed.clone();
            } else if self.rank_active
                && !self.rank_recovery
                && let Some(previous) = self.rank_plan.as_ref()
                && let Some(fallback) = by.get(&previous.fallback)
                && !fallback.unusable
                && self.same_rank_epoch(fallback)
                && self.backend.gateway(&fallback.device).await.is_ok()
            {
                plan.fallback = fallback.device.clone();
                plan.failed = failed
                    .iter()
                    .filter(|d| *d != &fallback.device)
                    .cloned()
                    .collect();
                if plan.failed.is_empty() {
                    plan = Plan::default();
                }
            }
        }
        // During the stability window the engine can already carry traffic.
        // Use this only for a confirmed outage, never instead of a stable
        // candidate or through persistent routes. Recheck both epochs after
        // the rank assertion makes the backup the new native default.
        let mut recovery = false;
        if plan.fallback.is_empty()
            && self.journal.is_none()
            && !tunnel
            && !is_tunnel(native)
            && !failed.is_empty()
        {
            let previous = self.rank_plan.as_ref().filter(|_| self.rank_recovery);
            let primary = previous
                .and_then(|p| p.failed.first())
                .map_or(native, String::as_str);
            if failed.iter().any(|d| d == primary)
                && by.get(primary).is_some_and(|p| p.unusable && p.epoch != 0)
            {
                for device in &order_devices {
                    let Some(path) = by.get(device).filter(|p| !p.unusable) else {
                        continue;
                    };
                    let Some(deadline) = path.recovery_until else {
                        continue;
                    };
                    if previous.is_some_and(|old| {
                        old.fallback != *device
                            || (native != device && native != primary)
                            || !self.same_rank_epoch(path)
                            || !self.same_rank_epoch(by[primary])
                    }) {
                        continue;
                    }
                    if self.backend.gateway(device).await.is_ok() && Instant::now() < deadline {
                        plan.fallback = device.clone();
                        plan.failed = vec![primary.to_owned()];
                        recovery = true;
                        break;
                    }
                }
            }
        }
        // The helper has one UID-wide lease. An empty RPC is an owned release,
        // never a harmless no-op: a cold guard must leave another writer's
        // bridge lease alone, including when all links are healthy or on VPN.
        if plan.fallback.is_empty() && (!self.rank_active || self.rank_plan.is_none()) {
            return None;
        }
        // A prepared/owned legacy journal also remains protection owned by
        // this process. Do not erase it through an empty rank migration while
        // the previously failed primary is only provisionally recovering.
        if plan.fallback.is_empty()
            && !tunnel
            && !is_tunnel(native)
            && self.journal.as_ref().is_some_and(|j| {
                by.get(&j.failed)
                    .is_some_and(|p| !p.verified && !p.unusable)
            })
        {
            return None;
        }
        let result = self.backend.ranks(plan.clone()).await?;
        if let Err(err) = result {
            if plan.fallback.is_empty() && self.rank_active {
                self.status.native_iface = native.into();
                self.status.error = format!("rank release retry: {err}");
                return Some(Err(err));
            }
            self.rank_active = false;
            self.rank_plan = None;
            self.rank_recovery = false;
            self.rank_epochs.clear();
            self.rank_provisional.clear();
            return None;
        }
        self.rank_provisional = plan
            .failed
            .iter()
            .filter(|device| {
                (new_provisional.contains(*device) || self.rank_provisional.contains(*device))
                    && by.get(*device).is_some_and(|path| !path.unusable)
            })
            .cloned()
            .collect();
        self.rank_epochs = plan
            .failed
            .iter()
            .chain(std::iter::once(&plan.fallback))
            .filter_map(|device| {
                by.get(device)
                    .filter(|p| p.epoch > 0)
                    .map(|p| (device.clone(), p.epoch))
            })
            .collect();
        self.rank_recovery = recovery;
        self.rank_plan = (!plan.fallback.is_empty()).then_some(plan.clone());
        let mut st = RouteGuardStatus {
            enabled: true,
            native_iface: native.into(),
            reason: "idle".into(),
            mechanism: "interface_rank".into(),
            ..Default::default()
        };
        if !plan.fallback.is_empty() {
            st.active = true;
            st.fallback_iface = plan.fallback;
            st.failed_iface = plan.failed[0].clone();
            st.reason = "protected".into();
        }
        if tunnel || is_tunnel(native) {
            st.reason = "vpn_active".into();
        }
        let result = self.release().await;
        if let Err(e) = &result {
            st.error = format!("legacy route cleanup: {e}");
        }
        self.rank_active = st.active;
        self.status = st;
        Some(result)
    }
    fn same_rank_epoch(&self, path: &RoutePath) -> bool {
        path.epoch > 0 && self.rank_epochs.get(&path.device) == Some(&path.epoch)
    }
    async fn step_legacy(
        &mut self,
        paths: &[RoutePath],
        native: &str,
        st: &mut RouteGuardStatus,
    ) -> io::Result<()> {
        let mut by = paths
            .iter()
            .map(|p| (p.device.clone(), p.clone()))
            .collect::<BTreeMap<_, _>>();
        if !self.suppressed.is_empty() {
            if by.contains_key(&self.suppressed) {
                st.reason = "user_routes_changed".into();
                return Ok(());
            }
            self.suppressed.clear();
        }
        if self.journal.is_none() && by.get(native).is_none_or(|p| !p.unusable) {
            return Ok(());
        }
        if let Some(j) = &self.journal {
            st.active = j.applied;
            st.fallback_iface = j.fallback.clone();
            st.failed_iface = j.failed.clone();
            if j.applied {
                st.reason = "protected".into();
            }
        }
        let tunnel = self.backend.tunnel().await?;
        if let Some(mut j) = self.journal.clone() {
            st.active = j.applied;
            st.fallback_iface = j.fallback.clone();
            st.failed_iface = j.failed.clone();
            st.reason = "protected".into();
            if by.get(&j.failed).is_none_or(|p| p.verified) || tunnel || is_tunnel(native) {
                self.release().await?;
                st.active = false;
                st.fallback_iface.clear();
                st.failed_iface.clear();
                st.reason = "restored".into();
                return Ok(());
            }
            let current = self.backend.read(&j.service).await?;
            if current != j.managed && (j.applied || current != j.original) {
                self.release().await?;
                self.suppressed = j.failed;
                st.active = false;
                st.fallback_iface.clear();
                st.reason = "user_routes_changed".into();
                return Ok(());
            }
            if by.get(&j.fallback).is_none_or(|p| p.unusable) {
                self.release().await?;
                st.active = false;
                st.fallback_iface.clear();
                return self.choose_fallback(&by, &j.failed, st).await;
            }
            let gateway = match self.backend.gateway(&j.fallback).await {
                Ok(g) => g,
                Err(error) => {
                    self.release().await?;
                    if let Some(p) = by.get_mut(&j.fallback) {
                        p.verified = false;
                        p.unusable = true;
                    }
                    st.active = false;
                    st.fallback_iface.clear();
                    self.choose_fallback(&by, &j.failed, st).await?;
                    if !st.active {
                        return Err(error);
                    }
                    return Ok(());
                }
            };
            if gateway != j.owned[0].gateway {
                self.release().await?;
                st.active = false;
                st.fallback_iface.clear();
                if by.get(&j.failed).is_none_or(|p| !p.unusable) {
                    st.reason = "awaiting_primary_evidence".into();
                    return Ok(());
                }
                return self
                    .acquire(&j.service, &j.failed, &j.fallback, &gateway, st)
                    .await;
            }
            if !j.applied {
                let mut readback = current;
                if readback == j.original {
                    if by.get(&j.failed).is_none_or(|p| !p.unusable) {
                        st.reason = "awaiting_primary_evidence".into();
                        return Ok(());
                    }
                    self.backend.apply(&j.service, &j.managed).await?;
                    readback = self.backend.read(&j.service).await?;
                }
                if readback != j.managed {
                    return Err(io::Error::other("protected routes did not persist"));
                }
                j.applied = true;
                self.save(&j)?;
                self.journal = Some(j);
                st.active = true;
            }
            return Ok(());
        }
        if tunnel || is_tunnel(native) {
            st.reason = "vpn_active".into();
            return Ok(());
        }
        self.choose_fallback(&by, native, st).await
    }
    async fn choose_fallback(
        &mut self,
        paths: &BTreeMap<String, RoutePath>,
        failed: &str,
        st: &mut RouteGuardStatus,
    ) -> io::Result<()> {
        // A provisional/suspect primary may still be admitted by the engine.
        // Its lack of a *new* positive sample is not evidence to install global
        // split routes, including after losing a previously owned fallback.
        if paths.get(failed).is_none_or(|p| !p.unusable) {
            st.reason = "awaiting_primary_evidence".into();
            return Ok(());
        }
        let mut candidates = self
            .backend
            .list()
            .await?
            .into_iter()
            .filter(|s| {
                !s.disabled
                    && s.device != failed
                    && paths
                        .get(&s.device)
                        .is_some_and(|p| p.verified && !p.unusable)
            })
            .collect::<Vec<_>>();
        candidates.sort_by(|a, b| {
            score(paths[&b.device].score).total_cmp(&score(paths[&a.device].score))
        });
        st.failed_iface = failed.into();
        let had_candidates = !candidates.is_empty();
        let mut error = None;
        for s in candidates {
            match self.backend.gateway(&s.device).await {
                Ok(gateway) => return self.acquire(&s.name, failed, &s.device, &gateway, st).await,
                Err(e) => error = Some(e),
            }
        }
        st.reason = if had_candidates {
            "no_usable_gateway"
        } else {
            "no_verified_alternative"
        }
        .into();
        match error {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }
    async fn acquire(
        &mut self,
        service: &str,
        failed: &str,
        fallback: &str,
        gateway: &str,
        st: &mut RouteGuardStatus,
    ) -> io::Result<()> {
        if gateway
            .parse::<Ipv4Addr>()
            .map_or(true, |ip| ip.is_unspecified())
        {
            return Err(io::Error::other("no IPv4 gateway on verified fallback"));
        }
        let original = self.backend.read(service).await?;
        let owned = bypass_routes(gateway);
        if original.iter().any(|r| {
            owned
                .iter()
                .any(|o| r.destination == o.destination && r.mask == o.mask)
        }) {
            st.reason = "existing_route_conflict".into();
            return Ok(());
        }
        let mut managed = original.clone();
        managed.extend(owned.clone());
        let mut j = RouteJournal {
            version: 3,
            applied: false,
            original,
            managed,
            owned,
            service: service.into(),
            failed: failed.into(),
            phone: String::new(),
            fallback: fallback.into(),
        };
        self.save(&j)?;
        self.journal = Some(j.clone());
        self.backend.apply(service, &j.managed).await?;
        if self.backend.read(service).await? != j.managed {
            return Err(io::Error::other("protected routes did not persist"));
        }
        j.applied = true;
        self.save(&j)?;
        self.journal = Some(j);
        st.active = true;
        st.fallback_iface = fallback.into();
        st.failed_iface = failed.into();
        st.reason = "protected".into();
        Ok(())
    }
}
fn score(n: f64) -> f64 {
    if n.is_finite() && n >= 0.0 { n } else { 0.0 }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[derive(Default)]
    struct Fake {
        services: Vec<Service>,
        routes: BTreeMap<String, Vec<Ipv4Route>>,
        plans: Vec<Plan>,
        lease: Option<Plan>,
        ranks: bool,
        rank_fail: bool,
        list_fail: bool,
        tunnel_fail: bool,
        tunnel: bool,
        gateway_missing: Vec<String>,
        apply_fail: bool,
        no_persist: bool,
        writes: usize,
    }
    impl Backend for Fake {
        async fn list(&mut self) -> io::Result<Vec<Service>> {
            if self.list_fail {
                return Err(io::Error::other("transient list error"));
            }
            Ok(self.services.clone())
        }
        async fn read(&mut self, s: &str) -> io::Result<Vec<Ipv4Route>> {
            Ok(self.routes.get(s).cloned().unwrap_or_default())
        }
        async fn apply(&mut self, s: &str, r: &[Ipv4Route]) -> io::Result<()> {
            if self.apply_fail {
                return Err(io::Error::other("denied"));
            }
            self.writes += 1;
            if !self.no_persist {
                self.routes.insert(s.into(), r.into());
            }
            Ok(())
        }
        async fn gateway(&mut self, d: &str) -> io::Result<String> {
            if self.gateway_missing.iter().any(|s| s == d) {
                Err(io::Error::other("gateway gone"))
            } else {
                Ok("10.0.0.1".into())
            }
        }
        async fn tunnel(&mut self) -> io::Result<bool> {
            if self.tunnel_fail {
                return Err(io::Error::other("transient tunnel error"));
            }
            Ok(self.tunnel)
        }
        async fn ranks(&mut self, p: Plan) -> Option<io::Result<()>> {
            if !self.ranks {
                return None;
            }
            self.plans.push(p.clone());
            Some(if self.rank_fail {
                Err(io::Error::other("helper absent"))
            } else {
                self.lease = (!p.fallback.is_empty()).then_some(p);
                Ok(())
            })
        }
    }
    fn fixture() -> (tempfile::TempDir, RouteGuard<Fake>) {
        let d = tempfile::tempdir().unwrap();
        let services = [("iPhone", "en7"), ("Wi-Fi", "en0"), ("LAN", "en8")]
            .iter()
            .map(|(n, d)| Service {
                name: (*n).into(),
                device: (*d).into(),
                ..Default::default()
            })
            .collect();
        let g = RouteGuard::with_backend(
            d.path().join("route.json"),
            Fake {
                services,
                ..Default::default()
            },
        )
        .unwrap();
        (d, g)
    }
    fn paths() -> Vec<RoutePath> {
        vec![
            RoutePath {
                device: "en7".into(),
                epoch: 1,
                unusable: true,
                ..Default::default()
            },
            RoutePath {
                device: "en0".into(),
                epoch: 1,
                verified: true,
                provisional_fallback: true,
                score: 1.0,
                ..Default::default()
            },
            RoutePath {
                device: "en8".into(),
                epoch: 1,
                verified: true,
                provisional_fallback: true,
                score: 0.5,
                ..Default::default()
            },
        ]
    }
    #[tokio::test]
    async fn confirmed_outage_uses_readmitted_backup_during_stability_window() {
        use crate::native::supervisor::{Snapshot, route_paths};
        let (_dir, mut guard) = fixture();
        guard.backend.ranks = true;
        let mut snapshot: Snapshot = serde_json::from_value(serde_json::json!({"ifaces":[
            {"name":"en7","epoch":7,"ipv4":"192.0.2.1","ipv4_health":"quarantined",
             "ipv4_proof_age_ms":30000,"quarantined":true,"cellular":true},
            {"name":"en0","epoch":8,"ipv4":"198.51.100.1","ipv4_health":"recovering",
             "ipv4_proof_age_ms":250,"automatic_eligible":true}
        ]}))
        .unwrap();
        guard.step(&route_paths(&snapshot), "en7").await.unwrap();
        let expected = Plan {
            fallback: "en0".into(),
            failed: vec!["en7".into()],
        };
        assert_eq!(guard.backend.lease.as_ref(), Some(&expected));
        guard.step(&route_paths(&snapshot), "en0").await.unwrap();
        assert_eq!(guard.backend.lease.as_ref(), Some(&expected));
        snapshot.ifaces[1].ipv4_health = "suspect".into();
        snapshot.ifaces[1].ipv4_probe_error = "timeout".into();
        guard.step(&route_paths(&snapshot), "en0").await.unwrap();
        assert!(guard.backend.lease.is_none());
        assert_eq!(guard.backend.writes, 0);
    }

    #[tokio::test]
    async fn early_recovery_is_rank_only_and_rechecks_evidence_on_every_step() {
        let mut p = paths();
        p[0].unusable = false;
        p[0].recovery_until = Some(Instant::now() + Duration::from_secs(5));
        p[1].verified = false;
        p[1].unusable = true;
        p[1].provisional_fallback = false;
        p.truncate(2);
        for case in [
            "vpn",
            "backup_changed",
            "primary_changed",
            "lost_gateway",
            "unproven",
            "expired",
            "recovered",
            "removed",
        ] {
            let (_dir, mut guard) = fixture();
            guard.backend.ranks = true;
            guard.step(&p, "en0").await.unwrap();
            assert_eq!(guard.status().fallback_iface, "en7");
            let mut next = p.clone();
            match case {
                "vpn" => guard.backend.tunnel = true,
                "backup_changed" => next[0].epoch += 1,
                "primary_changed" => next[1].epoch += 1,
                "lost_gateway" => guard.backend.gateway_missing.push("en7".into()),
                "unproven" => next[0].recovery_until = None,
                "expired" => next[0].recovery_until = Some(Instant::now()),
                "recovered" => {
                    next[1].unusable = false;
                    next[1].verified = true;
                }
                "removed" => next.truncate(1),
                _ => unreachable!(),
            }
            guard.step(&next, "en7").await.unwrap();
            assert!(guard.backend.lease.is_none(), "{case}");
            assert_eq!(guard.backend.writes, 0, "{case}");
        }
        let (_dir, mut guard) = fixture();
        guard.step(&p, "en0").await.unwrap();
        assert_eq!(guard.backend.writes, 0, "no legacy split routes");
        guard.backend.ranks = true;
        p[1].unusable = false;
        p[1].provisional_failure = true;
        guard.step(&p, "en0").await.unwrap();
        assert!(guard.backend.lease.is_none(), "one warning is insufficient");
        p[1].unusable = true;
        p[1].provisional_failure = false;
        p.push(paths().pop().unwrap());
        guard.step(&p, "en0").await.unwrap();
        assert_eq!(
            guard.status().fallback_iface,
            "en8",
            "prefer stable fallback"
        );
    }

    #[tokio::test]
    async fn early_recovery_does_not_replace_owned_legacy_protection() {
        let (dir, mut guard) = fixture();
        let mut p = paths();
        p.truncate(2);
        guard.step(&p, "en7").await.unwrap();
        let routes = guard.backend.routes.clone();
        assert_eq!(guard.backend.writes, 1);
        guard.backend.ranks = true;
        p[1].verified = false;
        p[1].provisional_fallback = false;
        p[1].recovery_until = Some(Instant::now() + Duration::from_secs(5));
        guard.step(&p, "en7").await.unwrap();
        assert!(guard.backend.plans.is_empty());
        assert_eq!(guard.backend.routes, routes);
        assert!(dir.path().join("route.json").exists());
    }

    #[tokio::test]
    async fn uncertain_primary_never_creates_rank_or_legacy_bypass() {
        for ranks in [false, true] {
            let (d, mut g) = fixture();
            g.backend.ranks = ranks;
            let mut p = paths();
            p[0].unusable = false;
            for native in ["en7", "en0"] {
                g.step(&p, native).await.unwrap();
            }
            assert!(
                g.backend.plans.is_empty(),
                "uncertainty reached the rank helper"
            );
            assert_eq!(g.backend.writes, 0);
            assert!(!g.status().active);
            assert!(!d.path().join("route.json").exists());
            for path in &mut p {
                path.verified = false;
            }
            g.step(&p, "en7").await.unwrap();
            assert!(
                g.backend.plans.is_empty(),
                "cold startup cleared a bridge lease"
            );
            assert_eq!(g.backend.writes, 0);
        }
    }
    #[tokio::test]
    async fn provisional_default_prefers_a_verified_fallback_without_stranding_last_path() {
        let (_, mut g) = fixture();
        g.backend.ranks = true;
        let mut p = paths();
        p[0].unusable = false;
        p[0].provisional_failure = true;
        p[2].verified = false;

        // A non-default warning is insufficient to change native routing.
        g.step(&p, "en0").await.unwrap();
        assert!(g.backend.plans.is_empty());

        g.step(&p, "en7").await.unwrap();
        assert_eq!(
            g.backend.plans.last(),
            Some(&Plan {
                fallback: "en0".into(),
                failed: vec!["en7".into()],
            })
        );
        assert!(g.rank_provisional.contains("en7"));
        assert!(
            !p[0].unusable,
            "one failed round must not quarantine the path"
        );

        // A first positive round clears the diagnostic before the full
        // recovery phase; retain our preference while the fallback is proven.
        p[0].provisional_failure = false;
        g.step(&p, "en0").await.unwrap();
        assert!(g.status().active);

        // If the fallback is no longer proven, do not hold a provisional
        // exclusion or promote another uncertain path.
        p[1].verified = false;
        g.step(&p, "en0").await.unwrap();
        assert_eq!(g.backend.plans.last(), Some(&Plan::default()));
        assert!(g.rank_provisional.is_empty());
        assert!(!g.status().active);
        g.step(&p, "en7").await.unwrap();
        assert!(!g.status().active);

        // A replacement incarnation cannot inherit an old preference.
        p[1].verified = true;
        p[0].provisional_failure = true;
        g.step(&p, "en7").await.unwrap();
        assert!(g.status().active);
        p[0].epoch += 1;
        g.step(&p, "en0").await.unwrap();
        assert_eq!(g.backend.plans.last(), Some(&Plan::default()));
        assert!(!g.status().active);

        // Nor can a new incarnation of the fallback inherit the old lease.
        g.step(&p, "en7").await.unwrap();
        assert!(g.status().active);
        p[1].epoch += 1;
        g.step(&p, "en0").await.unwrap();
        assert_eq!(g.backend.plans.last(), Some(&Plan::default()));
        assert!(!g.status().active);
    }
    #[tokio::test]
    async fn provisional_preference_becomes_confirmed_protection_after_quarantine() {
        let (_, mut g) = fixture();
        g.backend.ranks = true;
        let mut p = paths();
        p[0].unusable = false;
        p[0].provisional_failure = true;
        p[2].verified = false;
        g.step(&p, "en7").await.unwrap();
        assert!(g.rank_provisional.contains("en7"));

        p[0].unusable = true;
        p[0].provisional_failure = false;
        g.step(&p, "en0").await.unwrap();
        assert!(g.rank_provisional.is_empty());
        p[0].unusable = false;
        p[1].verified = false;
        g.step(&p, "en0").await.unwrap();
        assert!(
            g.status().active,
            "confirmed protection survives uncertain recovery"
        );
        assert_eq!(g.backend.plans.last().unwrap().failed, vec!["en7"]);
    }
    #[tokio::test]
    async fn provisional_failure_never_creates_a_legacy_route_or_uses_an_unverified_fallback() {
        for ranks in [false, true] {
            let (d, mut g) = fixture();
            g.backend.ranks = ranks;
            let mut p = paths();
            p[0].unusable = false;
            p[0].provisional_failure = true;
            p[1].verified = false;
            p[2].verified = false;
            g.step(&p, "en7").await.unwrap();
            assert!(g.backend.plans.is_empty());
            assert_eq!(g.backend.writes, 0);
            assert!(!g.status().active);
            assert!(!d.path().join("route.json").exists());

            // An older positive proof may be adequate for a confirmed failure,
            // but is not fresh enough to scope a merely suspect default.
            p[1].verified = true;
            p[1].provisional_fallback = false;
            g.step(&p, "en7").await.unwrap();
            assert!(g.backend.plans.is_empty());
            assert!(!g.status().active);

            if !ranks {
                p[1].provisional_fallback = true;
                g.step(&p, "en7").await.unwrap();
                assert_eq!(g.backend.writes, 0);
                assert!(!g.status().active);
            }
        }
    }
    #[tokio::test]
    async fn confirmed_failure_scopes_only_failed_nics_after_verified_fallback() {
        let (_, mut g) = fixture();
        g.backend.ranks = true;
        let mut p = paths();
        p[0].unusable = false;
        p[2].verified = false;
        g.step(&p, "en7").await.unwrap();
        assert!(g.backend.plans.is_empty());
        p[0].unusable = true;
        g.step(&p, "en7").await.unwrap();
        assert_eq!(
            g.backend.plans.last().unwrap(),
            &Plan {
                fallback: "en0".into(),
                failed: vec!["en7".into()]
            }
        );
        assert!(g.status().active);
        assert_eq!(g.backend.writes, 0);
    }
    #[tokio::test]
    async fn acknowledged_rank_ownership_survives_uncertain_recovery_without_new_scopes() {
        let (_, mut g) = fixture();
        g.backend.ranks = true;
        let mut p = paths();
        p[2].verified = false;
        p[2].unusable = true;
        g.step(&p, "en7").await.unwrap();
        let held = g.backend.plans.last().unwrap().clone();
        assert_eq!(held.failed, vec!["en7", "en8"]);
        for path in &mut p {
            path.verified = false;
            path.unusable = false;
        }
        g.backend.services.push(Service {
            name: "New WAN".into(),
            device: "en12".into(),
            ..Default::default()
        });
        p.push(RoutePath {
            device: "en12".into(),
            ..Default::default()
        });
        g.step(&p, "en0").await.unwrap();
        assert_eq!(g.backend.plans.last(), Some(&held));
        assert!(g.status().active);
        assert!(
            !g.backend
                .plans
                .last()
                .unwrap()
                .failed
                .contains(&"en12".into())
        );
        p[0].verified = true;
        p[2].verified = true;
        g.step(&p, "en0").await.unwrap();
        assert_eq!(g.backend.plans.last(), Some(&Plan::default()));
        assert!(!g.status().active);
    }
    #[tokio::test]
    async fn uncertain_fallback_requires_same_known_acknowledged_epoch() {
        for (acknowledged, current) in [(1, 2), (1, 0), (0, 1), (0, 0)] {
            let (_, mut g) = fixture();
            g.backend.ranks = true;
            let mut p = paths();
            p[1].epoch = acknowledged;
            p[2].verified = false;
            g.step(&p, "en7").await.unwrap();
            assert!(g.status().active);
            p[1].verified = false;
            p[1].epoch = current;
            g.step(&p, "en0").await.unwrap();
            assert_eq!(g.backend.plans.last(), Some(&Plan::default()));
            assert!(!g.status().active);
            assert!(g.rank_epochs.is_empty());
        }
        let (_, mut g) = fixture();
        g.backend.ranks = true;
        let mut p = paths();
        g.step(&p, "en7").await.unwrap();
        p[1].epoch += 1;
        p[1].verified = false;
        g.step(&p, "en0").await.unwrap();
        assert_eq!(g.status().fallback_iface, "en8");
        assert_eq!(g.backend.plans.last().unwrap().fallback, "en8");
    }
    #[tokio::test]
    async fn uncertain_failed_nic_does_not_inherit_rank_across_epoch_or_removal() {
        for (acknowledged, current) in [(1, 2), (1, 0), (0, 1), (0, 0)] {
            let (_, mut g) = fixture();
            g.backend.ranks = true;
            let mut p = paths();
            p[0].epoch = acknowledged;
            g.step(&p, "en7").await.unwrap();
            assert!(g.status().active);
            p[0].unusable = false;
            p[0].epoch = current;
            g.step(&p, "en0").await.unwrap();
            assert_eq!(g.backend.plans.last(), Some(&Plan::default()));
            assert!(!g.status().active);
        }
        let (_, mut g) = fixture();
        g.backend.ranks = true;
        let mut p = paths();
        g.step(&p, "en7").await.unwrap();
        p.remove(0);
        g.step(&p, "en0").await.unwrap();
        assert_eq!(g.backend.plans.last(), Some(&Plan::default()));
        assert!(!g.status().active);
    }
    #[tokio::test]
    async fn newly_verified_rank_roles_record_their_current_epoch() {
        let (_, mut g) = fixture();
        g.backend.ranks = true;
        let mut p = paths();
        p[2].verified = false;
        g.step(&p, "en7").await.unwrap();
        p[1].epoch += 1;
        g.step(&p, "en0").await.unwrap();
        assert_eq!(g.rank_epochs.get("en0"), Some(&2));
        p[1].verified = false;
        g.step(&p, "en0").await.unwrap();
        assert_eq!(g.backend.plans.last().unwrap().fallback, "en0");
        assert!(g.status().active);
    }
    #[tokio::test]
    async fn cold_healthy_and_vpn_guards_leave_unowned_bridge_lease_untouched() {
        for vpn in [false, true] {
            let (_, mut g) = fixture();
            g.backend.ranks = true;
            g.backend.tunnel = vpn;
            let bridge = Plan {
                fallback: "en8".into(),
                failed: vec!["en7".into()],
            };
            g.backend.lease = Some(bridge.clone());
            let mut p = paths();
            p[0].unusable = false;
            p[0].verified = true;
            g.step(&p, if vpn { "utun4" } else { "en0" }).await.unwrap();
            g.close().await.unwrap();
            assert!(g.backend.plans.is_empty());
            assert_eq!(g.backend.lease, Some(bridge));
        }
    }
    #[tokio::test]
    async fn cold_rank_guard_still_cleans_owned_legacy_journal_when_healthy_or_vpn() {
        for vpn in [false, true] {
            let (d, mut g) = fixture();
            g.step(&paths(), "en7").await.unwrap();
            assert!(g.journal.is_some());
            g.backend.ranks = true;
            g.backend.tunnel = vpn;
            let bridge = Plan {
                fallback: "en8".into(),
                failed: vec!["en7".into()],
            };
            g.backend.lease = Some(bridge.clone());
            let mut p = paths();
            if !vpn {
                p[0].verified = true;
                p[0].unusable = false;
            }
            g.step(&p, if vpn { "utun4" } else { "en0" }).await.unwrap();
            assert!(g.backend.plans.is_empty());
            assert_eq!(g.backend.lease, Some(bridge));
            assert!(!g.status().active);
            assert!(g.journal.is_none());
            assert!(g.backend.routes["Wi-Fi"].is_empty());
            assert!(!d.path().join("route.json").exists());
        }
    }
    #[tokio::test]
    async fn uncertain_primary_keeps_owned_legacy_routes_without_empty_rank_migration() {
        let (d, mut g) = fixture();
        g.step(&paths(), "en7").await.unwrap();
        let mut p = paths();
        p[0].unusable = false;
        g.backend.ranks = true;
        g.step(&p, "en0").await.unwrap();
        assert!(g.status().active);
        assert!(g.backend.plans.is_empty());
        assert_eq!(g.backend.writes, 1);
        assert!(d.path().join("route.json").exists());
        p[0].verified = true;
        g.step(&p, "en0").await.unwrap();
        assert!(!g.status().active);
        assert!(g.backend.routes["Wi-Fi"].is_empty());
        assert!(!d.path().join("route.json").exists());
    }
    #[tokio::test]
    async fn prepared_legacy_write_waits_for_confirmed_failure() {
        let (_, mut g) = fixture();
        g.backend.apply_fail = true;
        assert!(g.step(&paths(), "en7").await.is_err());
        assert!(g.journal.is_some());
        g.backend.apply_fail = false;
        let mut p = paths();
        p[0].unusable = false;
        g.step(&p, "en7").await.unwrap();
        assert_eq!(g.backend.writes, 0);
        assert!(!g.status().active);
        assert!(!g.journal.as_ref().unwrap().applied);
        p[0].unusable = true;
        g.step(&p, "en7").await.unwrap();
        assert_eq!(g.backend.writes, 1);
        assert!(g.status().active);
    }
    #[tokio::test]
    async fn uncertain_primary_does_not_reacquire_bypass_after_owned_fallback_loss() {
        let (_, mut g) = fixture();
        g.step(&paths(), "en7").await.unwrap();
        let mut p = paths();
        p[0].unusable = false;
        p[1].verified = false;
        p[1].unusable = true;
        g.step(&p, "en0").await.unwrap();
        assert!(!g.status().active);
        assert!(g.journal.is_none());
        assert_eq!(g.backend.writes, 2);
        assert!(g.backend.routes["Wi-Fi"].is_empty());
        assert!(!g.backend.routes.contains_key("LAN"));
    }
    #[tokio::test]
    async fn owned_routes_restart_user_changes_and_cleanup() {
        let (d, mut g) = fixture();
        let user = Ipv4Route {
            destination: "10.2.0.0".into(),
            mask: "255.255.0.0".into(),
            gateway: "10.0.0.2".into(),
        };
        g.backend.routes.insert("Wi-Fi".into(), vec![user.clone()]);
        g.step(&paths(), "en7").await.unwrap();
        assert!(g.status().active);
        assert_eq!(g.backend.routes["Wi-Fi"].len(), 3);
        g.step(&paths(), "en0").await.unwrap();
        assert_eq!(g.backend.writes, 1);
        let mut next = RouteGuard::with_backend(d.path().join("route.json"), g.backend).unwrap();
        let mut cold = paths();
        cold[1].verified = false;
        next.step(&cold, "en0").await.unwrap();
        assert!(next.status().active);
        next.backend
            .routes
            .get_mut("Wi-Fi")
            .unwrap()
            .push(Ipv4Route {
                destination: "10.3.0.0".into(),
                ..user.clone()
            });
        next.step(&paths(), "en0").await.unwrap();
        assert_eq!(next.status().reason, "user_routes_changed");
        assert_eq!(next.backend.routes["Wi-Fi"].len(), 2);
        next.step(&paths(), "en7").await.unwrap();
        assert!(!next.status().active);
    }
    #[tokio::test]
    async fn helper_migration_best_path_provisional_and_vpn() {
        let (_, mut g) = fixture();
        g.step(&paths(), "en7").await.unwrap();
        g.backend.ranks = true;
        let mut p = paths();
        p[2].score = 2.0;
        g.step(&p, "en7").await.unwrap();
        assert_eq!(g.status().fallback_iface, "en8");
        assert!(g.backend.routes["Wi-Fi"].is_empty());
        assert_eq!(g.backend.plans.last().unwrap().failed, vec!["en7"]);
        p[2].verified = false;
        p[1].verified = false;
        g.step(&p, "en8").await.unwrap();
        assert_eq!(g.status().fallback_iface, "en8");
        assert!(
            !g.backend
                .plans
                .last()
                .unwrap()
                .failed
                .contains(&"en8".to_string())
        );
        p[2].unusable = true;
        p[1].verified = true;
        g.step(&p, "en8").await.unwrap();
        assert_eq!(g.status().fallback_iface, "en0");
        g.backend.tunnel = true;
        g.step(&p, "utun4").await.unwrap();
        assert!(!g.status().active);
        assert_eq!(g.status().reason, "vpn_active");
    }
    #[tokio::test]
    async fn cold_rank_does_not_clear_bridge_and_missing_helper_falls_back() {
        let (_, mut g) = fixture();
        g.backend.ranks = true;
        let mut p = paths();
        p[1].verified = false;
        p[2].verified = false;
        g.step(&p, "en0").await.unwrap();
        assert!(g.backend.plans.is_empty());
        g.backend.rank_fail = true;
        g.step(&paths(), "en7").await.unwrap();
        assert!(g.status().active);
        assert!(g.status().mechanism.is_empty());
    }
    #[tokio::test]
    async fn failed_journal_write_and_readback_never_claim_protection() {
        let (d, mut g) = fixture();
        g.backend.no_persist = true;
        assert!(g.step(&paths(), "en7").await.is_err());
        assert!(!g.status().active);
        assert!(g.journal.is_some());
        g.backend.no_persist = false;
        g.step(&paths(), "en7").await.unwrap();
        g.backend.apply_fail = true;
        assert!(g.close().await.is_err());
        assert!(g.journal.is_some());
        g.backend.apply_fail = false;
        g.close().await.unwrap();
        assert!(!d.path().join("route.json").exists());
    }
    #[tokio::test]
    async fn third_path_replaces_missing_gateway_same_round() {
        let (_, mut g) = fixture();
        g.step(&paths(), "en7").await.unwrap();
        g.backend.gateway_missing.push("en0".into());
        g.step(&paths(), "en0").await.unwrap();
        assert_eq!(g.status().fallback_iface, "en8");
        assert!(g.backend.routes["Wi-Fi"].is_empty());
    }
    #[tokio::test]
    async fn v2_null_original_journal_migrates() {
        let (d, mut g) = fixture();
        g.step(&paths(), "en7").await.unwrap();
        let p = d.path().join("route.json");
        let mut j: serde_json::Value = serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
        j["version"] = 2.into();
        j["phone"] = j["failed_iface"].take();
        j.as_object_mut().unwrap().remove("failed_iface");
        j["original"] = serde_json::Value::Null;
        std::fs::write(&p, serde_json::to_vec(&j).unwrap()).unwrap();
        let mut next = RouteGuard::with_backend(p, g.backend).unwrap();
        next.close().await.unwrap();
        assert!(next.backend.routes["Wi-Fi"].is_empty());
    }
    #[test]
    fn route_parsers_and_scoped_vpn() {
        assert!(parse_routes("invalid").is_err());
        assert_eq!(
            parse_routes("There are no additional IPv4 routes on Wi-Fi.\n").unwrap(),
            vec![]
        );
        assert!(!has_default_tunnel("default link#24 UCSIg utun4"));
        assert!(!has_default_tunnel("default fe80::%utun4 UGcIg utun4"));
        assert!(has_default_tunnel("0/1 link#24 UGSc utun4"));
        assert!(has_default_tunnel("::/1 link#24 UGSc utun4"));
        let services = parse_order(
            "(1) iPhone\n(Hardware Port: iPhone USB, Device: en7)\n(2) Wi-Fi\n(Hardware Port: Wi-Fi, Device: en0)\n(*) Off\n(Hardware Port: USB Ethernet, Device: en8)\n",
        );
        assert_eq!(services.len(), 3);
        assert_eq!(services[0].device, "en7");
        assert!(services[0].tether());
        assert!(services[2].disabled);
        let android_tether = Service {
            name: "Cellular USB".into(),
            device: "en9".into(),
            port: "Cellular Modem".into(),
            disabled: false,
        };
        assert_eq!(
            tether_resolvers_for(&services[0], &[]),
            &["1.1.1.1", "8.8.8.8", "172.20.10.1"]
        );
        assert_eq!(
            tether_resolvers_for(&android_tether, &[]),
            &["1.1.1.1", "8.8.8.8"]
        );
    }
    #[tokio::test]
    async fn active_ranks_survive_transient_discovery_retry_failed_release_and_close_releases_legacy()
     {
        let (_, mut g) = fixture();
        g.backend.ranks = true;
        g.step(&paths(), "en7").await.unwrap();
        assert!(g.rank_active);
        let before = g.backend.plans.len();

        // Transient list() or tunnel() error while rank_active renews active plan
        // instead of dropping into legacy mode.
        g.backend.list_fail = true;
        g.step(&paths(), "en7").await.unwrap();
        assert!(g.rank_active);
        assert_eq!(g.backend.writes, 0);
        assert_eq!(g.backend.plans.len(), before + 1);
        assert_eq!(g.backend.plans.last().unwrap().failed, vec!["en7"]);
        g.backend.list_fail = false;

        g.backend.tunnel_fail = true;
        g.step(&paths(), "en7").await.unwrap();
        assert!(g.rank_active);
        assert_eq!(g.backend.writes, 0);
        g.backend.tunnel_fail = false;

        // If Plan::default() release fails transiently, rank_active must stay true so next tick retries!
        let mut recovered = paths();
        recovered[0].unusable = false;
        recovered[0].verified = true;
        g.backend.rank_fail = true;
        assert!(g.step(&recovered, "en0").await.is_err());
        assert!(g.rank_active);
        assert!(g.rank_plan.is_some());
        g.backend.rank_fail = false;
        g.step(&recovered, "en0").await.unwrap();
        assert!(!g.rank_active);
        assert_eq!(g.backend.plans.last(), Some(&Plan::default()));

        // Close must still release owned legacy routes even when rank release fails!
        g.backend.ranks = false;
        g.step(&paths(), "en7").await.unwrap();
        assert!(g.journal.is_some());
        g.backend.ranks = true;
        g.rank_active = true;
        g.backend.rank_fail = true;
        assert!(g.close().await.is_err());
        assert!(g.journal.is_none());
        assert!(g.backend.routes["Wi-Fi"].is_empty());
    }
    #[tokio::test]
    async fn non_default_failed_nic_leaves_healthy_native_untouched_or_prefers_native() {
        // Case 1: failed secondary LAN comes AFTER healthy native Wi-Fi -> do not assert ranks.
        let (_, mut g) = fixture();
        g.backend.services = [("Wi-Fi", "en0"), ("iPhone", "en7"), ("LAN", "en8")]
            .iter()
            .map(|(n, d)| Service {
                name: (*n).into(),
                device: (*d).into(),
                ..Default::default()
            })
            .collect();
        g.backend.ranks = true;
        let mut p = paths();
        p[0].unusable = false;
        p[0].verified = true;
        p[2].verified = false;
        p[2].unusable = true;
        g.step(&p, "en0").await.unwrap();
        assert!(g.backend.plans.is_empty());
        assert!(!g.status().active);

        // Case 2: failed NIC precedes healthy native Wi-Fi -> prefer native Wi-Fi, never hijack to high-score LAN!
        let (_, mut g2) = fixture();
        g2.backend.ranks = true;
        let mut p2 = paths();
        p2[2].score = 10.0; // LAN has highest score, but Wi-Fi (en0) is healthy native default!
        g2.step(&p2, "en0").await.unwrap();
        assert_eq!(
            g2.backend.plans.last(),
            Some(&Plan {
                fallback: "en0".into(),
                failed: vec!["en7".into()],
            })
        );
    }
    #[tokio::test]
    async fn step_legacy_preserves_active_status_when_tunnel_query_times_out() {
        let (_, mut g) = fixture();
        g.step(&paths(), "en7").await.unwrap();
        assert!(g.status().active);
        g.backend.tunnel_fail = true;
        assert!(g.step(&paths(), "en7").await.is_err());
        assert!(g.status().active);
        assert_eq!(g.status().fallback_iface, "en0");
    }
}
