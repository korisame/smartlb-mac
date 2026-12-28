//! macOS primitives are private to the proxy authority; diagnostics are read-only.
use super::proxyctl::{Applier, ApplyFuture, Operation};
use std::{collections::BTreeMap, future::Future, io, pin::Pin, sync::Arc, time::Duration};
use tokio::io::AsyncReadExt;
const NS: &str = "/usr/sbin/networksetup";
const ROUTE: &str = "/sbin/route";
const BYPASS: [&str; 8] = [
    "*.local",
    "localhost",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "127.0.0.0/8",
    "100.64.0.0/10",
];
type RunFuture<'a> = Pin<Box<dyn Future<Output = Result<String, String>> + Send + 'a>>;
trait Runner: Send + Sync {
    fn run<'a>(&'a self, ctx: &'a Operation, path: &'a str, args: &'a [&'a str]) -> RunFuture<'a>;
}
struct RealRunner;
impl Runner for RealRunner {
    fn run<'a>(&'a self, ctx: &'a Operation, path: &'a str, args: &'a [&'a str]) -> RunFuture<'a> {
        Box::pin(async move {
            ctx.check()?;
            let mut command = tokio::process::Command::new(path);
            command
                .args(args)
                .kill_on_drop(true)
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped());
            let mut child = command.spawn().map_err(|e| e.to_string())?;
            let stdout = child.stdout.take().expect("configured piped stdout");
            let stderr = child.stderr.take().expect("configured piped stderr");
            let read_out = tokio::spawn(async move {
                let mut bytes = vec![];
                stdout
                    .take(1 << 20)
                    .read_to_end(&mut bytes)
                    .await
                    .map(|_| bytes)
            });
            let read_err = tokio::spawn(async move {
                let mut bytes = vec![];
                stderr
                    .take(1 << 20)
                    .read_to_end(&mut bytes)
                    .await
                    .map(|_| bytes)
            });
            let until = ctx
                .deadline
                .min(tokio::time::Instant::now() + Duration::from_secs(5));
            let status = tokio::select! {
                _ = ctx.cancel.cancelled() => { let _ = child.kill().await; Err("cancelled".to_string()) },
                _ = tokio::time::sleep_until(until) => { let _ = child.kill().await; Err("deadline exceeded".to_string()) },
                status = child.wait() => status.map_err(|e| e.to_string())
            };
            // Child::kill awaits process reaping: no physical mutation can
            // survive this return and overlap the authority's next command.
            let s = match status {
                Err(e) => {
                    read_out.abort();
                    read_err.abort();
                    return Err(format!("{path} {args:?}: {e}"));
                }
                Ok(s) => s,
            };
            let stdout = read_out
                .await
                .map_err(|e| e.to_string())?
                .map_err(|e| e.to_string())?;
            let stderr = read_err
                .await
                .map_err(|e| e.to_string())?
                .map_err(|e| e.to_string())?;
            if !s.success() {
                Err(format!(
                    "{path} {args:?}: {s} ({})",
                    String::from_utf8_lossy(&stderr).trim()
                ))
            } else {
                Ok(String::from_utf8_lossy(&stdout).into_owned())
            }
        })
    }
}
pub(super) struct SysApplier {
    runner: Arc<dyn Runner>,
}
impl Default for SysApplier {
    fn default() -> Self {
        Self {
            runner: Arc::new(RealRunner),
        }
    }
}
fn is_non_physical_service(service: &crate::native::netcfg::Service) -> bool {
    let dev = &service.device;
    if dev.is_empty()
        || [
            "utun", "ppp", "ipsec", "lo", "gif", "stf", "awdl", "llw", "feth", "vmenet", "vmnet",
            "vboxnet", "bridge", "pktap", "iptap",
        ]
        .iter()
        .any(|p| dev.starts_with(p))
    {
        return true;
    }
    let hay = format!("{} {}", service.name, service.port).to_ascii_lowercase();
    [
        "tailscale",
        "speedify",
        "connectify",
        "wireguard",
        "vpn",
        "ipsec",
        "l2tp",
        "ikev2",
        "ppp",
        "network-extension",
    ]
    .iter()
    .any(|kw| hay.contains(kw))
}
fn parse_physical_services(order_output: &str, active_device: &str) -> Vec<String> {
    let parsed = crate::native::netcfg::parse_order(order_output);
    let mut active_name = String::new();
    let mut services = Vec::new();
    for s in parsed {
        if s.disabled || is_non_physical_service(&s) {
            continue;
        }
        if !active_device.is_empty() && s.device == active_device {
            active_name = s.name.clone();
        }
        if !services.iter().any(|existing| existing == &s.name) {
            services.push(s.name);
        }
    }
    prioritize(&mut services, &active_name);
    services
}
impl SysApplier {
    async fn run(&self, ctx: &Operation, path: &str, args: &[&str]) -> Result<String, String> {
        ctx.check()?;
        self.runner.run(ctx, path, args).await
    }
    async fn active_device(&self, ctx: &Operation) -> String {
        let Ok(route) = self.run(ctx, ROUTE, &["-n", "get", "default"]).await else {
            return String::new();
        };
        route
            .lines()
            .find_map(|l| {
                let f: Vec<_> = l.split_whitespace().collect();
                (f.len() == 2 && f[0] == "interface:").then(|| f[1].to_owned())
            })
            .unwrap_or_default()
    }
    async fn ordered_services(&self, ctx: &Operation) -> Result<Vec<String>, String> {
        let order = self.run(ctx, NS, &["-listnetworkserviceorder"]).await?;
        let active = self.active_device(ctx).await;
        Ok(parse_physical_services(&order, &active))
    }
    async fn settings(&self, ctx: &Operation, getter: &str, svc: &str) -> Option<Settings> {
        parse_settings(&self.run(ctx, NS, &[getter, svc]).await.ok()?)
    }
    async fn enable_socks(
        &self,
        ctx: &Operation,
        host: &str,
        port: u16,
    ) -> Result<Vec<String>, String> {
        let services = self.ordered_services(ctx).await?;
        let mut modified = vec![];
        let port_s = port.to_string();
        for svc in services {
            ctx.check()?;
            let socks = self.settings(ctx, "-getsocksfirewallproxy", &svc).await;
            ctx.check()?;
            if socks
                .as_ref()
                .is_none_or(|s| s.server != host || s.port != port || s.authenticated)
            {
                self.run(ctx, NS, &["-setsocksfirewallproxy", &svc, host, &port_s])
                    .await?;
            }
            ctx.check()?;
            if socks.as_ref().is_none_or(|s| !s.enabled) {
                self.run(ctx, NS, &["-setsocksfirewallproxystate", &svc, "on"])
                    .await?;
            }
            modified.push(svc.clone());
            let web = self.settings(ctx, "-getwebproxy", &svc).await;
            ctx.check()?;
            if web.is_none_or(|s| s.enabled) {
                let _ = self.run(ctx, NS, &["-setwebproxystate", &svc, "off"]).await;
            }
            let secure = self.settings(ctx, "-getsecurewebproxy", &svc).await;
            ctx.check()?;
            if secure.is_none_or(|s| s.enabled) {
                let _ = self
                    .run(ctx, NS, &["-setsecurewebproxystate", &svc, "off"])
                    .await;
            }
            ctx.check()?;
            let bypass = self.run(ctx, NS, &["-getproxybypassdomains", &svc]).await;
            ctx.check()?;
            // Preserve user exceptions and fail closed if the current list
            // cannot be read; networksetup replaces the entire list.
            if let Ok(raw) = bypass
                && let Some(domains) = merge_bypass_domains(&raw, &BYPASS)
                && !bypass_matches(&raw, &domains)
            {
                let mut args = vec!["-setproxybypassdomains", svc.as_str()];
                args.extend(domains.iter().map(String::as_str));
                let _ = self.run(ctx, NS, &args).await;
            }
            ctx.check()?;
        }
        Ok(modified)
    }
    async fn disable_socks(&self, ctx: &Operation) -> Result<Vec<String>, String> {
        let services = self.ordered_services(ctx).await?;
        let mut modified = vec![];
        let mut failures = vec![];
        // Restore every SOCKS path before spending budget on accessory cleanup.
        for svc in services {
            ctx.check()?;
            if let Some(s) = self.settings(ctx, "-getsocksfirewallproxy", &svc).await
                && !s.enabled
            {
                continue;
            }
            match self
                .run(ctx, NS, &["-setsocksfirewallproxystate", &svc, "off"])
                .await
            {
                Ok(_) => modified.push(svc),
                Err(e) if e.contains("is not a recognized network service") => {}
                Err(e) => failures.push(format!("disable SOCKS on {svc:?}: {e}")),
            }
        }
        for svc in &modified {
            if ctx.check().is_err() {
                break;
            }
            let _ = self.run(ctx, NS, &["-setwebproxystate", svc, "off"]).await;
            let _ = self
                .run(ctx, NS, &["-setsecurewebproxystate", svc, "off"])
                .await;
            // Bypass domains belong to the user and remain useful while the
            // proxy is off; never replace or clear them during disable.
        }
        if failures.is_empty() {
            Ok(modified)
        } else {
            Err(failures.join("; "))
        }
    }
}
impl Applier for SysApplier {
    fn enable<'a>(&'a self, ctx: &'a Operation, host: &'a str, port: u16) -> ApplyFuture<'a> {
        Box::pin(self.enable_socks(ctx, host, port))
    }
    fn disable<'a>(&'a self, ctx: &'a Operation) -> ApplyFuture<'a> {
        Box::pin(self.disable_socks(ctx))
    }
    fn emergency_disable<'a>(&'a self, ctx: &'a Operation) -> ApplyFuture<'a> {
        Box::pin(async move {
            let services = self.disable_socks(ctx).await?;
            for service in &services {
                for flag in ["-setautoproxystate", "-setproxyautodiscovery"] {
                    let _ = self.run(ctx, NS, &[flag, service, "off"]).await;
                }
            }
            Ok(services)
        })
    }
    fn is_enabled(&self) -> Option<bool> {
        #[cfg(target_os = "macos")]
        {
            mac_proxy::smartlb_socks_enabled().ok()
        }
        #[cfg(not(target_os = "macos"))]
        {
            None
        }
    }
}
#[derive(Debug)]
struct Settings {
    enabled: bool,
    server: String,
    port: u16,
    authenticated: bool,
}
fn parse_settings(raw: &str) -> Option<Settings> {
    let mut fields = BTreeMap::new();
    for l in raw.trim().lines() {
        let (k, v) = l.split_once(':')?;
        if fields.insert(k.trim(), v.trim()).is_some() {
            return None;
        }
    }
    if fields.len() != 4 {
        return None;
    }
    let enabled = match *fields.get("Enabled")? {
        "Yes" => true,
        "No" => false,
        _ => return None,
    };
    let server = fields.get("Server")?.to_string();
    let port = fields.get("Port")?.parse().ok()?;
    let authenticated = match *fields.get("Authenticated Proxy Enabled")? {
        "1" => true,
        "0" => false,
        _ => return None,
    };
    if enabled && (server.is_empty() || port == 0) {
        return None;
    }
    Some(Settings {
        enabled,
        server,
        port,
        authenticated,
    })
}
fn bypass_domains(raw: &str) -> Option<Vec<String>> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || (trimmed.starts_with("There aren't any bypass domains set on ")
            && trimmed.ends_with('.'))
    {
        return Some(Vec::new());
    }
    let mut domains = Vec::new();
    for line in trimmed.lines().map(str::trim) {
        if line.is_empty() || line.split_whitespace().count() != 1 {
            return None;
        }
        domains.push(line.to_owned());
    }
    Some(domains)
}
fn merge_bypass_domains(raw: &str, required: &[&str]) -> Option<Vec<String>> {
    let mut domains = bypass_domains(raw)?;
    for domain in required {
        if !domains
            .iter()
            .any(|existing| existing.eq_ignore_ascii_case(domain))
        {
            domains.push((*domain).to_owned());
        }
    }
    Some(domains)
}
fn bypass_matches(raw: &str, domains: &[String]) -> bool {
    let trimmed = raw.trim();
    !domains.is_empty()
        && !trimmed.is_empty()
        && trimmed
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .eq(domains.iter().map(String::as_str))
        && trimmed
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .all(|l| l.split_whitespace().count() == 1)
}
fn prioritize(services: &mut [String], active: &str) {
    if let Some(i) = services.iter().position(|s| s == active) {
        services[..=i].rotate_right(1);
    }
}
#[cfg(target_os = "macos")]
mod mac_proxy {
    use std::{
        ffi::{CStr, c_char, c_int, c_void},
        io, ptr,
    };
    type CFTypeRef = *const c_void;
    type CFDictionaryRef = *const c_void;
    type CFStringRef = *const c_void;
    type CFNumberRef = *const c_void;
    type CFTypeID = usize;
    const K_CF_NUMBER_SINT32_TYPE: isize = 3;
    const K_CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;
    const K_SC_STATUS_OK: c_int = 0;
    const K_SC_STATUS_NO_KEY: c_int = 1004;

    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        fn CFRelease(cf: CFTypeRef);
        fn CFGetTypeID(cf: CFTypeRef) -> CFTypeID;
        fn CFNumberGetTypeID() -> CFTypeID;
        fn CFNumberGetValue(number: CFNumberRef, the_type: isize, value_ptr: *mut c_void) -> u8;
        fn CFStringGetTypeID() -> CFTypeID;
        fn CFStringGetCString(
            the_string: CFStringRef,
            buffer: *mut c_char,
            buffer_size: isize,
            encoding: u32,
        ) -> u8;
        fn CFDictionaryGetValueIfPresent(
            the_dict: CFDictionaryRef,
            key: *const c_void,
            value: *mut *const c_void,
        ) -> u8;
    }
    #[link(name = "SystemConfiguration", kind = "framework")]
    unsafe extern "C" {
        fn SCDynamicStoreCopyProxies(store: CFTypeRef) -> CFDictionaryRef;
        fn SCError() -> c_int;
        static kSCPropNetProxiesSOCKSEnable: CFStringRef;
        static kSCPropNetProxiesSOCKSProxy: CFStringRef;
        static kSCPropNetProxiesSOCKSPort: CFStringRef;
    }
    unsafe fn dict_i32(dict: CFDictionaryRef, key: CFStringRef) -> Option<i32> {
        let mut raw: *const c_void = ptr::null();
        if unsafe { CFDictionaryGetValueIfPresent(dict, key, &mut raw) } == 0 || raw.is_null() {
            return None;
        }
        if unsafe { CFGetTypeID(raw) != CFNumberGetTypeID() } {
            return None;
        }
        let mut value: i32 = 0;
        if unsafe {
            CFNumberGetValue(
                raw,
                K_CF_NUMBER_SINT32_TYPE,
                (&mut value as *mut i32).cast::<c_void>(),
            )
        } != 0
        {
            Some(value)
        } else {
            None
        }
    }
    unsafe fn dict_string(dict: CFDictionaryRef, key: CFStringRef) -> Option<String> {
        let mut raw: *const c_void = ptr::null();
        if unsafe { CFDictionaryGetValueIfPresent(dict, key, &mut raw) } == 0 || raw.is_null() {
            return None;
        }
        if unsafe { CFGetTypeID(raw) != CFStringGetTypeID() } {
            return None;
        }
        let mut buf = [0i8; 256];
        if unsafe {
            CFStringGetCString(
                raw,
                buf.as_mut_ptr(),
                buf.len() as isize,
                K_CF_STRING_ENCODING_UTF8,
            )
        } != 0
        {
            Some(
                unsafe { CStr::from_ptr(buf.as_ptr()) }
                    .to_string_lossy()
                    .into_owned(),
            )
        } else {
            None
        }
    }
    pub fn smartlb_socks_enabled() -> io::Result<bool> {
        // SAFETY: NULL creates a temporary SCDynamicStore session and returns a
        // retained CFDictionaryRef (or NULL with SCError set). Release frees it.
        let dict = unsafe { SCDynamicStoreCopyProxies(ptr::null()) };
        if dict.is_null() {
            let code = unsafe { SCError() };
            return match code {
                K_SC_STATUS_OK | K_SC_STATUS_NO_KEY => Ok(false),
                _ => Err(io::Error::other(format!(
                    "SCDynamicStoreCopyProxies failed (SCError={code})"
                ))),
            };
        }
        struct Release(CFTypeRef);
        impl Drop for Release {
            fn drop(&mut self) {
                if !self.0.is_null() {
                    // SAFETY: dict was returned retained by SCDynamicStoreCopyProxies.
                    unsafe { CFRelease(self.0) };
                }
            }
        }
        let _guard = Release(dict);
        if unsafe { dict_i32(dict, kSCPropNetProxiesSOCKSEnable) } != Some(1) {
            return Ok(false);
        }
        let host = unsafe { dict_string(dict, kSCPropNetProxiesSOCKSProxy) };
        let port = unsafe { dict_i32(dict, kSCPropNetProxiesSOCKSPort) };
        Ok(host.as_deref() == Some("127.0.0.1") && port == Some(1080))
    }
}
pub async fn any_socks_enabled() -> io::Result<bool> {
    #[cfg(target_os = "macos")]
    {
        tokio::task::spawn_blocking(mac_proxy::smartlb_socks_enabled)
            .await
            .map_err(io::Error::other)?
    }
    #[cfg(not(target_os = "macos"))]
    {
        Ok(false)
    }
}
pub async fn is_listening(addr: &str) -> bool {
    tokio::time::timeout(
        Duration::from_millis(500),
        tokio::net::TcpStream::connect(addr),
    )
    .await
    .is_ok_and(|r| r.is_ok())
}
pub async fn status() -> Result<BTreeMap<String, String>, String> {
    let a = SysApplier::default();
    let ctx = Operation::new(Duration::from_secs(30));
    let mut out = BTreeMap::new();
    for service in a.ordered_services(&ctx).await? {
        let on = a
            .run(&ctx, NS, &["-getsocksfirewallproxy", &service])
            .await
            .is_ok_and(|s| s.contains("Enabled: Yes"));
        out.insert(service, if on { "on" } else { "off" }.into());
    }
    Ok(out)
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    struct Fake {
        calls: Mutex<Vec<Vec<String>>>,
        known: bool,
        fail_service: Option<String>,
        fail_flag: Option<&'static str>,
        cancel_at: Option<&'static str>,
        bypass_raw: &'static str,
    }
    impl Runner for Fake {
        fn run<'a>(
            &'a self,
            ctx: &'a Operation,
            path: &'a str,
            args: &'a [&'a str],
        ) -> RunFuture<'a> {
            Box::pin(async move {
                self.calls
                    .lock()
                    .unwrap()
                    .push(args.iter().map(|s| s.to_string()).collect());
                if self.cancel_at == args.first().copied() {
                    ctx.cancel.cancel();
                }
                if self.fail_flag == args.first().copied() {
                    return Err("fixture command failure".into());
                }
                if args.first() == Some(&"-listallnetworkservices") {
                    return Ok("An asterisk denotes disabled services\nWi-Fi\nEthernet\niPhone USB\n*Disabled\n".into());
                }
                if path == ROUTE {
                    return Ok(" interface: en7\n".into());
                }
                if args.first() == Some(&"-listnetworkserviceorder") {
                    return Ok("(1) Wi-Fi\n(Hardware Port: Wi-Fi, Device: en0)\n(2) Ethernet\n(Hardware Port: Ethernet, Device: en8)\n(3) iPhone USB\n(Hardware Port: iPhone USB, Device: en7)\n(4) Tailscale\n(Hardware Port: io.tailscale.ipn.macos.network-extension, Device: )\n(5) Speedify\n(Hardware Port: com.connectify.Speedify, Device: )\n(*) Disabled\n(Hardware Port: USB, Device: en9)\n".into());
                }
                if args.first() == Some(&"-getproxybypassdomains") {
                    return Ok(self.bypass_raw.into());
                }
                if args.first() == Some(&"-setsocksfirewallproxystate")
                    && self.fail_service.as_deref() == args.get(1).copied()
                {
                    return Err("fixture failure".into());
                }
                if self.known {
                    if args.first() == Some(&"-getsocksfirewallproxy") {
                        return Ok("Enabled: Yes\nServer: 127.0.0.1\nPort: 1080\nAuthenticated Proxy Enabled: 0\n".into());
                    }
                    if matches!(
                        args.first().copied(),
                        Some("-getwebproxy" | "-getsecurewebproxy")
                    ) {
                        return Ok(
                            "Enabled: No\nServer: \nPort: 0\nAuthenticated Proxy Enabled: 0\n"
                                .into(),
                        );
                    }
                }
                Ok(String::new())
            })
        }
    }
    fn fixture(
        known: bool,
        fail: Option<&str>,
        cancel_at: Option<&'static str>,
    ) -> (SysApplier, Arc<Fake>) {
        let f = Arc::new(Fake {
            calls: Mutex::new(vec![]),
            known,
            fail_service: fail.map(str::to_owned),
            fail_flag: None,
            cancel_at,
            bypass_raw: "*.local\nlocalhost\n10.0.0.0/8\n172.16.0.0/12\n192.168.0.0/16\n169.254.0.0/16\n127.0.0.0/8\n100.64.0.0/10\n",
        });
        (SysApplier { runner: f.clone() }, f)
    }
    #[test]
    fn settings_only_skip_proven_complete_values() {
        assert!(
            parse_settings("Enabled: No\nServer: \nPort: 0\nAuthenticated Proxy Enabled: 0")
                .is_some()
        );
        for raw in [
            "",
            "Enabled: Yes",
            "Enabled: No\nServer: x\nPort: 70000\nAuthenticated Proxy Enabled: 0",
            "Enabled: Yes\nServer: \nPort: 1080\nAuthenticated Proxy Enabled: 0",
            "Enabled: No\nServer: x\nPort: 1\nAuthenticated Proxy Enabled: 2",
        ] {
            assert!(parse_settings(raw).is_none(), "{raw}");
        }
        let expected: Vec<String> = BYPASS.iter().map(|s| (*s).into()).collect();
        assert!(bypass_matches(&expected.join("\n"), &expected));
        assert!(bypass_matches(
            &format!("{}\n\n", expected.join("\n")),
            &expected
        ));
        assert!(!bypass_matches("", &expected));
        assert_eq!(
            merge_bypass_domains("custom.example\n*.local\n", &BYPASS),
            Some(
                vec![
                    "custom.example",
                    "*.local",
                    "localhost",
                    "10.0.0.0/8",
                    "172.16.0.0/12",
                    "192.168.0.0/16",
                    "169.254.0.0/16",
                    "127.0.0.0/8",
                    "100.64.0.0/10"
                ]
                .into_iter()
                .map(str::to_owned)
                .collect()
            )
        );
        assert_eq!(merge_bypass_domains("", &BYPASS), Some(expected.clone()));
        assert_eq!(
            merge_bypass_domains("There aren't any bypass domains set on Wi-Fi.", &BYPASS),
            Some(expected)
        );
        for unknown in [
            "networksetup failed unexpectedly",
            "custom domain with spaces",
            "domain.example\nnot a domain",
        ] {
            assert_eq!(merge_bypass_domains(unknown, &BYPASS), None, "{unknown}");
        }
    }
    #[tokio::test]
    async fn confirmed_settings_skip_writes_but_are_read_fresh_each_time() {
        let (a, f) = fixture(true, None, None);
        for _ in 0..2 {
            assert_eq!(
                a.enable_socks(&Operation::new(Duration::from_secs(5)), "127.0.0.1", 1080)
                    .await
                    .unwrap()
                    .len(),
                3
            );
        }
        let calls = f.calls.lock().unwrap();
        assert!(!calls.iter().any(|c| c[0].starts_with("-set")));
        assert_eq!(
            calls
                .iter()
                .filter(|c| c[0] == "-getsocksfirewallproxy")
                .count(),
            6
        );
        let reads: Vec<_> = calls
            .iter()
            .filter(|c| c[0] == "-getsocksfirewallproxy")
            .map(|c| c[1].as_str())
            .collect();
        assert_eq!(&reads[..3], &["iPhone USB", "Wi-Fi", "Ethernet"]);
    }
    #[tokio::test]
    async fn unknown_reads_retain_writes() {
        let (a, f) = fixture(false, None, None);
        a.enable_socks(&Operation::new(Duration::from_secs(5)), "127.0.0.1", 1080)
            .await
            .unwrap();
        let c = f.calls.lock().unwrap();
        for flag in [
            "-setsocksfirewallproxy",
            "-setsocksfirewallproxystate",
            "-setwebproxystate",
            "-setsecurewebproxystate",
        ] {
            assert_eq!(c.iter().filter(|c| c[0] == flag).count(), 3);
        }
        assert_eq!(
            c.iter()
                .filter(|c| c[0] == "-setproxybypassdomains")
                .count(),
            0
        );
    }
    #[tokio::test]
    async fn enable_appends_lan_bypasses_without_discarding_user_exceptions() {
        let f = Arc::new(Fake {
            calls: Mutex::new(vec![]),
            known: false,
            fail_service: None,
            fail_flag: None,
            cancel_at: None,
            bypass_raw: "custom.example\n*.local\n169.254/16\n",
        });
        let a = SysApplier { runner: f.clone() };
        a.enable_socks(&Operation::new(Duration::from_secs(5)), "127.0.0.1", 1080)
            .await
            .unwrap();
        let calls = f.calls.lock().unwrap();
        let write = calls
            .iter()
            .find(|c| c.first().is_some_and(|arg| arg == "-setproxybypassdomains"))
            .unwrap();
        assert_eq!(
            &write[2..],
            [
                "custom.example",
                "*.local",
                "169.254/16",
                "localhost",
                "10.0.0.0/8",
                "172.16.0.0/12",
                "192.168.0.0/16",
                "169.254.0.0/16",
                "127.0.0.0/8",
                "100.64.0.0/10",
            ]
        );
    }
    #[tokio::test]
    async fn disable_never_rewrites_user_bypass_domains() {
        let (a, f) = fixture(false, None, None);
        a.disable_socks(&Operation::new(Duration::from_secs(5)))
            .await
            .unwrap();
        assert!(
            !f.calls
                .lock()
                .unwrap()
                .iter()
                .any(|c| { c.first().is_some_and(|arg| arg == "-setproxybypassdomains") })
        );
    }
    #[tokio::test]
    async fn unreadable_bypass_list_is_never_overwritten() {
        let f = Arc::new(Fake {
            calls: Mutex::new(vec![]),
            known: false,
            fail_service: None,
            fail_flag: Some("-getproxybypassdomains"),
            cancel_at: None,
            bypass_raw: "",
        });
        SysApplier { runner: f.clone() }
            .enable_socks(&Operation::new(Duration::from_secs(5)), "127.0.0.1", 1080)
            .await
            .unwrap();
        assert!(
            !f.calls
                .lock()
                .unwrap()
                .iter()
                .any(|c| { c.first().is_some_and(|arg| arg == "-setproxybypassdomains") })
        );
    }
    #[tokio::test]
    async fn critical_enable_errors_propagate_and_accessory_errors_remain_tolerated() {
        for (flag, critical) in [
            ("-setsocksfirewallproxy", true),
            ("-setsocksfirewallproxystate", true),
            ("-setwebproxystate", false),
            ("-setsecurewebproxystate", false),
            ("-setproxybypassdomains", false),
        ] {
            let fake = Arc::new(Fake {
                calls: Mutex::new(vec![]),
                known: false,
                fail_service: None,
                fail_flag: Some(flag),
                cancel_at: None,
                bypass_raw: "",
            });
            let result = SysApplier { runner: fake }
                .enable_socks(&Operation::new(Duration::from_secs(5)), "127.0.0.1", 1080)
                .await;
            assert_eq!(result.is_err(), critical, "{flag}");
        }
    }
    #[tokio::test]
    async fn disable_active_first_all_socks_before_cleanup_and_reports_secondary_failure() {
        let (a, f) = fixture(false, Some("Wi-Fi"), None);
        assert!(
            a.disable_socks(&Operation::new(Duration::from_secs(5)))
                .await
                .unwrap_err()
                .contains("Wi-Fi")
        );
        let c = f.calls.lock().unwrap();
        let mutations: Vec<_> = c.iter().filter(|c| c[0].starts_with("-set")).collect();
        assert_eq!(mutations[0][1], "iPhone USB");
        assert!(
            mutations[..3]
                .iter()
                .all(|c| c[0] == "-setsocksfirewallproxystate")
        );
        assert_eq!(mutations[2][1], "Ethernet");
    }
    #[tokio::test]
    async fn cancellation_stops_future_enable_commands() {
        for phase in [
            "-getsocksfirewallproxy",
            "-setsocksfirewallproxy",
            "-setsocksfirewallproxystate",
            "-getwebproxy",
            "-getsecurewebproxy",
            "-getproxybypassdomains",
        ] {
            let (a, f) = fixture(false, None, Some(phase));
            assert!(
                a.enable_socks(&Operation::new(Duration::from_secs(5)), "127.0.0.1", 1080)
                    .await
                    .is_err()
            );
            assert!(
                !f.calls
                    .lock()
                    .unwrap()
                    .iter()
                    .any(|c| c.get(1).is_some_and(|s| s == "Wi-Fi"))
            );
        }
    }
    #[tokio::test]
    async fn real_runner_deadline_cancels_local_child_only() {
        let ctx = Operation::new(Duration::from_millis(30));
        let start = Instant::now();
        assert!(RealRunner.run(&ctx, "/bin/sleep", &["5"]).await.is_err());
        assert!(start.elapsed() < Duration::from_secs(1));
    }
    #[tokio::test]
    async fn excludes_vpn_services_and_emergency_disable_omits_removed_flags() {
        let (a, f) = fixture(false, None, None);
        let svcs = a
            .ordered_services(&Operation::new(Duration::from_secs(5)))
            .await
            .unwrap();
        assert_eq!(svcs, vec!["iPhone USB", "Wi-Fi", "Ethernet"]);
        assert!(!svcs.iter().any(|s| s == "Tailscale" || s == "Speedify"));
        a.emergency_disable(&Operation::new(Duration::from_secs(5)))
            .await
            .unwrap();
        {
            let calls = f.calls.lock().unwrap();
            for deprecated in [
                "-setftpproxystate",
                "-setstreamingproxystate",
                "-setgopherproxystate",
            ] {
                assert!(!calls.iter().any(|c| c[0] == deprecated), "{deprecated}");
            }
            assert!(calls.iter().any(|c| c[0] == "-setautoproxystate"));
            assert!(calls.iter().any(|c| c[0] == "-setproxyautodiscovery"));
        }
        assert!(any_socks_enabled().await.is_ok());
    }
    use std::time::Instant;
}
