//! Native Wi-Fi-bound portal browser. Only the independent Wi-Fi probe declares success.
use super::{portal_script, worker::Paths};
use block2::{DynBlock, RcBlock};
use objc2::{
    MainThreadOnly, define_class, msg_send,
    rc::Retained,
    runtime::{AnyObject, Bool, ProtocolObject},
};
use objc2_app_kit::*;
use objc2_foundation::*;
use objc2_web_kit::*;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
    ffi::{CString, c_char, c_void},
    io::{BufRead, BufReader, Read},
    process::{Child, ChildStdin, Command, Stdio},
    sync::mpsc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

#[link(name = "Network", kind = "framework")]
unsafe extern "C" {
    fn nw_endpoint_create_host(host: *const c_char, port: *const c_char) -> *mut AnyObject;
    fn nw_proxy_config_create_socksv5(endpoint: *mut AnyObject) -> *mut AnyObject;
    fn nw_proxy_config_set_username_and_password(
        proxy: *mut AnyObject,
        user: *const c_char,
        password: *const c_char,
    );
    fn nw_proxy_config_set_failover_allowed(proxy: *mut AnyObject, allowed: bool);
    fn nw_path_monitor_create() -> *mut c_void;
    fn nw_path_monitor_set_queue(monitor: *mut c_void, queue: *const dispatch2::DispatchQueue);
    fn nw_path_monitor_set_update_handler(
        monitor: *mut c_void,
        handler: &DynBlock<dyn Fn(*mut c_void)>,
    );
    fn nw_path_monitor_start(monitor: *mut c_void);
}
/// Keep the monitor alive for the process lifetime, before AppKit and WebKit.
/// Network.framework owns/copies the callback and queue; the monitor deliberately
/// remains retained so its implicit network context is initialized only once.
pub fn warmup() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| unsafe {
        let monitor = nw_path_monitor_create();
        if !monitor.is_null() {
            let queue =
                dispatch2::DispatchQueue::new("io.github.korisame.smartlb.network-warmup", None);
            let block = RcBlock::new(|_: *mut c_void| {});
            nw_path_monitor_set_update_handler(monitor, &block);
            nw_path_monitor_set_queue(monitor, &*queue);
            nw_path_monitor_start(monitor);
            std::mem::forget(queue);
        }
    });
}
pub fn json_object(value: &Value) -> Retained<AnyObject> {
    let data = NSData::with_bytes(&serde_json::to_vec(value).unwrap());
    NSJSONSerialization::JSONObjectWithData_options_error(
        &data,
        NSJSONReadingOptions::FragmentsAllowed,
    )
    .expect("valid JSON")
}
pub unsafe fn object_json(object: *mut AnyObject) -> Option<Value> {
    let object = unsafe { object.as_ref() }?;
    // Wrap any JS fragment in a 1-element NSArray and check `isValidJSONObject`
    // before invoking NSJSONSerialization so non-JSON objects (e.g. NSDate, NaN)
    // cannot raise an ObjC NSInvalidArgumentException across the FFI boundary.
    let wrapped = NSArray::from_slice(&[object]);
    if !unsafe { NSJSONSerialization::isValidJSONObject(&wrapped) } {
        return None;
    }
    let data = unsafe {
        NSJSONSerialization::dataWithJSONObject_options_error(
            &wrapped,
            NSJSONWritingOptions::empty(),
        )
    }
    .ok()?;
    let Value::Array(mut items) = serde_json::from_slice::<Value>(&data.to_vec()).ok()? else {
        return None;
    };
    items.pop()
}
pub fn javascript(
    view: &WKWebView,
    script: &str,
    args: Value,
    completion: impl Fn(Result<Value, String>) + 'static,
) {
    if !args.is_object() {
        completion(Err("Parametri JavaScript non validi".into()));
        return;
    }
    let object = json_object(&args);
    let args: Retained<NSDictionary<NSString, AnyObject>> =
        unsafe { Retained::cast_unchecked(object) };
    let callback = RcBlock::new(move |object: *mut AnyObject, error: *mut NSError| {
        let result = if error.is_null() {
            unsafe { object_json(object) }.ok_or_else(|| "Risposta WebKit non valida".into())
        } else {
            Err(unsafe { &*error }.localizedDescription().to_string())
        };
        completion(result);
    });
    // SAFETY: arguments originate from a JSON object and all calls remain on the main thread.
    unsafe {
        view.callAsyncJavaScript_arguments_inFrame_inContentWorld_completionHandler(
            &NSString::from_str(script),
            Some(&args),
            None,
            &WKContentWorld::defaultClientWorld(MainThreadMarker::new().unwrap()),
            Some(&callback),
        );
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Profile {
    #[serde(rename = "fullName")]
    pub full_name: String,
    #[serde(rename = "firstName")]
    pub first_name: String,
    #[serde(rename = "lastName")]
    pub last_name: String,
    pub email: String,
    pub phone: String,
    #[serde(rename = "phoneCountryCode", default)]
    pub phone_country_code: Option<String>,
    #[serde(rename = "phoneNational", default)]
    pub phone_national: Option<String>,
}
#[derive(Debug, Deserialize)]
struct ProxyInfo {
    address: String,
    username: String,
    password: String,
}
struct Ready {
    generation: u64,
    result: Result<(Child, ChildStdin, ProxyInfo), String>,
}
thread_local! {pub static PORTAL:RefCell<Option<Portal>>=const{RefCell::new(None)};}
pub fn with_portal(f: impl FnOnce(&mut Portal)) {
    PORTAL.with(|slot| {
        if let Ok(mut slot) = slot.try_borrow_mut()
            && let Some(p) = slot.as_mut()
        {
            f(p);
        }
    });
}
pub struct Portal {
    pub enabled: bool,
    pub status: String,
    pub status_history: Vec<String>,
    pub window: Option<Retained<NSWindow>>,
    pub web: Option<Retained<WKWebView>>,
    pub profile_path: std::path::PathBuf,
    pub attempt_path: std::path::PathBuf,
    pub helper_path: std::path::PathBuf,
    pub helper_arguments: Vec<String>,
    attempts: BTreeMap<String, f64>,
    generation: u64,
    key: String,
    latest_key: String,
    process: Option<Child>,
    input: Option<ChildStdin>,
    delegate: Retained<PortalDelegate>,
    tx: mpsc::Sender<Ready>,
    rx: mpsc::Receiver<Ready>,
    automatic: bool,
    busy: bool,
    starting: bool,
    steps: usize,
    retries: usize,
    started: Instant,
    last_action: Option<Instant>,
    open_proofs: usize,
    profile: Option<Profile>,
    submitted: bool,
    signatures: BTreeSet<String>,
    next_retry: Option<Instant>,
}
impl Portal {
    pub fn new(paths: Paths, mtm: MainThreadMarker) -> Self {
        let defaults = NSUserDefaults::standardUserDefaults();
        let enabled = defaults
            .objectForKey(ns_string!("autoPortalLoginEnabled"))
            .is_none()
            || defaults.boolForKey(ns_string!("autoPortalLoginEnabled"));
        let attempt_path = paths.state.join("portal-attempts.json");
        let profile_path = paths.state.join("portal-profile.json");
        let helper_path = paths.portal();
        let attempts = std::fs::read(&attempt_path)
            .ok()
            .and_then(|s| serde_json::from_slice(&s).ok())
            .unwrap_or_default();
        let (tx, rx) = mpsc::channel();
        Self {
            enabled,
            status: "Automatico per i portali compatibili".into(),
            status_history: vec![],
            window: None,
            web: None,
            profile_path,
            attempt_path,
            helper_path,
            helper_arguments: vec![],
            attempts,
            generation: 0,
            key: String::new(),
            latest_key: String::new(),
            process: None,
            input: None,
            delegate: PortalDelegate::new(mtm),
            tx,
            rx,
            automatic: false,
            busy: false,
            starting: false,
            steps: 0,
            retries: 0,
            started: Instant::now(),
            last_action: None,
            open_proofs: 0,
            profile: None,
            submitted: false,
            signatures: BTreeSet::new(),
            next_retry: None,
        }
    }
    fn status(&mut self, s: impl Into<String>) {
        let s = s.into();
        if self.status != s {
            println!(
                "{} app ev=portal status={:?}",
                chrono::Local::now().to_rfc3339(),
                s
            );
            self.status = s.clone();
            self.status_history.push(s);
        }
    }
    pub fn set_enabled(&mut self, value: bool) {
        self.enabled = value;
        NSUserDefaults::standardUserDefaults()
            .setBool_forKey(value, ns_string!("autoPortalLoginEnabled"));
        if !value && self.automatic {
            self.stop();
        }
        self.status(if value {
            "Automatico per i portali compatibili"
        } else {
            "Login automatico disattivato"
        });
    }
    fn fingerprint(s: &str) -> String {
        format!("{:x}", Sha256::digest(s.as_bytes()))
    }
    fn save_attempts(&self) {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        if let Ok(data) = serde_json::to_vec(&self.attempts)
            && let Some(parent) = self.attempt_path.parent()
        {
            let temp = parent.join(format!(".portal-attempts-{}.tmp", uuid::Uuid::new_v4()));
            let write = (|| -> std::io::Result<()> {
                let mut file = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&temp)?;
                file.write_all(&data)?;
                file.sync_all()?;
                drop(file);
                std::fs::rename(&temp, &self.attempt_path)
            })();
            if write.is_err() {
                let _ = std::fs::remove_file(&temp);
            }
        }
    }
    fn now() -> f64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs_f64()
    }
    fn record(&mut self, key: &str) {
        let now = Self::now();
        self.attempts.retain(|_, time| now - *time < 1800.);
        self.attempts.insert(Self::fingerprint(key), now);
        self.save_attempts();
    }
    pub fn observe(&mut self, key: &str, device: &str, state: &str) {
        self.latest_key = key.into();
        if !self.key.is_empty() && self.key != key {
            self.stop();
        }
        if key.is_empty() {
            return;
        }
        if state == "open" {
            self.open_proofs += 1;
            if self.open_proofs >= 2 {
                if self.attempts.remove(&Self::fingerprint(key)).is_some() {
                    self.save_attempts();
                }
                if !self.key.is_empty() {
                    let submitted = self.submitted;
                    self.stop();
                    self.status(if submitted {
                        "Accesso Wi-Fi completato"
                    } else {
                        "Wi-Fi connessa"
                    });
                }
            }
            return;
        }
        self.open_proofs = 0;
        if state != "captive" || !self.enabled || !self.key.is_empty() || self.starting {
            return;
        }
        if Self::now()
            - self
                .attempts
                .get(&Self::fingerprint(key))
                .copied()
                .unwrap_or(0.)
            < 1800.
        {
            self.status("Serve il tuo intervento: premi Login Wi-Fi");
            return;
        }
        self.begin(key, device, true);
    }
    pub fn manual(&mut self, key: &str, device: &str) {
        if key.is_empty() || device.is_empty() {
            self.status("Collegati a una rete Wi-Fi prima di fare il login");
            return;
        }
        if self.key == key
            && let Some(window) = self.window.as_ref()
        {
            self.automatic = false;
            window.makeKeyAndOrderFront(None);
            #[allow(deprecated)]
            NSApplication::sharedApplication(MainThreadMarker::new().unwrap())
                .activateIgnoringOtherApps(true);
            self.status("Completa il login nella finestra Wi-Fi");
            return;
        }
        self.stop();
        self.latest_key = key.into();
        self.begin(key, device, false);
    }
    fn begin(&mut self, key: &str, device: &str, auto: bool) {
        if auto {
            use std::os::unix::fs::PermissionsExt;
            let private_ok = std::fs::metadata(&self.profile_path)
                .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o077 == 0);
            self.profile = if private_ok {
                std::fs::read(&self.profile_path)
                    .ok()
                    .and_then(|d| serde_json::from_slice(&d).ok())
            } else {
                None
            };
            if self.profile.is_none() {
                self.status("Profilo mancante: usa Login Wi-Fi");
                self.record(key);
                return;
            }
        }
        self.record(key);
        self.key = key.into();
        self.automatic = auto;
        self.starting = true;
        self.started = Instant::now();
        self.steps = 0;
        self.retries = 0;
        self.open_proofs = 0;
        self.submitted = false;
        self.signatures.clear();
        self.last_action = None;
        self.generation += 1;
        self.status(if auto {
            "Accesso automatico alla Wi-Fi…"
        } else {
            "Apro il portale Wi-Fi…"
        });
        let generation = self.generation;
        let path = self.helper_path.clone();
        let helper_arguments = self.helper_arguments.clone();
        let device = device.to_string();
        let tx = self.tx.clone();
        std::thread::Builder::new()
            .name("SmartLB portal session startup".into())
            .spawn(move || {
                let result = (|| {
                    let mut child = Command::new(path)
                        .args(helper_arguments)
                        .args(["--interface", &device])
                        .env_clear()
                        .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
                        .env("HOME", std::env::var_os("HOME").unwrap_or_default())
                        .env("TMPDIR", std::env::temp_dir())
                        .stdin(Stdio::piped())
                        .stdout(Stdio::piped())
                        .stderr(Stdio::null())
                        .spawn()
                        .map_err(|e| e.to_string())?;
                    let stdin = child.stdin.take().unwrap();
                    let stdout = child.stdout.take().unwrap();
                    let (line_tx, line_rx) = mpsc::channel();
                    std::thread::spawn(move || {
                        let mut reader = BufReader::new(stdout);
                        let mut bytes = Vec::new();
                        let result = reader
                            .by_ref()
                            .take(4097)
                            .read_until(b'\n', &mut bytes)
                            .map(|_| bytes);
                        let _ = line_tx.send(result);
                    });
                    let info = line_rx
                        .recv_timeout(Duration::from_secs(8))
                        .ok()
                        .and_then(Result::ok)
                        .filter(|d| d.len() <= 4096)
                        .and_then(|d| serde_json::from_slice::<ProxyInfo>(&d).ok());
                    match info {
                        Some(info) => Ok((child, stdin, info)),
                        None => {
                            drop(stdin);
                            let _ = child.kill();
                            let _ = child.wait();
                            Err("Portale Wi-Fi non raggiungibile".into())
                        }
                    }
                })();
                let ready = Ready { generation, result };
                if let Err(error) = tx.send(ready)
                    && let Ok((mut child, input, _)) = error.0.result
                {
                    drop(input);
                    let _ = child.kill();
                    let _ = child.wait();
                }
            })
            .expect("portal startup thread");
    }
    pub fn poll(&mut self) {
        while let Ok(ready) = self.rx.try_recv() {
            if ready.generation != self.generation {
                if let Ok((child, input, _)) = ready.result {
                    cleanup(child, input);
                }
                continue;
            }
            self.starting = false;
            match ready.result {
                Ok((child, input, info)) => {
                    self.process = Some(child);
                    self.input = Some(input);
                    if let Err(e) = self.browser(info, !self.automatic) {
                        self.stop();
                        self.status(e);
                    }
                }
                Err(e) => {
                    self.stop();
                    self.status(e);
                }
            }
        }
        if self
            .process
            .as_mut()
            .is_some_and(|p| p.try_wait().ok().flatten().is_some())
        {
            self.stop();
            self.status("Collegamento Wi-Fi cambiato: riprova Login Wi-Fi");
        }
        if self.starting && self.started.elapsed() > Duration::from_secs(9) {
            self.stop();
            self.status("Portale Wi-Fi non raggiungibile");
        }
        if self.next_retry.is_some_and(|t| Instant::now() >= t) {
            self.next_retry = None;
            if let Some(web) = self.web.as_ref() {
                load_initial(web);
            }
        }
    }
    fn browser(&mut self, info: ProxyInfo, show: bool) -> Result<(), String> {
        let port = info
            .address
            .rsplit(':')
            .next()
            .and_then(|s| s.parse::<u16>().ok())
            .filter(|p| *p > 0)
            .ok_or_else(|| "Connessione al portale non disponibile".to_string())?;
        if !info.address.starts_with("127.0.0.1:") {
            return Err("Connessione al portale non disponibile".into());
        }
        let mtm = MainThreadMarker::new().unwrap();
        // SAFETY: Network's ObjC-compatible objects are retained by NSArray/property.
        // Each create returns +1, transferred into Retained to release exactly once.
        unsafe {
            let endpoint = Retained::from_raw(nw_endpoint_create_host(
                c"127.0.0.1".as_ptr(),
                CString::new(port.to_string()).unwrap().as_ptr(),
            ))
            .ok_or("Connessione al portale non disponibile")?;
            let proxy = Retained::from_raw(nw_proxy_config_create_socksv5(
                Retained::as_ptr(&endpoint).cast_mut(),
            ))
            .ok_or("Connessione al portale non disponibile")?;
            let user = CString::new(info.username).map_err(|_| "Credenziale portale non valida")?;
            let password =
                CString::new(info.password).map_err(|_| "Credenziale portale non valida")?;
            nw_proxy_config_set_failover_allowed(Retained::as_ptr(&proxy).cast_mut(), false);
            nw_proxy_config_set_username_and_password(
                Retained::as_ptr(&proxy).cast_mut(),
                user.as_ptr(),
                password.as_ptr(),
            );
            let proxies = NSArray::from_slice(&[&*proxy]);
            let store = WKWebsiteDataStore::nonPersistentDataStore(mtm);
            let _: () = msg_send![&store,setProxyConfigurations:&*proxies];
            let config = WKWebViewConfiguration::new(mtm);
            config.setWebsiteDataStore(&store);
            config
                .preferences()
                .setJavaScriptCanOpenWindowsAutomatically(false);
            let web = WKWebView::initWithFrame_configuration(
                WKWebView::alloc(mtm),
                NSRect::new(NSPoint::ZERO, NSSize::new(1000., 760.)),
                &config,
            );
            web.setCustomUserAgent(Some(ns_string!("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.6 Safari/605.1.15")));
            web.setNavigationDelegate(Some(ProtocolObject::from_ref(&*self.delegate)));
            web.setUIDelegate(Some(ProtocolObject::from_ref(&*self.delegate)));
            let window = NSWindow::initWithContentRect_styleMask_backing_defer(
                NSWindow::alloc(mtm),
                web.frame(),
                NSWindowStyleMask::Titled
                    | NSWindowStyleMask::Closable
                    | NSWindowStyleMask::Resizable
                    | NSWindowStyleMask::Miniaturizable,
                NSBackingStoreType::Buffered,
                false,
            );
            window.setTitle(ns_string!("SmartLB · Login Wi-Fi"));
            window.setReleasedWhenClosed(false);
            window.setDelegate(Some(ProtocolObject::from_ref(&*self.delegate)));
            window.setContentView(Some(&web));
            self.web = Some(web.clone());
            self.window = Some(window.clone());
            load_initial(&web);
            if show {
                window.center();
                window.makeKeyAndOrderFront(None);
                #[allow(deprecated)]
                NSApplication::sharedApplication(mtm).activateIgnoringOtherApps(true);
                self.status("Completa il login nella finestra Wi-Fi");
            }
        }
        Ok(())
    }
    pub fn tick(&mut self) {
        self.poll();
        if self.key.is_empty() {
            return;
        }
        if self.started.elapsed() > Duration::from_secs(540) {
            self.stop();
            self.status("Sessione scaduta: premi Login Wi-Fi");
            return;
        }
        if !self.automatic
            || self.busy
            || self.web.as_ref().is_none_or(|w| unsafe { w.isLoading() })
        {
            return;
        }
        if self.started.elapsed() > Duration::from_secs(60) || self.steps >= 4 {
            self.needs_manual("Serve il tuo intervento: premi Login Wi-Fi");
            return;
        }
        if self
            .last_action
            .is_some_and(|t| t.elapsed() <= Duration::from_secs(5))
        {
            return;
        }
        let Some(profile) = self.profile.as_ref() else {
            return;
        };
        self.busy = true;
        let generation = self.generation;
        let args = json!({"profile":profile});
        javascript(
            self.web.as_ref().unwrap(),
            &portal_script::inspect(),
            args,
            move |result| with_portal(|p| p.inspected(generation, result)),
        );
    }
    fn inspected(&mut self, generation: u64, result: Result<Value, String>) {
        if self.generation != generation {
            return;
        }
        self.busy = false;
        if !self.automatic {
            return;
        }
        let Ok(value) = result else {
            self.needs_manual("Portale non compatibile: premi Login Wi-Fi");
            return;
        };
        match value.get("status").and_then(Value::as_str) {
            Some("manual") => self.needs_manual(explain(
                value.get("reason").and_then(Value::as_str).unwrap_or(""),
            )),
            Some("ready") => {
                let Some(token) = value.get("actionToken").and_then(Value::as_str) else {
                    self.needs_manual("Portale non compatibile: premi Login Wi-Fi");
                    return;
                };
                let Some(signature) = value.get("actionSignature").and_then(Value::as_str) else {
                    self.needs_manual("Portale non compatibile: premi Login Wi-Fi");
                    return;
                };
                if !self.signatures.insert(signature.into()) {
                    self.needs_manual("Accesso già tentato: premi Login Wi-Fi per continuare");
                    return;
                }
                self.busy = true;
                self.last_action = Some(Instant::now());
                let Some(web) = self.web.as_ref() else {
                    self.busy = false;
                    return;
                };
                javascript(
                    web,
                    &portal_script::submit(),
                    json!({"actionToken":token}),
                    move |result| with_portal(|p| p.submitted(generation, result)),
                );
            }
            Some("waiting") => {}
            _ => self.needs_manual("Portale non compatibile: premi Login Wi-Fi"),
        }
    }
    fn submitted(&mut self, generation: u64, result: Result<Value, String>) {
        if self.generation != generation {
            return;
        }
        self.busy = false;
        if !self.automatic {
            return;
        }
        match result {
            Ok(value) if value.get("status").and_then(Value::as_str) == Some("manual") => self
                .needs_manual(explain(
                    value.get("reason").and_then(Value::as_str).unwrap_or(""),
                )),
            Ok(_) => {
                self.steps += 1;
                self.submitted = true;
                self.status("Verifico la connessione Wi-Fi…");
            }
            Err(_) => {
                self.submitted = true;
                self.needs_manual("Verifico l'accesso. Se serve, premi Login Wi-Fi");
            }
        }
    }
    fn needs_manual(&mut self, reason: &str) {
        self.automatic = false;
        self.status(reason);
    }
    fn interactive(&self) -> bool {
        !self.automatic && self.window.as_ref().is_some_and(|w| w.isVisible())
    }
    pub fn stop(&mut self) {
        self.generation += 1;
        self.next_retry = None;
        if let Some(web) = self.web.take() {
            unsafe {
                web.stopLoading();
                web.setNavigationDelegate(None);
                web.setUIDelegate(None);
            }
        }
        if let Some(window) = self.window.take() {
            window.setDelegate(None);
            window.close();
        }
        if let Some(child) = self.process.take() {
            if let Some(input) = self.input.take() {
                cleanup(child, input);
            } else {
                std::thread::spawn(move || {
                    let mut child = child;
                    let _ = child.kill();
                    let _ = child.wait();
                });
            }
        }
        self.input = None;
        self.key.clear();
        self.automatic = false;
        self.busy = false;
        self.starting = false;
        self.profile = None;
        self.submitted = false;
    }
}
fn cleanup(mut child: Child, input: ChildStdin) {
    drop(input);
    std::thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            if child.try_wait().ok().flatten().is_some() {
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let _ = child.kill();
        let _ = child.wait();
    });
}
fn explain(reason: &str) -> &str {
    match reason {
        "required-or-bundled-marketing" => {
            "Il portale impone consensi marketing: decidi tu dal Login Wi-Fi"
        }
        "authentication-or-payment" | "captcha" => {
            "Servono credenziali o una verifica: premi Login Wi-Fi"
        }
        "already-submitted" => "Accesso già tentato: premi Login Wi-Fi per continuare",
        "unknown-control" | "unsupported-control" => "Sono richiesti altri dati: premi Login Wi-Fi",
        _ => "Portale da completare manualmente: premi Login Wi-Fi",
    }
}
fn load_initial(web: &WKWebView) {
    let url =
        NSURL::URLWithString(ns_string!("http://captive.apple.com/hotspot-detect.html")).unwrap();
    unsafe {
        web.loadRequest(&NSURLRequest::requestWithURL(&url));
    }
}
fn safe_request(action: &WKNavigationAction) -> bool {
    unsafe {
        !action.shouldPerformDownload()
            && action
                .request()
                .URL()
                .and_then(|u| u.scheme())
                .is_some_and(|s| matches!(s.to_string().as_str(), "http" | "https"))
    }
}

define_class!(
    #[unsafe(super=NSObject)]
    #[thread_kind=MainThreadOnly]
    pub struct PortalDelegate;
    unsafe impl NSObjectProtocol for PortalDelegate {}
    unsafe impl NSWindowDelegate for PortalDelegate {
        #[unsafe(method(windowWillClose:))]
        fn window_close(&self, _n: &NSNotification) {
            with_portal(|p| {
                p.stop();
                p.status("Login chiuso. Premi Login Wi-Fi per riprovare");
            });
        }
    }
    unsafe impl WKNavigationDelegate for PortalDelegate {
        #[unsafe(method(webView:decidePolicyForNavigationAction:decisionHandler:))]
        fn policy(
            &self,
            _web: &WKWebView,
            action: &WKNavigationAction,
            handler: &DynBlock<dyn Fn(WKNavigationActionPolicy)>,
        ) {
            let safe = safe_request(action);
            handler.call((if safe {
                WKNavigationActionPolicy::Allow
            } else {
                WKNavigationActionPolicy::Cancel
            },));
            if !safe {
                with_portal(|p| p.needs_manual("Richiesta non supportata: premi Login Wi-Fi"));
            }
        }
        #[unsafe(method(webView:didFailProvisionalNavigation:withError:))]
        fn failed(&self, _web: &WKWebView, _nav: Option<&WKNavigation>, error: &NSError) {
            let code = error.code();
            if code == -999 {
                return;
            }
            with_portal(|p| {
                if p.automatic
                    && p.signatures.is_empty()
                    && p.retries < 2
                    && [-1001, -1003, -1004, -1005].contains(&code)
                {
                    p.retries += 1;
                    p.next_retry = Some(Instant::now() + Duration::from_secs(1));
                } else {
                    p.needs_manual("Portale non raggiungibile: premi Login Wi-Fi");
                }
            });
        }
    }
    unsafe impl WKUIDelegate for PortalDelegate {
        #[unsafe(method(webView:createWebViewWithConfiguration:forNavigationAction:windowFeatures:))]
        fn popup(
            &self,
            web: &WKWebView,
            _config: &WKWebViewConfiguration,
            action: &WKNavigationAction,
            _features: &WKWindowFeatures,
        ) -> *mut WKWebView {
            if safe_request(action) {
                unsafe {
                    web.loadRequest(&action.request());
                }
            }
            std::ptr::null_mut()
        }
        #[unsafe(method(webView:requestMediaCapturePermissionForOrigin:initiatedByFrame:type:decisionHandler:))]
        fn media(
            &self,
            _web: &WKWebView,
            _origin: &WKSecurityOrigin,
            _frame: &WKFrameInfo,
            _kind: WKMediaCaptureType,
            handler: &DynBlock<dyn Fn(WKPermissionDecision)>,
        ) {
            handler.call((WKPermissionDecision::Deny,));
        }
        #[unsafe(method(webView:runJavaScriptAlertPanelWithMessage:initiatedByFrame:completionHandler:))]
        fn alert(
            &self,
            _web: &WKWebView,
            message: &NSString,
            _frame: &WKFrameInfo,
            handler: &DynBlock<dyn Fn()>,
        ) {
            let handler = handler.copy();
            dialog(message, None, move |_, _| handler.call(()));
        }
        #[unsafe(method(webView:runJavaScriptConfirmPanelWithMessage:initiatedByFrame:completionHandler:))]
        fn confirm(
            &self,
            _web: &WKWebView,
            message: &NSString,
            _frame: &WKFrameInfo,
            handler: &DynBlock<dyn Fn(Bool)>,
        ) {
            let handler = handler.copy();
            dialog(message, Some(None), move |yes, _| {
                handler.call((Bool::new(yes),))
            });
        }
        #[unsafe(method(webView:runJavaScriptTextInputPanelWithPrompt:defaultText:initiatedByFrame:completionHandler:))]
        fn prompt(
            &self,
            _web: &WKWebView,
            message: &NSString,
            default: Option<&NSString>,
            _frame: &WKFrameInfo,
            handler: &DynBlock<dyn Fn(*mut NSString)>,
        ) {
            let handler = handler.copy();
            dialog(
                message,
                Some(Some(default.map(|s| s.to_string()).unwrap_or_default())),
                move |yes, text| {
                    let text = text.map(|s| NSString::from_str(&s));
                    handler.call((if yes {
                        text.as_ref()
                            .map(|s| Retained::as_ptr(s).cast_mut())
                            .unwrap_or(std::ptr::null_mut())
                    } else {
                        std::ptr::null_mut()
                    },));
                },
            );
        }
    }
);
impl PortalDelegate {
    fn new(mtm: MainThreadMarker) -> Retained<Self> {
        unsafe { msg_send![Self::alloc(mtm), init] }
    }
}
fn dialog(
    message: &NSString,
    kind: Option<Option<String>>,
    completion: impl Fn(bool, Option<String>) + 'static,
) {
    let state = PORTAL.with(|s| {
        s.try_borrow().ok().and_then(|b| {
            b.as_ref()
                .and_then(|p| p.interactive().then(|| p.window.clone()).flatten())
        })
    });
    let Some(window) = state else {
        with_portal(|p| p.needs_manual("Il portale richiede una verifica: premi Login Wi-Fi"));
        completion(false, None);
        return;
    };
    let mtm = MainThreadMarker::new().unwrap();
    let alert = NSAlert::new(mtm);
    alert.setMessageText(ns_string!("Messaggio del portale Wi-Fi"));
    alert.setInformativeText(message);
    alert.addButtonWithTitle(ns_string!("Conferma"));
    if kind.is_some() {
        alert.addButtonWithTitle(ns_string!("Annulla"));
    }
    let field = kind.flatten().map(|default| {
        let field = NSTextField::initWithFrame(
            NSTextField::alloc(mtm),
            NSRect::new(NSPoint::ZERO, NSSize::new(320., 24.)),
        );
        field.setStringValue(&NSString::from_str(&default));
        alert.setAccessoryView(Some(&field));
        field
    });
    let callback = RcBlock::new(move |response: NSModalResponse| {
        completion(
            response == NSAlertFirstButtonReturn,
            field.as_ref().map(|f| f.stringValue().to_string()),
        )
    });
    alert.beginSheetModalForWindow_completionHandler(&window, Some(&callback));
}
