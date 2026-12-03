//! The sole authority allowed to mutate the macOS system proxy. All processes
//! serialize through proxy.lock; interrupted transitions remain fail-open only.
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File, OpenOptions},
    future::Future,
    io::{self, Write},
    os::{
        fd::AsRawFd,
        unix::fs::{DirBuilderExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
    pin::Pin,
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio_util::sync::CancellationToken;

pub type ApplyFuture<'a> = Pin<Box<dyn Future<Output = Result<Vec<String>, String>> + Send + 'a>>;
pub trait Applier: Send + Sync {
    // Implementations must stop and reap any child before resolving cancellation.
    // A returned error permits the authority to start its rollback immediately.
    fn enable<'a>(&'a self, ctx: &'a Operation, host: &'a str, port: u16) -> ApplyFuture<'a>;
    fn disable<'a>(&'a self, ctx: &'a Operation) -> ApplyFuture<'a>;
    fn emergency_disable<'a>(&'a self, ctx: &'a Operation) -> ApplyFuture<'a> {
        self.disable(ctx)
    }
    fn is_enabled(&self) -> Option<bool> {
        None
    }
}
#[derive(Clone)]
pub struct Operation {
    pub cancel: CancellationToken,
    pub deadline: tokio::time::Instant,
}
impl Operation {
    pub fn new(timeout: Duration) -> Self {
        Self {
            cancel: CancellationToken::new(),
            deadline: tokio::time::Instant::now() + timeout,
        }
    }
    pub fn check(&self) -> Result<(), String> {
        if self.cancel.is_cancelled() {
            Err("operation cancelled".into())
        } else if tokio::time::Instant::now() >= self.deadline {
            Err("operation deadline exceeded".into())
        } else {
            Ok(())
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Automatic,
    Manual,
    Safety,
}
#[derive(Clone, Debug)]
pub struct Request {
    pub kind: Kind,
    pub reason: String,
    pub expect_generation: u64,
    pub force: bool,
}
impl Request {
    pub fn new(kind: Kind, reason: impl Into<String>) -> Self {
        Self {
            kind,
            reason: reason.into(),
            expect_generation: 0,
            force: false,
        }
    }
}
#[derive(Default, Debug, Clone, Serialize)]
pub struct Transition {
    pub applied: bool,
    pub proxy: String,
    pub generation: u64,
    pub services: Vec<String>,
    pub overridden: bool,
    pub note: String,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorKind {
    StaleGeneration,
    ManualOff,
    SafetyCooldown,
    PreemptedBySafety,
    InconsistentState,
    LockTimeout,
    AlreadyRunning,
    Failure,
}
#[derive(Debug)]
pub struct Error {
    pub kind: ErrorKind,
    pub message: String,
    pub result: Transition,
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}
impl std::error::Error for Error {}
impl Error {
    fn new(kind: ErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
            result: Transition::default(),
        }
    }
    fn with_result(mut self, result: Transition) -> Self {
        self.result = result;
        self
    }
    pub fn exit_code(&self) -> i32 {
        if matches!(
            self.kind,
            ErrorKind::StaleGeneration
                | ErrorKind::ManualOff
                | ErrorKind::SafetyCooldown
                | ErrorKind::PreemptedBySafety
                | ErrorKind::InconsistentState
        ) {
            3
        } else {
            1
        }
    }
}
fn failure(e: impl std::fmt::Display) -> Error {
    Error::new(ErrorKind::Failure, format!("proxyctl: {e}"))
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(default = "empty_state")]
struct State {
    version: u32,
    generation: u64,
    proxy: String,
    preference: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pending: String,
    last_transition_unix: i64,
    last_safety_shutdown_unix: i64,
    #[serde(default, deserialize_with = "null_rearms")]
    rearms_unix: Vec<i64>,
    last_reason: String,
    last_override: bool,
    updated_unix: i64,
}
impl Default for State {
    fn default() -> Self {
        Self {
            version: 1,
            generation: 1,
            proxy: "off".into(),
            preference: "automatic".into(),
            pending: String::new(),
            last_transition_unix: 0,
            last_safety_shutdown_unix: 0,
            rearms_unix: vec![],
            last_reason: String::new(),
            last_override: false,
            updated_unix: 0,
        }
    }
}
#[derive(Clone, Debug, Serialize)]
pub struct Snapshot {
    pub generation: u64,
    pub proxy: String,
    pub preference: String,
    pub consistent: bool,
    pub seconds_since_safety: f64,
    pub retry_after_s: f64,
    pub retry_delay_s: f64,
    pub rearms_in_window: usize,
    pub max_rearms: usize,
    pub cooldown_s: f64,
    pub safety_window_s: f64,
    pub last_reason: String,
    pub last_override: bool,
    pub updated_unix: i64,
}
pub struct Options {
    pub dir: PathBuf,
    pub applier: Arc<dyn Applier>,
    pub now: Arc<dyn Fn() -> i64 + Send + Sync>,
    pub lock_timeout: Duration,
    pub host: String,
    pub port: u16,
    pub cooldown: Duration,
    pub safety_window: Duration,
    pub rearm_window: Duration,
    pub mutation_timeout: Duration,
}
impl Default for Options {
    fn default() -> Self {
        Self {
            dir: default_dir(),
            applier: Arc::new(super::sysproxy::SysApplier::default()),
            now: Arc::new(unix_now),
            lock_timeout: Duration::from_secs(8),
            host: "127.0.0.1".into(),
            port: 1080,
            cooldown: Duration::from_secs(30),
            safety_window: Duration::from_secs(300),
            rearm_window: Duration::from_secs(3600),
            mutation_timeout: Duration::from_secs(30),
        }
    }
}
pub fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}
pub fn default_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("SMARTLB_STATE_DIR").filter(|p| !p.is_empty()) {
        return PathBuf::from(dir);
    }
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/tmp"))
        .join(".config/smartlb")
}
fn ensure_dir(dir: &Path) -> io::Result<()> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
}
pub struct FileLock(File);
impl Drop for FileLock {
    fn drop(&mut self) {
        // SAFETY: the owned File keeps this descriptor valid until Drop ends;
        // flock consumes no pointers and only releases our own advisory lock.
        unsafe {
            libc::flock(self.0.as_raw_fd(), libc::LOCK_UN);
        }
    }
}
fn open_lock_file(path: &Path) -> Result<File, Error> {
    ensure_dir(path.parent().unwrap_or(Path::new("."))).map_err(failure)?;
    OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .mode(0o600)
        .open(path)
        .map_err(failure)
}
fn try_flock(file: &File) -> Result<bool, Error> {
    // SAFETY: File owns a live descriptor for the complete call. This
    // nonblocking advisory operation neither transfers nor closes ownership.
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc == 0 {
        Ok(true)
    } else {
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::WouldBlock {
            Ok(false)
        } else {
            Err(failure(err))
        }
    }
}
fn lock_try(path: &Path) -> Result<Option<FileLock>, Error> {
    let file = open_lock_file(path)?;
    if try_flock(&file)? {
        Ok(Some(FileLock(file)))
    } else {
        Ok(None)
    }
}
pub fn acquire_singleton(dir: &Path, name: &str) -> Result<FileLock, Error> {
    lock_try(&dir.join(format!("{name}.lock")))?.ok_or_else(|| {
        Error::new(
            ErrorKind::AlreadyRunning,
            "proxyctl: un'altra istanza e' gia' in esecuzione",
        )
    })
}
async fn acquire_lock(path: &Path, timeout: Duration) -> Result<FileLock, Error> {
    let file = open_lock_file(path)?;
    let deadline = Instant::now() + timeout;
    loop {
        if try_flock(&file)? {
            return Ok(FileLock(file));
        }
        if Instant::now() >= deadline {
            return Err(Error::new(
                ErrorKind::LockTimeout,
                "proxyctl: lock di mutazione occupato oltre il tempo massimo",
            ));
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}
pub struct Controller {
    opts: Options,
}
impl Default for Controller {
    fn default() -> Self {
        Self::new(Options::default())
    }
}
impl Controller {
    pub fn new(opts: Options) -> Self {
        Self { opts }
    }
    pub fn dir(&self) -> &Path {
        &self.opts.dir
    }
    fn now(&self) -> i64 {
        (self.opts.now)()
    }
    fn state_path(&self) -> PathBuf {
        self.opts.dir.join("proxy-state.json")
    }
    fn fresh_state(&self) -> State {
        State {
            last_safety_shutdown_unix: fs::read_to_string(self.opts.dir.join("last-autoheal"))
                .ok()
                .and_then(|x| x.trim().parse().ok())
                .unwrap_or(0),
            ..State::default()
        }
    }
    fn load(&self) -> (State, bool) {
        match fs::read(self.state_path()) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => (self.fresh_state(), true),
            Err(_) => (self.fresh_state(), false),
            Ok(raw) => match serde_json::from_slice::<State>(&raw) {
                Err(_) => (self.fresh_state(), false),
                Ok(mut s) => {
                    let consistent = s.version == 1
                        && matches!(s.proxy.as_str(), "on" | "off")
                        && s.pending.is_empty();
                    if !matches!(s.preference.as_str(), "automatic" | "on" | "off") {
                        s.preference = "automatic".into();
                    }
                    (s, consistent)
                }
            },
        }
    }
    fn save(&self, s: &State) -> Result<(), Error> {
        let mut s = s.clone();
        s.version = 1;
        s.updated_unix = self.now();
        ensure_dir(&self.opts.dir).map_err(failure)?;
        let tmp = self
            .opts
            .dir
            .join(format!(".proxy-state-{}.tmp", uuid::Uuid::new_v4()));
        let write = || -> Result<(), Error> {
            let mut f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp)
                .map_err(failure)?;
            f.write_all(&serde_json::to_vec(&s).map_err(failure)?)
                .map_err(failure)?;
            f.sync_all().map_err(failure)?;
            drop(f);
            fs::rename(&tmp, self.state_path()).map_err(failure)?;
            Ok(())
        };
        let result = write();
        let _ = fs::remove_file(tmp);
        result
    }
    fn rearms(&self, s: &State) -> Vec<i64> {
        let now = self.now();
        let window = self.opts.rearm_window.as_secs() as i64;
        s.rearms_unix
            .iter()
            .copied()
            .filter(|ts| *ts <= now && *ts >= now.saturating_sub(window))
            .collect()
    }
    fn delay(&self, s: &State) -> f64 {
        match self.rearms(s).len() {
            0 => self.opts.cooldown.as_secs_f64(),
            1 => 120.,
            _ => 300.,
        }
    }
    fn retry_after(&self, s: &State) -> f64 {
        if s.last_safety_shutdown_unix == 0 || s.proxy == "on" {
            0.
        } else {
            let elapsed = (self.now() - s.last_safety_shutdown_unix).max(0) as f64;
            (self.delay(s) - elapsed).max(0.)
        }
    }
    pub fn snapshot(&self) -> Snapshot {
        let (s, consistent) = self.load();
        Snapshot {
            generation: s.generation,
            proxy: s.proxy.clone(),
            preference: s.preference.clone(),
            consistent,
            seconds_since_safety: if s.last_safety_shutdown_unix == 0 {
                1e9
            } else {
                (self.now() - s.last_safety_shutdown_unix).max(0) as f64
            },
            retry_after_s: self.retry_after(&s),
            retry_delay_s: self.delay(&s),
            rearms_in_window: self.rearms(&s).len(),
            max_rearms: 0,
            cooldown_s: self.opts.cooldown.as_secs_f64(),
            safety_window_s: self.opts.safety_window.as_secs_f64(),
            last_reason: s.last_reason,
            last_override: s.last_override,
            updated_unix: s.updated_unix,
        }
    }
    fn receipt(s: &State) -> Transition {
        Transition {
            proxy: s.proxy.clone(),
            generation: s.generation,
            ..Transition::default()
        }
    }
    async fn lock(&self) -> Result<FileLock, Error> {
        acquire_lock(&self.opts.dir.join("proxy.lock"), self.opts.lock_timeout).await
    }
    pub async fn set_preference(&self, preference: &str, reason: &str) -> Result<(), Error> {
        if !matches!(preference, "automatic" | "on" | "off") {
            return Err(failure("preferenza sconosciuta"));
        }
        let _lock = self.lock().await?;
        let (mut s, consistent) = self.load();
        if !consistent {
            // Changing a user preference is no physical reconciliation. Keep
            // every readable guard and keep enable forbidden until disable has
            // restored all services successfully under this same authority.
            let mut base = self.fresh_state();
            base.generation = base.generation.max(s.generation);
            base.last_safety_shutdown_unix = base
                .last_safety_shutdown_unix
                .max(s.last_safety_shutdown_unix);
            base.rearms_unix = s.rearms_unix;
            base.pending = if s.pending.is_empty() {
                "reconcile".into()
            } else {
                s.pending
            };
            s = base;
        }
        s.preference = preference.into();
        s.last_reason = reason.into();
        self.save(&s)
    }
    pub async fn enable(&self, req: Request) -> Result<Transition, Error> {
        let _lock = self.lock().await?;
        let (s, consistent) = self.load();
        let receipt = Self::receipt(&s);
        let refuse = |kind, message: &str| Error::new(kind, message).with_result(receipt.clone());
        if !consistent {
            return Err(refuse(
                ErrorKind::InconsistentState,
                "proxyctl: stato del proxy non affidabile",
            ));
        }
        if req.expect_generation != 0 && req.expect_generation != s.generation {
            return Err(refuse(
                ErrorKind::StaleGeneration,
                "proxyctl: decisione stantia",
            ));
        }
        if req.kind == Kind::Automatic && s.preference == "off" {
            return Err(refuse(
                ErrorKind::ManualOff,
                "proxyctl: proxy spento manualmente",
            ));
        }
        let overridden = self.retry_after(&s) > 0.;
        if overridden && !(req.kind == Kind::Manual && req.force) {
            return Err(refuse(
                ErrorKind::SafetyCooldown,
                "proxyctl: cooldown di sicurezza attivo",
            ));
        }
        if s.proxy == "on"
            && (req.kind != Kind::Manual || s.preference == "on")
            && self.opts.applier.is_enabled() == Some(true)
        {
            let mut r = Self::receipt(&s);
            r.applied = true;
            r.overridden = overridden;
            return Ok(r);
        }
        let mut pending = s.clone();
        pending.pending = "enable".into();
        pending.last_reason = req.reason.clone();
        self.save(&pending)?;
        let ctx = Operation::new(self.opts.mutation_timeout);
        let mut enable = self
            .opts
            .applier
            .enable(&ctx, &self.opts.host, self.opts.port);
        let mut poll = tokio::time::interval(Duration::from_millis(100));
        let apply = loop {
            tokio::select! {
                result = &mut enable => break result,
                _ = tokio::time::sleep_until(ctx.deadline) => { ctx.cancel.cancel(); break (&mut enable).await; },
                _ = poll.tick() => if self.has_intent(s.generation) { ctx.cancel.cancel(); /* keep awaiting bounded runner cancellation */ }
            }
        };
        // Drop the completed operation before starting any rollback. An applier
        // must never retain a live system command across this boundary.
        drop(enable);
        if let Err(apply_err) = apply {
            let rollback = self
                .opts
                .applier
                .disable(&Operation::new(self.opts.mutation_timeout))
                .await;
            let mut done = s.clone();
            done.pending.clear();
            done.proxy = "off".into();
            done.generation += 1;
            done.last_transition_unix = self.now();
            done.last_reason = format!("{}:enable_failed", req.reason);
            done.last_override = overridden;
            if let Err(rb) = rollback {
                done.pending = "enable".into();
                let _ = self.save(&done);
                return Err(failure(format!(
                    "accensione fallita ({apply_err}) e rollback fallito: {rb}"
                ))
                .with_result(Self::receipt(&done)));
            }
            if let Some(reason) = self.consume_intents(s.generation) {
                done.last_safety_shutdown_unix = self.now();
                done.last_reason = format!("{reason}:preempt");
                self.save(&done)?;
                let mut r = Self::receipt(&done);
                r.note = "safety_preempt".into();
                return Err(Error::new(
                    ErrorKind::PreemptedBySafety,
                    format!("proxyctl: accensione annullata da sicurezza: {apply_err}"),
                )
                .with_result(r));
            }
            self.save(&done)?;
            return Err(failure(format!(
                "accensione fallita, rete diretta ripristinata: {apply_err}"
            ))
            .with_result(Self::receipt(&done)));
        }
        let services = apply.unwrap_or_default();
        if let Some(reason) = self.consume_intents(s.generation) {
            let mut done = s.clone();
            done.proxy = "off".into();
            done.pending.clear();
            done.generation += 1;
            done.last_transition_unix = self.now();
            done.last_safety_shutdown_unix = self.now();
            done.last_reason = format!("{reason}:preempt");
            done.last_override = overridden;
            if let Err(err) = self
                .opts
                .applier
                .disable(&Operation::new(self.opts.mutation_timeout))
                .await
            {
                done.pending = "disable".into();
                let _ = self.save(&done);
                return Err(failure(err).with_result(Self::receipt(&done)));
            }
            self.save(&done)?;
            let mut r = Self::receipt(&done);
            r.applied = false;
            r.note = "safety_preempt".into();
            return Err(Error::new(
                ErrorKind::PreemptedBySafety,
                "proxyctl: accensione annullata da sicurezza",
            )
            .with_result(r));
        }
        let mut done = s.clone();
        done.proxy = "on".into();
        done.pending.clear();
        done.generation += 1;
        done.last_transition_unix = self.now();
        done.last_reason = req.reason;
        done.last_override = overridden;
        if req.kind == Kind::Manual {
            done.preference = "on".into();
        }
        done.rearms_unix = self.rearms(&s);
        if s.proxy == "off"
            && s.last_safety_shutdown_unix > 0
            && s.last_safety_shutdown_unix >= s.last_transition_unix
            && (self.now() - s.last_safety_shutdown_unix).max(0)
                < self.opts.rearm_window.as_secs() as i64
        {
            done.rearms_unix.push(self.now());
        }
        if let Err(err) = self.save(&done) {
            let rollback = self
                .opts
                .applier
                .disable(&Operation::new(self.opts.mutation_timeout))
                .await;
            return match rollback {
                Ok(_) => Err(err.with_result(Transition {
                    proxy: "off".into(),
                    ..Transition::default()
                })),
                Err(rollback_err) => Err(failure(format!(
                    "{err}; rollback fallito: {rollback_err}"
                ))
                .with_result(Transition {
                    proxy: "on".into(),
                    ..Transition::default()
                })),
            };
        }
        let mut r = Self::receipt(&done);
        r.applied = true;
        r.services = services;
        r.overridden = overridden;
        Ok(r)
    }
    pub async fn disable(&self, req: Request) -> Result<Transition, Error> {
        self.disable_inner(req, false).await
    }
    pub async fn emergency_disable(&self, req: Request) -> Result<Transition, Error> {
        self.disable_inner(req, true).await
    }
    async fn disable_inner(&self, req: Request, emergency: bool) -> Result<Transition, Error> {
        struct IntentCleanup(Option<PathBuf>);
        impl Drop for IntentCleanup {
            fn drop(&mut self) {
                if let Some(p) = self.0.take() {
                    let _ = fs::remove_file(p);
                }
            }
        }
        let own_intent = if req.kind == Kind::Safety {
            self.write_intent(&req.reason, req.expect_generation)
        } else {
            None
        };
        let _lock = self.lock().await?;
        let _own_intent_guard = IntentCleanup(own_intent);
        let (s, consistent) = self.load();
        if req.expect_generation != 0 && consistent && req.expect_generation != s.generation {
            return Err(
                Error::new(ErrorKind::StaleGeneration, "proxyctl: decisione stantia")
                    .with_result(Self::receipt(&s)),
            );
        }
        let mut pending = s.clone();
        if !consistent {
            let mut base = self.fresh_state();
            base.generation = base.generation.max(s.generation);
            if matches!(s.preference.as_str(), "automatic" | "on" | "off") {
                base.preference = s.preference.clone();
            }
            base.last_safety_shutdown_unix = base
                .last_safety_shutdown_unix
                .max(s.last_safety_shutdown_unix);
            if !s.rearms_unix.is_empty() {
                base.rearms_unix = s.rearms_unix.clone();
            }
            pending = base;
        }
        pending.pending = "disable".into();
        pending.last_reason = req.reason;
        if req.kind == Kind::Manual {
            pending.preference = "off".into();
        }
        let saved = self.save(&pending);
        let ctx = Operation::new(self.opts.mutation_timeout);
        let applied = if emergency {
            self.opts.applier.emergency_disable(&ctx).await
        } else {
            self.opts.applier.disable(&ctx).await
        };
        if let Err(save_err) = saved {
            return match applied {
                Ok(services) => Err(failure(format!(
                    "proxy spento ma stato non registrabile: {save_err}"
                ))
                .with_result(Transition {
                    proxy: "off".into(),
                    generation: s.generation,
                    services,
                    ..Transition::default()
                })),
                Err(e) => Err(failure(format!("{save_err}; {e}")).with_result(Self::receipt(&s))),
            };
        }
        let services = applied.map_err(|e| {
            failure(format!("spegnimento incompleto: {e}")).with_result(Self::receipt(&pending))
        })?;
        let mut done = pending;
        done.pending.clear();
        done.proxy = "off".into();
        done.generation += 1;
        done.last_transition_unix = self.now();
        done.last_override = false;
        if req.kind == Kind::Safety {
            done.last_safety_shutdown_unix = self.now();
        }
        self.save(&done)?;
        self.clear_intents();
        let mut r = Self::receipt(&done);
        r.applied = true;
        r.services = services;
        Ok(r)
    }
    fn intent_paths(&self) -> Vec<PathBuf> {
        fs::read_dir(&self.opts.dir)
            .into_iter()
            .flatten()
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().starts_with("safety-intent"))
            .map(|e| e.path())
            .collect()
    }
    fn write_intent(&self, reason: &str, generation: u64) -> Option<PathBuf> {
        ensure_dir(&self.opts.dir).ok()?;
        let id = uuid::Uuid::new_v4();
        let tmp = self.opts.dir.join(format!(".safety-intent-{id}.tmp"));
        let path = self.opts.dir.join(format!("safety-intent-{id}"));
        let ns = self.now() as i128 * 1_000_000_000;
        let result = (|| {
            let mut f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp)
                .ok()?;
            writeln!(f, "{generation} {ns} {reason}").ok()?;
            drop(f);
            fs::rename(&tmp, &path).ok()?;
            Some(path)
        })();
        let _ = fs::remove_file(tmp);
        result
    }
    fn read_intents(&self) -> Vec<(PathBuf, u64, String)> {
        let mut out = vec![];
        for p in self.intent_paths() {
            let parsed = fs::read_to_string(&p).ok().and_then(|raw| {
                let mut fields = raw.trim().splitn(3, ' ');
                let generation = fields.next()?.parse().ok()?;
                let ns: i128 = fields.next()?.parse().ok()?;
                let age = self.now() as i128 - ns / 1_000_000_000;
                if age.abs() > 120 {
                    return None;
                }
                Some((
                    generation,
                    fields
                        .next()
                        .filter(|s| !s.is_empty())
                        .unwrap_or("safety")
                        .into(),
                ))
            });
            if let Some((g, r)) = parsed {
                out.push((p, g, r));
            } else {
                let _ = fs::remove_file(p);
            }
        }
        out
    }
    fn has_intent(&self, generation: u64) -> bool {
        self.read_intents()
            .iter()
            .any(|(_, g, _)| *g == 0 || *g == generation)
    }
    fn consume_intents(&self, generation: u64) -> Option<String> {
        let mut reasons = vec![];
        for (p, g, r) in self.read_intents() {
            if g == 0 || g == generation {
                reasons.push(r);
            }
            let _ = fs::remove_file(p);
        }
        if reasons.is_empty() {
            None
        } else {
            Some(reasons.join("+"))
        }
    }
    fn clear_intents(&self) {
        for p in self.intent_paths() {
            let _ = fs::remove_file(p);
        }
    }
}
fn empty_state() -> State {
    State {
        version: 0,
        generation: 0,
        proxy: String::new(),
        preference: String::new(),
        ..State::default()
    }
}
fn null_rearms<'de, D: serde::Deserializer<'de>>(de: D) -> Result<Vec<i64>, D::Error> {
    Ok(Option::<Vec<i64>>::deserialize(de)?.unwrap_or_default())
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{
        Mutex,
        atomic::{AtomicBool, AtomicI64, AtomicUsize, Ordering},
    };
    struct Fake {
        on: AtomicBool,
        enables: AtomicUsize,
        disables: AtomicUsize,
        active: AtomicUsize,
        peak: AtomicUsize,
        fail_enable: AtomicBool,
        fail_disable: AtomicBool,
        delay: Duration,
        enter: tokio::sync::Notify,
        sabotage: Mutex<Option<PathBuf>>,
    }
    impl Default for Fake {
        fn default() -> Self {
            Self {
                on: AtomicBool::new(false),
                enables: AtomicUsize::new(0),
                disables: AtomicUsize::new(0),
                active: AtomicUsize::new(0),
                peak: AtomicUsize::new(0),
                fail_enable: AtomicBool::new(false),
                fail_disable: AtomicBool::new(false),
                delay: Duration::ZERO,
                enter: tokio::sync::Notify::new(),
                sabotage: Mutex::new(None),
            }
        }
    }
    impl Fake {
        async fn run(&self, ctx: &Operation, on: bool) -> Result<Vec<String>, String> {
            let current = self.active.fetch_add(1, Ordering::SeqCst) + 1;
            self.peak.fetch_max(current, Ordering::SeqCst);
            if on {
                self.enables.fetch_add(1, Ordering::SeqCst);
            } else {
                self.disables.fetch_add(1, Ordering::SeqCst);
            }
            self.enter.notify_one();
            let result = tokio::select! {_ = ctx.cancel.cancelled()=>Err("cancelled fixture".into()),_ = tokio::time::sleep_until(ctx.deadline)=>Err("fixture deadline".into()),_ = tokio::time::sleep(self.delay)=>{if (if on{&self.fail_enable}else{&self.fail_disable}).load(Ordering::SeqCst){Err("fixture failure".into())}else{self.on.store(on,Ordering::SeqCst);Ok(vec!["Wi-Fi".into()])}}};
            if on && let Some(path) = self.sabotage.lock().unwrap().take() {
                let _ = fs::remove_file(&path);
                fs::create_dir(path).unwrap();
            }
            self.active.fetch_sub(1, Ordering::SeqCst);
            result
        }
    }
    impl Applier for Fake {
        fn enable<'a>(&'a self, ctx: &'a Operation, _: &'a str, _: u16) -> ApplyFuture<'a> {
            Box::pin(self.run(ctx, true))
        }
        fn disable<'a>(&'a self, ctx: &'a Operation) -> ApplyFuture<'a> {
            Box::pin(self.run(ctx, false))
        }
    }
    struct Fixture {
        dir: tempfile::TempDir,
        app: Arc<Fake>,
        now: Arc<AtomicI64>,
    }
    impl Fixture {
        fn new() -> Self {
            Self {
                dir: tempfile::tempdir().unwrap(),
                app: Arc::new(Fake::default()),
                now: Arc::new(AtomicI64::new(1_700_000_000)),
            }
        }
        fn controller(&self) -> Controller {
            let now = self.now.clone();
            Controller::new(Options {
                dir: self.dir.path().into(),
                applier: self.app.clone(),
                now: Arc::new(move || now.load(Ordering::SeqCst)),
                lock_timeout: Duration::from_millis(100),
                ..Options::default()
            })
        }
        fn advance(&self, n: i64) {
            self.now.fetch_add(n, Ordering::SeqCst);
        }
        fn write(&self, raw: &str) {
            fs::write(self.dir.path().join("proxy-state.json"), raw).unwrap();
        }
    }
    fn req(kind: Kind) -> Request {
        Request::new(kind, "test")
    }
    #[tokio::test]
    async fn physical_transitions_advance_generation_and_manual_preference() {
        let f = Fixture::new();
        let c = f.controller();
        assert_eq!(c.snapshot().generation, 1);
        let r = c.enable(req(Kind::Automatic)).await.unwrap();
        assert!(r.applied);
        assert_eq!(r.generation, 2);
        assert_eq!(c.snapshot().preference, "automatic");
        c.enable(req(Kind::Manual)).await.unwrap();
        assert_eq!(c.snapshot().preference, "on");
        c.disable(req(Kind::Manual)).await.unwrap();
        assert_eq!(c.snapshot().generation, 4);
        assert_eq!(c.snapshot().preference, "off");
    }
    #[tokio::test]
    async fn manual_off_survives_restart_and_is_not_silently_rearmed() {
        let f = Fixture::new();
        f.controller().disable(req(Kind::Manual)).await.unwrap();
        let c = f.controller();
        assert_eq!(
            c.enable(req(Kind::Automatic)).await.unwrap_err().kind,
            ErrorKind::ManualOff
        );
        assert_eq!(f.app.enables.load(Ordering::SeqCst), 0);
        c.enable(req(Kind::Manual)).await.unwrap();
        assert_eq!(c.snapshot().preference, "on");
    }
    #[tokio::test]
    async fn stale_enable_and_stale_safety_never_touch_system() {
        let f = Fixture::new();
        let c = f.controller();
        c.enable(req(Kind::Manual)).await.unwrap();
        for enable in [true, false] {
            let mut r = req(if enable {
                Kind::Automatic
            } else {
                Kind::Safety
            });
            r.expect_generation = 1;
            let result = if enable {
                c.enable(r).await
            } else {
                c.disable(r).await
            };
            assert_eq!(result.unwrap_err().kind, ErrorKind::StaleGeneration);
        }
        assert_eq!(f.app.enables.load(Ordering::SeqCst), 1);
        assert_eq!(f.app.disables.load(Ordering::SeqCst), 0);
        assert_eq!(c.snapshot().seconds_since_safety, 1e9);
        assert!(c.intent_paths().is_empty());
    }
    #[tokio::test]
    async fn progressive_30_120_300_backoff_survives_restart_without_hard_cap() {
        let f = Fixture::new();
        let c = f.controller();
        for delay in [30., 120., 300., 300., 300.] {
            c.disable(req(Kind::Safety)).await.unwrap();
            assert_eq!(c.snapshot().retry_delay_s, delay);
            assert_eq!(c.snapshot().retry_after_s, delay);
            assert_eq!(
                f.controller()
                    .enable(req(Kind::Automatic))
                    .await
                    .unwrap_err()
                    .kind,
                ErrorKind::SafetyCooldown
            );
            f.advance(delay as i64);
            f.controller().enable(req(Kind::Automatic)).await.unwrap();
        }
        assert_eq!(c.snapshot().max_rearms, 0);
        f.advance(3601);
        c.disable(req(Kind::Safety)).await.unwrap();
        assert_eq!(c.snapshot().retry_delay_s, 30.);
    }
    #[tokio::test]
    async fn manual_toggle_needs_explicit_force_to_bypass_cooldown() {
        let f = Fixture::new();
        let c = f.controller();
        c.disable(req(Kind::Safety)).await.unwrap();
        assert_eq!(
            c.enable(req(Kind::Manual)).await.unwrap_err().exit_code(),
            3
        );
        let mut r = req(Kind::Manual);
        r.force = true;
        let done = c.enable(r).await.unwrap();
        assert!(done.overridden);
        assert!(c.snapshot().last_override);
    }
    #[tokio::test]
    async fn failed_enable_rolls_back_and_never_persists_success() {
        let f = Fixture::new();
        let c = f.controller();
        f.app.fail_enable.store(true, Ordering::SeqCst);
        assert!(c.enable(req(Kind::Manual)).await.is_err());
        assert_eq!(f.app.disables.load(Ordering::SeqCst), 1);
        assert!(!f.app.on.load(Ordering::SeqCst));
        let s = c.snapshot();
        assert_eq!(s.proxy, "off");
        assert!(s.consistent);
        assert!(s.last_reason.ends_with("enable_failed"));
    }
    #[tokio::test]
    async fn failed_rollback_and_failed_disable_leave_pending_and_refuse_enable() {
        let f = Fixture::new();
        let c = f.controller();
        f.app.fail_enable.store(true, Ordering::SeqCst);
        f.app.fail_disable.store(true, Ordering::SeqCst);
        assert!(c.enable(req(Kind::Manual)).await.is_err());
        assert!(!c.snapshot().consistent);
        assert_eq!(
            c.enable(req(Kind::Manual)).await.unwrap_err().kind,
            ErrorKind::InconsistentState
        );
        assert!(c.disable(req(Kind::Safety)).await.is_err());
        assert!(!c.snapshot().consistent);
        f.app.fail_disable.store(false, Ordering::SeqCst);
        c.disable(req(Kind::Safety)).await.unwrap();
        assert!(c.snapshot().consistent);
    }
    #[tokio::test]
    async fn invalid_or_unknown_state_blocks_enable_but_disable_repairs_and_retains_guards() {
        for raw in [
            "{broken",
            r#"{"version":99,"generation":18,"proxy":"on","preference":"off","last_safety_shutdown_unix":1700000000,"rearms_unix":[1699999990]}"#,
            r#"{"version":1,"generation":18,"proxy":"on","preference":"off","pending":"enable","last_safety_shutdown_unix":1700000000,"rearms_unix":[1699999990]}"#,
            r#"{"generation":3,"proxy":"off"}"#,
        ] {
            let f = Fixture::new();
            f.write(raw);
            let c = f.controller();
            assert!(!c.snapshot().consistent, "{raw}");
            assert_eq!(
                c.enable(req(Kind::Manual)).await.unwrap_err().kind,
                ErrorKind::InconsistentState
            );
            c.disable(req(Kind::Automatic)).await.unwrap();
            let s = c.snapshot();
            assert!(s.consistent);
            assert_eq!(s.proxy, "off");
            if raw.contains("\"off\"") && raw.contains("preference") {
                assert_eq!(s.preference, "off");
                assert_eq!(s.retry_delay_s, 120.);
            }
        }
    }
    #[test]
    fn legacy_go_null_rearms_are_compatible_and_missing_version_is_not() {
        let f = Fixture::new();
        f.write(r#"{"version":1,"generation":2,"proxy":"off","preference":"automatic","rearms_unix":null}"#);
        assert!(f.controller().snapshot().consistent);
        f.write(r#"{"proxy":"off","preference":"automatic"}"#);
        assert!(!f.controller().snapshot().consistent);
    }
    #[tokio::test]
    async fn manual_off_retained_after_apply_failure_then_safety_reconciliation() {
        let f = Fixture::new();
        let c = f.controller();
        c.enable(req(Kind::Manual)).await.unwrap();
        f.app.fail_disable.store(true, Ordering::SeqCst);
        assert!(c.disable(req(Kind::Manual)).await.is_err());
        assert_eq!(c.snapshot().preference, "off");
        f.app.fail_disable.store(false, Ordering::SeqCst);
        c.disable(req(Kind::Safety)).await.unwrap();
        f.advance(500);
        assert_eq!(
            f.controller()
                .enable(req(Kind::Automatic))
                .await
                .unwrap_err()
                .kind,
            ErrorKind::ManualOff
        );
    }
    #[tokio::test]
    async fn safety_fails_open_even_if_state_file_cannot_be_written() {
        let f = Fixture::new();
        let c = f.controller();
        fs::create_dir(c.state_path()).unwrap();
        assert!(c.disable(req(Kind::Safety)).await.is_err());
        assert_eq!(f.app.disables.load(Ordering::SeqCst), 1);
        assert!(!f.app.on.load(Ordering::SeqCst));
    }
    #[tokio::test]
    async fn state_commit_failure_after_physical_enable_rolls_back_under_lock() {
        let f = Fixture::new();
        let c = f.controller();
        *f.app.sabotage.lock().unwrap() = Some(c.state_path());
        assert!(c.enable(req(Kind::Manual)).await.is_err());
        assert_eq!(f.app.enables.load(Ordering::SeqCst), 1);
        assert_eq!(f.app.disables.load(Ordering::SeqCst), 1);
        assert!(!f.app.on.load(Ordering::SeqCst));
        assert_eq!(f.app.peak.load(Ordering::SeqCst), 1);
    }
    #[tokio::test]
    async fn snapshot_is_read_only_no_directory_or_network() {
        let d = tempfile::tempdir().unwrap();
        let missing = d.path().join("not-created");
        let app = Arc::new(Fake::default());
        let c = Controller::new(Options {
            dir: missing.clone(),
            applier: app.clone(),
            ..Options::default()
        });
        for _ in 0..100 {
            assert!(c.snapshot().consistent);
        }
        assert!(!missing.exists());
        assert_eq!(
            app.enables.load(Ordering::SeqCst) + app.disables.load(Ordering::SeqCst),
            0
        );
    }
    #[tokio::test]
    async fn lock_timeout_never_bypasses_cross_controller_lock() {
        let f = Fixture::new();
        let _lock = acquire_singleton(f.dir.path(), "proxy").unwrap();
        let c = f.controller();
        assert_eq!(
            c.disable(req(Kind::Safety)).await.unwrap_err().kind,
            ErrorKind::LockTimeout
        );
        assert_eq!(f.app.disables.load(Ordering::SeqCst), 0);
        assert_eq!(c.intent_paths().len(), 1);
    }
    #[test]
    fn singleton_refuses_second_holder_and_releases_on_drop() {
        let d = tempfile::tempdir().unwrap();
        let first = acquire_singleton(d.path(), "guard").unwrap();
        assert_eq!(
            acquire_singleton(d.path(), "guard").err().unwrap().kind,
            ErrorKind::AlreadyRunning
        );
        drop(first);
        assert!(acquire_singleton(d.path(), "guard").is_ok());
    }
    #[tokio::test]
    async fn legacy_marker_and_preference_migration_preserve_safety() {
        let f = Fixture::new();
        fs::write(
            f.dir.path().join("last-autoheal"),
            f.now.load(Ordering::SeqCst).to_string(),
        )
        .unwrap();
        let c = f.controller();
        assert_eq!(c.snapshot().retry_after_s, 30.);
        c.set_preference("off", "migration").await.unwrap();
        assert_eq!(f.controller().snapshot().preference, "off");
        assert_eq!(f.controller().snapshot().retry_after_s, 30.);
        assert!(c.set_preference("invalid", "bad").await.is_err());
    }
    #[tokio::test]
    async fn preference_change_never_reconciles_unknown_physical_state_or_clears_guards() {
        let f = Fixture::new();
        f.write(r#"{"version":1,"generation":44,"proxy":"on","preference":"off","pending":"enable","last_safety_shutdown_unix":1700000000,"rearms_unix":[1699999990]}"#);
        let ctl = f.controller();
        ctl.set_preference("on", "manual_toggle").await.unwrap();
        let after = ctl.snapshot();
        assert!(!after.consistent);
        assert_eq!(after.generation, 44);
        assert_eq!(after.preference, "on");
        assert_eq!(after.retry_after_s, 120.);
        assert_eq!(after.rearms_in_window, 1);
        assert_eq!(
            ctl.enable(req(Kind::Manual)).await.unwrap_err().kind,
            ErrorKind::InconsistentState
        );
        ctl.disable(req(Kind::Automatic)).await.unwrap();
        assert!(ctl.snapshot().consistent);
        assert_eq!(ctl.snapshot().retry_after_s, 120.);
    }
    #[tokio::test]
    async fn intent_unique_generation_ttl_and_cleanup_contract() {
        let f = Fixture::new();
        let c = f.controller();
        let a = c.write_intent("a", 1).unwrap();
        let b = c.write_intent("b", 1).unwrap();
        assert_ne!(a, b);
        assert_eq!(c.read_intents().len(), 2);
        assert!(c.has_intent(1));
        assert!(!c.has_intent(2));
        let reason = c.consume_intents(1).unwrap();
        assert!(reason.contains('a') && reason.contains('b'));
        assert!(c.intent_paths().is_empty());
        c.write_intent("stale", 1);
        assert!(c.consume_intents(2).is_none());
        c.write_intent("expired", 0);
        f.advance(121);
        assert!(!c.has_intent(1));
        assert!(c.intent_paths().is_empty());
        let invalid = f.dir.path().join("safety-intent-invalid");
        fs::write(&invalid, "invalid").unwrap();
        assert!(!c.has_intent(0));
        assert!(!invalid.exists());
    }
    #[tokio::test]
    async fn stale_safety_writer_removes_only_own_intent() {
        let f = Fixture::new();
        let c = f.controller();
        c.enable(req(Kind::Manual)).await.unwrap();
        let valid = c.write_intent("valid", 2).unwrap();
        let mut request = req(Kind::Safety);
        request.expect_generation = 1;
        assert_eq!(
            c.disable(request).await.unwrap_err().kind,
            ErrorKind::StaleGeneration
        );
        assert!(valid.exists());
        assert!(c.has_intent(2));
    }
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn mutations_serialize_and_applicable_intent_preempts_promptly() {
        let f = Fixture::new();
        let app = Arc::new(Fake {
            delay: Duration::from_secs(2),
            ..Fake::default()
        });
        let c = Arc::new(Controller::new(Options {
            dir: f.dir.path().into(),
            applier: app.clone(),
            lock_timeout: Duration::from_secs(5),
            ..Options::default()
        }));
        let enable = {
            let c = c.clone();
            tokio::spawn(async move { c.enable(req(Kind::Manual)).await })
        };
        app.enter.notified().await;
        let start = Instant::now();
        c.write_intent("l1_app_down", 0).unwrap();
        let err = enable.await.unwrap().unwrap_err();
        assert_eq!(err.kind, ErrorKind::PreemptedBySafety);
        assert!(start.elapsed() < Duration::from_millis(2400));
        assert!(!app.on.load(Ordering::SeqCst));
        assert_eq!(app.peak.load(Ordering::SeqCst), 1);
        assert!(c.snapshot().seconds_since_safety < 2.);
        assert!(c.intent_paths().is_empty());
    }
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn stale_side_channel_does_not_preempt_current_enable() {
        let f = Fixture::new();
        let c = f.controller();
        c.enable(req(Kind::Manual)).await.unwrap();
        c.disable(req(Kind::Automatic)).await.unwrap();
        c.write_intent("old", 1).unwrap();
        c.enable(req(Kind::Manual)).await.unwrap();
        assert_eq!(c.snapshot().proxy, "on");
        assert!(c.intent_paths().is_empty());
    }
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn concurrent_process_authorities_never_overlap() {
        let f = Fixture::new();
        let app = Arc::new(Fake {
            delay: Duration::from_millis(20),
            ..Fake::default()
        });
        let make = || {
            Arc::new(Controller::new(Options {
                dir: f.dir.path().into(),
                applier: app.clone(),
                lock_timeout: Duration::from_secs(3),
                ..Options::default()
            }))
        };
        let a = make();
        let b = make();
        let x = tokio::spawn(async move { a.enable(req(Kind::Manual)).await });
        let y = tokio::spawn(async move { b.disable(req(Kind::Automatic)).await });
        x.await.unwrap().unwrap();
        y.await.unwrap().unwrap();
        assert_eq!(app.peak.load(Ordering::SeqCst), 1);
        assert_eq!(f.controller().snapshot().generation, 3);
    }
    #[tokio::test]
    async fn guard_drops_generation_moved_during_probe_and_fresh_guard_records_safety() {
        let f = Fixture::new();
        let c = f.controller();
        c.enable(req(Kind::Manual)).await.unwrap();
        let generation = c.snapshot().generation;
        c.disable(req(Kind::Automatic)).await.unwrap();
        c.enable(req(Kind::Manual)).await.unwrap();
        let before = f.app.disables.load(Ordering::SeqCst);
        let v = super::super::guard::classify_outage(false, true, false);
        assert_eq!(
            super::super::guard::apply_verdict(&c, v, generation)
                .await
                .action,
            "stale"
        );
        assert_eq!(f.app.disables.load(Ordering::SeqCst), before);
        assert_eq!(
            super::super::guard::apply_verdict(&c, v, c.snapshot().generation)
                .await
                .action,
            "proxy_off"
        );
        assert_eq!(c.snapshot().seconds_since_safety, 0.);
    }
    #[test]
    fn lock_process_helper() {
        let Some(dir) = std::env::var_os("SMARTLB_LOCK_TEST_DIR") else {
            return;
        };
        let _lock = acquire_singleton(Path::new(&dir), "guard").unwrap();
        fs::write(Path::new(&dir).join("ready"), b"locked").unwrap();
        std::thread::sleep(Duration::from_secs(20));
    }
    #[test]
    fn flock_is_cross_process_and_released_by_process_death() {
        let d = tempfile::tempdir().unwrap();
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "control::proxyctl::tests::lock_process_helper",
                "--nocapture",
            ])
            .env("SMARTLB_LOCK_TEST_DIR", d.path())
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let until = Instant::now() + Duration::from_secs(3);
        while !d.path().join("ready").exists() && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(10));
        }
        let ready = d.path().join("ready").exists();
        let locked = acquire_singleton(d.path(), "guard").err().map(|e| e.kind);
        let _ = child.kill();
        let _ = child.wait();
        assert!(ready, "child did not obtain real file lock");
        assert_eq!(locked, Some(ErrorKind::AlreadyRunning));
        assert!(acquire_singleton(d.path(), "guard").is_ok());
    }
    #[test]
    fn intent_process_helper() {
        let Some(dir) = std::env::var_os("SMARTLB_INTENT_TEST_DIR") else {
            return;
        };
        let ctl = Controller::new(Options {
            dir: dir.into(),
            ..Options::default()
        });
        ctl.write_intent("external_process_l1", 0).unwrap();
    }
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn external_process_intent_preempts_lock_holder_without_parallel_mutation() {
        let dir = tempfile::tempdir().unwrap();
        let app = Arc::new(Fake {
            delay: Duration::from_secs(1),
            ..Fake::default()
        });
        let ctl = Arc::new(Controller::new(Options {
            dir: dir.path().into(),
            applier: app.clone(),
            ..Options::default()
        }));
        let work = {
            let ctl = ctl.clone();
            tokio::spawn(async move { ctl.enable(req(Kind::Manual)).await })
        };
        app.enter.notified().await;
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "control::proxyctl::tests::intent_process_helper",
                "--nocapture",
            ])
            .env("SMARTLB_INTENT_TEST_DIR", dir.path())
            .stdout(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(child.success());
        assert_eq!(
            work.await.unwrap().unwrap_err().kind,
            ErrorKind::PreemptedBySafety
        );
        assert_eq!(app.peak.load(Ordering::SeqCst), 1);
        assert_eq!(ctl.snapshot().proxy, "off");
        assert!(ctl.intent_paths().is_empty());
    }
    #[tokio::test]
    async fn backward_clock_future_rearms_normal_re_enable_and_idempotent_enable() {
        struct IdempotentFake(Fake);
        impl Applier for IdempotentFake {
            fn enable<'a>(&'a self, ctx: &'a Operation, h: &'a str, p: u16) -> ApplyFuture<'a> {
                self.0.enable(ctx, h, p)
            }
            fn disable<'a>(&'a self, ctx: &'a Operation) -> ApplyFuture<'a> {
                self.0.disable(ctx)
            }
            fn is_enabled(&self) -> Option<bool> {
                Some(self.0.on.load(Ordering::SeqCst))
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let app = Arc::new(IdempotentFake(Fake::default()));
        let now = Arc::new(AtomicI64::new(1_700_000_100));
        let now_fn = now.clone();
        let c = Controller::new(Options {
            dir: dir.path().into(),
            applier: app.clone(),
            now: Arc::new(move || now_fn.load(Ordering::SeqCst)),
            ..Options::default()
        });
        c.disable(req(Kind::Safety)).await.unwrap();
        // Clock jumps backward: retry_after_s must clamp cleanly, never exceed 30s.
        now.store(1_699_999_000, Ordering::SeqCst);
        assert_eq!(c.snapshot().seconds_since_safety, 0.);
        assert_eq!(c.snapshot().retry_after_s, 30.);
        now.store(1_700_000_140, Ordering::SeqCst);
        c.enable(req(Kind::Manual)).await.unwrap();
        assert_eq!(c.snapshot().rearms_in_window, 1);
        // Idempotent enable while already on and matching OS skips applier.
        let r = c.enable(req(Kind::Manual)).await.unwrap();
        assert!(r.applied);
        assert_eq!(app.0.enables.load(Ordering::SeqCst), 1);
        // Normal manual off -> on after delay does NOT count as a second safety rearm.
        now.store(1_700_000_300, Ordering::SeqCst);
        c.disable(req(Kind::Manual)).await.unwrap();
        c.enable(req(Kind::Manual)).await.unwrap();
        assert_eq!(c.snapshot().rearms_in_window, 1);
    }
}
