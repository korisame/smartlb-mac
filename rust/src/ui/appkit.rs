//! Programmatic AppKit interface. No Swift, web frontend, or event-loop worker threads.
use super::{
    contracts::*,
    portal::{self, PORTAL, Portal},
    worker::{self, Event, Paths, Request, Snapshot, Worker},
};
use block2::RcBlock;
use objc2::{
    MainThreadOnly, define_class, msg_send,
    rc::Retained,
    runtime::{AnyObject, Bool, ProtocolObject},
    sel,
};
use objc2_app_kit::*;
use objc2_foundation::*;
use std::{
    cell::{Cell, RefCell},
    fs::{File, OpenOptions},
    os::{
        fd::AsRawFd,
        unix::fs::{OpenOptionsExt, PermissionsExt},
    },
    path::Path,
    rc::Rc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

thread_local! {
    static UI:RefCell<Option<Ui>>=const{RefCell::new(None)};
    // AppKit can call an action synchronously during native menu tracking while
    // toggle_panel still borrows UI. Queue the intent independently and apply
    // it on the next UI tick after the menu releases that borrow.
    static PENDING_ACTIONS:RefCell<std::collections::VecDeque<isize>>=const{RefCell::new(std::collections::VecDeque::new())};
    static TERMINATION_REQUESTED:Cell<bool>=const{Cell::new(false)};
    static SHUTDOWN_READY:Cell<bool>=const{Cell::new(false)};
}
fn with_ui(f: impl FnOnce(&mut Ui)) {
    UI.with(|s| {
        if let Ok(mut s) = s.try_borrow_mut()
            && let Some(ui) = s.as_mut()
        {
            f(ui);
        }
    });
}
fn drain_pending_actions() -> Vec<isize> {
    PENDING_ACTIONS.with(|q| q.borrow_mut().drain(..).collect())
}
pub fn rect(x: f64, y: f64, w: f64, h: f64) -> NSRect {
    NSRect::new(NSPoint::new(x, y), NSSize::new(w, h))
}

define_class!(
    #[unsafe(super=NSView)] #[thread_kind=MainThreadOnly] pub struct FlippedView;
    impl FlippedView { #[unsafe(method(isFlipped))] fn is_flipped(&self)->bool{true} }
    impl FlippedView {
        #[unsafe(method(isOpaque))] fn opaque(&self)->bool { true }
        #[unsafe(method(drawRect:))] fn draw(&self, dirty:NSRect) {
            NSColor::windowBackgroundColor().setFill();
            NSBezierPath::bezierPathWithRect(dirty).fill();
        }
    }
);
impl FlippedView {
    pub fn new(mtm: MainThreadMarker, frame: NSRect) -> Retained<Self> {
        unsafe { msg_send![Self::alloc(mtm),initWithFrame:frame] }
    }
}

define_class!(
    #[unsafe(super=NSObject)] #[thread_kind=MainThreadOnly] pub struct Delegate;
    unsafe impl NSObjectProtocol for Delegate {}
    unsafe impl NSApplicationDelegate for Delegate {
        #[unsafe(method(applicationDidFinishLaunching:))] fn launched(&self,_:&NSNotification){with_ui(|ui|ui.launch(self));}
        #[unsafe(method(applicationShouldTerminate:))] fn should_terminate(&self,_app:&NSApplication)->NSApplicationTerminateReply {
            if SHUTDOWN_READY.with(Cell::get) { NSApplicationTerminateReply::TerminateNow }
            else { TERMINATION_REQUESTED.with(|q|q.set(true)); NSApplicationTerminateReply::TerminateLater }
        }
        #[unsafe(method(applicationWillTerminate:))] fn terminated(&self,_:&NSNotification){with_ui(|ui|ui.cleanup());}
        #[unsafe(method(applicationDidResignActive:))] fn resigned(&self,_:&NSNotification){with_ui(|ui|unsafe { ui.popover.performClose(None) });}
    }
    impl Delegate {
        #[unsafe(method(action:))] fn action(&self,sender:&AnyObject){let tag:isize=unsafe{msg_send![sender,tag]};PENDING_ACTIONS.with(|q|q.borrow_mut().push_back(tag));}
        #[unsafe(method(togglePanel:))] fn panel(&self,_sender:&AnyObject){with_ui(|ui|ui.toggle_panel(self));}
    }
);
impl Delegate {
    fn new(mtm: MainThreadMarker) -> Retained<Self> {
        unsafe { msg_send![Self::alloc(mtm), init] }
    }
}

pub struct MonitorActivity {
    token: Option<Retained<ProtocolObject<dyn NSObjectProtocol>>>,
}
impl Default for MonitorActivity {
    fn default() -> Self {
        Self::new()
    }
}
impl MonitorActivity {
    pub fn new() -> Self {
        Self { token: None }
    }
    pub fn active(&self) -> bool {
        self.token.is_some()
    }
    pub fn start(&mut self) -> bool {
        if self.token.is_some() {
            return false;
        }
        self.token = Some(
            NSProcessInfo::processInfo().beginActivityWithOptions_reason(
                NSActivityOptions::UserInitiatedAllowingIdleSystemSleep,
                ns_string!("SmartLB: monitoraggio del proxy e heartbeat della UI"),
            ),
        );
        true
    }
    pub fn stop(&mut self) -> bool {
        if let Some(token) = self.token.take() {
            unsafe {
                NSProcessInfo::processInfo().endActivity(&token);
            }
            true
        } else {
            false
        }
    }
}
impl Drop for MonitorActivity {
    fn drop(&mut self) {
        self.stop();
    }
}
/// This timer belongs to the actual main run loop, including AppKit nested modes.
/// No worker writes the heartbeat, so a blocked main thread remains detectable.
pub fn main_timer(interval: f64, callback: impl Fn() + 'static) -> Retained<NSTimer> {
    assert!(MainThreadMarker::new().is_some());
    let block = RcBlock::new(move |_: std::ptr::NonNull<NSTimer>| callback());
    let timer = unsafe { NSTimer::timerWithTimeInterval_repeats_block(interval, true, &block) };
    let loop_ = NSRunLoop::mainRunLoop();
    unsafe {
        for mode in [
            NSRunLoopCommonModes,
            NSEventTrackingRunLoopMode,
            NSModalPanelRunLoopMode,
        ] {
            loop_.addTimer_forMode(&timer, mode);
        }
    }
    timer
}
fn lock(paths: &Paths) -> Option<File> {
    let _ = std::fs::create_dir_all(&paths.state);
    let _ = std::fs::set_permissions(&paths.state, std::fs::Permissions::from_mode(0o700));
    match OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(paths.state.join("app.lock"))
    {
        Ok(file) => {
            if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
                Some(file)
            } else {
                None
            }
        }
        Err(e) => {
            eprintln!("SmartLB instance lock unavailable: {e}");
            Some(File::open("/dev/null").unwrap())
        }
    }
}
pub fn write_heartbeat(paths: &Paths) -> std::io::Result<()> {
    let value = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        .to_string();
    let temp = paths.state.join("app-heartbeat.tmp");
    std::fs::write(&temp, value)?;
    std::fs::set_permissions(&temp, std::fs::Permissions::from_mode(0o600))?;
    std::fs::rename(temp, paths.state.join("app-heartbeat"))
}
struct DownloadWindow {
    window: Retained<NSWindow>,
    url: Retained<NSTextField>,
    output: Retained<NSTextField>,
    hash: Retained<NSTextField>,
    message: Retained<NSTextField>,
    network: Retained<NSTextField>,
    start_button: Retained<NSButton>,
    jobs_scroll: Retained<NSScrollView>,
    starting: bool,
}
struct Ui {
    mtm: MainThreadMarker,
    paths: Paths,
    worker: Worker,
    snapshot: Snapshot,
    status_item: Option<Retained<NSStatusItem>>,
    popover: Retained<NSPopover>,
    controller: Retained<NSViewController>,
    menu: Retained<NSMenu>,
    downloads: Option<DownloadWindow>,
    jobs: Vec<DownloadJob>,
    activity: MonitorActivity,
    timers: Vec<Retained<NSTimer>>,
    evaluating: bool,
    download_refresh: bool,
    switching: bool,
    quitting: bool,
    termination_pending: bool,
    panic: bool,
    heartbeat_enabled: Rc<Cell<bool>>,
    last_eval: Instant,
    last_download: Instant,
    last_portal: Instant,
    _lock: File,
}
impl Ui {
    fn new(mtm: MainThreadMarker, paths: Paths, lock: File) -> Self {
        Self {
            mtm,
            worker: worker::start(paths.clone()),
            paths,
            snapshot: Snapshot {
                mode: "offline".into(),
                ..Default::default()
            },
            status_item: None,
            popover: NSPopover::new(mtm),
            controller: NSViewController::new(mtm),
            menu: NSMenu::new(mtm),
            downloads: None,
            jobs: vec![],
            activity: MonitorActivity::new(),
            timers: vec![],
            evaluating: false,
            download_refresh: false,
            switching: false,
            quitting: false,
            termination_pending: false,
            panic: false,
            heartbeat_enabled: Rc::new(Cell::new(true)),
            last_eval: Instant::now() - Duration::from_secs(10),
            last_download: Instant::now(),
            last_portal: Instant::now(),
            _lock: lock,
        }
    }
    fn send(&self, request: Request) {
        let _ = self.worker.tx.send(request);
    }
    fn launch(&mut self, delegate: &Delegate) {
        let item = NSStatusBar::systemStatusBar().statusItemWithLength(NSVariableStatusItemLength);
        if let Some(button) = item.button(self.mtm) {
            button.setToolTip(Some(ns_string!("SmartLB")));
            unsafe {
                button.setTarget(Some(delegate));
                button.setAction(Some(sel!(togglePanel:)));
            }
            button.sendActionOn(NSEventMask::LeftMouseUp | NSEventMask::RightMouseUp);
        }
        self.status_item = Some(item);
        self.popover.setBehavior(NSPopoverBehavior::Transient);
        self.popover.setAnimates(true);
        self.popover
            .setContentViewController(Some(&self.controller));
        self.render(delegate);
        self.activity.start();
        let _ = write_heartbeat(&self.paths);
        let heartbeat_paths = self.paths.clone();
        let heartbeat_enabled = self.heartbeat_enabled.clone();
        self.timers.push(main_timer(2., move || {
            // This callback must not borrow UI. Native menu tracking can nest
            // inside an action that already owns the UI borrow.
            if heartbeat_enabled.get() {
                let _ = write_heartbeat(&heartbeat_paths);
            }
        }));
        let delegate =
            unsafe { Retained::retain((delegate as *const Delegate).cast_mut()).unwrap() };
        self.timers
            .push(main_timer(0.1, move || with_ui(|ui| ui.tick(&delegate))));
        let defaults = NSUserDefaults::standardUserDefaults();
        if !defaults.boolForKey(ns_string!("proxyPreferenceMigrated")) {
            self.send(Request::MigratePreference(
                defaults
                    .stringForKey(ns_string!("proxyManualPreference"))
                    .map(|s| s.to_string()),
            ));
        }
        self.evaluate();
    }
    fn evaluate(&mut self) {
        if self.evaluating || self.quitting {
            return;
        }
        self.evaluating = true;
        self.last_eval = Instant::now();
        self.send(Request::Evaluate);
    }
    fn tick(&mut self, delegate: &Delegate) {
        if TERMINATION_REQUESTED.with(|q| q.replace(false)) {
            self.termination_pending = true;
            self.begin_quit(false);
        }
        let actions = drain_pending_actions();
        for tag in actions {
            if !self.quitting {
                self.action(tag, delegate);
            }
        }
        let mut changed = false;
        while let Ok(event) = self.worker.rx.try_recv() {
            match event {
                Event::Snapshot { snapshot, manual } => {
                    self.snapshot = *snapshot;
                    if manual {
                        self.switching = false;
                    } else {
                        self.evaluating = false;
                    }
                    let s = &self.snapshot;
                    portal::with_portal(|p| p.observe(&s.wifi_key, &s.wifi_device, &s.wifi_state));
                    changed = true;
                }
                Event::Downloads(result) => {
                    self.download_refresh = false;
                    if let Some(downloads) = self.downloads.as_mut() {
                        downloads.starting = false;
                        downloads.start_button.setEnabled(true);
                        downloads.start_button.setTitle(ns_string!("Scarica"));
                        match result {
                            Ok(jobs) => {
                                self.jobs = jobs;
                                downloads.message.setStringValue(ns_string!(""));
                            }
                            Err(message) => downloads
                                .message
                                .setStringValue(&NSString::from_str(&message)),
                        };
                    }
                    self.render_jobs(delegate);
                }
                Event::Migration(ok) => {
                    if ok {
                        NSUserDefaults::standardUserDefaults()
                            .setBool_forKey(true, ns_string!("proxyPreferenceMigrated"));
                    }
                }
                Event::Quit(result) => {
                    SHUTDOWN_READY.with(|q| q.set(true));
                    let pending = self.termination_pending;
                    if self.panic {
                        let alert = NSAlert::new(self.mtm);
                        alert.setMessageText(&NSString::from_str(if result.is_ok() {
                            "Panic eseguito: internet default ripristinato"
                        } else {
                            "Ripristino internet da verificare"
                        }));
                        alert.setInformativeText(&NSString::from_str(
                            result
                                .as_ref()
                                .map(|s| s.as_str())
                                .unwrap_or_else(|s| s.as_str()),
                        ));
                        alert.addButtonWithTitle(ns_string!("Chiudi SmartLB"));
                        if let Some(window) = self.downloads.as_ref().map(|d| &*d.window) {
                            let block =
                                RcBlock::new(move |_: NSModalResponse| schedule_terminate(pending));
                            alert.beginSheetModalForWindow_completionHandler(window, Some(&block));
                        } else {
                            alert.runModal();
                            schedule_terminate(pending);
                        }
                    } else {
                        if let Err(error) = result {
                            eprintln!("SmartLB quit fail-open command failed: {error}");
                        }
                        schedule_terminate(pending);
                    }
                }
            }
        }
        portal::with_portal(|p| p.poll());
        if self.last_portal.elapsed() >= Duration::from_secs(2) {
            self.last_portal = Instant::now();
            portal::with_portal(|p| p.tick());
            changed = true;
        }
        if !self.quitting && self.last_eval.elapsed() >= Duration::from_secs(2) {
            self.evaluate();
        }
        if !self.quitting
            && self
                .downloads
                .as_ref()
                .is_some_and(|d| d.window.isVisible())
            && !self.download_refresh
            && self.last_download.elapsed() >= Duration::from_secs(1)
        {
            self.download_refresh = true;
            self.last_download = Instant::now();
            self.send(Request::Downloads);
        }
        if changed {
            self.render(delegate);
        }
    }
    fn render(&self, delegate: &Delegate) {
        let (enabled, status) = PORTAL.with(|p| {
            p.borrow()
                .as_ref()
                .map(|p| (p.enabled, p.status.clone()))
                .unwrap_or((true, String::new()))
        });
        let view = panel_view(
            self.mtm,
            &self.snapshot,
            self.switching,
            enabled,
            &status,
            Some(delegate),
        );
        let height = view.frame().size.height;
        let scroll = NSScrollView::initWithFrame(
            NSScrollView::alloc(self.mtm),
            rect(0., 0., 404., height.min(840.)),
        );
        scroll.setHasVerticalScroller(height > 840.);
        scroll.setDrawsBackground(false);
        scroll.setDocumentView(Some(&view));
        self.controller.setView(&scroll);
        self.controller
            .setPreferredContentSize(NSSize::new(404., height.min(840.)));
        if let Some(item) = self.status_item.as_ref()
            && let Some(button) = item.button(self.mtm)
        {
            let healthy = self
                .snapshot
                .status
                .as_ref()
                .map(Status::healthy)
                .unwrap_or(0);
            let total = self
                .snapshot
                .status
                .as_ref()
                .map(|s| s.active().len())
                .unwrap_or(0);
            let label = match self.snapshot.mode.as_str() {
                "direct" => "1".into(),
                "fallback" => "!".into(),
                "captive" => "log".into(),
                "offline" => "off".into(),
                _ => healthy.max(1).to_string(),
            };
            button.setTitle(&NSString::from_str(&label));
            button.setFont(Some(&NSFont::systemFontOfSize_weight(11., unsafe {
                NSFontWeightSemibold
            })));
            button.setImage(Some(&signal_image(
                self.mtm,
                if self.snapshot.mode == "offline" {
                    0
                } else {
                    healthy.max(1)
                },
                total,
                &tint(&self.snapshot),
            )));
            button.setImagePosition(NSCellImagePosition::ImageLeading);
            item.setLength(NSVariableStatusItemLength);
        }
        self.render_menu(delegate);
    }
    fn render_menu(&self, delegate: &Delegate) {
        self.menu.removeAllItems();
        menu_item(&self.menu, "Scarica un file…", 10, delegate, true, "");
        self.menu.addItem(&NSMenuItem::separatorItem(self.mtm));
        menu_item(
            &self.menu,
            "🚨 PANIC: ripristina internet",
            20,
            delegate,
            true,
            "p",
        );
        self.menu.addItem(&NSMenuItem::separatorItem(self.mtm));
        menu_item(&self.menu, self.snapshot.line(), 0, delegate, false, "");
        if let Some(status) = self.snapshot.status.as_ref() {
            for link in status.active() {
                let line = format!(
                    "{} · {} {:.0}ms · loss {:.0}%{}",
                    link.port(),
                    status.latency_label(),
                    link.rtt_ms,
                    link.loss * 100.,
                    link.capacity()
                        .map(|s| format!(" · {s}"))
                        .unwrap_or_default()
                );
                menu_item(&self.menu, &line, 0, delegate, false, "");
                if let Some(evidence) = link.evidence() {
                    menu_item(&self.menu, &evidence, 0, delegate, false, "");
                }
            }
            if status.dns_fallback {
                menu_item(
                    &self.menu,
                    "DNS: resolver di sistema aggirato da SmartLB",
                    0,
                    delegate,
                    false,
                    "",
                );
            }
        }
        self.menu.addItem(&NSMenuItem::separatorItem(self.mtm));
        for (title, tag, key) in [
            ("Login Wi-Fi", 30, "l"),
            ("Apri dashboard", 40, "d"),
            ("Esci (torna a internet default)", 50, "q"),
        ] {
            menu_item(&self.menu, title, tag, delegate, true, key);
        }
    }
    fn toggle_panel(&mut self, delegate: &Delegate) {
        let Some(button) = self.status_item.as_ref().and_then(|i| i.button(self.mtm)) else {
            return;
        };
        let right = NSApplication::sharedApplication(self.mtm)
            .currentEvent()
            .is_some_and(|e| e.r#type() == NSEventType::RightMouseUp);
        if right {
            let item = self.status_item.as_ref().unwrap();
            item.setMenu(Some(&self.menu));
            unsafe {
                button.performClick(None);
            }
            item.setMenu(None);
            return;
        }
        if self.popover.isShown() {
            unsafe { self.popover.performClose(None) };
        } else {
            self.evaluate();
            self.render(delegate);
            self.popover.showRelativeToRect_ofView_preferredEdge(
                button.bounds(),
                &button,
                NSRectEdge::MinY,
            );
            #[allow(deprecated)]
            NSApplication::sharedApplication(self.mtm).activateIgnoringOtherApps(true);
        }
    }
    fn action(&mut self, tag: isize, delegate: &Delegate) {
        match tag {
            1 | 2 => {
                if !self.switching && !self.quitting {
                    self.switching = true;
                    self.snapshot.message = None;
                    self.send(Request::Toggle {
                        enable: !self.snapshot.proxy,
                        retry_now: tag == 2,
                    });
                    self.render(delegate);
                }
            }
            10 => {
                unsafe { self.popover.performClose(None) };
                self.open_downloads(delegate);
            }
            20 => self.begin_quit(true),
            30 => {
                unsafe { self.popover.performClose(None) };
                let s = &self.snapshot;
                portal::with_portal(|p| p.manual(&s.wifi_key, &s.wifi_device));
            }
            31 => {
                portal::with_portal(|p| p.set_enabled(!p.enabled));
                self.render(delegate);
            }
            40 => {
                let url =
                    NSURL::URLWithString(ns_string!("http://127.0.0.1:8473/dashboard")).unwrap();
                NSWorkspace::sharedWorkspace().openURL(&url);
            }
            50 => self.begin_quit(false),
            100 => self.choose_output(),
            101 => self.start_download(),
            tag if tag >= 10000 => {
                let index = (tag - 10000) as usize;
                if let Some(job) = self.jobs.get(index) {
                    if job.state == "completed" {
                        let url = NSURL::fileURLWithPath(&NSString::from_str(&job.output));
                        NSWorkspace::sharedWorkspace()
                            .activateFileViewerSelectingURLs(&NSArray::from_slice(&[&*url]));
                    } else if !job.finished()
                        && !matches!(job.state.as_str(), "publishing" | "cancelling")
                    {
                        self.send(Request::Cancel(job.id.clone()));
                    }
                }
            }
            _ => {}
        }
    }
    fn open_downloads(&mut self, delegate: &Delegate) {
        if self.downloads.is_none() {
            self.downloads = Some(build_download_window(self.mtm, Some(delegate)));
        }
        self.render_jobs(delegate);
        let downloads = self.downloads.as_ref().unwrap();
        downloads.window.makeKeyAndOrderFront(None);
        #[allow(deprecated)]
        NSApplication::sharedApplication(self.mtm).activateIgnoringOtherApps(true);
        if !self.download_refresh {
            self.download_refresh = true;
            self.last_download = Instant::now();
            self.send(Request::Downloads);
        }
    }
    fn choose_output(&self) {
        let Some(downloads) = self.downloads.as_ref() else {
            return;
        };
        let panel = NSSavePanel::savePanel(self.mtm);
        panel.setTitle(Some(ns_string!("Salva il download")));
        panel.setCanCreateDirectories(true);
        panel.setMessage(Some(ns_string!(
            "Scegli un nome nuovo: i file esistenti vengono conservati."
        )));
        if let Some(home) = std::env::var_os("HOME") {
            let path = Path::new(&home).join("Downloads");
            panel.setDirectoryURL(Some(&NSURL::fileURLWithPath(&NSString::from_str(
                &path.to_string_lossy(),
            ))));
        }
        let name = url::Url::parse(&downloads.url.stringValue().to_string())
            .ok()
            .and_then(|u| {
                u.path_segments()
                    .and_then(|mut p| p.next_back())
                    .filter(|n| !n.is_empty())
                    .map(str::to_owned)
            })
            .unwrap_or_else(|| "download".into());
        panel.setNameFieldStringValue(&NSString::from_str(&name));
        let panel_copy = panel.clone();
        let callback = RcBlock::new(move |response: NSModalResponse| {
            if response == NSModalResponseOK
                && let Some(url) = panel_copy.URL()
            {
                with_ui(|ui| {
                    if let Some(d) = ui.downloads.as_ref() {
                        d.output.setStringValue(&url.path().unwrap_or_default());
                    }
                });
            }
        });
        panel.beginWithCompletionHandler(&callback);
    }
    fn start_download(&mut self) {
        let Some(d) = self.downloads.as_mut() else {
            return;
        };
        if d.starting {
            return;
        }
        d.starting = true;
        d.start_button.setEnabled(false);
        d.start_button.setTitle(ns_string!("Avvio…"));
        d.message.setStringValue(ns_string!("Avvio…"));
        let request = Request::Start {
            url: d.url.stringValue().to_string(),
            output: d.output.stringValue().to_string(),
            hash: d.hash.stringValue().to_string(),
        };
        self.send(request);
    }
    fn render_jobs(&self, delegate: &Delegate) {
        if let Some(downloads) = self.downloads.as_ref() {
            let networks = self
                .snapshot
                .status
                .as_ref()
                .map(|s| {
                    s.active()
                        .iter()
                        .map(|i| {
                            format!(
                                "{}{}",
                                i.port(),
                                if i.quarantined { " (in verifica)" } else { "" }
                            )
                        })
                        .collect::<Vec<_>>()
                        .join(" · ")
                })
                .unwrap_or_default();
            downloads
                .network
                .setStringValue(&NSString::from_str(&networks));
            let width = downloads.jobs_scroll.contentSize().width.max(540.);
            let view = jobs_view(
                self.mtm,
                &self.jobs,
                self.snapshot.status.as_ref(),
                width,
                Some(delegate),
            );
            downloads.jobs_scroll.setDocumentView(Some(&view));
        }
    }
    fn begin_quit(&mut self, panic: bool) {
        if self.quitting {
            return;
        }
        self.quitting = true;
        self.heartbeat_enabled.set(false);
        self.panic = panic;
        unsafe { self.popover.performClose(None) };
        self.activity.stop();
        portal::with_portal(|p| p.stop());
        let _ = std::fs::remove_file(self.paths.state.join("app-heartbeat"));
        self.send(if panic { Request::Panic } else { Request::Quit });
    }
    fn cleanup(&mut self) {
        self.heartbeat_enabled.set(false);
        for timer in self.timers.drain(..) {
            timer.invalidate();
        }
        self.activity.stop();
        portal::with_portal(|p| p.stop());
        let _ = std::fs::remove_file(self.paths.state.join("app-heartbeat"));
    }
}
fn schedule_terminate(pending: bool) {
    // Let the current delegate/action release UI's RefCell before AppKit asks
    // applicationShouldTerminate or applicationWillTerminate synchronously.
    dispatch2::DispatchQueue::main().exec_async(move || {
        let app = NSApplication::sharedApplication(MainThreadMarker::new().unwrap());
        if pending {
            app.replyToApplicationShouldTerminate(true);
        } else {
            app.terminate(None);
        }
    });
}
fn menu_item(
    menu: &NSMenu,
    title: &str,
    tag: isize,
    delegate: &Delegate,
    enabled: bool,
    key: &str,
) {
    let item = unsafe {
        NSMenuItem::initWithTitle_action_keyEquivalent(
            NSMenuItem::alloc(delegate.mtm()),
            &NSString::from_str(title),
            enabled.then_some(sel!(action:)),
            &NSString::from_str(key),
        )
    };
    item.setTag(tag);
    item.setEnabled(enabled);
    unsafe {
        item.setTarget(Some(delegate));
    }
    menu.addItem(&item);
}
fn tint(snapshot: &Snapshot) -> Retained<NSColor> {
    match snapshot.mode.as_str() {
        "balanced" | "proxy-on" => NSColor::colorWithSRGBRed_green_blue_alpha(0.22, 0.72, 0.94, 1.),
        "direct" | "fallback" | "manual-off" => {
            NSColor::colorWithSRGBRed_green_blue_alpha(0.18, 0.80, 0.66, 1.)
        }
        "offline" => NSColor::systemRedColor(),
        _ => NSColor::systemOrangeColor(),
    }
}
fn signal_image(
    _mtm: MainThreadMarker,
    active: usize,
    total: usize,
    color: &NSColor,
) -> Retained<NSImage> {
    let color = color.colorWithAlphaComponent(1.);
    let block = RcBlock::new(move |_: NSRect| {
        let count = total.clamp(2, 4);
        for i in 0..count {
            let height = 14. * (0.45 + 0.55 * (i + 1) as f64 / count as f64);
            let c = if i < active {
                color.clone()
            } else {
                NSColor::secondaryLabelColor()
            };
            c.setFill();
            NSBezierPath::bezierPathWithRoundedRect_xRadius_yRadius(
                rect(i as f64 * 4.7, 0., 2.8, height),
                1.4,
                1.4,
            )
            .fill();
        }
        Bool::YES
    });
    NSImage::imageWithSize_flipped_drawingHandler(NSSize::new(19., 16.), false, &block)
}
pub fn label(
    mtm: MainThreadMarker,
    text: &str,
    frame: NSRect,
    size: f64,
    bold: bool,
    secondary: bool,
) -> Retained<NSTextField> {
    let field = NSTextField::wrappingLabelWithString(&NSString::from_str(text), mtm);
    field.setFrame(frame);
    field.setFont(Some(&NSFont::systemFontOfSize_weight(size, unsafe {
        if bold {
            NSFontWeightSemibold
        } else {
            NSFontWeightRegular
        }
    })));
    let text_color = if secondary {
        NSColor::secondaryLabelColor()
    } else {
        NSColor::labelColor()
    };
    field.setTextColor(Some(&text_color));
    field.setSelectable(true);
    field.setAutoresizingMask(NSAutoresizingMaskOptions::ViewWidthSizable);
    field
}
#[allow(clippy::too_many_arguments)]
fn add_label(
    view: &NSView,
    text: &str,
    x: f64,
    y: &mut f64,
    width: f64,
    size: f64,
    bold: bool,
    secondary: bool,
) {
    let chars = (width / (size * 0.53)).max(1.) as usize;
    let lines = text
        .lines()
        .map(|l| l.chars().count().max(1).div_ceil(chars))
        .sum::<usize>()
        .max(1);
    let height = (size + 4.) * lines as f64 + 3.;
    let field = label(
        view.mtm(),
        text,
        rect(x, *y, width, height),
        size,
        bold,
        secondary,
    );
    view.addSubview(&field);
    *y += height + 3.;
}
fn button(
    view: &NSView,
    title: &str,
    frame: NSRect,
    tag: isize,
    target: Option<&Delegate>,
    enabled: bool,
) -> Retained<NSButton> {
    let button = unsafe {
        NSButton::buttonWithTitle_target_action(
            &NSString::from_str(title),
            target.map(|d| &***d),
            Some(sel!(action:)),
            view.mtm(),
        )
    };
    button.setFrame(frame);
    button.setTag(tag);
    button.setBezelStyle(NSBezelStyle::Push);
    button.setEnabled(enabled);
    button.setAutoresizingMask(NSAutoresizingMaskOptions::ViewMinXMargin);
    button.setFont(Some(&NSFont::systemFontOfSize(12.)));
    view.addSubview(&button);
    button
}
fn text_input(
    mtm: MainThreadMarker,
    view: &NSView,
    frame: NSRect,
    placeholder: &str,
) -> Retained<NSTextField> {
    let field = NSTextField::initWithFrame(NSTextField::alloc(mtm), frame);
    field.setPlaceholderString(Some(&NSString::from_str(placeholder)));
    field.setFont(Some(&NSFont::systemFontOfSize(12.)));
    field.setBezeled(true);
    field.setBezelStyle(NSTextFieldBezelStyle::RoundedBezel);
    field.setAutoresizingMask(NSAutoresizingMaskOptions::ViewWidthSizable);
    view.addSubview(&field);
    field
}
fn box_(view: &NSView, frame: NSRect) {
    let box_ = NSBox::initWithFrame(NSBox::alloc(view.mtm()), frame);
    box_.setBoxType(NSBoxType::Custom);
    box_.setBorderWidth(0.);
    box_.setTransparent(false);
    box_.setCornerRadius(11.);
    box_.setFillColor(&NSColor::quaternaryLabelColor().colorWithAlphaComponent(0.12));
    view.addSubview(&box_);
}

pub fn panel_view(
    mtm: MainThreadMarker,
    snapshot: &Snapshot,
    switching: bool,
    auto: bool,
    portal_status: &str,
    target: Option<&Delegate>,
) -> Retained<FlippedView> {
    let view = FlippedView::new(mtm, rect(0., 0., 404., 900.));
    let mut y = 18.;
    add_label(
        &view,
        &format!("SmartLB    {}", mode_label(&snapshot.mode)),
        18.,
        &mut y,
        368.,
        17.,
        true,
        false,
    );
    add_label(&view, snapshot.line(), 18., &mut y, 368., 11., false, true);
    y += 7.;
    let links = snapshot
        .status
        .as_ref()
        .map(Status::active)
        .unwrap_or_default();
    box_(&view, rect(18., y, 368., 55.));
    let row = format!(
        "{} reti      Proxy {}      Daemon {}",
        links.len(),
        if snapshot.proxy { "ON" } else { "OFF" },
        if snapshot.daemon { "su" } else { "giù" }
    );
    let field = label(mtm, &row, rect(30., y + 7., 344., 20.), 12., true, false);
    view.addSubview(&field);
    button(
        &view,
        if switching {
            "Operazione in corso…"
        } else if snapshot.proxy {
            "Spegni proxy"
        } else {
            "Accendi proxy"
        },
        rect(105., y + 26., 168., 24.),
        1,
        target,
        !switching,
    );
    y += 66.;
    if let Some(message) = snapshot.message.as_ref() {
        add_label(&view, message, 18., &mut y, 368., 10., false, true);
    }
    if !snapshot.proxy
        && snapshot.retry_after > 0.
        && !matches!(snapshot.mode.as_str(), "manual-off" | "captive")
    {
        add_label(
            &view,
            &retry_text(snapshot.retry_after),
            18.,
            &mut y,
            368.,
            11.,
            false,
            true,
        );
        button(
            &view,
            "Riprova ora",
            rect(18., y, 132., 28.),
            2,
            target,
            !switching,
        );
        y += 36.;
    }
    add_label(
        &view,
        "Download e upload automatici",
        18.,
        &mut y,
        368.,
        12.,
        true,
        false,
    );
    add_label(
        &view,
        "Per le app che usano SmartLB, con proxy attivo.",
        18.,
        &mut y,
        368.,
        10.,
        false,
        true,
    );
    let traffic = snapshot
        .status
        .as_ref()
        .filter(|s| s.telemetry.is_some())
        .map(|s| {
            let up = s.ifaces.iter().map(|i| i.up_bytes.unwrap_or(0)).sum();
            let down = s.ifaces.iter().map(|i| i.down_bytes.unwrap_or(0)).sum();
            let duration = s
                .telemetry
                .as_ref()
                .and_then(|t| chrono::DateTime::parse_from_rfc3339(&t.started_at).ok())
                .map(|d| {
                    let secs = (chrono::Utc::now() - d.with_timezone(&chrono::Utc))
                        .num_seconds()
                        .max(0);
                    if secs >= 3600 {
                        format!("{}h{}m", secs / 3600, secs % 3600 / 60)
                    } else {
                        format!("{}m", secs / 60)
                    }
                })
                .unwrap_or_else(|| "n/d".into());
            format!(
                "↑ {}     ↓ {}     Sessione {}",
                bytes(up),
                bytes(down),
                duration
            )
        })
        .unwrap_or_else(|| "↑ n/d     ↓ n/d     Sessione n/d".into());
    add_label(&view, &traffic, 18., &mut y, 368., 12., true, false);
    if let Some(t) = snapshot.status.as_ref().and_then(|s| s.telemetry.as_ref()) {
        let mut line = format!("tentativi {} · falliti {}", t.attempts, t.failures);
        for (label, value) in [
            ("recuperati", t.recovered),
            ("hedge", t.hedge_wins),
            ("annullati", t.cancelled),
        ] {
            if value > 0 {
                line.push_str(&format!(" · {label} {value}"));
            }
        }
        if let Some(ms) = t.last_recovery_ms {
            line.push_str(&format!(" · ultimo recupero {:.0}ms", ms));
        }
        add_label(&view, &line, 18., &mut y, 368., 10., false, true);
    }
    add_label(
        &view,
        "Nuove connessioni TCP · UDP/QUIC esclusi\nTraffico SOCKS dall’avvio · quote dell’ultimo minuto",
        18.,
        &mut y,
        368.,
        9.,
        false,
        true,
    );
    button(
        &view,
        "Scarica un file…",
        rect(18., y, 368., 30.),
        10,
        target,
        true,
    );
    y += 43.;
    if !links.is_empty() {
        add_label(&view, "COLLEGAMENTI", 18., &mut y, 368., 9., true, true);
    }
    for link in links {
        let top = y;
        let mut content_y = y + 9.;
        let title = format!(
            "{}   {}",
            link.port(),
            if link.quarantined {
                "in quarantena"
            } else if link.health == "recovering" {
                "in recupero"
            } else if matches!(link.health.as_str(), "suspect" | "probing") {
                "in verifica"
            } else if link.standby {
                if link.automatic_eligible == Some(true) {
                    "automatica"
                } else {
                    "in riserva"
                }
            } else {
                ""
            }
        );
        // Size first, then put the background behind all controls.
        let mut rows = vec![(title, 11.5, true, false)];
        let mut details = vec![];
        if link.rtt_ms > 0. {
            details.push(format!("{:.0}ms", link.rtt_ms));
        }
        if link.loss > 0. {
            details.push(format!("{:.0}% sonde fallite", link.loss * 100.));
        }
        if let Some(share) = link.bytes_share_pct {
            details.push(format!("{share:.0}% byte"));
        }
        rows.push((
            if details.is_empty() {
                "in misura".into()
            } else {
                details.join(" · ")
            },
            10.,
            false,
            true,
        ));
        if let Some(s) = link.capacity() {
            rows.push((s, 10., false, true));
        }
        if snapshot
            .status
            .as_ref()
            .is_some_and(|s| s.telemetry.is_some())
        {
            rows.push((
                format!(
                    "↑ {} · ↓ {}",
                    bytes(link.up_bytes.unwrap_or(0)),
                    bytes(link.down_bytes.unwrap_or(0))
                ),
                10.,
                false,
                true,
            ));
        }
        if let Some(s) = link.evidence() {
            rows.push((s, 10., false, true));
        }
        if let Some(s) = link.probe_error() {
            rows.push((s, 9., false, true));
        }
        let height = rows
            .iter()
            .map(|(s, size, _, _)| {
                let chars = (344. / (*size * 0.53)) as usize;
                let lines = s.chars().count().max(1).div_ceil(chars);
                (*size + 4.) * lines as f64 + 6.
            })
            .sum::<f64>()
            + 30.;
        box_(&view, rect(18., top, 368., height));
        for (text, size, bold, secondary) in rows {
            add_label(
                &view,
                &text,
                30.,
                &mut content_y,
                344.,
                size,
                bold,
                secondary,
            );
        }
        let progress = NSProgressIndicator::initWithFrame(
            NSProgressIndicator::alloc(mtm),
            rect(30., content_y, 344., 5.),
        );
        progress.setIndeterminate(false);
        progress.setMinValue(0.);
        progress.setMaxValue(1.);
        progress.setDoubleValue(link.quality());
        view.addSubview(&progress);
        y = top + height + 9.;
    }
    button(
        &view,
        "Login Wi-Fi ↗",
        rect(18., y, 368., 31.),
        30,
        target,
        true,
    );
    y += 40.;
    let toggle = button(
        &view,
        "Login automatico",
        rect(18., y, 368., 25.),
        31,
        target,
        true,
    );
    toggle.setButtonType(NSButtonType::Switch);
    toggle.setState(if auto {
        NSControlStateValueOn
    } else {
        NSControlStateValueOff
    });
    y += 31.;
    add_label(&view, portal_status, 18., &mut y, 368., 10., false, true);
    y += 9.;
    button(
        &view,
        "Dashboard",
        rect(18., y, 135., 30.),
        40,
        target,
        true,
    );
    button(&view, "Panic", rect(161., y, 105., 30.), 20, target, true);
    button(&view, "Esci", rect(292., y, 94., 30.), 50, target, true);
    y += 46.;
    view.setFrameSize(NSSize::new(404., y));
    view
}
pub fn jobs_view(
    mtm: MainThreadMarker,
    jobs: &[DownloadJob],
    status: Option<&Status>,
    width: f64,
    target: Option<&Delegate>,
) -> Retained<FlippedView> {
    let view = FlippedView::new(mtm, rect(0., 0., width, 1000.));
    let mut y = 8.;
    if jobs.is_empty() {
        add_label(
            &view,
            "Nessun download in questa sessione",
            8.,
            &mut y,
            width - 16.,
            13.,
            true,
            false,
        );
        add_label(
            &view,
            "Incolla il link diretto al file e scegli la destinazione.",
            8.,
            &mut y,
            width - 16.,
            11.,
            false,
            true,
        );
    }
    for (index, job) in jobs.iter().enumerate() {
        let mut title_y = y + 10.;
        let top = y;
        let mut rows = vec![
            (job.title(), 13., true, false),
            (
                format!("{} · {}", job.url_host, job.state_label()),
                10.,
                false,
                true,
            ),
            (
                format!(
                    "{} / {}    {:.1} Mbps",
                    bytes(job.completed_bytes),
                    bytes(job.total_bytes),
                    job.speed_mbps
                ),
                11.,
                false,
                false,
            ),
        ];
        for (name, path) in &job.per_interface {
            let label = status
                .and_then(|s| s.ifaces.iter().find(|i| &i.name == name))
                .map(|i| i.port())
                .unwrap_or(name);
            rows.push((
                format!(
                    "{}: {} · {:.1} Mbps",
                    label,
                    bytes(path.completed_bytes),
                    path.speed_mbps
                ),
                10.,
                false,
                true,
            ));
        }
        if let Some(mode) = job.mode_label() {
            rows.push((mode.into(), 10., false, true));
        }
        if job.retry_bytes > 0 {
            rows.push((
                format!("Dati ritrasferiti: {}", bytes(job.retry_bytes)),
                10.,
                false,
                true,
            ));
        }
        if let Some(error) = job.error.as_ref() {
            rows.push((error.clone(), 11., false, false));
        }
        if let Some(hash) = job.sha256.as_ref() {
            rows.push((format!("SHA-256: {hash}"), 9., false, true));
        }
        let h = rows
            .iter()
            .map(|(text, size, _, _)| {
                let chars = ((width - 32.) / (*size * 0.53)) as usize;
                let lines = text.chars().count().max(1).div_ceil(chars);
                (*size + 4.) * lines as f64 + 6.
            })
            .sum::<f64>()
            + 55.;
        box_(&view, rect(0., top, width - 4., h));
        for (text, size, bold, secondary) in rows {
            add_label(
                &view,
                &text,
                12.,
                &mut title_y,
                width - 32.,
                size,
                bold,
                secondary,
            );
        }
        let progress = NSProgressIndicator::initWithFrame(
            NSProgressIndicator::alloc(mtm),
            rect(12., title_y, width - 32., 8.),
        );
        progress.setIndeterminate(false);
        progress.setMinValue(0.);
        progress.setMaxValue(1.);
        progress.setDoubleValue(job.progress());
        view.addSubview(&progress);
        title_y += 18.;
        if !job.finished() || job.state == "completed" {
            button(
                &view,
                if job.state == "completed" {
                    "Mostra nel Finder"
                } else {
                    "Annulla"
                },
                rect(width - 188., title_y, 170., 26.),
                10000 + index as isize,
                target,
                !matches!(job.state.as_str(), "publishing" | "cancelling"),
            );
        }
        y = top + h + 12.;
    }
    view.setFrameSize(NSSize::new(width, y.max(180.)));
    view
}

pub fn render_view(view: &NSView, path: &Path) -> Result<(), String> {
    let mtm = view.mtm();
    let app = NSApplication::sharedApplication(mtm);
    app.setActivationPolicy(NSApplicationActivationPolicy::Prohibited);
    let window = unsafe {
        NSWindow::initWithContentRect_styleMask_backing_defer(
            NSWindow::alloc(mtm),
            view.frame(),
            NSWindowStyleMask::Borderless,
            NSBackingStoreType::Buffered,
            false,
        )
    };
    unsafe {
        window.setReleasedWhenClosed(false);
    }
    let appearance = NSAppearance::appearanceNamed(unsafe { NSAppearanceNameAqua })
        .ok_or("Aqua appearance unavailable")?;
    window.setAppearance(Some(&appearance));
    window.setContentView(Some(view));
    view.layoutSubtreeIfNeeded();
    window.layoutIfNeeded();
    let image = view
        .bitmapImageRepForCachingDisplayInRect(view.bounds())
        .ok_or("Bitmap unavailable")?;
    view.cacheDisplayInRect_toBitmapImageRep(view.bounds(), &image);
    let data = unsafe {
        image.representationUsingType_properties(NSBitmapImageFileType::PNG, &NSDictionary::new())
    }
    .ok_or("PNG unavailable")?;
    std::fs::write(path, data.to_vec()).map_err(|e| e.to_string())?;
    window.close();
    Ok(())
}
pub fn run() -> i32 {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!(
            "SmartLB native macOS UI\n\nRun without arguments to start the menubar app.\n--version\n--self-test-network-decision\n--self-test-login\n--self-test-downloads\n--self-test-monitor-activity\n--self-test-heartbeat\n--self-test-ui-actions\n--self-test-portal-forms\n--self-test-portal-coordinator\n--render-panel PATH.png\n--render-downloads PATH.png"
        );
        return 0;
    }
    if args.iter().any(|a| a == "--version") {
        println!("SmartLB {} (Rust native UI)", env!("CARGO_PKG_VERSION"));
        return 0;
    }
    if let Some(code) = super::selftest::dispatch(&args) {
        return code;
    }
    if args.len() > 1 {
        eprintln!("Unknown SmartLB UI argument; use --help");
        return 2;
    }
    let mtm = MainThreadMarker::new().expect("SmartLB starts on main thread");
    let paths = Paths::discover();
    let Some(lock) = lock(&paths) else {
        eprintln!("SmartLB è già in esecuzione: esco senza toccare il proxy.");
        return 0;
    };
    portal::warmup();
    let app = NSApplication::sharedApplication(mtm);
    app.setActivationPolicy(NSApplicationActivationPolicy::Accessory);
    let delegate = Delegate::new(mtm);
    app.setDelegate(Some(ProtocolObject::from_ref(&*delegate)));
    PORTAL.with(|p| *p.borrow_mut() = Some(Portal::new(paths.clone(), mtm)));
    UI.with(|s| *s.borrow_mut() = Some(Ui::new(mtm, paths, lock)));
    app.run();
    UI.with(|s| *s.borrow_mut() = None);
    PORTAL.with(|s| *s.borrow_mut() = None);
    0
}

fn build_download_window(mtm: MainThreadMarker, target: Option<&Delegate>) -> DownloadWindow {
    let window = unsafe {
        NSWindow::initWithContentRect_styleMask_backing_defer(
            NSWindow::alloc(mtm),
            rect(0., 0., 690., 740.),
            NSWindowStyleMask::Titled
                | NSWindowStyleMask::Closable
                | NSWindowStyleMask::Miniaturizable
                | NSWindowStyleMask::Resizable,
            NSBackingStoreType::Buffered,
            false,
        )
    };
    window.setTitle(ns_string!("SmartLB · Download parallelo di un file"));
    unsafe {
        window.setReleasedWhenClosed(false);
        window.setContentMinSize(NSSize::new(600., 600.));
    }
    let root = FlippedView::new(mtm, rect(0., 0., 690., 740.));
    root.setAutoresizingMask(
        NSAutoresizingMaskOptions::ViewWidthSizable | NSAutoresizingMaskOptions::ViewHeightSizable,
    );
    let mut y = 24.;
    add_label(
        &root,
        "Download parallelo di un file",
        24.,
        &mut y,
        640.,
        22.,
        true,
        false,
    );
    add_label(
        &root,
        "Strumento facoltativo per un file tramite HTTP Range. Con il proxy attivo, SmartLB distribuisce già le nuove connessioni TCP delle app che lo usano.",
        24.,
        &mut y,
        640.,
        12.,
        false,
        true,
    );
    y += 8.;
    let network = label(mtm, "", rect(24., y, 642., 22.), 11., false, true);
    root.addSubview(&network);
    y += 28.;
    let url = text_input(
        mtm,
        &root,
        rect(24., y, 642., 28.),
        "Collegamento HTTPS diretto al file",
    );
    url.setAccessibilityLabel(Some(ns_string!("Collegamento al file")));
    y += 40.;
    let output = text_input(
        mtm,
        &root,
        rect(24., y, 435., 26.),
        "Destinazione da scegliere",
    );
    output.setEditable(false);
    output.setSelectable(true);
    button(
        &root,
        "Scegli destinazione…",
        rect(470., y, 196., 28.),
        100,
        target,
        true,
    );
    y += 38.;
    add_label(
        &root,
        "SHA-256 atteso, facoltativo",
        24.,
        &mut y,
        640.,
        11.,
        false,
        true,
    );
    let hash = text_input(
        mtm,
        &root,
        rect(24., y, 642., 26.),
        "64 caratteri esadecimali",
    );
    y += 38.;
    let start_button = button(
        &root,
        "Scarica",
        rect(545., y, 120., 32.),
        101,
        target,
        true,
    );
    add_label(
        &root,
        "Distribuisce i blocchi sulle reti verificate e rispetta il limite dati dell’iPhone. Il file è disponibile dopo la verifica.",
        24.,
        &mut y,
        500.,
        10.,
        false,
        true,
    );
    y += 12.;
    let message = label(mtm, "", rect(24., y, 642., 42.), 11., false, true);
    message.setTextColor(Some(&NSColor::systemOrangeColor()));
    root.addSubview(&message);
    y += 46.;
    let scroll =
        NSScrollView::initWithFrame(NSScrollView::alloc(mtm), rect(24., y, 642., 740. - y - 46.));
    scroll.setHasVerticalScroller(true);
    scroll.setDrawsBackground(false);
    scroll.setAutoresizingMask(
        NSAutoresizingMaskOptions::ViewWidthSizable | NSAutoresizingMaskOptions::ViewHeightSizable,
    );
    root.addSubview(&scroll);
    let foot = label(
        mtm,
        "Puoi chiudere questa finestra: i download avviati proseguono.",
        rect(24., 708., 642., 18.),
        10.,
        false,
        true,
    );
    foot.setAutoresizingMask(
        NSAutoresizingMaskOptions::ViewMinYMargin | NSAutoresizingMaskOptions::ViewWidthSizable,
    );
    root.addSubview(&foot);
    window.setContentView(Some(&root));
    window.center();
    DownloadWindow {
        window,
        url,
        output,
        hash,
        message,
        network,
        start_button,
        jobs_scroll: scroll,
        starting: false,
    }
}
pub fn render_downloads_preview(
    mtm: MainThreadMarker,
    jobs: &[DownloadJob],
    status: Option<&Status>,
    path: &Path,
) -> Result<(), String> {
    let d = build_download_window(mtm, None);
    d.url
        .setStringValue(ns_string!("https://example.test/archivio.zip"));
    d.output
        .setStringValue(ns_string!("/Users/example/Downloads/archivio.zip"));
    d.network.setStringValue(&NSString::from_str(
        &status
            .map(|s| {
                s.active()
                    .iter()
                    .map(|i| i.port().to_string())
                    .collect::<Vec<_>>()
                    .join(" · ")
            })
            .unwrap_or_default(),
    ));
    let view = jobs_view(mtm, jobs, status, 642., None);
    d.jobs_scroll.setDocumentView(Some(&view));
    let root = d.window.contentView().unwrap();
    render_view(&root, path)?;
    d.window.close();
    Ok(())
}

/// Regression for AppKit's synchronous menu/action reentrancy plus the actual
/// flock lifecycle. Uses no worker, network, preferences, or visible windows.
pub fn self_test_actions_and_instance() -> Result<(), String> {
    let mtm = MainThreadMarker::new().unwrap();
    let app = NSApplication::sharedApplication(mtm);
    app.setActivationPolicy(NSApplicationActivationPolicy::Prohibited);
    let windows = app.windows().count();
    let delegate = Delegate::new(mtm);
    let menu = NSMenu::new(mtm);
    let expected = [10, 20, 30, 40, 50];
    let mut delivered = true;
    let mut termination_deferred = false;
    UI.with(|slot| {
        let _held = slot.borrow_mut();
        for tag in expected {
            menu_item(&menu, "fixture", tag, &delegate, true, "");
            let item = menu.itemAtIndex(menu.numberOfItems() - 1).unwrap();
            delivered &=
                unsafe { app.sendAction_to_from(sel!(action:), Some(&delegate), Some(&item)) };
        }
        let reply: NSApplicationTerminateReply =
            unsafe { msg_send![&delegate,applicationShouldTerminate:&*app] };
        termination_deferred = reply == NSApplicationTerminateReply::TerminateLater;
    });
    if !delivered || drain_pending_actions() != expected {
        return Err("native menu actions were lost while UI was borrowed".into());
    }
    if !termination_deferred || !TERMINATION_REQUESTED.with(|q| q.replace(false)) {
        return Err("external termination did not defer safely under a nested UI borrow".into());
    }
    if app.windows().count() != windows || NSRunningApplication::currentApplication().isActive() {
        return Err("action test activated app or created a window".into());
    }
    let directory =
        std::env::temp_dir().join(format!("smartlb-instance-fixture-{}", std::process::id()));
    let paths = Paths {
        base: directory.clone(),
        state: directory.clone(),
    };
    let first = lock(&paths).ok_or("first instance failed to acquire lock")?;
    if lock(&paths).is_some() {
        return Err("second instance acquired live lock".into());
    }
    drop(first);
    let third = lock(&paths).ok_or("lock was not released when descriptor closed")?;
    drop(third);
    let _ = std::fs::remove_dir_all(directory);
    println!(
        "native UI action self-test: PASS (AppKit dispatch under nested UI borrow; FIFO intents; single-instance lock lifecycle; headless)"
    );
    Ok(())
}
