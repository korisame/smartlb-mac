//! Programmatic AppKit interface. No Swift, web frontend, or event-loop worker threads.
use super::{
    contracts::*,
    portal::{self, PORTAL, Portal},
    worker::{self, Event, Paths, Request, Snapshot, Worker},
};
use block2::RcBlock;
use objc2::{
    AnyThread, DefinedClass, MainThreadOnly, define_class, msg_send,
    rc::{Retained, autoreleasepool},
    runtime::{AnyObject, Bool, ProtocolObject},
    sel,
};
use objc2_app_kit::*;
use objc2_foundation::*;
use std::{
    cell::{Cell, RefCell},
    collections::HashMap,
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
        #[unsafe(method(isOpaque))] fn opaque(&self)->bool { false }
    }
);
define_class!(
    #[unsafe(super=NSTextField)] #[thread_kind=MainThreadOnly] struct DecorativeLabel;
    impl DecorativeLabel {
        #[unsafe(method(hitTest:))] fn hit_test(&self,_:NSPoint)->*mut NSView{std::ptr::null_mut()}
    }
);
define_class!(
    #[unsafe(super=NSImageView)] #[thread_kind=MainThreadOnly] struct DecorativeImage;
    impl DecorativeImage {
        #[unsafe(method(hitTest:))] fn hit_test(&self,_:NSPoint)->*mut NSView{std::ptr::null_mut()}
    }
);
impl FlippedView {
    pub fn new(mtm: MainThreadMarker, frame: NSRect) -> Retained<Self> {
        unsafe { msg_send![Self::alloc(mtm),initWithFrame:frame] }
    }
}

struct SurfaceVisual {
    color: Retained<NSColor>,
    radius: f64,
    wash: bool,
}
define_class!(
    #[unsafe(super=NSView)] #[thread_kind=MainThreadOnly]
    #[ivars=SurfaceVisual] struct SurfaceView;
    impl SurfaceView {
        #[unsafe(method(isFlipped))] fn flipped(&self)->bool{true}
        #[unsafe(method(isOpaque))] fn opaque(&self)->bool{false}
        #[unsafe(method(hitTest:))] fn hit_test(&self,_:NSPoint)->*mut NSView{std::ptr::null_mut()}
        #[unsafe(method(drawRect:))] fn draw(&self,_:NSRect) {
            let visual=self.ivars();
            let path=NSBezierPath::bezierPathWithRoundedRect_xRadius_yRadius(self.bounds(),visual.radius,visual.radius);
            if visual.wash {
                let gradient=NSGradient::initWithStartingColor_endingColor(NSGradient::alloc(),
                    &visual.color.colorWithAlphaComponent(0.12), &link_color().colorWithAlphaComponent(0.025));
                if let Some(gradient)=gradient { gradient.drawInBezierPath_angle(&path,45.); }
            } else { visual.color.setFill(); path.fill(); }
        }
    }
);
struct ButtonVisual {
    color: Retained<NSColor>,
    prominent: bool,
}
define_class!(
    #[unsafe(super=NSButton)] #[thread_kind=MainThreadOnly]
    #[ivars=ButtonVisual] struct TintedButton;
    impl TintedButton {
        #[unsafe(method(drawRect:))] fn draw(&self,dirty:NSRect) {
            let alpha=if self.isHighlighted(){0.34}else if self.ivars().prominent{0.22}else{0.14};
            self.ivars().color.colorWithAlphaComponent(if self.isEnabled(){alpha}else{alpha*0.45}).setFill();
            NSBezierPath::bezierPathWithRoundedRect_xRadius_yRadius(self.bounds(),9.,9.).fill();
            unsafe { let _:()=msg_send![super(self),drawRect:dirty]; }
        }
    }
);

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
    let block = RcBlock::new(move |_: std::ptr::NonNull<NSTimer>| {
        autoreleasepool(|_| callback());
    });
    let timer = unsafe { NSTimer::timerWithTimeInterval_repeats_block(interval, true, &block) };
    timer.setTolerance(interval * 0.25);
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
            None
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
    network: Retained<FlippedView>,
    start_button: Retained<NSButton>,
    jobs_scroll: Retained<NSScrollView>,
    content: Retained<FlippedView>,
    footer: Retained<NSTextField>,
    disclosure: Retained<NSButton>,
    explanation: Retained<NSTextField>,
    divider: Retained<SurfaceView>,
    hash_expanded: bool,
    jobs_top: f64,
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
    rendered_job_ids: Vec<String>,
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
    last_portal_render: (bool, String),
    rendered_status_key: Option<(String, usize, usize, &'static str)>,
    status_icons: HashMap<(usize, usize, &'static str), Retained<NSImage>>,
    panel_dirty: bool,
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
            rendered_job_ids: vec![],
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
            last_portal_render: (true, String::new()),
            rendered_status_key: None,
            status_icons: HashMap::new(),
            panel_dirty: true,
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
        // Reflow cached jobs on resize without waiting for an API refresh.
        if !self.quitting
            && self.downloads.as_ref().is_some_and(|downloads| {
                downloads.window.isVisible()
                    && downloads.jobs_scroll.documentView().is_some_and(|view| {
                        (view.frame().size.width - downloads.jobs_scroll.contentSize().width).abs()
                            > 0.5
                    })
            })
        {
            self.render_jobs(delegate);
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
                        if let Some(window) = self
                            .downloads
                            .as_ref()
                            .filter(|d| d.window.isVisible())
                            .map(|d| &*d.window)
                        {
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
            let portal_state = PORTAL.with(|p| {
                p.borrow()
                    .as_ref()
                    .map(|p| (p.enabled, p.status.clone()))
                    .unwrap_or((true, String::new()))
            });
            if portal_state != self.last_portal_render {
                self.last_portal_render = portal_state;
                changed = true;
            }
        }
        if !self.quitting && self.last_eval.elapsed() >= Duration::from_secs(5) {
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
    fn render(&mut self, delegate: &Delegate) {
        self.render_status_item();
        self.panel_dirty = true;
        if self.popover.isShown() {
            self.render_panel(delegate);
        }
    }
    fn render_status_item(&mut self) {
        let Some(item) = self.status_item.as_ref() else {
            return;
        };
        let Some(button) = item.button(self.mtm) else {
            return;
        };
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
        let active_bars = if self.snapshot.mode == "offline" {
            0
        } else {
            healthy
        };
        let tint_tag = tint_key(&self.snapshot);
        let key = (self.snapshot.mode.clone(), healthy, total, tint_tag);
        if self.rendered_status_key.as_ref() == Some(&key) {
            return;
        }
        self.rendered_status_key = Some(key);
        let label = match self.snapshot.mode.as_str() {
            "direct" => "1".into(),
            "fallback" => "!".into(),
            "captive" => "log".into(),
            "offline" => "off".into(),
            _ => healthy.to_string(),
        };
        button.setTitle(&NSString::from_str(&label));
        button.setFont(Some(&NSFont::systemFontOfSize_weight(11., unsafe {
            NSFontWeightSemibold
        })));
        let icon = self
            .status_icons
            .entry((active_bars, total, tint_tag))
            .or_insert_with(|| signal_image(self.mtm, active_bars, total, &tint(&self.snapshot)));
        button.setImage(Some(icon));
        button.setImagePosition(NSCellImagePosition::ImageLeading);
        item.setLength(NSVariableStatusItemLength);
    }
    fn render_panel(&mut self, delegate: &Delegate) {
        self.panel_dirty = false;
        let prior_scroll = self
            .controller
            .view()
            .downcast::<NSScrollView>()
            .ok()
            .map(|scroll| scroll.contentView().bounds().origin);
        let (enabled, status) = PORTAL.with(|p| {
            p.borrow()
                .as_ref()
                .map(|p| (p.enabled, p.status.clone()))
                .unwrap_or((true, String::new()))
        });
        self.last_portal_render = (enabled, status.clone());
        let view = panel_view(
            self.mtm,
            &self.snapshot,
            self.switching,
            enabled,
            &status,
            Some(delegate),
        );
        let height = view.frame().size.height;
        let max_height = self
            .status_item
            .as_ref()
            .and_then(|item| item.button(self.mtm))
            .and_then(|button| button.window())
            .and_then(|window| window.screen())
            .or_else(|| NSScreen::mainScreen(self.mtm))
            .map(|screen| (screen.visibleFrame().size.height - 64.).clamp(240., 840.))
            .unwrap_or(840.);
        let scroll = NSScrollView::initWithFrame(
            NSScrollView::alloc(self.mtm),
            rect(0., 0., 372., height.min(max_height)),
        );
        scroll.setHasVerticalScroller(height > max_height);
        scroll.setDrawsBackground(false);
        scroll.setDocumentView(Some(&view));
        if let Some(origin) = prior_scroll {
            let max_y = (height - height.min(max_height)).max(0.);
            let restored = NSPoint::new(origin.x, origin.y.clamp(0., max_y));
            scroll.contentView().scrollToPoint(restored);
            scroll.reflectScrolledClipView(&scroll.contentView());
        }
        self.controller.setView(&scroll);
        self.controller
            .setPreferredContentSize(NSSize::new(372., height.min(max_height)));
    }
    fn render_menu(&self, delegate: &Delegate) {
        self.menu.removeAllItems();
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
            ("Riprova reti", 32, "r"),
            ("Login Wi-Fi", 30, "l"),
            ("Download paralleli", 10, "w"),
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
            self.render_menu(delegate);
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
            if self.panel_dirty || self.controller.view().downcast::<NSScrollView>().is_err() {
                self.render_panel(delegate);
            }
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
            32 => {
                if !self.switching && !self.quitting {
                    self.switching = true;
                    self.snapshot.message = Some("Richiedo una nuova verifica delle reti…".into());
                    self.send(Request::RecheckNetworks);
                    self.render(delegate);
                }
            }
            40 => {
                let url =
                    NSURL::URLWithString(ns_string!("http://127.0.0.1:8473/dashboard")).unwrap();
                NSWorkspace::sharedWorkspace().openURL(&url);
            }
            50 => self.begin_quit(false),
            100 => self.choose_output(),
            101 => self.start_download(),
            102 => {
                if let Some(downloads) = self.downloads.as_mut() {
                    toggle_download_hash(downloads);
                }
            }
            tag if tag >= 10000 => {
                let index = (tag - 10000) as usize;
                if let Some(id) = self.rendered_job_ids.get(index)
                    && let Some(job) = self.jobs.iter().find(|job| &job.id == id)
                {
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
    fn render_jobs(&mut self, delegate: &Delegate) {
        self.rendered_job_ids = self.jobs.iter().map(|job| job.id.clone()).collect();
        if let Some(downloads) = self.downloads.as_ref() {
            network_chips(&downloads.network, self.snapshot.status.as_ref());
            let width = downloads.jobs_scroll.contentSize().width.max(1.);
            let view = jobs_view(
                self.mtm,
                &self.jobs,
                self.snapshot.status.as_ref(),
                width,
                Some(delegate),
            );
            downloads.jobs_scroll.setDocumentView(Some(&view));
            layout_download_content(downloads);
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
fn tint_key(snapshot: &Snapshot) -> &'static str {
    match snapshot.mode.as_str() {
        "balanced" | "proxy-on" => "proxy",
        "direct" | "fallback" | "manual-off" => "direct",
        "offline" => "offline",
        _ => "warn",
    }
}
fn tint(snapshot: &Snapshot) -> Retained<NSColor> {
    match snapshot.mode.as_str() {
        "balanced" | "proxy-on" => NSColor::colorWithSRGBRed_green_blue_alpha(0.22, 0.72, 0.94, 1.),
        "direct" | "fallback" | "manual-off" => {
            NSColor::colorWithSRGBRed_green_blue_alpha(0.18, 0.80, 0.66, 1.)
        }
        "offline" => danger_color(),
        _ => warn_color(),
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
fn link_color() -> Retained<NSColor> {
    NSColor::colorWithSRGBRed_green_blue_alpha(0.22, 0.72, 0.94, 1.)
}
fn ok_color() -> Retained<NSColor> {
    NSColor::colorWithSRGBRed_green_blue_alpha(0.18, 0.80, 0.66, 1.)
}
fn warn_color() -> Retained<NSColor> {
    NSColor::colorWithSRGBRed_green_blue_alpha(0.96, 0.72, 0.31, 1.)
}
fn danger_color() -> Retained<NSColor> {
    NSColor::colorWithSRGBRed_green_blue_alpha(0.90, 0.28, 0.30, 1.)
}
fn rounded_font(size: f64, bold: bool) -> Retained<NSFont> {
    let font = NSFont::systemFontOfSize_weight(size, unsafe {
        if bold {
            NSFontWeightSemibold
        } else {
            NSFontWeightRegular
        }
    });
    font.fontDescriptor()
        .fontDescriptorWithDesign(unsafe { NSFontDescriptorSystemDesignRounded })
        .and_then(|descriptor| NSFont::fontWithDescriptor_size(&descriptor, size))
        .unwrap_or(font)
}
fn surface(
    view: &NSView,
    frame: NSRect,
    color: Retained<NSColor>,
    radius: f64,
    wash: bool,
) -> Retained<SurfaceView> {
    let allocated = SurfaceView::alloc(view.mtm()).set_ivars(SurfaceVisual {
        color,
        radius,
        wash,
    });
    let surface: Retained<SurfaceView> =
        unsafe { msg_send![super(allocated), initWithFrame: frame] };
    view.addSubview(&surface);
    surface
}
fn material_background(view: &NSView, color: &NSColor) {
    let background = surface(
        view,
        view.bounds(),
        NSColor::windowBackgroundColor(),
        0.,
        false,
    );
    background.setAutoresizingMask(
        NSAutoresizingMaskOptions::ViewWidthSizable | NSAutoresizingMaskOptions::ViewHeightSizable,
    );
    let material =
        NSVisualEffectView::initWithFrame(NSVisualEffectView::alloc(view.mtm()), view.bounds());
    material.setMaterial(NSVisualEffectMaterial::Popover);
    material.setBlendingMode(NSVisualEffectBlendingMode::BehindWindow);
    material.setState(NSVisualEffectState::Active);
    material.setAutoresizingMask(
        NSAutoresizingMaskOptions::ViewWidthSizable | NSAutoresizingMaskOptions::ViewHeightSizable,
    );
    view.addSubview(&material);
    // Keep the incumbent's pale ultra-thin surface in light mode instead of
    // inheriting a gray backdrop from an inactive/hidden host window. The
    // adaptive overlay still lets the native material show through.
    surface(
        view,
        view.bounds(),
        NSColor::windowBackgroundColor().colorWithAlphaComponent(0.88),
        0.,
        false,
    )
    .setAutoresizingMask(
        NSAutoresizingMaskOptions::ViewWidthSizable | NSAutoresizingMaskOptions::ViewHeightSizable,
    );
    let wash = surface(
        view,
        view.bounds(),
        color.colorWithAlphaComponent(1.),
        0.,
        true,
    );
    wash.setAutoresizingMask(
        NSAutoresizingMaskOptions::ViewWidthSizable | NSAutoresizingMaskOptions::ViewHeightSizable,
    );
}
fn box_(view: &NSView, frame: NSRect) {
    // Draw directly in AppKit: NSBox's content area can hide its configured fill.
    surface(
        view,
        frame,
        NSColor::labelColor().colorWithAlphaComponent(0.045),
        11.,
        false,
    );
}
fn symbol(view: &NSView, name: &str, frame: NSRect, color: &NSColor) {
    if let Some(image) =
        NSImage::imageWithSystemSymbolName_accessibilityDescription(&NSString::from_str(name), None)
    {
        let icon: Retained<DecorativeImage> =
            unsafe { msg_send![DecorativeImage::alloc(view.mtm()), initWithFrame: frame] };
        icon.setImage(Some(&image));
        icon.setImageScaling(NSImageScaling::ScaleProportionallyUpOrDown);
        icon.setContentTintColor(Some(color));
        view.addSubview(&icon);
    }
}
fn single_label(
    view: &NSView,
    text: &str,
    frame: NSRect,
    size: f64,
    bold: bool,
    secondary: bool,
) -> Retained<NSTextField> {
    let field: Retained<DecorativeLabel> =
        unsafe { msg_send![DecorativeLabel::alloc(view.mtm()), initWithFrame: frame] };
    field.setStringValue(&NSString::from_str(text));
    field.setEditable(false);
    field.setSelectable(false);
    field.setBordered(false);
    field.setDrawsBackground(false);
    field.setFont(Some(&NSFont::systemFontOfSize_weight(size, unsafe {
        if bold {
            NSFontWeightSemibold
        } else {
            NSFontWeightRegular
        }
    })));
    field.setTextColor(Some(
        &*(if secondary {
            NSColor::secondaryLabelColor()
        } else {
            NSColor::labelColor()
        }),
    ));
    field.setMaximumNumberOfLines(1);
    field.setLineBreakMode(NSLineBreakMode::ByTruncatingTail);
    view.addSubview(&field);
    field.into_super()
}
fn text_width(view: &NSView, text: &str, size: f64, bold: bool, rounded: bool) -> f64 {
    let probe = NSTextField::labelWithString(&NSString::from_str(text), view.mtm());
    let font = if rounded {
        rounded_font(size, bold)
    } else {
        NSFont::systemFontOfSize_weight(size, unsafe {
            if bold {
                NSFontWeightSemibold
            } else {
                NSFontWeightRegular
            }
        })
    };
    probe.setFont(Some(&font));
    probe.setMaximumNumberOfLines(1);
    probe.sizeToFit();
    // Include the native field's text inset, which a character count misses.
    probe.frame().size.width.ceil() + 4.
}
fn compact_height(view: &NSView, text: &str, width: f64, size: f64, bold: bool) -> f64 {
    let bounds = rect(0., 0., width.max(1.), 10_000.);
    let probe = label(view.mtm(), text, bounds, size, bold, false);
    probe
        .cell()
        .map(|cell| cell.cellSizeForBounds(bounds).height.ceil() + 2.)
        .unwrap_or(size + 3.)
        .max(size + 3.)
}
#[allow(clippy::too_many_arguments)]
fn compact_label(
    view: &NSView,
    text: &str,
    x: f64,
    y: &mut f64,
    width: f64,
    size: f64,
    bold: bool,
    secondary: bool,
) {
    let height = compact_height(view, text, width, size, bold);
    compact_label_with_height(view, text, x, y, width, height, size, bold, secondary);
}
#[allow(clippy::too_many_arguments)]
fn compact_label_with_height(
    view: &NSView,
    text: &str,
    x: f64,
    y: &mut f64,
    width: f64,
    height: f64,
    size: f64,
    bold: bool,
    secondary: bool,
) {
    let field = label(
        view.mtm(),
        text,
        rect(x, *y, width, height + 1.),
        size,
        bold,
        secondary,
    );
    view.addSubview(&field);
    *y += height + 3.;
}
fn pill(view: &NSView, text: &str, frame: NSRect, color: &NSColor, size: f64) {
    surface(
        view,
        frame,
        color.colorWithAlphaComponent(0.18),
        frame.size.height / 2.,
        false,
    );
    let field = single_label(
        view,
        text,
        rect(
            frame.origin.x + 6.,
            frame.origin.y + 1.,
            frame.size.width - 12.,
            frame.size.height - 1.,
        ),
        size,
        true,
        false,
    );
    field.setFont(Some(&rounded_font(size, true)));
    field.setTextColor(Some(color));
}
#[allow(clippy::too_many_arguments)]
fn tinted_button(
    view: &NSView,
    title: &str,
    icon: &str,
    frame: NSRect,
    tag: isize,
    target: Option<&Delegate>,
    color: Retained<NSColor>,
    prominent: bool,
    enabled: bool,
    leading: bool,
) -> Retained<NSButton> {
    let allocated = TintedButton::alloc(view.mtm()).set_ivars(ButtonVisual {
        color: color.clone(),
        prominent,
    });
    let control: Retained<TintedButton> =
        unsafe { msg_send![super(allocated), initWithFrame: frame] };
    control.setTag(tag);
    control.setTitle(&NSString::from_str(title));
    control.setBordered(false);
    control.setButtonType(NSButtonType::MomentaryPushIn);
    control.setFont(Some(&NSFont::systemFontOfSize_weight(11., unsafe {
        NSFontWeightMedium
    })));
    control.setContentTintColor(Some(&color));
    control.setEnabled(enabled);
    control.setAccessibilityLabel(Some(&NSString::from_str(title)));
    control.setAutoresizingMask(if leading {
        NSAutoresizingMaskOptions::ViewWidthSizable
    } else {
        NSAutoresizingMaskOptions::ViewMinXMargin
    });
    unsafe {
        control.setTarget(target.map(|d| &***d));
        control.setAction(Some(sel!(action:)));
    }
    if leading {
        // Keep the complete native control as the hit target while matching the
        // incumbent's leading label and its independent trailing arrow.
        control.setTitle(ns_string!(""));
        symbol(&control, icon, rect(11., 7., 14., 14.), &color);
        let text = single_label(
            &control,
            title,
            rect(34., 5., frame.size.width - 47., 20.),
            12.,
            true,
            false,
        );
        text.setSelectable(false);
        text.setTextColor(Some(&color));
        if tag == 30 {
            symbol(
                &control,
                "arrow.up.right",
                rect(frame.size.width - 24., 8., 12., 12.),
                &color,
            );
        }
    } else {
        control.setTitle(ns_string!(""));
        let label_width = if title.is_empty() {
            0.
        } else {
            text_width(&control, title, 11., false, false)
        };
        let gap = if title.is_empty() || icon.is_empty() {
            0.
        } else {
            6.
        };
        let icon_width = if icon.is_empty() { 0. } else { 13. };
        let left = ((frame.size.width - label_width - gap - icon_width) / 2.).max(5.);
        if !icon.is_empty() {
            symbol(&control, icon, rect(left, 7., icon_width, 14.), &color);
        }
        if !title.is_empty() {
            let text = single_label(
                &control,
                title,
                rect(left + icon_width + gap, 6., label_width, 18.),
                11.,
                false,
                false,
            );
            text.setTextColor(Some(&color));
        }
    }
    view.addSubview(&control);
    control.into_super()
}
fn tile(view: &NSView, x: f64, y: f64, icon: &str, title: &str, value: &str, color: &NSColor) {
    let width = (340. - 20.) / 3.;
    box_(view, rect(x, y, width, 41.));
    symbol(view, icon, rect(x + 11., y + 13., 13., 14.), color);
    let label = single_label(
        view,
        title,
        rect(x + 34., y + 7., width - 39., 12.),
        8.5,
        true,
        true,
    );
    label.setTextColor(Some(&NSColor::tertiaryLabelColor()));
    let value = single_label(
        view,
        value,
        rect(x + 34., y + 18., width - 39., 17.),
        12.,
        true,
        false,
    );
    value.setFont(Some(&rounded_font(12., true)));
}
fn quality_bar(view: &NSView, frame: NSRect, value: f64) {
    surface(
        view,
        frame,
        NSColor::labelColor().colorWithAlphaComponent(0.16),
        2.,
        false,
    );
    surface(
        view,
        rect(
            frame.origin.x,
            frame.origin.y,
            (frame.size.width * value.clamp(0., 1.)).max(4.),
            frame.size.height,
        ),
        link_color(),
        2.,
        false,
    );
}

pub fn panel_view(
    mtm: MainThreadMarker,
    snapshot: &Snapshot,
    switching: bool,
    auto: bool,
    portal_status: &str,
    target: Option<&Delegate>,
) -> Retained<FlippedView> {
    if target.is_none() {
        set_preview_appearance(mtm);
    }
    let view = FlippedView::new(mtm, rect(0., 0., 372., 950.));
    let mode_color = tint(snapshot);
    material_background(&view, &mode_color);
    let links = snapshot
        .status
        .as_ref()
        .map(Status::active)
        .unwrap_or_default();
    let healthy = links.iter().filter(|link| link.healthy()).count();
    surface(
        &view,
        rect(16., 16., 28., 28.),
        mode_color.colorWithAlphaComponent(0.16),
        14.,
        false,
    );
    let bars = NSImageView::initWithFrame(NSImageView::alloc(mtm), rect(22., 22., 18., 16.));
    bars.setImage(Some(&signal_image(
        mtm,
        if snapshot.mode == "offline" {
            0
        } else {
            healthy
        },
        links.len(),
        &mode_color,
    )));
    view.addSubview(&bars);
    single_label(&view, "SmartLB", rect(54., 15., 72., 19.), 14., true, false);
    let mode = mode_label(&snapshot.mode);
    let pill_width = (text_width(&view, mode, 9.5, true, true) + 12.).min(205.);
    pill(
        &view,
        mode,
        rect(132., 16., pill_width, 16.),
        &mode_color,
        9.5,
    );
    let state = single_label(
        &view,
        snapshot.line(),
        rect(54., 32., 302., 16.),
        10.5,
        false,
        true,
    );
    state.setToolTip(Some(&NSString::from_str(snapshot.line())));
    let mut y = 57.;
    tile(
        &view,
        16.,
        y,
        "network",
        "RETI",
        &links.len().to_string(),
        &link_color(),
    );
    tile(
        &view,
        132.6667,
        y,
        if switching {
            "hourglass"
        } else if snapshot.proxy {
            "shield.lefthalf.filled"
        } else {
            "shield.slash"
        },
        "PROXY",
        if switching {
            "attendi"
        } else if snapshot.proxy {
            "attivo"
        } else {
            "fermo"
        },
        &*(if snapshot.proxy {
            ok_color()
        } else {
            NSColor::secondaryLabelColor()
        }),
    );
    // An actual native button covers the whole proxy tile. Decorative views
    // pass events through and all intents still enter the existing FIFO.
    let toggle = button(
        &view,
        "",
        rect(132.6667, y, 106.6667, 41.),
        1,
        target,
        !switching,
    );
    toggle.setBordered(false);
    toggle.setTransparent(true);
    toggle.setAccessibilityLabel(Some(ns_string!("Proxy")));
    unsafe {
        toggle.setAccessibilityValue(Some(&NSString::from_str(if switching {
            "Operazione in corso"
        } else if snapshot.proxy {
            "Acceso"
        } else {
            "Spento"
        })));
    }
    toggle.setToolTip(Some(&NSString::from_str(if snapshot.proxy {
        "Clicca per spegnere il proxy"
    } else {
        "Clicca per accendere il proxy"
    })));
    tile(
        &view,
        249.3333,
        y,
        if snapshot.daemon {
            "bolt.horizontal.circle"
        } else {
            "exclamationmark.triangle"
        },
        "DAEMON",
        if snapshot.daemon { "su" } else { "giù" },
        &*(if snapshot.daemon {
            ok_color()
        } else {
            danger_color()
        }),
    );
    y += 54.;
    if let Some(message) = snapshot.message.as_ref() {
        compact_label(&view, message, 16., &mut y, 340., 10., false, true);
        y += 7.;
    }
    if !snapshot.proxy
        && snapshot.retry_after > 0.
        && !matches!(snapshot.mode.as_str(), "manual-off" | "captive")
    {
        compact_label(
            &view,
            &retry_text(snapshot.retry_after),
            16.,
            &mut y,
            340.,
            11.,
            false,
            true,
        );
        tinted_button(
            &view,
            "Riprova ora",
            "arrow.clockwise",
            rect(16., y + 2., 112., 28.),
            2,
            target,
            link_color(),
            false,
            !switching,
            false,
        );
        y += 41.;
    }
    let (up, down, duration) = snapshot
        .status
        .as_ref()
        .filter(|status| status.telemetry.is_some())
        .map(|status| {
            let up = bytes(status.ifaces.iter().map(|i| i.up_bytes.unwrap_or(0)).sum());
            let down = bytes(
                status
                    .ifaces
                    .iter()
                    .map(|i| i.down_bytes.unwrap_or(0))
                    .sum(),
            );
            let duration = status
                .telemetry
                .as_ref()
                .and_then(|t| chrono::DateTime::parse_from_rfc3339(&t.started_at).ok())
                .map(|start| {
                    let seconds = (chrono::Utc::now() - start.with_timezone(&chrono::Utc))
                        .num_seconds()
                        .max(0);
                    if seconds >= 3600 {
                        format!("{}h{}m", seconds / 3600, seconds % 3600 / 60)
                    } else {
                        format!("{}m", seconds / 60)
                    }
                })
                .unwrap_or_else(|| "n/d".into());
            (up, down, duration)
        })
        .unwrap_or_else(|| ("n/d".into(), "n/d".into(), "n/d".into()));
    tile(
        &view,
        16.,
        y,
        "arrow.up.circle",
        "UPLOAD",
        &up,
        &link_color(),
    );
    tile(
        &view,
        132.6667,
        y,
        "arrow.down.circle",
        "DOWNLOAD",
        &down,
        &link_color(),
    );
    tile(
        &view,
        249.3333,
        y,
        "clock",
        "SESSIONE",
        &duration,
        &NSColor::secondaryLabelColor(),
    );
    y += 46.;
    if let Some(t) = snapshot
        .status
        .as_ref()
        .and_then(|status| status.telemetry.as_ref())
    {
        let mut line = format!("tentativi {} · falliti {}", t.attempts, t.failures);
        for (name, value) in [
            ("recuperati", t.recovered),
            ("hedge", t.hedge_wins),
            ("annullati", t.cancelled),
        ] {
            if value > 0 {
                line.push_str(&format!(" · {name} {value}"));
            }
        }
        if let Some(ms) = t.last_recovery_ms {
            line.push_str(&format!(" · ultimo recupero {ms:.0}ms"));
        }
        compact_label(&view, &line, 16., &mut y, 340., 9.5, false, true);
    }
    y += 10.;
    if !links.is_empty() {
        let heading = single_label(
            &view,
            "COLLEGAMENTI",
            rect(16., y, 340., 13.),
            9.,
            true,
            true,
        );
        heading.setTextColor(Some(&NSColor::tertiaryLabelColor()));
        y += 20.;
    }
    for link in links {
        let top = y;
        let badge = if link.health == "recovering" {
            "in recupero"
        } else if matches!(link.health.as_str(), "suspect" | "probing") {
            "in verifica"
        } else if link.quarantined {
            "Internet escluso"
        } else if link.standby {
            if link.automatic_eligible == Some(true) {
                "automatica"
            } else {
                "in riserva"
            }
        } else {
            ""
        };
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
        let detail = if details.is_empty() {
            "in misura".into()
        } else {
            details.join(" · ")
        };
        let mut rows = vec![];
        if let Some(capacity) = link.capacity() {
            rows.push(capacity);
        }
        if snapshot
            .status
            .as_ref()
            .is_some_and(|s| s.telemetry.is_some())
        {
            rows.push(format!(
                "↑ {} · ↓ {}",
                bytes(link.up_bytes.unwrap_or(0)),
                bytes(link.down_bytes.unwrap_or(0))
            ));
        }
        if let Some(evidence) = link.evidence() {
            rows.push(evidence);
        }
        if let Some(problem) = link.probe_error() {
            rows.push(problem);
        }
        let row_heights: Vec<(String, f64)> = rows
            .into_iter()
            .map(|text| {
                let h = compact_height(&view, &text, 320., 9.5, false);
                (text, h)
            })
            .collect();
        let height = 7. + 17. + row_heights.iter().map(|(_, h)| h + 3.).sum::<f64>() + 11.;
        box_(&view, rect(16., top, 340., height));
        let dot = if link.quarantined {
            danger_color()
        } else if (!link.health.is_empty() && link.health != "active") || link.loss >= 0.2 {
            if link.loss >= 0.6 {
                danger_color()
            } else {
                warn_color()
            }
        } else {
            ok_color()
        };
        surface(&view, rect(26., top + 13., 5., 5.), dot, 2.5, false);
        let detail_width = text_width(&view, &detail, 10., false, true).min(180.);
        let detail_x = 346. - detail_width;
        let badge_width = if badge.is_empty() {
            0.
        } else {
            text_width(&view, badge, 9., true, true) + 12.
        };
        let title_width = (detail_x - 37. - badge_width - 7.).max(28.);
        let natural_title_width = text_width(&view, link.port(), 11.5, true, false);
        let title_width = title_width.min(natural_title_width);
        single_label(
            &view,
            link.port(),
            rect(37., top + 6., title_width, 17.),
            11.5,
            true,
            false,
        );
        if !badge.is_empty() {
            pill(
                &view,
                badge,
                rect(37. + title_width + 5., top + 7., badge_width, 15.),
                &warn_color(),
                9.,
            );
        }
        let detail_field = single_label(
            &view,
            &detail,
            rect(detail_x, top + 8., detail_width, 15.),
            10.,
            false,
            true,
        );
        detail_field.setFont(Some(&rounded_font(10., false)));
        detail_field.setAlignment(NSTextAlignment::Right);
        detail_field.setToolTip(Some(&NSString::from_str(&detail)));
        let mut row_y = top + 24.;
        for (text, h) in row_heights {
            compact_label_with_height(&view, &text, 26., &mut row_y, 320., h, 9.5, false, true);
        }
        quality_bar(
            &view,
            rect(26., top + height - 10., 320., 4.),
            link.quality(),
        );
        y = top + height + 7.;
    }
    y += 6.;
    tinted_button(
        &view,
        "Riprova reti",
        "arrow.clockwise",
        rect(16., y, 340., 28.),
        32,
        target,
        link_color(),
        snapshot.daemon,
        true,
        true,
    );
    y += 34.;
    tinted_button(
        &view,
        "Login Wi-Fi",
        "wifi",
        rect(16., y, 340., 28.),
        30,
        target,
        link_color(),
        true,
        true,
        true,
    );
    y += 34.;
    single_label(
        &view,
        "Login automatico",
        rect(16., y + 2., 111., 17.),
        11.,
        true,
        false,
    );
    let toggle = NSSwitch::initWithFrame(NSSwitch::alloc(mtm), rect(132., y - 1., 38., 24.));
    toggle.setControlSize(NSControlSize::Small);
    toggle.setTag(31);
    toggle.setState(if auto {
        NSControlStateValueOn
    } else {
        NSControlStateValueOff
    });
    toggle.setAccessibilityLabel(Some(ns_string!("Login automatico")));
    unsafe {
        toggle.setTarget(target.map(|d| &***d));
        toggle.setAction(Some(sel!(action:)));
    }
    view.addSubview(&toggle);
    y += 26.;
    compact_label(&view, portal_status, 16., &mut y, 340., 10., false, true);
    y += 10.;
    tinted_button(
        &view,
        "Dashboard",
        "chart.line.uptrend.xyaxis",
        rect(16., y, 95., 28.),
        40,
        target,
        link_color(),
        true,
        true,
        false,
    );
    tinted_button(
        &view,
        "Download",
        "arrow.down.circle",
        rect(117., y, 92., 28.),
        10,
        target,
        link_color(),
        false,
        true,
        false,
    );
    tinted_button(
        &view,
        "Panic",
        "exclamationmark.octagon.fill",
        rect(215., y, 77., 28.),
        20,
        target,
        danger_color(),
        false,
        true,
        false,
    );
    let quit = tinted_button(
        &view,
        "",
        "power",
        rect(320., y, 36., 28.),
        50,
        target,
        NSColor::secondaryLabelColor(),
        false,
        true,
        false,
    );
    quit.setAccessibilityLabel(Some(ns_string!("Esci e torna a internet diretto")));
    quit.setToolTip(Some(ns_string!("Esci e torna a internet diretto")));
    view.setFrameSize(NSSize::new(372., y + 44.));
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
    let mut y = 0.;
    if jobs.is_empty() {
        y += 8.;
        compact_label(
            &view,
            "Nessun download in questa sessione",
            0.,
            &mut y,
            width,
            13.,
            true,
            false,
        );
        compact_label(
            &view,
            "Incolla il link diretto al file e scegli la destinazione.",
            0.,
            &mut y,
            width,
            11.,
            false,
            true,
        );
        y += 8.;
    }
    for (index, job) in jobs.iter().enumerate() {
        let mut rows = vec![];
        for (name, path) in &job.per_interface {
            let name = status
                .and_then(|s| s.ifaces.iter().find(|i| &i.name == name))
                .map(|i| i.port())
                .unwrap_or(name);
            rows.push((
                format!(
                    "{}: {} · {:.1} Mbps",
                    name,
                    bytes(path.completed_bytes),
                    path.speed_mbps
                ),
                10.,
                true,
            ));
        }
        if let Some(mode) = job.mode_label() {
            rows.push((mode.into(), 10., true));
        }
        if job.retry_bytes > 0 {
            rows.push((
                format!("Dati ritrasferiti: {}", bytes(job.retry_bytes)),
                10.,
                true,
            ));
        }
        if let Some(error) = job.error.as_ref() {
            rows.push((error.clone(), 11., false));
        }
        if let Some(hash) = job.sha256.as_ref() {
            rows.push((format!("SHA-256: {hash}"), 9., true));
        }
        let height = 14.
            + 36.
            + 8.
            + 8.
            + 8.
            + 15.
            + 8.
            + rows
                .iter()
                .map(|(text, size, _)| compact_height(&view, text, width - 28., *size, false) + 8.)
                .sum::<f64>()
            + 6.;
        box_(&view, rect(0., y, width, height));
        single_label(
            &view,
            &job.title(),
            rect(14., y + 12., width - 180., 19.),
            13.,
            true,
            false,
        );
        single_label(
            &view,
            &format!("{} · {}", job.url_host, job.state_label()),
            rect(14., y + 34., width - 28., 14.),
            10.,
            false,
            true,
        );
        if !job.finished() || job.state == "completed" {
            let control = button(
                &view,
                if job.state == "completed" {
                    "Mostra nel Finder"
                } else {
                    "Annulla"
                },
                rect(width - 158., y + 15., 144., 26.),
                10000 + index as isize,
                target,
                !matches!(job.state.as_str(), "publishing" | "cancelling"),
            );
            control.setControlSize(NSControlSize::Small);
        }
        let progress = NSProgressIndicator::initWithFrame(
            NSProgressIndicator::alloc(mtm),
            rect(14., y + 57., width - 28., 8.),
        );
        progress.setIndeterminate(false);
        progress.setMinValue(0.);
        progress.setMaxValue(1.);
        progress.setDoubleValue(job.progress());
        view.addSubview(&progress);
        let completed = if job.total_bytes > 0 {
            format!(
                "{} / {}",
                bytes(job.completed_bytes),
                bytes(job.total_bytes)
            )
        } else {
            bytes(job.completed_bytes)
        };
        let completed = single_label(
            &view,
            &completed,
            rect(14., y + 76., width - 150., 16.),
            11.,
            false,
            false,
        );
        completed.setFont(Some(&rounded_font(11., false)));
        let speed = single_label(
            &view,
            &format!("{:.1} Mbps", job.speed_mbps),
            rect(width - 130., y + 76., 116., 16.),
            11.,
            false,
            false,
        );
        speed.setFont(Some(&rounded_font(11., false)));
        speed.setAlignment(NSTextAlignment::Right);
        let mut row_y = y + 100.;
        for (text, size, secondary) in rows {
            let field = label(
                mtm,
                &text,
                rect(
                    14.,
                    row_y,
                    width - 28.,
                    compact_height(&view, &text, width - 28., size, false) + 1.,
                ),
                size,
                false,
                secondary,
            );
            if !secondary {
                field.setTextColor(Some(&warn_color()));
            }
            if text.starts_with("SHA-256:") {
                field.setFont(Some(&NSFont::monospacedSystemFontOfSize_weight(
                    size,
                    unsafe { NSFontWeightRegular },
                )));
            }
            view.addSubview(&field);
            row_y += compact_height(&view, &text, width - 28., size, false) + 8.;
        }
        y += height + 20.;
    }
    view.setFrameSize(NSSize::new(width, y.max(60.)));
    view
}

fn set_preview_appearance(mtm: MainThreadMarker) {
    let dark = std::env::var("SMARTLB_RENDER_APPEARANCE").is_ok_and(|value| value == "dark");
    let name = unsafe {
        if dark {
            NSAppearanceNameDarkAqua
        } else {
            NSAppearanceNameAqua
        }
    };
    if let Some(appearance) = NSAppearance::appearanceNamed(name) {
        NSApplication::sharedApplication(mtm).setAppearance(Some(&appearance));
    }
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
    set_preview_appearance(mtm);
    let dark = std::env::var("SMARTLB_RENDER_APPEARANCE").is_ok_and(|value| value == "dark");
    let appearance = NSAppearance::appearanceNamed(unsafe {
        if dark {
            NSAppearanceNameDarkAqua
        } else {
            NSAppearanceNameAqua
        }
    })
    .ok_or("Aqua appearance unavailable")?;
    window.setAppearance(Some(&appearance));
    view.setAppearance(Some(&appearance));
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
        eprintln!(
            "SmartLB è già in esecuzione (o lock non disponibile): esco senza toccare il proxy."
        );
        return 0;
    };
    autoreleasepool(|_| {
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
    });
    0
}

fn network_chips(view: &FlippedView, status: Option<&Status>) {
    for child in view.subviews().to_vec() {
        child.removeFromSuperview();
    }
    let mut x = 0.;
    if let Some(status) = status {
        for link in status.active() {
            let width = (text_width(view, link.port(), 11., true, false) + 40.)
                .min(view.bounds().size.width);
            if x + width > view.bounds().size.width {
                break;
            }
            let healthy = link.health == "active" && !link.quarantined;
            let color = if healthy { ok_color() } else { warn_color() };
            surface(
                view,
                rect(x, 0., width, 26.),
                color.colorWithAlphaComponent(0.15),
                13.,
                false,
            );
            symbol(
                view,
                if link.quarantined {
                    "exclamationmark.circle"
                } else {
                    "network"
                },
                rect(x + 10., 6., 13., 14.),
                &NSColor::labelColor(),
            );
            single_label(
                view,
                link.port(),
                rect(x + 31., 5., width - 36., 17.),
                11.,
                true,
                false,
            );
            x += width + 8.;
        }
    }
}
fn layout_download_content(downloads: &DownloadWindow) {
    let job_height = downloads
        .jobs_scroll
        .documentView()
        .map(|view| view.frame().size.height)
        .unwrap_or(70.);
    let mut frame = downloads.jobs_scroll.frame();
    frame.origin.y = downloads.jobs_top;
    frame.size.height = job_height;
    downloads.jobs_scroll.setFrame(frame);
    let mut footer = downloads.footer.frame();
    footer.origin.y = downloads.jobs_top + job_height + 20.;
    downloads.footer.setFrame(footer);
    downloads.content.setFrameSize(NSSize::new(
        downloads.content.frame().size.width,
        footer.origin.y + 37.,
    ));
}
fn toggle_download_hash(downloads: &mut DownloadWindow) {
    downloads.hash_expanded = !downloads.hash_expanded;
    downloads.hash.setHidden(!downloads.hash_expanded);
    let delta = if downloads.hash_expanded { 36. } else { -36. };
    for view in [
        &*downloads.start_button as &NSView,
        &*downloads.explanation,
        &*downloads.message,
        &*downloads.divider,
    ] {
        let mut frame = view.frame();
        frame.origin.y += delta;
        view.setFrame(frame);
    }
    if let Some(image) = NSImage::imageWithSystemSymbolName_accessibilityDescription(
        &NSString::from_str(if downloads.hash_expanded {
            "chevron.down"
        } else {
            "chevron.right"
        }),
        None,
    ) {
        downloads.disclosure.setImage(Some(&image));
    }
    unsafe {
        downloads
            .disclosure
            .setAccessibilityValue(Some(&NSString::from_str(if downloads.hash_expanded {
                "Espanso"
            } else {
                "Compresso"
            })));
    }
    downloads.jobs_top += delta;
    layout_download_content(downloads);
}
fn build_download_window(mtm: MainThreadMarker, target: Option<&Delegate>) -> DownloadWindow {
    let window = unsafe {
        NSWindow::initWithContentRect_styleMask_backing_defer(
            NSWindow::alloc(mtm),
            rect(0., 0., 660., 650.),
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
        window.setContentMinSize(NSSize::new(540., 480.));
    }
    let outer = NSScrollView::initWithFrame(NSScrollView::alloc(mtm), rect(0., 0., 660., 650.));
    outer.setHasVerticalScroller(true);
    outer.setDrawsBackground(true);
    outer.setBackgroundColor(&NSColor::windowBackgroundColor());
    outer.setAutoresizingMask(
        NSAutoresizingMaskOptions::ViewWidthSizable | NSAutoresizingMaskOptions::ViewHeightSizable,
    );
    let root = FlippedView::new(mtm, rect(0., 0., 660., 650.));
    root.setAutoresizingMask(NSAutoresizingMaskOptions::ViewWidthSizable);
    surface(
        &root,
        root.bounds(),
        NSColor::windowBackgroundColor(),
        0.,
        false,
    )
    .setAutoresizingMask(
        NSAutoresizingMaskOptions::ViewWidthSizable | NSAutoresizingMaskOptions::ViewHeightSizable,
    );
    let mut y = 24.;
    compact_label(
        &root,
        "Download parallelo di un file",
        24.,
        &mut y,
        612.,
        24.,
        true,
        false,
    );
    y += 3.;
    compact_label(
        &root,
        "Strumento facoltativo per un file tramite HTTP Range. Con il proxy attivo, SmartLB distribuisce già le nuove connessioni TCP delle app che lo usano.",
        24.,
        &mut y,
        612.,
        12.,
        false,
        true,
    );
    y += 17.;
    let network = FlippedView::new(mtm, rect(24., y, 612., 26.));
    network.setAutoresizingMask(NSAutoresizingMaskOptions::ViewWidthSizable);
    root.addSubview(&network);
    y += 46.;
    let url = text_input(
        mtm,
        &root,
        rect(24., y, 612., 26.),
        "Collegamento HTTPS al file",
    );
    url.setAccessibilityLabel(Some(ns_string!("Collegamento al file")));
    y += 36.;
    let output = label(mtm, "", rect(24., y + 4., 414., 26.), 11., false, true);
    output.setPlaceholderString(Some(ns_string!("Destinazione da scegliere")));
    output.setMaximumNumberOfLines(2);
    output.setLineBreakMode(NSLineBreakMode::ByTruncatingMiddle);
    output.setAccessibilityLabel(Some(ns_string!("Destinazione del file")));
    root.addSubview(&output);
    button(
        &root,
        "Scegli destinazione…",
        rect(448., y, 188., 28.),
        100,
        target,
        true,
    );
    y += 38.;
    let disclosure = button(
        &root,
        "SHA-256 atteso, facoltativo",
        rect(24., y, 248., 22.),
        102,
        target,
        true,
    );
    disclosure.setBordered(false);
    disclosure.setAlignment(NSTextAlignment::Left);
    disclosure.setFont(Some(&NSFont::systemFontOfSize(11.)));
    disclosure.setAutoresizingMask(NSAutoresizingMaskOptions::ViewMaxXMargin);
    unsafe {
        disclosure.setAccessibilityValue(Some(ns_string!("Compresso")));
    }
    if let Some(image) = NSImage::imageWithSystemSymbolName_accessibilityDescription(
        ns_string!("chevron.right"),
        None,
    ) {
        disclosure.setImage(Some(&image));
        disclosure.setImagePosition(NSCellImagePosition::ImageLeft);
        disclosure.setImageScaling(NSImageScaling::ScaleProportionallyDown);
    }
    let hash = text_input(
        mtm,
        &root,
        rect(24., y + 27., 612., 26.),
        "64 caratteri esadecimali",
    );
    hash.setAccessibilityLabel(Some(ns_string!("SHA-256 atteso, facoltativo")));
    hash.setHidden(true);
    y += 38.;
    let explanation_text = "Con server HTTP Range compatibili, distribuisce i blocchi sulle reti verificate e rispetta il limite dati dell’iPhone. Il file è disponibile dopo la verifica.";
    let explanation = label(
        mtm,
        explanation_text,
        rect(24., y, 492., 44.),
        10.,
        false,
        true,
    );
    root.addSubview(&explanation);
    let start_button = button(&root, "Scarica", rect(542., y, 94., 28.), 101, target, true);
    start_button.setBezelColor(Some(&link_color()));
    y += 49.;
    let message = label(mtm, "", rect(24., y, 612., 30.), 11., false, true);
    message.setTextColor(Some(&warn_color()));
    root.addSubview(&message);
    // Reserve a single compact status line so asynchronous validation errors
    // remain readable without moving the user's form controls.
    y += 32.;
    let divider = surface(
        &root,
        rect(24., y, 612., 1.),
        NSColor::separatorColor(),
        0.,
        false,
    );
    divider.setAutoresizingMask(NSAutoresizingMaskOptions::ViewWidthSizable);
    y += 20.;
    let jobs_top = y;
    let scroll = NSScrollView::initWithFrame(NSScrollView::alloc(mtm), rect(24., y, 612., 70.));
    scroll.setHasVerticalScroller(false);
    scroll.setDrawsBackground(false);
    scroll.setAutoresizingMask(NSAutoresizingMaskOptions::ViewWidthSizable);
    root.addSubview(&scroll);
    let footer = label(
        mtm,
        "Puoi chiudere questa finestra: i download avviati proseguono.",
        rect(24., y + 90., 612., 17.),
        10.,
        false,
        true,
    );
    root.addSubview(&footer);
    outer.setDocumentView(Some(&root));
    window.setContentView(Some(&outer));
    window.center();
    let downloads = DownloadWindow {
        window,
        url,
        output,
        hash,
        message,
        network,
        start_button,
        jobs_scroll: scroll,
        content: root,
        footer,
        disclosure,
        explanation,
        divider,
        hash_expanded: false,
        jobs_top,
        starting: false,
    };
    layout_download_content(&downloads);
    downloads
}
pub fn render_downloads_preview(
    mtm: MainThreadMarker,
    jobs: &[DownloadJob],
    status: Option<&Status>,
    path: &Path,
) -> Result<(), String> {
    set_preview_appearance(mtm);
    let mut downloads = build_download_window(mtm, None);
    if std::env::var_os("SMARTLB_RENDER_COMPACT").is_some() {
        downloads.window.setContentSize(NSSize::new(540., 480.));
        downloads.window.layoutIfNeeded();
    }
    downloads
        .url
        .setStringValue(ns_string!("https://example.test/archivio.zip"));
    downloads
        .output
        .setStringValue(ns_string!("/Users/example/Downloads/archivio.zip"));
    network_chips(&downloads.network, status);
    if std::env::var_os("SMARTLB_RENDER_EXPANDED").is_some() {
        downloads
            .hash
            .setStringValue(&NSString::from_str(&"a".repeat(64)));
        toggle_download_hash(&mut downloads);
    }
    let width = downloads.jobs_scroll.contentSize().width.max(1.);
    let jobs = jobs_view(mtm, jobs, status, width, None);
    downloads.jobs_scroll.setDocumentView(Some(&jobs));
    layout_download_content(&downloads);
    let root = downloads.window.contentView().unwrap();
    render_view(&root, path)?;
    downloads.window.close();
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
    let panel = panel_view(
        mtm,
        &Snapshot::default(),
        false,
        true,
        "Portale in attesa",
        Some(&delegate),
    );
    // hitTest: accepts superview coordinates. Give the flipped panel a real
    // (unflipped) parent and convert local fixture points through AppKit, as
    // a native mouse event would, rather than relying on nil-window geometry.
    let parent = NSView::initWithFrame(NSView::alloc(mtm), panel.frame());
    parent.addSubview(&panel);
    for point in [
        NSPoint::new(136., 61.),
        NSPoint::new(185., 78.),
        NSPoint::new(235., 94.),
    ] {
        let hit = panel
            .hitTest(panel.convertPoint_toView(point, Some(&parent)))
            .ok_or("proxy tile has a dead hit target")?;
        if hit
            .downcast_ref::<NSButton>()
            .is_none_or(|button| button.tag() != 1)
        {
            return Err("proxy tile's decorative content intercepted its action".into());
        }
    }
    let mut downloads = build_download_window(mtm, Some(&delegate));
    downloads
        .url
        .setStringValue(ns_string!("https://example.invalid/fixture.zip"));
    downloads
        .output
        .setStringValue(ns_string!("/tmp/smartlb-disclosure-fixture.zip"));
    downloads
        .hash
        .setStringValue(&NSString::from_str(&"a".repeat(64)));
    let collapsed_top = downloads.jobs_top;
    let collapsed_divider = downloads.divider.frame();
    if !downloads.hash.isHidden() {
        return Err("optional hash starts expanded".into());
    }
    toggle_download_hash(&mut downloads);
    if downloads.hash.isHidden()
        || downloads.jobs_top != collapsed_top + 36.
        || downloads.divider.frame().origin.y != collapsed_divider.origin.y + 36.
    {
        return Err("hash disclosure did not reflow the whole form".into());
    }
    if !unsafe {
        app.sendAction_to_from(sel!(action:), Some(&delegate), Some(&downloads.disclosure))
    } || drain_pending_actions() != [102]
    {
        return Err("hash disclosure lost its queued native action".into());
    }
    toggle_download_hash(&mut downloads);
    if !downloads.hash.isHidden()
        || downloads.jobs_top != collapsed_top
        || downloads.divider.frame() != collapsed_divider
        || downloads.url.stringValue().to_string() != "https://example.invalid/fixture.zip"
        || downloads.output.stringValue().to_string() != "/tmp/smartlb-disclosure-fixture.zip"
        || downloads.hash.stringValue().to_string() != "a".repeat(64)
    {
        return Err("hash disclosure changed form values or failed to restore layout".into());
    }
    downloads.window.close();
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
        "native UI action self-test: PASS (AppKit dispatch under nested UI borrow; FIFO intents; full proxy tile; hash disclosure and form preservation; single-instance lock lifecycle; headless)"
    );
    Ok(())
}
