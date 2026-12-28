//! Native AppKit interface for SmartLB. Zero Swift, zero webviews for chrome, zero idle polling.
use super::{
    contracts::*,
    l10n::tr,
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

const PANEL_WIDTH: f64 = 392.;
const PANEL_PAD: f64 = 16.;
const CONTENT_WIDTH: f64 = PANEL_WIDTH - PANEL_PAD * 2.; // 360.0
const HEADER_HEIGHT: f64 = 58.;
const TABS_HEIGHT: f64 = 30.;
const FOOTER_HEIGHT: f64 = 48.;

const ACTION_PROXY_TOGGLE: isize = 1;
const ACTION_PROXY_RETRY: isize = 2;
const ACTION_OPEN_DOWNLOADS: isize = 10;
const ACTION_PANIC: isize = 20;
const ACTION_WIFI_LOGIN: isize = 30;
const ACTION_PORTAL_AUTO: isize = 31;
const ACTION_RECHECK: isize = 32;
const ACTION_OPEN_DASHBOARD: isize = 40;
const ACTION_QUIT: isize = 50;
const ACTION_UPDATE_INSTALL: isize = 60;
const ACTION_UPDATE_NOTES: isize = 61;
const ACTION_UPDATE_DISMISS: isize = 62;
const ACTION_UPDATE_AUTO_DAILY: isize = 63;
const ACTION_UPDATE_CHECK_NOW: isize = 64;
const ACTION_OPEN_KOFI: isize = 65;
const ACTION_WAKE_CHECK: isize = 66;
const ACTION_DAILY_UPDATE_TICK: isize = 67;
const ACTION_TAB_OVERVIEW: isize = 70;
const ACTION_TAB_LINKS: isize = 71;
const ACTION_TAB_SETTINGS: isize = 72;
const ACTION_TAB_RULES: isize = 73;
const ACTION_PREF_AUTO: isize = 75;
const ACTION_PREF_ON: isize = 76;
const ACTION_PREF_OFF: isize = 77;
const ACTION_LANG_AUTO: isize = 80;
const ACTION_LANG_EN: isize = 81;
const ACTION_LANG_IT: isize = 82;
const ACTION_CS_AUTO: isize = 90;
const ACTION_CS_ON: isize = 91;
const ACTION_CS_OFF: isize = 92;
const ACTION_SPEEDTEST_TOGGLE: isize = 93;
const ACTION_SPEEDTEST_COPY: isize = 94;
const ACTION_DL_CHOOSE: isize = 100;
const ACTION_DL_START: isize = 101;
const ACTION_DL_HASH_TOGGLE: isize = 102;
const ACTION_PRESET_HOME: isize = 110;
const ACTION_PRESET_OFFICE: isize = 111;
const ACTION_PRESET_TRAVEL: isize = 112;
const ACTION_PRESET_ROAMING: isize = 113;
const ACTION_CAP_OFF: isize = 120;
const ACTION_CAP_1GB: isize = 121;
const ACTION_CAP_3GB: isize = 122;
const ACTION_CAP_5GB: isize = 123;
const ACTION_CAP_10GB: isize = 124;
const ACTION_COPY_SHELL_ENV: isize = 130;
const ACTION_COPY_PAC: isize = 131;
const ACTION_PAIR_EXTENSION: isize = 132;

thread_local! {
    static UI: RefCell<Option<Ui>> = const { RefCell::new(None) };
    // AppKit can call an action synchronously during native menu tracking while
    // toggle_panel still borrows UI. Queue the intent independently and apply
    // it on the next UI tick after the menu releases that borrow.
    static PENDING_ACTIONS: RefCell<std::collections::VecDeque<isize>> = const { RefCell::new(std::collections::VecDeque::new()) };
    static TERMINATION_REQUESTED: Cell<bool> = const { Cell::new(false) };
    static SHUTDOWN_READY: Cell<bool> = const { Cell::new(false) };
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
    impl FlippedView {
        #[unsafe(method(isFlipped))] fn is_flipped(&self) -> bool { true }
        #[unsafe(method(isOpaque))] fn opaque(&self) -> bool { false }
    }
);

define_class!(
    #[unsafe(super=NSTextField)] #[thread_kind=MainThreadOnly] struct DecorativeLabel;
    impl DecorativeLabel {
        #[unsafe(method(hitTest:))] fn hit_test(&self, _: NSPoint) -> *mut NSView { std::ptr::null_mut() }
    }
);

define_class!(
    #[unsafe(super=NSImageView)] #[thread_kind=MainThreadOnly] struct DecorativeImage;
    impl DecorativeImage {
        #[unsafe(method(hitTest:))] fn hit_test(&self, _: NSPoint) -> *mut NSView { std::ptr::null_mut() }
    }
);

impl FlippedView {
    pub fn new(mtm: MainThreadMarker, frame: NSRect) -> Retained<Self> {
        unsafe { msg_send![Self::alloc(mtm), initWithFrame: frame] }
    }
}

struct SurfaceVisual {
    color: Retained<NSColor>,
    end_color: Option<Retained<NSColor>>,
    stroke: Option<Retained<NSColor>>,
    stroke_width: f64,
    radius: f64,
    wash: bool,
}

define_class!(
    #[unsafe(super=NSView)] #[thread_kind=MainThreadOnly]
    #[ivars=SurfaceVisual] struct SurfaceView;
    impl SurfaceView {
        #[unsafe(method(isFlipped))] fn flipped(&self) -> bool { true }
        #[unsafe(method(isOpaque))] fn opaque(&self) -> bool { false }
        #[unsafe(method(hitTest:))] fn hit_test(&self, _: NSPoint) -> *mut NSView { std::ptr::null_mut() }
        #[unsafe(method(drawRect:))] fn draw(&self, _: NSRect) {
            let visual = self.ivars();
            let bounds = self.bounds();
            let path = NSBezierPath::bezierPathWithRoundedRect_xRadius_yRadius(bounds, visual.radius, visual.radius);
            if visual.wash {
                let end = visual.end_color.clone().unwrap_or_else(|| visual.color.colorWithAlphaComponent(0.0));
                if let Some(gradient) = NSGradient::initWithStartingColor_endingColor(
                    NSGradient::alloc(),
                    &visual.color,
                    &end,
                ) {
                    gradient.drawInBezierPath_angle(&path, 135.);
                }
            } else {
                visual.color.setFill();
                path.fill();
            }
            if let Some(stroke) = visual.stroke.as_ref()
                && visual.stroke_width > 0.
                && bounds.size.width > 2.
                && bounds.size.height > 2.
            {
                let inset = visual.stroke_width * 0.5;
                let border_rect = NSRect::new(
                    NSPoint::new(bounds.origin.x + inset, bounds.origin.y + inset),
                    NSSize::new(bounds.size.width - visual.stroke_width, bounds.size.height - visual.stroke_width),
                );
                let border_path = NSBezierPath::bezierPathWithRoundedRect_xRadius_yRadius(
                    border_rect,
                    (visual.radius - inset).max(0.),
                    (visual.radius - inset).max(0.),
                );
                border_path.setLineWidth(visual.stroke_width);
                stroke.setStroke();
                border_path.stroke();
            }
        }
    }
);

struct ButtonVisual {
    fill: Retained<NSColor>,
    stroke: Option<Retained<NSColor>>,
    radius: f64,
    prominent: bool,
    neutral_fill: bool,
}

define_class!(
    #[unsafe(super=NSButton)] #[thread_kind=MainThreadOnly]
    #[ivars=ButtonVisual] struct TintedButton;
    impl TintedButton {
        #[unsafe(method(drawRect:))] fn draw(&self, dirty: NSRect) {
            let v = self.ivars();
            let bounds = self.bounds();
            let radius = v.radius;
            let fill = if v.neutral_fill {
                let mult = if !self.isEnabled() { 0.45 } else if self.isHighlighted() { 1.6 } else { 1.0 };
                v.fill.colorWithAlphaComponent((v.fill.alphaComponent() * mult).min(0.45))
            } else {
                let alpha = if self.isHighlighted() { 0.30 } else if v.prominent { 0.20 } else { 0.13 };
                v.fill.colorWithAlphaComponent(if self.isEnabled() { alpha } else { alpha * 0.45 })
            };
            fill.setFill();
            NSBezierPath::bezierPathWithRoundedRect_xRadius_yRadius(bounds, radius, radius).fill();
            if let Some(stroke) = v.stroke.as_ref()
                && bounds.size.width > 2.
                && bounds.size.height > 2.
            {
                let inset = 0.375;
                let border = NSBezierPath::bezierPathWithRoundedRect_xRadius_yRadius(
                    rect(inset, inset, bounds.size.width - 0.75, bounds.size.height - 0.75),
                    (radius - inset).max(0.),
                    (radius - inset).max(0.),
                );
                border.setLineWidth(0.75);
                stroke.setStroke();
                border.stroke();
            }
            unsafe {
                let _: () = msg_send![super(self), drawRect: dirty];
            }
        }
    }
);

define_class!(
    #[unsafe(super=NSObject)] #[thread_kind=MainThreadOnly] pub struct Delegate;
    unsafe impl NSObjectProtocol for Delegate {}
    unsafe impl NSApplicationDelegate for Delegate {
        #[unsafe(method(applicationDidFinishLaunching:))] fn launched(&self, _: &NSNotification) { with_ui(|ui| ui.launch(self)); }
        #[unsafe(method(applicationShouldTerminate:))] fn should_terminate(&self, _app: &NSApplication) -> NSApplicationTerminateReply {
            if SHUTDOWN_READY.with(Cell::get) { NSApplicationTerminateReply::TerminateNow }
            else { TERMINATION_REQUESTED.with(|q| q.set(true)); NSApplicationTerminateReply::TerminateLater }
        }
        #[unsafe(method(applicationWillTerminate:))] fn terminated(&self, _: &NSNotification) {
            unsafe {
                NSWorkspace::sharedWorkspace()
                    .notificationCenter()
                    .removeObserver(self);
            }
            with_ui(|ui| ui.cleanup());
        }
        #[unsafe(method(applicationDidResignActive:))] fn resigned(&self, _: &NSNotification) { with_ui(|ui| unsafe { ui.popover.performClose(None) }); }
    }
    impl Delegate {
        #[unsafe(method(action:))] fn action(&self, sender: Option<&AnyObject>) {
            let Some(sender) = sender else { return; };
            let responds: Bool = unsafe { msg_send![sender, respondsToSelector: sel!(tag)] };
            if !responds.as_bool() {
                return;
            }
            let tag: isize = unsafe { msg_send![sender, tag] };
            PENDING_ACTIONS.with(|q| q.borrow_mut().push_back(tag));
        }
        #[unsafe(method(togglePanel:))] fn panel(&self, _sender: &AnyObject) {
            with_ui(|ui| ui.toggle_panel(self));
        }
        #[unsafe(method(workspaceDidWake:))] fn woke(&self, _: &NSNotification) {
            PENDING_ACTIONS.with(|q| q.borrow_mut().push_back(ACTION_WAKE_CHECK));
        }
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
                ns_string!("SmartLB: proxy guard and main-thread heartbeat"),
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
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let value = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        .to_string();
    let seq = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let temp = paths
        .state
        .join(format!(".app-heartbeat.{}.{seq}.tmp", std::process::id()));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&temp)?;
    let write_res = file.write_all(value.as_bytes());
    drop(file);
    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&temp);
        return Err(err);
    }
    if let Err(err) = std::fs::rename(&temp, paths.state.join("app-heartbeat")) {
        let _ = std::fs::remove_file(&temp);
        return Err(err);
    }
    Ok(())
}

struct Theme {
    dark: bool,
    brand: Retained<NSColor>,
    ok: Retained<NSColor>,
    warn: Retained<NSColor>,
    danger: Retained<NSColor>,
    violet: Retained<NSColor>,
    card_fill: Retained<NSColor>,
    card_stroke: Retained<NSColor>,
    control_fill: Retained<NSColor>,
    control_stroke: Retained<NSColor>,
    track_fill: Retained<NSColor>,
    hairline: Retained<NSColor>,
}

impl Theme {
    fn for_mtm(mtm: MainThreadMarker) -> Self {
        let dark = match std::env::var("SMARTLB_RENDER_APPEARANCE").ok().as_deref() {
            Some("dark") => true,
            Some("light") => false,
            _ => NSApplication::sharedApplication(mtm)
                .effectiveAppearance()
                .name()
                .to_string()
                .contains("Dark"),
        };
        if dark {
            Self {
                dark: true,
                brand: NSColor::colorWithSRGBRed_green_blue_alpha(0.24, 0.70, 0.98, 1.),
                ok: NSColor::colorWithSRGBRed_green_blue_alpha(0.20, 0.80, 0.56, 1.),
                warn: NSColor::colorWithSRGBRed_green_blue_alpha(0.95, 0.67, 0.22, 1.),
                danger: NSColor::colorWithSRGBRed_green_blue_alpha(0.94, 0.30, 0.33, 1.),
                violet: NSColor::colorWithSRGBRed_green_blue_alpha(0.60, 0.48, 0.96, 1.),
                card_fill: NSColor::colorWithSRGBRed_green_blue_alpha(1., 1., 1., 0.058),
                card_stroke: NSColor::colorWithSRGBRed_green_blue_alpha(1., 1., 1., 0.105),
                control_fill: NSColor::colorWithSRGBRed_green_blue_alpha(1., 1., 1., 0.095),
                control_stroke: NSColor::colorWithSRGBRed_green_blue_alpha(1., 1., 1., 0.155),
                track_fill: NSColor::colorWithSRGBRed_green_blue_alpha(1., 1., 1., 0.055),
                hairline: NSColor::colorWithSRGBRed_green_blue_alpha(1., 1., 1., 0.09),
            }
        } else {
            Self {
                dark: false,
                brand: NSColor::colorWithSRGBRed_green_blue_alpha(0.05, 0.43, 0.85, 1.),
                ok: NSColor::colorWithSRGBRed_green_blue_alpha(0.06, 0.54, 0.35, 1.),
                warn: NSColor::colorWithSRGBRed_green_blue_alpha(0.75, 0.45, 0.02, 1.),
                danger: NSColor::colorWithSRGBRed_green_blue_alpha(0.78, 0.15, 0.19, 1.),
                violet: NSColor::colorWithSRGBRed_green_blue_alpha(0.42, 0.28, 0.80, 1.),
                card_fill: NSColor::colorWithSRGBRed_green_blue_alpha(1., 1., 1., 0.84),
                card_stroke: NSColor::colorWithSRGBRed_green_blue_alpha(0., 0., 0., 0.10),
                control_fill: NSColor::colorWithSRGBRed_green_blue_alpha(0., 0., 0., 0.06),
                control_stroke: NSColor::colorWithSRGBRed_green_blue_alpha(0., 0., 0., 0.12),
                track_fill: NSColor::colorWithSRGBRed_green_blue_alpha(0., 0., 0., 0.055),
                hairline: NSColor::colorWithSRGBRed_green_blue_alpha(0., 0., 0., 0.09),
            }
        }
    }

    fn mode_color(&self, snapshot: &Snapshot) -> Retained<NSColor> {
        match snapshot.mode.as_str() {
            "balanced" | "proxy-on" => self.brand.clone(),
            "direct" | "fallback" | "manual-off" => self.ok.clone(),
            "offline" => self.danger.clone(),
            _ => self.warn.clone(),
        }
    }

    fn link_swatch(&self, idx: usize) -> Retained<NSColor> {
        match idx % 4 {
            0 => self.brand.clone(),
            1 => self.ok.clone(),
            2 => self.violet.clone(),
            _ => self.warn.clone(),
        }
    }
}

fn resolve_lang(pref: UiLanguage) -> Lang {
    if let Ok(override_lang) = std::env::var("SMARTLB_RENDER_LANG") {
        if override_lang.eq_ignore_ascii_case("it") {
            return Lang::It;
        }
        if override_lang.eq_ignore_ascii_case("en") {
            return Lang::En;
        }
    }
    match pref {
        UiLanguage::En => Lang::En,
        UiLanguage::It => Lang::It,
        UiLanguage::Auto => {
            let langs = NSLocale::preferredLanguages();
            let first = langs.to_vec().into_iter().next().map(|s| s.to_string());
            if first.is_some_and(|s| s.to_ascii_lowercase().starts_with("it")) {
                Lang::It
            } else {
                Lang::En
            }
        }
    }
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

type StatusItemKey = (String, usize, usize, &'static str, bool, Option<String>);

struct Ui {
    mtm: MainThreadMarker,
    paths: Paths,
    worker: Worker,
    snapshot: Snapshot,
    active_tab: PanelTab,
    lang_pref: UiLanguage,
    update_banner: Option<UpdateBanner>,
    menubar_update: Option<(String, String)>,
    auto_check_updates: bool,
    manual_update_note: Option<String>,
    status_item: Option<Retained<NSStatusItem>>,
    popover: Retained<NSPopover>,
    controller: Retained<NSViewController>,
    menu: Retained<NSMenu>,
    downloads: Option<DownloadWindow>,
    jobs: Vec<DownloadJob>,
    rendered_job_ids: Vec<String>,
    rendered_top_apps: Vec<String>,
    activity: MonitorActivity,
    timers: Vec<Retained<NSTimer>>,
    evaluating: bool,
    download_refresh: bool,
    speedtest_refresh: bool,
    switching: bool,
    quitting: bool,
    termination_pending: bool,
    panic: bool,
    heartbeat_enabled: Rc<Cell<bool>>,
    last_eval: Instant,
    last_download: Instant,
    last_speedtest_poll: Instant,
    last_portal: Instant,
    last_portal_render: (bool, String),
    rendered_status_key: Option<StatusItemKey>,
    status_icons: HashMap<(usize, usize, &'static str, bool), Retained<NSImage>>,
    panel_dirty: bool,
    _lock: File,
}

impl Ui {
    fn new(mtm: MainThreadMarker, paths: Paths, lock: File) -> Self {
        let defaults = NSUserDefaults::standardUserDefaults();
        let lang_pref = defaults
            .stringForKey(ns_string!("uiLanguage"))
            .map(|s| UiLanguage::parse(&s.to_string()))
            .unwrap_or_default();
        Self {
            mtm,
            worker: worker::start(paths.clone()),
            paths,
            snapshot: Snapshot {
                mode: "offline".into(),
                ..Default::default()
            },
            active_tab: PanelTab::Overview,
            lang_pref,
            update_banner: None,
            menubar_update: None,
            auto_check_updates: true,
            manual_update_note: None,
            status_item: None,
            popover: NSPopover::new(mtm),
            controller: NSViewController::new(mtm),
            menu: NSMenu::new(mtm),
            downloads: None,
            jobs: vec![],
            rendered_job_ids: vec![],
            rendered_top_apps: vec![],
            activity: MonitorActivity::new(),
            timers: vec![],
            evaluating: false,
            download_refresh: false,
            speedtest_refresh: false,
            switching: false,
            quitting: false,
            termination_pending: false,
            panic: false,
            heartbeat_enabled: Rc::new(Cell::new(true)),
            last_eval: Instant::now() - Duration::from_secs(10),
            last_download: Instant::now(),
            last_speedtest_poll: Instant::now(),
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

    fn lang(&self) -> Lang {
        resolve_lang(self.lang_pref)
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
        let delegate_retained =
            unsafe { Retained::retain((delegate as *const Delegate).cast_mut()).unwrap() };
        self.timers.push(main_timer(0.5, move || {
            with_ui(|ui| ui.tick(&delegate_retained))
        }));

        // Trigger a silent 24h-throttled update check when the Mac wakes from sleep,
        // plus a low-energy 6h periodic check for machines left awake continuously.
        unsafe {
            let center = NSWorkspace::sharedWorkspace().notificationCenter();
            center.addObserver_selector_name_object(
                delegate,
                sel!(workspaceDidWake:),
                Some(NSWorkspaceDidWakeNotification),
                None,
            );
        }
        self.timers.push(main_timer(21_600., move || {
            PENDING_ACTIONS.with(|q| q.borrow_mut().push_back(ACTION_DAILY_UPDATE_TICK));
        }));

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
                    let keep_awake = s.proxy || self.switching;
                    self.heartbeat_enabled.set(keep_awake);
                    if keep_awake {
                        self.activity.start();
                    } else {
                        self.activity.stop();
                    }
                    portal::with_portal(|p| p.observe(&s.wifi_key, &s.wifi_device, &s.wifi_state));
                    changed = true;
                }
                Event::UpdateState {
                    banner,
                    menubar_dot,
                    auto_check_enabled,
                    manual_note,
                } => {
                    self.update_banner = banner;
                    self.menubar_update = menubar_dot;
                    self.auto_check_updates = auto_check_enabled;
                    if let Some(note) = manual_note {
                        self.manual_update_note = Some(note);
                    }
                    changed = true;
                }
                Event::Downloads(result) => {
                    self.download_refresh = false;
                    let l = tr(self.lang());
                    if let Some(downloads) = self.downloads.as_mut() {
                        downloads.starting = false;
                        downloads.start_button.setEnabled(true);
                        downloads
                            .start_button
                            .setTitle(&NSString::from_str(l.dl_start));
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
                Event::Speedtest(st) => {
                    self.speedtest_refresh = false;
                    let was_running = self
                        .snapshot
                        .speedtest
                        .as_ref()
                        .is_some_and(|v| v.state == "running");
                    let now_running = st.as_ref().is_some_and(|v| v.state == "running");
                    if st.is_some() {
                        self.snapshot.speedtest = st;
                        changed = true;
                    }
                    if was_running && !now_running {
                        self.evaluate();
                    }
                }
                Event::ExtensionPairCode(result) => {
                    self.manual_update_note = Some(match result {
                        Ok(code) => match self.lang() {
                            Lang::It => format!("Codice estensione: {code} (valido 2 min)"),
                            Lang::En => format!("Extension code: {code} (valid 2 min)"),
                        },
                        Err(err) => err,
                    });
                    changed = true;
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
                        let l = tr(self.lang());
                        let alert = NSAlert::new(self.mtm);
                        alert.setMessageText(&NSString::from_str(if result.is_ok() {
                            l.panic_ok_title
                        } else {
                            l.panic_err_title
                        }));
                        alert.setInformativeText(&NSString::from_str(
                            result
                                .as_ref()
                                .map(|s| s.as_str())
                                .unwrap_or_else(|s| s.as_str()),
                        ));
                        alert.addButtonWithTitle(&NSString::from_str(l.panic_close_btn));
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
                            let title = if result.is_ok() {
                                l.panic_ok_title.to_string()
                            } else {
                                l.panic_err_title.to_string()
                            };
                            let info = result.unwrap_or_else(|s| s);
                            let btn_title = l.panic_close_btn.to_string();
                            dispatch2::DispatchQueue::main().exec_async(move || {
                                if let Some(mtm) = MainThreadMarker::new() {
                                    let a = NSAlert::new(mtm);
                                    a.setMessageText(&NSString::from_str(&title));
                                    a.setInformativeText(&NSString::from_str(&info));
                                    a.addButtonWithTitle(&NSString::from_str(&btn_title));
                                    a.runModal();
                                }
                                schedule_terminate(pending);
                            });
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
            && self.popover.isShown()
            && self
                .snapshot
                .speedtest
                .as_ref()
                .is_some_and(|st| st.state == "running")
            && !self.speedtest_refresh
            && self.last_speedtest_poll.elapsed() >= Duration::from_millis(450)
        {
            self.speedtest_refresh = true;
            self.last_speedtest_poll = Instant::now();
            self.send(Request::PollSpeedtest);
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
        let lang = self.lang();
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
        let cs_active = self
            .snapshot
            .status
            .as_ref()
            .and_then(|s| s.call_shield.as_ref())
            .is_some_and(|cs| cs.active);
        let update_tag = self.menubar_update.as_ref().map(|(t, _)| t.clone());
        let key = (
            self.snapshot.mode.clone(),
            healthy,
            total,
            tint_tag,
            cs_active,
            update_tag.clone(),
        );
        if self.rendered_status_key.as_ref() == Some(&key) {
            return;
        }
        self.rendered_status_key = Some(key);
        let mut label = match self.snapshot.mode.as_str() {
            "direct" => "1".to_string(),
            "fallback" => "!".to_string(),
            "captive" => "log".to_string(),
            "offline" => "off".to_string(),
            _ => healthy.to_string(),
        };
        if cs_active {
            label.push_str(" CS");
        }
        if update_tag.is_some() {
            label.push_str(" •");
        }
        button.setTitle(&NSString::from_str(&label));
        button.setFont(Some(&NSFont::systemFontOfSize_weight(11., unsafe {
            NSFontWeightSemibold
        })));
        let live_color = Theme::for_mtm(self.mtm).mode_color(&self.snapshot);
        let icon = self
            .status_icons
            .entry((active_bars, total, tint_tag, cs_active))
            .or_insert_with(|| signal_image(self.mtm, active_bars, total, cs_active, &live_color));
        button.setImage(Some(icon));
        button.setImagePosition(NSCellImagePosition::ImageLeading);
        let mut tooltip = format!(
            "SmartLB · {} · {}",
            mode_label_in(&self.snapshot.mode, lang),
            self.snapshot.line_in(lang)
        );
        if let Some(tag) = update_tag {
            tooltip.push_str(&format!("\nUpdate {tag} available"));
        }
        button.setToolTip(Some(&NSString::from_str(&tooltip)));
        item.setLength(NSVariableStatusItemLength);
    }

    fn render_panel(&mut self, delegate: &Delegate) {
        self.panel_dirty = false;
        self.rendered_top_apps = self
            .snapshot
            .status
            .as_ref()
            .and_then(|s| s.telemetry.as_ref())
            .map(|t| t.top_apps.iter().take(6).map(|a| a.app.clone()).collect())
            .unwrap_or_default();
        let lang = self.lang();
        let l = tr(lang);
        let prior_scroll = find_inner_scroll(&self.controller.view())
            .map(|scroll| scroll.contentView().bounds().origin);
        let (enabled, portal_raw) = PORTAL.with(|p| {
            p.borrow()
                .as_ref()
                .map(|p| (p.enabled, p.status.clone()))
                .unwrap_or((true, String::new()))
        });
        let portal_status = if portal_raw.is_empty() {
            l.portal_default_status.to_string()
        } else {
            portal_raw
        };
        self.last_portal_render = (enabled, portal_status.clone());
        let opts = PanelRenderOptions {
            tab: self.active_tab,
            lang_pref: self.lang_pref,
            lang,
            update_banner: self.update_banner.as_ref(),
            auto_check_updates: self.auto_check_updates,
            manual_update_note: self.manual_update_note.as_deref(),
            preview_chrome: false,
        };
        let screen_max = self
            .status_item
            .as_ref()
            .and_then(|item| item.button(self.mtm))
            .and_then(|button| button.window())
            .and_then(|window| window.screen())
            .or_else(|| NSScreen::mainScreen(self.mtm))
            .map(|screen| (screen.visibleFrame().size.height - 64.).clamp(320., 680.))
            .unwrap_or(640.);
        let root = build_panel_container(
            self.mtm,
            &self.snapshot,
            self.switching,
            enabled,
            &portal_status,
            Some(delegate),
            &opts,
            Some(screen_max),
            prior_scroll,
        );
        let size = root.frame().size;
        self.controller.setView(&root);
        self.controller.setPreferredContentSize(size);
    }

    fn render_menu(&self, delegate: &Delegate) {
        self.menu.removeAllItems();
        let lang = self.lang();
        let l = tr(lang);

        if let Some((tag, _)) = self.menubar_update.as_ref() {
            if self.update_banner.as_ref().is_some_and(|b| b.installing) {
                menu_item(&self.menu, l.menu_installing_update, 0, delegate, false, "");
            } else {
                menu_item(
                    &self.menu,
                    &format!("{} ({tag}): {}", l.menu_update_available, l.install_now),
                    ACTION_UPDATE_INSTALL,
                    delegate,
                    true,
                    "",
                );
                menu_item(
                    &self.menu,
                    l.menu_view_notes,
                    ACTION_UPDATE_NOTES,
                    delegate,
                    true,
                    "",
                );
            }
            self.menu.addItem(&NSMenuItem::separatorItem(self.mtm));
        }

        menu_item(&self.menu, l.menu_panic, ACTION_PANIC, delegate, true, "p");
        self.menu.addItem(&NSMenuItem::separatorItem(self.mtm));
        menu_item(
            &self.menu,
            self.snapshot.line_in(lang),
            0,
            delegate,
            false,
            "",
        );
        if let Some(status) = self.snapshot.status.as_ref() {
            for link in status.active() {
                let line = format!(
                    "{} · {} {:.0}ms · {} {:.0}%{}",
                    link.port(),
                    status.latency_label_in(lang),
                    link.rtt_ms,
                    l.failed_probes_pct,
                    link.loss * 100.,
                    link.capacity_in(lang)
                        .map(|s| format!(" · {s}"))
                        .unwrap_or_default()
                );
                menu_item(&self.menu, &line, 0, delegate, false, "");
                if let Some(evidence) = link.evidence_in(lang) {
                    menu_item(&self.menu, &evidence, 0, delegate, false, "");
                }
            }
            if status.dns_fallback {
                menu_item(&self.menu, l.menu_dns_bypass, 0, delegate, false, "");
            }
        }
        self.menu.addItem(&NSMenuItem::separatorItem(self.mtm));
        for (title, tag, key) in [
            (l.menu_recheck, ACTION_RECHECK, "r"),
            (l.menu_wifi_login, ACTION_WIFI_LOGIN, "l"),
            (l.menu_downloads, ACTION_OPEN_DOWNLOADS, "w"),
            (l.menu_dashboard, ACTION_OPEN_DASHBOARD, "d"),
        ] {
            menu_item(&self.menu, title, tag, delegate, true, key);
        }
        self.menu.addItem(&NSMenuItem::separatorItem(self.mtm));
        menu_item(
            &self.menu,
            l.menu_check_updates,
            ACTION_UPDATE_CHECK_NOW,
            delegate,
            true,
            "",
        );
        menu_check_item(
            &self.menu,
            l.menu_daily_updates,
            ACTION_UPDATE_AUTO_DAILY,
            delegate,
            self.auto_check_updates,
        );
        menu_item(
            &self.menu,
            l.menu_kofi,
            ACTION_OPEN_KOFI,
            delegate,
            true,
            "",
        );
        self.menu.addItem(&NSMenuItem::separatorItem(self.mtm));
        menu_item(&self.menu, l.menu_quit, ACTION_QUIT, delegate, true, "q");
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
            if self.panel_dirty || self.controller.view().subviews().is_empty() {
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
        let l = tr(self.lang());
        match tag {
            ACTION_PROXY_TOGGLE | ACTION_PROXY_RETRY => {
                if !self.switching && !self.quitting {
                    self.switching = true;
                    self.snapshot.message = None;
                    self.send(Request::Toggle {
                        enable: !self.snapshot.proxy,
                        retry_now: tag == ACTION_PROXY_RETRY,
                        lang: self.lang(),
                    });
                    self.render(delegate);
                }
            }
            ACTION_OPEN_DOWNLOADS => {
                unsafe { self.popover.performClose(None) };
                self.open_downloads(delegate);
            }
            ACTION_PANIC => self.begin_quit(true),
            ACTION_WIFI_LOGIN => {
                unsafe { self.popover.performClose(None) };
                let s = &self.snapshot;
                portal::with_portal(|p| p.manual(&s.wifi_key, &s.wifi_device));
            }
            ACTION_PORTAL_AUTO => {
                portal::with_portal(|p| p.set_enabled(!p.enabled));
                self.render(delegate);
            }
            ACTION_RECHECK => {
                if !self.switching && !self.quitting {
                    self.switching = true;
                    self.snapshot.message = Some(l.rechecking_msg.into());
                    self.send(Request::RecheckNetworks);
                    self.render(delegate);
                }
            }
            ACTION_OPEN_DASHBOARD => open_url_external("http://127.0.0.1:8473/dashboard"),
            ACTION_QUIT => self.begin_quit(false),
            ACTION_UPDATE_INSTALL => {
                self.send(Request::InstallUpdate);
            }
            ACTION_UPDATE_NOTES => {
                let url = self
                    .update_banner
                    .as_ref()
                    .map(|b| b.html_url.as_str())
                    .or_else(|| self.menubar_update.as_ref().map(|(_, u)| u.as_str()))
                    .unwrap_or(crate::control::update::RELEASES_PAGE_URL);
                open_url_external(url);
            }
            ACTION_UPDATE_DISMISS => {
                if let Some(tag) = self.update_banner.take().map(|b| b.tag) {
                    self.send(Request::DismissUpdate(tag));
                    self.render(delegate);
                }
            }
            ACTION_UPDATE_AUTO_DAILY => {
                let next = !self.auto_check_updates;
                self.auto_check_updates = next;
                self.send(Request::SetAutoCheckUpdates(next));
                self.render(delegate);
            }
            ACTION_UPDATE_CHECK_NOW => {
                self.manual_update_note = Some(l.update_checking_short.into());
                self.send(Request::CheckUpdates { manual: true });
                self.render(delegate);
            }
            ACTION_WAKE_CHECK => {
                self.send(Request::WakeCheckUpdates);
            }
            ACTION_DAILY_UPDATE_TICK => {
                self.send(Request::CheckUpdates { manual: false });
            }
            ACTION_OPEN_KOFI => {
                open_url_external(crate::control::update::KOFI_URL);
            }
            ACTION_TAB_OVERVIEW | ACTION_TAB_LINKS | ACTION_TAB_RULES | ACTION_TAB_SETTINGS => {
                let next = match tag {
                    ACTION_TAB_LINKS => PanelTab::Links,
                    ACTION_TAB_RULES => PanelTab::Rules,
                    ACTION_TAB_SETTINGS => PanelTab::Settings,
                    _ => PanelTab::Overview,
                };
                if self.active_tab != next {
                    self.active_tab = next;
                    self.render_panel(delegate);
                }
            }
            ACTION_CS_AUTO | ACTION_CS_ON | ACTION_CS_OFF => {
                let mode = match tag {
                    ACTION_CS_ON => "on",
                    ACTION_CS_OFF => "off",
                    _ => "auto",
                };
                self.send(Request::SetCallShieldMode(mode.into()));
            }
            ACTION_SPEEDTEST_TOGGLE => {
                let running = self
                    .snapshot
                    .speedtest
                    .as_ref()
                    .is_some_and(|st| st.state == "running");
                if running {
                    self.send(Request::CancelSpeedtest);
                } else {
                    self.send(Request::StartSpeedtest);
                }
            }
            ACTION_SPEEDTEST_COPY => {
                if let Some(card) = self
                    .snapshot
                    .speedtest
                    .as_ref()
                    .map(|st| st.markdown_card.as_str())
                    .filter(|s| !s.is_empty())
                {
                    copy_to_pasteboard(card);
                    self.snapshot.message = Some(tr(self.lang()).speedtest_copied.into());
                    self.render_panel(delegate);
                }
            }
            ACTION_PRESET_HOME
            | ACTION_PRESET_OFFICE
            | ACTION_PRESET_TRAVEL
            | ACTION_PRESET_ROAMING => {
                let chosen = match tag {
                    ACTION_PRESET_HOME => "home",
                    ACTION_PRESET_OFFICE => "office",
                    ACTION_PRESET_TRAVEL => "travel",
                    _ => "roaming",
                };
                if let Some(ssid) = self
                    .snapshot
                    .status
                    .as_ref()
                    .and_then(|s| s.ssid.as_deref())
                    .filter(|s| !s.is_empty())
                {
                    let active = self
                        .snapshot
                        .status
                        .as_ref()
                        .and_then(|s| s.active_profile_preset.as_deref())
                        == Some(chosen);
                    self.send(Request::SetSsidPreset {
                        ssid: ssid.into(),
                        preset: (!active).then(|| chosen.into()),
                    });
                }
            }
            ACTION_CAP_OFF | ACTION_CAP_1GB | ACTION_CAP_3GB | ACTION_CAP_5GB | ACTION_CAP_10GB => {
                let gib = 1024_u64 * 1024 * 1024;
                let limit = match tag {
                    ACTION_CAP_1GB => Some(gib),
                    ACTION_CAP_3GB => Some(3 * gib),
                    ACTION_CAP_5GB => Some(5 * gib),
                    ACTION_CAP_10GB => Some(10 * gib),
                    _ => None,
                };
                self.send(Request::SetCellularBudgetBytes(limit));
            }
            ACTION_COPY_SHELL_ENV => {
                copy_to_pasteboard("eval \"$(smartlbctl shell-env)\"");
                self.manual_update_note = Some(match self.lang() {
                    Lang::It => "Comando shell-env copiato".into(),
                    Lang::En => "Copied shell-env command".into(),
                });
                self.render_panel(delegate);
            }
            ACTION_COPY_PAC => {
                copy_to_pasteboard("http://127.0.0.1:8473/proxy.pac");
                self.manual_update_note = Some(match self.lang() {
                    Lang::It => "URL PAC copiato".into(),
                    Lang::En => "Copied PAC URL".into(),
                });
                self.render_panel(delegate);
            }
            ACTION_PAIR_EXTENSION => {
                self.send(Request::StartExtensionPair);
            }
            ACTION_PREF_AUTO | ACTION_PREF_ON | ACTION_PREF_OFF => {
                if !self.switching && !self.quitting {
                    let pref = match tag {
                        ACTION_PREF_ON => Preference::On,
                        ACTION_PREF_OFF => Preference::Off,
                        _ => Preference::Automatic,
                    };
                    self.switching = true;
                    self.snapshot.preference = pref;
                    self.send(Request::SetPreference(pref));
                    self.render(delegate);
                }
            }
            ACTION_LANG_AUTO | ACTION_LANG_EN | ACTION_LANG_IT => {
                let pref = match tag {
                    ACTION_LANG_EN => UiLanguage::En,
                    ACTION_LANG_IT => UiLanguage::It,
                    _ => UiLanguage::Auto,
                };
                if self.lang_pref != pref {
                    self.lang_pref = pref;
                    unsafe {
                        NSUserDefaults::standardUserDefaults().setObject_forKey(
                            Some(&NSString::from_str(pref.as_str())),
                            ns_string!("uiLanguage"),
                        );
                    }
                    self.rendered_status_key = None;
                    self.render(delegate);
                }
            }
            ACTION_DL_CHOOSE => self.choose_output(),
            ACTION_DL_START => self.start_download(),
            ACTION_DL_HASH_TOGGLE => {
                if let Some(downloads) = self.downloads.as_mut() {
                    toggle_download_hash(downloads);
                }
            }
            tag if (10000..20000).contains(&tag) => {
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
            tag if (20000..30000).contains(&tag) => {
                let index = (tag - 20000) as usize;
                if let Some(id) = self.rendered_job_ids.get(index)
                    && let Some(job) = self.jobs.iter().find(|job| &job.id == id)
                {
                    if job.state == "paused" {
                        self.send(Request::ResumeDownload(job.id.clone()));
                    } else if matches!(job.state.as_str(), "running" | "queued") {
                        self.send(Request::PauseDownload(job.id.clone()));
                    }
                }
            }
            tag if (30000..31000).contains(&tag) => {
                let index = (tag - 30000) as usize;
                if let Some(app_name) = self.rendered_top_apps.get(index) {
                    self.send(Request::ToggleBlockCellular(app_name.clone()));
                }
            }
            tag if (31000..32000).contains(&tag) => {
                let index = (tag - 31000) as usize;
                if let Some(app_name) = self.rendered_top_apps.get(index)
                    && let Some(wifi_iface) = preferred_wifi_iface(&self.snapshot)
                {
                    self.send(Request::TogglePinWifi {
                        app: app_name.clone(),
                        wifi_iface,
                    });
                }
            }
            tag if (32000..33000).contains(&tag) => {
                let index = (tag - 32000) as usize;
                if let Some(app_name) = self.rendered_top_apps.get(index) {
                    self.send(Request::ToggleLatencyPriority(app_name.clone()));
                }
            }
            _ => {}
        }
    }

    fn open_downloads(&mut self, delegate: &Delegate) {
        if self.downloads.is_none() {
            self.downloads = Some(build_download_window(self.mtm, Some(delegate), self.lang()));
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
        let l = tr(self.lang());
        let panel = NSSavePanel::savePanel(self.mtm);
        panel.setTitle(Some(&NSString::from_str(l.dl_save_title)));
        panel.setCanCreateDirectories(true);
        panel.setMessage(Some(&NSString::from_str(l.dl_save_msg)));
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
        let l = tr(self.lang());
        let Some(d) = self.downloads.as_mut() else {
            return;
        };
        if d.starting {
            return;
        }
        d.starting = true;
        d.start_button.setEnabled(false);
        d.start_button.setTitle(&NSString::from_str(l.dl_starting));
        d.message.setStringValue(&NSString::from_str(l.dl_starting));
        let request = Request::Start {
            url: d.url.stringValue().to_string(),
            output: d.output.stringValue().to_string(),
            hash: d.hash.stringValue().to_string(),
        };
        self.send(request);
    }

    fn render_jobs(&mut self, delegate: &Delegate) {
        self.rendered_job_ids = self.jobs.iter().map(|job| job.id.clone()).collect();
        let lang = self.lang();
        if let Some(downloads) = self.downloads.as_ref() {
            network_chips(&downloads.network, self.snapshot.status.as_ref());
            let width = downloads.jobs_scroll.contentSize().width.max(1.);
            let view = jobs_view(
                self.mtm,
                &self.jobs,
                self.snapshot.status.as_ref(),
                width,
                Some(delegate),
                lang,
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

fn open_url_external(raw: &str) {
    if let Some(url) = NSURL::URLWithString(&NSString::from_str(raw)) {
        NSWorkspace::sharedWorkspace().openURL(&url);
    }
}

fn find_inner_scroll(view: &NSView) -> Option<Retained<NSScrollView>> {
    for child in view.subviews().to_vec() {
        if let Ok(scroll) = child.downcast::<NSScrollView>() {
            return Some(scroll);
        }
    }
    None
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

fn menu_check_item(menu: &NSMenu, title: &str, tag: isize, delegate: &Delegate, checked: bool) {
    menu_item(menu, title, tag, delegate, true, "");
    if let Some(item) = menu.itemAtIndex(menu.numberOfItems() - 1) {
        item.setState(if checked {
            NSControlStateValueOn
        } else {
            NSControlStateValueOff
        });
    }
}

fn tint_key(snapshot: &Snapshot) -> &'static str {
    match snapshot.mode.as_str() {
        "balanced" | "proxy-on" => "proxy",
        "direct" | "fallback" | "manual-off" => "direct",
        "offline" => "offline",
        _ => "warn",
    }
}

fn copy_to_pasteboard(text: &str) {
    let pb = NSPasteboard::generalPasteboard();
    pb.clearContents();
    let ns = NSString::from_str(text);
    let _ = pb.setString_forType(&ns, unsafe { NSPasteboardTypeString });
}

fn signal_image(
    _mtm: MainThreadMarker,
    active: usize,
    total: usize,
    call_shield_active: bool,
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
                rect(i as f64 * 4.5, 0., 2.7, height),
                1.3,
                1.3,
            )
            .fill();
        }
        if call_shield_active {
            NSColor::systemTealColor().setFill();
            NSBezierPath::bezierPathWithOvalInRect(rect(14.0, 11.2, 4.4, 4.4)).fill();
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

fn mono_num_font(size: f64, bold: bool) -> Retained<NSFont> {
    NSFont::monospacedDigitSystemFontOfSize_weight(size, unsafe {
        if bold {
            NSFontWeightSemibold
        } else {
            NSFontWeightRegular
        }
    })
}

fn surface(
    view: &NSView,
    frame: NSRect,
    color: Retained<NSColor>,
    radius: f64,
    stroke: Option<Retained<NSColor>>,
    stroke_width: f64,
) -> Retained<SurfaceView> {
    let allocated = SurfaceView::alloc(view.mtm()).set_ivars(SurfaceVisual {
        color,
        end_color: None,
        stroke,
        stroke_width,
        radius,
        wash: false,
    });
    let surface: Retained<SurfaceView> =
        unsafe { msg_send![super(allocated), initWithFrame: frame] };
    view.addSubview(&surface);
    surface
}

fn card(view: &NSView, frame: NSRect, theme: &Theme, radius: f64) -> Retained<SurfaceView> {
    surface(
        view,
        frame,
        theme.card_fill.clone(),
        radius,
        Some(theme.card_stroke.clone()),
        0.75,
    )
}

fn material_background(view: &NSView, theme: &Theme, accent: &NSColor) {
    let base_alpha = if theme.dark { 0.84 } else { 0.90 };
    let wash_start = if theme.dark { 0.09 } else { 0.05 };
    surface(
        view,
        view.bounds(),
        NSColor::windowBackgroundColor().colorWithAlphaComponent(base_alpha),
        0.,
        None,
        0.,
    )
    .setAutoresizingMask(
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
    surface(
        view,
        view.bounds(),
        NSColor::windowBackgroundColor().colorWithAlphaComponent(if theme.dark {
            0.72
        } else {
            0.84
        }),
        0.,
        None,
        0.,
    )
    .setAutoresizingMask(
        NSAutoresizingMaskOptions::ViewWidthSizable | NSAutoresizingMaskOptions::ViewHeightSizable,
    );
    let allocated = SurfaceView::alloc(view.mtm()).set_ivars(SurfaceVisual {
        color: accent.colorWithAlphaComponent(wash_start),
        end_color: Some(theme.brand.colorWithAlphaComponent(0.015)),
        stroke: None,
        stroke_width: 0.,
        radius: 0.,
        wash: true,
    });
    let wash: Retained<SurfaceView> =
        unsafe { msg_send![super(allocated), initWithFrame: view.bounds()] };
    wash.setAutoresizingMask(
        NSAutoresizingMaskOptions::ViewWidthSizable | NSAutoresizingMaskOptions::ViewHeightSizable,
    );
    view.addSubview(&wash);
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

fn pill(view: &NSView, text: &str, frame: NSRect, color: &NSColor, size: f64, border: bool) {
    surface(
        view,
        frame,
        color.colorWithAlphaComponent(0.16),
        frame.size.height / 2.,
        border.then(|| color.colorWithAlphaComponent(0.32)),
        if border { 0.75 } else { 0. },
    );
    let field = single_label(
        view,
        text,
        rect(
            frame.origin.x + 2.,
            frame.origin.y + 1.,
            frame.size.width - 4.,
            frame.size.height - 1.,
        ),
        size,
        true,
        false,
    );
    field.setFont(Some(&rounded_font(size, true)));
    field.setAlignment(NSTextAlignment::Center);
    field.setTextColor(Some(color));
}

#[allow(clippy::too_many_arguments)]
fn soft_button(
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
    stroke: Option<Retained<NSColor>>,
) -> Retained<NSButton> {
    let allocated = TintedButton::alloc(view.mtm()).set_ivars(ButtonVisual {
        fill: color.clone(),
        stroke,
        radius: 8.5,
        prominent,
        neutral_fill: false,
    });
    let control: Retained<TintedButton> =
        unsafe { msg_send![super(allocated), initWithFrame: frame] };
    control.setTag(tag);
    control.setTitle(ns_string!(""));
    control.setBordered(false);
    control.setButtonType(NSButtonType::MomentaryPushIn);
    control.setFont(Some(&NSFont::systemFontOfSize_weight(11., unsafe {
        NSFontWeightMedium
    })));
    control.setContentTintColor(Some(&color));
    control.setEnabled(enabled);
    control.setAccessibilityLabel(Some(&NSString::from_str(title)));
    unsafe {
        control.setTarget(target.map(|d| &***d));
        control.setAction(Some(sel!(action:)));
    }
    if leading {
        symbol(&control, icon, rect(11., 7., 14., 14.), &color);
        let text = single_label(
            &control,
            title,
            rect(34., 5., frame.size.width - 52., 19.),
            12.,
            true,
            false,
        );
        text.setSelectable(false);
        text.setTextColor(Some(&color));
        if tag == ACTION_WIFI_LOGIN {
            symbol(
                &control,
                "arrow.up.right",
                rect(frame.size.width - 24., 8., 12., 12.),
                &color,
            );
        }
    } else {
        let label_width = if title.is_empty() {
            0.
        } else {
            text_width(&control, title, 11., true, false)
        };
        let gap = if title.is_empty() || icon.is_empty() {
            0.
        } else {
            5.
        };
        let icon_width = if icon.is_empty() { 0. } else { 13. };
        let left = ((frame.size.width - label_width - gap - icon_width) / 2.).max(5.);
        let icon_y = (frame.size.height - 13.) / 2.;
        if !icon.is_empty() {
            symbol(&control, icon, rect(left, icon_y, icon_width, 13.), &color);
        }
        if !title.is_empty() {
            let text_y = (frame.size.height - 16.) / 2.;
            let text = single_label(
                &control,
                title,
                rect(left + icon_width + gap, text_y, label_width, 16.),
                11.,
                true,
                false,
            );
            text.setTextColor(Some(&color));
        }
    }
    view.addSubview(&control);
    control.into_super()
}

#[allow(clippy::too_many_arguments)]
fn neutral_icon_button(
    view: &NSView,
    icon: &str,
    frame: NSRect,
    tag: isize,
    target: Option<&Delegate>,
    theme: &Theme,
    tooltip: &str,
    tint: Option<Retained<NSColor>>,
) -> Retained<NSButton> {
    let icon_color = tint.unwrap_or_else(NSColor::secondaryLabelColor);
    let allocated = TintedButton::alloc(view.mtm()).set_ivars(ButtonVisual {
        fill: theme.control_fill.clone(),
        stroke: Some(theme.control_stroke.clone()),
        radius: 8.5,
        prominent: false,
        neutral_fill: true,
    });
    let control: Retained<TintedButton> =
        unsafe { msg_send![super(allocated), initWithFrame: frame] };
    control.setTag(tag);
    control.setTitle(ns_string!(""));
    control.setBordered(false);
    control.setButtonType(NSButtonType::MomentaryPushIn);
    control.setAccessibilityLabel(Some(&NSString::from_str(tooltip)));
    control.setToolTip(Some(&NSString::from_str(tooltip)));
    unsafe {
        control.setTarget(target.map(|d| &***d));
        control.setAction(Some(sel!(action:)));
    }
    symbol(
        &control,
        icon,
        rect(
            (frame.size.width - 14.) / 2.,
            (frame.size.height - 14.) / 2.,
            14.,
            14.,
        ),
        &icon_color,
    );
    view.addSubview(&control);
    control.into_super()
}

fn chip_button(
    view: &NSView,
    title: &str,
    frame: NSRect,
    tag: isize,
    target: Option<&Delegate>,
    selected: bool,
    theme: &Theme,
) -> Retained<NSButton> {
    let fill = if selected {
        theme.brand.clone()
    } else {
        theme.control_fill.clone()
    };
    let stroke = if selected {
        theme.brand.colorWithAlphaComponent(0.55)
    } else {
        theme.control_stroke.clone()
    };
    let allocated = TintedButton::alloc(view.mtm()).set_ivars(ButtonVisual {
        fill,
        stroke: Some(stroke),
        radius: frame.size.height / 2.,
        prominent: false,
        neutral_fill: !selected,
    });
    let control: Retained<TintedButton> =
        unsafe { msg_send![super(allocated), initWithFrame: frame] };
    control.setTag(tag);
    control.setTitle(ns_string!(""));
    control.setBordered(false);
    control.setButtonType(NSButtonType::MomentaryPushIn);
    control.setAccessibilityLabel(Some(&NSString::from_str(title)));
    unsafe {
        control.setTarget(target.map(|d| &***d));
        control.setAction(Some(sel!(action:)));
    }
    let text = single_label(
        &control,
        title,
        rect(
            4.,
            (frame.size.height - 15.) / 2.,
            frame.size.width - 8.,
            15.,
        ),
        10.5,
        selected,
        false,
    );
    text.setAlignment(NSTextAlignment::Center);
    text.setTextColor(Some(
        &*(if selected {
            theme.brand.clone()
        } else {
            NSColor::labelColor().colorWithAlphaComponent(0.84)
        }),
    ));
    view.addSubview(&control);
    control.into_super()
}

fn quality_bar(view: &NSView, frame: NSRect, value: f64, color: &NSColor) {
    surface(
        view,
        frame,
        NSColor::labelColor().colorWithAlphaComponent(0.13),
        frame.size.height / 2.,
        None,
        0.,
    );
    surface(
        view,
        rect(
            frame.origin.x,
            frame.origin.y,
            (frame.size.width * value.clamp(0., 1.)).max(4.),
            frame.size.height,
        ),
        color.colorWithAlphaComponent(color.alphaComponent()),
        frame.size.height / 2.,
        None,
        0.,
    );
}

fn keycap(view: &NSView, text: &str, x: f64, y: f64, theme: &Theme) -> f64 {
    let w = text_width(view, text, 9.5, true, true) + 10.;
    surface(
        view,
        rect(x, y, w, 17.),
        theme.control_fill.clone(),
        5.,
        Some(theme.control_stroke.clone()),
        0.75,
    );
    let lbl = single_label(
        view,
        text,
        rect(x + 4., y + 1.5, w - 8., 14.),
        9.5,
        true,
        false,
    );
    lbl.setFont(Some(&mono_num_font(9.5, true)));
    lbl.setAlignment(NSTextAlignment::Center);
    lbl.setTextColor(Some(&NSColor::secondaryLabelColor()));
    w
}

fn format_mbps(mbps: f64) -> String {
    if mbps >= 100. {
        format!("{mbps:.0} Mbps")
    } else if mbps >= 1. {
        format!("{mbps:.1} Mbps")
    } else if mbps > 0.01 {
        format!("{mbps:.2} Mbps")
    } else {
        "0.0 Mbps".into()
    }
}

pub struct PanelRenderOptions<'a> {
    pub tab: PanelTab,
    pub lang_pref: UiLanguage,
    pub lang: Lang,
    pub update_banner: Option<&'a UpdateBanner>,
    pub auto_check_updates: bool,
    pub manual_update_note: Option<&'a str>,
    pub preview_chrome: bool,
}

impl Default for PanelRenderOptions<'_> {
    fn default() -> Self {
        Self {
            tab: PanelTab::Overview,
            lang_pref: UiLanguage::Auto,
            lang: Lang::En,
            update_banner: None,
            auto_check_updates: true,
            manual_update_note: None,
            preview_chrome: false,
        }
    }
}

pub fn panel_view(
    mtm: MainThreadMarker,
    snapshot: &Snapshot,
    switching: bool,
    auto: bool,
    portal_status: &str,
    target: Option<&Delegate>,
) -> Retained<FlippedView> {
    let lang = resolve_lang(UiLanguage::Auto);
    let l = tr(lang);
    let mut tab = PanelTab::Overview;
    let mut sample_update = None;
    let mut preview_chrome = false;
    if target.is_none() {
        preview_chrome = true;
        if let Ok(t) = std::env::var("SMARTLB_RENDER_TAB") {
            tab = match t.as_str() {
                "links" => PanelTab::Links,
                "rules" => PanelTab::Rules,
                "settings" => PanelTab::Settings,
                _ => PanelTab::Overview,
            };
        }
        if std::env::var_os("SMARTLB_RENDER_UPDATE").is_some() {
            sample_update = Some(UpdateBanner {
                tag: "v4.2.0".into(),
                html_url: crate::control::update::RELEASES_PAGE_URL.into(),
                installing: false,
                stage: crate::control::update::UpdateStage::Idle,
                progress_label: None,
            });
        }
    }
    let resolved_portal = if portal_status.is_empty()
        || (target.is_none() && lang == Lang::En && portal_status.contains("portali compatibili"))
    {
        l.portal_default_status
    } else {
        portal_status
    };
    let opts = PanelRenderOptions {
        tab,
        lang_pref: UiLanguage::Auto,
        lang,
        update_banner: sample_update.as_ref(),
        auto_check_updates: true,
        manual_update_note: None,
        preview_chrome,
    };
    build_panel_container(
        mtm,
        snapshot,
        switching,
        auto,
        resolved_portal,
        target,
        &opts,
        None,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn build_panel_container(
    mtm: MainThreadMarker,
    snapshot: &Snapshot,
    switching: bool,
    auto: bool,
    portal_status: &str,
    target: Option<&Delegate>,
    opts: &PanelRenderOptions<'_>,
    max_total_height: Option<f64>,
    prior_scroll: Option<NSPoint>,
) -> Retained<FlippedView> {
    if target.is_none() {
        let dark = std::env::var("SMARTLB_RENDER_APPEARANCE").is_ok_and(|v| v == "dark");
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
    let theme = Theme::for_mtm(mtm);
    let l = tr(opts.lang);
    let mode_color = theme.mode_color(snapshot);
    let links = snapshot
        .status
        .as_ref()
        .map(Status::active)
        .unwrap_or_default();
    let healthy = links.iter().filter(|link| link.healthy()).count();

    let outer = FlippedView::new(mtm, rect(0., 0., PANEL_WIDTH, 600.));
    material_background(&outer, &theme, &mode_color);

    // 1. Fixed Header (y = 0..58)
    surface(
        &outer,
        rect(PANEL_PAD, 14., 32., 32.),
        mode_color.colorWithAlphaComponent(0.16),
        16.,
        Some(mode_color.colorWithAlphaComponent(0.32)),
        0.75,
    );
    let bars = NSImageView::initWithFrame(
        NSImageView::alloc(mtm),
        rect(PANEL_PAD + 6.5, 22., 19., 16.),
    );
    bars.setImage(Some(&signal_image(
        mtm,
        if snapshot.mode == "offline" {
            0
        } else {
            healthy
        },
        links.len(),
        snapshot
            .status
            .as_ref()
            .and_then(|s| s.call_shield.as_ref())
            .is_some_and(|cs| cs.active),
        &mode_color,
    )));
    outer.addSubview(&bars);

    let title = single_label(
        &outer,
        "SmartLB",
        rect(58., 12., 76., 20.),
        15.,
        true,
        false,
    );
    title.setFont(Some(&rounded_font(15., true)));

    let ver_str = snapshot
        .status
        .as_ref()
        .and_then(|s| s.version.as_deref())
        .unwrap_or(env!("CARGO_PKG_VERSION"));
    let ver_pill_text = format!("v{ver_str}");
    let ver_w = (text_width(&outer, &ver_pill_text, 9.5, true, true) + 18.).min(84.);
    pill(
        &outer,
        &ver_pill_text,
        rect(136., 14., ver_w, 17.),
        &mode_color,
        9.5,
        true,
    );

    let sub_x = 58.;
    surface(
        &outer,
        rect(sub_x, 38., 6., 6.),
        mode_color.clone(),
        3.,
        None,
        0.,
    );
    let line = snapshot.line_in(opts.lang);
    let state_lbl = single_label(
        &outer,
        line,
        rect(sub_x + 11., 33., CONTENT_WIDTH - 48. - 38., 16.),
        11.,
        false,
        true,
    );
    state_lbl.setToolTip(Some(&NSString::from_str(line)));

    neutral_icon_button(
        &outer,
        "arrow.clockwise",
        rect(PANEL_WIDTH - PANEL_PAD - 28., 15., 28., 28.),
        ACTION_RECHECK,
        target,
        &theme,
        l.recheck_tooltip,
        None,
    );

    let mut top_y = HEADER_HEIGHT;

    // 2. Conditional Update Banner
    if let Some(banner) = opts.update_banner {
        let banner_h = 38.;
        surface(
            &outer,
            rect(PANEL_PAD, top_y, CONTENT_WIDTH, banner_h),
            theme
                .ok
                .colorWithAlphaComponent(if theme.dark { 0.14 } else { 0.11 }),
            10.,
            Some(theme.ok.colorWithAlphaComponent(0.36)),
            0.75,
        );
        symbol(
            &outer,
            "arrow.down.app.fill",
            rect(PANEL_PAD + 11., top_y + 11., 16., 16.),
            &theme.ok,
        );
        let (msg, msg_w) = if banner.installing {
            use crate::control::update::UpdateStage;
            let text = match banner.stage {
                UpdateStage::Checking => l.update_checking.to_string(),
                UpdateStage::Downloading => format!("{} {}", l.update_downloading, banner.tag),
                UpdateStage::Verifying => l.update_verifying.to_string(),
                UpdateStage::VerifyingHealth => l.update_verifying_health.to_string(),
                _ => banner
                    .progress_label
                    .clone()
                    .unwrap_or_else(|| l.update_installing.to_string()),
            };
            (text, CONTENT_WIDTH - 48.)
        } else {
            (format!("{} {}", l.update_ready_prefix, banner.tag), 160.)
        };
        let msg_lbl = single_label(
            &outer,
            &msg,
            rect(PANEL_PAD + 34., top_y + 11., msg_w, 16.),
            11.,
            true,
            false,
        );
        msg_lbl.setTextColor(Some(&theme.ok));
        if !banner.installing {
            soft_button(
                &outer,
                l.install_now,
                "",
                rect(PANEL_WIDTH - PANEL_PAD - 156., top_y + 6., 66., 26.),
                ACTION_UPDATE_INSTALL,
                target,
                theme.ok.clone(),
                true,
                true,
                false,
                Some(theme.ok.colorWithAlphaComponent(0.32)),
            );
            soft_button(
                &outer,
                l.release_notes,
                "",
                rect(PANEL_WIDTH - PANEL_PAD - 84., top_y + 6., 52., 26.),
                ACTION_UPDATE_NOTES,
                target,
                theme.ok.clone(),
                false,
                true,
                false,
                None,
            );
            neutral_icon_button(
                &outer,
                "xmark",
                rect(PANEL_WIDTH - PANEL_PAD - 26., top_y + 7., 22., 24.),
                ACTION_UPDATE_DISMISS,
                target,
                &theme,
                l.dismiss_update,
                None,
            );
        }
        top_y += banner_h + 8.;
    }

    // 3. Flow-style Segmented Tabs (Overview | Links | Settings)
    surface(
        &outer,
        rect(PANEL_PAD, top_y, CONTENT_WIDTH, TABS_HEIGHT),
        theme.track_fill.clone(),
        8.5,
        Some(theme.card_stroke.clone()),
        0.75,
    );
    let tab_w = (CONTENT_WIDTH - 6.) / 4.;
    for (idx, (tab_kind, tab_tag, tab_title)) in [
        (PanelTab::Overview, ACTION_TAB_OVERVIEW, l.tab_overview),
        (PanelTab::Links, ACTION_TAB_LINKS, l.tab_links),
        (PanelTab::Rules, ACTION_TAB_RULES, l.tab_rules),
        (PanelTab::Settings, ACTION_TAB_SETTINGS, l.tab_settings),
    ]
    .into_iter()
    .enumerate()
    {
        let selected = opts.tab == tab_kind;
        let bx = PANEL_PAD + 3. + idx as f64 * tab_w;
        let bframe = rect(bx, top_y + 3., tab_w, TABS_HEIGHT - 6.);
        let alloc = TintedButton::alloc(mtm).set_ivars(ButtonVisual {
            fill: if selected {
                theme.control_fill.clone()
            } else {
                NSColor::clearColor()
            },
            stroke: selected.then(|| theme.control_stroke.clone()),
            radius: 6.,
            prominent: false,
            neutral_fill: true,
        });
        let btn: Retained<TintedButton> = unsafe { msg_send![super(alloc), initWithFrame: bframe] };
        btn.setTag(tab_tag);
        btn.setTitle(ns_string!(""));
        btn.setBordered(false);
        btn.setButtonType(NSButtonType::MomentaryPushIn);
        btn.setAccessibilityLabel(Some(&NSString::from_str(tab_title)));
        unsafe {
            btn.setTarget(target.map(|d| &***d));
            btn.setAction(Some(sel!(action:)));
        }
        let lbl = single_label(
            &btn,
            tab_title,
            rect(2., 4., tab_w - 4., 16.),
            10.5,
            selected,
            !selected,
        );
        lbl.setAlignment(NSTextAlignment::Center);
        outer.addSubview(&btn);
    }
    top_y += TABS_HEIGHT + 10.;

    // 4. Scrollable Tab Document Content
    let doc = match opts.tab {
        PanelTab::Overview => build_overview_tab(mtm, snapshot, switching, opts, &theme, target),
        PanelTab::Links => build_links_tab(mtm, snapshot, opts, &theme, target),
        PanelTab::Rules => build_rules_tab(mtm, snapshot, opts, &theme, target),
        PanelTab::Settings => {
            build_settings_tab(mtm, snapshot, auto, portal_status, opts, &theme, target)
        }
    };
    let doc_h = doc.frame().size.height;
    let max_body_h = max_total_height
        .map(|h| (h - top_y - FOOTER_HEIGHT).max(160.))
        .unwrap_or(doc_h)
        .min(540.);
    let body_h = doc_h.min(max_body_h);
    let scroll = NSScrollView::initWithFrame(
        NSScrollView::alloc(mtm),
        rect(0., top_y, PANEL_WIDTH, body_h),
    );
    scroll.setHasVerticalScroller(doc_h > body_h);
    scroll.setDrawsBackground(false);
    scroll.setDocumentView(Some(&doc));
    if let Some(origin) = prior_scroll {
        let max_y = (doc_h - body_h).max(0.);
        let restored = NSPoint::new(origin.x, origin.y.clamp(0., max_y));
        scroll.contentView().scrollToPoint(restored);
        scroll.reflectScrolledClipView(&scroll.contentView());
    }
    outer.addSubview(&scroll);

    // 5. Pinned Footer Bar
    let footer_y = top_y + body_h;
    surface(
        &outer,
        rect(0., footer_y, PANEL_WIDTH, 1.),
        theme.hairline.clone(),
        0.,
        None,
        0.,
    );
    let by = footer_y + 10.;
    soft_button(
        &outer,
        l.dashboard,
        "chart.xyaxis.line",
        rect(PANEL_PAD, by, 92., 28.),
        ACTION_OPEN_DASHBOARD,
        target,
        theme.brand.clone(),
        true,
        true,
        false,
        Some(theme.brand.colorWithAlphaComponent(0.28)),
    );
    soft_button(
        &outer,
        l.downloads,
        "arrow.down.circle",
        rect(PANEL_PAD + 98., by, 92., 28.),
        ACTION_OPEN_DOWNLOADS,
        target,
        theme.brand.clone(),
        false,
        true,
        false,
        Some(theme.brand.colorWithAlphaComponent(0.18)),
    );
    soft_button(
        &outer,
        l.panic,
        "exclamationmark.shield.fill",
        rect(PANEL_PAD + 196., by, 72., 28.),
        ACTION_PANIC,
        target,
        theme.danger.clone(),
        false,
        true,
        false,
        Some(theme.danger.colorWithAlphaComponent(0.22)),
    );

    neutral_icon_button(
        &outer,
        "cup.and.saucer",
        rect(PANEL_WIDTH - PANEL_PAD - 64., by, 29., 28.),
        ACTION_OPEN_KOFI,
        target,
        &theme,
        l.kofi_tooltip,
        None,
    );
    neutral_icon_button(
        &outer,
        "power",
        rect(PANEL_WIDTH - PANEL_PAD - 30., by, 30., 28.),
        ACTION_QUIT,
        target,
        &theme,
        l.quit_tooltip,
        None,
    );

    let total_h = footer_y + FOOTER_HEIGHT;
    outer.setFrameSize(NSSize::new(PANEL_WIDTH, total_h));

    if opts.preview_chrome {
        let pad = 16.;
        let frame_view = FlippedView::new(
            mtm,
            rect(0., 0., PANEL_WIDTH + pad * 2., total_h + pad * 2.),
        );
        surface(
            &frame_view,
            frame_view.bounds(),
            if theme.dark {
                NSColor::colorWithSRGBRed_green_blue_alpha(0.055, 0.062, 0.082, 1.)
            } else {
                NSColor::colorWithSRGBRed_green_blue_alpha(0.91, 0.93, 0.96, 1.)
            },
            0.,
            None,
            0.,
        );
        let border = if theme.dark {
            NSColor::colorWithSRGBRed_green_blue_alpha(1., 1., 1., 0.14)
        } else {
            NSColor::colorWithSRGBRed_green_blue_alpha(0., 0., 0., 0.12)
        };
        let card_bg = if theme.dark {
            NSColor::colorWithSRGBRed_green_blue_alpha(0.09, 0.10, 0.13, 1.)
        } else {
            NSColor::colorWithSRGBRed_green_blue_alpha(0.98, 0.99, 1., 1.)
        };
        surface(
            &frame_view,
            rect(pad - 1., pad - 1., PANEL_WIDTH + 2., total_h + 2.),
            card_bg,
            16.,
            Some(border),
            1.,
        );
        outer.setFrame(rect(pad, pad, PANEL_WIDTH, total_h));
        outer.setWantsLayer(true);
        if let Some(layer) = outer.layer() {
            unsafe {
                let _: () = msg_send![&*layer, setCornerRadius: 15.0_f64];
            }
            layer.setMasksToBounds(true);
        }
        frame_view.addSubview(&outer);
        frame_view
    } else {
        outer
    }
}

fn build_overview_tab(
    mtm: MainThreadMarker,
    snapshot: &Snapshot,
    switching: bool,
    opts: &PanelRenderOptions<'_>,
    theme: &Theme,
    target: Option<&Delegate>,
) -> Retained<FlippedView> {
    let l = tr(opts.lang);
    let view = FlippedView::new(mtm, rect(0., 0., PANEL_WIDTH, 700.));
    let links = snapshot
        .status
        .as_ref()
        .map(Status::active)
        .unwrap_or_default();
    let healthy = links.iter().filter(|link| link.healthy()).count();
    let mode_color = theme.mode_color(snapshot);
    let mut y = 2.;

    // 1. Interactive Hero Stage Card (full hit target tag = ACTION_PROXY_TOGGLE)
    let hero_h = 84.;
    card(&view, rect(PANEL_PAD, y, CONTENT_WIDTH, hero_h), theme, 13.);
    let circle_color = if switching {
        theme.warn.clone()
    } else if snapshot.proxy {
        theme.ok.clone()
    } else {
        mode_color.clone()
    };
    surface(
        &view,
        rect(PANEL_PAD + 14., y + 20., 44., 44.),
        circle_color.colorWithAlphaComponent(0.16),
        22.,
        Some(circle_color.colorWithAlphaComponent(0.42)),
        1.,
    );
    symbol(
        &view,
        if switching {
            "hourglass"
        } else if snapshot.proxy {
            "shield.lefthalf.filled"
        } else {
            "shield.slash"
        },
        rect(PANEL_PAD + 26., y + 32., 20., 20.),
        &circle_color,
    );

    let noun = if links.len() == 1 {
        l.link_singular
    } else {
        l.link_plural
    };
    let headline = format!(
        "{} · {} {noun}",
        mode_label_in(&snapshot.mode, opts.lang),
        links.len()
    );
    let hl_field = single_label(
        &view,
        &headline,
        rect(PANEL_PAD + 70., y + 16., 182., 19.),
        13.5,
        true,
        false,
    );
    hl_field.setFont(Some(&rounded_font(13.5, true)));

    let mut kx = PANEL_PAD + 70.;
    let k_y = y + 40.;
    let badge1 = if snapshot.proxy {
        l.socks_badge
    } else {
        l.direct_route
    };
    kx += keycap(&view, badge1, kx, k_y, theme) + 6.;
    let guard_ok = snapshot
        .status
        .as_ref()
        .and_then(|s| s.route_protection.as_ref())
        .is_some_and(|rp| rp.enabled);
    if guard_ok {
        keycap(&view, l.route_guard_on, kx, k_y, theme);
    } else {
        let pref_txt = match snapshot.preference {
            Preference::Automatic => l.mode_automatic,
            Preference::On => l.mode_always_on,
            Preference::Off => l.mode_off,
        };
        keycap(&view, pref_txt, kx, k_y, theme);
    }

    let state_pill_txt = if switching {
        l.proxy_switching
    } else if snapshot.proxy {
        l.proxy_on
    } else if snapshot.mode == "direct" && snapshot.net_state == "open" {
        l.direct_online
    } else {
        l.proxy_off
    };
    let state_pill_w = (text_width(&view, state_pill_txt, 9.5, true, true) + 14.).min(86.);
    pill(
        &view,
        state_pill_txt,
        rect(
            PANEL_WIDTH - PANEL_PAD - 14. - state_pill_w,
            y + 15.,
            state_pill_w,
            18.,
        ),
        &circle_color,
        9.5,
        true,
    );

    let live_down = snapshot
        .status
        .as_ref()
        .map(Status::live_down_mbps)
        .unwrap_or(0.);
    let live_up = snapshot
        .status
        .as_ref()
        .map(Status::live_up_mbps)
        .unwrap_or(0.);
    let rate_text = if live_down >= 0.05 || live_up >= 0.05 {
        format!("↓ {:.1} · ↑ {:.1}", live_down, live_up)
    } else if snapshot.daemon {
        l.socks_badge.to_string()
    } else {
        "Daemon off".into()
    };
    let rate_lbl = single_label(
        &view,
        &rate_text,
        rect(PANEL_WIDTH - PANEL_PAD - 122., y + 41., 108., 15.),
        10.5,
        true,
        true,
    );
    rate_lbl.setFont(Some(&mono_num_font(10.5, true)));
    rate_lbl.setAlignment(NSTextAlignment::Right);

    // Full-card interactive button overlay (preserves tag == 1 contract & accessible click target).
    let toggle = button(
        &view,
        "",
        rect(PANEL_PAD, y, CONTENT_WIDTH, hero_h),
        ACTION_PROXY_TOGGLE,
        target,
        !switching,
    );
    toggle.setBordered(false);
    toggle.setTransparent(true);
    toggle.setAutoresizingMask(NSAutoresizingMaskOptions::ViewNotSizable);
    toggle.setAccessibilityLabel(Some(ns_string!("Proxy")));
    unsafe {
        toggle.setTarget(target.map(|t| t as &AnyObject));
        toggle.setAction(Some(sel!(action:)));
    }
    toggle.setToolTip(Some(&NSString::from_str(if snapshot.proxy {
        l.click_to_pause
    } else {
        l.click_to_enable
    })));
    y += hero_h + 10.;

    // 2. Conditional Alert Card (message, cooldown recovery, or captive portal)
    if let Some(msg) = snapshot
        .message
        .as_deref()
        .or_else(|| snapshot.network_hint(opts.lang))
    {
        let mh = compact_height(&view, msg, CONTENT_WIDTH - 24., 10.5, false);
        card(
            &view,
            rect(PANEL_PAD, y, CONTENT_WIDTH, mh + 14.),
            theme,
            10.,
        );
        let mut my = y + 7.;
        compact_label_with_height(
            &view,
            msg,
            PANEL_PAD + 12.,
            &mut my,
            CONTENT_WIDTH - 24.,
            mh,
            10.5,
            false,
            true,
        );
        y += mh + 24.;
    }
    if !snapshot.proxy
        && snapshot.retry_after > 0.
        && !matches!(snapshot.mode.as_str(), "manual-off" | "captive")
    {
        let r_txt = retry_text_in(snapshot.retry_after, opts.lang);
        let rh = compact_height(&view, &r_txt, CONTENT_WIDTH - 130., 10.5, false);
        let box_h = rh.max(26.) + 18.;
        surface(
            &view,
            rect(PANEL_PAD, y, CONTENT_WIDTH, box_h),
            theme.warn.colorWithAlphaComponent(0.12),
            11.,
            Some(theme.warn.colorWithAlphaComponent(0.32)),
            0.75,
        );
        let mut ry = y + 9.;
        compact_label_with_height(
            &view,
            &r_txt,
            PANEL_PAD + 12.,
            &mut ry,
            CONTENT_WIDTH - 134.,
            rh,
            10.5,
            false,
            false,
        );
        soft_button(
            &view,
            l.retry_now,
            "arrow.clockwise",
            rect(
                PANEL_WIDTH - PANEL_PAD - 108.,
                y + (box_h - 26.) / 2.,
                96.,
                26.,
            ),
            ACTION_PROXY_RETRY,
            target,
            theme.brand.clone(),
            true,
            !switching,
            false,
            Some(theme.brand.colorWithAlphaComponent(0.3)),
        );
        y += box_h + 10.;
    } else if snapshot.mode == "captive" {
        soft_button(
            &view,
            l.wifi_login,
            "wifi",
            rect(PANEL_PAD, y, CONTENT_WIDTH, 30.),
            ACTION_WIFI_LOGIN,
            target,
            theme.warn.clone(),
            true,
            true,
            true,
            Some(theme.warn.colorWithAlphaComponent(0.32)),
        );
        y += 40.;
    }

    // 3. Flow-style Horizontal StatsStrip with Hairline Dividers
    let (up, down, session_main, session_sub) = snapshot
        .status
        .as_ref()
        .filter(|s| s.telemetry.is_some())
        .map(|s| {
            let up = bytes(s.ifaces.iter().map(|i| i.up_bytes.unwrap_or(0)).sum());
            let down = bytes(s.ifaces.iter().map(|i| i.down_bytes.unwrap_or(0)).sum());
            let t = s.telemetry.as_ref().unwrap();
            let dur = chrono::DateTime::parse_from_rfc3339(&t.started_at)
                .ok()
                .map(|start| {
                    let secs = (chrono::Utc::now() - start.with_timezone(&chrono::Utc))
                        .num_seconds()
                        .max(0);
                    if secs >= 3600 {
                        format!("{}h{}m", secs / 3600, secs % 3600 / 60)
                    } else {
                        format!("{}m", secs / 60)
                    }
                })
                .unwrap_or_else(|| "-".into());
            let rate = if t.attempts > 0 {
                format!("{}/{} ok", t.successes, t.attempts)
            } else {
                l.session.to_lowercase()
            };
            (up, down, dur, rate)
        })
        .unwrap_or_else(|| {
            (
                "0B".into(),
                "0B".into(),
                "-".into(),
                l.session.to_lowercase(),
            )
        });

    let strip_h = 54.;
    card(
        &view,
        rect(PANEL_PAD, y, CONTENT_WIDTH, strip_h),
        theme,
        12.,
    );
    let col_w = CONTENT_WIDTH / 3.;
    for (idx, (icon, val, cap, col)) in [
        (
            "arrow.up.circle.fill",
            up,
            l.upload.to_string(),
            theme.brand.clone(),
        ),
        (
            "arrow.down.circle.fill",
            down,
            l.download.to_string(),
            theme.ok.clone(),
        ),
        (
            "clock.fill",
            session_main,
            session_sub,
            NSColor::secondaryLabelColor(),
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let cx = PANEL_PAD + idx as f64 * col_w;
        if idx > 0 {
            surface(
                &view,
                rect(cx, y + 13., 1., strip_h - 26.),
                theme.hairline.clone(),
                0.,
                None,
                0.,
            );
        }
        symbol(&view, icon, rect(cx + 12., y + 14., 13., 13.), &col);
        let v_lbl = single_label(
            &view,
            &val,
            rect(cx + 30., y + 11., col_w - 36., 17.),
            13.,
            true,
            false,
        );
        v_lbl.setFont(Some(&mono_num_font(13., true)));
        let c_lbl = single_label(
            &view,
            &cap,
            rect(cx + 12., y + 31., col_w - 20., 13.),
            9.5,
            false,
            true,
        );
        c_lbl.setTextColor(Some(&NSColor::tertiaryLabelColor()));
    }
    y += strip_h + 10.;

    // 4. Visual Multi-Link Traffic Split Card
    let split_top = y;
    let rows_count = links.len().max(1);
    let card_h = 44. + rows_count as f64 * 25. + 8.;
    card(
        &view,
        rect(PANEL_PAD, split_top, CONTENT_WIDTH, card_h),
        theme,
        12.,
    );

    let hdr = single_label(
        &view,
        l.live_traffic_split,
        rect(PANEL_PAD + 14., split_top + 11., 180., 14.),
        9.5,
        true,
        true,
    );
    hdr.setTextColor(Some(&NSColor::tertiaryLabelColor()));

    let right_hdr = single_label(
        &view,
        &format!("{healthy}/{} {}", links.len(), l.verified_links_of),
        rect(PANEL_WIDTH - PANEL_PAD - 124., split_top + 11., 110., 14.),
        10.,
        true,
        true,
    );
    right_hdr.setAlignment(NSTextAlignment::Right);
    right_hdr.setFont(Some(&mono_num_font(10., true)));

    let bar_x = PANEL_PAD + 14.;
    let bar_w = CONTENT_WIDTH - 28.;
    let bar_y = split_top + 30.;
    surface(
        &view,
        rect(bar_x, bar_y, bar_w, 7.),
        theme.track_fill.clone(),
        3.5,
        None,
        0.,
    );

    if links.is_empty() {
        let empty = single_label(
            &view,
            l.no_links_detected,
            rect(bar_x, bar_y + 14., bar_w, 16.),
            11.,
            false,
            true,
        );
        empty.setToolTip(Some(&NSString::from_str(l.no_links_hint)));
    } else {
        let shares: Vec<f64> = {
            let sum: f64 = links
                .iter()
                .map(|lk| lk.bytes_share_pct.or(lk.share_pct).unwrap_or(0.).max(0.))
                .sum();
            if sum > 0. {
                links
                    .iter()
                    .map(|lk| lk.bytes_share_pct.or(lk.share_pct).unwrap_or(0.).max(0.) / sum)
                    .collect()
            } else {
                let eq = 1. / links.len() as f64;
                vec![eq; links.len()]
            }
        };
        let mut sx = bar_x;
        let gap = if links.len() > 1 { 2. } else { 0. };
        let avail_w = bar_w - gap * (links.len().saturating_sub(1)) as f64;
        for (idx, frac) in shares.iter().enumerate().filter(|_| healthy > 0) {
            let seg_w = (avail_w * frac).max(4.);
            let swatch = if links[idx].quarantined {
                theme.danger.clone()
            } else {
                theme.link_swatch(idx)
            };
            surface(&view, rect(sx, bar_y, seg_w, 7.), swatch, 3.5, None, 0.);
            sx += seg_w + gap;
        }

        let mut ry = bar_y + 15.;
        for (idx, link) in links.iter().enumerate() {
            let swatch = if link.quarantined {
                theme.danger.clone()
            } else if !link.healthy() {
                theme.warn.clone()
            } else {
                theme.link_swatch(idx)
            };
            surface(&view, rect(bar_x, ry + 5., 7., 7.), swatch, 3.5, None, 0.);
            single_label(
                &view,
                link.port(),
                rect(bar_x + 14., ry, 145., 17.),
                11.5,
                true,
                false,
            );
            let share_txt = format!("{:.0}%", shares[idx] * 100.);
            let metric_txt = if link.wifi_timed_out() {
                "Timeout".to_string()
            } else if link.quarantined {
                l.status_excluded.to_string()
            } else if healthy == 0 {
                l.measuring.to_string()
            } else if link.rtt_ms > 0. {
                let cap_hint = link
                    .down_mbps
                    .filter(|v| *v >= 0.05)
                    .map(|v| format!(" · {}", format_mbps(v)))
                    .or_else(|| {
                        link.down_bw_mbps
                            .filter(|v| link.down_bandwidth_known != Some(false) && *v > 0.)
                            .map(|v| format!(" · ↓{v:.0}"))
                    })
                    .unwrap_or_default();
                format!("{:.0}ms{cap_hint} · {share_txt}", link.rtt_ms)
            } else {
                format!("{} · {share_txt}", l.measuring)
            };
            let m_lbl = single_label(
                &view,
                &metric_txt,
                rect(bar_x + 150., ry + 1., bar_w - 150., 16.),
                10.5,
                false,
                true,
            );
            m_lbl.setFont(Some(&mono_num_font(10.5, false)));
            m_lbl.setAlignment(NSTextAlignment::Right);
            ry += 24.;
        }
    }
    y = split_top + card_h + 10.;

    // 4. Call Shield & Resilience Card
    let cs = snapshot
        .status
        .as_ref()
        .and_then(|s| s.call_shield.as_ref());
    let cs_mode = cs.map(|c| c.mode.as_str()).unwrap_or("auto");
    let cs_active = cs.is_some_and(|c| c.active);
    let cs_h = 82.;
    card(&view, rect(PANEL_PAD, y, CONTENT_WIDTH, cs_h), theme, 12.);
    symbol(
        &view,
        "phone.badge.checkmark",
        rect(PANEL_PAD + 14., y + 12., 14., 14.),
        if cs_active { &theme.ok } else { &theme.brand },
    );
    single_label(
        &view,
        l.cs_title,
        rect(PANEL_PAD + 34., y + 11., 140., 16.),
        11.5,
        true,
        false,
    );
    let cs_chip_w = 46.;
    let cs_gap = 5.;
    let cs_group_x = PANEL_WIDTH - PANEL_PAD - 14. - (cs_chip_w * 3. + cs_gap * 2.);
    for (idx, (mode_val, tag, lbl)) in [
        ("auto", ACTION_CS_AUTO, l.cs_mode_auto),
        ("on", ACTION_CS_ON, l.cs_mode_on),
        ("off", ACTION_CS_OFF, l.cs_mode_off),
    ]
    .into_iter()
    .enumerate()
    {
        chip_button(
            &view,
            lbl,
            rect(
                cs_group_x + idx as f64 * (cs_chip_w + cs_gap),
                y + 8.,
                cs_chip_w,
                22.,
            ),
            tag,
            target,
            cs_mode == mode_val,
            theme,
        );
    }
    let cs_sub = if cs_active {
        let who = cs
            .map(|c| {
                if !c.detected_apps.is_empty() {
                    c.detected_apps.join(", ")
                } else if c.mic_active {
                    "Mic".into()
                } else {
                    l.cs_mode_on.into()
                }
            })
            .unwrap_or_default();
        format!("{} ({who})", l.cs_sub_active)
    } else if cs_mode == "off" {
        l.cs_sub_off.into()
    } else {
        l.cs_sub_auto.into()
    };
    single_label(
        &view,
        &cs_sub,
        rect(PANEL_PAD + 14., y + 35., CONTENT_WIDTH - 28., 15.),
        10.5,
        false,
        true,
    );

    let best_rpm_txt = links
        .iter()
        .filter(|lk| lk.healthy() && (lk.rpm > 0 || !lk.bufferbloat_grade.is_empty()))
        .max_by_key(|lk| lk.rpm)
        .map(|lk| {
            if lk.bufferbloat_grade.is_empty() {
                format!("{} · {} RPM", l.link_rpm_label, lk.rpm)
            } else {
                format!(
                    "{} {} · {} RPM",
                    l.link_rpm_label, lk.bufferbloat_grade, lk.rpm
                )
            }
        })
        .unwrap_or_else(|| format!("{}: --", l.link_rpm_label));
    let rpm_lbl = single_label(
        &view,
        &best_rpm_txt,
        rect(PANEL_PAD + 14., y + 57., 180., 15.),
        10.,
        true,
        false,
    );
    rpm_lbl.setFont(Some(&mono_num_font(10., true)));
    let rec_today = snapshot
        .status
        .as_ref()
        .map(|s| s.recovered_today)
        .unwrap_or(0);
    let hedge_today = snapshot
        .status
        .as_ref()
        .map(|s| s.hedge_wins_today)
        .unwrap_or(0);
    let res_lbl = single_label(
        &view,
        &format!(
            "{} {rec_today} · {} {hedge_today}",
            l.res_recovered_label, l.res_hedged_label
        ),
        rect(PANEL_PAD + 186., y + 57., CONTENT_WIDTH - 200., 15.),
        10.,
        false,
        true,
    );
    res_lbl.setFont(Some(&mono_num_font(10., false)));
    res_lbl.setAlignment(NSTextAlignment::Right);
    y += cs_h + 10.;

    // 5. Aggregate Speedtest Card
    let st = snapshot.speedtest.as_ref();
    let st_running = st.is_some_and(|v| v.state == "running");
    let st_failed = st.is_some_and(|v| v.state == "failed");
    let st_cancelled = st.is_some_and(|v| v.state == "cancelled");
    let st_completed = st.is_some_and(|v| v.state == "completed" && v.aggregate_mbps > 0.);
    let st_has_md = st_completed && st.is_some_and(|v| !v.markdown_card.is_empty());

    let st_sub_line: Option<String> = if st_running {
        st.filter(|v| {
            v.links.iter().any(|lk| {
                lk.single_mbps > 0.05 || lk.aggregate_mbps > 0.05 || lk.upload_mbps > 0.05
            })
        })
        .map(|v| {
            v.links
                .iter()
                .take(3)
                .map(|lk| {
                    let down = if lk.aggregate_mbps > 0.05 {
                        lk.aggregate_mbps
                    } else {
                        lk.single_mbps
                    };
                    if lk.upload_mbps > 0.05 {
                        format!("{} ↓{:.1} ↑{:.1}", lk.label, down, lk.upload_mbps)
                    } else {
                        format!("{} {:.1} Mbps", lk.label, down)
                    }
                })
                .collect::<Vec<_>>()
                .join(" · ")
        })
    } else if st_failed {
        st.and_then(|v| {
            let per_link = v
                .links
                .iter()
                .take(2)
                .filter_map(|lk| {
                    lk.error
                        .as_deref()
                        .filter(|e| !e.is_empty())
                        .map(|e| format!("{}: {e}", lk.label))
                })
                .collect::<Vec<_>>()
                .join(" · ");
            if !per_link.is_empty() {
                Some(per_link)
            } else {
                v.error.clone()
            }
        })
    } else if st_completed {
        st.and_then(|v| {
            if v.links.len() == 1 {
                let lk = &v.links[0];
                let mut parts = vec![lk.label.clone()];
                if !lk.bufferbloat_grade.is_empty() {
                    parts.push(format!("{} · {} RPM", lk.bufferbloat_grade, lk.rpm));
                } else if lk.rpm > 0 {
                    parts.push(format!("{} RPM", lk.rpm));
                }
                if lk.idle_rtt_ms > 0. && lk.loaded_rtt_ms > 0. {
                    parts.push(format!(
                        "{:.0} -> {:.0} ms",
                        lk.idle_rtt_ms, lk.loaded_rtt_ms
                    ));
                } else if lk.idle_rtt_ms > 0. {
                    parts.push(format!("{:.0} ms", lk.idle_rtt_ms));
                }
                Some(parts.join(" · "))
            } else if !v.links.is_empty() {
                let line = v
                    .links
                    .iter()
                    .take(3)
                    .map(|lk| {
                        if let Some(err) = lk.error.as_deref().filter(|_| lk.single_mbps <= 0.0) {
                            format!("{}: {err}", lk.label)
                        } else {
                            let down = if lk.aggregate_mbps > 0.05 {
                                lk.aggregate_mbps
                            } else {
                                lk.single_mbps
                            };
                            let grade = if lk.bufferbloat_grade.is_empty() {
                                String::new()
                            } else {
                                format!(" ({})", lk.bufferbloat_grade)
                            };
                            format!("{} {:.1} Mbps{grade}", lk.label, down)
                        }
                    })
                    .collect::<Vec<_>>()
                    .join(" · ");
                (!line.is_empty()).then_some(line)
            } else {
                None
            }
        })
    } else {
        None
    };

    let st_h = if st_running {
        if st_sub_line.is_some() { 86. } else { 70. }
    } else if st_sub_line.is_some() {
        80.
    } else {
        62.
    };
    card(&view, rect(PANEL_PAD, y, CONTENT_WIDTH, st_h), theme, 12.);
    let st_icon_col = if st_failed {
        &theme.danger
    } else if st_cancelled {
        &theme.warn
    } else if st_completed {
        &theme.ok
    } else {
        &theme.brand
    };
    symbol(
        &view,
        "speedometer",
        rect(PANEL_PAD + 14., y + 12., 14., 14.),
        st_icon_col,
    );
    single_label(
        &view,
        l.speedtest_title,
        rect(PANEL_PAD + 34., y + 11., 144., 16.),
        11.5,
        true,
        false,
    );
    if st_has_md {
        chip_button(
            &view,
            l.speedtest_copy_md,
            rect(
                PANEL_WIDTH - PANEL_PAD - 14. - 74. - 6. - 88.,
                y + 8.,
                88.,
                22.,
            ),
            ACTION_SPEEDTEST_COPY,
            target,
            false,
            theme,
        );
    }
    chip_button(
        &view,
        if st_running {
            l.speedtest_cancel
        } else if st_failed {
            l.speedtest_retry
        } else {
            l.speedtest_run
        },
        rect(PANEL_WIDTH - PANEL_PAD - 14. - 74., y + 8., 74., 22.),
        ACTION_SPEEDTEST_TOGGLE,
        target,
        st_running,
        theme,
    );

    let st_headline = if st_running {
        let v = st.unwrap();
        let stage_txt = match v.stage.as_str() {
            "single" => l.speedtest_stage_single,
            "aggregate" => l.speedtest_stage_aggregate,
            "upload" => l.speedtest_stage_upload,
            _ => l.speedtest_running,
        };
        let iface_label = v.current_iface.as_deref().map(|ifn| {
            v.links
                .iter()
                .find(|lk| lk.iface == ifn)
                .map(|lk| lk.label.as_str())
                .unwrap_or(ifn)
        });
        let live_rate = match v.stage.as_str() {
            "upload" if v.aggregate_upload_mbps > 0.05 => {
                format!(" · ↑ {:.1} Mbps", v.aggregate_upload_mbps)
            }
            "aggregate" if v.aggregate_mbps > 0.05 => {
                format!(" · ↓ {:.1} Mbps", v.aggregate_mbps)
            }
            "single" => v
                .current_iface
                .as_deref()
                .and_then(|ifn| v.links.iter().find(|lk| lk.iface == ifn))
                .filter(|lk| lk.single_mbps > 0.05)
                .map(|lk| format!(" · ↓ {:.1} Mbps", lk.single_mbps))
                .unwrap_or_default(),
            _ => String::new(),
        };
        match iface_label {
            Some(lbl) => format!("{stage_txt} ({lbl}){live_rate}"),
            None => format!("{stage_txt}{live_rate}"),
        }
    } else if st_failed {
        l.speedtest_failed.to_string()
    } else if st_cancelled {
        l.speedtest_cancelled.to_string()
    } else if let Some(v) = st.filter(|_| st_completed) {
        let multi = v.links.len() >= 2;
        let factor = if multi {
            v.speedup_factor
                .map(|f| format!(" ({f:.2}x)"))
                .unwrap_or_default()
        } else {
            String::new()
        };
        let upload = if v.aggregate_upload_mbps > 0.05 {
            format!(" · ↑ {:.1} Mbps", v.aggregate_upload_mbps)
        } else {
            String::new()
        };
        format!("↓ {:.1} Mbps{factor}{upload}", v.aggregate_mbps)
    } else {
        l.speedtest_idle_hint.to_string()
    };

    let st_hl_y = if st_running { y + 34. } else { y + 36. };
    let st_hl_bold = st_completed || st_failed || st_running;
    let st_hl = single_label(
        &view,
        &st_headline,
        rect(PANEL_PAD + 14., st_hl_y, CONTENT_WIDTH - 28., 16.),
        if st_completed { 11. } else { 10.5 },
        st_hl_bold,
        !st_hl_bold && !st_cancelled,
    );
    if st_completed || st_running {
        st_hl.setFont(Some(&mono_num_font(
            if st_completed { 11. } else { 10.5 },
            true,
        )));
    }
    if st_failed {
        st_hl.setTextColor(Some(&theme.danger));
    } else if st_cancelled {
        st_hl.setTextColor(Some(&theme.warn));
    }
    if let Some(provider) = st
        .and_then(|v| v.provider.as_deref())
        .filter(|p| !p.is_empty())
    {
        st_hl.setToolTip(Some(&NSString::from_str(&format!("Provider: {provider}"))));
    }

    if st_running {
        let track_x = PANEL_PAD + 14.;
        let track_w = CONTENT_WIDTH - 28.;
        let track_y = y + 54.;
        let pct = st.map(|v| v.progress_pct).unwrap_or(5).clamp(4, 100) as f64 / 100.;
        surface(
            &view,
            rect(track_x, track_y, track_w, 5.),
            theme.track_fill.clone(),
            2.5,
            None,
            0.,
        );
        surface(
            &view,
            rect(track_x, track_y, (track_w * pct).max(10.), 5.),
            theme.brand.clone(),
            2.5,
            None,
            0.,
        );
    }

    if let Some(sub) = st_sub_line {
        let sub_y = if st_running { y + 64. } else { y + 56. };
        let sl = single_label(
            &view,
            &sub,
            rect(PANEL_PAD + 14., sub_y, CONTENT_WIDTH - 28., 15.),
            10.,
            false,
            true,
        );
        sl.setFont(Some(&mono_num_font(10., false)));
        sl.setToolTip(Some(&NSString::from_str(&sub)));
    }
    y += st_h + 10.;
    view.setFrameSize(NSSize::new(PANEL_WIDTH, y));
    view
}

fn build_links_tab(
    mtm: MainThreadMarker,
    snapshot: &Snapshot,
    opts: &PanelRenderOptions<'_>,
    theme: &Theme,
    target: Option<&Delegate>,
) -> Retained<FlippedView> {
    let l = tr(opts.lang);
    let view = FlippedView::new(mtm, rect(0., 0., PANEL_WIDTH, 900.));
    let links = snapshot
        .status
        .as_ref()
        .map(Status::active)
        .unwrap_or_default();
    let mut y = 2.;

    if links.is_empty() {
        card(&view, rect(PANEL_PAD, y, CONTENT_WIDTH, 66.), theme, 12.);
        let mut cy = y + 14.;
        compact_label(
            &view,
            l.no_links_detected,
            PANEL_PAD + 14.,
            &mut cy,
            CONTENT_WIDTH - 28.,
            12.,
            true,
            false,
        );
        compact_label(
            &view,
            l.no_links_hint,
            PANEL_PAD + 14.,
            &mut cy,
            CONTENT_WIDTH - 28.,
            10.5,
            false,
            true,
        );
        y += 76.;
    }

    for (idx, link) in links.iter().enumerate() {
        let top = y;
        let (badge_txt, badge_color) = if link.quarantined {
            (l.status_excluded, theme.danger.clone())
        } else if !link.healthy()
            && matches!(link.health.as_str(), "recovering" | "suspect" | "probing")
        {
            (l.status_verifying, theme.warn.clone())
        } else if link.standby {
            if link.automatic_eligible == Some(true) {
                (l.status_auto, theme.brand.clone())
            } else {
                (l.status_standby, theme.warn.clone())
            }
        } else {
            (l.status_active, theme.ok.clone())
        };

        let mut details = vec![];
        if link.rtt_ms > 0. {
            if let Some(j) = link.jitter_ms.filter(|v| *v > 0.5) {
                details.push(format!("{:.0}±{:.0}ms", link.rtt_ms, j));
            } else {
                details.push(format!("{:.0}ms", link.rtt_ms));
            }
        }
        if link.loss > 0. {
            details.push(format!("{:.0}%", link.loss * 100.));
        }
        if let Some(share) = link.bytes_share_pct.or(link.share_pct) {
            details.push(format!("{share:.0}%"));
        }
        let detail = if details.is_empty() {
            l.measuring.into()
        } else {
            details.join(" · ")
        };

        let mut rows = vec![];
        if let Some(cap) = link.capacity_in(opts.lang) {
            rows.push(cap);
        }
        if link.idle_rtt_ms > 0. || link.rpm > 0 || !link.bufferbloat_grade.is_empty() {
            if link.loaded_rtt_ms > 0. && !link.bufferbloat_grade.is_empty() {
                rows.push(format!(
                    "{}: {} · {} RPM · RTT {:.0} -> {:.0} ms",
                    l.link_rpm_label,
                    link.bufferbloat_grade,
                    link.rpm,
                    link.idle_rtt_ms,
                    link.loaded_rtt_ms
                ));
            } else if link.idle_rtt_ms > 0. {
                rows.push(format!(
                    "{}: {} RPM · RTT {:.0} ms",
                    l.link_rpm_label, link.rpm, link.idle_rtt_ms
                ));
            } else {
                rows.push(format!("{}: {} RPM", l.link_rpm_label, link.rpm));
            }
        }
        let live_d = link.down_mbps.unwrap_or(0.);
        let live_u = link.up_mbps.unwrap_or(0.);
        let flows = link.active_flows.unwrap_or(0);
        if live_d >= 0.05 || live_u >= 0.05 || flows > 0 {
            rows.push(format!(
                "Live ↓ {} · ↑ {} · {} {}",
                format_mbps(live_d),
                format_mbps(live_u),
                flows,
                l.flows_label
            ));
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
        let budget_info = snapshot
            .status
            .as_ref()
            .and_then(|s| s.budgets.as_ref())
            .and_then(|b| b.interfaces.get(&link.name))
            .filter(|b| b.daily_limit_bytes.is_some() || b.monthly_limit_bytes.is_some());
        if let Some(b) = budget_info {
            let (used, limit, pct) = if let Some(d_lim) = b.daily_limit_bytes {
                (b.daily_used_bytes, d_lim, b.daily_pct.unwrap_or(0.))
            } else {
                (
                    b.period_used_bytes,
                    b.monthly_limit_bytes.unwrap_or(0),
                    b.monthly_pct.unwrap_or(0.),
                )
            };
            rows.push(format!(
                "{}: {} / {} ({:.0}%)",
                l.link_budget_label,
                bytes(used),
                bytes(limit),
                pct
            ));
        }
        if let Some(ev) = link.evidence_in(opts.lang) {
            rows.push(ev);
        }
        if let Some(err) = link.probe_error_in(opts.lang) {
            rows.push(err);
        }

        let row_heights: Vec<(String, f64)> = rows
            .into_iter()
            .map(|text| {
                let h = compact_height(&view, &text, CONTENT_WIDTH - 28., 10., false);
                (text, h)
            })
            .collect();
        let budget_bar_h = if budget_info.is_some() { 10. } else { 0. };
        let height =
            34. + row_heights.iter().map(|(_, h)| h + 3.).sum::<f64>() + budget_bar_h + 12.;
        card(
            &view,
            rect(PANEL_PAD, top, CONTENT_WIDTH, height),
            theme,
            12.,
        );

        surface(
            &view,
            rect(PANEL_PAD + 14., top + 14., 7., 7.),
            if link.quarantined {
                theme.danger.clone()
            } else if !link.healthy() {
                theme.warn.clone()
            } else {
                theme.link_swatch(idx)
            },
            3.5,
            None,
            0.,
        );

        let detail_w = text_width(&view, &detail, 10.5, true, true).min(155.);
        let detail_x = PANEL_WIDTH - PANEL_PAD - 14. - detail_w;
        let badge_w = text_width(&view, badge_txt, 9., true, true) + 12.;
        let max_title_w = (detail_x - (PANEL_PAD + 28.) - badge_w - 8.).max(32.);
        let title_w = text_width(&view, link.port(), 12., true, false).min(max_title_w);
        single_label(
            &view,
            link.port(),
            rect(PANEL_PAD + 27., top + 8., title_w, 18.),
            12.,
            true,
            false,
        );
        pill(
            &view,
            badge_txt,
            rect(PANEL_PAD + 27. + title_w + 6., top + 9., badge_w, 16.),
            &badge_color,
            9.,
            false,
        );
        let detail_field = single_label(
            &view,
            &detail,
            rect(detail_x, top + 9., detail_w, 16.),
            10.5,
            true,
            true,
        );
        detail_field.setFont(Some(&mono_num_font(10.5, true)));
        detail_field.setAlignment(NSTextAlignment::Right);

        let mut row_y = top + 30.;
        for (text, h) in row_heights {
            compact_label_with_height(
                &view,
                &text,
                PANEL_PAD + 14.,
                &mut row_y,
                CONTENT_WIDTH - 28.,
                h,
                10.,
                false,
                true,
            );
        }
        if let Some(b) = budget_info {
            let pct = b.daily_pct.or(b.monthly_pct).unwrap_or(0.) / 100.;
            let b_color = match b.stage.as_str() {
                "critical_only" => &theme.danger,
                "pause_bulk" | "warn" => &theme.warn,
                _ => &theme.brand,
            };
            quality_bar(
                &view,
                rect(PANEL_PAD + 14., top + height - 18., CONTENT_WIDTH - 28., 4.),
                pct,
                b_color,
            );
        }
        let q = link.quality();
        let q_color = if link.quarantined || q < 0.4 {
            &theme.danger
        } else if q < 0.7 || !link.healthy() {
            &theme.warn
        } else {
            &theme.ok
        };
        quality_bar(
            &view,
            rect(PANEL_PAD + 14., top + height - 10., CONTENT_WIDTH - 28., 4.),
            q,
            q_color,
        );
        y = top + height + 8.;
    }

    y += 2.;
    let half_w = (CONTENT_WIDTH - 8.) / 2.;
    soft_button(
        &view,
        l.recheck,
        "arrow.clockwise",
        rect(PANEL_PAD, y, half_w, 28.),
        ACTION_RECHECK,
        target,
        theme.brand.clone(),
        snapshot.daemon,
        true,
        false,
        Some(theme.brand.colorWithAlphaComponent(0.24)),
    );
    soft_button(
        &view,
        l.wifi_login,
        "wifi",
        rect(PANEL_PAD + half_w + 8., y, half_w, 28.),
        ACTION_WIFI_LOGIN,
        target,
        theme.brand.clone(),
        false,
        true,
        false,
        Some(theme.brand.colorWithAlphaComponent(0.18)),
    );
    y += 38.;
    view.setFrameSize(NSSize::new(PANEL_WIDTH, y));
    view
}

#[allow(clippy::too_many_arguments)]
fn build_settings_tab(
    mtm: MainThreadMarker,
    snapshot: &Snapshot,
    auto: bool,
    portal_status: &str,
    opts: &PanelRenderOptions<'_>,
    theme: &Theme,
    target: Option<&Delegate>,
) -> Retained<FlippedView> {
    let l = tr(opts.lang);
    let view = FlippedView::new(mtm, rect(0., 0., PANEL_WIDTH, 700.));
    let mut y = 2.;

    // Card 1: Proxy Automation Mode
    let help_txt = match snapshot.preference {
        Preference::Automatic => l.mode_help_auto,
        Preference::On => l.mode_help_on,
        Preference::Off => l.mode_help_off,
    };
    let help_h = compact_height(&view, help_txt, CONTENT_WIDTH - 28., 10., false);
    let c1_h = 70. + help_h + 10.;
    card(&view, rect(PANEL_PAD, y, CONTENT_WIDTH, c1_h), theme, 12.);
    symbol(
        &view,
        "shield.lefthalf.filled",
        rect(PANEL_PAD + 14., y + 12., 14., 14.),
        &theme.brand,
    );
    single_label(
        &view,
        l.card_proxy_mode,
        rect(PANEL_PAD + 34., y + 11., 220., 16.),
        11.5,
        true,
        false,
    );
    let chip_w = (CONTENT_WIDTH - 40.) / 3.;
    for (idx, (pref, tag, label_txt)) in [
        (Preference::Automatic, ACTION_PREF_AUTO, l.mode_automatic),
        (Preference::On, ACTION_PREF_ON, l.mode_always_on),
        (Preference::Off, ACTION_PREF_OFF, l.mode_off),
    ]
    .into_iter()
    .enumerate()
    {
        chip_button(
            &view,
            label_txt,
            rect(
                PANEL_PAD + 14. + idx as f64 * (chip_w + 6.),
                y + 36.,
                chip_w,
                25.,
            ),
            tag,
            target,
            snapshot.preference == pref,
            theme,
        );
    }
    let mut hy = y + 68.;
    compact_label_with_height(
        &view,
        help_txt,
        PANEL_PAD + 14.,
        &mut hy,
        CONTENT_WIDTH - 28.,
        help_h,
        10.,
        false,
        true,
    );
    y += c1_h + 10.;

    // Card 2: Captive Portal
    let ps_h = compact_height(&view, portal_status, CONTENT_WIDTH - 28., 10., false);
    let c2_h = 68. + ps_h + 36.;
    card(&view, rect(PANEL_PAD, y, CONTENT_WIDTH, c2_h), theme, 12.);
    symbol(
        &view,
        "wifi",
        rect(PANEL_PAD + 14., y + 12., 14., 14.),
        &theme.brand,
    );
    single_label(
        &view,
        l.card_portal,
        rect(PANEL_PAD + 34., y + 11., 220., 16.),
        11.5,
        true,
        false,
    );
    single_label(
        &view,
        l.portal_auto_toggle,
        rect(PANEL_PAD + 14., y + 38., CONTENT_WIDTH - 74., 17.),
        11.,
        false,
        false,
    );
    let portal_toggle = NSSwitch::initWithFrame(
        NSSwitch::alloc(mtm),
        rect(PANEL_WIDTH - PANEL_PAD - 52., y + 35., 38., 24.),
    );
    portal_toggle.setControlSize(NSControlSize::Small);
    portal_toggle.setTag(ACTION_PORTAL_AUTO);
    portal_toggle.setState(if auto {
        NSControlStateValueOn
    } else {
        NSControlStateValueOff
    });
    portal_toggle.setAccessibilityLabel(Some(&NSString::from_str(l.portal_auto_toggle)));
    unsafe {
        portal_toggle.setTarget(target.map(|d| &***d));
        portal_toggle.setAction(Some(sel!(action:)));
    }
    view.addSubview(&portal_toggle);
    let mut py = y + 62.;
    compact_label_with_height(
        &view,
        portal_status,
        PANEL_PAD + 14.,
        &mut py,
        CONTENT_WIDTH - 28.,
        ps_h,
        10.,
        false,
        true,
    );
    soft_button(
        &view,
        l.portal_open_btn,
        "arrow.up.right",
        rect(PANEL_PAD + 14., y + c2_h - 36., CONTENT_WIDTH - 28., 26.),
        ACTION_WIFI_LOGIN,
        target,
        theme.brand.clone(),
        false,
        true,
        false,
        Some(theme.brand.colorWithAlphaComponent(0.20)),
    );
    y += c2_h + 10.;

    // Card 3: Language & Updates
    let update_note_h = opts
        .manual_update_note
        .map(|m| compact_height(&view, m, CONTENT_WIDTH - 28., 10., false) + 4.)
        .unwrap_or(0.);
    let c3_h = 136. + update_note_h;
    card(&view, rect(PANEL_PAD, y, CONTENT_WIDTH, c3_h), theme, 12.);
    symbol(
        &view,
        "gearshape.fill",
        rect(PANEL_PAD + 14., y + 12., 14., 14.),
        &theme.brand,
    );
    single_label(
        &view,
        l.card_app_updates,
        rect(PANEL_PAD + 34., y + 11., 220., 16.),
        11.5,
        true,
        false,
    );
    single_label(
        &view,
        l.lang_label,
        rect(PANEL_PAD + 14., y + 36., 120., 16.),
        10.5,
        false,
        true,
    );
    let lchip_w = 56.;
    for (idx, (kind, tag, txt)) in [
        (UiLanguage::Auto, ACTION_LANG_AUTO, l.lang_auto),
        (UiLanguage::En, ACTION_LANG_EN, "EN"),
        (UiLanguage::It, ACTION_LANG_IT, "IT"),
    ]
    .into_iter()
    .enumerate()
    {
        chip_button(
            &view,
            txt,
            rect(
                PANEL_WIDTH - PANEL_PAD - 14. - (3 - idx) as f64 * (lchip_w + 5.) + 5.,
                y + 33.,
                lchip_w,
                22.,
            ),
            tag,
            target,
            opts.lang_pref == kind,
            theme,
        );
    }
    single_label(
        &view,
        l.updates_daily_toggle,
        rect(PANEL_PAD + 14., y + 66., CONTENT_WIDTH - 74., 17.),
        11.,
        false,
        false,
    );
    let upd_toggle = NSSwitch::initWithFrame(
        NSSwitch::alloc(mtm),
        rect(PANEL_WIDTH - PANEL_PAD - 52., y + 63., 38., 24.),
    );
    upd_toggle.setControlSize(NSControlSize::Small);
    upd_toggle.setTag(ACTION_UPDATE_AUTO_DAILY);
    upd_toggle.setState(if opts.auto_check_updates {
        NSControlStateValueOn
    } else {
        NSControlStateValueOff
    });
    upd_toggle.setAccessibilityLabel(Some(&NSString::from_str(l.updates_daily_toggle)));
    unsafe {
        upd_toggle.setTarget(target.map(|d| &***d));
        upd_toggle.setAction(Some(sel!(action:)));
    }
    view.addSubview(&upd_toggle);

    soft_button(
        &view,
        l.check_updates_btn,
        "arrow.triangle.2.circlepath",
        rect(PANEL_PAD + 14., y + 95., 148., 26.),
        ACTION_UPDATE_CHECK_NOW,
        target,
        theme.brand.clone(),
        false,
        true,
        false,
        Some(theme.brand.colorWithAlphaComponent(0.20)),
    );
    let ver_info = single_label(
        &view,
        &format!("v{} · Rust + AppKit", env!("CARGO_PKG_VERSION")),
        rect(PANEL_PAD + 168., y + 101., CONTENT_WIDTH - 182., 15.),
        10.,
        false,
        true,
    );
    ver_info.setAlignment(NSTextAlignment::Right);
    ver_info.setFont(Some(&mono_num_font(10., false)));

    if let Some(note) = opts.manual_update_note {
        let mut ny = y + 128.;
        compact_label(
            &view,
            note,
            PANEL_PAD + 14.,
            &mut ny,
            CONTENT_WIDTH - 28.,
            10.,
            false,
            true,
        );
    }

    y += c3_h + 10.;

    // Card 4: Local Proxy & Shell Integration
    let c4_h = 148.;
    card(&view, rect(PANEL_PAD, y, CONTENT_WIDTH, c4_h), theme, 12.);
    symbol(
        &view,
        "network",
        rect(PANEL_PAD + 14., y + 12., 14., 14.),
        &theme.brand,
    );
    single_label(
        &view,
        l.settings_proxy_title,
        rect(PANEL_PAD + 34., y + 11., 240., 16.),
        11.5,
        true,
        false,
    );
    let socks_txt = snapshot
        .status
        .as_ref()
        .and_then(|s| s.socks_proxy.as_deref())
        .unwrap_or("127.0.0.1:1080");
    let http_txt = snapshot
        .status
        .as_ref()
        .and_then(|s| s.http_proxy.as_deref())
        .unwrap_or("127.0.0.1:8080");
    let proxy_lbl = single_label(
        &view,
        &format!("SOCKS5 {socks_txt} · HTTP {http_txt}"),
        rect(PANEL_PAD + 14., y + 34., CONTENT_WIDTH - 28., 15.),
        10.5,
        false,
        false,
    );
    proxy_lbl.setFont(Some(&mono_num_font(10.5, false)));
    let pac_lbl = single_label(
        &view,
        "PAC http://127.0.0.1:8473/proxy.pac",
        rect(PANEL_PAD + 14., y + 51., CONTENT_WIDTH - 28., 14.),
        10.,
        false,
        true,
    );
    pac_lbl.setFont(Some(&mono_num_font(10., false)));
    let copy_w = (CONTENT_WIDTH - 34.) / 2.;
    soft_button(
        &view,
        l.settings_copy_env,
        "terminal",
        rect(PANEL_PAD + 14., y + 70., copy_w, 24.),
        ACTION_COPY_SHELL_ENV,
        target,
        theme.brand.clone(),
        false,
        true,
        false,
        Some(theme.brand.colorWithAlphaComponent(0.20)),
    );
    soft_button(
        &view,
        l.settings_copy_pac,
        "doc.on.doc",
        rect(PANEL_PAD + 14. + copy_w + 6., y + 70., copy_w, 24.),
        ACTION_COPY_PAC,
        target,
        theme.brand.clone(),
        false,
        true,
        false,
        Some(theme.brand.colorWithAlphaComponent(0.20)),
    );
    soft_button(
        &view,
        l.settings_pair_ext,
        "puzzlepiece.extension",
        rect(PANEL_PAD + 14., y + 100., CONTENT_WIDTH - 28., 24.),
        ACTION_PAIR_EXTENSION,
        target,
        theme.brand.clone(),
        false,
        true,
        false,
        Some(theme.brand.colorWithAlphaComponent(0.20)),
    );
    single_label(
        &view,
        l.settings_ext_hint,
        rect(PANEL_PAD + 14., y + 128., CONTENT_WIDTH - 28., 14.),
        9.5,
        false,
        true,
    );
    y += c4_h + 10.;

    view.setFrameSize(NSSize::new(PANEL_WIDTH, y));
    view
}

fn preferred_wifi_iface(snapshot: &Snapshot) -> Option<String> {
    let ifaces = &snapshot.status.as_ref()?.ifaces;
    ifaces
        .iter()
        .find(|i| !i.cellular && i.hardware_port.to_ascii_lowercase().contains("wi-fi"))
        .or_else(|| ifaces.iter().find(|i| !i.cellular))
        .map(|i| i.name.clone())
}

fn build_rules_tab(
    mtm: MainThreadMarker,
    snapshot: &Snapshot,
    opts: &PanelRenderOptions<'_>,
    theme: &Theme,
    target: Option<&Delegate>,
) -> Retained<FlippedView> {
    let l = tr(opts.lang);
    let view = FlippedView::new(mtm, rect(0., 0., PANEL_WIDTH, 700.));
    let mut y = 2.;

    // Card 1: Wi-Fi Location Profile
    let ssid = snapshot
        .status
        .as_ref()
        .and_then(|s| s.ssid.as_deref())
        .filter(|s| !s.is_empty());
    let active_preset = snapshot
        .status
        .as_ref()
        .and_then(|s| s.active_profile_preset.as_deref());
    let c1_h = 98.;
    card(&view, rect(PANEL_PAD, y, CONTENT_WIDTH, c1_h), theme, 12.);
    symbol(
        &view,
        "wifi",
        rect(PANEL_PAD + 14., y + 12., 14., 14.),
        &theme.brand,
    );
    single_label(
        &view,
        l.rules_ssid_title,
        rect(PANEL_PAD + 34., y + 11., 180., 16.),
        11.5,
        true,
        false,
    );
    if let Some(ssid_name) = ssid {
        let pw = (text_width(&view, ssid_name, 9.5, true, true) + 14.).min(130.);
        pill(
            &view,
            ssid_name,
            rect(PANEL_WIDTH - PANEL_PAD - 14. - pw, y + 10., pw, 17.),
            &theme.brand,
            9.5,
            true,
        );
    }
    single_label(
        &view,
        if ssid.is_some() {
            l.rules_ssid_sub
        } else {
            l.rules_ssid_no_wifi
        },
        rect(PANEL_PAD + 14., y + 34., CONTENT_WIDTH - 28., 15.),
        10.,
        false,
        true,
    );
    let pchip_w = (CONTENT_WIDTH - 28. - 18.) / 4.;
    for (idx, (key, tag, title)) in [
        ("home", ACTION_PRESET_HOME, l.rules_preset_home),
        ("office", ACTION_PRESET_OFFICE, l.rules_preset_office),
        ("travel", ACTION_PRESET_TRAVEL, l.rules_preset_travel),
        ("roaming", ACTION_PRESET_ROAMING, l.rules_preset_roaming),
    ]
    .into_iter()
    .enumerate()
    {
        let btn = chip_button(
            &view,
            title,
            rect(
                PANEL_PAD + 14. + idx as f64 * (pchip_w + 6.),
                y + 58.,
                pchip_w,
                25.,
            ),
            tag,
            target,
            active_preset == Some(key),
            theme,
        );
        if ssid.is_none() {
            btn.setEnabled(false);
        }
    }
    y += c1_h + 10.;

    // Card 2: Cellular Daily Cap
    let c2_h = 94.;
    card(&view, rect(PANEL_PAD, y, CONTENT_WIDTH, c2_h), theme, 12.);
    symbol(
        &view,
        "antenna.radiowaves.left.and.right",
        rect(PANEL_PAD + 14., y + 12., 14., 14.),
        &theme.brand,
    );
    single_label(
        &view,
        l.rules_cap_title,
        rect(PANEL_PAD + 34., y + 11., 240., 16.),
        11.5,
        true,
        false,
    );
    single_label(
        &view,
        l.rules_cap_sub,
        rect(PANEL_PAD + 14., y + 34., CONTENT_WIDTH - 28., 15.),
        10.,
        false,
        true,
    );
    let gib = 1024_u64 * 1024 * 1024;
    let cchip_w = (CONTENT_WIDTH - 28. - 20.) / 5.;
    for (idx, (limit_bytes, tag, lbl)) in [
        (None, ACTION_CAP_OFF, l.rules_cap_off),
        (Some(gib), ACTION_CAP_1GB, "1 GB"),
        (Some(3 * gib), ACTION_CAP_3GB, "3 GB"),
        (Some(5 * gib), ACTION_CAP_5GB, "5 GB"),
        (Some(10 * gib), ACTION_CAP_10GB, "10 GB"),
    ]
    .into_iter()
    .enumerate()
    {
        chip_button(
            &view,
            lbl,
            rect(
                PANEL_PAD + 14. + idx as f64 * (cchip_w + 5.),
                y + 56.,
                cchip_w,
                24.,
            ),
            tag,
            target,
            snapshot.cellular_daily_limit_bytes == limit_bytes,
            theme,
        );
    }
    y += c2_h + 10.;

    // Card 3: Top Apps (Session)
    let wifi_iface_available = preferred_wifi_iface(snapshot).is_some();
    let apps: &[TopAppStat] = snapshot
        .status
        .as_ref()
        .and_then(|s| s.telemetry.as_ref())
        .map(|t| t.top_apps.as_slice())
        .unwrap_or(&[]);
    let visible_apps: Vec<&TopAppStat> = apps.iter().take(6).collect();
    let c3_h = if visible_apps.is_empty() {
        72.
    } else {
        38. + visible_apps.len() as f64 * 46. + 8.
    };
    card(&view, rect(PANEL_PAD, y, CONTENT_WIDTH, c3_h), theme, 12.);
    symbol(
        &view,
        "app.badge.checkmark",
        rect(PANEL_PAD + 14., y + 12., 14., 14.),
        &theme.brand,
    );
    single_label(
        &view,
        l.rules_apps_title,
        rect(PANEL_PAD + 34., y + 11., 240., 16.),
        11.5,
        true,
        false,
    );
    if visible_apps.is_empty() {
        single_label(
            &view,
            l.rules_apps_empty,
            rect(PANEL_PAD + 14., y + 40., CONTENT_WIDTH - 28., 16.),
            10.5,
            false,
            true,
        );
    } else {
        let chip_w = (CONTENT_WIDTH - 28. - 12.) / 3.;
        for (idx, app_stat) in visible_apps.iter().enumerate() {
            let ry = y + 36. + idx as f64 * 46.;
            single_label(
                &view,
                &app_stat.app,
                rect(PANEL_PAD + 14., ry + 2., 170., 15.),
                11.,
                true,
                false,
            );
            let stat_str = if app_stat.cellular_bytes > 0 {
                format!(
                    "{} · 5G {} · {}",
                    bytes(app_stat.total_bytes),
                    bytes(app_stat.cellular_bytes),
                    app_stat.connections
                )
            } else {
                format!("{} · {}", bytes(app_stat.total_bytes), app_stat.connections)
            };
            let st_lbl = single_label(
                &view,
                &stat_str,
                rect(PANEL_PAD + 186., ry + 3., CONTENT_WIDTH - 200., 14.),
                9.5,
                false,
                true,
            );
            st_lbl.setFont(Some(&mono_num_font(9.5, false)));
            st_lbl.setAlignment(NSTextAlignment::Right);
            let blocked = snapshot
                .blocked_cellular_apps
                .iter()
                .any(|a| a.eq_ignore_ascii_case(&app_stat.app));
            let pinned = snapshot
                .pinned_wifi_apps
                .iter()
                .any(|a| a.eq_ignore_ascii_case(&app_stat.app));
            let low_ping = snapshot
                .latency_priority_apps
                .iter()
                .any(|a| a.eq_ignore_ascii_case(&app_stat.app));
            chip_button(
                &view,
                l.rules_no_5g,
                rect(PANEL_PAD + 14., ry + 20., chip_w, 21.),
                30000 + idx as isize,
                target,
                blocked,
                theme,
            );
            let wifi_btn = chip_button(
                &view,
                l.rules_pin_wifi,
                rect(PANEL_PAD + 14. + chip_w + 6., ry + 20., chip_w, 21.),
                31000 + idx as isize,
                target,
                pinned,
                theme,
            );
            if !wifi_iface_available {
                wifi_btn.setEnabled(false);
            }
            chip_button(
                &view,
                l.rules_latency,
                rect(PANEL_PAD + 14. + 2. * (chip_w + 6.), ry + 20., chip_w, 21.),
                32000 + idx as isize,
                target,
                low_ping,
                theme,
            );
        }
    }
    y += c3_h + 10.;
    view.setFrameSize(NSSize::new(PANEL_WIDTH, y));
    view
}

pub fn jobs_view(
    mtm: MainThreadMarker,
    jobs: &[DownloadJob],
    status: Option<&Status>,
    width: f64,
    target: Option<&Delegate>,
    lang: Lang,
) -> Retained<FlippedView> {
    let l = tr(lang);
    let theme = Theme::for_mtm(mtm);
    let view = FlippedView::new(mtm, rect(0., 0., width, 1000.));
    let mut y = 0.;
    if jobs.is_empty() {
        y += 8.;
        compact_label(&view, l.dl_empty_title, 0., &mut y, width, 13., true, false);
        compact_label(&view, l.dl_empty_hint, 0., &mut y, width, 11., false, true);
        y += 8.;
    }
    for (index, job) in jobs.iter().enumerate() {
        let mut rows = vec![];
        for (name, path) in &job.per_interface {
            let port_name = status
                .and_then(|s| s.ifaces.iter().find(|i| &i.name == name))
                .map(|i| i.port())
                .unwrap_or(name);
            rows.push((
                format!(
                    "{port_name}: {} · {:.1} Mbps",
                    bytes(path.completed_bytes),
                    path.speed_mbps
                ),
                10.,
                true,
            ));
        }
        if let Some(mode) = job.mode_label_in(lang) {
            rows.push((mode.into(), 10., true));
        }
        if job.retry_bytes > 0 {
            rows.push((
                format!("{}: {}", l.dl_retries, bytes(job.retry_bytes)),
                10.,
                true,
            ));
        }
        if job.hedged_chunks > 0 || job.resumed_bytes > 0 {
            let mut extra = vec![];
            if job.resumed_bytes > 0 {
                extra.push(match lang {
                    Lang::It => format!("Ripresi {}", bytes(job.resumed_bytes)),
                    Lang::En => format!("Resumed {}", bytes(job.resumed_bytes)),
                });
            }
            if job.hedged_chunks > 0 {
                extra.push(match lang {
                    Lang::It => format!("{} chunk hedged", job.hedged_chunks),
                    Lang::En => format!("{} hedged chunks", job.hedged_chunks),
                });
            }
            rows.push((extra.join(" · "), 10., true));
        }
        if let Some(error) = job.error.as_ref() {
            rows.push((error.clone(), 11., false));
        }
        if let Some(hash) = job.sha256.as_ref() {
            rows.push((format!("SHA-256: {hash}"), 9., true));
        }
        let split_bar_extra = if job.per_interface.len() > 1 && job.completed_bytes > 0 {
            14.
        } else {
            0.
        };
        let height = 14.
            + 36.
            + 8.
            + 8.
            + 8.
            + 15.
            + 8.
            + split_bar_extra
            + rows
                .iter()
                .map(|(text, size, _)| compact_height(&view, text, width - 28., *size, false) + 6.)
                .sum::<f64>()
            + 6.;
        card(&view, rect(0., y, width, height), &theme, 12.);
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
            &format!("{} · {}", job.url_host, job.state_label_in(lang)),
            rect(14., y + 34., width - 180., 14.),
            10.,
            false,
            true,
        );
        if job.state == "completed" {
            let control = button(
                &view,
                l.dl_show_finder,
                rect(width - 158., y + 15., 144., 26.),
                10000 + index as isize,
                target,
                true,
            );
            control.setControlSize(NSControlSize::Small);
        } else if !job.finished() {
            let busy = matches!(job.state.as_str(), "publishing" | "cancelling" | "pausing");
            let pause_title = if job.state == "paused" {
                l.dl_resume
            } else {
                l.dl_pause
            };
            let pause_btn = button(
                &view,
                pause_title,
                rect(width - 158., y + 15., 72., 26.),
                20000 + index as isize,
                target,
                !matches!(
                    job.state.as_str(),
                    "verifying" | "publishing" | "cancelling" | "pausing"
                ),
            );
            pause_btn.setControlSize(NSControlSize::Small);
            let cancel_btn = button(
                &view,
                l.dl_cancel,
                rect(width - 82., y + 15., 68., 26.),
                10000 + index as isize,
                target,
                !busy,
            );
            cancel_btn.setControlSize(NSControlSize::Small);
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
        let completed_lbl = single_label(
            &view,
            &completed,
            rect(14., y + 74., width - 150., 16.),
            11.,
            false,
            false,
        );
        completed_lbl.setFont(Some(&mono_num_font(11., false)));
        let speed = single_label(
            &view,
            &format!("{:.1} Mbps", job.speed_mbps),
            rect(width - 130., y + 74., 116., 16.),
            11.,
            true,
            false,
        );
        speed.setFont(Some(&mono_num_font(11., true)));
        speed.setTextColor(Some(&theme.brand));
        speed.setAlignment(NSTextAlignment::Right);

        let mut row_y = y + 96.;
        if split_bar_extra > 0. {
            let total_parts: f64 = job
                .per_interface
                .values()
                .map(|p| p.completed_bytes as f64)
                .sum();
            let bar_w = width - 28.;
            surface(
                &view,
                rect(14., row_y, bar_w, 5.),
                theme.track_fill.clone(),
                2.5,
                None,
                0.,
            );
            let gap = 2.;
            let avail = bar_w - gap * (job.per_interface.len().saturating_sub(1)) as f64;
            let mut bx = 14.;
            for (i, (_, p)) in job.per_interface.iter().enumerate() {
                let sw = (avail * (p.completed_bytes as f64 / total_parts.max(1.))).max(4.);
                surface(
                    &view,
                    rect(bx, row_y, sw, 5.),
                    theme.link_swatch(i),
                    2.5,
                    None,
                    0.,
                );
                bx += sw + gap;
            }
            row_y += 14.;
        }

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
                field.setTextColor(Some(&theme.warn));
            }
            if text.starts_with("SHA-256:") {
                field.setFont(Some(&NSFont::monospacedSystemFontOfSize_weight(
                    size,
                    unsafe { NSFontWeightRegular },
                )));
            }
            view.addSubview(&field);
            row_y += compact_height(&view, &text, width - 28., size, false) + 6.;
        }
        y += height + 16.;
    }
    view.setFrameSize(NSSize::new(width, y.max(60.)));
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
    let dark = std::env::var("SMARTLB_RENDER_APPEARANCE").is_ok_and(|value| value == "dark");
    let appearance = NSAppearance::appearanceNamed(unsafe {
        if dark {
            NSAppearanceNameDarkAqua
        } else {
            NSAppearanceNameAqua
        }
    })
    .ok_or("Aqua appearance unavailable")?;
    app.setAppearance(Some(&appearance));
    window.setAppearance(Some(&appearance));
    view.setAppearance(Some(&appearance));
    window.setContentView(Some(view));
    view.layoutSubtreeIfNeeded();
    window.layoutIfNeeded();

    let bounds = view.bounds();
    let px_w = (bounds.size.width * 2.).round().max(1.) as isize;
    let px_h = (bounds.size.height * 2.).round().max(1.) as isize;
    let image = unsafe {
        NSBitmapImageRep::initWithBitmapDataPlanes_pixelsWide_pixelsHigh_bitsPerSample_samplesPerPixel_hasAlpha_isPlanar_colorSpaceName_bytesPerRow_bitsPerPixel(
            NSBitmapImageRep::alloc(),
            std::ptr::null_mut(),
            px_w,
            px_h,
            8,
            4,
            true,
            false,
            NSCalibratedRGBColorSpace,
            0,
            0,
        )
    }
    .or_else(|| view.bitmapImageRepForCachingDisplayInRect(bounds))
    .ok_or("Bitmap unavailable")?;
    image.setSize(bounds.size);
    view.cacheDisplayInRect_toBitmapImageRep(bounds, &image);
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
    let _stderr_guard = crate::control::logfile::install_stderr_rotation_from_env();
    let paths = Paths::discover();
    let Some(lock) = lock(&paths) else {
        eprintln!(
            "SmartLB is already running (or instance lock unavailable): exiting without touching proxy."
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
    let theme = Theme::for_mtm(view.mtm());
    let mut x = 0.;
    if let Some(status) = status {
        for link in status.active() {
            let width = (text_width(view, link.port(), 11., true, false) + 40.)
                .min(view.bounds().size.width);
            if x + width > view.bounds().size.width {
                break;
            }
            let healthy = link.healthy();
            let color = if healthy { &theme.ok } else { &theme.warn };
            surface(
                view,
                rect(x, 0., width, 26.),
                color.colorWithAlphaComponent(0.15),
                13.,
                Some(color.colorWithAlphaComponent(0.32)),
                0.75,
            );
            symbol(
                view,
                if link.quarantined {
                    "exclamationmark.circle"
                } else {
                    "network"
                },
                rect(x + 10., 6., 13., 14.),
                color,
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
                "Expanded"
            } else {
                "Collapsed"
            })));
    }
    downloads.jobs_top += delta;
    layout_download_content(downloads);
}

fn build_download_window(
    mtm: MainThreadMarker,
    target: Option<&Delegate>,
    lang: Lang,
) -> DownloadWindow {
    let l = tr(lang);
    let theme = Theme::for_mtm(mtm);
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
    window.setTitle(&NSString::from_str(l.dl_window_title));
    window.setTitlebarAppearsTransparent(true);
    window.setMovableByWindowBackground(true);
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
        None,
        0.,
    )
    .setAutoresizingMask(
        NSAutoresizingMaskOptions::ViewWidthSizable | NSAutoresizingMaskOptions::ViewHeightSizable,
    );
    let mut y = 24.;
    compact_label(&root, l.dl_heading, 24., &mut y, 612., 22., true, false);
    y += 3.;
    compact_label(&root, l.dl_subtitle, 24., &mut y, 612., 12., false, true);
    y += 17.;
    let network = FlippedView::new(mtm, rect(24., y, 612., 26.));
    network.setAutoresizingMask(NSAutoresizingMaskOptions::ViewWidthSizable);
    root.addSubview(&network);
    y += 46.;
    let url = text_input(mtm, &root, rect(24., y, 612., 26.), l.dl_url_placeholder);
    url.setAccessibilityLabel(Some(&NSString::from_str(l.dl_url_placeholder)));
    y += 36.;
    let output = label(mtm, "", rect(24., y + 4., 414., 26.), 11., false, true);
    output.setPlaceholderString(Some(&NSString::from_str(l.dl_dest_placeholder)));
    output.setMaximumNumberOfLines(2);
    output.setLineBreakMode(NSLineBreakMode::ByTruncatingMiddle);
    output.setAccessibilityLabel(Some(&NSString::from_str(l.dl_dest_placeholder)));
    root.addSubview(&output);
    button(
        &root,
        l.dl_choose_dest,
        rect(448., y, 188., 28.),
        ACTION_DL_CHOOSE,
        target,
        true,
    );
    y += 38.;
    let disclosure = button(
        &root,
        l.dl_sha_toggle,
        rect(24., y, 260., 22.),
        ACTION_DL_HASH_TOGGLE,
        target,
        true,
    );
    disclosure.setBordered(false);
    disclosure.setAlignment(NSTextAlignment::Left);
    disclosure.setFont(Some(&NSFont::systemFontOfSize(11.)));
    disclosure.setAutoresizingMask(NSAutoresizingMaskOptions::ViewMaxXMargin);
    unsafe {
        disclosure.setAccessibilityValue(Some(ns_string!("Collapsed")));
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
        l.dl_sha_placeholder,
    );
    hash.setAccessibilityLabel(Some(&NSString::from_str(l.dl_sha_toggle)));
    hash.setHidden(true);
    y += 38.;
    let explanation = label(mtm, l.dl_note, rect(24., y, 480., 44.), 10., false, true);
    root.addSubview(&explanation);
    let start_button = button(
        &root,
        l.dl_start,
        rect(526., y, 110., 28.),
        ACTION_DL_START,
        target,
        true,
    );
    start_button.setBezelColor(Some(&theme.brand));
    start_button.setKeyEquivalent(ns_string!("\r"));
    y += 49.;
    let message = label(mtm, "", rect(24., y, 612., 30.), 11., false, true);
    message.setTextColor(Some(&theme.warn));
    root.addSubview(&message);
    y += 32.;
    let divider = surface(
        &root,
        rect(24., y, 612., 1.),
        NSColor::separatorColor(),
        0.,
        None,
        0.,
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
        l.dl_footer,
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
    let lang = resolve_lang(UiLanguage::Auto);
    let dark = std::env::var("SMARTLB_RENDER_APPEARANCE").is_ok_and(|value| value == "dark");
    let appearance = NSAppearance::appearanceNamed(unsafe {
        if dark {
            NSAppearanceNameDarkAqua
        } else {
            NSAppearanceNameAqua
        }
    })
    .ok_or("Aqua unavailable")?;
    NSApplication::sharedApplication(mtm).setAppearance(Some(&appearance));
    let mut downloads = build_download_window(mtm, None, lang);
    if std::env::var_os("SMARTLB_RENDER_COMPACT").is_some() {
        downloads.window.setContentSize(NSSize::new(540., 480.));
        downloads.window.layoutIfNeeded();
    }
    downloads
        .url
        .setStringValue(ns_string!("https://example.test/archive.zip"));
    downloads
        .output
        .setStringValue(ns_string!("/Users/example/Downloads/archive.zip"));
    network_chips(&downloads.network, status);
    if std::env::var_os("SMARTLB_RENDER_EXPANDED").is_some() {
        downloads
            .hash
            .setStringValue(&NSString::from_str(&"a".repeat(64)));
        toggle_download_hash(&mut downloads);
    }
    let width = downloads.jobs_scroll.contentSize().width.max(1.);
    let jobs = jobs_view(mtm, jobs, status, width, None, lang);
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
    let expected = [
        ACTION_OPEN_DOWNLOADS,
        ACTION_PANIC,
        ACTION_WIFI_LOGIN,
        ACTION_OPEN_DASHBOARD,
        ACTION_QUIT,
        ACTION_UPDATE_INSTALL,
        ACTION_OPEN_KOFI,
        ACTION_TAB_LINKS,
        ACTION_TAB_SETTINGS,
    ];
    let mut delivered = true;
    let mut termination_deferred = false;
    UI.with(|slot| {
        let _held = slot.borrow_mut();
        for &tag in &expected {
            menu_item(&menu, "fixture", tag, &delegate, true, "");
            let item = menu.itemAtIndex(menu.numberOfItems() - 1).unwrap();
            delivered &=
                unsafe { app.sendAction_to_from(sel!(action:), Some(&delegate), Some(&item)) };
        }
        let reply: NSApplicationTerminateReply =
            unsafe { msg_send![&delegate, applicationShouldTerminate: &*app] };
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

    let opts = PanelRenderOptions::default();
    let panel = build_panel_container(
        mtm,
        &Snapshot::default(),
        false,
        true,
        "Automatic for compatible captive portals",
        Some(&delegate),
        &opts,
        None,
        None,
    );
    // Probe left, center, and right regions inside the Hero Proxy Stage Card
    // (`y` inside scroll content top area: header 58 + tabs 30 + gap 10 + 2 = y ~ 100..184).
    let parent = NSView::initWithFrame(NSView::alloc(mtm), panel.frame());
    parent.addSubview(&panel);
    for point in [
        NSPoint::new(40., 140.),
        NSPoint::new(196., 140.),
        NSPoint::new(340., 140.),
    ] {
        let hit = panel
            .hitTest(panel.convertPoint_toView(point, Some(&parent)))
            .ok_or("hero proxy card has a dead hit target")?;
        if hit
            .downcast_ref::<NSButton>()
            .is_none_or(|button| button.tag() != ACTION_PROXY_TOGGLE)
        {
            return Err("hero proxy card's decorative content intercepted its action".into());
        }
    }

    let mut downloads = build_download_window(mtm, Some(&delegate), Lang::En);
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
    } || drain_pending_actions() != [ACTION_DL_HASH_TOGGLE]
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
