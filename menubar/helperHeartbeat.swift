import AppKit
import Foundation

/// The user keeps SmartLB open to monitor its proxy. Keep that monitor eligible
/// to run while the app is a background UIElement, while allowing both display
/// and idle system sleep. This mitigates possible App Nap timer throttling; it
/// is not a guarantee of timer precision or proof of a prior App Nap event.
@MainActor
final class SLBMonitorActivity {
    static let options: ProcessInfo.ActivityOptions = .userInitiatedAllowingIdleSystemSleep
    private var token: (any NSObjectProtocol)?
    var isActive: Bool { token != nil }

    // Constructing the owner has no process-wide effect. Only start(), on the
    // main actor, begins an activity when the monitor actually starts.
    nonisolated init() {}

    @discardableResult
    func start() -> Bool {
        guard token == nil else { return false }
        token = ProcessInfo.processInfo.beginActivity(
            options: Self.options, reason: "SmartLB: monitoraggio del proxy e heartbeat della UI")
        return true
    }

    @discardableResult
    func stop() -> Bool {
        guard let token else { return false }
        ProcessInfo.processInfo.endActivity(token)
        self.token = nil
        return true
    }

    static func selfTest() -> [String] {
        precondition(Thread.isMainThread)
        _ = NSApplication.shared
        NSApp.setActivationPolicy(.prohibited)
        let windowsBefore = NSApp.windows.count
        var failures: [String] = []
        func check(_ name: String, _ condition: Bool) {
            if !condition { failures.append(name) }
        }
        check("idle system sleep remains allowed", !options.contains(.idleSystemSleepDisabled))
        check("display sleep remains allowed", !options.contains(.idleDisplaySleepDisabled))
        check("no latency-critical activity", !options.contains(.latencyCritical))
        let activity = SLBMonitorActivity()
        defer { activity.stop() }
        check("activity is inactive before monitoring", !activity.isActive)
        check("stop before start is harmless", !activity.stop())
        check("monitor starts one activity", activity.start() && activity.isActive)
        let firstToken = activity.token as AnyObject?
        check("repeated start is harmless", !activity.start())
        check("repeated start retains the same token", activity.token as AnyObject? === firstToken)
        check("monitor stop ends its activity", activity.stop() && !activity.isActive)
        check("repeated stop is harmless", !activity.stop())
        check("monitor can restart", activity.start() && activity.isActive)
        check("restarted monitor releases its activity", activity.stop() && !activity.isActive)
        check("headless test creates no windows", NSApp.windows.count == windowsBefore)
        check("headless test never activates application", !NSRunningApplication.current.isActive)
        return failures
    }
}

/// The watchdog observes progress on the UI thread. Registering the same timer
/// in AppKit's nested modes keeps ordinary menu tracking and modal panels from
/// looking like a frozen UI; an actual blocked main thread still stops it.
@MainActor
enum SLBHeartbeat {
    static func schedule(interval: TimeInterval = 2.0,
                         beat: @escaping @MainActor () -> Void) -> Timer {
        precondition(Thread.isMainThread)
        let timer = Timer(timeInterval: interval, repeats: true) { _ in
            // This timer is installed only on the main run loop. Do not dispatch
            // heartbeat work to another queue, which would conceal a UI freeze.
            MainActor.assumeIsolated { beat() }
        }
        for mode in [RunLoop.Mode.common, .eventTracking, .modalPanel] {
            RunLoop.main.add(timer, forMode: mode)
        }
        return timer
    }

    /// Exercises the production scheduler through actual run-loop modes. The
    /// control timer demonstrates that the nested modes really exclude default
    /// timers, and the blocked-thread check protects the watchdog's meaning.
    static func selfTest() -> [String] {
        precondition(Thread.isMainThread)
        _ = NSApplication.shared
        NSApp.setActivationPolicy(.prohibited)
        let windowsBefore = NSApp.windows.count
        let activity = SLBMonitorActivity()
        activity.start()
        var failures: [String] = []
        var beats = 0
        var defaultOnlyBeats = 0
        var observedModes: [String] = []
        var wrongThread = false
        let timer = schedule(interval: 0.02) {
            beats += 1
            wrongThread = wrongThread || !Thread.isMainThread
            observedModes.append(RunLoop.current.currentMode?.rawValue ?? "none")
        }
        let defaultOnly = Timer.scheduledTimer(withTimeInterval: 0.02, repeats: true) { _ in
            MainActor.assumeIsolated { defaultOnlyBeats += 1 }
        }
        defer {
            timer.invalidate()
            defaultOnly.invalidate()
            activity.stop()
        }
        func check(_ name: String, _ condition: Bool) {
            if !condition { failures.append(name) }
        }
        func run(_ mode: RunLoop.Mode) {
            let startBeats = beats
            let startDefault = defaultOnlyBeats
            let startModes = observedModes.count
            let deadline = Date(timeIntervalSinceNow: 1.0)
            while beats < startBeats + 2 && Date() < deadline {
                _ = RunLoop.main.run(mode: mode, before: deadline)
            }
            check("heartbeat fires in \(mode.rawValue)", beats >= startBeats + 2)
            check("callback observes \(mode.rawValue)",
                  observedModes.dropFirst(startModes).allSatisfy { $0 == mode.rawValue })
            if mode != .default {
                check("default-only timer is excluded from \(mode.rawValue)",
                      defaultOnlyBeats == startDefault)
            } else {
                check("default-only control timer fires", defaultOnlyBeats > startDefault)
            }
        }
        run(.default)
        run(.eventTracking)
        run(.modalPanel)
        let beforeBlock = beats
        Thread.sleep(forTimeInterval: 0.10)
        check("blocked main thread stops heartbeat", beats == beforeBlock)
        run(.default)
        check("heartbeat remains on main thread", !wrongThread)
        check("headless test creates no windows", NSApp.windows.count == windowsBefore)
        check("headless test never activates application", !NSRunningApplication.current.isActive)
        return failures
    }
}
