import AppKit
import Foundation
import WebKit

@MainActor
final class FixtureTab: NSObject, WKWebExtensionTab {
    let view: WKWebView
    weak var owner: FixtureWindow?
    init(view: WKWebView) { self.view = view }
    func webView(for context: WKWebExtensionContext) -> WKWebView? { view }
    func window(for context: WKWebExtensionContext) -> (any WKWebExtensionWindow)? { owner }
}

@MainActor
final class FixtureWindow: NSObject, WKWebExtensionWindow {
    let tab: FixtureTab
    init(tab: FixtureTab) { self.tab = tab }
    func tabs(for context: WKWebExtensionContext) -> [any WKWebExtensionTab] { [tab] }
    func activeTab(for context: WKWebExtensionContext) -> (any WKWebExtensionTab)? { tab }
}

@MainActor
final class Observer: NSObject, WKWebExtensionControllerDelegate, WKNavigationDelegate {
    let extensionURL: URL
    let target: URL
    var controller: WKWebExtensionController?
    var context: WKWebExtensionContext?
    var view: WKWebView?
    var tab: FixtureTab?
    var window: FixtureWindow?
    var started: Date?

    init(extensionURL: URL, target: URL) {
        self.extensionURL = extensionURL
        self.target = target
    }

    func webExtensionController(_ controller: WKWebExtensionController,
                                openWindowsFor context: WKWebExtensionContext) -> [any WKWebExtensionWindow] {
        window.map { [$0] } ?? []
    }

    func webExtensionController(_ controller: WKWebExtensionController,
                                sendMessage message: Any,
                                toApplicationWithIdentifier applicationIdentifier: String?,
                                for context: WKWebExtensionContext,
                                replyHandler: @escaping (Any?, Error?) -> Void) {
        defer { replyHandler(["ok": true], nil) }
        guard let object = message as? [String: Any], let kind = object["kind"] as? String else { return }
        if kind == "ready" && started == nil {
            started = Date()
            view?.load(URLRequest(url: target))
            return
        }
        guard kind == "headers", let started,
              object["url"] as? String == target.absoluteString,
              object["status"] as? Int == 200,
              let etag = object["etag"] as? String,
              let lengthText = object["length"] as? String, let length = UInt64(lengthText), length > 0,
              let disposition = object["disposition"] as? String,
              disposition.lowercased().hasPrefix("attachment"),
              object["encoding"] is NSNull || (object["encoding"] as? String)?.lowercased() == "identity",
              context.errors.isEmpty else {
            fputs("fixture metadata was incomplete or extension reported an error\n", stderr)
            exit(1)
        }
        let result: [String: Any] = [
            "url": target.absoluteString, "etag": etag, "length": length,
            "event_ms": Int(Date().timeIntervalSince(started) * 1000)
        ]
        guard let data = try? JSONSerialization.data(withJSONObject: result, options: [.sortedKeys]) else { exit(1) }
        print(String(decoding: data, as: UTF8.self))
        fflush(stdout)
        DispatchQueue.main.async { NSApp.terminate(nil) }
    }

    func webView(_ webView: WKWebView, decidePolicyFor response: WKNavigationResponse,
                 decisionHandler: @escaping (WKNavigationResponsePolicy) -> Void) {
        decisionHandler(.cancel)
    }

    func start() async {
        do {
            let config = WKWebExtensionController.Configuration.nonPersistent()
            let store = WKWebsiteDataStore.nonPersistent()
            config.defaultWebsiteDataStore = store
            let controller = WKWebExtensionController(configuration: config)
            controller.delegate = self
            let webConfig = WKWebViewConfiguration()
            webConfig.websiteDataStore = store
            webConfig.webExtensionController = controller
            let view = WKWebView(frame: NSRect(x: 0, y: 0, width: 320, height: 240), configuration: webConfig)
            view.navigationDelegate = self
            let tab = FixtureTab(view: view)
            let window = FixtureWindow(tab: tab)
            tab.owner = window
            self.controller = controller
            self.view = view
            self.tab = tab
            self.window = window
            let ext = try await WKWebExtension(resourceBaseURL: extensionURL)
            let context = WKWebExtensionContext(for: ext)
            context.setPermissionStatus(.grantedExplicitly, for: .webRequest)
            context.setPermissionStatus(.grantedExplicitly, for: .nativeMessaging)
            context.setPermissionStatus(.grantedExplicitly, for: target)
            self.context = context
            try controller.load(context)
        } catch {
            fputs("cannot set up isolated WebKit fixture\n", stderr)
            exit(1)
        }
    }
}

guard CommandLine.arguments.count == 3,
      let target = URL(string: CommandLine.arguments[2]),
      target.scheme == "http", target.host == "127.0.0.1", target.path == "/fixture.bin" else { exit(2) }
let app = NSApplication.shared
app.setActivationPolicy(.prohibited)
Task { @MainActor in
    let fixture = Observer(extensionURL: URL(fileURLWithPath: CommandLine.arguments[1], isDirectory: true), target: target)
    await fixture.start()
    try? await Task.sleep(for: .seconds(15))
    fputs("timed out waiting for fixture metadata\n", stderr)
    exit(1)
}
app.run()
