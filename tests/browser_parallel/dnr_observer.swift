import AppKit
import Foundation
import WebKit

@MainActor
final class FixtureTab: NSObject, WKWebExtensionTab {
    let view: WKWebView
    weak var owner: FixtureWindow?
    init(_ view: WKWebView) { self.view = view }
    func webView(for context: WKWebExtensionContext) -> WKWebView? { view }
    func window(for context: WKWebExtensionContext) -> (any WKWebExtensionWindow)? { owner }
}

@MainActor
final class FixtureWindow: NSObject, WKWebExtensionWindow {
    let tab: FixtureTab
    init(_ tab: FixtureTab) { self.tab = tab }
    func tabs(for context: WKWebExtensionContext) -> [any WKWebExtensionTab] { [tab] }
    func activeTab(for context: WKWebExtensionContext) -> (any WKWebExtensionTab)? { tab }
}

@MainActor
final class Observer: NSObject, WKWebExtensionControllerDelegate, WKNavigationDelegate {
    let extensionURL: URL
    let base: URL
    var controller: WKWebExtensionController?
    var context: WKWebExtensionContext?
    var view: WKWebView?
    var window: FixtureWindow?
    var results: [String: Any] = [:]
    var stage = 0

    init(extensionURL: URL, base: URL) { self.extensionURL = extensionURL; self.base = base }
    func webExtensionController(_ controller: WKWebExtensionController, openWindowsFor context: WKWebExtensionContext) -> [any WKWebExtensionWindow] {
        window.map { [$0] } ?? []
    }
    func finish(_ object: [String: Any]) {
        let data = try! JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])
        print(String(decoding: data, as: UTF8.self))
        fflush(stdout)
        NSApp.terminate(nil)
    }
    func webExtensionController(_ controller: WKWebExtensionController, sendMessage message: Any,
                                toApplicationWithIdentifier applicationIdentifier: String?,
                                for context: WKWebExtensionContext, replyHandler: @escaping (Any?, Error?) -> Void) {
        defer { replyHandler(["ok": true], nil) }
        guard let object = message as? [String: Any], let kind = object["kind"] as? String else { return }
        if kind == "unsupported" { finish(["rule_accepted": false, "error": object["error"] ?? "unknown"]); return }
        if kind == "ready" {
            results["rule_accepted"] = true
            results["installed"] = object["installed"]
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.5) {
                self.view?.load(URLRequest(url: self.base.appendingPathComponent("file")))
            }
        }
    }
    func webView(_ webView: WKWebView, decidePolicyFor response: WKNavigationResponse,
                 decisionHandler: @escaping (WKNavigationResponsePolicy) -> Void) {
        let path = response.response.url?.path ?? "missing"
        decisionHandler(.cancel)
        if stage == 0 {
            results["file_result"] = path
            stage = 1
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.1) {
                self.view?.load(URLRequest(url: self.base.appendingPathComponent("page")))
            }
        } else {
            results["page_result"] = path
            results["extension_errors"] = context?.errors.map { $0.localizedDescription } ?? []
            finish(results)
        }
    }
    func webView(_ webView: WKWebView, didFailProvisionalNavigation navigation: WKNavigation!, withError error: Error) {
        // Cancelling a response above may report NSURLErrorCancelled; other failures matter.
        let error = error as NSError
        if error.code != NSURLErrorCancelled && !(error.domain == "WebKitErrorDomain" && error.code == 102) {
            finish(["navigation_error": error.localizedDescription, "domain": error.domain, "code": error.code])
        }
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
            let tab = FixtureTab(view)
            let window = FixtureWindow(tab)
            tab.owner = window
            self.controller = controller; self.view = view; self.window = window
            let ext = try await WKWebExtension(resourceBaseURL: extensionURL)
            let context = WKWebExtensionContext(for: ext)
            context.hasAccessToPrivateData = true // Only the isolated nonpersistent fixture store.
            context.setPermissionStatus(.grantedExplicitly, for: .declarativeNetRequestWithHostAccess)
            context.setPermissionStatus(.grantedExplicitly, for: .nativeMessaging)
            context.setPermissionStatus(.grantedExplicitly, for: try WKWebExtension.MatchPattern(string: "http://127.0.0.1/*"))
            self.context = context
            try controller.load(context)
            controller.didOpenWindow(window)
            controller.didOpenTab(tab)
        } catch { finish(["setup_error": error.localizedDescription]) }
    }
}

guard CommandLine.arguments.count == 3, let base = URL(string: CommandLine.arguments[2]),
      base.scheme == "http", base.host == "127.0.0.1", base.path.isEmpty else { exit(2) }
let app = NSApplication.shared
app.setActivationPolicy(.prohibited)
Task { @MainActor in
    let observer = Observer(extensionURL: URL(fileURLWithPath: CommandLine.arguments[1], isDirectory: true), base: base)
    await observer.start()
    try? await Task.sleep(for: .seconds(15))
    observer.finish(["timeout": true, "errors": observer.context?.errors.map { $0.localizedDescription } ?? []])
}
app.run()
