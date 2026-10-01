import AppKit
import WebKit
import Network
import CryptoKit

// Access policy: only the locally configured identity and necessary access
// terms. Unsupported forms stay in the same Wi-Fi-bound browser for the user.
// Success is owned by the independent Wi-Fi probe, never by page text or URL.
final class PortalAutoLogin: NSObject, WKNavigationDelegate, WKUIDelegate, NSWindowDelegate {
    struct Profile: Codable {
        let fullName: String
        let firstName: String
        let lastName: String
        let email: String
        let phone: String
        let phoneCountryCode: String?
        let phoneNational: String?
        var arguments: [String: String] {
            ["fullName": fullName, "firstName": firstName, "lastName": lastName,
             "email": email, "phone": phone, "phoneCountryCode": phoneCountryCode ?? "", "phoneNational": phoneNational ?? ""]
        }
    }
    private struct ProxyInfo: Decodable {
        let address: String
        let username: String
        let password: String
    }
    var onStatus: ((String) -> Void)?
    private(set) var enabled = UserDefaults.standard.object(forKey: "autoPortalLoginEnabled") as? Bool ?? true
    private let profilePath: URL
    private let attemptPath: URL
    private let helperPath: URL
    private var attempts: [String: TimeInterval] = [:]
    private var generation = UUID()
    private var key = ""
    private var latestKey = ""
    private var process: Process?
    private var input: Pipe?
    private var webView: WKWebView?
    private var window: NSWindow?
    private var ticker: Timer?
    private var automatic = false
    private var busy = false
    private var starting = false
    private var steps = 0
    private var loadRetries = 0
    private var started = Date.distantPast
    private var lastAction = Date.distantPast
    private var openProofs = 0
    private var profile: Profile?
    private var hasSubmitted = false
    private var submittedSteps: Set<String> = []

    init(profileURL: URL? = nil, attemptURL: URL? = nil, helperURL: URL? = nil) {
        profilePath = profileURL ?? FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".config/smartlb/portal-profile.json")
        attemptPath = attemptURL ?? FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".config/smartlb/portal-attempts.json")
        helperPath = helperURL ?? URL(fileURLWithPath: BASE + "/bin/smartlb-portal-proxy")
        super.init()
        if let data = try? Data(contentsOf: attemptPath),
           let saved = try? JSONDecoder().decode([String: TimeInterval].self, from: data) {
            attempts = saved
        }
    }

    func setEnabled(_ value: Bool) {
        enabled = value
        UserDefaults.standard.set(value, forKey: "autoPortalLoginEnabled")
        if !value && automatic { stop(); onStatus?("Login automatico disattivato") }
        else { onStatus?(value ? "Automatico per i portali compatibili" : "Login automatico disattivato") }
    }

    // Called on the main thread with an immutable snapshot from the probe.
    func observe(networkKey: String, device: String, state: String) {
        latestKey = networkKey
        if !key.isEmpty && key != networkKey { stop() }
        guard !networkKey.isEmpty else { return }
        if state == "open" {
            openProofs += 1
            if openProofs >= 2, attempts.removeValue(forKey: fingerprint(networkKey)) != nil { saveAttempts() }
            if openProofs >= 2 && !key.isEmpty {
                let completed = hasSubmitted
                stop()
                onStatus?(completed ? "Accesso Wi-Fi completato" : "Wi-Fi connessa")
            }
            return
        }
        openProofs = 0
        guard state == "captive", enabled, key.isEmpty, !starting else { return }
        let hash = fingerprint(networkKey)
        if Date().timeIntervalSince1970 - (attempts[hash] ?? 0) < 1800 {
            onStatus?("Serve il tuo intervento: premi Login Wi-Fi")
            return
        }
        begin(networkKey: networkKey, device: device, auto: true)
    }

    func openManual(networkKey: String, device: String) {
        guard !networkKey.isEmpty, !device.isEmpty else {
            onStatus?("Collegati a una rete Wi-Fi prima di fare il login")
            return
        }
        if key == networkKey, let window {
            automatic = false
            window.makeKeyAndOrderFront(nil)
            NSApp.activate(ignoringOtherApps: true)
            onStatus?("Completa il login nella finestra Wi-Fi")
            return
        }
        stop()
        latestKey = networkKey
        begin(networkKey: networkKey, device: device, auto: false)
    }

    private func fingerprint(_ value: String) -> String {
        SHA256.hash(data: Data(value.utf8)).map { String(format: "%02x", $0) }.joined()
    }

    private func recordAttempt(_ networkKey: String) {
        let now = Date().timeIntervalSince1970
        attempts = attempts.filter { now - $0.value < 1800 }
        attempts[fingerprint(networkKey)] = now
        saveAttempts()
    }

    private func saveAttempts() {
        if let data = try? JSONEncoder().encode(attempts) {
            try? data.write(to: attemptPath, options: .atomic)
            try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: attemptPath.path)
        }
    }

    private func begin(networkKey: String, device: String, auto: Bool) {
        if auto {
            guard let data = try? Data(contentsOf: profilePath),
                  let identity = try? JSONDecoder().decode(Profile.self, from: data) else {
                onStatus?("Profilo mancante: usa Login Wi-Fi")
                recordAttempt(networkKey)
                return
            }
            profile = identity
        }
        recordAttempt(networkKey)
        key = networkKey
        automatic = auto
        starting = true
        started = Date()
        steps = 0
        loadRetries = 0
        openProofs = 0
        hasSubmitted = false
        submittedSteps = []
        lastAction = .distantPast
        let ticket = UUID()
        generation = ticket
        onStatus?(auto ? "Accesso automatico alla Wi-Fi…" : "Apro il portale Wi-Fi…")
        let child = Process()
        child.executableURL = helperPath
        child.environment = ["PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "HOME": FileManager.default.homeDirectoryForCurrentUser.path, "TMPDIR": NSTemporaryDirectory()]
        child.arguments = ["-interface", device]
        let stdin = Pipe(), stdout = Pipe()
        child.standardInput = stdin
        child.standardOutput = stdout
        child.standardError = FileHandle.nullDevice
        input = stdin
        process = child
        child.terminationHandler = { [weak self] _ in
            DispatchQueue.main.async {
                guard let self, self.generation == ticket else { return }
                self.stop()
                self.onStatus?("Collegamento Wi-Fi cambiato: riprova Login Wi-Fi")
            }
        }
        do { try child.run() }
        catch { stop(); onStatus?("Accesso automatico non disponibile: riapri SmartLB"); return }
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            var data = Data()
            while data.count < 4096 {
                let part = stdout.fileHandleForReading.readData(ofLength: 1)
                if part.isEmpty || part == Data([10]) { break }
                data.append(part)
            }
            let info = try? JSONDecoder().decode(ProxyInfo.self, from: data)
            DispatchQueue.main.async {
                guard let self, self.generation == ticket else { return }
                self.starting = false
                guard let info else { self.stop(); self.onStatus?("Portale Wi-Fi non raggiungibile"); return }
                self.createBrowser(info, show: !auto)
            }
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + 8) { [weak self] in
            guard let self, self.generation == ticket, self.starting else { return }
            self.stop()
            self.onStatus?("Portale Wi-Fi non raggiungibile")
        }
    }

    private func createBrowser(_ info: ProxyInfo, show: Bool) {
        guard let number = UInt16(info.address.split(separator: ":").last ?? ""),
              let port = NWEndpoint.Port(rawValue: number) else {
            stop(); onStatus?("Connessione al portale non disponibile"); return
        }
        let config = WKWebViewConfiguration()
        config.websiteDataStore = .nonPersistent()
        var proxy = ProxyConfiguration(socksv5Proxy: .hostPort(host: "127.0.0.1", port: port))
        proxy.allowFailover = false
        proxy.applyCredential(username: info.username, password: info.password)
        config.websiteDataStore.proxyConfigurations = [proxy]
        config.preferences.javaScriptCanOpenWindowsAutomatically = false
        let view = WKWebView(frame: NSRect(x: 0, y: 0, width: 1000, height: 760), configuration: config)
        view.customUserAgent = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.6 Safari/605.1.15"
        view.navigationDelegate = self
        view.uiDelegate = self
        let panel = NSWindow(contentRect: view.frame, styleMask: [.titled, .closable, .resizable, .miniaturizable],
                             backing: .buffered, defer: false)
        panel.title = "SmartLB · Login Wi-Fi"
        panel.isReleasedWhenClosed = false
        panel.delegate = self
        panel.contentView = view
        window = panel
        webView = view
        view.load(URLRequest(url: URL(string: "http://captive.apple.com/hotspot-detect.html")!))
        ticker = Timer.scheduledTimer(withTimeInterval: 2, repeats: true) { [weak self] _ in self?.tick() }
        if show {
            panel.center()
            panel.makeKeyAndOrderFront(nil)
            NSApp.activate(ignoringOtherApps: true)
            onStatus?("Completa il login nella finestra Wi-Fi")
        }
    }

    private func tick() {
        guard !key.isEmpty else { return }
        if Date().timeIntervalSince(started) > 540 {
            stop(); onStatus?("Sessione scaduta: premi Login Wi-Fi"); return
        }
        guard automatic, !busy, let view = webView, !view.isLoading else { return }
        if Date().timeIntervalSince(started) > 60 || steps >= 4 {
            needsManual("Serve il tuo intervento: premi Login Wi-Fi"); return
        }
        guard Date().timeIntervalSince(lastAction) > 5, let profile else { return }
        busy = true
        let ticket = generation
        runScript(PortalFormScript.inspectAndFill, arguments: ["profile": profile.arguments]) { [weak self] result in
            guard let self, self.generation == ticket else { return }
            self.busy = false
            guard self.automatic else { return }
            guard case .success(let object) = result, let answer = object as? [String: Any],
                  let state = answer["status"] as? String else {
                self.needsManual("Portale non compatibile: premi Login Wi-Fi"); return
            }
            if state == "manual" {
                self.needsManual(self.explain(answer["reason"] as? String ?? ""))
            } else if state == "ready", let token = answer["actionToken"] as? String,
                      let signature = answer["actionSignature"] as? String {
                guard !self.submittedSteps.contains(signature) else {
                    self.needsManual("Accesso già tentato: premi Login Wi-Fi per continuare"); return
                }
                self.submittedSteps.insert(signature)
                self.submit(token, profile: profile, ticket: ticket)
            }
        }
    }

    private func submit(_ token: String, profile: Profile, ticket: UUID) {
        guard automatic, webView != nil else { return }
        busy = true
        lastAction = Date()
        runScript(PortalFormScript.submitValidated, arguments: ["actionToken": token]) { [weak self] result in
            guard let self, self.generation == ticket else { return }
            self.busy = false
            guard self.automatic else { return }
            guard case .success(let object) = result, let answer = object as? [String: Any],
                  let state = answer["status"] as? String else {
                // Navigation may destroy the execution world after a click.
                // Wait for the independent connectivity proof, never resubmit blindly.
                self.hasSubmitted = true
                self.needsManual("Verifico l'accesso. Se serve, premi Login Wi-Fi")
                return
            }
            if state == "manual" {
                self.needsManual(self.explain(answer["reason"] as? String ?? ""))
            } else {
                self.steps += 1
                self.hasSubmitted = true
                self.onStatus?("Verifico la connessione Wi-Fi…")
            }
        }
    }

    private func runScript(_ script: String, arguments: [String: Any],
                           completion: @escaping (Result<Any?, Error>) -> Void) {
        guard let view = webView else { return }
        Task { @MainActor in
            do { completion(.success(try await view.callAsyncJavaScript(script, arguments: arguments, in: nil, contentWorld: .defaultClient))) }
            catch { completion(.failure(error)) }
        }
    }

    private func explain(_ reason: String) -> String {
        switch reason {
        case "required-or-bundled-marketing": return "Il portale impone consensi marketing: decidi tu dal Login Wi-Fi"
        case "authentication-or-payment", "captcha": return "Servono credenziali o una verifica: premi Login Wi-Fi"
        case "already-submitted": return "Accesso già tentato: premi Login Wi-Fi per continuare"
        case "unknown-control", "unsupported-control": return "Sono richiesti altri dati: premi Login Wi-Fi"
        default: return "Portale da completare manualmente: premi Login Wi-Fi"
        }
    }

    private func needsManual(_ reason: String) {
        automatic = false
        onStatus?(reason)
    }

    func stop() {
        generation = UUID()
        ticker?.invalidate(); ticker = nil
        window?.delegate = nil
        window?.close(); window = nil
        webView?.stopLoading(); webView?.navigationDelegate = nil; webView?.uiDelegate = nil; webView = nil
        try? input?.fileHandleForWriting.close(); input = nil
        if let process, process.isRunning { process.terminate() }
        process = nil
        key = ""; automatic = false; busy = false; starting = false; profile = nil
        hasSubmitted = false
    }

    func windowWillClose(_ notification: Notification) {
        stop(); onStatus?("Login chiuso. Premi Login Wi-Fi per riprovare")
    }

    func webView(_ webView: WKWebView, decidePolicyFor action: WKNavigationAction,
                 decisionHandler: @escaping (WKNavigationActionPolicy) -> Void) {
        guard let url = action.request.url, ["http", "https"].contains(url.scheme ?? ""), !action.shouldPerformDownload else {
            decisionHandler(.cancel); needsManual("Richiesta non supportata: premi Login Wi-Fi"); return
        }
        decisionHandler(.allow)
    }
    func webView(_ webView: WKWebView, didFailProvisionalNavigation navigation: WKNavigation!, withError error: Error) {
        let code = (error as NSError).code
        guard code != NSURLErrorCancelled else { return }
        NSLog("SmartLB portal navigation error: %@/%ld", (error as NSError).domain, code)
        if automatic && submittedSteps.isEmpty && loadRetries < 2 &&
            [NSURLErrorTimedOut, NSURLErrorCannotFindHost, NSURLErrorCannotConnectToHost, NSURLErrorNetworkConnectionLost].contains(code) {
            loadRetries += 1
            let ticket = generation
            DispatchQueue.main.asyncAfter(deadline: .now() + 1) { [weak self] in
                guard let self, self.generation == ticket, self.automatic else { return }
                self.webView?.load(URLRequest(url: URL(string: "http://captive.apple.com/hotspot-detect.html")!))
            }
        } else { needsManual("Portale non raggiungibile: premi Login Wi-Fi") }
    }
    private var interactive: Bool { !automatic && window?.isVisible == true }
    func webView(_ webView: WKWebView, runJavaScriptAlertPanelWithMessage message: String,
                 initiatedByFrame frame: WKFrameInfo, completionHandler: @escaping () -> Void) {
        guard interactive, let window else {
            needsManual("Il portale richiede una verifica: premi Login Wi-Fi"); completionHandler(); return
        }
        let alert = NSAlert(); alert.messageText = "Messaggio del portale Wi-Fi"; alert.informativeText = message
        alert.beginSheetModal(for: window) { _ in completionHandler() }
    }
    func webView(_ webView: WKWebView, runJavaScriptConfirmPanelWithMessage message: String,
                 initiatedByFrame frame: WKFrameInfo, completionHandler: @escaping (Bool) -> Void) {
        guard interactive, let window else {
            needsManual("Il portale richiede una conferma: premi Login Wi-Fi"); completionHandler(false); return
        }
        let alert = NSAlert(); alert.messageText = "Conferma del portale Wi-Fi"; alert.informativeText = message
        alert.addButton(withTitle: "Conferma"); alert.addButton(withTitle: "Annulla")
        alert.beginSheetModal(for: window) { response in completionHandler(response == .alertFirstButtonReturn) }
    }
    func webView(_ webView: WKWebView, runJavaScriptTextInputPanelWithPrompt prompt: String,
                 defaultText: String?, initiatedByFrame frame: WKFrameInfo, completionHandler: @escaping (String?) -> Void) {
        guard interactive, let window else {
            needsManual("Il portale richiede altri dati: premi Login Wi-Fi"); completionHandler(nil); return
        }
        let alert = NSAlert(); alert.messageText = "Richiesta del portale Wi-Fi"; alert.informativeText = prompt
        let field = NSTextField(frame: NSRect(x: 0, y: 0, width: 320, height: 24))
        field.stringValue = defaultText ?? ""; alert.accessoryView = field
        alert.addButton(withTitle: "Invia"); alert.addButton(withTitle: "Annulla")
        alert.beginSheetModal(for: window) { response in completionHandler(response == .alertFirstButtonReturn ? field.stringValue : nil) }
    }
    func webView(_ webView: WKWebView, createWebViewWith configuration: WKWebViewConfiguration,
                 for action: WKNavigationAction, windowFeatures: WKWindowFeatures) -> WKWebView? {
        if let url = action.request.url, ["http", "https"].contains(url.scheme ?? "") { webView.load(action.request) }
        return nil
    }
    func webView(_ webView: WKWebView, requestMediaCapturePermissionFor origin: WKSecurityOrigin,
                 initiatedByFrame frame: WKFrameInfo, type: WKMediaCaptureType,
                 decisionHandler: @escaping (WKPermissionDecision) -> Void) { decisionHandler(.deny) }
}
