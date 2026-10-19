// SmartLB menubar app v4 — l'app E' l'interruttore.
//
// App in esecuzione  => proxy ON (SLB attivo, load balancing)
// App chiusa (Quit)  => proxy OFF (internet default)
// App crashata       => il watchdog (smartlb-guard) spegne il proxy
//
// Mentre e' in esecuzione, l'app gestisce anche il captive portal: se la rete
// richiede un login, spegne il proxy per far uscire il popup, poi lo riaccende.

import AppKit
import SwiftUI
import Foundation

let BASE       = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("ClaudeCode/smartlb-mac").path
let CTL_BIN    = BASE + "/bin/smartlbctl"
let PANIC_SH   = BASE + "/scripts/panic.sh"
let STATUS_URL = URL(string: "http://127.0.0.1:8473/status")!
let HEARTBEAT  = (NSString("~/.config/smartlb/app-heartbeat").expandingTildeInPath as String)
/// Directory di stato condivisa con il coordinatore Go.
let SLB_STATE_DIR = (NSString("~/.config/smartlb").expandingTildeInPath as String)

struct IfaceStatus: Codable {
    let name: String
    let index: Int?
    let hardware_port: String
    let ipv4: String
    let rtt_ms: Double
    let loss: Double
    let samples: Int
    let bw_mbps: Double?
    let quarantined: Bool?
    let standby: Bool?
    let health: String?
    let ipv4_health: String?
    let ipv6_health: String?
    let ipv4_probe_error: String?
    let ipv6_probe_error: String?
    let sample_age_ms: Int?
    let proof_age_ms: Int?
    let reason: String?
    let bandwidth_known: Bool?
    let up_bw_mbps: Double?
    let down_bw_mbps: Double?
    let up_bandwidth_known: Bool?
    let down_bandwidth_known: Bool?
    let bulk_eligible: Bool?
    let automatic_eligible: Bool?
    let eligible: Bool?
    let retry_after_ms: Int?
    // share_pct: quota storica delle SCELTE di policy (non necessariamente il
    // socket poi davvero stabilito). Vedi bytes_share_pct/conn_share_pct.
    let share_pct: Double?
    let up_bytes: Int64?
    let down_bytes: Int64?
    let bytes_share_pct: Double?
    let conn_share_pct: Double?
}
/// Telemetria in-memory del daemon dall'avvio: assente su un daemon che non
/// la espone ancora, mai da leggere come zero in quel caso.
struct Telemetry: Codable {
    let started_at: String
    let window_seconds: Int
    let attempts: Int64
    let successes: Int64
    let failures: Int64
    let recovered: Int64
    let hedge_wins: Int64
    let cancelled: Int64
    let blocked: Int64
    let last_recovery_ms: Double?
}
struct Status: Codable {
    let rtt_metric: String?
    var latencyLabel: String { rtt_metric == "https_data_transfer" ? "dati HTTPS" : "ping" }
    let ifaces: [IfaceStatus]
    let dns_fallback: Bool?
    let telemetry: Telemetry?
    // Historical telemetry rows and the unbound fallback have no NIC index.
    // Keep them in totals, but never use them to decide how many paths exist.
    var activeIfaces: [IfaceStatus] { ifaces.filter { ($0.index ?? 1) > 0 } }
    // A link with stale samples, high loss, or a live circuit-breaker
    // quarantine is visible to the user but is not a usable second path. The
    // previous activeIfaces count kept SOCKS on just because en0 still existed
    // during a DHCP roam, even though it had already measured 100% loss.
    var usableIfaces: [IfaceStatus] {
        activeIfaces.filter { link in
            if let automatic = link.automatic_eligible { return automatic && !(link.quarantined ?? false) }
            if let bulk = link.bulk_eligible { return bulk && !(link.quarantined ?? false) }
            return link.samples >= 3 && link.loss < 0.45 && !(link.quarantined ?? false)
                && (link.sample_age_ms == nil || (0...4000).contains(link.sample_age_ms!))
        }
    }
}

struct Evaluation {
    let daemonUp: Bool
    let proxyOn: Bool
    let netState: String       // open | captive | offline
    let mode: String           // balanced | dns-fallback | direct | fallback | captive | offline
    let status: Status?
    var retryAfter: Double = 0
}

/// Tutto quello che il giro di valutazione deve sapere del giro precedente.
/// Viene costruito sul main thread e passato per copia alla coda di rete: la
/// coda non legge nessun campo mutabile della UI, quindi non esiste piu' il
/// caso in cui `mode` viene scritto sul main mentre la coda lo sta leggendo.
struct EvalInput {
    let generation: UInt64
    let failureRounds: Int
    let lastSwitchAt: Date
    let healthyRounds: Int
    let mode: String
    let captiveWiFiKey: String
    let captiveWiFiPending: Bool
    let lastHeartbeatAt: Date
    let lastProxyNote: String
}

/// Il risultato del giro, che il main thread applica in blocco. La coda non
/// scrive niente: propone, e il proprietario dello stato decide.
struct EvalOutput {
    let generation: UInt64
    let failureRounds: Int
    let evaluation: Evaluation
    let healthyRounds: Int
    let lastSwitchAt: Date
    let captiveWiFiKey: String
    let captiveWiFiPending: Bool
    let wifiDevice: String
    let wifiState: String
    let lastHeartbeatAt: Date
    let lastProxyNote: String
}

/// L'esito della sonda Wi-Fi, che prima veniva scritto direttamente in quattro
/// campi dell'oggetto dalla coda di rete.
struct WiFiProbe {
    var needsLogin = false
    var key = ""
    var pending = false
    var device = ""
    var state = "offline"
}

// A redirect is a portal even when its response body is empty. HTTP 200
// alone is insufficient: many captive gateways return their login page as 200.
func captiveResponseState(_ response: String) -> String {
    let parts = response.trimmingCharacters(in: .whitespacesAndNewlines)
        .components(separatedBy: "\n")
    guard let code = parts.last else { return "offline" }
    let body = parts.dropLast().joined(separator: "\n").trimmingCharacters(in: .whitespacesAndNewlines)
    if code == "200" && body == "<HTML><HEAD><TITLE>Success</TITLE></HEAD><BODY>Success</BODY></HTML>" { return "open" }
    if code == "200" || ["301", "302", "303", "307", "308"].contains(code) { return "captive" }
    return "offline"
}

// Only web destinations returned by the Wi-Fi probe may reach the browser.
func loginPortalURL(_ probe: String) -> URL? {
    let lines = probe.trimmingCharacters(in: .whitespacesAndNewlines).components(separatedBy: "\n")
    guard let code = lines.last, let status = Int(code), (200..<400).contains(status) else { return nil }
    let redirect = lines.dropLast().joined(separator: "\n").trimmingCharacters(in: .whitespacesAndNewlines)
    guard let url = URL(string: redirect.isEmpty ? "http://captive.apple.com/hotspot-detect.html" : redirect),
          ["http", "https"].contains(url.scheme?.lowercased() ?? ""),
          let host = url.host, !host.isEmpty, url.user == nil, url.password == nil else { return nil }
    return url
}

func keepCaptive(previous: Bool, state: String) -> Bool {
    state == "captive" || (previous && state == "offline")
}

enum ProxyPreference: String { case automatic, on, off }

/// Lo stato del coordinatore Go, letto da `smartlbctl proxy-state`. Qui non
/// c'e' niente di calcolato dall'app: generation, preferenza, distanza
/// dall'ultimo spegnimento di sicurezza e prove di rientro vivono in un solo
/// posto e sopravvivono al riavvio dell'app, che prima li perdeva tutti.
struct CoordinatorState: Equatable {
    var generation: UInt64 = 0
    var proxy = "off"
    var preference: ProxyPreference = .automatic
    var consistent = true
    var secondsSinceSafety: Double = .infinity
    var retryAfter: Double = 0
    var rearmsInWindow = 0
    var maxRearms = 3
    var safetyWindow: Double = 300
    var available = false
}

/// parseCoordinatorState non fallisce mai in modo silenzioso: se il JSON non
/// si legge, `available` resta falso e l'app lo dice nel log invece di
/// comportarsi come se il coordinatore avesse detto "tutto a posto".
func parseCoordinatorState(_ raw: String) -> CoordinatorState? {
    guard let data = raw.data(using: .utf8),
          let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { return nil }
    guard let generation = obj["generation"] as? NSNumber,
          let proxy = obj["proxy"] as? String,
          let consistent = obj["consistent"] as? Bool else { return nil }
    var s = CoordinatorState()
    s.generation = generation.uint64Value
    s.proxy = proxy
    s.consistent = consistent
    s.preference = ProxyPreference(rawValue: (obj["preference"] as? String) ?? "") ?? .automatic
    if let since = obj["seconds_since_safety"] as? NSNumber {
        // Il Go non puo' scrivere +Inf in JSON: manda un numero enorme, che
        // qui torna a significare "non e' mai successo".
        s.secondsSinceSafety = since.doubleValue >= 1e8 ? .infinity : since.doubleValue
    }
    s.rearmsInWindow = (obj["rearms_in_window"] as? NSNumber)?.intValue ?? 0
    s.maxRearms = (obj["max_rearms"] as? NSNumber)?.intValue ?? 3
    s.safetyWindow = (obj["safety_window_s"] as? NSNumber)?.doubleValue ?? 300
    s.retryAfter = (obj["retry_after_s"] as? NSNumber)?.doubleValue ?? 0
    s.available = true
    return s
}

enum ProxyTransition: Equatable {
    case enable
    case disable
    case keep
}

/// Quello che sappiamo della rete in questo istante.
struct NetSignals {
    var paths: Int
    var daemonUp: Bool
    var proxyOK: Bool       // nome risolto e raggiunto attraverso SmartLB
    var directOK: Bool      // stessa prova senza proxy
    var proxyByIPOK: Bool   // solo indirizzo IP, nessun DNS di mezzo
    var wifiCaptive: Bool = false
}

struct NetDecision: Equatable {
    var action: ProxyTransition
    var mode: String
    var netState: String
}

/// Secondi di quiete richiesti prima di riaccendere il proxy. Spegnere resta
/// immediato: il fail-open non si negozia. Riaccendere invece aspetta, ed e'
/// quello che impedisce il ping-pong (27 accensioni e spegnimenti in un'ora il
/// 2026-08-06) quando un collegamento entra ed esce dal funzionamento.
let proxyEnableDwell: Double = 8

/// Dopo un auto-heal del guard (il proxy spento perche' bloccava la rete) non
/// si riaccende subito: si aspetta, si vuole il percorso sano per due giri di
/// fila, con attese progressive dopo guasti ripetuti. Serve
/// a rientrare da soli quando il guasto era transitorio, come lo scollegamento
/// del telefono del 2026-08-06, senza tornare al ping-pong.
let autohealCooldown: Double = 30
let autohealWindow: Double = 300
let autohealMaxRearms = 3
let rearmProofRounds = 2

/// Codice di uscita con cui smartlbctl dice "rifiutato", che non e' un guasto:
/// cooldown di sicurezza, decisione stantia, off manuale.
let exitRefusedByCoordinator: Int32 = 3

/// Unica regola di decisione dell'app. Principio: si sta dove si naviga. Il
/// proxy resta acceso solo se ha appena dimostrato di funzionare, si spegne
/// appena esiste una prova che senza si sta meglio, e non si riaccende a raffica.
func decideNetwork(_ s: NetSignals, proxyEnabled: Bool, secondsSinceSwitch: Double,
                   failureRounds: Int = .max,
                   secondsSinceAutoheal: Double = .infinity,
                   healthyRounds: Int = .max,
                   rearmsLastHour: Int = 0, retryAfter: Double? = nil, preference: ProxyPreference = .automatic) -> NetDecision {
    func turnOff(_ mode: String, _ netState: String) -> NetDecision {
        NetDecision(action: proxyEnabled ? .disable : .keep, mode: mode, netState: netState)
    }
    func turnOn(_ mode: String) -> NetDecision {
        if proxyEnabled { return NetDecision(action: .keep, mode: mode, netState: "open") }
        let delay = rearmsLastHour == 0 ? 30.0 : (rearmsLastHour == 1 ? 120.0 : 300.0)
        let remaining = retryAfter ?? max(0, delay - secondsSinceAutoheal)
        if remaining > 0 {
            return NetDecision(action: .keep, mode: "attesa", netState: s.directOK ? "open" : "unknown")
        }
        if healthyRounds < rearmProofRounds { return NetDecision(action: .keep, mode: "verifica", netState: s.directOK ? "open" : "unknown") }
        if secondsSinceSwitch >= proxyEnableDwell {
            return NetDecision(action: .enable, mode: mode, netState: "open")
        }
        // Percorso sano ma troppo presto per rientrare: si naviga diretti ancora
        // per qualche secondo invece di far oscillare la configurazione di rete.
        return NetDecision(action: .keep, mode: "fallback", netState: "open")
    }

    if preference == .off {
        return turnOff("manual-off", s.wifiCaptive ? "captive" : (s.directOK ? "open" : "offline"))
    }
    if s.wifiCaptive {
        if preference == .on && s.daemonUp && s.proxyOK {
            let d = turnOn("balanced")
            return NetDecision(action: d.action, mode: d.mode, netState: "captive")
        }
        // Do not cut the only verified Internet path when the default route
        // still points at the captive Wi-Fi instead of the working second link.
        if s.proxyOK && !s.directOK {
            return NetDecision(action: .keep, mode: "captive", netState: "captive")
        }
        return turnOff("captive", "captive")
    }
    if !s.daemonUp {
        return turnOff(s.directOK ? "fallback" : "offline", s.directOK ? "open" : "offline")
    }
    // Con un solo collegamento non c'e' niente da bilanciare: la rete nativa fa
    // le stesse cose con un pezzo in meno che puo' rompersi.
    if s.paths < 2 && s.directOK && preference != .on {
        return turnOff("direct", (s.directOK || s.proxyOK) ? "open" : "offline")
    }
    if s.proxyOK { return turnOn(s.paths < 2 ? "proxy-on" : "balanced") }
    if s.directOK {
        if proxyEnabled && failureRounds < 2 { return NetDecision(action: .keep, mode: "verifica", netState: "unknown") }
        return turnOff("fallback", "open")
    }
    // Nomi morti ovunque ma la rete per IP risponde: e' il DNS di sistema a
    // essere avvelenato (tethering senza piu' giga, portale che dirotta la 53).
    // SmartLB e' l'unico componente capace di chiedere a un altro resolver:
    // spegnerlo qui significa restare senza nomi e basta.
    if s.proxyByIPOK {
        // An IP response diagnoses DNS trouble, but cannot prove that ordinary
        // named HTTPS traffic works. It preserves an existing proxy only.
        return NetDecision(action: .keep, mode: proxyEnabled ? "dns-fallback" : "verifica", netState: "unknown")
    }
    return NetDecision(action: .keep, mode: "verifica", netState: "unknown")
}

/// Log dell'app nello stesso formato del daemon: <ts ISO> app ev=... k=v.
/// Si scrive solo quando qualcosa cambia, cosi' il file resta corto e la
/// sequenza delle decisioni si legge tutta d'un fiato quando qualcosa va storto.
func logEvent(_ name: String, _ fields: [(String, String)] = []) {
    let f = ISO8601DateFormatter()
    f.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
    // Stessa ora del daemon: confrontare due log con fusi diversi e' il modo
    // piu' veloce per perdere mezz'ora durante un guasto.
    f.timeZone = TimeZone.current
    let body = fields.map { key, value in
        let needsQuotes = value.contains(" ") || value.contains("=") || value.isEmpty
        return needsQuotes ? "\(key)=\"\(value)\"" : "\(key)=\(value)"
    }.joined(separator: " ")
    print("\(f.string(from: Date())) app ev=\(name)\(body.isEmpty ? "" : " " + body)")
    fflush(stdout)
}

func parseISO8601(_ s: String) -> Date? {
    let withFraction = ISO8601DateFormatter()
    withFraction.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
    if let d = withFraction.date(from: s) { return d }
    return ISO8601DateFormatter().date(from: s)
}

final class AppController: NSObject, NSApplicationDelegate {
    var statusItem: NSStatusItem!
    var menu = NSMenu()
    /// Strato SwiftUI: la barra e il pannello leggono da qui.
    let model = SLBModel()
    let portalLogin = PortalAutoLogin()
    var wifiSnapshot = (key: "", device: "", state: "offline")
    var hosting: SLBPassthroughHost<SLBStatusLabel>?
    let popover = NSPopover()
    var dismissMonitor: Any?
    var last: Status?
    var daemonUp = false
    var proxyOn = false
    var netState = "?"   // open | captive | offline
    var mode = "offline"
    var captiveWiFiKey = ""
    var captiveWiFiPending = false
    let networkQueue = DispatchQueue(label: "com.shaun.smartlb.network-control", qos: .utility)
    var evaluating = false
    var downloadsController: SLBDownloadsWindowController?
    var timer: Timer?
    var hbTimer: Timer?
    private let monitorActivity = SLBMonitorActivity()
    /// Quando il proxy e' stato acceso o spento l'ultima volta: alimenta
    /// l'isteresi che impedisce di far oscillare la configurazione di rete.
    var lastSwitchAt = Date.distantPast
    /// Giri consecutivi in cui il percorso del proxy si e' dimostrato sano, e
    /// riaccensioni fatte subito dopo un auto-heal nell'ultima ora: insieme
    /// decidono se vale la pena riprovare o se e' meglio restare diretti.
    var healthyRounds = 0
    var failureRounds = 0
    var lastEvalGeneration: UInt64 = 0
    var lastHeartbeatAt = Date.distantPast
    /// Esito dell'ultimo comando proxy: tiene corto il log quando un rifiuto
    /// si ripete a ogni giro.
    var lastProxyNote = ""

    func applicationDidFinishLaunching(_ n: Notification) {
        statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        statusItem.button?.toolTip = "SmartLB"

        if let button = statusItem.button {
            let host = SLBPassthroughHost(rootView: SLBStatusLabel(model: model))
            host.translatesAutoresizingMaskIntoConstraints = false
            button.addSubview(host)
            NSLayoutConstraint.activate([
                host.leadingAnchor.constraint(equalTo: button.leadingAnchor),
                host.trailingAnchor.constraint(equalTo: button.trailingAnchor),
                host.topAnchor.constraint(equalTo: button.topAnchor),
                host.bottomAnchor.constraint(equalTo: button.bottomAnchor),
            ])
            hosting = host
            button.target = self
            button.action = #selector(togglePanel)
            button.sendAction(on: [.leftMouseUp, .rightMouseUp])
        }

        model.autoLoginEnabled = portalLogin.enabled
        portalLogin.onStatus = { [weak self] message in
            guard let self else { return }
            if self.model.autoLoginStatus != message { logEvent("portal", [("status", message)]) }
            self.model.autoLoginStatus = message
        }
        popover.behavior = .transient
        popover.animates = true
        let panel = NSHostingController(rootView: SLBPanel(
            model: model,
            onProxyToggle: { [weak self] in self?.toggleProxy() },
            onRetryNow: { [weak self] in self?.toggleProxy(retryNow: true) },
            onLogin: { [weak self] in self?.openWiFiLogin(NSMenuItem()) },
            onAutoLoginChanged: { [weak self] value in self?.portalLogin.setEnabled(value) },
            onDashboard: { [weak self] in self?.openDash(NSMenuItem()) },
            onPanic: { [weak self] in self?.doPanic(NSMenuItem()) },
            onQuit: { [weak self] in self?.quitClean(NSMenuItem()) },
            onDownloads: { [weak self] in self?.openDownloads() }
        ))
        panel.sizingOptions = [.preferredContentSize]
        popover.contentViewController = panel

        rebuildMenu()
        updateIcon()
        Timer.scheduledTimer(withTimeInterval: 1.0, repeats: true) { [weak self] _ in
            self?.syncWidth()
        }
        monitorActivity.start()
        writeHeartbeat()
        logEvent("start", [("pid", "\(ProcessInfo.processInfo.processIdentifier)"),
                           ("dwell", "\(Int(proxyEnableDwell))s")])
        networkQueue.async { [weak self] in self?.migrateLegacyPreferenceIfNeeded() }
        // Tenta di accendere subito (se la rete e' aperta lo confermera' il tick).
        evaluate()
        timer = Timer.scheduledTimer(withTimeInterval: 2.0, repeats: true) { [weak self] _ in
            self?.evaluate()
        }
        // Heartbeat ogni 2s: se l'app muore o si blocca, il watchdog lo rileva
        // (heartbeat non aggiornato) e spegne il proxy -> internet default.
        hbTimer = SLBHeartbeat.schedule { [weak self] in
            self?.writeHeartbeat()
        }
    }

    // applicationWillTerminate: chiusura pulita => spegni il proxy => internet default.
    func applicationWillTerminate(_ n: Notification) {
        timer?.invalidate()
        hbTimer?.invalidate()
        monitorActivity.stop()
        portalLogin.stop()
        removeHeartbeat()
        // Intento AUTOMATICO, non manuale: chiudere l'app spegne il proxy per
        // sicurezza, non significa che l'utente lo voglia spento per sempre.
        // Con --mode manual il prossimo avvio non riaccenderebbe mai piu' da solo.
        _ = shell(CTL_BIN, ["sysproxy-off", "--mode", "auto", "--reason", "app_quit"])
    }

    func writeHeartbeat() {
        let dir = (HEARTBEAT as NSString).deletingLastPathComponent
        try? FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true)
        try? String(Int(Date().timeIntervalSince1970)).write(toFile: HEARTBEAT, atomically: true, encoding: .utf8)
    }
    func removeHeartbeat() { try? FileManager.default.removeItem(atPath: HEARTBEAT) }

    /// Legge lo stato del coordinatore. E' una lettura economica per contratto:
    /// `proxy-state` apre un file e stampa, non lancia nessun networksetup.
    func readCoordinatorState() -> CoordinatorState {
        let r = run(CTL_BIN, ["proxy-state"])
        guard r.status == 0, let parsed = parseCoordinatorState(r.output) else {
            return CoordinatorState()
        }
        return parsed
    }

    /// Migrazione una-tantum della preferenza manuale, che prima viveva nei
    /// UserDefaults dell'app ed era invisibile a guard e CLI. Si fa una volta
    /// sola: rifarla a ogni giro riscriverebbe la preferenza del coordinatore
    /// sopra a quella scelta nel frattempo dalla riga di comando.
    func migrateLegacyPreferenceIfNeeded() {
        let defaults = UserDefaults.standard
        if defaults.bool(forKey: "proxyPreferenceMigrated") { return }
        let legacy = ProxyPreference(rawValue: defaults.string(forKey: "proxyManualPreference") ?? "")
        if let legacy, legacy != .automatic {
            let r = run(CTL_BIN, ["proxy-pref", legacy.rawValue])
            if r.status != 0 {
                // Non si segna come migrata: si riprova al prossimo avvio,
                // invece di perdere per sempre la preferenza dell'utente.
                logEvent("preference_migration_failed", [("preference", legacy.rawValue),
                                                         ("msg", firstLine(r.output))])
                return
            }
            logEvent("preference_migrated", [("preference", legacy.rawValue)])
        }
        defaults.set(true, forKey: "proxyPreferenceMigrated")
    }

    // Il controllo gira fuori dal main thread: curl/networksetup non possono
    // fermare l'heartbeat e indurre il watchdog a spegnere il proxy per errore.
    // Lo stato della UI resta pero' di proprieta' del main thread: qui si passa
    // una copia immutabile e si riapplica il risultato in blocco.
    func evaluate() {
        if evaluating { return }
        evaluating = true
        let input = EvalInput(generation: lastEvalGeneration, failureRounds: failureRounds, lastSwitchAt: lastSwitchAt, healthyRounds: healthyRounds,
                              mode: mode, captiveWiFiKey: captiveWiFiKey,
                              captiveWiFiPending: captiveWiFiPending,
                              lastHeartbeatAt: lastHeartbeatAt, lastProxyNote: lastProxyNote)
        networkQueue.async { [weak self] in
            guard let self = self else { return }
            let out = self.evaluateNetwork(input)
            DispatchQueue.main.async {
                let result = out.evaluation
                self.daemonUp = result.daemonUp
                self.proxyOn = result.proxyOn
                self.netState = result.netState
                self.mode = result.mode
                self.last = result.status
                self.model.retryAfter = result.retryAfter
                self.healthyRounds = out.healthyRounds
                self.failureRounds = out.failureRounds
                self.lastEvalGeneration = out.generation
                self.lastSwitchAt = out.lastSwitchAt
                self.captiveWiFiKey = out.captiveWiFiKey
                self.captiveWiFiPending = out.captiveWiFiPending
                self.lastHeartbeatAt = out.lastHeartbeatAt
                self.lastProxyNote = out.lastProxyNote
                self.wifiSnapshot = (key: out.captiveWiFiKey, device: out.wifiDevice, state: out.wifiState)
                self.portalLogin.observe(networkKey: out.captiveWiFiKey, device: out.wifiDevice,
                                         state: out.wifiState)
                self.evaluating = false
                self.updateIcon()
                self.rebuildMenu()
            }
        }
    }

    func evaluateNetwork(_ input: EvalInput) -> EvalOutput {
        // La generation si cattura PRIMA delle sonde, che costano secondi: se
        // qualcun altro commuta nel frattempo, il coordinatore rifiutera' una
        // accensione decisa su un mondo che non esiste piu'.
        let coord = readCoordinatorState()
        let preference = coord.preference
        let daemon = isListening(host: "127.0.0.1", port: 1080)
        let status = fetchStatusSync()
        // Topology and measured health are different: a recovering second NIC
        // must not switch the system proxy off while SOCKS still works.
        let paths = status?.activeIfaces.count ?? 0
        var proxy = socksEnabled()

        let wifi = probeWiFi(status, previousKey: input.captiveWiFiKey,
                             previousPending: input.captiveWiFiPending)
        let wifiLogin = wifi.needsLogin

        // Le sonde costano: si fanno solo finche' servono a decidere.
        // Il percorso SmartLB si prova per primo perche' il SOCKS lega ogni
        // socket a un'interfaccia scelta e continua a passare dal Wi-Fi sano
        // anche quando la route di default punta a un collegamento morto.
        let proxyOK = daemon && connectivityOK(["--socks5-hostname", "127.0.0.1:1080"])
        var rawDirect = "unknown"
        if !proxyOK || !proxy || wifiLogin || preference == .off || paths < 2 {
            rawDirect = directState()
        }
        // Con un solo collegamento il daemon sonda tre IP indipendenti ogni
        // secondo: la sua evidenza continua vale piu' di un singolo timeout.
        let directOK = rawDirect == "open"
        var proxyByIP = false
        if daemon && !proxyOK && !directOK {
            proxyByIP = reachableByIP(["--socks5-hostname", "127.0.0.1:1080"])
        }

        let signals = NetSignals(paths: paths, daemonUp: daemon, proxyOK: proxyOK,
                                 directOK: directOK, proxyByIPOK: proxyByIP, wifiCaptive: wifiLogin)
        let since = Date().timeIntervalSince(input.lastSwitchAt)
        let sameGeneration = coord.available && input.generation == coord.generation
        let healthyRounds = proxyOK && !wifiLogin ? (sameGeneration ? input.healthyRounds : 0) + 1 : 0
        let failureRounds = !proxyOK && directOK ? (sameGeneration ? input.failureRounds : 0) + 1 : 0
        // Cooldown e prove di rientro arrivano dal coordinatore: prima stavano
        // in RAM e un riavvio dell'app li azzerava, riaprendo il ping-pong che
        // dovevano impedire.
        let sinceHeal = coord.secondsSinceSafety
        let decision = decideNetwork(signals, proxyEnabled: proxy, secondsSinceSwitch: since,
                                     failureRounds: failureRounds,
                                     secondsSinceAutoheal: sinceHeal,
                                     healthyRounds: healthyRounds,
                                     rearmsLastHour: coord.rearmsInWindow, retryAfter: coord.retryAfter, preference: preference)

        // Le misure che hanno prodotto la decisione si scrivono solo quando la
        // decisione o il modo cambiano: e' l'unico momento in cui servono.
        var fields: [(String, String)] = [
            ("mode", decision.mode), ("action", "\(decision.action)"),
            ("paths", "\(paths)"), ("daemon", "\(daemon)"),
            ("via_proxy", "\(proxyOK)"), ("wifi_captive", "\(wifiLogin)"), ("direct", "\(directOK)"),
            ("by_ip", "\(proxyByIP)"), ("raw_direct", rawDirect),
            ("proxy_was", "\(proxy)"),
            ("since_switch", since > 3600 ? "mai" : String(format: "%.0fs", since)),
            ("generation", "\(coord.generation)"),
        ]
        if !coord.available { fields.append(("coordinator", "non leggibile")) }
        else if !coord.consistent { fields.append(("coordinator", "stato incoerente")) }
        if sinceHeal < autohealWindow {
            fields.append(("since_autoheal", String(format: "%.0fs", sinceHeal)))
            fields.append(("healthy_rounds", "\(healthyRounds)"))
            fields.append(("rearms_1h", "\(coord.rearmsInWindow)"))
        }

        var lastSwitchAt = input.lastSwitchAt
        // La nota dell'ultimo comando si trascina finche' non cambia: cosi' un
        // rifiuto che si ripete ogni due secondi lascia una riga sola nel log.
        var proxyNote = input.lastProxyNote
        switch decision.action {
        case .enable:
            // Intento AUTOMATICO con la generation catturata prima delle sonde:
            // se il mondo e' cambiato nel frattempo il coordinatore rifiuta,
            // e va bene cosi', al giro dopo si riparte da sonde fresche.
            let r = run(CTL_BIN, ["sysproxy-on", "--mode", "auto",
                                  "--generation", "\(coord.generation)",
                                  "--reason", "app_" + decision.mode])
            proxy = socksEnabled()
            if r.status == 0 {
                lastSwitchAt = Date()
                proxyNote = "on"
            } else {
                // Nessun successo inventato: si registra il rifiuto vero.
                proxyNote = "on_rifiutato:\(r.status)"
            }
            fields.append(("proxy_cmd", proxyNote))
            if r.status != 0 { fields.append(("proxy_cmd_msg", firstLine(r.output))) }
        case .disable:
            // Fail-open immediato: non lasciare il Mac dietro un SOCKS che non
            // ha appena superato il controllo end-to-end. Resta un intento
            // automatico: non tocca la preferenza manuale dell'utente.
            let r = run(CTL_BIN, ["sysproxy-off", "--mode", decision.mode == "fallback" ? "safety" : "auto",
                                  "--generation", "\(coord.generation)",
                                  "--reason", "app_" + decision.mode])
            proxy = socksEnabled()
            lastSwitchAt = Date()
            proxyNote = r.status == 0 ? "off" : "off_fallito:\(r.status)"
            fields.append(("proxy_cmd", proxyNote))
            if r.status != 0 { fields.append(("proxy_cmd_msg", firstLine(r.output))) }
        case .keep:
            break
        }

        // Si scrive quando cambia qualcosa, e comunque ogni cinque minuti: in
        // venti ore di stato fermo l'app aveva lasciato due righe in tutto.
        // Un rifiuto ripetuto ogni due secondi conta come una cosa sola.
        var lastHeartbeatAt = input.lastHeartbeatAt
        let changed = decision.mode != input.mode || proxyNote != input.lastProxyNote
        if changed || Date().timeIntervalSince(input.lastHeartbeatAt) >= 300 {
            logEvent(changed ? "decision" : "heartbeat", fields)
            lastHeartbeatAt = Date()
        }

        // Il portale con login va riconosciuto anche quando la decisione era
        // gia' presa: il popup di macOS esce solo con il proxy spento.
        let evaluation: Evaluation
        if !proxyOK && rawDirect == "captive" {
            evaluation = Evaluation(daemonUp: daemon, proxyOn: proxy, netState: "captive",
                                    mode: "captive", status: status)
        } else {
            evaluation = Evaluation(daemonUp: daemon, proxyOn: proxy, netState: decision.netState,
                                    mode: decision.mode, status: status, retryAfter: coord.retryAfter)
        }
        return EvalOutput(generation: coord.generation, failureRounds: failureRounds, evaluation: evaluation, healthyRounds: healthyRounds,
                          lastSwitchAt: lastSwitchAt, captiveWiFiKey: wifi.key,
                          captiveWiFiPending: wifi.pending, wifiDevice: wifi.device,
                          wifiState: wifi.state, lastHeartbeatAt: lastHeartbeatAt,
                          lastProxyNote: proxyNote)
    }

    /// Travasa lo stato nel modello osservabile: barra e pannello si ridisegnano soli.
    func updateIcon() {
        model.mode = mode
        model.netState = netState
        model.daemonUp = daemonUp
        model.proxyOn = proxyOn
        model.dnsFallback = last?.dns_fallback ?? false
        model.links = (last?.activeIfaces ?? [])
            .sorted { ($0.bw_mbps ?? 0) > ($1.bw_mbps ?? 0) }
            .map(\.linkInfo)
        // Totali di sessione: reali solo se almeno un'interfaccia porta la
        // telemetria byte; altrimenti restano assenti (daemon precedente).
        let haveByteTelemetry = last?.telemetry != nil
        model.upBytesTotal = haveByteTelemetry ? (last?.ifaces ?? []).reduce(0) { $0 + ($1.up_bytes ?? 0) } : nil
        model.downBytesTotal = haveByteTelemetry ? (last?.ifaces ?? []).reduce(0) { $0 + ($1.down_bytes ?? 0) } : nil
        model.telemetry = last?.telemetry
        model.sessionStartedAt = last?.telemetry.flatMap { parseISO8601($0.started_at) }
        model.lastUpdate = Date()
        syncWidth()
    }

    func syncWidth() {
        guard let hosting else { return }
        let width = max(26, ceil(hosting.fittingSize.width))
        if abs(statusItem.length - width) > 0.5 { statusItem.length = width }
    }

    @objc func togglePanel() {
        guard let button = statusItem.button else { return }
        if NSApp.currentEvent?.type == .rightMouseUp {
            statusItem.menu = menu
            button.performClick(nil)
            statusItem.menu = nil
            return
        }
        if popover.isShown {
            closePanel()
        } else {
            evaluate()
            popover.show(relativeTo: button.bounds, of: button, preferredEdge: .minY)
            NSApp.activate(ignoringOtherApps: true)
            popover.contentViewController?.view.window?.makeKey()
            startDismissWatch()
        }
    }

    func closePanel() {
        stopDismissWatch()
        popover.performClose(nil)
    }

    func startDismissWatch() {
        stopDismissWatch()
        dismissMonitor = NSEvent.addGlobalMonitorForEvents(
            matching: [.leftMouseDown, .rightMouseDown, .otherMouseDown]
        ) { [weak self] _ in
            guard let self else { return }
            if let frame = self.popover.contentViewController?.view.window?.frame,
               frame.contains(NSEvent.mouseLocation) { return }
            self.closePanel()
        }
        NotificationCenter.default.addObserver(self, selector: #selector(panelResigned),
                                               name: NSApplication.didResignActiveNotification, object: nil)
    }

    func stopDismissWatch() {
        if let dismissMonitor { NSEvent.removeMonitor(dismissMonitor) }
        dismissMonitor = nil
        NotificationCenter.default.removeObserver(self, name: NSApplication.didResignActiveNotification, object: nil)
    }

    @objc func panelResigned() {
        if popover.isShown { closePanel() }
    }

    @objc func openDownloads() {
        Task { @MainActor in
            self.closePanel()
            if self.downloadsController == nil { self.downloadsController = SLBDownloadsWindowController(network: self.model) }
            self.downloadsController?.present()
        }
    }

    func rebuildMenu() {
        menu.removeAllItems()
        let downloadsItem = NSMenuItem(title: "Scarica un file…", action: #selector(openDownloads), keyEquivalent: "")
        downloadsItem.target = self
        menu.addItem(downloadsItem)
        menu.addItem(.separator())

        let panic = NSMenuItem(title: "🚨 PANIC: ripristina internet",
                               action: #selector(doPanic(_:)), keyEquivalent: "p")
        panic.target = self
        panic.attributedTitle = NSAttributedString(
            string: "🚨 PANIC: ripristina internet",
            attributes: [.foregroundColor: NSColor.systemRed])
        menu.addItem(panic)
        menu.addItem(.separator())

        let stateLine: String
        if mode == "manual-off" { stateLine = "PROXY SPENTO MANUALMENTE" }
        else if mode == "direct" { stateLine = "INTERNET DIRETTO · 1 rete (protetto)" }
        else if mode == "dns-fallback" { stateLine = "SLB ATTIVO · DNS di sistema rotto, risolve SmartLB" }
        else if mode == "fallback" { stateLine = "INTERNET DIRETTO · fallback sicuro" }
        else if !daemonUp { stateLine = "daemon giu' (internet diretto)" }
        else if proxyOn { stateLine = "SLB ATTIVO (proxy verificato)" }
        else if netState == "captive" { stateLine = "rete con login: attendo (proxy off)" }
        else if netState == "offline" { stateLine = "offline (proxy off)" }
        else { stateLine = "in pausa (proxy off)" }
        let head = NSMenuItem(title: stateLine, action: nil, keyEquivalent: "")
        head.isEnabled = false
        menu.addItem(head)

        if let s = last, !s.activeIfaces.isEmpty {
            menu.addItem(.separator())
            for i in s.activeIfaces.sorted(by: { ($0.bw_mbps ?? 0) > ($1.bw_mbps ?? 0) }) {
                let port = i.hardware_port.isEmpty ? i.name : i.hardware_port
                let rtt = i.rtt_ms > 0 ? String(format: "%.0fms", i.rtt_ms) : "?"
                let capacity = i.linkInfo.capacityLabel.map { " · " + $0 } ?? ""
                var benched = i.bytes_share_pct.map { String(format: " · %.0f%% byte", $0) } ?? ""
                if i.quarantined ?? false { benched = " · IN QUARANTENA" }
                else if i.standby ?? false {
                    if i.automatic_eligible == true { benched = " · DISPONIBILE PER TRAFFICO AUTOMATICO" }
                    else if i.automatic_eligible == nil && i.bulk_eligible == true { benched = " · PRONTA PER DOWNLOAD E RECUPERO" }
                    else { benched = " · IN RISERVA" }
                }
                let it = NSMenuItem(
                    title: "\(port) · \(s.latencyLabel) \(rtt)\(capacity) · loss \(String(format: "%.0f%%", i.loss*100))\(benched)",
                    action: nil, keyEquivalent: "")
                it.isEnabled = false
                menu.addItem(it)
            }
            if s.dns_fallback == true {
                let it = NSMenuItem(title: "DNS: resolver di sistema aggirato da SmartLB",
                                    action: nil, keyEquivalent: "")
                it.isEnabled = false
                menu.addItem(it)
            }
        }

        menu.addItem(.separator())
        let login = NSMenuItem(title: "Login Wi-Fi", action: #selector(openWiFiLogin(_:)), keyEquivalent: "l")
        login.target = self
        menu.addItem(login)
        let dash = NSMenuItem(title: "Apri dashboard", action: #selector(openDash(_:)), keyEquivalent: "d")
        dash.target = self
        menu.addItem(dash)
        let quit = NSMenuItem(title: "Esci (torna a internet default)",
                              action: #selector(quitClean(_:)), keyEquivalent: "q")
        quit.target = self
        menu.addItem(quit)
    }

    func toggleProxy(retryNow: Bool = false) {
        guard !model.proxySwitching else { return }
        let enable = !model.proxyOn
        model.proxySwitching = true
        model.proxyMessage = nil
        // Share the evaluation queue: no pending automatic decision can undo
        // the click after this command, and the UI/heartbeat never waits on CLI.
        networkQueue.async { [weak self] in
            guard let self else { return }
            var message: String?
            var note = ""
            if enable {
                let result = requestManualEnable(retryNow: retryNow, run: { self.run(CTL_BIN, $0) }, healthy: {
                    self.isListening(host: "127.0.0.1", port: 1080) &&
                    self.connectivityOK(["--socks5-hostname", "127.0.0.1:1080"])
                })
                message = result.message
                note = result.note
            } else {
                let r = self.run(CTL_BIN, ["sysproxy-off", "--mode", "manual",
                                           "--reason", "app_toggle"])
                note = r.status == 0 ? "off" : "off_fallito:\(r.status)"
                if r.status != 0 {
                    message = "Non sono riuscito a spegnere il proxy: " + firstLine(r.output)
                }
            }
            let actual = self.socksEnabled()
            if actual != enable && message == nil {
                message = enable ? "Il proxy è rimasto spento: riprova tra poco." : "Non sono riuscito a spegnere il proxy: riprova."
            }
            logEvent("proxy_manual", [("requested", enable ? "on" : "off"),
                                      ("actual", actual ? "on" : "off"), ("esito", note)])
            DispatchQueue.main.async {
                self.proxyOn = actual
                self.mode = !enable && !actual ? "manual-off" : (actual ? "balanced" : "fallback")
                self.lastSwitchAt = Date()
                self.healthyRounds = 0
                self.lastProxyNote = note
                self.model.proxySwitching = false
                self.model.proxyMessage = message
                self.updateIcon()
                self.rebuildMenu()
                self.evaluate()
            }
        }
    }

    @objc func openWiFiLogin(_ sender: NSMenuItem) {
        closePanel()
        portalLogin.openManual(networkKey: wifiSnapshot.key, device: wifiSnapshot.device)
    }

    @objc func openDash(_ s: NSMenuItem) {
        if let u = URL(string: "http://127.0.0.1:8473/dashboard") { NSWorkspace.shared.open(u) }
    }

    @objc func quitClean(_ s: NSMenuItem) {
        removeHeartbeat()
        _ = shell(CTL_BIN, ["sysproxy-off", "--mode", "auto", "--reason", "app_quit"])
        NSApp.terminate(nil)
    }

    @objc func doPanic(_ s: NSMenuItem) {
        let out = shell("/bin/bash", [PANIC_SH])
        let a = NSAlert()
        a.messageText = "Panic eseguito — internet default ripristinato"
        a.informativeText = String(out.suffix(500))
        a.runModal()
        NSApp.terminate(nil)
    }

    // --- helpers ---

    // Always inspect Wi-Fi itself, including when a second link is healthy.
    // A timeout cannot release a known portal; only Success or disconnection can.
    func wifiDevice(_ status: Status?) -> String {
        var device = status?.activeIfaces.first(where: { $0.hardware_port == "Wi-Fi" })?.name ?? ""
        if device.isEmpty {
            let ports = shell("/usr/sbin/networksetup", ["-listallhardwareports"])
            let lines = ports.components(separatedBy: "\n")
            if let i = lines.firstIndex(of: "Hardware Port: Wi-Fi"), i + 1 < lines.count,
               lines[i + 1].hasPrefix("Device: ") {
                device = String(lines[i + 1].dropFirst(8))
            }
        }
        return device
    }

    /// Sonda il Wi-Fi e RESTITUISCE quello che ha visto, invece di scriverlo
    /// dentro l'oggetto dalla coda di rete mentre il main thread lo legge.
    func probeWiFi(_ status: Status?, previousKey: String, previousPending: Bool) -> WiFiProbe {
        var out = WiFiProbe()
        out.device = wifiDevice(status)
        let address = out.device.isEmpty ? "" : shell("/usr/sbin/ipconfig", ["getifaddr", out.device])
            .trimmingCharacters(in: .whitespacesAndNewlines)
        guard !address.isEmpty, address.split(separator: ".").count == 4 else {
            return out
        }
        let router = shell("/usr/sbin/ipconfig", ["getoption", out.device, "router"])
            .trimmingCharacters(in: .whitespacesAndNewlines)
        out.key = out.device + ":" + address + ":" + router
        let carried = out.key == previousKey ? previousPending : false
        out.state = appleState(["--interface", out.device])
        out.pending = keepCaptive(previous: carried, state: out.state)
        out.needsLogin = out.pending
        return out
    }

    func appleState(_ routeArgs: [String] = []) -> String {
        captiveResponseState(shell("/usr/bin/curl", routeArgs + ["--noproxy", "*", "-s",
            "--connect-timeout", "1", "--max-time", "2", "--max-filesize", "16384",
            "-w", "\n%{http_code}", "http://captive.apple.com/hotspot-detect.html"]))
    }

    func directState() -> String {
        if connectivityOK(["--noproxy", "*"]) { return "open" }
        return appleState() == "captive" ? "captive" : "offline"
    }

    func connectivityOK(_ routeArgs: [String]) -> Bool {
        let route = routeArgs.contains("--socks5-hostname") ? "socks" : "direct"
        return connectivityProof(run(CTL_BIN, ["check-connectivity", "--route", route]))
    }

    /// Raggiungibilita' per indirizzo IP, senza risolvere nessun nome: e' cio'
    /// che distingue "la rete e' giu'" da "il DNS di sistema e' avvelenato".
    func reachableByIP(_ routeArgs: [String]) -> Bool {
        let code = shell("/usr/bin/curl", routeArgs + ["-s", "--connect-timeout", "1", "--max-time", "2",
                                                       "-o", "/dev/null", "-w", "%{http_code}",
                                                       "https://1.1.1.1/"])
            .trimmingCharacters(in: .whitespacesAndNewlines)
        return !code.isEmpty && code != "000"
    }

    func socksEnabled() -> Bool {
        shell("/usr/sbin/scutil", ["--proxy"]).contains("SOCKSEnable : 1")
    }

    func isListening(host: String, port: Int) -> Bool {
        let t = Process()
        t.launchPath = "/usr/bin/nc"
        t.arguments = ["-z", "-G", "1", host, "\(port)"]
        t.standardOutput = FileHandle.nullDevice
        t.standardError = FileHandle.nullDevice
        do { try t.run(); t.waitUntilExit(); return t.terminationStatus == 0 }
        catch { return false }
    }

    func fetchStatusSync() -> Status? {
        let out = shell("/usr/bin/curl", ["--noproxy", "*", "-fsS", "--max-time", "1",
                                                STATUS_URL.absoluteString])
        guard let data = out.data(using: .utf8) else { return nil }
        return try? JSONDecoder().decode(Status.self, from: data)
    }

    @discardableResult
    func shell(_ path: String, _ args: [String]) -> String {
        return run(path, args).output
    }

    /// Come shell, ma restituisce anche il codice di uscita. Serve per i
    /// comandi del coordinatore, dove "rifiutato" e "riuscito" sono due cose
    /// diverse e l'app non deve confonderle.
    func run(_ path: String, _ args: [String]) -> CommandResult {
        let t = Process()
        t.launchPath = path
        t.arguments = args
        let p = Pipe(); t.standardOutput = p; t.standardError = p
        do { try t.run() } catch { return CommandResult(status: -1, output: "") }
        // Si legge prima di aspettare: un output piu' grande del buffer della
        // pipe bloccherebbe il processo figlio e con lui questo giro.
        let data = p.fileHandleForReading.readDataToEndOfFile()
        t.waitUntilExit()
        return CommandResult(status: t.terminationStatus,
                             output: String(data: data, encoding: .utf8) ?? "")
    }
}

struct CommandResult {
    let status: Int32
    let output: String
}

// Persist intent even when the daemon is unavailable or cooldown rejects the
// immediate transition. Otherwise an earlier manual off would remain forever
// while the UI promises to retry once connectivity returns.
func requestManualEnable(retryNow: Bool = false, run: ([String]) -> CommandResult,
                         healthy: () -> Bool) -> (message: String?, note: String) {
    let preference = run(["proxy-pref", "on"])
    guard preference.status == 0 else {
        return ("Non riesco a salvare la richiesta: " + firstLine(preference.output), "preferenza_fallita")
    }
    var generation: UInt64?
    if retryNow {
        let state = run(["proxy-state"])
        guard state.status == 0, let coord = parseCoordinatorState(state.output), coord.consistent else {
            return ("Stato del proxy in verifica. Riprova tra poco.", "stato_non_affidabile")
        }
        generation = coord.generation
    }
    guard healthy() else {
        return ("Il proxy non risponde. Riprenderò quando la connessione sarà disponibile.", "on_non_tentato")
    }
    var command = ["sysproxy-on", "--mode", "manual", "--reason", retryNow ? "app_retry_now" : "app_toggle"]
    if retryNow { command.append("--force") }
    if let generation { command += ["--generation", "\(generation)"] }
    let result = run(command)
    if result.status == exitRefusedByCoordinator {
        return ("Richiesta salvata: riproverò rispettando le protezioni. " + firstLine(result.output),
                "on_rifiutato:\(result.status)")
    }
    if result.status != 0 {
        return ("Non sono riuscito ad accendere il proxy. " + firstLine(result.output),
                "on_rifiutato:\(result.status)")
    }
    return (nil, "on")
}

func firstLine(_ text: String) -> String {
    text.trimmingCharacters(in: .whitespacesAndNewlines)
        .components(separatedBy: "\n").first ?? ""
}

func connectivityProof(_ result: CommandResult) -> Bool {
    guard result.status == 0, let data = result.output.data(using: .utf8),
          let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
          object["reachable"] as? Bool == true,
          let target = object["target"] as? String, !target.isEmpty else { return false }
    return true
}

extension NSFont {
    func withWeight(_ w: NSFont.Weight) -> NSFont {
        let d = fontDescriptor.addingAttributes([.traits: [NSFontDescriptor.TraitKey.weight: w]])
        return NSFont(descriptor: d, size: pointSize) ?? self
    }
}

if CommandLine.arguments.contains("--self-test-monitor-activity") {
    let failures = MainActor.assumeIsolated { SLBMonitorActivity.selfTest() }
    if failures.isEmpty {
        print("monitor activity self-test: PASS (idempotent lifecycle; idle/display sleep allowed; headless)")
        exit(0)
    }
    fputs("monitor activity self-test: FAIL -> \(failures.joined(separator: ", "))\n", stderr)
    exit(1)
}

if CommandLine.arguments.contains("--self-test-heartbeat") {
    let failures = MainActor.assumeIsolated { SLBHeartbeat.selfTest() }
    if failures.isEmpty {
        print("main run-loop heartbeat self-test: PASS (default/eventTracking/modalPanel; blocked main stops heartbeat)")
        exit(0)
    }
    fputs("main run-loop heartbeat self-test: FAIL -> \(failures.joined(separator: ", "))\n", stderr)
    exit(1)
}

if CommandLine.arguments.contains("--self-test-network-decision")
    || CommandLine.arguments.contains("--self-test-network") {
    func signals(paths: Int = 2, daemon: Bool = true, proxy: Bool = false,
                 direct: Bool = false, byIP: Bool = false, captive: Bool = false) -> NetSignals {
        NetSignals(paths: paths, daemonUp: daemon, proxyOK: proxy, directOK: direct, proxyByIPOK: byIP, wifiCaptive: captive)
    }
    // CLI failures, malformed output, and status-only probes cannot count as
    // HTTPS payload proof or re-enable the proxy.
    let validProof = CommandResult(status: 0, output: #"{"reachable":true,"target":"google-data"}"#)
    let old = Double(3600)   // nessuna commutazione recente
    let justSwitched = Double(1)

    var failures: [String] = []
    func check(_ name: String, _ ok: Bool) { if !ok { failures.append(name) } }
    check("prova HTTPS strutturata accettata", connectivityProof(validProof))
    check("errore CLI non diventa prova", !connectivityProof(CommandResult(status: 1, output: validProof.output)))
    check("status HTTP da solo non diventa prova", !connectivityProof(CommandResult(status: 0, output: "200")))
    check("prova priva di payload non passa", !connectivityProof(CommandResult(status: 0, output: #"{"reachable":true}"#)))
    check("prova fallita non passa", !connectivityProof(CommandResult(status: 0, output: #"{"reachable":false,"target":"google-data"}"#)))
    check("attesa mostra minuti e secondi", retryStatusText(95).contains("1 min 35 s"))


    let historyStatus = try! JSONDecoder().decode(Status.self, from: Data(#"{"ifaces":[{"name":"en0","index":4,"hardware_port":"Wi-Fi","ipv4":"127.0.0.1","rtt_ms":10,"loss":0,"samples":4},{"name":"en7","index":0,"hardware_port":"Storico","ipv4":"","rtt_ms":0,"loss":0,"samples":0},{"name":"system-ipv6","index":0,"hardware_port":"Fallback","ipv4":"","rtt_ms":0,"loss":0,"samples":0}]}"#.utf8))
    check("storico e fallback non diventano reti attive", historyStatus.activeIfaces.map { $0.name } == ["en0"])
    check("una sola rete con storico mantiene rete diretta",
          decideNetwork(signals(paths: historyStatus.activeIfaces.count, direct: true), proxyEnabled: true, secondsSinceSwitch: old).action == .disable)
    let degradedStatus = try! JSONDecoder().decode(Status.self, from: Data(#"{"ifaces":[{"name":"en0","index":4,"hardware_port":"Wi-Fi","ipv4":"192.168.1.2","rtt_ms":0,"loss":1,"samples":15,"quarantined":false},{"name":"en7","index":7,"hardware_port":"iPhone USB","ipv4":"172.20.10.2","rtt_ms":80,"loss":0,"samples":15,"quarantined":false}]}"#.utf8))
    check("rete con 100% loss non diventa secondo percorso", degradedStatus.usableIfaces.map { $0.name } == ["en7"])
    check("un percorso utile non lascia SOCKS acceso",
          decideNetwork(signals(paths: degradedStatus.usableIfaces.count, direct: true), proxyEnabled: true, secondsSinceSwitch: old).action == .disable)

    var toggleCommands: [[String]] = []
    let deferredToggle = requestManualEnable(run: { args in
        toggleCommands.append(args)
        return CommandResult(status: 0, output: "")
    }, healthy: { false })
    check("accensione offline conserva intento per il rientro",
          toggleCommands == [["proxy-pref", "on"]] && deferredToggle.note == "on_non_tentato")
    toggleCommands = []
    let refusedPreference = requestManualEnable(run: { args in
        toggleCommands.append(args)
        return CommandResult(status: 1, output: "stato non scrivibile")
    }, healthy: { fatalError("nessuna sonda dopo un intento non salvato") })
    check("intento non salvato non promette il rientro",
          toggleCommands.count == 1 && refusedPreference.note == "preferenza_fallita")
    toggleCommands = []
    let cooldownToggle = requestManualEnable(run: { args in
        toggleCommands.append(args)
        return CommandResult(status: args.first == "proxy-pref" ? 0 : 3, output: "cooldown")
    }, healthy: { true })
    check("cooldown conserva intento senza forzare",
          toggleCommands.count == 2 && !toggleCommands[1].contains("--force") && cooldownToggle.note == "on_rifiutato:3")

    let retryState = #"{"generation":42,"proxy":"off","consistent":true}"#
    toggleCommands = []
    _ = requestManualEnable(retryNow: true, run: { args in
        toggleCommands.append(args)
        return CommandResult(status: 0, output: args.first == "proxy-state" ? retryState : "")
    }, healthy: { false })
    check("Riprova ora offline non attiva il proxy", !toggleCommands.contains { $0.first == "sysproxy-on" })
    toggleCommands = []
    _ = requestManualEnable(retryNow: true, run: { args in
        toggleCommands.append(args)
        return CommandResult(status: 0, output: args.first == "proxy-state" ? retryState : "")
    }, healthy: { true })
    check("Riprova ora con prova supera solo attesa", toggleCommands.last?.contains("--force") == true)
    check("Riprova ora conserva generation delle sonde", toggleCommands.last?.suffix(2) == ["--generation", "42"])
    toggleCommands = []
    _ = requestManualEnable(retryNow: true, run: { args in
        toggleCommands.append(args)
        return CommandResult(status: 0, output: "invalid")
    }, healthy: { fatalError("nessuna sonda con stato incoerente") })
    check("Riprova ora non forza uno stato incoerente", !toggleCommands.contains { $0.first == "sysproxy-on" })
    check("attesa leggibile in minuti", retryStatusText(120).contains("2 min"))
    check("attesa leggibile in secondi", retryStatusText(30).contains("30 s"))
    check("secondo guasto attende due minuti",
          decideNetwork(signals(proxy: true), proxyEnabled: false, secondsSinceSwitch: old,
                        secondsSinceAutoheal: 119, healthyRounds: 2, rearmsLastHour: 1).mode == "attesa")
    check("secondo guasto riprende dopo due minuti",
          decideNetwork(signals(proxy: true), proxyEnabled: false, secondsSinceSwitch: old,
                        secondsSinceAutoheal: 120, healthyRounds: 2, rearmsLastHour: 1).action == .enable)
    check("guasti ripetuti riprendono dopo cinque minuti",
          decideNetwork(signals(proxy: true), proxyEnabled: false, secondsSinceSwitch: old,
                        secondsSinceAutoheal: 300, healthyRounds: 2, rearmsLastHour: 9).action == .enable)

    check("Wi-Fi captive prevale su iPhone sano",
          decideNetwork(signals(proxy: true, direct: true, captive: true), proxyEnabled: true, secondsSinceSwitch: old)
            == NetDecision(action: .disable, mode: "captive", netState: "captive"))
    check("non riaccende durante login",
          decideNetwork(signals(proxy: true, direct: true, captive: true), proxyEnabled: false, secondsSinceSwitch: old).action == .keep)
    check("captive anche su singola rete",
          decideNetwork(signals(paths: 1, captive: true), proxyEnabled: true, secondsSinceSwitch: old).netState == "captive")

    check("captive non taglia unico percorso Internet",
          decideNetwork(signals(proxy: true, captive: true), proxyEnabled: true, secondsSinceSwitch: old).action == .keep)
    check("302 senza body e captive", captiveResponseState("\n302") == "captive")
    check("pagina login 200 e captive", captiveResponseState("<html>Login</html>\n200") == "captive")
    check("Success verificato", captiveResponseState("<HTML><HEAD><TITLE>Success</TITLE></HEAD><BODY>Success</BODY></HTML>\n200") == "open")
    check("timeout non e captive", captiveResponseState("\n000") == "offline")
    check("errore server non e captive", captiveResponseState("bad gateway\n502") == "offline")
    check("timeout mantiene login", keepCaptive(previous: true, state: "offline"))
    check("Success libera login", !keepCaptive(previous: true, state: "open"))

    check("OFF manuale spegne anche percorso sano",
          decideNetwork(signals(proxy: true, direct: true), proxyEnabled: true, secondsSinceSwitch: old, preference: .off).action == .disable)
    check("OFF manuale non si riaccende da solo",
          decideNetwork(signals(proxy: true, direct: true), proxyEnabled: false, secondsSinceSwitch: old, preference: .off).action == .keep)
    check("ON manuale conserva SOCKS verificato su una sola rete",
          decideNetwork(signals(paths: 1, proxy: true), proxyEnabled: false, secondsSinceSwitch: old, preference: .on).action == .enable)
    check("ON manuale conserva protezione daemon",
          decideNetwork(signals(daemon: false, direct: true), proxyEnabled: true, secondsSinceSwitch: old, preference: .on).action == .disable)
    check("ON manuale conserva fail-open",
          decideNetwork(signals(direct: true), proxyEnabled: true, secondsSinceSwitch: old, preference: .on).action == .disable)
    check("ON manuale resta attivo durante login con altro percorso sano",
          decideNetwork(signals(proxy: true, direct: true, captive: true), proxyEnabled: true, secondsSinceSwitch: old, preference: .on).action == .keep)
    check("OFF manuale prevale sul captive",
          decideNetwork(signals(proxy: true, captive: true), proxyEnabled: true, secondsSinceSwitch: old, preference: .off).action == .disable)

    // Percorso sano: si accende, e restando sano non si tocca piu'.
    check("accende su percorso verificato",
          decideNetwork(signals(proxy: true), proxyEnabled: false, secondsSinceSwitch: old).action == .enable)
    check("resta acceso",
          decideNetwork(signals(proxy: true), proxyEnabled: true, secondsSinceSwitch: justSwitched).action == .keep)
    // Isteresi: non si riaccende a raffica subito dopo uno spegnimento.
    check("isteresi sull'accensione",
          decideNetwork(signals(proxy: true), proxyEnabled: false, secondsSinceSwitch: justSwitched).action == .keep)
    // Fail-open: se senza proxy si naviga e con il proxy no, si spegne subito.
    check("fail-open immediato",
          decideNetwork(signals(direct: true), proxyEnabled: true, secondsSinceSwitch: justSwitched).action == .disable)
    // DNS di sistema avvelenato: la rete per IP risponde, i nomi no. Il proxy
    // e' l'unico che sa chiedere altrove: resta acceso.
    let poisoned = decideNetwork(signals(byIP: true), proxyEnabled: true, secondsSinceSwitch: justSwitched)
    check("DNS avvelenato non spegne", poisoned.action == .keep)
    check("DNS avvelenato ha un modo suo", poisoned.mode == "dns-fallback")
    check("risposta IP da sola non riattiva SOCKS",
          decideNetwork(signals(byIP: true), proxyEnabled: false, secondsSinceSwitch: old,
                        healthyRounds: 20).action == .keep)

    // Buio totale: non si tocca niente, spegnere non aiuterebbe nessuno.
    check("buio totale non tocca",
          decideNetwork(signals(), proxyEnabled: true, secondsSinceSwitch: old).action == .keep)
    // Rientro dopo un auto-heal: prima si aspetta, poi si pretende la prova,
    // poi il backoff cresce fino a cinque minuti senza un blocco orario.
    check("subito dopo un auto-heal non si riaccende",
          decideNetwork(signals(proxy: true), proxyEnabled: false, secondsSinceSwitch: old,
                        secondsSinceAutoheal: 5, healthyRounds: 9).mode == "attesa")
    check("passata l'attesa serve la prova su due giri",
          decideNetwork(signals(proxy: true), proxyEnabled: false, secondsSinceSwitch: old,
                        secondsSinceAutoheal: 60, healthyRounds: 1).mode == "verifica")
    check("con la prova si riaccende",
          decideNetwork(signals(proxy: true), proxyEnabled: false, secondsSinceSwitch: old,
                        secondsSinceAutoheal: 60, healthyRounds: 2).action == .enable)
    check("guasti ripetuti attendono cinque minuti",
          decideNetwork(signals(proxy: true), proxyEnabled: false, secondsSinceSwitch: old,
                        secondsSinceAutoheal: 60, healthyRounds: 9,
                        rearmsLastHour: 3).mode == "attesa")
    check("finita l’attesa serve ancora la prova",
          decideNetwork(signals(proxy: true), proxyEnabled: false, secondsSinceSwitch: old,
                        secondsSinceAutoheal: 3600, healthyRounds: 0,
                        rearmsLastHour: 9).mode == "verifica")

    check("unico SOCKS funzionante preservato",
          decideNetwork(signals(paths: 1, proxy: true), proxyEnabled: true, secondsSinceSwitch: old).action == .keep)
    check("timeout isolato attende conferma",
          decideNetwork(signals(direct: true), proxyEnabled: true, secondsSinceSwitch: old, failureRounds: 1).action == .keep)
    check("due timeout ripristinano il diretto verificato",
          decideNetwork(signals(direct: true), proxyEnabled: true, secondsSinceSwitch: old, failureRounds: 2).action == .disable)
    check("seconda rete degradata non spegne SOCKS funzionante",
          decideNetwork(signals(paths: degradedStatus.activeIfaces.count, proxy: true, direct: true), proxyEnabled: true, secondsSinceSwitch: old).action == .keep)
    check("assenza di prove dichiarata come verifica",
          decideNetwork(signals(), proxyEnabled: true, secondsSinceSwitch: old).mode == "verifica")

    // Un solo collegamento: niente da bilanciare, si torna nativi.
    check("una sola rete torna diretta",
          decideNetwork(signals(paths: 1, direct: true), proxyEnabled: true, secondsSinceSwitch: old).action == .disable)
    // Daemon giu': il proxy non puo' restare acceso.
    check("daemon giu' spegne",
          decideNetwork(signals(daemon: false, direct: true), proxyEnabled: true, secondsSinceSwitch: old).action == .disable)

    // --- Stato del coordinatore: e' quello che alimenta le regole qui sopra ---
    let coordJSON = """
    {"generation":42,"proxy":"on","preference":"off","consistent":true,\
    "seconds_since_safety":12.5,"rearms_in_window":2,"max_rearms":3,\
    "cooldown_s":30,"safety_window_s":300,"last_reason":"guard_l3",\
    "last_override":false,"updated_unix":1757000000}
    """
    let coord = parseCoordinatorState(coordJSON)
    check("stato coordinatore letto", coord != nil)
    check("generation letta", coord?.generation == 42)
    check("preferenza manuale letta", coord?.preference == .off)
    check("prove di rientro lette", coord?.rearmsInWindow == 2)
    check("distanza dallo spegnimento letta", coord?.secondsSinceSafety == 12.5)
    check("coordinatore disponibile", coord?.available == true)
    // Il Go manda un numero enorme al posto di +Inf, che JSON non ha.
    let never = parseCoordinatorState(
        #"{"generation":1,"proxy":"off","consistent":true,"seconds_since_safety":1000000000}"#)
    check("mai spento per sicurezza vale infinito", never?.secondsSinceSafety == .infinity)
    check("stato incoerente riconosciuto",
          parseCoordinatorState(#"{"generation":3,"proxy":"on","consistent":false}"#)?.consistent == false)
    // Se il coordinatore non risponde, l'app deve accorgersene invece di
    // proseguire come se avesse detto "tutto a posto".
    check("json rotto non passa", parseCoordinatorState("{non json") == nil)
    check("campi mancanti non passano", parseCoordinatorState(#"{"proxy":"on"}"#) == nil)
    check("stato non disponibile e' dichiarato", CoordinatorState().available == false)
    check("stato non disponibile non impone cooldown",
          CoordinatorState().secondsSinceSafety == .infinity)
    // Un coordinatore muto non deve bloccare il fail-open.
    check("senza coordinatore il fail-open resta immediato",
          decideNetwork(signals(direct: true), proxyEnabled: true, secondsSinceSwitch: 1,
                        secondsSinceAutoheal: CoordinatorState().secondsSinceSafety,
                        rearmsLastHour: CoordinatorState().rearmsInWindow).action == .disable)
    check("prima riga di un errore su piu' righe",
          firstLine("proxy NON attivato: cooldown\nusa --force") == "proxy NON attivato: cooldown")

    if failures.isEmpty {
        print("network decision self-test: PASS")
        exit(0)
    }
    fputs("network decision self-test: FAIL -> \(failures.joined(separator: ", "))\n", stderr)
    exit(1)
}

if CommandLine.arguments.contains("--self-test-login") {
    precondition(loginPortalURL("https://portal.example/login?dst=test\n302")?.absoluteString == "https://portal.example/login?dst=test")
    precondition(loginPortalURL("\n200")?.host == "captive.apple.com")
    precondition(loginPortalURL("\n000") == nil)
    precondition(loginPortalURL("file:///tmp/test\n302") == nil)
    precondition(loginPortalURL("https://user:password@portal.example/\n302") == nil)
    precondition(loginPortalURL("https://portal.example/\n503") == nil)
    print("login URL self-test: PASS")
    exit(0)
}

if CommandLine.arguments.contains("--self-test-downloads") {
    let sample = Data(#"{"id":"fixture","state":"running","url_host":"example.test","output":"/tmp/file.bin","total_bytes":100,"completed_bytes":40,"network_bytes":50,"retry_bytes":10,"speed_mbps":12.5,"per_interface":{"en0":{"completed_bytes":25,"network_bytes":30,"retry_bytes":5,"speed_mbps":8,"network_speed_mbps":9}},"error":null,"sha256":null,"transfer_mode":"parallel_ranges"}"#.utf8)
    let job = try! JSONDecoder().decode(SLBDownloadJob.self, from: sample)
    precondition(job.progress == 0.4 && !job.finished && job.title == "file.bin")
    precondition(job.per_interface["en0"]?.completed_bytes == 25)
    precondition(job.modeLabel?.contains("parallelo") == true)
    let publishing = try! JSONDecoder().decode(SLBDownloadJob.self, from: Data(String(decoding: sample, as: UTF8.self).replacingOccurrences(of: "\"running\"", with: "\"publishing\"").utf8))
    precondition(publishing.stateLabel == "Salvo il file verificato" && !publishing.finished)
    let fresh = try! JSONDecoder().decode(Status.self, from: Data(#"{"ifaces":[{"name":"en7","index":7,"hardware_port":"iPhone USB","ipv4":"172.20.10.3","rtt_ms":90,"loss":0,"samples":3,"sample_age_ms":5000,"proof_age_ms":5000,"bulk_eligible":true,"eligible":false,"health":"active","standby":true}]}"#.utf8))
    precondition(fresh.usableIfaces.count == 1)
    precondition(fresh.ifaces[0].ipv4_probe_error == nil && fresh.ifaces[0].linkInfo.probeErrorLabel == nil)
    precondition(fresh.ifaces[0].automatic_eligible == nil)
    precondition(fresh.ifaces[0].linkInfo.evidenceLabel == "Pronta per download e recupero")
    let automatic = try! JSONDecoder().decode(Status.self, from: Data(#"{"ifaces":[{"name":"en7","index":7,"hardware_port":"iPhone USB","ipv4":"172.20.10.3","rtt_ms":90,"loss":0,"samples":3,"bulk_eligible":true,"automatic_eligible":true,"eligible":false,"health":"active","standby":true,"bw_mbps":250,"up_bw_mbps":12.5,"down_bw_mbps":80,"up_bandwidth_known":true,"down_bandwidth_known":true}]}"#.utf8))
    var automaticLink = automatic.ifaces[0].linkInfo
    precondition(automatic.usableIfaces.count == 1)
    precondition(automaticLink.evidenceLabel == "Disponibile per traffico automatico")
    precondition(automaticLink.capacityLabel == "Capacità osservata · ↓ 80 Mbps · ↑ 12 Mbps")
    automaticLink.upBandwidthKnown = false
    precondition(automaticLink.capacityLabel == "Capacità osservata · ↓ 80 Mbps · ↑ in misura")
    automaticLink.automaticEligible = false
    precondition(automaticLink.evidenceLabel == nil)
    automaticLink.quarantined = true
    automaticLink.automaticEligible = true
    precondition(automaticLink.evidenceLabel == "Verifica non riuscita, controllo il rientro")
    let excluded = try! JSONDecoder().decode(Status.self, from: Data(#"{"ifaces":[{"name":"en7","index":7,"hardware_port":"iPhone USB","ipv4":"172.20.10.3","rtt_ms":90,"loss":0,"samples":3,"bulk_eligible":true,"automatic_eligible":false,"health":"active"}]}"#.utf8))
    precondition(excluded.usableIfaces.isEmpty)
    let failed = try! JSONDecoder().decode(Status.self, from: Data(#"{"ifaces":[{"name":"en0","index":4,"hardware_port":"Wi-Fi","ipv4":"192.168.1.2","rtt_ms":0,"loss":1,"samples":3,"health":"quarantined","quarantined":true,"ipv4_health":"quarantined","ipv6_health":"suspect","ipv4_probe_error":"dns+timeout","ipv6_probe_error":"tls"}]}"#.utf8))
    var diagnostic = failed.ifaces[0].linkInfo
    precondition(diagnostic.probeErrorLabel == "Ultima prova fallita · IPv4: DNS non disponibile, tempo di attesa scaduto · IPv6: verifica TLS non riuscita")
    diagnostic.health = "active"
    diagnostic.quarantined = false
    precondition(diagnostic.probeErrorLabel == nil) // Retained historical errors must disappear on a healthy link.
    diagnostic.health = "probing"
    diagnostic.ipv4Health = "active"
    precondition(diagnostic.probeErrorLabel == "Ultima prova fallita · IPv6: verifica TLS non riuscita")
    diagnostic.ipv6Health = "unavailable"
    precondition(diagnostic.probeErrorLabel == nil)
    diagnostic.ipv4Health = "suspect"
    diagnostic.ipv4ProbeError = "https://example.invalid/private?secret=hidden"
    precondition(diagnostic.probeErrorLabel == "Ultima prova fallita · IPv4: verifica non riuscita")
    diagnostic.ipv4ProbeError = ""
    precondition(diagnostic.probeErrorLabel == nil)
    print("download UI contract self-test: PASS")
    exit(0)
}

if let index = CommandLine.arguments.firstIndex(of: "--render-panel"), CommandLine.arguments.count > index + 1 {
    let output = CommandLine.arguments[index + 1]
    MainActor.assumeIsolated {
        _ = NSApplication.shared
        NSApp.setActivationPolicy(.prohibited)
        NSApp.appearance = NSAppearance(named: .aqua)
        let model = SLBModel()
        model.mode = "balanced"
        model.netState = "open"
        model.daemonUp = true
        model.proxyOn = true
        model.sessionStartedAt = Date().addingTimeInterval(-1260)
        model.upBytesTotal = 104857600
        model.downBytesTotal = 1258291200
        model.telemetry = try! JSONDecoder().decode(Telemetry.self, from: Data(#"{"started_at":"2026-10-19T12:00:00Z","window_seconds":60,"attempts":128,"successes":125,"failures":3,"recovered":2,"hedge_wins":0,"cancelled":0,"blocked":0,"last_recovery_ms":120}"#.utf8))
        model.links = [
            LinkInfo(name: "en0", port: "Wi-Fi", ip: "", rtt: 24, loss: 0, mbps: 110, samples: 5, health: "active", upBytes: 62914560, downBytes: 838860800, bytesSharePct: 66, proofAgeMs: 1000, upMbps: 25, downMbps: 110, upBandwidthKnown: true, downBandwidthKnown: true, automaticEligible: true),
            LinkInfo(name: "en7", port: "iPhone USB", ip: "", rtt: 75, loss: 0, mbps: 65, samples: 5, standby: true, health: "active", upBytes: 41943040, downBytes: 419430400, bytesSharePct: 34, proofAgeMs: 2000, upMbps: 12.5, downMbps: 65, upBandwidthKnown: false, downBandwidthKnown: true, automaticEligible: true)
        ]
        let view = NSHostingView(rootView: SLBPanel(model: model, onProxyToggle: {}, onRetryNow: {}, onLogin: {}, onAutoLoginChanged: { _ in }, onDashboard: {}, onPanic: {}, onQuit: {}).environment(\.colorScheme, .light).background(Color(nsColor: .windowBackgroundColor)))
        let size = NSSize(width: 372, height: ceil(view.fittingSize.height))
        let window = NSWindow(contentRect: NSRect(origin: .zero, size: size), styleMask: [.borderless], backing: .buffered, defer: false)
        window.appearance = NSAppearance(named: .aqua)
        window.contentView = view
        view.frame = NSRect(origin: .zero, size: size)
        window.layoutIfNeeded()
        view.layoutSubtreeIfNeeded()
        let image = view.bitmapImageRepForCachingDisplay(in: view.bounds)!
        view.cacheDisplay(in: view.bounds, to: image)
        try! image.representation(using: .png, properties: [:])!.write(to: URL(fileURLWithPath: output))
    }
    print("automatic traffic panel preview rendered")
    exit(0)
}

if let index = CommandLine.arguments.firstIndex(of: "--render-downloads"), CommandLine.arguments.count > index + 1 {
    let output = CommandLine.arguments[index + 1]
    MainActor.assumeIsolated {
        _ = NSApplication.shared
        NSApp.setActivationPolicy(.prohibited)
        NSApp.appearance = NSAppearance(named: .aqua)
        let network = SLBModel()
        network.links = [LinkInfo(name: "en0", port: "Wi-Fi", ip: "", rtt: 40, loss: 0, mbps: 110, samples: 5, health: "active"), LinkInfo(name: "en7", port: "iPhone USB", ip: "", rtt: 75, loss: 0, mbps: 65, samples: 5, health: "active")]
        let model = SLBDownloadsModel()
        model.url = "https://example.test/archivio.zip"
        model.output = "/Users/example/Downloads/archivio.zip"
        let data = Data(#"{"id":"preview","state":"running","url_host":"example.test","output":"/Users/example/Downloads/archivio.zip","total_bytes":104857600,"completed_bytes":62914560,"network_bytes":63963136,"retry_bytes":1048576,"speed_mbps":142.8,"per_interface":{"en0":{"completed_bytes":41943040,"network_bytes":42991616,"retry_bytes":1048576,"speed_mbps":95.2,"network_speed_mbps":97.5},"en7":{"completed_bytes":20971520,"network_bytes":20971520,"retry_bytes":0,"speed_mbps":47.6,"network_speed_mbps":47.6}},"error":null,"sha256":null,"transfer_mode":"parallel_ranges"}"#.utf8)
        model.jobs = [try! JSONDecoder().decode(SLBDownloadJob.self, from: data)]
        let view = NSHostingView(rootView: SLBDownloadsView(model: model, network: network).environment(\.colorScheme, .light).background(Color(nsColor: .windowBackgroundColor)))
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 660, height: 720), styleMask: [.borderless], backing: .buffered, defer: false)
        window.appearance = NSAppearance(named: .aqua)
        window.contentView = view
        view.frame = NSRect(x: 0, y: 0, width: 660, height: 720)
        window.layoutIfNeeded()
        view.layoutSubtreeIfNeeded()
        let image = view.bitmapImageRepForCachingDisplay(in: view.bounds)!
        view.cacheDisplay(in: view.bounds, to: image)
        try! image.representation(using: .png, properties: [:])!.write(to: URL(fileURLWithPath: output))
    }
    print("download UI preview rendered")
    exit(0)
}

// Il lock si prende DOPO i self-test (che escono prima di arrivare qui) e
// prima di qualunque decisione di rete.
if !acquireSingleInstanceLock(directory: SLB_STATE_DIR, name: "app") {
    fputs("SmartLB e' gia' in esecuzione: esco senza toccare il proxy.\n", stderr)
    exit(0)
}

// Prima di NSApplication e di WebKit: vedi NetworkWarmup.swift (crash 2026-09-06).
warmUpNetworkFramework()

let app = NSApplication.shared
app.setActivationPolicy(.accessory)
let delegate = AppController()
app.delegate = delegate
app.run()
