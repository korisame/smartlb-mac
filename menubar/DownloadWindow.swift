import AppKit
import SwiftUI
import Observation

struct SLBDownloadPath: Codable {
    let completed_bytes: Int64
    let network_bytes: Int64
    let retry_bytes: Int64
    let speed_mbps: Double
    let network_speed_mbps: Double
}

struct SLBDownloadJob: Codable, Identifiable {
    let id: String
    let state: String
    let url_host: String
    let output: String
    let total_bytes: Int64
    let completed_bytes: Int64
    let network_bytes: Int64
    let retry_bytes: Int64
    let speed_mbps: Double
    let per_interface: [String: SLBDownloadPath]
    let error: String?
    let sha256: String?
    let transfer_mode: String

    var finished: Bool { ["completed", "failed", "cancelled"].contains(state) }
    var progress: Double { total_bytes > 0 ? min(1, Double(completed_bytes) / Double(total_bytes)) : 0 }
    var title: String { URL(fileURLWithPath: output).lastPathComponent }
    var stateLabel: String {
        switch state {
        case "queued": return "In coda"
        case "running": return "Download in corso"
        case "verifying": return "Verifico il file"
        case "publishing": return "Salvo il file verificato"
        case "cancelling": return "Annullamento"
        case "completed": return "Completato e verificato"
        case "cancelled": return "Annullato"
        case "failed": return "Non completato"
        default: return "In preparazione"
        }
    }
    var modeLabel: String? {
        switch transfer_mode {
        case "parallel_ranges": return "Trasferimento parallelo sulle reti verificate"
        case "single_stream_no_strong_validator": return "Flusso singolo: il server non garantisce una versione stabile per i blocchi"
        case "single_stream_server_no_ranges": return "Flusso singolo: il server non supporta gli intervalli"
        default: return nil
        }
    }
}

@MainActor @Observable
final class SLBDownloadsModel {
    var url = ""
    var output = ""
    var expectedHash = ""
    var jobs: [SLBDownloadJob] = []
    var message: String?
    var starting = false
    @ObservationIgnored private var refreshing = false
    @ObservationIgnored private let session: URLSession

    init() {
        let config = URLSessionConfiguration.ephemeral
        config.connectionProxyDictionary = [:]
        config.timeoutIntervalForRequest = 5
        config.timeoutIntervalForResource = 8
        config.urlCache = nil
        session = URLSession(configuration: config)
    }

    func chooseOutput() {
        let panel = NSSavePanel()
        panel.title = "Salva il download"
        panel.canCreateDirectories = true
        panel.directoryURL = FileManager.default.urls(for: .downloadsDirectory, in: .userDomainMask).first
        panel.nameFieldStringValue = URL(string: url)?.lastPathComponent.isEmpty == false ? URL(string: url)!.lastPathComponent : "download"
        panel.message = "Scegli un nome nuovo: i file esistenti vengono conservati."
        panel.begin { [weak self] response in
            if response == .OK, let location = panel.url { self?.output = location.path }
        }
    }

    private func request(_ path: String, method: String = "GET", body: Data? = nil) async throws -> Data {
        let keyURL = URL(fileURLWithPath: SLB_STATE_DIR).appendingPathComponent("api-token")
        let token = try String(contentsOf: keyURL, encoding: .utf8).trimmingCharacters(in: .whitespacesAndNewlines)
        var req = URLRequest(url: URL(string: "http://127.0.0.1:8473" + path)!)
        req.httpMethod = method
        req.httpBody = body
        req.setValue("Bearer " + token, forHTTPHeaderField: "Authorization")
        if body != nil { req.setValue("application/json", forHTTPHeaderField: "Content-Type") }
        let (data, response) = try await session.data(for: req)
        guard let response = response as? HTTPURLResponse, (200...299).contains(response.statusCode) else {
            let decoded = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
            let error = decoded?["error"] as? String ?? "Il motore non risponde alla richiesta."
            throw NSError(domain: "SmartLB.Download", code: 1, userInfo: [NSLocalizedDescriptionKey: error])
        }
        return data
    }

    func refresh() async {
        if refreshing { return }
        refreshing = true
        defer { refreshing = false }
        do {
            let data = try await request("/downloads")
            jobs = try JSONDecoder().decode([SLBDownloadJob].self, from: data).reversed()
        } catch {
            if jobs.isEmpty { message = "Download non disponibile: " + error.localizedDescription }
        }
    }

    func start() async {
        if starting { return }
        let address = url.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let parsed = URL(string: address), parsed.scheme == "https", parsed.host != nil else {
            message = "Inserisci il collegamento HTTPS diretto al file."
            return
        }
        guard !output.isEmpty else { message = "Scegli dove salvare il file."; return }
        guard !FileManager.default.fileExists(atPath: output) else {
            message = "Il file esiste già. Scegli un nome nuovo per conservarlo."
            return
        }
        starting = true
        defer { starting = false }
        var payload: [String: Any] = ["url": address, "output": output, "streams": 8]
        let hash = expectedHash.trimmingCharacters(in: .whitespacesAndNewlines)
        if !hash.isEmpty { payload["sha256"] = hash }
        do {
            let body = try JSONSerialization.data(withJSONObject: payload)
            _ = try await request("/downloads", method: "POST", body: body)
            message = nil
            await refresh()
        } catch { message = error.localizedDescription }
    }

    func cancel(_ job: SLBDownloadJob) async {
        do { _ = try await request("/downloads/" + job.id + "/cancel", method: "POST"); await refresh() }
        catch { message = error.localizedDescription }
    }
}

@MainActor
final class SLBDownloadsWindowController: NSWindowController {
    let downloadModel = SLBDownloadsModel()
    private var refreshTimer: Timer?
    init(network: SLBModel) {
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 660, height: 650),
                              styleMask: [.titled, .closable, .miniaturizable, .resizable], backing: .buffered, defer: false)
        window.title = "SmartLB · Download parallelo di un file"
        window.minSize = NSSize(width: 540, height: 480)
        super.init(window: window)
        window.contentViewController = NSHostingController(rootView: SLBDownloadsView(model: downloadModel, network: network))
        window.center()
        window.isReleasedWhenClosed = false
    }
    required init?(coder: NSCoder) { fatalError("init(coder:) unsupported") }
    func present() {
        showWindow(nil)
        window?.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
        Task { await downloadModel.refresh() }
        if refreshTimer == nil {
            refreshTimer = Timer.scheduledTimer(withTimeInterval: 1.0, repeats: true) { [weak self] _ in
                Task { @MainActor in
                    guard let self, self.window?.isVisible == true else { return }
                    await self.downloadModel.refresh()
                }
            }
        }
    }
}

struct SLBDownloadsView: View {
    @Bindable var model: SLBDownloadsModel
    var network: SLBModel
    private func label(_ name: String) -> String { network.links.first(where: { $0.name == name })?.port ?? name }
    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                VStack(alignment: .leading, spacing: 6) {
                    Text("Download parallelo di un file").font(.system(size: 24, weight: .semibold))
                    Text("Strumento facoltativo per un file tramite HTTP Range. Con il proxy attivo, SmartLB distribuisce già le nuove connessioni TCP delle app che lo usano.")
                        .font(.system(size: 12)).foregroundStyle(.secondary)
                }
                HStack(spacing: 8) {
                    ForEach(network.links) { link in
                        Label(link.port.isEmpty ? link.name : link.port, systemImage: link.quarantined ? "exclamationmark.circle" : "network")
                            .font(.system(size: 11, weight: .medium))
                            .padding(.horizontal, 10).padding(.vertical, 6)
                            .background(Capsule().fill(link.health == "active" && !link.quarantined ? SLBTheme.ok.opacity(0.15) : SLBTheme.warn.opacity(0.15)))
                    }
                }
                VStack(alignment: .leading, spacing: 10) {
                    TextField("Collegamento HTTPS al file", text: $model.url)
                        .textFieldStyle(.roundedBorder).accessibilityLabel("Collegamento al file")
                    HStack {
                        Text(model.output.isEmpty ? "Destinazione da scegliere" : model.output)
                            .font(.system(size: 11)).foregroundStyle(.secondary).lineLimit(2).textSelection(.enabled)
                        Spacer()
                        Button("Scegli destinazione…", action: model.chooseOutput)
                    }
                    DisclosureGroup("SHA-256 atteso, facoltativo") {
                        TextField("64 caratteri esadecimali", text: $model.expectedHash).textFieldStyle(.roundedBorder)
                    }.font(.system(size: 11))
                    HStack {
                        Text("Con server HTTP Range compatibili, distribuisce i blocchi sulle reti verificate e rispetta il limite dati dell’iPhone. Il file è disponibile dopo la verifica.")
                            .font(.system(size: 10)).foregroundStyle(.secondary)
                        Spacer()
                        Button(model.starting ? "Avvio…" : "Scarica") { Task { await model.start() } }
                            .buttonStyle(.borderedProminent).disabled(model.starting)
                    }
                }
                if let message = model.message {
                    Text(message).font(.system(size: 11)).foregroundStyle(SLBTheme.warn).textSelection(.enabled)
                }
                Divider()
                if model.jobs.isEmpty {
                    VStack(alignment: .leading, spacing: 5) {
                        Text("Nessun download in questa sessione").font(.system(size: 13, weight: .medium))
                        Text("Incolla il link diretto al file e scegli la destinazione.").font(.system(size: 11)).foregroundStyle(.secondary)
                    }.padding(.vertical, 8)
                }
                ForEach(model.jobs) { job in
                    VStack(alignment: .leading, spacing: 8) {
                        HStack {
                            VStack(alignment: .leading, spacing: 3) {
                                Text(job.title).font(.system(size: 13, weight: .semibold)).lineLimit(2)
                                Text(job.url_host + " · " + job.stateLabel).font(.system(size: 10)).foregroundStyle(.secondary)
                            }
                            Spacer()
                            if !job.finished {
                                Button("Annulla") { Task { await model.cancel(job) } }.disabled(["cancelling", "publishing"].contains(job.state))
                            } else if job.state == "completed" {
                                Button("Mostra nel Finder") { NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: job.output)]) }
                            }
                        }
                        ProgressView(value: job.progress)
                        HStack {
                            Text(SLBFormat.bytes(job.completed_bytes) + (job.total_bytes > 0 ? " / " + SLBFormat.bytes(job.total_bytes) : ""))
                            Spacer()
                            Text(String(format: "%.1f Mbps", job.speed_mbps))
                        }.font(.system(size: 11)).monospacedDigit()
                        ForEach(job.per_interface.keys.sorted(), id: \.self) { name in
                            if let path = job.per_interface[name] {
                                Text(label(name) + ": " + SLBFormat.bytes(path.completed_bytes) + String(format: " · %.1f Mbps", path.speed_mbps))
                                    .font(.system(size: 10)).foregroundStyle(.secondary).monospacedDigit()
                            }
                        }
                        if let mode = job.modeLabel { Text(mode).font(.system(size: 10)).foregroundStyle(.secondary) }
                        if job.retry_bytes > 0 { Text("Dati ritrasferiti: " + SLBFormat.bytes(job.retry_bytes)).font(.system(size: 10)).foregroundStyle(.secondary) }
                        if let error = job.error { Text(error).font(.system(size: 11)).foregroundStyle(SLBTheme.warn).textSelection(.enabled) }
                        if let hash = job.sha256 { Text("SHA-256: " + hash).font(.system(size: 9, design: .monospaced)).foregroundStyle(.secondary).textSelection(.enabled) }
                    }
                    .padding(14)
                    .background(RoundedRectangle(cornerRadius: 12).fill(.quaternary.opacity(0.3)))
                }
                Text("Puoi chiudere questa finestra: i download avviati proseguono.")
                    .font(.system(size: 10)).foregroundStyle(.secondary)
            }.padding(24).frame(maxWidth: .infinity, alignment: .leading)
        }
    }
}
