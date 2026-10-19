import AppKit
import SwiftUI
import Observation

// Strato visivo di SmartLB, allineato alle altre barre di Shaun (materiale di
// sistema, tipografia rounded, molle) ma con firma propria: barre di segnale in
// ciano, cosi' nella barra dei menu non si confonde con anelli, mezzelune,
// pillole batteria o onde.

enum SLBTheme {
    static let link    = Color(red: 0.22, green: 0.72, blue: 0.94)   // ciano
    static let ok      = Color(red: 0.18, green: 0.80, blue: 0.66)
    static let warn    = Color(red: 0.96, green: 0.72, blue: 0.31)
    static let danger  = Color(red: 0.90, green: 0.28, blue: 0.30)

    static let track = Color.primary.opacity(0.16)
    static let barTrack = Color.primary.opacity(0.28)

    static func color(for mode: String, daemonUp: Bool) -> Color {
        switch mode {
        case "balanced", "proxy-on": return link
        case "direct", "fallback", "manual-off": return ok
        case "dns-fallback", "captive": return warn
        case "offline": return danger
        default: return daemonUp ? warn : danger
        }
    }

    static func label(for mode: String) -> String {
        switch mode {
        case "balanced": "Bilanciato"
        case "proxy-on": "Proxy attivo"
        case "manual-off": "Spento"
        case "direct": "Diretto"
        case "fallback": "Fallback"
        case "dns-fallback": "DNS salvato"
        case "captive": "Login rete"
        case "offline": "Offline"
        case "verifica": "Verifica rete"
        default: mode.capitalized
        }
    }
}

/// Formattazione compatta per byte e durate di sessione, allineata a quella
/// gia' usata nella dashboard web (stessa unita', stessa soglia di arrotondamento).
enum SLBFormat {
    static func bytes(_ n: Int64) -> String {
        let units = ["B", "KB", "MB", "GB", "TB"]
        var value = Double(n)
        var i = 0
        while value >= 1024, i < units.count - 1 {
            value /= 1024
            i += 1
        }
        return String(format: i == 0 ? "%.0f%@" : "%.1f%@", value, units[i])
    }

    static func duration(since start: Date) -> String {
        let secs = max(0, Int(Date().timeIntervalSince(start)))
        let h = secs / 3600, m = (secs % 3600) / 60
        return h > 0 ? "\(h)h\(m)m" : "\(m)m"
    }
}

/// Barre di segnale: quante ne sono accese dice quanti collegamenti sani ci sono.
struct SignalBars: View {
    var active: Int
    var total: Int
    var tint: Color
    var height: CGFloat = 14
    var barWidth: CGFloat = 3
    var spacing: CGFloat = 2.2

    var body: some View {
        let count = max(2, min(4, total == 0 ? 2 : total))
        HStack(alignment: .bottom, spacing: spacing) {
            ForEach(0..<count, id: \.self) { i in
                let step = CGFloat(i + 1) / CGFloat(count)
                Capsule()
                    .fill(i < active ? AnyShapeStyle(tint) : AnyShapeStyle(Color.primary.opacity(0.32)))
                    .frame(width: barWidth, height: max(barWidth, height * (0.45 + 0.55 * step)))
            }
        }
        .frame(height: height, alignment: .bottom)
        .animation(.snappy(duration: 0.35), value: active)
    }
}

struct LinkInfo: Sendable, Equatable, Identifiable {
    var name: String
    var port: String
    var ip: String
    var rtt: Double
    var loss: Double
    var mbps: Double
    var samples: Int
    /// In panchina: ha fallito traffico vero e non riceve nuove connessioni
    /// finche' non scade la quarantena.
    var quarantined: Bool = false
    /// In riserva per latenza/stabilita'. Puo' restare disponibile al traffico
    /// automatico bilanciato/bandwidth quando il daemon lo conferma.
    var standby: Bool = false
    var health: String = ""
    /// Quota storica delle SCELTE di policy dell'ultimo minuto finite su
    /// questo link (non necessariamente il socket poi davvero stabilito).
    var share: Double = 0
    /// Byte SOCKS realmente scritti su questo link dall'avvio del daemon.
    var upBytes: Int64 = 0
    var downBytes: Int64 = 0
    /// Quota rolling (byte/connessioni reali stabilite): nil quando la
    /// finestra non ha ancora traffico misurabile, mai uno zero inventato.
    var bytesSharePct: Double? = nil
    var connSharePct: Double? = nil
    var proofAgeMs: Int? = nil
    var bandwidthKnown: Bool? = nil
    var upMbps: Double? = nil
    var downMbps: Double? = nil
    var upBandwidthKnown: Bool? = nil
    var downBandwidthKnown: Bool? = nil
    var bulkEligible: Bool? = nil
    var automaticEligible: Bool? = nil
    var retryAfterMs: Int? = nil
    var ipv4Health: String? = nil
    var ipv6Health: String? = nil
    var ipv4ProbeError: String? = nil
    var ipv6ProbeError: String? = nil
    var id: String { name }
    var evidenceLabel: String? {
        if quarantined {
            if let wait = retryAfterMs, wait > 0 { return "Verifica non riuscita. Riprovo tra \(max(1, (wait + 999) / 1000)) s" }
            return "Verifica non riuscita, controllo il rientro"
        }
        if health == "probing" || health == "suspect" || health == "recovering" { return "Verifico Internet su questa rete" }
        if standby && automaticEligible == true { return "Disponibile per traffico automatico" }
        if standby && automaticEligible == nil && bulkEligible == true { return "Pronta per download e recupero" }
        if let age = proofAgeMs, age >= 0 { return "Internet verificato \(age / 1000) s fa" }
        return nil
    }

    /// Capacita' osservate: non sono la velocita' nominale del collegamento.
    /// Un daemon precedente conserva la sua singola stima senza inventare
    /// una suddivisione download/upload che non ha misurato.
    var capacityLabel: String? {
        func value(_ mbps: Double?, _ known: Bool?) -> String {
            guard known != false, let mbps, mbps.isFinite, mbps > 0 else { return "in misura" }
            return String(format: mbps >= 10 ? "%.0f Mbps" : "%.1f Mbps", mbps)
        }
        if upMbps != nil || downMbps != nil || upBandwidthKnown != nil || downBandwidthKnown != nil {
            return "Capacità osservata · ↓ \(value(downMbps, downBandwidthKnown)) · ↑ \(value(upMbps, upBandwidthKnown))"
        }
        if mbps.isFinite && mbps > 0 && bandwidthKnown != false {
            return "Capacità osservata · " + value(mbps, bandwidthKnown)
        }
        return bandwidthKnown == false ? "Capacità in misura" : nil
    }

    /// Probe errors are historical until the next epoch. Show them only while
    /// the link and the affected family are still being verified or excluded.
    var probeErrorLabel: String? {
        guard quarantined || (!health.isEmpty && health != "active") else { return nil }
        let labels = ["dns": "DNS non disponibile", "tls": "verifica TLS non riuscita",
                      "timeout": "tempo di attesa scaduto", "payload": "risposta Internet non valida",
                      "interface": "interfaccia non disponibile", "transport": "connessione non riuscita"]
        func family(_ name: String, _ state: String?, _ error: String?) -> String? {
            guard state != "active", state != "unavailable", let error else { return nil }
            let codes = error.split(separator: "+").map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }.filter { !$0.isEmpty }
            guard !codes.isEmpty else { return nil }
            var reasons: [String] = []
            for code in codes {
                let reason = labels[code] ?? "verifica non riuscita"
                if !reasons.contains(reason) { reasons.append(reason) }
            }
            return "\(name): \(reasons.joined(separator: ", "))"
        }
        let families = [family("IPv4", ipv4Health, ipv4ProbeError),
                        family("IPv6", ipv6Health, ipv6ProbeError)].compactMap { $0 }
        return families.isEmpty ? nil : "Ultima prova fallita · " + families.joined(separator: " · ")
    }

    /// Qualita' 0...1: latenza e perdita pesano piu' della banda dichiarata.
    var quality: Double {
        let lat = rtt <= 0 ? 0.4 : max(0, min(1, 1 - (rtt - 10) / 300))
        let lossScore = max(0, 1 - loss * 2)
        return max(0, min(1, lat * 0.55 + lossScore * 0.45))
    }
}

extension IfaceStatus {
    var linkInfo: LinkInfo {
        LinkInfo(name: name, port: hardware_port, ip: ipv4,
                 rtt: rtt_ms, loss: loss, mbps: bw_mbps ?? 0,
                 samples: samples, quarantined: quarantined ?? false,
                 standby: standby ?? false, health: health ?? "", share: share_pct ?? 0,
                 upBytes: up_bytes ?? 0, downBytes: down_bytes ?? 0,
                 bytesSharePct: bytes_share_pct, connSharePct: conn_share_pct,
                 proofAgeMs: proof_age_ms, bandwidthKnown: bandwidth_known,
                 upMbps: up_bw_mbps, downMbps: down_bw_mbps,
                 upBandwidthKnown: up_bandwidth_known, downBandwidthKnown: down_bandwidth_known,
                 bulkEligible: bulk_eligible, automaticEligible: automatic_eligible, retryAfterMs: retry_after_ms,
                 ipv4Health: ipv4_health, ipv6Health: ipv6_health,
                 ipv4ProbeError: ipv4_probe_error, ipv6ProbeError: ipv6_probe_error)
    }
}

@Observable
final class SLBModel {
    var mode: String = "offline"
    var netState: String = "?"
    var daemonUp = false
    var proxyOn = false
    var proxySwitching = false
    var proxyMessage: String?
    var retryAfter: Double = 0
    var links: [LinkInfo] = []
    var autoLoginEnabled = true
    var autoLoginStatus = "Automatico per i portali compatibili"
    var loginBusy = false
    var loginMessage: String?
    var lastUpdate: Date?
    /// Il resolver di macOS non risponde nulla di usabile e SmartLB sta
    /// risolvendo i nomi per conto suo sulle interfacce vive.
    var dnsFallback = false
    /// Byte totali di sessione, sommati su tutte le interfacce. nil quando il
    /// daemon non espone questa telemetria (non uno zero inventato).
    var upBytesTotal: Int64?
    var downBytesTotal: Int64?
    var sessionStartedAt: Date?
    var telemetry: Telemetry?

    var color: Color { SLBTheme.color(for: mode, daemonUp: daemonUp) }
    var modeLabel: String { SLBTheme.label(for: mode) }

    var upBytesLabel: String { upBytesTotal.map(SLBFormat.bytes) ?? "n/d" }
    var downBytesLabel: String { downBytesTotal.map(SLBFormat.bytes) ?? "n/d" }
    var sessionLabel: String {
        guard let started = sessionStartedAt else { return "n/d" }
        return SLBFormat.duration(since: started)
    }
    /// Riepilogo compatto di tentativi/esiti osservati, per il pannello e per
    /// il sommario nativo. nil quando il daemon non espone telemetria.
    var telemetryLine: String? {
        guard let t = telemetry else { return nil }
        var parts = ["tentativi \(t.attempts)", "falliti \(t.failures)"]
        if t.recovered > 0 { parts.append("recuperati \(t.recovered)") }
        if t.hedge_wins > 0 { parts.append("hedge \(t.hedge_wins)") }
        if t.cancelled > 0 { parts.append("annullati \(t.cancelled)") }
        if let ms = t.last_recovery_ms { parts.append("ultimo recupero \(Int(ms))ms") }
        return parts.joined(separator: " · ")
    }

    /// Collegamenti considerati sani: pilotano le barre accese.
    var healthy: Int { links.filter { $0.loss < 0.5 && $0.samples >= 3 && !$0.quarantined && ($0.health == "" || $0.health == "active") }.count }

    var stateLine: String {
        if mode == "manual-off" { return "Proxy spento da te, internet diretto" }
        if mode == "dns-fallback" { return "DNS di sistema rotto, risolve SmartLB" }
        if mode == "direct" { return "Internet diretto verificato" }
        if mode == "fallback" { return "Proxy in pausa, internet diretto" }
        if !daemonUp { return netState == "open" ? "Daemon fermo, internet diretto" : "Daemon fermo, connettività non verificata" }
        if mode == "verifica" || mode == "offline" { return proxyOn ? "Proxy configurato, connettività in verifica" : "Connettività in verifica" }
        if mode == "attesa" && netState == "open" { return "Internet diretto verificato, proxy in attesa" }
        if proxyOn { return mode == "balanced" ? "Proxy verificato, traffico bilanciato" : "Proxy attivo" }
        if netState == "captive" { return "Rete Wi-Fi con login richiesto" }
        if netState == "offline" { return "Nessuna connessione" }
        return "In pausa, proxy fermo"
    }
}

// MARK: - Barra dei menu

struct SLBStatusLabel: View {
    var model: SLBModel

    var body: some View {
        HStack(spacing: 4) {
            SignalBars(active: model.mode == "offline" ? 0 : max(1, model.healthy),
                       total: max(2, model.links.count),
                       tint: model.color)
                .frame(width: 15)

            Text(model.mode == "balanced" ? "\(max(1, model.healthy))" : shortMode)
                .font(.system(size: 11, weight: .semibold, design: .rounded))
                .monospacedDigit()
                // Testo in colore label: resta leggibile su ogni sfondo.
                .foregroundStyle(model.mode == "offline" ? model.color : Color.primary)
        }
        .padding(.horizontal, 3)
        .frame(height: 22)
        .fixedSize()
    }

    private var shortMode: String {
        switch model.mode {
        case "direct": "1"
        case "fallback": "!"
        case "captive": "log"
        case "offline": "off"
        default: "\(max(1, model.healthy))"
        }
    }
}

// MARK: - Pannello

struct SLBPanel: View {
    var model: SLBModel
    var onProxyToggle: () -> Void
    var onRetryNow: () -> Void
    var onLogin: () -> Void
    var onAutoLoginChanged: (Bool) -> Void
    var onDashboard: () -> Void
    var onPanic: () -> Void
    var onQuit: () -> Void
    var onDownloads: () -> Void = {}

    var body: some View {
        VStack(alignment: .leading, spacing: 13) {
            header
            stage
            if let message = model.proxyMessage {
                Text(message).font(.system(size: 10)).foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            if !model.proxyOn && model.retryAfter > 0 && model.mode != "manual-off" && model.mode != "captive" {
                VStack(alignment: .leading, spacing: 6) {
                    Text(retryStatusText(model.retryAfter))
                        .font(.system(size: 11)).foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                    Button("Riprova ora", action: onRetryNow)
                        .disabled(model.proxySwitching)
                        .help("Verifica la connessione del proxy prima di riattivarlo")
                }
            }
            trafficSection
            Button(action: onDownloads) {
                Label("Scarica un file…", systemImage: "arrow.down.circle")
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
            .buttonStyle(SLBButtonStyle(tint: SLBTheme.link))
            .help("Strumento facoltativo per un singolo file: usa blocchi HTTP Range se il server li supporta. La distribuzione automatica delle app funziona con il proxy attivo.")
            if !model.links.isEmpty { linksSection }
            loginSection
            footer
        }
        .padding(16)
        .frame(width: 372)
        .background {
            ZStack {
                Rectangle().fill(.ultraThinMaterial)
                LinearGradient(colors: [model.color.opacity(0.12), .clear, SLBTheme.link.opacity(0.05)],
                               startPoint: .topLeading, endPoint: .bottomTrailing)
            }
            .ignoresSafeArea()
        }
        .animation(.smooth(duration: 0.3), value: model.mode)
    }

    private var header: some View {
        HStack(spacing: 10) {
            ZStack {
                Circle().fill(model.color.opacity(0.16))
                SignalBars(active: max(1, model.healthy), total: max(2, model.links.count),
                           tint: model.color, height: 14, barWidth: 2.6)
            }
            .frame(width: 28, height: 28)

            VStack(alignment: .leading, spacing: 1) {
                HStack(spacing: 6) {
                    Text("SmartLB").font(.system(size: 14, weight: .semibold))
                    Text(model.modeLabel)
                        .font(.system(size: 9.5, weight: .semibold, design: .rounded))
                        .padding(.horizontal, 6).padding(.vertical, 2)
                        .background(Capsule().fill(model.color.opacity(0.18)))
                        .foregroundStyle(model.color)
                }
                Text(model.stateLine)
                    .font(.system(size: 10.5))
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }
            Spacer(minLength: 0)
        }
    }

    private var stage: some View {
        HStack(spacing: 10) {
            SLBTile(icon: "network", label: "reti",
                    value: "\(model.links.count)", tint: SLBTheme.link)
            Button(action: onProxyToggle) {
                SLBTile(icon: model.proxySwitching ? "hourglass" : (model.proxyOn ? "shield.lefthalf.filled" : "shield.slash"),
                        label: "proxy", value: model.proxySwitching ? "attendi" : (model.proxyOn ? "attivo" : "fermo"),
                        tint: model.proxyOn ? SLBTheme.ok : .secondary)
                    .contentShape(RoundedRectangle(cornerRadius: 13))
            }
            .buttonStyle(.plain)
            .disabled(model.proxySwitching)
            .help(model.proxyOn ? "Clicca per spegnere il proxy" : "Clicca per accendere il proxy")
            .accessibilityLabel("Proxy")
            .accessibilityValue(model.proxySwitching ? "Operazione in corso" : (model.proxyOn ? "Acceso" : "Spento"))
            .accessibilityHint(model.proxyOn ? "Spegni il proxy" : "Accendi il proxy")
            SLBTile(icon: model.daemonUp ? "bolt.horizontal.circle" : "exclamationmark.triangle",
                    label: "daemon", value: model.daemonUp ? "su" : "giu'",
                    tint: model.daemonUp ? SLBTheme.ok : SLBTheme.danger)
        }
    }

    /// Byte di sessione e periodo osservato: "n/d" quando il daemon non
    /// espone ancora questa telemetria, mai uno zero inventato.
    private var trafficSection: some View {
        VStack(alignment: .leading, spacing: 5) {
            Text("Download e upload automatici")
                .font(.system(size: 11, weight: .semibold))
            Text("Per le app che usano SmartLB, con proxy attivo.")
                .font(.system(size: 9.5)).foregroundStyle(.secondary)
            HStack(spacing: 10) {
                SLBTile(icon: "arrow.up.circle", label: "upload", value: model.upBytesLabel, tint: SLBTheme.link)
                SLBTile(icon: "arrow.down.circle", label: "download", value: model.downBytesLabel, tint: SLBTheme.link)
                SLBTile(icon: "clock", label: "sessione", value: model.sessionLabel, tint: .secondary)
            }
            if let line = model.telemetryLine {
                Text(line).font(.system(size: 9.5)).foregroundStyle(.tertiary)
                    .lineLimit(2).fixedSize(horizontal: false, vertical: true)
            }
            Text("Nuove connessioni TCP · UDP/QUIC esclusi")
                .font(.system(size: 9)).foregroundStyle(.secondary)
                .help("Le modalità bilanciata e banda distribuiscono le nuove connessioni SOCKS TCP sulle reti sane disponibili. Le connessioni già attive restano sulla rete scelta. Le app che ignorano il proxy e il traffico UDP/QUIC sono fuori copertura.")
            Text("Traffico SOCKS dall’avvio · quote dell’ultimo minuto")
                .font(.system(size: 9)).foregroundStyle(.secondary)
        }
    }

    private var linksSection: some View {
        VStack(alignment: .leading, spacing: 7) {
            Text("Collegamenti")
                .font(.system(size: 9, weight: .semibold))
                .foregroundStyle(.tertiary)
                .textCase(.uppercase)
            ForEach(model.links) { link in
                VStack(alignment: .leading, spacing: 3) {
                    HStack(spacing: 6) {
                        Circle()
                            .fill(link.quarantined ? SLBTheme.danger : (!link.health.isEmpty && link.health != "active") ? SLBTheme.warn : link.loss < 0.2 ? SLBTheme.ok : (link.loss < 0.6 ? SLBTheme.warn : SLBTheme.danger))
                            .frame(width: 5, height: 5)
                        Text(link.port.isEmpty ? link.name : link.port)
                            .font(.system(size: 11.5, weight: .medium))
                            .lineLimit(1)
                        if link.quarantined || link.standby || link.health == "suspect" || link.health == "recovering" || link.health == "probing" {
                            Text(link.health == "recovering" ? "in recupero" : (link.health == "suspect" || link.health == "probing") ? "in verifica" : link.quarantined ? "in quarantena" : link.automaticEligible == true ? "automatica" : "in riserva")
                                .font(.system(size: 9, weight: .semibold))
                                .padding(.horizontal, 5).padding(.vertical, 1.5)
                                .background(Capsule().fill(SLBTheme.warn.opacity(0.18)))
                                .foregroundStyle(SLBTheme.warn)
                        }
                        Spacer(minLength: 0)
                        Text(detail(link))
                            .font(.system(size: 10, weight: .medium, design: .rounded))
                            .monospacedDigit()
                            .foregroundStyle(.secondary)
                    }
                    if let capacity = link.capacityLabel {
                        Text(capacity).font(.system(size: 9.5)).monospacedDigit()
                            .foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                            .help("Stime basate sul traffico misurato, separate per download e upload quando disponibili.")
                    }
                    if model.telemetry != nil {
                        Text("↑ \(SLBFormat.bytes(link.upBytes)) · ↓ \(SLBFormat.bytes(link.downBytes))")
                            .font(.system(size: 9.5)).monospacedDigit()
                            .foregroundStyle(.secondary)
                    }
                    if let evidence = link.evidenceLabel {
                        Text(evidence).font(.system(size: 9.5)).foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    if let problem = link.probeErrorLabel {
                        Text(problem).font(.system(size: 9.5)).foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                            .help(problem)
                    }
                    GeometryReader { geo in
                        ZStack(alignment: .leading) {
                            Capsule().fill(SLBTheme.track).frame(height: 4)
                            Capsule()
                                .fill(LinearGradient(colors: [SLBTheme.link.opacity(0.7), SLBTheme.link],
                                                     startPoint: .leading, endPoint: .trailing))
                                .frame(width: max(4, geo.size.width * link.quality), height: 4)
                        }
                        .frame(maxHeight: .infinity, alignment: .center)
                    }
                    .frame(height: 8)
                }
                .padding(.horizontal, 10).padding(.vertical, 7)
                .background(RoundedRectangle(cornerRadius: 11, style: .continuous)
                    .fill(.quaternary.opacity(0.28)))
            }
        }
    }

    private func detail(_ link: LinkInfo) -> String {
        var parts: [String] = []
        if link.rtt > 0 { parts.append("\(Int(link.rtt))ms") }
        if link.loss > 0 { parts.append("\(Int(link.loss * 100))% sonde fallite") }
        // Quota byte reale (nuova, misurata sul traffico davvero passato) e
        // quota delle scelte di policy (storica, non necessariamente il
        // socket poi stabilito): due numeri distinti, due etichette distinte.
        if let bytesShare = link.bytesSharePct { parts.append("\(Int(bytesShare.rounded()))% byte") }
        return parts.isEmpty ? "in misura" : parts.joined(separator: " · ")
    }

    private var loginSection: some View {
        VStack(alignment: .leading, spacing: 5) {
            Button(action: onLogin) {
                HStack {
                    Label(model.loginBusy ? "Cerco il portale…" : "Login Wi-Fi", systemImage: "wifi")
                    Spacer()
                    Image(systemName: "arrow.up.right")
                }
                .font(.system(size: 12, weight: .semibold))
            }
            .buttonStyle(SLBButtonStyle(tint: SLBTheme.link, prominent: true))
            .disabled(model.loginBusy)
            .help("Apri il portale nella finestra Wi-Fi di SmartLB")
            Toggle("Login automatico", isOn: Binding(get: { model.autoLoginEnabled }, set: {
                model.autoLoginEnabled = $0
                onAutoLoginChanged($0)
            }))
            .toggleStyle(.switch)
            .controlSize(.small)
            .font(.system(size: 11, weight: .medium))
            Text(model.autoLoginStatus)
                .font(.system(size: 10)).foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            if let message = model.loginMessage {
                Text(message).font(.system(size: 10)).foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
    }

    private var footer: some View {
        HStack(spacing: 7) {
            Button(action: onDashboard) {
                Label("Dashboard", systemImage: "chart.line.uptrend.xyaxis")
                    .font(.system(size: 11, weight: .medium))
            }
            .buttonStyle(SLBButtonStyle(tint: SLBTheme.link, prominent: true))

            Button(action: onPanic) {
                Label("Panic", systemImage: "exclamationmark.octagon.fill")
                    .font(.system(size: 11, weight: .medium))
            }
            .buttonStyle(SLBButtonStyle(tint: SLBTheme.danger))

            Spacer(minLength: 0)

            Button(action: onQuit) {
                Image(systemName: "power").font(.system(size: 11, weight: .semibold))
            }
            .buttonStyle(SLBButtonStyle(tint: .secondary))
            .help("Esci e torna a internet diretto")
        }
    }
}

struct SLBTile: View {
    let icon: String
    let label: String
    let value: String
    let tint: Color

    var body: some View {
        HStack(spacing: 8) {
            Image(systemName: icon)
                .font(.system(size: 11, weight: .semibold))
                .foregroundStyle(tint)
                .frame(width: 16)
            VStack(alignment: .leading, spacing: 0) {
                Text(label.uppercased())
                    .font(.system(size: 8.5, weight: .semibold))
                    .foregroundStyle(.tertiary)
                Text(value)
                    .font(.system(size: 12, weight: .semibold, design: .rounded))
                    .lineLimit(1)
            }
            Spacer(minLength: 0)
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 8)
        .background(RoundedRectangle(cornerRadius: 11, style: .continuous).fill(.quaternary.opacity(0.3)))
    }
}

struct SLBButtonStyle: ButtonStyle {
    var tint: Color
    var prominent: Bool = false

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .padding(.horizontal, 11)
            .padding(.vertical, 6)
            .background(RoundedRectangle(cornerRadius: 9, style: .continuous)
                .fill(tint.opacity(configuration.isPressed ? 0.34 : (prominent ? 0.22 : 0.14))))
            .foregroundStyle(tint)
            .scaleEffect(configuration.isPressed ? 0.97 : 1)
            .animation(.snappy(duration: 0.15), value: configuration.isPressed)
    }
}

/// NSHostingView trasparente ai click, come nelle altre barre.
final class SLBPassthroughHost<Content: View>: NSHostingView<Content> {
    override func hitTest(_ point: NSPoint) -> NSView? { nil }
}

func retryStatusText(_ seconds: Double) -> String {
    let remaining = max(0, Int(ceil(seconds)))
    if remaining == 0 { return "Verifica della connessione del proxy in corso." }
    let minutes = remaining / 60
    let seconds = remaining % 60
    let wait = minutes == 0 ? "\(seconds) s" : (seconds == 0 ? "\(minutes) min" : "\(minutes) min \(seconds) s")
    return "Proxy sospeso dopo ripetuti errori. Prossima verifica tra \(wait)."
}
