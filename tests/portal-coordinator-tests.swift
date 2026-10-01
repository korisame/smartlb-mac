import AppKit
import Foundation

let BASE = "/nonexistent-smartlb-fixture"

@main struct PortalCoordinatorTests {
    @MainActor static func main() {
        let app = NSApplication.shared
        app.setActivationPolicy(.prohibited)
        Task { @MainActor in
            do { try await run(); print("PASS coordinator end-to-end fixtures"); exit(0) }
            catch { print("FAIL \(error)"); exit(1) }
        }
        app.run()
    }

    @MainActor static func run() async throws {
        let root = URL(fileURLWithPath: CommandLine.arguments[2])
        let profile = root.appendingPathComponent("profile.json")
        try Data(#"{"fullName":"Example Guest","firstName":"Example","lastName":"Guest","email":"guest@example.invalid","phone":"+390000000000"}"#.utf8).write(to: profile)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: profile.path)
        let previous = UserDefaults.standard.object(forKey: "autoPortalLoginEnabled")
        defer {
            if let previous { UserDefaults.standard.set(previous, forKey: "autoPortalLoginEnabled") }
            else { UserDefaults.standard.removeObject(forKey: "autoPortalLoginEnabled") }
        }
        func require(_ condition: Bool, _ message: String) throws {
            if !condition { throw NSError(domain: message, code: 1) }
        }
        for scenario in ["basic", "otp"] {
            let result = root.appendingPathComponent(scenario + "-result.json")
            let coordinator = PortalAutoLogin(profileURL: profile,
                attemptURL: root.appendingPathComponent(scenario + "-attempts.json"),
                helperURL: URL(fileURLWithPath: CommandLine.arguments[1]))
            defer { coordinator.stop() }
            var statuses: [String] = []
            let expectedManual = "Servono credenziali o una verifica: premi Login Wi-Fi"
            coordinator.onStatus = { statuses.append($0) }
            coordinator.setEnabled(true)
            coordinator.observe(networkKey: "test-" + scenario, device: result.path, state: "captive")
            let deadline = Date().addingTimeInterval(25)
            var submittedAt: Date?
            while Date() < deadline {
                try require(!NSApplication.shared.windows.contains(where: \.isVisible), "automatic portal showed a window")
                if FileManager.default.fileExists(atPath: result.path), submittedAt == nil { submittedAt = Date() }
                if scenario == "basic", let submittedAt, Date().timeIntervalSince(submittedAt) > 7 { break }
                if scenario == "otp", statuses.contains(expectedManual) { break }
                try await Task.sleep(nanoseconds: 100_000_000)
            }
            if scenario == "basic" {
                let data = try Data(contentsOf: result)
                let outcome = try JSONSerialization.jsonObject(with: data) as! [String: Any]
                try require(outcome["valid"] as? Bool == true, "profile or consent mismatch")
                try require(outcome["count"] as? Int == 1, "duplicate submission")
                coordinator.observe(networkKey: "test-basic", device: result.path, state: "open")
                coordinator.observe(networkKey: "test-basic", device: result.path, state: "open")
                try require(statuses.contains("Accesso Wi-Fi completato"), "independent proof did not complete session")
            } else {
                try require(!FileManager.default.fileExists(atPath: result.path), "OTP form was submitted")
                try require(statuses.contains(expectedManual), "OTP did not request manual intervention: \(statuses)")
                coordinator.stop()
            }
            let stopDeadline = Date().addingTimeInterval(3)
            while !FileManager.default.fileExists(atPath: result.path + ".stopped") && Date() < stopDeadline {
                try await Task.sleep(nanoseconds: 100_000_000)
            }
            try require(FileManager.default.fileExists(atPath: result.path + ".stopped"), "fixture helper not stopped")
            print("PASS \(scenario): hidden browser, expected submission policy, helper cleanup")
        }
    }
}
