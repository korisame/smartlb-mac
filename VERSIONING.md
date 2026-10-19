# Source versioning

## SmartLB 3.0.0 - 19 October 2026

The installed network engine is now Rust: SOCKS TCP, interface-scoped DNS, independent IPv4/IPv6 HTTPS health, path selection, monthly application-byte budgets, telemetry and verified multi-interface downloads. The native SwiftUI app and the existing Go control, guard and privileged route boundaries are retained. UDP/QUIC and the experimental TUN are not migrated or enabled.

Health uses fresh authenticated HTTPS payloads, complete interface epochs and independent round identifiers. Discovery does not block health scheduling. Healthy standby paths remain available to bulk downloads. Native TLS client construction is bounded outside Tokio workers; cached TLS configurations do not reuse health connections or proof results. The native supervisor performs DNS maintenance asynchronously and bounds its default-route lookup with a one-second child context; the existing Go wrapper retains its API with a three-second timeout.

The downloader validates Range identity, lengths and final SHA-256, shares admission and quota with the daemon, and waits for a bounded recovery when no path is temporarily admitted. Verified output is published without replacing an existing destination, outside Tokio workers and without holding API status locks. The explicit `publishing` phase is irrevocable. Runtime teardown and final persistence have deadlines; forced exit cannot guarantee completion of blocked native I/O, filesystem sync or the last usage update.

Final verification on macOS: 83 Rust tests passed (64 library, 1 main, 2 CLI, 12 engine, 1 review and 3 runtime); Cargo format, clippy and release passed. The final Go normal/race/vet/build checks and Swift build, signature and four self-tests passed. Earlier unchanged portal coverage passed 66 form checks and two coordinator fixtures. The build records Rust/Cargo 1.98.0, macOS SDK 27.0 and target aarch64-apple-darwin.

The engine was installed at 17:28 local time. A real production download with proxy ON used Wi-Fi en0 and iPhone USB en7, completed 1,764,284 useful bytes with the official SHA-256 and zero retry bytes. A subsequent 129-second monitor passed all 30 proxy/preference consistency checks, all 30 authenticated SOCKS payload checks and all 30 direct payload checks, with the same engine PID. Both interfaces remained admitted to downloads in every sample. A final UI-only label clarification was installed at 17:34; engine, supervisor, guard and active proxy generation were unchanged. Eight further proxy/SOCKS checks passed over 20.84 seconds after that UI restart, with heartbeat age at most two seconds. Local evidence and hashes are retained in the release dossier, not distributed with source.

The final loopback benchmarks ran in both execution orders after stopping staging and WAN downloads. Under high variable host load, Rust used 8.75–9.05 MiB peak RSS and 0.348–0.358 CPU seconds, versus Go 16.45–16.97 MiB and 5.646–5.711 seconds. Parallel throughput medians varied from 4.78–6.69 Gbps for Rust and 1.73–4.02 Gbps for Go. These compare different implementations and controlled fixtures, not language ceilings or WAN performance. Earlier runs are archived rather than selected for a fixed speedup claim.

Source exports contain only reviewed project files; secret protection, history scanning and publication review remain in force. User-specific paths in the optional UI preview were replaced with neutral examples during source preparation, without changing networking or normal app behavior. The prior installed release, runtime data and rollback evidence are preserved locally.

## SmartLB 2.6.1 - 13 October 2026

This repository contains the source used for the installed 2.6.1 menu app, guard and CLI, together with the existing daemon and route-protection sources required to build the complete application.

Recovery checks fetch a fresh complete HTTPS payload with authenticated TLS and a five-second deadline. Guard checks run asynchronously, cancel outstanding work during shutdown and ignore results from superseded proxy generations. Automatic and manual retries use the same proof; the native menu shows an exact countdown. Persistent 30/120/300-second recovery backoff and manual-off behavior are preserved.

The source includes the previously installed interface-bound Internet proof, native route helper, path-quarantine recovery and cellular bandwidth-test exclusions. The controlled legacy route fixture now disables the real privileged rank client, keeping tests isolated from host network state.

Verification on macOS: complete Go and race suites, `go vet`, all Go command builds, native Swift build, network/login self-tests, portal coordinator fixtures and 66 portal form checks passed. Bounded live validation after installation passed 24 of 24 authenticated HTTPS payload checks over 110.7 seconds, with a consistent active proxy and the existing daemon session preserved.

Compiled applications, dependencies, runtime settings, credentials, histories, logs, local reports and backup folders are excluded. Local commit protection uses `sdd-hook`; publishing requires an exported-source inventory, full `sdd-scan --history`, and review of findings. Original runtime data, local reports and rollback artifacts remain local.
