# SmartLB for macOS

SmartLB combines available network interfaces through a local SOCKS5 proxy and a native menu bar app. The dashboard reports measured SOCKS traffic and connection outcomes; health checks require complete, authenticated HTTPS payloads before admitting a path.

## Version 3.0.0 — Rust engine

The production SOCKS, DNS, scheduling, health, quota and download engines are Rust. Health uses fresh complete HTTPS payload proofs with a five-second deadline, distinct IPv4/IPv6 admission and network epochs. A cached failed proof cannot escalate quarantine twice. Healthy standby links remain available to downloads; unknown capacity is measured from useful traffic.

Open **Download con più reti** in the native menu app to queue an HTTPS URL, choose a new output file and optionally supply its SHA-256. The downloader shares health and monthly quota admission, distributes verified ranges over the available links, shows committed and retry bytes, supports cancellation and publishes the final file only after integrity checks. Servers without safe range identity use a visible single-stream fallback. Redirects are rejected explicitly: use the final HTTPS download URL. Existing files are never overwritten.

One ordinary TCP/HTTPS connection uses one link; simultaneous connections can use different links. A download needs HTTP Range support and an object large enough for multiple chunks to aggregate both links. This is not packet bonding through a remote server.

SwiftUI, captive portal integration, the Go safety guard/CLI and the existing expiring native route helper remain in their established stacks. `smartlb-native-supervisor` consumes the Rust engine's per-family proof state and owns only its native route lease. The experimental Go TUN is preserved and is not enabled by the Rust daemon.

## Build and verify

On macOS, with Rust/Cargo (edition 2024), Go, Swift and the Apple command-line tools installed:

The 3.0.0 delivery was verified on aarch64-apple-darwin with Rust/Cargo 1.98.0, Go 1.27.0 and Apple SDK 27.0. Cargo.lock is versioned; release builds use `cargo build --release --locked` and the default portable target features (no `target-cpu=native`).

```sh
go build ./cmd/...
make all
make verify
```

`make all` builds the daemon, CLI, guard, download helper, portal proxy and native app. The optional privileged route helper can be built with `go build -o bin/smartlb-route-helper ./cmd/smartlb-route-helper`; its installation requires an administrator and is separate from the user LaunchAgents.

`make daemon-go` builds the retained reference daemon under a separate filename for comparison or rollback. Do not run two production engines against the same state directory. When replacing the daemon, keep Internet direct, stop the old budget writer, preserve the usage file and verify the new SOCKS payload before enabling the system proxy.

CLI downloads use the authenticated local daemon API; they do not bypass its quota:

```sh
smartlb-dl 'https://example.org/final-file.zip' --out "$HOME/Downloads/file.zip" --streams 8 --sha256 EXPECTED_HEX_DIGEST
```

The API token is generated in `~/.config/smartlb/api-token` with owner-only permissions. Download listing and mutations require this token and reject cross-site requests. Do not share it. Status and the read-only dashboard remain available on loopback.

Read-only connectivity diagnostics:

```sh
smartlbctl check-connectivity --route socks
smartlbctl check-connectivity --route direct
smartlbctl proxy-state
```

The SOCKS listener defaults to `127.0.0.1:1080` and the local status API to `127.0.0.1:8473`. Runtime settings, credentials, logs, compiled applications and local reports are excluded from source versioning. See [VERSIONING.md](VERSIONING.md) for verification and [docs/constitution.md](docs/constitution.md) for engineering constraints.
