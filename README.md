# SmartLB for macOS

SmartLB distributes connections over independently verified networks using a local SOCKS5 proxy and a native menu bar app. Its dashboard reports measured SOCKS payload and connection outcomes. Health admission requires complete authenticated HTTPS payloads.

## Version 4.0.0 — Rust throughout

All custom production components are Rust: network and download engines, AppKit/WebKit interface, proxy controller, CLI, safety guard, portal transport, native route supervisor, privileged helper, service launcher and maintenance tools. Go and Swift compilers are no longer needed. macOS frameworks are called through narrow Rust FFI boundaries. Portal form scripts are embedded WebKit DOM automation, preserving existing login behavior without a separate web frontend.

Automatic scheduling applies to new TCP connections made through SmartLB in both directions. Balanced/bandwidth traffic can use every admitted healthy link, including quality standby. Upload and download have separate observed capacities and recent byte pressure; bounded exploration checks measured as well as unknown paths. Explicit latency/stability rules, per-family proofs, interface epochs and monthly quotas retain priority. Existing streams are never decrypted, replayed or moved. Direction hints stay in bounded volatile memory and expire after two minutes.

One ordinary TCP/HTTPS connection uses one link; simultaneous connections can use different links. Applications must use the configured SOCKS proxy. UDP/QUIC and applications ignoring it remain outside this release. The separate HTTP Range downloader can combine links for large enough files from compatible servers; ordinary browser downloads are not automatically intercepted. Local-only SmartLB cannot promise packet bonding for arbitrary single downloads or uploads. See [automatic traffic scope](docs/automatic-traffic.md).

Fresh health proofs govern new connections. A connected TCP stream stays on its original socket and can continue during probe-only failures; its interface epoch, quota, actual I/O errors and cancellation still apply. Native route protection distinguishes a provisional health result from a confirmed unusable path and keeps only already-owned protection through provisional recovery.

The optional `smartlb-dl` command shares health/quota admission, validates object identity and ranges, supports cancellation and publishes a new output file only after integrity checks. Servers without safe range identity use a visible single-stream fallback. Redirects are rejected: supply the final HTTPS URL. Existing files are never overwritten. This tool is not required for ordinary automatic scheduling.

The native UI retains portal login, Wi-Fi-bound authenticated temporary portal transport, network status, quota information and the actual main-loop heartbeat. The controller remains the sole serialized system-proxy writer; safety intent, stale-generation refusal, manual OFF and recovery backoff remain. The privileged route helper owns an expiring narrow lease and releases only owned state. The old disabled experimental Go TUN is retired from the active tree and remains in Git history.

## Build and verify

macOS, Rust/Cargo with edition 2024 and Apple command-line tools are required. Cargo.lock is versioned. Builds use portable target features, without target-cpu=native.

```sh
make all
make verify
```

`make all` builds every Rust executable, packages SmartLB.app with the approved icon and applies/verifies its ad-hoc signature. `make verify` runs Cargo fmt, clippy with denied warnings, all Rust tests, release builds and native UI/portal self-tests. Tests use temporary state and loopback fixtures and do not change host proxy settings or routes.

`bin/smartlb-maintenance prepare-services ABSOLUTE_PROJECT ABSOLUTE_APPLICATIONS ABSOLUTE_AGENTS` prepares the three named user service bundles and launchd definitions without starting them. Existing labels and log identities are preserved. The optional root helper is also built from Rust; `bin/smartlb-maintenance install-route-helper ABSOLUTE_BINARY UID` requires administrator authorization. Keep Internet direct and stop the old user engine before privileged replacement.

Use the [complete migration and rollback contract](docs/all-rust.md) before activating a replacement. Stop the UI before maintenance OFF, stop/reap the old daemon before acquiring its state directory, preserve current monthly usage and credentials, then verify authenticated SOCKS payload before rearming. Never run two engines against the production state directory or bypass a safety cooldown during installation.

## Diagnostics and downloads

WAN quarantine preserves direct access to connected local networks, including diagnostic Ethernet adapters. The privileged helper prevents a failed WAN path from becoming the default without requiring local applications to bind their sockets. An Internet probe failure therefore does not establish that a local device is unreachable. Updating this behavior requires installing the rebuilt privileged helper, not just restarting the menu app.

The menu's **Riprova reti** action and `smartlbctl recheck-networks` request fresh interface discovery and the existing authenticated recovery checks. They preserve active streams, quotas and health requirements; a click never declares a failed path healthy. Repeated requests are coalesced. The local API requires its private token and rejects cross-site mutations. **Internet escluso** describes exclusion from Internet distribution, not a disconnected Wi-Fi radio or blocked local subnet.

When an Internet fallback disappears, its proof expires or its data quota is reached, a connected diagnostic LAN no longer delays the remaining path's return to monitoring. This does not admit unproven Internet traffic.

```sh
smartlbctl check-connectivity --route socks
smartlbctl check-connectivity --route direct
smartlbctl proxy-state
smartlb-dl 'https://example.org/final-file.zip' --out "$HOME/Downloads/file.zip" --streams 8 --sha256 EXPECTED_HEX_DIGEST
```

The local API token at ~/.config/smartlb/api-token has owner-only permissions. Download listing and mutations require it and reject cross-site requests. Status and the read-only dashboard remain available on loopback. Default listeners are 127.0.0.1:1080 (SOCKS) and 127.0.0.1:8473 (status/API).

Runtime settings, credentials, logs, applications and local reports are excluded from source versioning. See [VERSIONING.md](VERSIONING.md) and [engineering constraints](docs/constitution.md).
