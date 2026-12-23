<div align="center">

<img src="docs/assets/banner.png" alt="SmartLB Banner" width="760">

# SmartLB

**Combine Wi-Fi, Ethernet, USB tethering, and hotspots on macOS with zero cloud VPNs.**

A pure Rust (`edition = "2024"`) multi-link SOCKS5 load balancer, parallel HTTP Byte-Range downloader, captive-portal helper, and native AppKit menu bar app built specifically for macOS.

[![macOS 13+](https://img.shields.io/badge/macOS-13%2B-111827?style=flat-square&logo=apple&logoColor=white)](https://github.com/korisame/smartlb-mac/releases)
[![Rust 1.87+](https://img.shields.io/badge/Rust-100%25%20Edition%202024-000000?style=flat-square&logo=rust&logoColor=white)](rust/Cargo.toml)
[![CI](https://img.shields.io/github/actions/workflow/status/korisame/smartlb-mac/ci.yml?branch=main&style=flat-square&label=CI)](https://github.com/korisame/smartlb-mac/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/korisame/smartlb-mac?style=flat-square&color=0D6EFD)](https://github.com/korisame/smartlb-mac/releases/latest)
[![License: MIT](https://img.shields.io/badge/License-MIT-22c55e?style=flat-square)](LICENSE)
[![Ko-fi](https://img.shields.io/badge/Support%20on-Ko--fi-FF5E5B?style=flat-square&logo=kofi&logoColor=white)](https://ko-fi.com/shaungori)

[Install](#install) · [Screenshots](#screenshots) · [How It Works](#how-it-works) · [Comparison](#how-smartlb-compares) · [CLI & Architecture](#architecture--cli) · [Support](#support)

</div>

---

## Why SmartLB?

Most multi-WAN tools on macOS force a frustrating trade-off: pay a monthly subscription to route every packet through a remote cloud VPN (breaking local NAS access, triggering CAPTCHAs, and capping peak speeds), or wrestle with router-level hardware setups like OpenMPTCProuter.

**SmartLB runs 100% locally on your Mac.** It probes every active network interface (`Wi-Fi`, `Ethernet`, `iPhone USB`, `5G/LTE` dongles, hotspots), scores live latency, jitter, packet loss, and observed throughput, and balances connections across verified uplinks using macOS socket binding (`IP_BOUND_IF` / `IPV6_BOUND_IF`) with zero third-party relays.

<a id="screenshots"></a>
## Screenshots

<table>
  <tr>
    <td align="center"><strong>Menu Bar Overview (Dark)</strong></td>
    <td align="center"><strong>Menu Bar Overview (Light)</strong></td>
  </tr>
  <tr>
    <td><img src="docs/assets/panel-dark.png" alt="SmartLB Menu Bar Overview Dark" width="380"></td>
    <td><img src="docs/assets/panel-light.png" alt="SmartLB Menu Bar Overview Light" width="380"></td>
  </tr>
  <tr>
    <td align="center"><strong>Live Uplinks Inspector</strong></td>
    <td align="center"><strong>Parallel Byte-Range Downloader</strong></td>
  </tr>
  <tr>
    <td><img src="docs/assets/links-dark.png" alt="SmartLB Links Inspector" width="380"></td>
    <td><img src="docs/assets/downloads-dark.png" alt="SmartLB Parallel Downloader" width="380"></td>
  </tr>
</table>

---

## Key Features

- **Native macOS Menu Bar UI (AppKit, Zero Electron/Swift Bloat)**: Instant 4-tab popover (`Overview | Links | Rules | Settings`), clickable proxy mode hero toggle, Call Shield switcher (`Auto | On | Off`), 1-click Aggregate Speedtest + Markdown card copy, SSID presets, cellular caps, per-app cellular blocks, bilingual runtime toggle (`Auto | EN | IT`), and adaptive Dark/Light appearance.
- **HTTP CONNECT (`:8080`), SOCKS5 (`:1080`), `/proxy.pac` & Terminal Helpers**: Automatic `smartlbctl shell-env` exports and `smartlbctl run <cmd>` wrapper route CLI/dev tools across all links cleanly alongside system SOCKS5.
- **Downloader v5 & Upload Turbo (`SmartLB.app` UI & `smartlb-dl`)**: Splits large HTTPS downloads into verified HTTP `Range` chunks across **all active interfaces simultaneously** (`Wi-Fi + iPhone USB + Ethernet`) with tail chunk-stealing, resumable pause/resume, optional SHA-256 verification, and parallel multipart or resumable `tus` (`v1.0.0`) uploads via `smartlb-dl upload`.
- **Bufferbloat & Call Shield Intelligence**: Scores real idle vs. loaded HTTPS RTT into `RPM` and `A+..F` grades; automatically detects active microphones or conferencing apps to protect call uplinks from bulk saturation.
- **Anti-TripMode Budgets, App Rules & SSID Profiles**: Enforce daily/monthly cellular caps (`80%` warn / `90%` pause bulk), 1-click per-app cellular blocking, and automatic `home` / `office` / `travel` / `roaming` presets per Wi-Fi SSID.
- **MV3 Browser Extension, Raycast & Shortcuts**: Local loopback companion extension (`extensions/browser/`) paired via `smartlbctl extension allow <origin>`, plus 5 Raycast Script Commands (`integrations/raycast/`) and Apple Shortcuts recipes (`integrations/shortcuts/`).
- **Loopback Web Dashboard (`http://127.0.0.1:8473/`)**: Self-contained live telemetry console with 60-sample aggregate throughput sparkline, 30-minute recovery timeline, per-interface RPM/budget cards, Call Shield, Speedtest, EN/IT toggle, and strict CSP.
- **Built-in Captive Portal Assistant**: Embedded `WKWebView` flow with scoped interface routing for hotel, airport, and train Wi-Fi login portals while keeping other links untouched.
- **Fail-Open Route Guard & Bounded Logging**: Continuous `smartlb-guard` watchdog disables the macOS SOCKS proxy if the engine exits, while `smartlb-maintenance` rotates LaunchAgent logs at 8 MiB.
- **GitHub Auto-Update & 1-Click Quick-Update**: Checks GitHub Releases daily (and on Mac wake), lights up a subtle menu bar dot (`•`), fires a once-per-tag macOS notification, and supports 1-click self-update (`Install` button or `smartlbctl update`) via Homebrew or SHA-256-verified release archives.

---

<a id="install"></a>
## Install

### Option 1: Homebrew (Recommended)

```bash
brew install korisame/tap/smartlb
smartlb-maintenance install
```

Homebrew formula updates automatically integrate with SmartLB's 1-click updater (`smartlbctl update`).

### Option 2: Universal macOS Installer (`install.sh`)

```bash
curl -fsSL https://raw.githubusercontent.com/korisame/smartlb-mac/main/install.sh | bash
```

This downloads the signed universal (`arm64` + `x86_64`) archive from GitHub Releases, verifies its `SHA-256` checksum, strips the Gatekeeper quarantine attribute, installs under `~/.local/share/smartlb`, and configures user LaunchAgents (`io.github.korisame.smartlb*`).

### Option 3: Build From Source

Requires macOS 13+ with Xcode Command Line Tools (`xcode-select --install`) and Rust `1.87+`:

```bash
git clone https://github.com/korisame/smartlb-mac.git
cd smartlb-mac
make all
make install
```

Run a complete health check anytime:

```bash
smartlb-maintenance doctor
```

---

<a id="how-it-works"></a>
## How It Works & Honest Trade-Offs

**With one Wi-Fi connection**, macOS stays on the direct route. The menu shows **Online** once SmartLB verifies direct HTTPS access. Turning on balancing saves the preference. The system proxy can start automatically when two links pass their checks, for example Wi-Fi and USB tethering. Applications explicitly configured for SmartLB's local SOCKS5 listener can still use a single verified link.

If an iPhone is attached by USB but has no usable IP address, check Personal Hotspot on the phone. When you have requested balancing, the menu identifies this condition while waiting for a second link. The dashboard and `smartlbctl status` also report it. The API exposes `iphone_usb_without_address` separately from `ifaces`. SmartLB does not enable tethering or change the network service order.

During a short interruption, a new SOCKS5 or HTTP CONNECT request can wait up to two seconds for a verified path within the five-second dial budget. Direct LAN traffic, explicit DNS blocks and SmartLB's own probes skip that wait. Admission still requires three independent HTTPS checks. The menu counts a readmitted link during the stability check only when the engine marks it eligible for automatic traffic. A sustained outage can still cause requests to fail.

SmartLB checks a small HTTPS response from Cloudflare. If it fails or takes longer than 500 ms, Google and Apple's network quality service can also supply the exact expected response. The separate HTTP captive portal check never counts as proof of Internet access.

SmartLB deliberately optimizes for **local transparency, privacy, and zero monthly fees**, so it is important to be clear about what TCP/SOCKS5 load balancing does and does not do:

1. **Multi-connection & multi-tab acceleration**: Browsers, `curl`, package managers, cloud sync tools, and Git open multiple concurrent TCP/TLS streams. SmartLB distributes each connection dynamically across verified uplinks weighted by live latency and capacity.
2. **Single-file maximum speed**: Because a single TLS socket cannot be split without a remote server reassembling packets, SmartLB provides **Parallel File Downloads** (`Downloads` window / `smartlb-dl`) that combine full aggregate bandwidth across all links via standard HTTP `Range` requests with SHA-256 integrity checks.
3. **What bypasses SmartLB**: Raw UDP/QUIC streams (`HTTP/3`, FaceTime media, WebRTC, VoIP calls) and apps/CLIs that ignore macOS system proxy settings use the macOS native route directly. That keeps video calls stable without proxy overhead, while browser/API/download traffic benefits from balancing.
4. **Coexists with VPNs**: SmartLB never touches VPN tunnel interfaces (`utun*` such as Tailscale or WireGuard) for routing decisions.

---

<a id="how-smartlb-compares"></a>
## How SmartLB Compares

| Capability | **SmartLB v5.0** | **Speedify** | **Netwich** | **OpenMPTCProuter** | **TripMode** |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **License & Cost** | **MIT Open Source (Free)** | Proprietary SaaS subscription | MIT Open Source | GPL Open Source + cloud VPS | Proprietary paid app |
| **Cloud Relay Required** | **No (100% local)** | Yes (third-party VPN) | No | Yes (self-hosted VPS) | N/A (per-app firewall) |
| **Native macOS UI** | **Pure Rust + AppKit** | Electron/desktop client | SwiftUI app | Web admin on router | Native macOS menu bar |
| **Multi-Link Balancing** | **Adaptive + Call Shield + RPM** | Packet-level channel bonding | Basic SOCKS5 dispatch | MPTCP packet bonding | No (blocks/allows only) |
| **Parallel Download & Upload** | **Tail-hedged + Pause/Resume + Tus** | Combined VPN tunnel | Browser extension + CLI | Combined LAN tunnel | No |
| **Cellular Standby & Budgets** | **Yes (Daily/Monthly Caps + App Block)** | Redundant / secondary mode | Manual toggle | Failover weight | Per-app metered rules |
| **Single-Flow / UDP Bonding** | Single flow pinned; `smartlb-dl` bonds HTTP | Yes (via VPN) | No | Yes (via MPTCP + VPS) | No |
| **macOS Captive Portal UI** | **Built-in scoped WKWebView** | Standard OS handling | Manual | Router-side | None |
| **HTTP CONNECT & PAC / Raycast** | **Built-in `:8080`, `/proxy.pac`, MV3, Raycast** | GUI only | Basic proxy | Router WebUI | Menu bar only |

---

<a id="architecture--cli"></a>
## Architecture & CLI

SmartLB runs cleanly as modular unprivileged binaries written 100% in Rust (`rust/Cargo.toml`):

| Binary / Component | Role |
| :--- | :--- |
| `smartlbd` | Adaptive multi-link SOCKS5 (`127.0.0.1:1080`) & HTTP CONNECT (`127.0.0.1:8080`) engine, loopback API, `/proxy.pac`, Call Shield, budgets, speedtest, and dashboard (`127.0.0.1:8473`). |
| `SmartLB.app` (`smartlb-ui`) | Pure Rust `objc2` AppKit menu bar popover, `Downloads` parallel range window, and `WKWebView` captive portal coordinator. |
| `smartlbctl` | Control CLI: status, traffic verification, proxy mode toggles, route protection checks, update checks, and panic reset. |
| `smartlb-dl` | CLI parallel HTTPS Byte-Range downloader across verified uplinks with per-link stats and SHA-256 validation. |
| `smartlb-guard` | Independent fail-open watchdog ensuring user proxy settings recover cleanly if the daemon stops or hangs. |
| `smartlb-maintenance` | Bundle builder, LaunchAgent installer/uninstaller, and `doctor` diagnostics. |
| `smartlb-route-helper` | *(Optional)* Minimal root LaunchDaemon for native interface route assertions over `/var/run/io.github.korisame.smartlb-route-<uid>.sock`. |

### Common CLI Commands

```bash
smartlbctl                                  # Live interface, RPM grade & proxy status table
smartlbctl call-shield auto                 # Protect calls via mic/app detection (auto|on|off)
smartlbctl budgets set cellular --daily-gb 3 --pause-bulk 90
smartlbctl profiles set "MyWiFi" --preset travel
smartlbctl speedtest --markdown             # Run local per-link + aggregate HTTPS benchmark
smartlbctl extension allow chrome-extension://<id>
eval "$(smartlbctl shell-env)"              # Export ALL_PROXY/HTTPS_PROXY for current shell
smartlbctl run -- git clone ...             # Run any command routed through SmartLB
smartlbctl update --check                   # Check GitHub Releases for a newer version
smartlbctl panic                            # Kill switch: stop + restore direct routes
smartlb-dl https://example.com/file.iso --out ~/Downloads/file.iso --resumable
smartlb-dl upload --tus https://upload.example.test/files --file ./archive.tar.gz
```

### Auto-Updates & Notifications

SmartLB checks GitHub Releases (`korisame/smartlb-mac`) once every 24 hours using conditional `ETag` (`304 Not Modified`) polling (plus an 8-second settled check on Mac wake and a low-energy 6-hour timer for always-on machines).
- When a newer release exists, an **update dot (`•`)** appears on the menu bar icon, an optional macOS notification is delivered once per version tag, and an `Install` pill appears inside the popover showing live download, SHA-256 verification, install, and health-check stages.
- Prefer terminal control? Run `smartlbctl update` (upgrades automatically via Homebrew when managed by `brew`, or streams and verifies `checksums-sha256.txt` releases with pre-flight quarantine clearing, automatic rollback on error, and diagnostics in `~/Library/Logs/smartlb/smartlb-update.log`).
- Disable daily background checks anytime in `Settings > Check for updates daily` or uninstall cleanly with `uninstall.sh`.

### Optional Privileged Route Helper

SmartLB works immediately without `sudo`. If your macOS routing table drops an active secondary interface's host route during complex Wi-Fi/tether transitions, you can optionally enable native route assertions once:

```bash
# Homebrew install:
sudo smartlb-maintenance install-route-helper /opt/homebrew/opt/smartlb/libexec/bin/smartlb-route-helper "$(id -u)"

# Or install.sh install:
sudo smartlb-maintenance install-route-helper "$HOME/.local/share/smartlb/bin/smartlb-route-helper" "$(id -u)"
```

See [SECURITY.md](SECURITY.md) for full details on privilege separation and local-only API security.

---

## Contributing & Documentation

Deep engineering notes live in [`docs/`](docs/):
- [Constitutional Invariants](docs/constitution.md)
- [100% Rust Architecture Notes](docs/all-rust.md)
- [LaunchAgents & Services](docs/services.md)
- [Automatic Traffic Scheduling & Recovery](docs/automatic-traffic.md)

Pull requests, issue reports, and benchmark feedback from real dual-ISP macOS setups are welcome!

<a id="support"></a>
## Support

If SmartLB helps you combine mobile tethering and spotty Wi-Fi on the road without paying for cloud VPN bonding, you can support ongoing development on Ko-fi:

<a href="https://ko-fi.com/shaungori"><img src="https://img.shields.io/badge/Buy%20me%20a%20coffee%20on-Ko--fi-FF5E5B?style=for-the-badge&logo=kofi&logoColor=white" alt="Support SmartLB on Ko-fi"></a>

MIT License, Copyright (c) 2026 korisame.
