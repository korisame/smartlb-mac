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

- **Native macOS Menu Bar UI (AppKit, Zero Electron/Swift Bloat)**: Instant 3-tab popover (`Overview | Links | Settings`), clickable proxy mode hero toggle, horizontal stats strip, proportional multi-link split bar, bilingual runtime toggle (`Auto | EN | IT`), and adaptive Dark/Light appearance.
- **Parallel Byte-Range Downloader (`SmartLB.app` UI & `smartlb-dl`)**: Splits large HTTPS downloads into verified HTTP `Range` chunks across **all active interfaces simultaneously** (`Wi-Fi + iPhone USB + Ethernet`) with per-link speed tracking and optional SHA-256 verification before committing the file.
- **Cellular & Hotspot Quota Intelligence**: Supports standby preservation mode (keeps metered mobile tethering ready for instant failover or parallel burst downloads without needlessly draining hotspot data during casual browsing).
- **Quarantine, Fast Failover & Happy-Eyeballs Racing**: Measures live `RTT +- jitter`, packet loss, and HTTPS transfer speed; automatically quarantines degraded links, skips refused addresses immediately, and recovers stalled handshakes across backup uplinks.
- **Loopback Web Dashboard (`http://127.0.0.1:8473/`)**: Self-contained live telemetry console with 60-sample aggregate throughput sparkline, multi-link split bar, per-interface cards, EN/IT toggle, and strict CSP.
- **Built-in Captive Portal Assistant**: Embedded `WKWebView` flow with scoped interface routing for hotel, airport, and train Wi-Fi login portals while keeping other links untouched.
- **Fail-Open Route Guard**: Continuous `smartlb-guard` watchdog automatically disables the macOS SOCKS proxy if the engine exits or stalls, preventing accidental offline lockouts.
- **GitHub Auto-Update & 1-Click Quick-Update**: Checks GitHub Releases daily (and on Mac wake), lights up a subtle menu bar dot (`•`), fires a once-per-tag macOS notification, and supports 1-click self-update (`Install` button or `smartlbctl update`) via Homebrew or SHA-256-verified tarball replacement.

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

SmartLB deliberately optimizes for **local transparency, privacy, and zero monthly fees**, so it is important to be clear about what TCP/SOCKS5 load balancing does and does not do:

1. **Multi-connection & multi-tab acceleration**: Browsers, `curl`, package managers, cloud sync tools, and Git open multiple concurrent TCP/TLS streams. SmartLB distributes each connection dynamically across verified uplinks weighted by live latency and capacity.
2. **Single-file maximum speed**: Because a single TLS socket cannot be split without a remote server reassembling packets, SmartLB provides **Parallel File Downloads** (`Downloads` window / `smartlb-dl`) that combine full aggregate bandwidth across all links via standard HTTP `Range` requests with SHA-256 integrity checks.
3. **What bypasses SmartLB**: Raw UDP/QUIC streams (`HTTP/3`, FaceTime media, WebRTC, VoIP calls) and apps/CLIs that ignore macOS system proxy settings use the macOS native route directly. That keeps video calls stable without proxy overhead, while browser/API/download traffic benefits from balancing.
4. **Coexists with VPNs**: SmartLB never touches VPN tunnel interfaces (`utun*` such as Tailscale or WireGuard) for routing decisions.

---

<a id="how-smartlb-compares"></a>
## How SmartLB Compares

| Capability | **SmartLB v4.1** | **Speedify** | **Netwich** | **OpenMPTCProuter** | **TripMode** |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **License & Cost** | **MIT Open Source (Free)** | Proprietary SaaS subscription | MIT Open Source | GPL Open Source + cloud VPS | Proprietary paid app |
| **Cloud Relay Required** | **No (100% local)** | Yes (third-party VPN) | No | Yes (self-hosted VPS) | N/A (per-app firewall) |
| **Native macOS UI** | **Pure Rust + AppKit** | Electron/desktop client | SwiftUI app | Web admin on router | Native macOS menu bar |
| **Multi-Link Balancing** | **Adaptive + Fast Failover** | Packet-level channel bonding | Basic SOCKS5 dispatch | MPTCP packet bonding | No (blocks/allows only) |
| **Parallel Download Aggregator** | **Built-in UI + CLI + SHA-256** | Combined VPN tunnel | Browser extension + CLI | Combined LAN tunnel | No |
| **Cellular Standby Protection** | **Yes (quota/standby aware)** | Redundant / secondary mode | Manual toggle | Failover weight | Per-app metered rules |
| **Single-Flow / UDP Bonding** | Single flow pinned; `smartlb-dl` bonds HTTP | Yes (via VPN) | No | Yes (via MPTCP + VPS) | No |
| **macOS Captive Portal UI** | **Built-in scoped WKWebView** | Standard OS handling | Manual | Router-side | None |

---

<a id="architecture--cli"></a>
## Architecture & CLI

SmartLB runs cleanly as modular unprivileged binaries written 100% in Rust (`rust/Cargo.toml`):

| Binary / Component | Role |
| :--- | :--- |
| `smartlbd` | Adaptive multi-link SOCKS5 engine (`127.0.0.1:1080`), loopback status API & live web dashboard (`127.0.0.1:8473`), per-interface probe scheduler, and fail-over racing. |
| `SmartLB.app` (`smartlb-ui`) | Pure Rust `objc2` AppKit menu bar popover, `Downloads` parallel range window, and `WKWebView` captive portal coordinator. |
| `smartlbctl` | Control CLI: status, traffic verification, proxy mode toggles, route protection checks, update checks, and panic reset. |
| `smartlb-dl` | CLI parallel HTTPS Byte-Range downloader across verified uplinks with per-link stats and SHA-256 validation. |
| `smartlb-guard` | Independent fail-open watchdog ensuring user proxy settings recover cleanly if the daemon stops or hangs. |
| `smartlb-maintenance` | Bundle builder, LaunchAgent installer/uninstaller, and `doctor` diagnostics. |
| `smartlb-route-helper` | *(Optional)* Minimal root LaunchDaemon for native interface route assertions over `/var/run/io.github.korisame.smartlb-route-<uid>.sock`. |

### Common CLI Commands

```bash
smartlbctl                                  # Live interface & SOCKS5 status table
smartlbctl proxy-pref automatic             # Preference: automatic | on | off
smartlbctl check-connectivity --route socks # Verify real HTTPS connectivity via SOCKS5
smartlbctl recheck-networks                 # Re-probe all interfaces immediately
smartlbctl update --check                   # Check GitHub Releases for a newer version
smartlbctl update                           # Install the latest release cleanly
smartlbctl panic                            # Kill switch: stop + restore direct routes
smartlb-dl https://example.com/file.iso --out ~/Downloads/file.iso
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
