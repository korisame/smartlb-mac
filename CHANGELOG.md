# Changelog

All notable changes to SmartLB are documented in this file.

## [4.1.2] - 2026-12-03

### Fixed
- **CLI Conditional ETag Persistence**: `smartlbctl update --check` now persists the HTTP `ETag` from `/releases/latest` and honors `304 Not Modified` responses on subsequent checks alongside the background daemon.

## [4.1.1] - 2026-12-03

### Improved
- **Hardened GitHub Auto-Updater**: Conditional `ETag` (`If-None-Match` / `304 Not Modified`) polling avoids GitHub API rate-limit consumption during daily and wake checks; streaming archive downloads verify `SHA-256` incrementally in constant memory, pre-flight bundle validation strips Gatekeeper quarantine and verifies binaries before unloading services, failed upgrades roll back automatically to the previous working binaries/app, and post-upgrade `/healthz` checks confirm daemon recovery.
- **Live UI Progress & Persistent Wake/Daily Scheduling**: Structured stage progress (`Checking`, `Downloading`, `Verifying`, `Installing`, `Starting engine`) streams cleanly from `smartlbctl update` into the AppKit banner via zero-polling `mtime` observation, paired with an 8-second post-wake network settle delay, a low-energy 6-hour periodic timer for always-on Macs, and a size-rotated `~/Library/Logs/smartlb/smartlb-update.log`.

## [4.1.0] - 2026-12-03

### Added
- **Redesigned Native Menu Bar UI (AppKit)**: Segmented `Overview | Links | Settings` popover with interactive proxy stage toggle card, horizontal stats strip, proportional Multi-Link Traffic Split bar, adaptive Dark/Light contrast, and full English / Italian runtime localization (`Auto | EN | IT`).
- **GitHub Auto-Updater & 1-Click Quick-Update**: Daily release checks against GitHub Releases (with macOS wake notification support), subtle menu bar update dot (`•`), once-per-tag macOS notification banner, and detached 1-click self-update (`smartlbctl update` or UI `Install`) supporting both Homebrew upgrades and SHA-256-verified release archives.
- **Upgraded Live Web Dashboard**: Self-contained loopback web console (`http://127.0.0.1:8473/`) with dark/light theme, EN/IT toggle, aggregate throughput sparkline (last 60 samples), live interface cards (`RTT +- jitter`, packet loss, observed capacity, active flows), and strict Content-Security-Policy.
- **Public Distribution Packaging**: Neutral `io.github.korisame.smartlb*` service/bundle identifiers (with seamless migration from legacy local installs), MIT license, GitHub Actions CI & universal macOS release workflow (`aarch64` + `x86_64`), `install.sh` / `uninstall.sh`, `smartlb-maintenance install|uninstall|version`, and Homebrew formula support (`korisame/tap/smartlb`).

### Changed
- Polished `Parallel File Download` window with per-interface speed attribution bars, collapsible optional SHA-256 verification input, and retry byte counters.
- Added Ko-fi funding metadata (`.github/FUNDING.yml`) and quick support action in Settings/Footer.

## [4.0.0] - 2026-12-02

### Added
- 100% pure Rust workspace (`edition = "2024"`) replacing legacy Go/Swift layers across daemon (`smartlbd`), CLI (`smartlbctl`), parallel range downloader (`smartlb-dl`), route guard (`smartlb-guard`), native UI (`SmartLB.app`), privileged route helper (`smartlb-route-helper`), and captive portal coordinator (`WKWebView`).
- Active/Standby cellular preservation, dynamic observed throughput sizing, fast-failover happy-eyeballs address racing, and DNS scoped/public hedge improvements.
- Root-isolated native source-routing helper (`SO_BOUND_IF` / `IP_BOUND_IF` / `IPV6_BOUND_IF`) with fail-open route guard protection.
