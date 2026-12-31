# Changelog

All notable changes to SmartLB are documented in this file.

## [Unreleased]

### Fixed
- **Route Guard recovery**: When the native route has failed and no stable alternative is available, a backup that has passed three fresh IPv4 checks can carry new direct connections during the six-second stability check. Temporary ranks expire if the evidence lapses. Existing connections stay on their original sockets.

## [5.2.0] - 2026-12-28

### Fixed
- **Release bundle root resolution**: `smartlb-maintenance` now detects release, Homebrew, and DMG bundle layouts (`bin/smartlbctl` + `bin/smartlb-service-launcher`) without requiring `rust/Cargo.toml`, fixes `uninstall` skipping `sysproxy-off`, passes `SMARTLB_BASE_DIR` across `install.sh`/`uninstall.sh`/updater, and updates DMG CLI instructions to include `SmartLB.app` and `menubar/`.
- **Web Dashboard Top Apps `rules.json` protection**: Authenticated `/rules` fetches in the loopback dashboard and added a `rulesLoaded` guard so 1-click Top Apps toggles never overwrite existing rules from an empty state.
- **`getifaddrs` truncated Darwin netmask safety**: Replaced direct `sockaddr_in`/`sockaddr_in6` reference casts on `ifa_netmask` with `sa_len`-bounded byte copying (`read_sockaddr_ip`) and guarded null `ifa_name` in `platform.rs`.
- **Parallel downloader reliability**: Fixed lost-wakeup deadlocks (`Notify::notified().enable()` before checking `plan`/`pausing`), stopped swallowing `write_all_at` disk errors as peer wins, prevented failed tail-hedges from aborting healthy primary attempts, serialized concurrent `resume()`, and added `O_NOFOLLOW` on resume.
- **SOCKS5 UDP ASSOCIATE, FD budget, upload & speedtest**: Shared one `ProxyServer` and FD semaphore across SOCKS5 and HTTP CONNECT listeners; updated UDP idle deadlines from both tx and rx traffic with epoch-invalidation exit, cancel-aware classifier/DNS, sinkhole blocking, and scoped interface DNS fallback; wired `abort` into multipart upload workers; capped repeated TUS `409 Conflict` retries; added speedtest panic recovery guard.
- **Log rotation & offline dedupe**: Added `SMARTLB_ROTATE_STDOUT=1` so `SmartLB.app` rotates both stdout and stderr into one bounded file; separated `smartlb-guard.boot.log`; added rotation to `smartlb-route-helper`; sorted and deduplicated connectivity failure summaries (300s backoff).

### Security
- **Auto-updater hardening**: Enforced HTTPS + GitHub host allowlists and redirect validation, single-component asset filenames, `tar -tzvf`/`-tzf` symlink and traversal inspection, `codesign --verify` before stripping quarantine (removing blind ad-hoc re-signing), randomized `0700` staging dirs, `osascript` `argv` passing, strict tag validation, and moved `/healthz` verification before removing rollback backups (including `menubar/`).
- **Local API, extension & helper boundaries**: Made `validate_host_header` fail closed; redacted `ssid`, `budgets`, `top_apps`, and `call_shield` details from unauthenticated `/status` and `/call-shield`; restricted `POST /downloads` output paths and non-public IP targets; issued scoped revocable per-extension Bearer tokens without clipboard auto-copy of pairing codes; tightened extension `host_permissions` to `:8473/*` and fixed Bearer leakage on `requireAuth: false`; hardened `install-route-helper` (owner, ancestor perms, `codesign`) and added `uninstall-route-helper` + `LOCAL_PEERPID` executable verification; made `api-token` creation atomic and quarantined corrupt `usage.json`.
- **Native UI ObjC/FFI & supply-chain hardening**: Validated JSON objects before `NSJSONSerialization` serialization, guarded `portal::javascript` args, removed panicking `borrow()`/`unwrap()` in WebKit callbacks, checked `portal-profile.json` permissions (`0600`), guarded `Delegate::action:` sender, dispatched panic quit modal outside `RefCell` borrow, added `trim-paths = "object"` (zero build-machine home paths in release binaries), removed unused `rustls-tls-native-roots` and `tokio` `full` features, updated `rust-version = "1.89"`, and hardened `ci.yml`/`release.yml`.

### Improved
- **Lower idle CPU and SSD wear**: Replaced `/bin/ps` polling in Call Shield with in-process macOS `libproc` (skipping scans when Off/On or `< 2` eligible links), widened fallback discovery to `30s` alongside live `PF_ROUTE`, moved `SCDynamicStoreCopyProxies` and config writes off Tokio workers, replaced `guard` `/usr/bin/curl` fallback with in-process `reqwest`, throttled `native-route-status.json` writes to change or `3s`, and tuned `SmartLB.app` idle timer/App Nap/heartbeat gating.

## [5.1.1] - 2026-12-28

### Fixed
- **Clippy 1.101 CI compatibility**: Replaced four `.then(|| ...)` float expressions with `.then_some(...)` in `network/mod.rs`, `speedtest.rs`, and `telemetry.rs` so GitHub Actions CI passes with `-D warnings` on Rust 1.101.
- **macOS 15 DMG packaging**: Guarded `diskutil image create from --volumeName` behind an explicit help-flag check so macOS 15 runners fall back cleanly to `hdiutil create`.

### Improved
- **Authoritative vs. passive capacity cache**: Split `capacity-cache.json` updates into `update_passive` (lower-bound only so quiet background traffic never drags down a speedtest measurement) and `update_authoritative` (EWMA for speedtests and saturated downloads), wired speedtest results directly into `record_speedtest_capacity`, and exposed warm cached `down_bw_mbps`/`up_bw_mbps` in `/status` when live windows expire.
- **1-click Top Apps rules UI**: Added `No 5G`, `Wi-Fi only`, and `Low ping` toggle chips per active app in both the AppKit `Rules` tab and the loopback web dashboard (`/rules`), keeping flags independent and pruning empty rules automatically.

## [5.1.0] - 2026-12-28

### Added
- **SOCKS5 UDP ASSOCIATE (RFC 1928)**: Local loopback UDP relay bound strictly per interface (`SO_BOUND_IF` / `IP_BOUND_IF`), enabling QUIC/HTTP3/WebRTC and UDP flows with sticky 5-tuple sessions, Call Shield pinning, policy enforcement, and automatic teardown on TCP control close (`capabilities.udp: true`).
- **In-process MRU client classifier fast path**: `mac_classifier::fast_lookup` verifies recently active proxy-client PIDs directly via `libproc` without `netstat`/`lsof` fork/exec or refresh mutex contention, and `verified_for_targets` batches concurrent waiters into a single pass.
- **Persistent privacy-safe capacity cache**: Stores EWMA download/upload bandwidth estimates per hashed network identity (`capacity-cache.json`, mode `0600`, no plaintext SSID or gateway) so reconnects and restarts inherit accurate link weighting immediately while preserving live `CAPACITY_TTL` decay.
- **1-click browser extension pairing**: Single-use, 120-second pairing codes with 5-attempt lockout (`/extension/pair/start`, `/extension/pair/complete`, `smartlbctl extension pair`, AppKit Settings button, Dashboard button, and SmartLB Connect popup input).

### Improved
- **Spike-resistant RTT & jitter**: `FamilyHealth` now uses a 7-sample median RTT and median absolute deviation (MAD) jitter to resist back-to-back Wi-Fi latency spikes cleanly.
- **Signed CLI binaries & modern DMG packaging**: `smartlb-maintenance bundle` signs and verifies every binary in `bin/` alongside `SmartLB.app`, `doctor` validates all binary signatures, and `scripts/package-dmg.sh` signs DMG CLI binaries and prefers `diskutil image create from` on macOS 26+.
- **Resilient CI & Release workflows**: Added explicit job timeouts, CI concurrency cancellation, selectable fallback macOS runner inputs (`macos-15`, `macos-14`, `macos-15-intel`), shell/extension syntax checks, and post-bundle `codesign --verify` gates.

## [5.0.1] - 2026-12-28

### Fixed
- **Eliminated ~53 ms local classifier stall on every SOCKS5/HTTP CONNECT**: `mac_classifier::verified_for` now verifies only the target flow's PID instead of scanning every active process on `:1080`, paired with per-flow 2 s TTL caching in `rules.rs`.
- **Stopped DNS fallback death spiral**: System DNS resolution now increases normal timeout to 500 ms (200 ms when degraded), ignores instant NXDOMAIN/lookup errors for degradation tracking, requires 3 consecutive timeouts within 15 s before entering `dns_fallback`, and clears degradation immediately on success.
- **Accurate TCP SYN-ACK RTT & edge-first proofs**: Reordered `PROOF_TARGETS` to probe static Apple and Google CDN edges before `speed.cloudflare.com`, and measured real TCP connect RTT concurrently with authenticated HTTPS payload verification (`rtt_metric: "tcp_rtt_verified"`).
- **Balanced strategy latency & bufferbloat weighting**: Updated `"balanced"` scoring to incorporate jitter and bufferbloat alongside capacity so low-latency Wi-Fi is not overshadowed by higher-capacity bloated cellular links, and lowered `"balanced"` `hedge_delay` from 750 ms to 250 ms.

### Fixed (earlier unreleased)
- New SOCKS5 and HTTP CONNECT requests can survive a brief loss of all verified links. Pending requests recheck network identity and apply current app and data policies before dialing.
- The menu now recognizes verified links during recovery. The timeline distinguishes failed checks, local path errors, removed interfaces and network changes that require fresh checks, including on the last link.
- The menu, dashboard and CLI identify a connected iPhone USB port that has no usable IP address without treating it as a second Internet connection.
- A single verified Wi-Fi connection now shows **Online** in direct mode. Asking to enable balancing explains the two-link requirement and saves the preference.
- The menu skips unnecessary SOCKS checks while macOS is already direct and balancing cannot start. HTTPS checks now have an independent Apple fallback for networks where Cloudflare and Google stall.

## [5.0.0] - 2026-12-06

### Added
- **Call Shield (Meeting Mode)**: Automatic microphone and conferencing app detection (`auto`, `on`, `off`, API `/call-shield`, CLI `smartlbctl call-shield`) pins low-jitter latency-first links cleanly for interactive call flows while steering bulk transfers onto alternative links.
- **Bufferbloat & Responsiveness Scoring (`RPM`, `A+..F`)**: Tracks idle vs. loaded HTTPS RTT, penalizes congested buffers proportionally, and displays live responsiveness grades and RPM in AppKit, the web dashboard, and `smartlbctl status`.
- **Anti-TripMode Budgets, App Blocking & SSID Profiles**: Enforce daily and monthly cellular/SSID caps (`budgets.json`, `smartlbctl budgets`), per-app cellular blocking (`rules.json`, `smartlbctl rules`), and automatic Wi-Fi location presets (`home`, `office`, `travel`, `roaming` in `profiles.json`).
- **HTTP CONNECT Proxy (`:8080`), `/proxy.pac` & CLI Wrappers**: First-class `ALL_PROXY`/`HTTPS_PROXY` support (`smartlbctl shell-env` and `smartlbctl run <cmd>`) for developer tools alongside SOCKS5 (`:1080`).
- **Downloader v5 & Upload Turbo**: Tail chunk-stealing across admitted links, resumable pause/resume with `.part` sidecar ETag validation, bounded job queue (`max 3`), and local multipart / resumable `tus` (`v1.0.0`) uploads via `smartlb-dl upload`.
- **1-Click Local Aggregate Speedtest**: Benchmarks each admitted uplink individually and simultaneously over HTTPS (`/speedtest`, `smartlbctl speedtest --markdown`) with live RPM measurement and shareable Markdown card copy.
- **30-Minute Event Timeline & Daily Resilience Counters**: Local ring buffer (`/timeline`, `smartlbctl timeline`) tracking failovers, hedge wins, blocks, and daily recovery totals.
- **MV3 Browser Extension (`extensions/browser/`)**: Local companion for Chrome, Arc, Brave, Edge, Firefox, and Safari paired via strict loopback `Origin` allowlisting (`smartlbctl extension allow <origin>`) and `Bearer` auth.
- **4-Tab Native AppKit UI & Loopback Web Dashboard v5**: Added `Rules` tab, live menu bar Call Shield indicator, Call Shield + Speedtest cards on Overview, bufferbloat + budget bars on Links, proxy/PAC copy card in Settings, Pause/Resume download controls, and upgraded loopback dashboard.
- **Raycast, Shortcuts & DMG Packaging**: Ready-to-use Raycast Script Commands (`integrations/raycast/`), Apple Shortcuts recipes (`integrations/shortcuts/`), and `scripts/package-dmg.sh` drag-to-Applications DMG packager.

### Improved
- **Bounded Stderr Log Rotation (`smartlb-maintenance`)**: Pipes LaunchAgent stderr through an 8 MiB rotating writer (`SMARTLB_ROTATE_STDERR`) keeping two archives without truncating active daemon file descriptors.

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
