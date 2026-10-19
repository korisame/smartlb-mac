# SmartLB 4.0: complete Rust migration

## Request and scope

On 19 October 2026 Shaun explicitly requested replacing the remaining Go and Swift with Rust. This supersedes the earlier instruction to retain those implementation languages. Production networking, downloads, native menu app, portal browser, CLI, serialized proxy controller, safety guard, native supervisor and privileged route helper must all be built from Rust. Native macOS frameworks remain system dependencies. Portal DOM scripts remain embedded data evaluated by WebKit, because login pages are web documents; they are not a separate application frontend.

This migration preserves the existing 3.1 automatic TCP scheduling and its actual scope: applications must use the SOCKS proxy, one established TCP connection stays on its original path, and UDP/QUIC and single-flow packet bonding are outside the supported local-only design. No VPS or additional paid service is introduced. The disabled experimental Go TUN is retired from the active source tree; its historical source and prior releases remain in Git history.

## Ownership and compatibility

The proxy controller is the only system-proxy mutation authority, serialized across processes by the existing lock. Safety intent preempts enable operations, stale generations are refused, manual OFF survives automation, and existing 30/120/300-second recovery limits remain. Runtime paths and JSON contracts remain compatible under the existing per-user configuration directory. Preserve API tokens, settings, monthly usage, portal credentials and the approved application icon. Tests use temporary directories and loopback sockets, with command and native-framework adapters substituted for all host mutations.

The native route helper retains its privileged authorization, strict bounded protocol, expiring lease and owned-state cleanup. The supervisor retains route readback, primary-first transaction and rollback. The UI uses AppKit/WebKit through a narrow Rust Objective-C boundary and keeps a main-run-loop heartbeat and sleep-compatible activity token. All child processes are bounded and reaped. Recognizable service names, bundle identifiers, launchd labels and existing log paths remain coherent.

## Ordered implementation

1. Preserve an isolated 3.1 source/binary/job rollback and record live state; keep production running during implementation.
2. Port proxy control, guard, observation and CLI with compatibility/race tests.
3. Port scoped native routing, supervisor, privileged helper and portal transport with controlled backend tests and journal fixtures.
4. Port native UI, download queue, portal login, timers, activity and single-instance lifecycle; run native self-tests and loopback WebKit fixtures.
5. Replace active build, packaging and service-launcher tooling with Rust. Remove obsolete Go/Swift source after the Rust contracts pass.
6. Run fmt, clippy with denied warnings, all Rust tests, native fixtures, release build, signature and isolated executable smoke. Review the source diff and complete a source-only full-history secret scan before GitHub publication.
7. Stage installation atomically while direct Internet is available. Stop the old UI before maintenance OFF, stop and reap all old state writers, preserve current usage, replace owned binaries and job wrappers, and verify new direct/SOCKS payloads before proxy rearm. Privileged replacement uses the system administrator authorization boundary.
8. Verify actual installed executable hashes, process identity, settings/usage continuity, both path admission, payloads, UI and bounded stability. Push reviewed source without force and verify remote commit identity.

## Acceptance and rollback

Acceptance requires Rust-only production executable provenance, no Go/Swift compiler in the supported build/test path, all relevant legacy behavior covered by ported tests, native UI and portal fixtures, passing Rust lint/tests/release build, unchanged state/proxy invariants and verified Internet during rollout. Test and live evidence must be distinguished; no claim of WAN aggregation or physical failover without a corresponding measurement.

Live diagnosis must compare transports at the same time. An earlier successful curl followed by a later failed health request does not establish a Rust HTTP defect. In the October 2026 verification, simultaneous interface-bound TCP and HTTPS attempts failed together, then recovered while the same protective route rank remained applied. This does not exclude disruption initiated by an earlier rank change, so it does not establish an external tethering fault. Preserve authenticated proof and expiry rules, and clear an old probe error after a newer positive round without changing epoch or family isolation.

Sustained transfers exposed two application defects: route protection treated unverified-but-still-admitted paths as failed, and relay byte copying required renewed health admission from an already connected socket. Native protection now scopes only confirmed unusable paths, retains only previously owned uncertain protection through recovery and shares the engine's proof-expiry boundary. Selecting a new fallback still requires the stricter fresh positive evidence. Existing SOCKS streams continue on their original sockets while their interface epoch and quota remain valid; probe failure alone cannot truncate a transfer. New connection and downloader admission, real I/O failure, interface changes, quota and cancellation remain enforced. Controlled socket regressions and live ordinary transfers must verify these contracts before release.

Rollback is the prior verified 3.1 source and owned installed binaries/job definitions. It must never restore stale monthly usage or API credentials. Keep system proxy OFF/direct while replacing a failed release, stop and reap the failed writers, restore only owned executables/job definitions and verify authenticated SOCKS payload before rearming. Do not enable a proxy pointing to a dead daemon, override a safety cooldown, reset manual OFF or change unrelated network routes.
