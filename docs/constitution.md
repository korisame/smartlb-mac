# SmartLB constitution

## Complete Rust migration, 19 October 2026

Shaun explicitly requested replacing all remaining Go and Swift with Rust. Production engines, controller, CLI, guard, portal transport, native supervisor, privileged route helper, native AppKit/WebKit interface and service/packaging tooling now belong in rust/. This supersedes the earlier language-preservation exception. The operating system's frameworks and utilities remain supported integration boundaries. Preserve the approved icon and native application experience. See docs/all-rust.md for ordered migration, acceptance and rollback.

## Invariants

Proxy mutation must have one serialized authority across processes. Callers submit intent rather than independent networksetup mutations. Safety shutdown remains prompt, stale generations are refused and manual OFF survives automation. Preserve existing safety intent, 30/120/300-second recovery limits, current-month usage, API credentials, state paths and compatible schemas. Privileged routing uses strict bounded requests, an expiring lease and cleanup limited to owned state. No generic privileged shell or arbitrary file/route interface is exposed.

Authenticated health requires a complete fresh HTTPS payload within a five-second network budget. Native trust-store preparation is separately bounded; it does not count as WAN RTT or extend proof freshness. Preserve per-family proofs, interface epochs, quota admission, directional automatic scheduling and bounded resource behavior. TCP connections are never decrypted, replayed or migrated; UDP/QUIC and local-only single-flow bonding are not promised.

Admission and continuation are separate. New connections and download requests require current authenticated health. An already connected SOCKS stream remains bound to its original socket and checks current interface epoch and quota; a negative or expired background proof alone must not interrupt it. Actual socket errors, removed or changed interfaces, exhausted quotas and cancellation still end the stream. Native routing must not newly exclude a provisionally suspect path that the engine still admits. Preserve already-owned protection until recovery is verified, and use the same proof-expiry boundary as the engine while retaining stricter fresh evidence for selecting a new fallback.

Tests cover observable contracts, cross-process races, failures and recovery using temporary state and real loopback sockets where useful. Network and native tests substitute adapters and never mutate actual Mac interfaces, proxy settings, privileged routes or foreground focus. Native UI/portal fixtures use isolated local data and the actual WebKit/AppKit boundary. Never count invented avoided outages or controlled test traffic as production proof. Metrics describe SOCKS payload and connection outcomes rather than all macOS traffic.

## Verification and release

Run cargo fmt, clippy with warnings denied, all Rust tests and a locked release build, native UI self-tests, portal form/coordinator fixtures, architectural ownership review and isolated real-executable smoke. Relevant old Go/Swift contracts must be represented by Rust tests before removing those sources. Narrow unsafe macOS boundaries document ownership, lifetimes, threading and cleanup. Retain old versions in history and a reproducible local binary/job rollback before activation.

Stage an owned service update with direct Internet available, stop the UI before maintenance OFF and reap prior state writers before replacement. Never restore stale monthly usage or credentials, force a safety cooldown or rearm a dead proxy. Verify actual installed identities, executable hashes, user data continuity, authenticated direct/SOCKS payload and observed network state. Do not assert a physical transition or WAN speed gain without measuring it.

Shaun authorizes updating the existing private GitHub repository with pertinent verified source. Inventory the source-only export, complete sdd-scan --history, review findings and secrets, retain secret-protection hooks and verify the remote commit after a normal push. Do not publish runtime data, credentials, local dossiers or unrelated files. No new repository is authorized.
