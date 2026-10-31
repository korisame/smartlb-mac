# Automatic traffic, 19 October 2026

Shaun wants available connections used automatically for browsing, downloads and uploads, without having to open the separate file downloader. For now the deployment must remain Mac-only; a remote relay is acceptable for later evaluation only if free and suitable for high traffic.

## Current deliverable

Improve automatic scheduling of new SOCKS TCP connections in the existing Rust service. Balanced and bandwidth traffic may use every independently proven healthy path, including a path reserved because of its latency. Keep explicit latency/stability rules, quotas, per-family admission, epochs, manual proxy preference and fail-open ownership. Learn upload/download direction from payload volume for later connections to the same app/host/port; never decrypt, replay, or move an established connection. Keep separate observed capacity and recent load for the two directions. Use bounded exploration of healthy measured paths as well as unknown ones, and do not count idle sockets as saturated traffic.

The separate verified HTTP Range downloader remains available for cooperative single-file parallel downloads. It is optional, rather than the switch that enables ordinary automatic distribution.

## Coverage and architectural boundary

This release covers applications and TCP connections that actually use the configured SOCKS proxy. It does not capture arbitrary UDP/QUIC, apps ignoring the proxy, or split a single encrypted TCP/QUIC connection across unrelated public IPs. The native Network Extension approach to system-wide flow capture would require a transparent network system extension with Developer ID signing; this Mac currently has no Developer ID Application signing identity. Privileged raw-utun capture is another possible architecture. The existing experimental Go TUN is not activated: it has an independent obsolete engine and unsafe activation/cleanup scripts. A remote bonding relay would additionally require an authorized endpoint and validated traffic allowance; no cloud account or relay is created here.

## Acceptance

1. A healthy standby path participates automatically in balanced/bandwidth new connections; latency and stability keep their preference. Quarantined, stale, quota-exhausted or changed-epoch paths never gain admission through this feature.
2. Download samples do not train upload capacity. Directional measurements are exposed as observations, not line-speed promises. Idle flows do not determine load by their count alone. Stable eligible paths get bounded exploration even with a large measured capacity difference.
3. Payload direction is learned only after a meaningful byte threshold, has bounded memory and expiry, and is not persisted. Later matching flows can use it; existing flows remain intact. Probe traffic never trains user hints.
4. Real local SOCKS upload/download fixtures verify complete payload/hash and half-close, automatic use of both controlled paths, and existing failures/cancellation/quota/epoch contracts. Cargo fmt/clippy/tests/release and affected Swift/Go/native integration gates pass.
5. Verify staged executable before installing, preserve prior binaries, usage and services, and monitor direct Internet, SOCKS payload, API and proxy authority during activation. No physical interface changes or experimental TUN activation.
6. Update the existing private GitHub repository with only reviewed source, after inventory, a complete source/history scan, secret/privacy review and remote verification. Preserve unrelated local documents and hooks.

## Rollback

Keep the previous executables temporarily while replacing an active service. Restore executable paths only after stopping the owned daemon, retain current usage and token, and let the existing single proxy authority preserve the preference and direct fallback. Remove obsolete rollback copies after the replacement is verified. Do not restore an old usage file or remove unowned routes.

## Reliability corrections

Native trust-store/Keychain client preparation is local work. It now has a separate 30-second preparation deadline, outside the unchanged five-second budget for scoped DNS plus a fresh TLS connection and complete authenticated payload. WAN latency excludes preparation. Pending preparation admits no path, and existing proofs still expire after 25 seconds. The four native blocking permits stay owned until the actual work completes, even if an awaiting task is cancelled. This prevents obsolete preparation waiters from accumulating indefinitely when an interface changes epoch.

Proxy activation reads current per-service settings with bounded commands and skips only settings proven already correct. A normal safety-off rearm can therefore enable SOCKS with one write per service instead of rewriting the endpoint, disabled web proxies and bypass list. Missing or unfamiliar output falls back to the previous writes. The serialized authority and safety preemption remain unchanged.

The menu monitor holds an activity that prevents App Nap while explicitly permitting idle system and display sleep. This is a mitigation for possible background timer throttling, not a diagnosis of a previous App Nap event. Its heartbeat remains on the main run loop: a blocked UI still stops the heartbeat.

L1 keeps the six-second heartbeat freshness boundary. Only a valid but old timestamp requires two observed seconds of confirmation; a fresh heartbeat or proxy-off resets suspicion, and a final fresh recheck cancels it before the authority receives an intent. Missing/unreadable/malformed heartbeats still fail open immediately. L2 listener checks and L3 payload checks continue during the short L1 window. A persistently frozen UI is therefore detected after approximately nine seconds plus the bounded proxy operation, rather than making a single delayed timer disable healthy networking for five minutes. An intent already submitted to the authority is not revoked by this loop. A seven-second live UI gap was observed; its native timer/I/O cause remains unproven.

The engine raises its inherited soft open-file limit toward 8192 without changing the hard limit or lowering an existing higher soft limit. SOCKS admission adapts to the effective limit with descriptor headroom and at most 1024 active flows; pending outbound connects have a separate shared ceiling of 64 inside the existing dial deadline. Temporary process/system descriptor exhaustion retries accept with a cancellable 100 ms to one-second backoff. This corrects a real restart observed with the inherited macOS soft limit of 256 during ordinary concurrent traffic. Resource tests lower limits only in isolated child processes.

On 31 October, the native default path timed out repeatedly while another path remained healthy; the existing route guard waited for confirmed quarantine before preferring that alternative. A provisional rank preference now addresses the intervening suspect state under the stricter alternate-proof and release rules in the constitution. In an observed physical transition after activation, the guard preferred the verified Wi-Fi path while the tether was still suspect, and a direct HTTPS probe succeeded before quarantine. Direct probes had timed out before the first failed round was reported, so the observation does not prove uninterrupted connectivity. New SOCKS admissions also prefer non-suspect paths, while a proven suspect path remains a last resort and established streams continue.

A controlled loopback comparison of release builds transferred the same 6 MiB range object with six workers, 16 simulated idle flow leases, and two artificially rate-limited paths. The 5ece1f9 baseline completed in about 5.33 seconds; the 4f32e18 scheduler completed in about 2.84 seconds. Alternating repeated runs produced matching SHA-256 output and no retries. This is an isolated scheduling experiment, not a WAN speed claim or automatic browser-download integration.

Recovery now dispatches the next independent authenticated round as soon as the previous one completes. A verified interface change can also wake an unadmitted path before its next retry; notifications themselves do not admit traffic. In a controlled comparison using three separate simulated 20 ms proofs, the previous schedule took about 3.1 seconds to readmit, while the immediate schedule took about 0.08 seconds. An isolated loopback TLS test also verified three fresh connections, one in-flight round at a time, and continuation of an existing lease. These are controlled results; physical recovery timing still depends on the available links and network latency.

The SOCKS address race previously retained a 60 ms stagger for an IPv6 address that had already been rejected by per-family admission, even when IPv4 was the first usable option. Filtering first removes that wait, and healthy IPv4 starts ahead of suspect IPv6 while the latter remains a fallback. Five controlled IPv4 loopback connections measured 62 to 63 ms before and under 1 ms afterward. A separate loopback HTTP comparison through the complete SOCKS service, with the process classifier bypassed in test mode, returned ten successful responses per version and measured median first-byte times of 63.19 ms before and 1.36 ms afterward. These isolate scheduler delay; they are not WAN or download-throughput claims.

Process classification now queries the shared SOCKS listener port, so concurrent new connections can use one snapshot while still matching each complete client/listener socket pair. In a controlled 24-connection burst with a warm cache, the previous per-client lookup classified 13 of 24 in about 304 ms; the shared lookup classified 24 of 24 in about 26 ms. A second local process was also correctly distinguished. These are local classification tests, not a measurement of browser or Internet throughput.

## Checkpoint

Baseline main: a1cb44d861fefa54cbe23374a91309c906152042. Evidence, installation records, failed intermediate runs and private rollback stay outside the repository in the task dossier. Verification covers both controlled fixtures and live authenticated transfers; controlled throughput does not establish a WAN speedup.
