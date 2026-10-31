# Browser download diagnostic

Run `tests/browser_parallel/run.zsh` on macOS after building the Rust release
daemon. The diagnostic needs Google Chrome, MacPilot, Node.js, Rust, OpenSSL,
curl, and jq. Set `SMARTLB_DAEMON` or `SMARTLB_PILOT` to override their paths.

The script starts its own SmartLB daemon and two logical loopback interfaces.
It uses disposable headless Chrome profiles and a SOCKS filter that permits
only the local fixture, never the user's browser profile or system proxy. The
local server serves a deterministic 12 MiB file, throttled per request, with a
strong validator and Range support. Each output is checked against the
original SHA-256 hash. The HTTP/2 fixture uses a self-signed certificate only
in the disposable debugging session; it does not change the Mac trust store.

Three cases report elapsed time, HTTP requests, Range requests, HTTP/2 sessions,
and bytes attributed to each logical interface:

1. HTTP/1.1 with a fresh default Chrome profile.
2. HTTP/1.1 with Chrome's parallel-download feature enabled.
3. HTTP/2 with that feature enabled.

The enabled HTTP/1.1 case must use Range requests and both logical interfaces.
The HTTP/2 session count is reported rather than constrained: a future browser
may legitimately use more than one session. These are loopback fixtures with an
artificial per-request bottleneck. They do not measure physical multi-line
throughput or establish an improvement for the user's actual downloads.
