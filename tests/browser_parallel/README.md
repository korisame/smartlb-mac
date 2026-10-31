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

An additional isolated diagnostic, `tests/browser_parallel/webkit.zsh`, needs
macOS with the WebKit extension-controller SDK and a current release daemon.
It runs a nonpersistent, windowless custom WKWebView and extension against the
same loopback fixture. The observer passes that fixture's initial response
ETag and length to the authenticated `/verified-downloads` API; the resulting
candidate must match exactly and use both logical paths. The temporary engine,
fixture, extension state and output are removed on exit. It does not install an
extension in Safari, touch Safari history, or demonstrate browser takeover,
real network bonding, or a user-visible speed improvement.

For an opt-in Safari feasibility test, run `tests/browser_parallel/safari.zsh`
on macOS with Safari Remote Automation already enabled, the release daemon and
downloader built, and Swift/Xcode available. The test opens a Safari Automation
window and expects its uniquely named 12 MiB loopback fixture in `~/Downloads`.
It reads Safari's download-history property list in memory but reports only the
fixture's own entry, then starts an independent SmartLB range download into a
private temporary directory. Both files are verified against the fixture, and
the original Safari download is allowed to finish. No browser download is
replaced, and no proxy setting, route or certificate is changed. On failure
the script retains an unfinished fixture and reports its
location instead of deleting a browser-owned partial file.

Safari's automation window isolates website data, but its downloads list can
be shared with normal Safari. An interrupted test may therefore leave a named
test entry in that list. The script does not clear the list or edit its history.
Its two interfaces are logical loopback fixtures and its server is throttled
per request: the candidate's timing is neither a physical two-line result nor
an automatic acceleration of the file shown by Safari. The test explores
discovery and integrity; safe browser handoff, authentication and actual
multi-line performance remain unresolved.
