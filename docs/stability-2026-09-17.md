# Stability and fast recovery

Acceptance contracts: asynchronous results cannot cross a NIC incarnation
(address/index/SSID change, removal and reappearance); an isolated remote timeout
does not quarantine a NIC; hard local link errors trigger immediate fallback.
Probe rounds continue on excluded links. One reachable target disproves total
outage; three majority-success rounds start recovery. Recovery permits at most
one candidate admission per second while another usable link exists, followed
by full admission after sustained proof. All-blocked fallback remains available.
Hedges adapt to measured RTT/jitter within 50-250 ms and wake immediately on
observed failure. No canceled or obsolete dial damages path health; losing
sockets are closed. The UI distinguishes configuration from verified access,
retains the sole working SOCKS path and confirms L3 failures before fail-open.

Implementation preserves the existing Go/Swift architecture and proxy authority.
Tests use synthetic clocks and controlled local sockets. Physical transitions
are not claimed from unit tests. Installed binaries remain separate until all
build and regression gates pass. Existing TCP streams cannot migrate between
public IPs; faster switching applies to new connections and retries.

## Verified and installed

2026-09-17: go test ./..., go test -race ./..., go vet ./... and all
cmd builds passed. The native app built with the installed Xcode toolchain
and its explicit MacOSX SDK path (the xcrun wrapper still requests the license;
the separately installed CLT has a SwiftBridging module conflict).
Native network-decision and login self-tests passed on the installed executable.
Portal form tests: 66 checks passed; coordinator basic and OTP end-to-end
fixtures passed, with helper cleanup. Only synthetic/loopback fixtures were used.
Ad-hoc bundle signing and deep/strict signature verification passed.

Installed: SmartLB.app, bin/smartlbd, bin/smartlb-guard, bin/smartlbctl.
No running SmartLB processes existed at installation; none were started.
Final scutil verification: HTTPEnable=0, HTTPSEnable=0, SOCKSEnable=0,
ProxyAutoConfigEnable=0. Physical Wi-Fi/USB transitions remain untested.

The installation backup was removed from the project at Shaun's request.
Automatic approval rejected permanent deletion; the backup was moved to
`~/.Trash/smartlb-backup-stability-20260917.i6sfLq.noindex` instead.
Current application and source are retained.

Installed SHA-256:

```
b96a52a6a0d276124da18f898faa52f281133c58f34913067deeb68e6cf27430  bin/smartlbd
23604ba9b0760e14f6faf3e9ee357f84127231b8f0646df252bcc28de51f28d5  bin/smartlb-guard
600f706711f5a322ffc753cf4db45125b6493817f07299b636b81c8bce775364  bin/smartlbctl
5bc0f4158ad014a06611ff6d26875e08a0005e2ad418c2cfe71dc77663a3a1ff  SmartLB.app/Contents/MacOS/SmartLB
```

Additional invariants fixed during review: sample age is exposed to consumers;
SOCKS health is tested independently of healthy-NIC count; direct reachability
is never inferred from an interface-bound probe; app and guard failure proof
is scoped to the proxy configuration generation; all safety re-arms count for
the full hourly window. The SSID collector stays off the immediate discovery
path so its potentially slow system_profiler fallback cannot delay switching.

## User-requested restart, 14:29

Restarted daemon, guard and menubar through their existing LaunchAgents.
Coordinator generation 294 reports proxy on, consistent, reason app_proxy-on.
Bound SOCKS HTTPS checks: Apple HTTP 200 (0.260s), Cloudflare HTTP 200 (0.319s).
Wi-Fi status reported active, zero failed probe rounds. Only Wi-Fi is currently
present, so physical multi-network switching is still untested.
The duplicate Spotlight entry was the backup app created during installation.
Unregistered that backup from LaunchServices and renamed its parent directory
with .noindex, retaining the full backup. mdfind now returns only the current
SmartLB.app in the project root.
