# SmartLB for macOS

SmartLB combines available network interfaces through a local SOCKS5 proxy and a native menu bar app. The dashboard reports measured SOCKS traffic and connection outcomes; health checks require complete, authenticated HTTPS payloads before admitting a path.

## Version 2.6.1

Guard and menu checks share a bounded five-second HTTPS proof, allowing SOCKS recovery to complete. The guard runs these checks asynchronously so process and listener checks remain responsive, and it discards results from superseded proxy generations. The menu shows the exact retry countdown and verifies connectivity before re-enabling the proxy.

The current source also includes interface-bound payload checks, temporary native-route protection, cellular bandwidth-test exclusions and persistent recovery backoff.

## Build and verify

On macOS, with Go, Swift and the Apple command-line tools installed:

```sh
go build ./cmd/...
make all
make verify
```

`make all` builds the daemon, CLI, guard, download helper, portal proxy and native app. The optional privileged route helper can be built with `go build -o bin/smartlb-route-helper ./cmd/smartlb-route-helper`; its installation requires an administrator and is separate from the user LaunchAgents.

Read-only connectivity diagnostics:

```sh
smartlbctl check-connectivity --route socks
smartlbctl check-connectivity --route direct
smartlbctl proxy-state
```

The SOCKS listener defaults to `127.0.0.1:1080` and the local status API to `127.0.0.1:8473`. Runtime settings, credentials, logs, compiled applications and local reports are excluded from source versioning. See [VERSIONING.md](VERSIONING.md) for verification and [docs/constitution.md](docs/constitution.md) for engineering constraints.
