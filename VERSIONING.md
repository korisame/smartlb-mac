# Source versioning

## SmartLB 2.6.1 - 13 October 2026

This repository contains the source used for the installed 2.6.1 menu app, guard and CLI, together with the existing daemon and route-protection sources required to build the complete application.

Recovery checks fetch a fresh complete HTTPS payload with authenticated TLS and a five-second deadline. Guard checks run asynchronously, cancel outstanding work during shutdown and ignore results from superseded proxy generations. Automatic and manual retries use the same proof; the native menu shows an exact countdown. Persistent 30/120/300-second recovery backoff and manual-off behavior are preserved.

The source includes the previously installed interface-bound Internet proof, native route helper, path-quarantine recovery and cellular bandwidth-test exclusions. The controlled legacy route fixture now disables the real privileged rank client, keeping tests isolated from host network state.

Verification on macOS: complete Go and race suites, `go vet`, all Go command builds, native Swift build, network/login self-tests, portal coordinator fixtures and 66 portal form checks passed. Bounded live validation after installation passed 24 of 24 authenticated HTTPS payload checks over 110.7 seconds, with a consistent active proxy and the existing daemon session preserved.

Compiled applications, dependencies, runtime settings, credentials, histories, logs, local reports and backup folders are excluded. Local commit protection uses `sdd-hook`; publishing requires an exported-source inventory, full `sdd-scan --history`, and review of findings. Original runtime data, local reports and rollback artifacts remain local.
