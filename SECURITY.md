# Security Policy

## Architecture & Privilege Boundaries

SmartLB is built to minimize attack surface on macOS:

1. **Loopback-Only Control Plane**: The local control API (`127.0.0.1:8473` by default) rejects non-loopback `Host` headers (blocking DNS rebinding) and authenticates every mutating request with a per-user bearer token stored with `0600` file permissions under `~/.config/smartlb/api-token`.
2. **Unprivileged Default Execution**: The core SOCKS5 proxy daemon (`smartlbd`), parallel range downloader (`smartlb-dl`), Watchdog (`smartlb-guard`), and native AppKit menu bar UI run strictly as the signed-in macOS user with zero root privileges.
3. **Optional Root Helper Scope**: When installed, `smartlb-route-helper` runs as a minimal root LaunchDaemon communicating solely over a UID-scoped Unix domain socket (`/var/run/io.github.korisame.smartlb-route-<uid>.sock`), performing peer-UID verification and validating interface names/gateways strictly against macOS system network state.
4. **Fail-Open Watchdog**: If the proxy daemon exits unexpectedly or stalls, `smartlb-guard` resets the macOS user proxy settings back to direct routing so the machine is never stranded offline.
5. **No Cloud Tunnel**: SmartLB routes directly out of your Mac's local network interfaces and never sends user traffic through third-party relay servers.

## Supported Versions

Only the latest minor release line (`4.1.x`) receives security and bug-fix updates.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.
Report security findings privately via [GitHub Security Advisories](https://github.com/korisame/smartlb-mac/security/advisories/new), including reproduction steps and affected version.
