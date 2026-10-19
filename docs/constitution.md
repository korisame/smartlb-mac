# SmartLB constitution

## Rust migration, 19 October 2026

Shaun explicitly requested the production networking and download engines in Rust. These now live in `rust/src` and `make daemon`/`make dl` select Rust; the retained Go engine is a reference/rollback implementation. Preserve native SwiftUI, the shared Go proxy authority/safety utilities, captive portal transport and the existing expiring privileged route helper. `smartlb-native-supervisor` adapts Rust per-family proofs to the existing native route guard; it is not another network engine or proxy writer.

For Rust changes run Cargo fmt, clippy with warnings denied, tests and a release build. Tests use controlled loopback interfaces and temporary state. Native/Go integration gates below still apply at their boundaries. Fixed-interface bypasses require explicit test mode and actual loopback addresses; never use them for production health. Download mutations require the local private API token. Preserve current-month usage and stop the prior daemon before acquiring the production state directory.

## Established native integration constraints

Extracted from the existing project, 2026-09-05. macOS local application; Go module declares 1.26.3, installed Go 1.27.0 darwin/arm64, Swift 6.3.3. Preserve dependencies in go.mod/go.sum, native SwiftUI/AppKit UI, SOCKS5 transport, local status API, and existing behavior for DNS fallback and captive login.

Business capabilities live in internal packages (proxy, policy, sysproxy, portaltransport, budget, probe); cmd contains process adapters and menubar the native UI. Add no third-party dependency for coordination or telemetry. Proxy mutation must have one serialized authority across processes; callers submit intent, not independent networksetup operations. Safety shutdown remains prompt and manual off must survive stale automatic requests. Runtime state belongs under the existing per-user config directory and tests use temporary directories.

Commands: go test ./..., go test -race ./..., go vet ./..., go build ./cmd/..., swiftc -O menubar/*.swift -o <isolated-build>/SmartLB, executable --self-test-network-decision and --self-test-login. Existing portal test runners are regression gates. Network tests must use loopback/controlled adapters and not change actual Mac interfaces, proxy settings, or foreground focus.

Tests must cover observable contracts, races, failures and recovery, using real local sockets where possible. Never count invented avoided outages or test traffic as production proof. Metrics describe SOCKS payload and connection outcomes, not all macOS traffic. New counters explicitly state their reset interval. Format Go with gofmt and preserve error propagation.

Definition of done: ordered slices, regression and race tests, successful native build, architectural ownership check, isolated real executable smoke, reviewed diff, reproducible rollback before local activation. No assertion of physical Wi-Fi/hotspot transition verification without an actual run. P3 local work for Shaun; external publishing is out of scope. No secrets or customer data in code or fixtures.
