GO ?= /opt/homebrew/bin/go
CARGO ?= cargo
PWD := $(shell pwd)
LA  := $(HOME)/Library/LaunchAgents

.PHONY: all daemon daemon-go native-supervisor ctl dl guard portal app icon clean install-agents uninstall-agents install-bin

all: daemon ctl dl guard portal app

portal:
	$(GO) build -o bin/smartlb-portal-proxy ./cmd/smartlb-portal-proxy

app: portal
	mkdir -p SmartLB.app/Contents/MacOS SmartLB.app/Contents/Resources
	cp menubar/Info.plist SmartLB.app/Contents/Info.plist
	cp menubar/SmartLB.icns SmartLB.app/Contents/Resources/SmartLB.icns
	/usr/bin/swiftc -O menubar/*.swift -o SmartLB.app/Contents/MacOS/SmartLB
	# Firma ad hoc: il bundle cambia a ogni build e senza firma valida
	# launchd lo rifiuta (Launch Constraint Violation, crash del 2026-09-05).
	/usr/bin/codesign --force --sign - SmartLB.app
	# LaunchServices deve vedere un solo SmartLB.app, questo.
	/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister -f SmartLB.app >/dev/null 2>&1 || true

# Rigenera l'icona dall'artwork quadrato (menubar/SmartLB-art.png).
icon:
	python3 scripts/make-icon.py menubar/SmartLB-art.png menubar/SmartLB.icns

daemon: native-supervisor
	$(CARGO) build --manifest-path rust/Cargo.toml --release --locked --bin smartlbd-rust
	mkdir -p bin
	cp rust/target/release/smartlbd-rust bin/smartlbd
native-supervisor:
	$(GO) build -o bin/smartlb-native-supervisor ./cmd/smartlb-native-supervisor
# Retained only for comparison and rollback; production uses the Rust engine.
daemon-go:
	$(GO) build -o bin/smartlbd-go ./cmd/smartlbd
ctl:
	$(GO) build -o bin/smartlbctl ./cmd/smartlbctl
dl:
	$(CARGO) build --manifest-path rust/Cargo.toml --release --locked --bin smartlb-dl-rust
	mkdir -p bin
	cp rust/target/release/smartlb-dl-rust bin/smartlb-dl
guard:
	$(GO) build -o bin/smartlb-guard ./cmd/smartlb-guard

clean:
	rm -rf bin

# Symlink CLI tools (serve sudo)
install-bin: ctl dl
	sudo ln -sf $(PWD)/bin/smartlbctl /usr/local/bin/smartlbctl
	sudo ln -sf $(PWD)/bin/smartlb-dl /usr/local/bin/smartlb-dl
	@echo "smartlbctl e smartlb-dl installati in /usr/local/bin"

# Installa i due LaunchAgent: daemon + guardiano.
install-agents: all
	@mkdir -p $(LA)
	@printf '%s\n' \
	'<?xml version="1.0" encoding="UTF-8"?>' \
	'<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">' \
	'<plist version="1.0"><dict>' \
	'  <key>Label</key><string>com.shaun.smartlbd</string>' \
	'  <key>ProgramArguments</key><array>' \
	'    <string>$(PWD)/bin/smartlbd</string><string>--native-supervisor</string><string>$(PWD)/bin/smartlb-native-supervisor</string>' \
	'  </array>' \
	'  <key>RunAtLoad</key><true/><key>KeepAlive</key><true/>' \
	'  <key>StandardOutPath</key><string>/tmp/smartlbd.out.log</string>' \
	'  <key>StandardErrorPath</key><string>/tmp/smartlbd.err.log</string>' \
	'</dict></plist>' > $(LA)/com.shaun.smartlbd.plist
	@printf '%s\n' \
	'<?xml version="1.0" encoding="UTF-8"?>' \
	'<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">' \
	'<plist version="1.0"><dict>' \
	'  <key>Label</key><string>com.shaun.smartlb-guard</string>' \
	'  <key>ProgramArguments</key><array><string>$(PWD)/bin/smartlb-guard</string></array>' \
	'  <key>RunAtLoad</key><true/><key>KeepAlive</key><true/>' \
	'  <key>StandardOutPath</key><string>/tmp/smartlb-guard.log</string>' \
	'  <key>StandardErrorPath</key><string>/tmp/smartlb-guard.log</string>' \
	'</dict></plist>' > $(LA)/com.shaun.smartlb-guard.plist
	@printf '%s\n' \
	'<?xml version="1.0" encoding="UTF-8"?>' \
	'<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">' \
	'<plist version="1.0"><dict>' \
	'  <key>Label</key><string>com.shaun.smartlb-menubar</string>' \
	'  <key>ProgramArguments</key><array><string>$(PWD)/SmartLB.app/Contents/MacOS/SmartLB</string></array>' \
	'  <key>RunAtLoad</key><true/>' \
	'  <key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>' \
	'  <key>ThrottleInterval</key><integer>5</integer>' \
	'  <key>StandardOutPath</key><string>/tmp/smartlb-menubar.log</string>' \
	'  <key>StandardErrorPath</key><string>/tmp/smartlb-menubar.log</string>' \
	'</dict></plist>' > $(LA)/com.shaun.smartlb-menubar.plist
	launchctl bootstrap gui/$$(id -u) $(LA)/com.shaun.smartlbd.plist 2>/dev/null || launchctl load $(LA)/com.shaun.smartlbd.plist
	launchctl bootstrap gui/$$(id -u) $(LA)/com.shaun.smartlb-guard.plist 2>/dev/null || launchctl load $(LA)/com.shaun.smartlb-guard.plist
	launchctl bootstrap gui/$$(id -u) $(LA)/com.shaun.smartlb-menubar.plist 2>/dev/null || launchctl load $(LA)/com.shaun.smartlb-menubar.plist
	@echo "Agents installati: smartlbd + smartlb-guard (watchdog) + smartlb-menubar (icona)"

uninstall-agents:
	launchctl bootout gui/$$(id -u)/com.shaun.smartlbd 2>/dev/null || true
	launchctl bootout gui/$$(id -u)/com.shaun.smartlb-guard 2>/dev/null || true
	launchctl bootout gui/$$(id -u)/com.shaun.smartlb-menubar 2>/dev/null || true
	rm -f $(LA)/com.shaun.smartlbd.plist $(LA)/com.shaun.smartlb-guard.plist $(LA)/com.shaun.smartlb-menubar.plist
	@echo "Agents rimossi"

.PHONY: verify
verify:
	bash tests/run-verification.sh
