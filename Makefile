CARGO ?= cargo
CARGO_TARGET_DIR ?= $(CURDIR)/rust/target
export CARGO_TARGET_DIR
SMARTLB_BASE_DIR ?= $(CURDIR)
export SMARTLB_BASE_DIR
APPLICATIONS_DIR ?= $(HOME)/Applications

.PHONY: all daemon ctl dl guard portal app native-supervisor route-helper verify clean prepare-services install uninstall

# Every custom production component and the maintenance tooling is Rust.
all:
	$(CARGO) build --manifest-path rust/Cargo.toml --release --locked --bins
	$(CARGO) build --manifest-path rust/Cargo.toml --release --locked --features native-ui --bin smartlb-ui
	$(CARGO_TARGET_DIR)/release/smartlb-maintenance bundle

daemon ctl dl guard portal app native-supervisor route-helper: all

verify:
	$(CARGO) build --manifest-path rust/Cargo.toml --locked --bin smartlb-maintenance
	$(CARGO_TARGET_DIR)/debug/smartlb-maintenance verify

# Prepare the same three named user services. Stop owned jobs and keep Internet
# direct before installing a replacement; see docs/all-rust.md. Does not start jobs.
prepare-services: all
	$(CARGO_TARGET_DIR)/release/smartlb-maintenance prepare-services "$(CURDIR)" "$(APPLICATIONS_DIR)" "$(HOME)/Library/LaunchAgents"

install: all
	$(CARGO_TARGET_DIR)/release/smartlb-maintenance install

uninstall:
	$(CARGO_TARGET_DIR)/release/smartlb-maintenance uninstall

# Post-install cleanup: once installed binaries are verified and no cargo build
# is active, `make clean` removes $(CARGO_TARGET_DIR) (reproducible artifacts).
clean:
	$(CARGO) clean --manifest-path rust/Cargo.toml
