#!/usr/bin/env bash
set -euo pipefail

PREFIX="${HOME}/.local/share/smartlb"
BIN_DIR="${HOME}/.local/bin"
PURGE="${1:-}"

info() { printf '\033[1;34m==>\033[0m %s\n' "$*"; }

if [[ -x "${PREFIX}/bin/smartlb-maintenance" ]]; then
  info "Stopping LaunchAgents and removing ~/Applications/SmartLB.app..."
  SMARTLB_BASE_DIR="$PREFIX" "${PREFIX}/bin/smartlb-maintenance" uninstall || true
elif command -v smartlb-maintenance >/dev/null 2>&1; then
  info "Stopping LaunchAgents via smartlb-maintenance..."
  smartlb-maintenance uninstall || true
fi

for cli in smartlbctl smartlb-dl smartlb-maintenance; do
  if [[ -L "${BIN_DIR}/${cli}" ]]; then
    rm -f "${BIN_DIR}/${cli}"
  fi
done

if [[ -d "$PREFIX" ]]; then
  info "Removing ${PREFIX}..."
  rm -rf "$PREFIX"
fi

if [[ "$PURGE" == "--purge" ]]; then
  info "Removing user config and logs (--purge)..."
  rm -rf "${HOME}/.config/smartlb" "${HOME}/Library/Logs/smartlb" "${HOME}/Library/Application Support/SmartLB"
else
  info "Preserved ~/.config/smartlb (pass --purge to remove user config and logs)."
fi

info "SmartLB uninstalled. Note: if you previously installed the optional root route helper, remove it with:"
echo "  sudo launchctl bootout system/io.github.korisame.smartlb-route-helper"
echo "  sudo rm -f /Library/LaunchDaemons/io.github.korisame.smartlb-route-helper.plist /Library/PrivilegedHelperTools/io.github.korisame.smartlb-route-helper"
echo "  (or run 'sudo smartlb-maintenance uninstall-route-helper \$(id -u)' before deleting SmartLB)."
