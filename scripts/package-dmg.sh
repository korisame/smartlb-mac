#!/usr/bin/env bash
# Package SmartLB.app + CLI binaries into a compressed macOS drag-to-Applications DMG.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
APP_PATH="${ROOT_DIR}/SmartLB.app"
BIN_DIR="${ROOT_DIR}/bin"
INFO_PLIST="${ROOT_DIR}/menubar/Info.plist"
VERSION=""
OUT_PATH=""
NOTARIZE=0

usage() {
  cat <<'EOF'
Usage: scripts/package-dmg.sh [options]

Options:
  --app PATH       Path to built SmartLB.app (default: ./SmartLB.app)
  --bin-dir PATH   Path to built CLI binaries (default: ./bin)
  --version VER    Version string (default: CFBundleShortVersionString in menubar/Info.plist)
  --out PATH       Output DMG path (default: ./dist/SmartLB-<VER>.dmg)
  --notarize       Submit and staple DMG via xcrun notarytool (requires Developer ID + notary credentials)
  -h, --help       Show help
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --app) APP_PATH="$2"; shift 2 ;;
    --bin-dir) BIN_DIR="$2"; shift 2 ;;
    --version) VERSION="$2"; shift 2 ;;
    --out) OUT_PATH="$2"; shift 2 ;;
    --notarize) NOTARIZE=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

if [ -z "$VERSION" ] && [ -f "$INFO_PLIST" ]; then
  VERSION="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' "$INFO_PLIST" 2>/dev/null || true)"
fi
VERSION="${VERSION:-5.0.0}"
OUT_PATH="${OUT_PATH:-${ROOT_DIR}/dist/SmartLB-${VERSION}.dmg}"

if [ ! -d "$APP_PATH" ]; then
  echo "error: SmartLB.app not found at $APP_PATH (run smartlb-maintenance bundle first)" >&2
  exit 1
fi
if [ ! -x "$APP_PATH/Contents/MacOS/SmartLB" ]; then
  echo "error: SmartLB binary missing inside $APP_PATH" >&2
  exit 1
fi

mkdir -p "$(dirname "$OUT_PATH")"
STAGE_DIR="$(mktemp -d "${TMPDIR:-/tmp}/smartlb-dmg.XXXXXX")"
trap 'rm -rf "$STAGE_DIR"' EXIT

cp -R "$APP_PATH" "$STAGE_DIR/SmartLB.app"
ln -s /Applications "$STAGE_DIR/Applications"

if [ -d "$BIN_DIR" ]; then
  mkdir -p "$STAGE_DIR/CLI"
  cp -R "$BIN_DIR" "$STAGE_DIR/CLI/bin"
  if [ -d "${ROOT_DIR}/menubar" ]; then
    cp -R "${ROOT_DIR}/menubar" "$STAGE_DIR/CLI/menubar"
  fi
  cat >"$STAGE_DIR/CLI/Install CLI & LaunchAgents.txt" <<EOF
SmartLB ${VERSION} (100% local, zero external relays)

1. Drag SmartLB.app into Applications.
2. Optional terminal CLI & background daemon install:
   mkdir -p ~/.local/share/smartlb
   cp -R ../SmartLB.app bin menubar ~/.local/share/smartlb/
   SMARTLB_BASE_DIR=~/.local/share/smartlb ~/.local/share/smartlb/bin/smartlb-maintenance install
EOF
fi

# Strip quarantine attributes and sign bundle and CLI binaries cleanly.
/usr/bin/xattr -cr "$STAGE_DIR/SmartLB.app" 2>/dev/null || true
if [ -d "$STAGE_DIR/CLI/bin" ]; then
  /usr/bin/xattr -cr "$STAGE_DIR/CLI/bin" 2>/dev/null || true
  for f in "$STAGE_DIR/CLI/bin/"*; do
    [ -f "$f" ] || continue
    if [ -n "${CODESIGN_IDENTITY:-}" ]; then
      /usr/bin/codesign --force --options runtime --timestamp --sign "$CODESIGN_IDENTITY" "$f"
    else
      /usr/bin/codesign --force --sign - "$f"
    fi
  done
fi
if [ -n "${CODESIGN_IDENTITY:-}" ]; then
  /usr/bin/codesign --force --deep --options runtime --timestamp --sign "$CODESIGN_IDENTITY" "$STAGE_DIR/SmartLB.app"
else
  /usr/bin/codesign --force --deep --sign - "$STAGE_DIR/SmartLB.app"
fi

rm -f "$OUT_PATH"
if /usr/sbin/diskutil help image create from 2>&1 | grep -q -- '--volumeName'; then
  /usr/sbin/diskutil image create from \
    --volumeName "SmartLB ${VERSION}" \
    --format UDZO \
    "$STAGE_DIR" \
    "$OUT_PATH" >/dev/null
else
  /usr/bin/hdiutil create \
    -volname "SmartLB ${VERSION}" \
    -srcfolder "$STAGE_DIR" \
    -ov \
    -format UDZO \
    "$OUT_PATH" >/dev/null
fi

if [ -n "${CODESIGN_IDENTITY:-}" ]; then
  /usr/bin/codesign --force --timestamp --sign "$CODESIGN_IDENTITY" "$OUT_PATH"
fi

if [ "$NOTARIZE" -eq 1 ]; then
  if [ -z "${CODESIGN_IDENTITY:-}" ]; then
    echo "error: --notarize requires CODESIGN_IDENTITY (Developer ID Application)" >&2
    exit 1
  fi
  if [ -n "${NOTARY_PROFILE:-}" ]; then
    xcrun notarytool submit "$OUT_PATH" --keychain-profile "$NOTARY_PROFILE" --wait
  elif [ -n "${APPLE_ID:-}" ] && [ -n "${APPLE_TEAM_ID:-}" ] && [ -n "${APPLE_APP_PASSWORD:-}" ]; then
    xcrun notarytool submit "$OUT_PATH" \
      --apple-id "$APPLE_ID" \
      --team-id "$APPLE_TEAM_ID" \
      --password "$APPLE_APP_PASSWORD" \
      --wait
  else
    echo "error: set NOTARY_PROFILE or APPLE_ID/APPLE_TEAM_ID/APPLE_APP_PASSWORD for --notarize" >&2
    exit 1
  fi
  xcrun stapler staple "$OUT_PATH"
fi

/usr/bin/shasum -a 256 "$OUT_PATH"
