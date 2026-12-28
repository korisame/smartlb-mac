#!/usr/bin/env bash
set -euo pipefail

REPO="korisame/smartlb-mac"
PREFIX="${HOME}/.local/share/smartlb"
BIN_DIR="${HOME}/.local/bin"
TAG="${SMARTLB_VERSION:-}"

info() { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
die() { printf '\033[1;31merror:\033[0m %s\n' "$*" >&2; exit 1; }

[[ "$(uname -s)" == "Darwin" ]] || die "SmartLB requires macOS."
command -v curl >/dev/null || die "curl is required."
command -v shasum >/dev/null || die "shasum is required."

if [[ -z "$TAG" ]]; then
  info "Resolving latest release from github.com/${REPO}..."
  TAG="$(curl -fsSL "https://api.github.com/repos/${REPO}/releases/latest" \
    | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)"
  [[ -n "$TAG" ]] || die "Unable to determine latest release tag."
fi

ARCHIVE="smartlb-${TAG}-macos-universal.tar.gz"
BASE_URL="https://github.com/${REPO}/releases/download/${TAG}"

TMPDIR="$(mktemp -d)"
cleanup() { rm -rf "$TMPDIR"; }
trap cleanup EXIT

info "Downloading ${ARCHIVE} and checksums-sha256.txt..."
curl -fL --progress-bar "${BASE_URL}/${ARCHIVE}" -o "${TMPDIR}/${ARCHIVE}"
curl -fsSL "${BASE_URL}/checksums-sha256.txt" -o "${TMPDIR}/checksums-sha256.txt"

info "Verifying SHA-256 checksum..."
EXPECTED="$(awk -v f="${ARCHIVE}" '{gsub(/^\*/, "", $2); if ($2 == f) {print $1; exit}}' "${TMPDIR}/checksums-sha256.txt")"
[[ -n "$EXPECTED" ]] || die "${ARCHIVE} not found in checksums-sha256.txt"
ACTUAL="$(shasum -a 256 "${TMPDIR}/${ARCHIVE}" | awk '{print $1}')"
[[ "$EXPECTED" == "$ACTUAL" ]] || die "Checksum mismatch (expected ${EXPECTED}, got ${ACTUAL})"

info "Extracting into ${PREFIX}..."
tar -xzf "${TMPDIR}/${ARCHIVE}" -C "$TMPDIR"
SRC_DIR="${TMPDIR}/smartlb-${TAG}"
[[ -d "${SRC_DIR}/bin" ]] || die "Unexpected archive layout inside ${ARCHIVE}"

mkdir -p "$PREFIX" "$BIN_DIR"
if [[ -x "${PREFIX}/bin/smartlb-maintenance" ]]; then
  info "Stopping existing SmartLB LaunchAgents before upgrade..."
  SMARTLB_BASE_DIR="$PREFIX" "${PREFIX}/bin/smartlb-maintenance" uninstall || true
fi
rm -rf "${PREFIX}.new"
mv "$SRC_DIR" "${PREFIX}.new"
if [[ -d "$PREFIX" ]]; then
  rm -rf "${PREFIX}.prev"
  mv "$PREFIX" "${PREFIX}.prev"
fi
if ! mv "${PREFIX}.new" "$PREFIX"; then
  if [[ -d "${PREFIX}.prev" ]]; then
    mv "${PREFIX}.prev" "$PREFIX" || true
  fi
  die "Failed to activate new SmartLB installation at ${PREFIX}"
fi
rm -rf "${PREFIX}.prev"

xattr -dr com.apple.quarantine "$PREFIX" 2>/dev/null || true

for cli in smartlbctl smartlb-dl smartlb-maintenance; do
  if [[ -x "${PREFIX}/bin/${cli}" ]]; then
    ln -sf "${PREFIX}/bin/${cli}" "${BIN_DIR}/${cli}"
  fi
done

info "Installing LaunchAgents and ~/Applications/SmartLB.app..."
SMARTLB_BASE_DIR="$PREFIX" "${PREFIX}/bin/smartlb-maintenance" install

info "SmartLB ${TAG} installed cleanly."
if [[ ":${PATH}:" != *":${BIN_DIR}:"* ]]; then
  echo "Add ${BIN_DIR} to your PATH if you want CLI commands directly in your shell:"
  echo "  export PATH=\"${BIN_DIR}:\$PATH\""
fi
echo "Check health anytime with: ${BIN_DIR}/smartlb-maintenance doctor"
