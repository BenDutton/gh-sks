#!/bin/sh
#
# install.sh - one-line installer for gh-sks
#
# Usage:
#   curl -fsSL https://github.com/BenDutton/gh-sks/releases/latest/download/install.sh | sudo bash
#
set -eu

RELEASE_URL="${GH_SKS_RELEASE_URL:-https://github.com/BenDutton/gh-sks/releases/latest/download}"

if [ "$(id -u)" -ne 0 ]; then
    echo "ERROR: this installer must be run as root (use sudo)." >&2
    exit 1
fi

if [ "$(uname -s)" != "Linux" ]; then
    echo "ERROR: gh-sks only supports Linux." >&2
    exit 1
fi

case "$(uname -m)" in
    x86_64 | amd64) ARCH=amd64 ;;
    aarch64 | arm64) ARCH=arm64 ;;
    *)
        echo "ERROR: unsupported architecture: $(uname -m)" >&2
        exit 1
        ;;
esac

ASSET="gh-sks_linux_${ARCH}"
BIN="/usr/local/bin/gh-sks"
TMP="$(mktemp -d)"
STAGE=""
cleanup() {
    rm -rf "$TMP"
    if [ -n "$STAGE" ]; then
        rm -f "$STAGE"
    fi
}
trap cleanup EXIT

echo "==> Downloading ${ASSET}"
curl -fsSL "${RELEASE_URL}/${ASSET}" -o "${TMP}/${ASSET}"
curl -fsSL "${RELEASE_URL}/checksums.txt" -o "${TMP}/checksums.txt"

echo "==> Verifying checksum"
(cd "$TMP" && grep " ${ASSET}\$" checksums.txt | sha256sum -c -)

# Install into /usr/local/bin before executing so hosts with /tmp mounted
# noexec can install without executing from TMP, and rename atomically to
# avoid ETXTBSY when upgrading in place.
install -d -m 0755 -o root -g root "$(dirname "$BIN")"
STAGE="$(mktemp "${BIN}.tmp.XXXXXX")"
install -m 0755 -o root -g root "${TMP}/${ASSET}" "$STAGE"
mv -f "$STAGE" "$BIN"
STAGE=""

"$BIN" install
