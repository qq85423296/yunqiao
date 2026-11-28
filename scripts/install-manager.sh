#!/bin/sh
# One-command Yunqiao manager installer for GitHub Releases.
set -eu

REPO=${YUNQIAO_REPO:-qq85423296/yunqiao}
VERSION=${YUNQIAO_VERSION:-v0.1.0}
INSTALL_DIR=${YUNQIAO_INSTALL_DIR:-/opt/yunqiao}
BASE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
if [ -x "$BASE/bin/yunqiao-manager" ] && [ -x "$BASE/start.sh" ]; then
    exec "$BASE/start.sh"
fi
case "$(uname -m)" in
    x86_64|amd64) ARCH=amd64 ;;
    aarch64|arm64) ARCH=arm64 ;;
    *) printf 'Unsupported CPU architecture: %s\n' "$(uname -m)" >&2; exit 2 ;;
esac
PACKAGE="yunqiao-manager-linux-${ARCH}.tar.gz"
PACKAGE_URL=${YUNQIAO_PACKAGE_URL:-https://github.com/${REPO}/releases/download/${VERSION}/${PACKAGE}}
TARGET="$INSTALL_DIR/yunqiao-manager-linux-${ARCH}"
TMP=$(mktemp -d /tmp/yunqiao-install.XXXXXX)
cleanup() {
    status=$?
    trap - EXIT INT TERM
    case "$TMP" in /tmp/yunqiao-install.*) rm -rf -- "$TMP" ;; esac
    exit "$status"
}
trap cleanup EXIT INT TERM
curl -fsSL "$PACKAGE_URL" -o "$TMP/$PACKAGE"
if [ -n "${YUNQIAO_PACKAGE_SHA256:-}" ]; then
    EXPECTED="$YUNQIAO_PACKAGE_SHA256"
else
    SUMS_URL=${YUNQIAO_SUMS_URL:-https://github.com/${REPO}/releases/download/${VERSION}/SHA256SUMS}
    curl -fsSL "$SUMS_URL" -o "$TMP/SHA256SUMS"
    EXPECTED=$(awk -v name="$PACKAGE" '$2 == name {print $1}' "$TMP/SHA256SUMS")
fi
if [ -z "$EXPECTED" ]; then
    printf 'Cannot find the SHA256 for %s; refusing to install.\n' "$PACKAGE" >&2
    exit 1
fi
printf '%s  %s\n' "$EXPECTED" "$TMP/$PACKAGE" | sha256sum -c -
mkdir -p "$INSTALL_DIR"
if [ -x "$TARGET/stop.sh" ]; then
    "$TARGET/stop.sh" || true
fi
tar -xzf "$TMP/$PACKAGE" -C "$INSTALL_DIR"
exec "$TARGET/start.sh"
