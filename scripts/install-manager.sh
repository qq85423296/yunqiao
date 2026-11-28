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
TARGET="$INSTALL_DIR/yunqiao-manager-linux-${ARCH}"
TMP=$(mktemp -d /tmp/yunqiao-install.XXXXXX)
cleanup() {
    status=$?
    trap - EXIT INT TERM
    case "$TMP" in /tmp/yunqiao-install.*) rm -rf -- "$TMP" ;; esac
    exit "$status"
}
trap cleanup EXIT INT TERM

API_ROOT="https://api.github.com/repos/${REPO}"
http_get() {
    curl --http1.1 -fsSL --connect-timeout 15 --max-time 180 \
        --retry 3 --retry-delay 2 --retry-all-errors "$@"
}
http_get -H 'Accept: application/vnd.github+json' -H 'User-Agent: yunqiao-installer' \
    "$API_ROOT/releases/tags/$VERSION" -o "$TMP/release.json"
download_asset() {
    name=$1
    destination=$2
    asset_id=$(python3 - "$TMP/release.json" "$name" <<'PY'
import json,sys
release=json.load(open(sys.argv[1],encoding='utf-8'))
for asset in release.get('assets',[]):
    if asset.get('name')==sys.argv[2]:
        print(asset['id'])
        break
PY
)
    if [ -z "$asset_id" ]; then
        printf 'Release asset not found: %s\n' "$name" >&2
        return 1
    fi
    http_get -H 'Accept: application/octet-stream' -H 'User-Agent: yunqiao-installer' \
        "$API_ROOT/releases/assets/$asset_id" -o "$destination"
}

if [ -n "${YUNQIAO_PACKAGE_URL:-}" ]; then
    http_get "$YUNQIAO_PACKAGE_URL" -o "$TMP/$PACKAGE"
else
    download_asset "$PACKAGE" "$TMP/$PACKAGE"
fi
if [ -n "${YUNQIAO_PACKAGE_SHA256:-}" ]; then
    EXPECTED="$YUNQIAO_PACKAGE_SHA256"
else
    download_asset "SHA256SUMS" "$TMP/SHA256SUMS"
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
