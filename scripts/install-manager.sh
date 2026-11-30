#!/bin/sh
# One-command Yunqiao manager installer and updater for GitHub Releases.
#
# Install and update are the same command:
#   - resolves the latest release (or YUNQIAO_VERSION) automatically
#   - prints the release changelog before updating
#   - asks for confirmation (y), stops the running instance,
#     preserves the data directory, verifies SHA256 and starts the new version
#
# Non-interactive use:
#   YUNQIAO_YES=1                      skip confirmations
#   YUNQIAO_INSTALL_DIR=/some/path     skip the directory prompt
#   YUNQIAO_VERSION=v0.1.1             pin a specific release
set -eu

REPO=${YUNQIAO_REPO:-qq85423296/yunqiao}
GITEE_REPO=${YUNQIAO_GITEE_REPO:-zhpjuyun/yunqiao}
PINNED_VERSION=${YUNQIAO_VERSION:-}
ASSUME_YES=${YUNQIAO_YES:-0}
DEFAULT_INSTALL_DIR=/opt/yunqiao
MANAGER_PORT=${YUNQIAO_MANAGER_PORT:-37000}
LATEST_URL_PATH="contents/scripts/install-manager.sh"

case "$(uname -m)" in
    x86_64|amd64) ARCH=amd64 ;;
    aarch64|arm64) ARCH=arm64 ;;
    *) printf 'Unsupported CPU architecture: %s\n' "$(uname -m)" >&2; exit 2 ;;
esac
command -v python3 >/dev/null 2>&1 || { printf 'python3 is required\n' >&2; exit 2; }
command -v curl >/dev/null 2>&1 || { printf 'curl is required\n' >&2; exit 2; }

API_ROOT="https://api.github.com/repos/${REPO}"
GITEE_API_ROOT="https://gitee.com/api/v5/repos/${GITEE_REPO}"

http_get() {
    curl --http1.1 -fsSL --connect-timeout 8 --max-time 30 \
        --retry 1 --retry-delay 2 --retry-all-errors "$@"
}

ask() {
    printf '%s\n' "$1" > /dev/tty
    IFS= read -r answer < /dev/tty 2>/dev/null || answer=''
    printf '%s\n' "$answer"
}

confirm() {
    if [ "$ASSUME_YES" = 1 ]; then return 0; fi
    if [ ! -e /dev/tty ]; then
        printf '需要交互确认，但当前环境无终端：请使用 YUNQIAO_YES=1 或 YUNQIAO_INSTALL_DIR。\n' >&2
        return 1
    fi
    answer=$(ask "$1")
    case "$answer" in
        n|N|no|NO) return 1 ;;
        *) return 0 ;;
    esac
}

health_ok() {
    curl -fsS -m 3 "http://127.0.0.1:$MANAGER_PORT/api/health" >/dev/null 2>&1
}

stop_running_manager() {
    # Try the owned stop script first, then always clear the port by process
    # name and by port so a foreground instance without a PID file cannot
    # block a one-command install or update.
    if [ -x "$TARGET/stop.sh" ]; then
        "$TARGET/stop.sh" || true
    fi
    if pgrep -x yunqiao-manager >/dev/null 2>&1; then
        printf '停止正在运行的云桥实例（含前台实例）…\n'
        pkill -x yunqiao-manager 2>/dev/null || true
        waited=0
        while pgrep -x yunqiao-manager >/dev/null 2>&1 && [ "$waited" -lt 20 ]; do
            waited=$((waited + 1))
            sleep 0.25
        done
        if pgrep -x yunqiao-manager >/dev/null 2>&1; then
            printf '旧实例未响应停止信号，强制结束…\n'
            pkill -9 -x yunqiao-manager 2>/dev/null || true
            sleep 1
        fi
    fi
    if command -v fuser >/dev/null 2>&1; then
        fuser -k "${MANAGER_PORT}"/tcp 2>/dev/null || true
        sleep 0.5
    fi
}

start_manager() {
    if health_ok; then
        printf '云桥管理中心已在运行：http://127.0.0.1:%s\n' "$MANAGER_PORT"
        return 0
    fi
    # Clear any stale process on the port so one command always ends running.
    if pgrep -x yunqiao-manager >/dev/null 2>&1; then
        pkill -x yunqiao-manager 2>/dev/null || true
        sleep 1
    fi
    setsid sh -c "cd '$TARGET' && exec ./start.sh > manager.log 2>&1 < /dev/null" >/dev/null 2>&1 &
    waited=0
    while [ "$waited" -lt 40 ]; do
        if health_ok; then
            HOST_IP=$(hostname -I 2>/dev/null | awk '{print $1}')
            printf '云桥管理中心已启动：http://%s:%s\n' "${HOST_IP:-127.0.0.1}" "$MANAGER_PORT"
            return 0
        fi
        waited=$((waited + 1))
        sleep 0.5
    done
    printf '启动未就绪，请查看 %s/manager.log\n' "$TARGET" >&2
    return 1
}

TMP=$(mktemp -d /tmp/yunqiao-install.XXXXXX)
cleanup() {
    status=$?
    trap - EXIT INT TERM
    case "$TMP" in /tmp/yunqiao-install.*) rm -rf -- "$TMP" ;; esac
    exit "$status"
}
trap cleanup EXIT INT TERM

printf '正在查询最新版本（Gitee 优先）…\n'
if [ -n "$PINNED_VERSION" ]; then
    RELEASE_SUFFIX="releases/tags/$PINNED_VERSION"
else
    RELEASE_SUFFIX="releases/latest"
fi
release_found=0
for RELEASE_URL in "$GITEE_API_ROOT/$RELEASE_SUFFIX" "$API_ROOT/$RELEASE_SUFFIX"; do
    if http_get -H 'Accept: application/json' -H 'User-Agent: yunqiao-installer' \
        "$RELEASE_URL" -o "$TMP/release.json" 2>/dev/null && \
        python3 -c 'import json,sys; x=json.load(open(sys.argv[1])); assert x.get("tag_name")' "$TMP/release.json" 2>/dev/null; then
        release_found=1
        break
    fi
done
if [ "$release_found" != 1 ]; then
    printf '无法查询 Release：Gitee 与 GitHub 均不可用。请检查网络后重试。\n' >&2
    exit 1
fi

LATEST_TAG=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["tag_name"])' "$TMP/release.json")
PACKAGE="yunqiao-manager-linux-${ARCH}.tar.gz"

python3 - "$TMP/release.json" "$LATEST_TAG" <<'PY'
import json, sys
release = json.load(open(sys.argv[1], encoding='utf-8'))
print('最新版本：%s（%s）' % (sys.argv[2], release.get('name') or ''))
body = (release.get('body') or '').strip()
if body:
    print('更新日志：')
    for line in body.splitlines()[:80]:
        print('  ' + line)
PY

if [ -n "${YUNQIAO_INSTALL_DIR:-}" ]; then
    INSTALL_DIR=$YUNQIAO_INSTALL_DIR
elif [ "$ASSUME_YES" = 1 ]; then
    INSTALL_DIR=$DEFAULT_INSTALL_DIR
else
    printf '默认安装目录：%s\n' "$DEFAULT_INSTALL_DIR" > /dev/tty
    answer=$(ask '直接回车确认默认目录，或输入自定义安装路径：')
    case "$answer" in
        ''|y|Y) INSTALL_DIR=$DEFAULT_INSTALL_DIR ;;
        *) INSTALL_DIR=$answer ;;
    esac
fi

TARGET="$INSTALL_DIR/yunqiao-manager-linux-${ARCH}"
VERSION_FILE="$TARGET/yunqiao-version"
INSTALLED_VERSION=''
if [ -f "$VERSION_FILE" ]; then
    INSTALLED_VERSION=$(tr -d '\r\n ' < "$VERSION_FILE" || true)
fi

if [ "$INSTALLED_VERSION" = "$LATEST_TAG" ]; then
    printf '已安装最新版本 %s，无需更新。\n' "$LATEST_TAG"
    if pgrep -x yunqiao-manager >/dev/null 2>&1; then
        printf '检测到正在运行的实例，已确保最新版本运行。\n'
        start_manager
    else
        start_manager
    fi
    printf '停止服务：%s/stop.sh\n' "$TARGET"
    exit 0
fi

if [ -n "$INSTALLED_VERSION" ]; then
    printf '当前安装版本：%s → 最新版本：%s\n' "$INSTALLED_VERSION" "$LATEST_TAG"
    confirm '输入 y 并回车确认更新（自动停止旧实例，保留数据目录）：' || {
        printf '已取消更新。\n'
        exit 1
    }
else
    printf '未检测到已安装版本，将安装 %s 到 %s。\n' "$LATEST_TAG" "$INSTALL_DIR"
fi

asset_id=$(python3 - "$TMP/release.json" "$PACKAGE" <<'PY'
import json, sys
release = json.load(open(sys.argv[1], encoding='utf-8'))
for asset in release.get('assets', []):
    if asset.get('name') == sys.argv[2]:
        print(asset.get('id') or '')
        break
PY
)
asset_size=$(python3 - "$TMP/release.json" "$PACKAGE" <<'PY'
import json, sys
release = json.load(open(sys.argv[1], encoding='utf-8'))
for asset in release.get('assets', []):
    if asset.get('name') == sys.argv[2]:
        print(asset.get('size') or 0)
        break
PY
)
sums_id=$(python3 - "$TMP/release.json" <<'PY'
import json, sys
release = json.load(open(sys.argv[1], encoding='utf-8'))
for asset in release.get('assets', []):
    if asset.get('name') == 'SHA256SUMS':
        print(asset.get('id') or '')
        break
PY
)
if ! python3 - "$TMP/release.json" "$PACKAGE" <<'PY'
import json, sys
release = json.load(open(sys.argv[1], encoding='utf-8'))
names = {asset.get('name') for asset in release.get('assets', [])}
sys.exit(0 if sys.argv[2] in names and 'SHA256SUMS' in names else 1)
PY
then
    printf 'Release %s 缺少 %s 或 SHA256SUMS，拒绝安装。\n' "$LATEST_TAG" "$PACKAGE" >&2
    exit 1
fi

# SHA256SUMS: try Gitee first (fast in mainland China), then the API, then GitHub.
if [ -n "${YUNQIAO_PACKAGE_SHA256:-}" ]; then
    EXPECTED=$YUNQIAO_PACKAGE_SHA256
else
    for src in \
        "https://gitee.com/$GITEE_REPO/releases/download/$LATEST_TAG/SHA256SUMS" \
        "$API_ROOT/releases/assets/$sums_id" \
        "https://github.com/$REPO/releases/download/$LATEST_TAG/SHA256SUMS"; do
        case "$src" in */releases/assets/) continue ;; esac
        curl --http1.1 -fsSL --connect-timeout 10 --max-time 60 \
            -H 'User-Agent: yunqiao-installer' -H 'Accept: application/octet-stream' \
            "$src" -o "$TMP/SHA256SUMS" 2>/dev/null && EXPECTED=$(awk -v name="$PACKAGE" '$2 == name {print $1}' "$TMP/SHA256SUMS" 2>/dev/null) && [ -n "$EXPECTED" ] && break || true
    done
    EXPECTED=$(awk -v name="$PACKAGE" '$2 == name {print $1}' "$TMP/SHA256SUMS" 2>/dev/null || true)
fi
if [ -z "$EXPECTED" ]; then
    printf '无法获取 %s 的 SHA256 校验值，拒绝安装。可用 YUNQIAO_PACKAGE_SHA256 指定。\n' "$PACKAGE" >&2
    exit 1
fi
printf '期望 SHA256：%s\n' "$EXPECTED"

PACKAGE_PATH="$TMP/$PACKAGE"

# Explicit local package file: skip all downloads.
if [ -n "${YUNQIAO_PACKAGE_FILE:-}" ] && [ -f "$YUNQIAO_PACKAGE_FILE" ]; then
    cp "$YUNQIAO_PACKAGE_FILE" "$PACKAGE_PATH"
    actual_hash=$(sha256sum "$PACKAGE_PATH" | awk '{print $1}')
    if [ "$actual_hash" != "$EXPECTED" ]; then
        printf '本地安装包 SHA256 不匹配，拒绝安装。\n' >&2
        exit 1
    fi
    printf '使用本地安装包，SHA256 校验通过。\n'
fi

# Download sources, in order. Gitee first for mainland speed; every source is
# integrity-checked by SHA256 so mirrors cannot tamper with the package.
GH_DIRECT="https://github.com/$REPO/releases/download/$LATEST_TAG/$PACKAGE"
download_sources() {
    printf 'https://gitee.com/%s/releases/download/%s/%s\n' "$GITEE_REPO" "$LATEST_TAG" "$PACKAGE"
    printf '%s\n' "$GH_DIRECT"
    printf 'https://ghproxy.com/%s\n' "$GH_DIRECT"
    printf 'https://gh-proxy.com/%s\n' "$GH_DIRECT"
    printf 'https://ghfast.top/%s\n' "$GH_DIRECT"
    if [ -n "$asset_id" ]; then printf '%s\n' "$API_ROOT/releases/assets/$asset_id"; fi
}

if [ ! -f "$PACKAGE_PATH" ]; then
    total=0
    for src in $(download_sources); do
        [ -f "$PACKAGE_PATH" ] && break
        for attempt in 1 2 3; do
            total=$((total + 1))
            printf '下载 %s（源 %s，第 %s 次尝试）…\n' "$PACKAGE" "$(printf '%s' "$src" | sed 's#https://##; s#/.*##')" "$attempt"
            if printf '%s' "$src" | grep -q '/releases/assets/'; then
                curl --http1.1 -fsSL --connect-timeout 15 --max-time 120 \
                    -H 'Accept: application/octet-stream' -H 'User-Agent: yunqiao-installer' \
                    --continue-at - "$src" -o "$PACKAGE_PATH" 2>/dev/null || true
            else
                curl --http1.1 -fsSL --connect-timeout 15 --max-time 120 \
                    --retry 1 --retry-delay 2 --retry-all-errors \
                    -H 'User-Agent: yunqiao-installer' \
                    --continue-at - "$src" -o "$PACKAGE_PATH" 2>/dev/null || true
            fi
            actual_size=$(wc -c < "$PACKAGE_PATH" 2>/dev/null || printf '0')
            if [ "$asset_size" -gt 0 ] && [ "$actual_size" -gt "$asset_size" ]; then
                rm -f "$PACKAGE_PATH"
            fi
            actual_hash=$(sha256sum "$PACKAGE_PATH" 2>/dev/null | awk '{print $1}') || actual_hash=''
            if [ "$actual_hash" = "$EXPECTED" ]; then
                printf 'SHA256 校验通过。\n'
                break
            fi
            sleep 2
        done
        if [ -f "$PACKAGE_PATH" ]; then
            actual_hash=$(sha256sum "$PACKAGE_PATH" 2>/dev/null | awk '{print $1}') || actual_hash=''
            [ "$actual_hash" = "$EXPECTED" ] && break
            rm -f "$PACKAGE_PATH"
        fi
        [ "$total" -ge 15 ] && break
    done
fi

if [ ! -f "$PACKAGE_PATH" ]; then
    printf '所有下载源均失败。可手动下载 %s 后用 YUNQIAO_PACKAGE_FILE=/路径/文件 重试本命令。\n' "$PACKAGE" >&2
    exit 1
fi
actual_hash=$(sha256sum "$PACKAGE_PATH" | awk '{print $1}')
[ "$actual_hash" = "$EXPECTED" ] || { printf '安装包 SHA256 不匹配，拒绝安装。\n' >&2; exit 1; }

stop_running_manager
mkdir -p "$INSTALL_DIR"
tar -xzf "$PACKAGE_PATH" -C "$INSTALL_DIR"
printf '%s\n' "$LATEST_TAG" > "$VERSION_FILE"
printf '已安装 %s 到 %s（数据目录保留）。\n' "$LATEST_TAG" "$TARGET"

start_manager
printf '停止服务：%s/stop.sh\n' "$TARGET"
printf '以后再次运行本安装命令，即可自动检测并更新到新版本。\n'
