#!/bin/sh
# Stop only the manager owned by this installation directory.
set -eu
BASE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
PID_FILE="$BASE/data/manager.pid"
if [ ! -f "$PID_FILE" ]; then
    printf '云桥管理中心未在运行。\n'
    exit 0
fi
PID=$(cat "$PID_FILE" 2>/dev/null || true)
case "$PID" in
    ''|*[!0-9]*) printf 'PID 文件无效，未执行停止。\n' >&2; exit 1 ;;
esac
if [ ! -r "/proc/$PID/cmdline" ]; then
    rm -f "$PID_FILE"
    printf '云桥管理中心未在运行，已清理过期 PID 文件。\n'
    exit 0
fi
COMMAND=$(tr '\0' ' ' < "/proc/$PID/cmdline")
case "$COMMAND" in
    *"$BASE/bin/yunqiao-manager"*) ;;
    *) printf 'PID 不属于当前云桥安装，未执行停止。\n' >&2; exit 1 ;;
esac
kill "$PID"
for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
    if ! kill -0 "$PID" 2>/dev/null; then
        rm -f "$PID_FILE"
        printf '云桥管理中心已停止，数据目录保持不变。\n'
        exit 0
    fi
    sleep 0.25
done
printf '停止信号已发送，但进程仍未退出，请检查 PID=%s。\n' "$PID" >&2
exit 1
