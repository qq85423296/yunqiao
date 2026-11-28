#!/bin/sh
# Yunqiao manager one-command startup. No IP or password arguments are required.
set -eu

BASE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
PORT=${YUNQIAO_MANAGER_PORT:-37000}
PLUGIN_PORT=${YUNQIAO_PLUGIN_PORT:-37010}
BIND_START=${YUNQIAO_BIND_PORT_START:-40000}
VHOST_START=${YUNQIAO_VHOST_HTTP_PORT_START:-41000}
ADMIN_START=${YUNQIAO_ADMIN_PORT_START:-43000}
FRPC_ADMIN_START=${YUNQIAO_FRPC_ADMIN_PORT_START:-44000}
REMOTE_START=${YUNQIAO_REMOTE_PORT_START:-42000}
HOST_IP=$(hostname -I 2>/dev/null | awk '{print $1}' || true)
HOST_IP=${HOST_IP:-127.0.0.1}
PUBLIC_URL=${YUNQIAO_PUBLIC_URL:-http://$HOST_IP:$PORT}
RELAY_ADDR=${YUNQIAO_RELAY_ADDR:-$HOST_IP}
DATA="$BASE/data"
mkdir -p "$DATA"
chmod 0700 "$DATA"
SECRETS="$DATA/quickstart-secrets.env"
umask 077
if [ ! -f "$SECRETS" ]; then
    if command -v openssl >/dev/null 2>&1; then
        ADMIN_TOKEN=$(openssl rand -hex 32)
        DB_SECRET=$(openssl rand -hex 32)
    else
        ADMIN_TOKEN=$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')
        DB_SECRET=$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')
    fi
    cat > "$SECRETS" <<EOF
YUNQIAO_ADMIN_TOKEN=$ADMIN_TOKEN
YUNQIAO_DB_SECRET=$DB_SECRET
EOF
fi
chmod 0600 "$SECRETS"
set -a
. "$SECRETS"
set +a

printf '\n云桥管理中心：\n%s\n\n' "$PUBLIC_URL"
printf '首次打开首页即可设置管理员密码和地址。\n'
printf '停止服务：%s/stop.sh\n\n' "$BASE"

PID_FILE="$DATA/manager.pid"
if [ -f "$PID_FILE" ]; then
    OLD_PID=$(cat "$PID_FILE" 2>/dev/null || true)
    case "$OLD_PID" in
        ''|*[!0-9]*) ;;
        *)
            if [ -r "/proc/$OLD_PID/cmdline" ] && tr '\0' ' ' < "/proc/$OLD_PID/cmdline" | grep -F "$BASE/bin/yunqiao-manager" >/dev/null 2>&1; then
                printf '云桥管理中心已在运行，PID=%s\n' "$OLD_PID" >&2
                exit 1
            fi
            ;;
    esac
fi
printf '%s\n' "$$" > "$PID_FILE"
chmod 0600 "$PID_FILE"

exec "$BASE/bin/yunqiao-manager" \
    -dev-insecure \
    -addr "0.0.0.0:$PORT" \
    -public-url "$PUBLIC_URL" \
    -relay-addr "$RELAY_ADDR" \
    -db-path "$DATA/manager.db" \
    -frps-binary "$BASE/bin/frps" \
    -work-dir "$DATA" \
    -plugin-addr "127.0.0.1:$PLUGIN_PORT" \
    -bind-port-start "$BIND_START" \
    -vhost-http-port-start "$VHOST_START" \
    -admin-port-start "$ADMIN_START" \
    -frpc-admin-port-start "$FRPC_ADMIN_START" \
    -remote-port-start "$REMOTE_START" \
    -remote-port-range-size 10 \
    -max-instances 10 \
    -long-poll-max-seconds 30
