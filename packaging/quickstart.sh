#!/bin/sh
# Yunqiao manager one-command development quickstart.
# Explicitly insecure: no domain or certificate is required. Do not use in production.
set -eu

BASE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
IP=${1:-}
if [ -z "$IP" ]; then
    printf 'Usage: %s <VPS-IP>\nExample: %s 203.0.113.10\n' "$0" "$0" >&2
    exit 2
fi
case "$IP" in
    *[!0-9.]*|*.*.*.*.*|.*|*.|0.0.0.0)
        printf 'Please provide a valid IPv4 address, not %s\n' "$IP" >&2
        exit 2
        ;;
esac
PORT=${YUNQIAO_MANAGER_PORT:-37000}
BIND_START=${YUNQIAO_BIND_PORT_START:-40000}
VHOST_START=${YUNQIAO_VHOST_HTTP_PORT_START:-41000}
ADMIN_START=${YUNQIAO_ADMIN_PORT_START:-43000}
FRPC_ADMIN_START=${YUNQIAO_FRPC_ADMIN_PORT_START:-44000}
REMOTE_START=${YUNQIAO_REMOTE_PORT_START:-42000}
DATA="$BASE/data"
mkdir -p "$DATA"
chmod 0700 "$DATA"
SECRETS="$DATA/quickstart-secrets.env"
NEW_SECRETS=0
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
    NEW_SECRETS=1
fi
chmod 0600 "$SECRETS"
set -a
. "$SECRETS"
set +a

printf '\n云桥开发模式（不安全，仅限测试）\n'
printf '管理地址: http://%s:%s\n' "$IP" "$PORT"
printf 'frps bind 端口范围: %s-%s\n' "$BIND_START" "$((BIND_START + 9))"
printf 'HTTP vhost 端口范围: %s-%s\n' "$VHOST_START" "$((VHOST_START + 9))"
if [ "$NEW_SECRETS" -eq 1 ]; then
    printf 'Admin Token（仅本次显示，请保存）: %s\n' "$YUNQIAO_ADMIN_TOKEN"
else
    printf 'Admin Token 已保存在: %s\n' "$SECRETS"
fi
printf '管理 HTTP 和 frp 数据面未启用 TLS，请勿用于生产。\n\n'

exec "$BASE/bin/yunqiao-manager" \
    -dev-insecure \
    -addr "0.0.0.0:$PORT" \
    -public-url "http://$IP:$PORT" \
    -relay-addr "$IP" \
    -db-path "$DATA/manager.db" \
    -frps-binary "$BASE/bin/frps" \
    -work-dir "$DATA" \
    -plugin-addr 127.0.0.1:37010 \
    -bind-port-start "$BIND_START" \
    -vhost-http-port-start "$VHOST_START" \
    -admin-port-start "$ADMIN_START" \
    -frpc-admin-port-start "$FRPC_ADMIN_START" \
    -remote-port-start "$REMOTE_START" \
    -remote-port-range-size 10 \
    -max-instances 10 \
    -long-poll-max-seconds 30
