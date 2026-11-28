#!/bin/sh
set -eu

: "${YUNQIAO_MANAGER_ADDR:?Set YUNQIAO_MANAGER_ADDR in /etc/yunqiao-manager/manager.env}"
: "${YUNQIAO_PUBLIC_URL:?Set YUNQIAO_PUBLIC_URL in /etc/yunqiao-manager/manager.env}"
: "${YUNQIAO_ADMIN_TOKEN:?Set YUNQIAO_ADMIN_TOKEN in /etc/yunqiao-manager/manager.env}"
case "${YUNQIAO_PUBLIC_URL}" in
    https://*) ;;
    *) printf 'YUNQIAO_PUBLIC_URL must use https:// for a production installation.\n' >&2; exit 1 ;;
esac

exec /opt/yunqiao-manager/bin/yunqiao-manager \
    -addr "${YUNQIAO_MANAGER_ADDR}" \
    -public-url "${YUNQIAO_PUBLIC_URL}"
