#!/bin/sh
set -eu

: "${YUNQIAO_CONNECTOR_ADDR:?Set YUNQIAO_CONNECTOR_ADDR in /etc/yunqiao-connector/connector.env}"
set -- /opt/yunqiao-connector/bin/yunqiao-connector \
    -addr "${YUNQIAO_CONNECTOR_ADDR}" \
    -data-dir /var/lib/yunqiao-connector \
    -platform linux

[ -z "${YUNQIAO_MANAGER_URL:-}" ] || set -- "$@" -manager-url "${YUNQIAO_MANAGER_URL}"
[ -z "${YUNQIAO_ENROLLMENT_ID:-}" ] || set -- "$@" -enrollment-id "${YUNQIAO_ENROLLMENT_ID}"
[ -z "${YUNQIAO_ATTEMPT_ID:-}" ] || set -- "$@" -attempt-id "${YUNQIAO_ATTEMPT_ID}"
[ -z "${YUNQIAO_DEVICE_NAME:-}" ] || set -- "$@" -name "${YUNQIAO_DEVICE_NAME}"
# YUNQIAO_ENROLLMENT_SECRET is inherited from the 0600 EnvironmentFile and is
# deliberately never appended to the process argument list.
exec "$@"
