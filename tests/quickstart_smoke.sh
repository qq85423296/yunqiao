#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
PORT=${YUNQIAO_TEST_PORT:-37004}
IP=${YUNQIAO_TEST_IP:-127.0.0.1}
python3 - "$PORT" <<'PY'
import socket, sys
s = socket.socket()
try:
    s.bind(('0.0.0.0', int(sys.argv[1])))
    print('QUICKSTART_TEST_PORT_AVAILABLE')
finally:
    s.close()
PY
TMP=$(mktemp -d /tmp/yunqiao-quickstart.XXXXXX)
PID=
CONNECTOR_PID=
BACKEND_PID=
SECOND_BACKEND_PID=
EDIT_BACKEND_PID=
cleanup() {
    status=$?
    trap - EXIT INT TERM
    for job in "$PID" "$CONNECTOR_PID" "$BACKEND_PID" "$SECOND_BACKEND_PID" "$EDIT_BACKEND_PID"; do
        if [ -n "$job" ]; then kill "$job" 2>/dev/null || true; wait "$job" 2>/dev/null || true; fi
    done
    case "$TMP" in /tmp/yunqiao-quickstart.*)
        if [ "${YUNQIAO_TEST_KEEP_TMP:-0}" = "1" ]; then
            echo "quickstart test artifacts retained: $TMP" >&2
        else
            rm -rf -- "$TMP"
        fi
        ;; esac
    exit "$status"
}
trap cleanup EXIT INT TERM
tar -xzf "$ROOT/dist/yunqiao-manager-linux-amd64.tar.gz" -C "$TMP"
BASE="$TMP/yunqiao-manager-linux-amd64"
YUNQIAO_MANAGER_PORT="$PORT" \
YUNQIAO_BIND_PORT_START=37120 \
YUNQIAO_VHOST_HTTP_PORT_START=37130 \
YUNQIAO_ADMIN_PORT_START=37140 \
YUNQIAO_FRPC_ADMIN_PORT_START=37260 \
YUNQIAO_REMOTE_PORT_START=37150 \
"$BASE/quickstart.sh" "$IP" >"$TMP/quickstart.log" 2>&1 &
PID=$!
ready=0
for _ in $(seq 1 60); do
    if curl --noproxy '*' -fsS "http://$IP:$PORT/api/health" -o "$TMP/health.json" 2>/dev/null; then ready=1; break; fi
    if ! kill -0 "$PID" 2>/dev/null; then break; fi
    sleep 0.25
done
if [ "$ready" -ne 1 ]; then
    echo 'quickstart did not become healthy; sanitized log follows:' >&2
    python3 - "$TMP/quickstart.log" "$BASE/data/quickstart-secrets.env" <<'PY' >&2
import sys
text=open(sys.argv[1],encoding='utf-8',errors='replace').read()
secrets={}
for line in open(sys.argv[2],encoding='utf-8'):
    if '=' in line:
        key,value=line.rstrip('\n').split('=',1)
        secrets[key]=value
for value in secrets.values(): text=text.replace(value,'[REDACTED]')
print(text)
PY
    exit 1
fi
python3 - "$TMP/health.json" "$BASE/data/quickstart-secrets.env" "$BASE/data/manager.db" <<'PY'
import json, os, stat, sys
health=json.load(open(sys.argv[1],encoding='utf-8'))
assert health['role']=='manager', health
for path in sys.argv[2:]:
    mode=stat.S_IMODE(os.stat(path).st_mode)
    assert mode == 0o600,(path,oct(mode))
print('QUICKSTART_HEALTH_AND_SECRET_MODES_PASS')
PY
set -a
. "$BASE/data/quickstart-secrets.env"
set +a
curl --noproxy '*' -fsS -X POST -H "Authorization: Bearer ${YUNQIAO_ADMIN_TOKEN}" -H 'Content-Type: application/json' -d '{}' "http://$IP:$PORT/api/v1/enrollments" -o "$TMP/enrollment.json"
chmod 600 "$TMP/enrollment.json"
python3 - "$TMP/enrollment.json" <<'PY'
import json,sys
x=json.load(open(sys.argv[1],encoding='utf-8'))
assert x['enrollment_id'] and x['secret']
print('QUICKSTART_ADMIN_API_PASS')
PY
ENROLLMENT_ID=$(python3 - "$TMP/enrollment.json" <<'PY'
import json,sys
print(json.load(open(sys.argv[1],encoding='utf-8'))['enrollment_id'])
PY
)
YUNQIAO_ENROLLMENT_SECRET=$(python3 - "$TMP/enrollment.json" <<'PY'
import json,sys
print(json.load(open(sys.argv[1],encoding='utf-8'))['secret'])
PY
)
export YUNQIAO_ENROLLMENT_SECRET
tar -xzf "$ROOT/dist/yunqiao-connector-linux-amd64.tar.gz" -C "$TMP"
CONNECTOR_BASE="$TMP/yunqiao-connector-linux-amd64"
"$CONNECTOR_BASE/bin/yunqiao-connector" \
  -addr 127.0.0.1:37006 \
  -data-dir "$TMP/connector-data" \
  -manager-url "http://$IP:$PORT" \
  -enrollment-id "$ENROLLMENT_ID" \
  -frpc-binary "$CONNECTOR_BASE/bin/frpc" \
  -name quickstart-nas \
  >"$TMP/connector.log" 2>&1 &
CONNECTOR_PID=$!
mkdir -p "$TMP/www"
printf 'QUICKSTART_REAL_FRP_OK\n' > "$TMP/www/index.html"
python3 -m http.server 37005 --bind 127.0.0.1 --directory "$TMP/www" >"$TMP/backend.log" 2>&1 &
BACKEND_PID=$!
ready=0
for _ in $(seq 1 120); do
    if curl --noproxy '*' -fsS http://127.0.0.1:37006/api/status -o "$TMP/status.json" 2>/dev/null; then
        if python3 - "$TMP/status.json" <<'PY'
import json,sys
x=json.load(open(sys.argv[1],encoding='utf-8'))
raise SystemExit(0 if x.get('bound') and x.get('managementConnected') and x.get('engineState')=='running' else 1)
PY
        then ready=1; break; fi
    fi
    if ! kill -0 "$CONNECTOR_PID" 2>/dev/null; then break; fi
    sleep 0.25
done
if [ "$ready" -ne 1 ]; then echo 'quickstart connector did not reach a healthy bound state' >&2; exit 1; fi
DEVICE_ID=$(python3 - "$TMP/status.json" <<'PY'
import json,sys
print(json.load(open(sys.argv[1],encoding='utf-8'))['deviceId'])
PY
)
python3 - "$TMP/tunnel.json" "$DEVICE_ID" <<'PY'
import json,sys
json.dump({'device_id':sys.argv[2],'name':'quickstart','type':'http','local_ip':'127.0.0.1','local_port':37005,'custom_domain':'127.0.0.1:37131'},open(sys.argv[1],'w'))
PY
curl --noproxy '*' -fsS -X POST -H "Authorization: Bearer ${YUNQIAO_ADMIN_TOKEN}" -H 'Content-Type: application/json' --data-binary "@$TMP/tunnel.json" "http://$IP:$PORT/api/v1/tunnels" -o "$TMP/tunnel-result.json"
ready=0
for _ in $(seq 1 120); do
    if curl --noproxy '*' -fsS http://127.0.0.1:37131/ -o "$TMP/public.txt" 2>/dev/null; then
        if python3 - "$TMP/public.txt" <<'PY'
import sys
assert 'QUICKSTART_REAL_FRP_OK' in open(sys.argv[1],encoding='utf-8').read()
PY
        then ready=1; break; fi
    fi
    sleep 0.25
done
if [ "$ready" -ne 1 ]; then echo 'quickstart real frp tunnel did not return the expected content' >&2; exit 1; fi
NOT_FOUND_CODE=$(curl --noproxy '*' -sS -H 'Host: unknown.yunqiao.test' -o "$TMP/custom-404.html" -w '%{http_code}' http://127.0.0.1:37131/)
python3 - "$TMP/custom-404.html" "$NOT_FOUND_CODE" <<'PY'
import sys
text=open(sys.argv[1],encoding='utf-8',errors='replace').read()
assert sys.argv[2]=='404',sys.argv[2]
assert '云桥' in text and '当前访问通道不可用' in text,text[:500]
assert 'powered by frp' not in text
print('QUICKSTART_CUSTOM_404_PASS')
PY
mkdir -p "$TMP/www-second"
printf 'QUICKSTART_SECOND_BACKEND_OK\n' > "$TMP/www-second/index.html"
python3 -m http.server 37008 --bind 127.0.0.1 --directory "$TMP/www-second" >"$TMP/backend-second.log" 2>&1 &
SECOND_BACKEND_PID=$!
python3 - "$TMP/tunnel-second.json" "$DEVICE_ID" <<'PY'
import json,sys
json.dump({'device_id':sys.argv[2],'name':'quickstart-second','type':'http','local_ip':'127.0.0.1','local_port':37008,'custom_domain':'127.0.0.1:37132'},open(sys.argv[1],'w'))
PY
curl --noproxy '*' -fsS -X POST -H "Authorization: Bearer ${YUNQIAO_ADMIN_TOKEN}" -H 'Content-Type: application/json' --data-binary "@$TMP/tunnel-second.json" "http://$IP:$PORT/api/v1/tunnels" -o "$TMP/tunnel-second-result.json"
ready=0
for _ in $(seq 1 120); do
    if curl --noproxy '*' -fsS http://127.0.0.1:37132/ -o "$TMP/public-second.txt" 2>/dev/null; then
        if python3 - "$TMP/public-second.txt" <<'PY'
import sys
assert 'QUICKSTART_SECOND_BACKEND_OK' in open(sys.argv[1],encoding='utf-8').read()
PY
        then ready=1; break; fi
    fi
    sleep 0.25
done
if [ "$ready" -ne 1 ]; then echo 'quickstart second public port did not return its distinct backend' >&2; exit 1; fi
curl --noproxy '*' -fsS http://127.0.0.1:37131/ -o "$TMP/public-first-after-second.txt"
python3 - "$TMP/public-first-after-second.txt" <<'PY'
import sys
assert 'QUICKSTART_REAL_FRP_OK' in open(sys.argv[1],encoding='utf-8').read()
print('QUICKSTART_TWO_PUBLIC_PORTS_TWO_BACKENDS_PASS')
PY
CHANNEL_ID=$(python3 - "$TMP/tunnel-result.json" <<'PY'
import json,sys
print(json.load(open(sys.argv[1],encoding='utf-8'))['channel']['channel_id'])
PY
)
python3 - "$TMP/diagnostic-request.json" "$CHANNEL_ID" <<'PY'
import json,sys
json.dump({'tunnel_id':sys.argv[2]},open(sys.argv[1],'w'))
PY
curl --noproxy '*' -fsS -X POST -H "Authorization: Bearer ${YUNQIAO_ADMIN_TOKEN}" -H 'Content-Type: application/json' --data-binary "@$TMP/diagnostic-request.json" "http://$IP:$PORT/api/v1/diagnostics" -o "$TMP/diagnostic.json"
TASK_ID=$(python3 - "$TMP/diagnostic.json" <<'PY'
import json,sys
print(json.load(open(sys.argv[1],encoding='utf-8'))['task']['task_id'])
PY
)
ready=0
for _ in $(seq 1 120); do
    HTTP_CODE=$(curl --noproxy '*' -sS -w '%{http_code}' -H "Authorization: Bearer ${YUNQIAO_ADMIN_TOKEN}" "http://$IP:$PORT/api/v1/diagnostics?task_id=$TASK_ID" -o "$TMP/diagnostic-next.json" 2>/dev/null || true)
    if [ "$HTTP_CODE" = "200" ]; then
        cp "$TMP/diagnostic-next.json" "$TMP/diagnostic.json"
    else
        echo "diagnostic GET returned HTTP $HTTP_CODE" >&2
        python3 - "$TMP/diagnostic-next.json" <<'PY' >&2
import sys
print(open(sys.argv[1],encoding='utf-8',errors='replace').read()[:2000])
PY
        exit 1
    fi
    if python3 - "$TMP/diagnostic.json" <<'PY'
import json,sys
x=json.load(open(sys.argv[1],encoding='utf-8'))
stages=x.get('stages',[])
assert len(stages)==5,stages
assert all(stage['status']=='pass' for stage in stages[:4]),stages
assert stages[4]['status']=='unverified',stages[4]
PY
    then ready=1; break; fi
    sleep 0.25
done
if [ "$ready" -ne 1 ]; then echo 'quickstart diagnostic did not produce real stage 1-4 evidence' >&2; exit 1; fi
echo 'QUICKSTART_REAL_DIAGNOSTIC_PASS'
mkdir -p "$TMP/www-edit"
printf 'QUICKSTART_EDIT_OK\n' > "$TMP/www-edit/index.html"
python3 -m http.server 37007 --bind 127.0.0.1 --directory "$TMP/www-edit" >"$TMP/backend-edit.log" 2>&1 &
EDIT_BACKEND_PID=$!
python3 - "$TMP/edit-request.json" "$CHANNEL_ID" "$DEVICE_ID" <<'PY'
import json,sys
json.dump({'device_id':sys.argv[3],'name':'quickstart-edited','type':'http','local_ip':'127.0.0.1','local_port':37007,'custom_domain':'127.0.0.1:37131'},open(sys.argv[1],'w'))
PY
curl --noproxy '*' -fsS -X PUT -H "Authorization: Bearer ${YUNQIAO_ADMIN_TOKEN}" -H 'Content-Type: application/json' --data-binary "@$TMP/edit-request.json" "http://$IP:$PORT/api/v1/tunnels/$CHANNEL_ID" -o "$TMP/edit-result.json"
ready=0
for _ in $(seq 1 120); do
    if curl --noproxy '*' -fsS http://127.0.0.1:37131/ -o "$TMP/edit-public.txt" 2>/dev/null; then
        if python3 - "$TMP/edit-public.txt" <<'PY'
import sys
assert 'QUICKSTART_EDIT_OK' in open(sys.argv[1],encoding='utf-8').read()
PY
        then ready=1; break; fi
    fi
    sleep 0.25
done
if [ "$ready" -ne 1 ]; then echo 'quickstart edited tunnel did not serve the new backend' >&2; exit 1; fi
curl --noproxy '*' -fsS -X DELETE -H "Authorization: Bearer ${YUNQIAO_ADMIN_TOKEN}" "http://$IP:$PORT/api/v1/tunnels/$CHANNEL_ID" -o "$TMP/delete-result.json"
sleep 1
curl --noproxy '*' -fsS "http://$IP:$PORT/api/health" -o "$TMP/health-after-delete.json"
python3 - "$TMP/health-after-delete.json" <<'PY'
import json,sys
x=json.load(open(sys.argv[1],encoding='utf-8'))
print('RECONCILE_ERRORS_AFTER_DELETE',x.get('reconcile_errors',{}))
PY
if curl --noproxy '*' -fsS http://127.0.0.1:37131/ -o "$TMP/deleted-public.txt" 2>/dev/null; then
    echo 'deleted tunnel is still publicly reachable' >&2
    exit 1
fi
ready=0
for _ in $(seq 1 120); do
    if curl --noproxy '*' -fsS http://127.0.0.1:37132/ -o "$TMP/second-after-delete.txt" 2>/dev/null; then
        if python3 - "$TMP/second-after-delete.txt" <<'PY'
import sys
assert 'QUICKSTART_SECOND_BACKEND_OK' in open(sys.argv[1],encoding='utf-8').read()
PY
        then ready=1; break; fi
    fi
    sleep 0.25
done
if [ "$ready" -ne 1 ]; then echo 'second tunnel did not recover after primary listener replacement' >&2; exit 1; fi
python3 - "$TMP/second-after-delete.txt" <<'PY'
import sys
assert 'QUICKSTART_SECOND_BACKEND_OK' in open(sys.argv[1],encoding='utf-8').read()
print('QUICKSTART_DELETE_ISOLATION_PASS')
PY
kill "$EDIT_BACKEND_PID"
wait "$EDIT_BACKEND_PID" 2>/dev/null || true
EDIT_BACKEND_PID=
echo 'QUICKSTART_EDIT_DELETE_PASS'
python3 - "$TMP/connector.log" "$YUNQIAO_ENROLLMENT_SECRET" "$YUNQIAO_DB_SECRET" <<'PY'
import sys
text=open(sys.argv[1],encoding='utf-8',errors='replace').read()
for secret in sys.argv[2:]: assert secret not in text
print('QUICKSTART_SECRET_LOG_CHECK_PASS')
PY
echo 'QUICKSTART_REAL_FRP_HTTP_PASS'
kill "$CONNECTOR_PID"
wait "$CONNECTOR_PID" 2>/dev/null || true
CONNECTOR_PID=
kill "$BACKEND_PID"
wait "$BACKEND_PID" 2>/dev/null || true
BACKEND_PID=
kill "$SECOND_BACKEND_PID"
wait "$SECOND_BACKEND_PID" 2>/dev/null || true
SECOND_BACKEND_PID=
kill "$PID"
wait "$PID" 2>/dev/null || true
PID=
if curl --noproxy '*' -fsS "http://$IP:$PORT/api/health" >/dev/null 2>&1; then
    echo 'quickstart listener still running after shutdown' >&2
    exit 1
fi
echo 'QUICKSTART_ONE_COMMAND_PASS'
