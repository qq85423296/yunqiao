#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
GO_BIN="${GO_BIN:-/tmp/yunqiao-go1.27.4/go/bin/go}"
if [[ ! -x "$GO_BIN" ]]; then
  GO_BIN="$(command -v go)"
fi

TMP="$(mktemp -d /tmp/yunqiao-pairing-e2e.XXXXXX)"
MANAGER_PID=""
CONNECTOR_PID=""
cleanup() {
  status=$?
  if [[ -n "$CONNECTOR_PID" ]]; then kill "$CONNECTOR_PID" 2>/dev/null || true; wait "$CONNECTOR_PID" 2>/dev/null || true; fi
  if [[ -n "$MANAGER_PID" ]]; then kill "$MANAGER_PID" 2>/dev/null || true; wait "$MANAGER_PID" 2>/dev/null || true; fi
  if [[ "$status" -ne 0 ]]; then
    echo "E2E failed; response file sizes (contents suppressed):" >&2
    if [[ -f "$TMP/manager.log" ]]; then
      python3 - "$TMP/manager.log" <<'PY' >&2
import sys
print(open(sys.argv[1],encoding='utf-8',errors='replace').read())
PY
    fi
    if [[ -f "$TMP/status.json" ]]; then
      python3 - "$TMP/status.json" <<'PY' >&2
import sys
print(open(sys.argv[1],encoding='utf-8',errors='replace').read())
PY
    fi
    if [[ -f "$TMP/devices.json" ]]; then
      python3 - "$TMP/devices.json" <<'PY' >&2
import sys
print(open(sys.argv[1],encoding='utf-8',errors='replace').read())
PY
    fi
    find "$TMP" -maxdepth 1 -type f -printf '%f %s bytes\n' >&2 || true
  fi
  rm -rf -- "$TMP"
}
trap cleanup EXIT INT TERM

read -r MANAGER_PORT CONNECTOR_PORT < <(python3 - <<'PY'
import socket
for start in range(37000, 37940):
    sockets=[]
    try:
        for port in (start, start + 1):
            s=socket.socket()
            s.bind(('127.0.0.1', port))
            sockets.append(s)
        print(start, start + 1)
        break
    except OSError:
        pass
    finally:
        for s in sockets:
            s.close()
else:
    raise SystemExit('no free adjacent ports in 37000–37940')
PY
)

BIND_START=$((MANAGER_PORT + 10))
HTTP_START=$((MANAGER_PORT + 20))
REMOTE_START=$((MANAGER_PORT + 30))
ADMIN_TOKEN="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
export YUNQIAO_ADMIN_TOKEN="$ADMIN_TOKEN"
export YUNQIAO_DB_SECRET="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"

cd "$ROOT"
"$GO_BIN" build -o "$TMP/yunqiao-manager" ./cmd/yunqiao-manager
"$GO_BIN" build -o "$TMP/yunqiao-connector" ./cmd/yunqiao-connector

"$TMP/yunqiao-manager" \
  -addr "127.0.0.1:${MANAGER_PORT}" \
  -public-url "http://127.0.0.1:${MANAGER_PORT}" \
  -skip-engine-start \
  -work-dir "$TMP/manager-work" \
  -plugin-addr "127.0.0.1:$((MANAGER_PORT + 10))" \
  -bind-port-start "$BIND_START" \
  -vhost-http-port-start "$HTTP_START" \
  -remote-port-start "$REMOTE_START" \
  -remote-port-range-size 10 \
  -max-instances 5 \
  >"$TMP/manager.log" 2>&1 &
MANAGER_PID=$!

wait_http() {
  local url="$1"
  for _ in $(seq 1 80); do
    if curl -fsS "$url" >/dev/null 2>&1; then return 0; fi
    sleep 0.1
  done
  echo "service did not become ready: $url" >&2
  return 1
}

wait_http "http://127.0.0.1:${MANAGER_PORT}/api/health"

curl -fsS -X POST \
  -H "Authorization: Bearer ${ADMIN_TOKEN}" \
  -H 'Content-Type: application/json' \
  -d '{}' \
  "http://127.0.0.1:${MANAGER_PORT}/api/v1/enrollments" \
  -o "$TMP/enrollment.json"
chmod 600 "$TMP/enrollment.json"

read -r ENROLLMENT_ID ENROLLMENT_SECRET < <(python3 - "$TMP/enrollment.json" <<'PY'
import json,sys
with open(sys.argv[1],encoding='utf-8') as f:
    data=json.load(f)
assert len(data['secret']) == 64
print(data['enrollment_id'], data['secret'])
PY
)
export YUNQIAO_ENROLLMENT_SECRET="$ENROLLMENT_SECRET"

"$TMP/yunqiao-connector" \
  -addr "127.0.0.1:${CONNECTOR_PORT}" \
  -data-dir "$TMP/connector-data" \
  -manager-url "http://127.0.0.1:${MANAGER_PORT}" \
  -enrollment-id "$ENROLLMENT_ID" \
  -name '集成测试 NAS' \
  -platform linux \
  -arch amd64 \
  >"$TMP/connector.log" 2>&1 &
CONNECTOR_PID=$!

wait_http "http://127.0.0.1:${CONNECTOR_PORT}/api/health"
curl -fsS "http://127.0.0.1:${CONNECTOR_PORT}/api/status" -o "$TMP/status.json"
ATTEMPT_ID="$(tr -d '\r\n' < "$TMP/connector-data/pairing-attempt")"

python3 - "$TMP/status.json" "$TMP/connector-data" "$ATTEMPT_ID" <<'PY'
import json,os,stat,sys
status=json.load(open(sys.argv[1],encoding='utf-8'))
assert status['bound'] is True
assert status['frpConnected'] is False
assert status['engineState'] == 'not_started'
assert status['desiredRevision'] == 1 and status['observedRevision'] == 0
assert status['deviceId'] and status['relayInstanceId']
data_dir=sys.argv[2]
assert stat.S_IMODE(os.stat(data_dir).st_mode) == 0o700
assert stat.S_IMODE(os.stat(data_dir + '/credentials.json').st_mode) == 0o600
assert len(sys.argv[3]) >= 8
PY

# Replaying the same attempt and request must return the original device without duplication.
python3 - "$TMP/enrollment.json" "$ATTEMPT_ID" > "$TMP/retry.json" <<'PY'
import json,sys
enrollment=json.load(open(sys.argv[1],encoding='utf-8'))
print(json.dumps({
    'enrollment_id': enrollment['enrollment_id'],
    'secret': enrollment['secret'],
    'attempt_id': sys.argv[2],
    'device': {'name':'集成测试 NAS','platform':'linux','arch':'amd64'},
}, ensure_ascii=False))
PY
chmod 600 "$TMP/retry.json"
curl -fsS -X POST -H 'Content-Type: application/json' \
  --data-binary "@$TMP/retry.json" \
  "http://127.0.0.1:${MANAGER_PORT}/api/v1/enrollments/exchange" \
  -o "$TMP/retry-response.json"
chmod 600 "$TMP/retry-response.json"

# A different attempt using the consumed enrollment must fail with 409/enrollment_used.
python3 - "$TMP/retry.json" > "$TMP/replay.json" <<'PY'
import json,sys
data=json.load(open(sys.argv[1],encoding='utf-8'))
data['attempt_id']='e2e-different-attempt'
print(json.dumps(data,ensure_ascii=False))
PY
chmod 600 "$TMP/replay.json"
REPLAY_STATUS="$(curl -sS -X POST -H 'Content-Type: application/json' \
  --data-binary "@$TMP/replay.json" \
  -o "$TMP/replay-error.json" -w '%{http_code}' \
  "http://127.0.0.1:${MANAGER_PORT}/api/v1/enrollments/exchange")"
[[ "$REPLAY_STATUS" == "409" ]]

# Restarting the connector must recover from its 0600 credential file without the enrollment secret.
kill "$CONNECTOR_PID"
wait "$CONNECTOR_PID" 2>/dev/null || true
CONNECTOR_PID=""
unset YUNQIAO_ENROLLMENT_SECRET
"$TMP/yunqiao-connector" \
  -addr "127.0.0.1:${CONNECTOR_PORT}" \
  -data-dir "$TMP/connector-data" \
  >"$TMP/connector-restart.log" 2>&1 &
CONNECTOR_PID=$!
wait_http "http://127.0.0.1:${CONNECTOR_PORT}/api/health"

curl -fsS -H "Authorization: Bearer ${ADMIN_TOKEN}" \
  "http://127.0.0.1:${MANAGER_PORT}/api/v1/devices" -o "$TMP/devices.json"

python3 - "$TMP/status.json" "$TMP/retry-response.json" "$TMP/replay-error.json" "$TMP/devices.json" \
  "$BIND_START" "$HTTP_START" "$REMOTE_START" <<'PY'
import json,sys
status=json.load(open(sys.argv[1],encoding='utf-8'))
retry=json.load(open(sys.argv[2],encoding='utf-8'))
error=json.load(open(sys.argv[3],encoding='utf-8'))
devices=json.load(open(sys.argv[4],encoding='utf-8'))['devices']
assert retry['device_id'] == status['deviceId']
assert error['error']['code'] == 'enrollment_used'
assert len(devices) == 1
public=devices[0]
assert public['device_id'] == status['deviceId']
relay=public['relay_instance']
assert relay['bind_port'] == int(sys.argv[5])
assert relay['vhost_http_port'] == int(sys.argv[6])
assert relay['remote_port_range'] == {'start':int(sys.argv[7]),'end':int(sys.argv[7])+9}
assert relay['engine_state'] in ('degraded', 'not_started')
raw=json.dumps(public)
for forbidden in ('control_token','data_token','controlToken','dataToken','secret'):
    assert forbidden not in raw, forbidden
PY

# A second real exchange gets a distinct identity and non-overlapping allocation.
curl -fsS -X POST -H "Authorization: Bearer ${ADMIN_TOKEN}" \
  -H 'Content-Type: application/json' -d '{}' \
  "http://127.0.0.1:${MANAGER_PORT}/api/v1/enrollments" -o "$TMP/enrollment-2.json"
chmod 600 "$TMP/enrollment-2.json"
python3 - "$TMP/enrollment-2.json" > "$TMP/exchange-2.json" <<'PY'
import json,sys
enrollment=json.load(open(sys.argv[1],encoding='utf-8'))
print(json.dumps({
    'enrollment_id':enrollment['enrollment_id'],
    'secret':enrollment['secret'],
    'attempt_id':'e2e-second-device',
    'device':{'name':'第二台 Linux','platform':'linux','arch':'arm64'},
},ensure_ascii=False))
PY
chmod 600 "$TMP/exchange-2.json"
curl -fsS -X POST -H 'Content-Type: application/json' \
  --data-binary "@$TMP/exchange-2.json" \
  "http://127.0.0.1:${MANAGER_PORT}/api/v1/enrollments/exchange" -o "$TMP/response-2.json"
chmod 600 "$TMP/response-2.json"

python3 - "$TMP/retry-response.json" "$TMP/response-2.json" "$TMP/manager.log" "$TMP/connector.log" "$TMP/connector-restart.log" \
  "$TMP/enrollment.json" "$TMP/enrollment-2.json" "$ADMIN_TOKEN" <<'PY'
import json,sys
first=json.load(open(sys.argv[1],encoding='utf-8'))
second=json.load(open(sys.argv[2],encoding='utf-8'))
assert first['device_id'] != second['device_id']
assert first['relay_instance']['relay_instance_id'] != second['relay_instance']['relay_instance_id']
for field in ('bind_port','vhost_http_port'):
    assert first['relay_instance'][field] != second['relay_instance'][field]
a=first['relay_instance']['remote_port_range']; b=second['relay_instance']['remote_port_range']
assert a['end'] < b['start'] or b['end'] < a['start']
assert first['control_token'] != first['data_token'] and second['control_token'] != second['data_token']
secrets=[sys.argv[8], first['control_token'], first['data_token'], second['control_token'], second['data_token']]
for path in sys.argv[6:8]:
    secrets.append(json.load(open(path,encoding='utf-8'))['secret'])
logs='\n'.join(open(path,encoding='utf-8').read() for path in sys.argv[3:6])
for secret in secrets:
    assert secret not in logs, 'secret appeared in service logs'
print('PAIRING_E2E_PASS: exchange, idempotency, replay rejection, restart recovery, isolated allocation, 0600 secrets, sanitized logs')
PY
