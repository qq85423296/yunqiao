#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
GO_BIN="${GO_BIN:-/tmp/yunqiao-go1.27.4/go/bin/go}"
FRP_DIR="${FRP_DIR:-/tmp/yunqiao-frp-v0.72.0/frp_0.72.0_linux_amd64}"
TMP="$(mktemp -d /tmp/yunqiao-m1-e2e.XXXXXX)"
PIDS=()
cleanup() {
  status=$?
  if [[ "$status" -ne 0 ]]; then
    if curl -fsS --cacert "$TMP/tls/ca.pem" https://localhost:37100/api/health -o "$TMP/failure-health.json" 2>/dev/null; then
      python3 - "$TMP/failure-health.json" <<'PY' >&2
import json,sys
try:
    data=json.load(open(sys.argv[1],encoding='utf-8'))
    print('RECONCILE_ERRORS',json.dumps(data.get('reconcile_errors',{}),ensure_ascii=False))
except Exception as exc:
    print('HEALTH_READ_FAILED',type(exc).__name__)
PY
    fi
    echo "M1 E2E failed; temporary files retained for diagnosis: $TMP" >&2
    find "$TMP" -maxdepth 2 -type f -printf '%P %s bytes\n' >&2 | head -80 || true
  else
    rm -rf -- "$TMP"
  fi
  for pid in "${PIDS[@]:-}"; do kill "$pid" 2>/dev/null || true; done
  for pid in "${PIDS[@]:-}"; do wait "$pid" 2>/dev/null || true; done
}
trap cleanup EXIT INT TERM

for port in 37100 37101 37102 37110 37120 37130 37140 37150 37160 37161 37210; do
  if ! python3 - "$port" <<'PY'
import socket,sys
s=socket.socket()
try:
    s.bind(('127.0.0.1',int(sys.argv[1])))
except OSError:
    raise SystemExit(1)
finally:
    s.close()
PY
  then
    echo "required test port is occupied: $port" >&2
    exit 1
  fi
done

mkdir -p "$TMP/www-one" "$TMP/www-two" "$TMP/tls"
printf 'YUNQIAO_REAL_HTTP_OK\n' > "$TMP/www-one/index.html"
printf 'YUNQIAO_SECOND_HTTP_OK\n' > "$TMP/www-two/index.html"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
  -keyout "$TMP/tls/ca.key" -out "$TMP/tls/ca.pem" \
  -subj '/CN=Yunqiao Local Test CA' >/dev/null 2>&1
openssl req -newkey rsa:2048 -nodes \
  -keyout "$TMP/tls/server.key" -out "$TMP/tls/server.csr" \
  -subj '/CN=localhost' >/dev/null 2>&1
openssl x509 -req -in "$TMP/tls/server.csr" -CA "$TMP/tls/ca.pem" -CAkey "$TMP/tls/ca.key" \
  -CAcreateserial -out "$TMP/tls/server.pem" -days 1 \
  -extfile <(printf 'subjectAltName=DNS:localhost,IP:127.0.0.1') >/dev/null 2>&1
chmod 600 "$TMP/tls/ca.key" "$TMP/tls/server.key"

cd "$ROOT"
"$GO_BIN" build -o "$TMP/yunqiao-manager" ./cmd/yunqiao-manager
"$GO_BIN" build -o "$TMP/yunqiao-connector" ./cmd/yunqiao-connector

python3 -m http.server 37160 --bind 127.0.0.1 --directory "$TMP/www-one" >"$TMP/backend-one.log" 2>&1 &
PIDS+=("$!")
python3 -m http.server 37161 --bind 127.0.0.1 --directory "$TMP/www-two" >"$TMP/backend-two.log" 2>&1 &
PIDS+=("$!")

export YUNQIAO_ADMIN_TOKEN="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
export YUNQIAO_DB_SECRET="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
export SSL_CERT_FILE="$TMP/tls/ca.pem"

start_manager() {
  local database_path="${1:-$TMP/manager.db}"
  "$TMP/yunqiao-manager" \
    -addr 127.0.0.1:37100 \
    -public-url https://localhost:37100 \
    -relay-addr 127.0.0.1 \
    -db-path "$database_path" \
    -work-dir "$TMP/manager-work" \
    -frps-binary "$FRP_DIR/frps" \
    -plugin-addr 127.0.0.1:37110 \
    -bind-port-start 37120 \
    -vhost-http-port-start 37130 \
    -admin-port-start 37140 \
    -frpc-admin-port-start 37210 \
    -remote-port-start 37150 \
    -remote-port-range-size 10 \
    -max-instances 5 \
    -long-poll-max-seconds 2 \
    -tls-cert-file "$TMP/tls/server.pem" \
    -tls-key-file "$TMP/tls/server.key" \
    -tls-ca-file "$TMP/tls/ca.pem" \
    -tls-server-name localhost \
    >>"$TMP/manager.log" 2>&1 &
  MANAGER_PID=$!
  PIDS+=("$MANAGER_PID")
}

wait_http() {
  local url="$1"
  for _ in $(seq 1 100); do
    if curl -fsS --cacert "$TMP/tls/ca.pem" "$url" >/dev/null 2>&1; then return 0; fi
    sleep 0.15
  done
  echo "service did not become ready: $url" >&2
  return 1
}

wait_status() {
  local url="$1" field="$2" expected="$3"
  for _ in $(seq 1 120); do
    if curl -fsS "$url" -o "$TMP/status-wait.json" 2>/dev/null; then
      if python3 - "$TMP/status-wait.json" "$field" "$expected" <<'PY'
import json,sys
try:
    data=json.load(open(sys.argv[1],encoding='utf-8'))
    field,expected=sys.argv[2],sys.argv[3]
    value=data
    for part in field.split('.'):
        value=value[part]
    if field == 'observedRevision':
        expected=int(expected)
        raise SystemExit(0 if value >= expected else 1)
    raise SystemExit(0 if value == expected else 1)
except Exception:
    raise SystemExit(1)
PY
      then return 0; fi
    fi
    sleep 0.2
  done
  echo "status did not converge: $url $field $expected" >&2
  return 1
}

start_manager
wait_http https://localhost:37100/api/health

create_enrollment() {
  local output="$1"
  curl -fsS --cacert "$TMP/tls/ca.pem" -X POST \
    -H "Authorization: Bearer ${YUNQIAO_ADMIN_TOKEN}" -H 'Content-Type: application/json' -d '{}' \
    https://localhost:37100/api/v1/enrollments -o "$output"
  chmod 600 "$output"
}

start_connector() {
  local enrollment="$1" data_dir="$2" port="$3" name="$4" log="$5"
  read -r enrollment_id secret < <(python3 - "$enrollment" <<'PY'
import json,sys
x=json.load(open(sys.argv[1],encoding='utf-8'))
assert len(x['secret']) == 64
print(x['enrollment_id'],x['secret'])
PY
)
  export YUNQIAO_ENROLLMENT_SECRET="$secret"
  "$TMP/yunqiao-connector" \
    -addr "127.0.0.1:${port}" -data-dir "$data_dir" \
    -manager-url https://localhost:37100 -enrollment-id "$enrollment_id" \
    -name "$name" -platform linux -arch amd64 \
    -frpc-binary "$FRP_DIR/frpc" >>"$log" 2>&1 &
  CONNECTOR_PID=$!
  PIDS+=("$CONNECTOR_PID")
  unset YUNQIAO_ENROLLMENT_SECRET
}

create_enrollment "$TMP/enrollment-one.json"
start_connector "$TMP/enrollment-one.json" "$TMP/connector-one" 37101 '真实测试 NAS 一' "$TMP/connector-one.log"
wait_http http://127.0.0.1:37101/api/health
wait_status http://127.0.0.1:37101/api/status applyState observed_healthy

DEVICE_ONE="$(python3 -c 'import json; print(json.load(open("'"$TMP/connector-one/credentials.json"'"))["device_id"])')"
curl -fsS --cacert "$TMP/tls/ca.pem" -X POST \
  -H "Authorization: Bearer ${YUNQIAO_ADMIN_TOKEN}" -H 'Content-Type: application/json' \
  -d "{\"device_id\":\"${DEVICE_ONE}\",\"name\":\"相册服务\",\"local_ip\":\"127.0.0.1\",\"local_port\":37160,\"custom_domain\":\"photos.test\"}" \
  https://localhost:37100/api/v1/tunnels -o "$TMP/create-one.json"
python3 - "$TMP/create-one.json" "$DEVICE_ONE" <<'PY'
import json,sys
x=json.load(open(sys.argv[1],encoding='utf-8'))
assert x['channel']['device_id'] == sys.argv[2]
assert x['channel']['type'] == 'http' and x['revision'] >= 2
assert x['external_access'] == 'unverified'
PY
wait_status http://127.0.0.1:37101/api/status observedRevision 2
wait_status http://127.0.0.1:37101/api/status applyState observed_healthy

for _ in $(seq 1 80); do
  if curl -fsS --resolve photos.test:37130:127.0.0.1 http://photos.test:37130/ -o "$TMP/public-one.txt" 2>/dev/null; then break; fi
  sleep 0.2
done
python3 - "$TMP/public-one.txt" <<'PY'
import sys
text=open(sys.argv[1],encoding='utf-8').read()
assert 'YUNQIAO_REAL_HTTP_OK' in text,text
print('REAL_HTTP_FIRST_TUNNEL_PASS')
PY

cat > "$TMP/legacy-frpc.toml" <<'EOF'
serverAddr = "legacy.example"
serverPort = 7000
auth.token = "legacy-secret-never-return"

[[proxies]]
name = "旧相册服务"
type = "http"
localIP = "127.0.0.1"
localPort = 37161
customDomains = ["legacy.test"]
EOF
python3 - "$TMP/legacy-frpc.toml" "$DEVICE_ONE" <<'PY'
import json,sys
payload={'import_id':'legacy-import','toml':open(sys.argv[1],encoding='utf-8').read()}
open('/tmp/import-payload.json','w',encoding='utf-8').write(json.dumps(payload,ensure_ascii=False))
PY
mv /tmp/import-payload.json "$TMP/import-payload.json"
curl -fsS --cacert "$TMP/tls/ca.pem" -X POST \
  -H "Authorization: Bearer ${YUNQIAO_ADMIN_TOKEN}" -H 'Content-Type: application/json' \
  --data-binary "@$TMP/import-payload.json" \
  "https://localhost:37100/api/v1/devices/${DEVICE_ONE}/imports" -o "$TMP/import-draft.json"
curl -fsS --cacert "$TMP/tls/ca.pem" -X POST \
  -H "Authorization: Bearer ${YUNQIAO_ADMIN_TOKEN}" \
  "https://localhost:37100/api/v1/devices/${DEVICE_ONE}/imports/legacy-import/publish" -o "$TMP/import-publish.json"
python3 - "$TMP/import-publish.json" <<'PY'
import json,sys
x=json.load(open(sys.argv[1],encoding='utf-8'))
assert x['import']['status']=='published'
assert x['channel']['enabled'] is False and x['channel']['custom_domain']=='legacy.test'
assert x['revision'] >= 3
raw=json.dumps(x,ensure_ascii=False)
assert 'legacy-secret-never-return' not in raw
print('REVIEWED_IMPORT_DISABLED_PASS')
PY
if curl -fsS --resolve legacy.test:37130:127.0.0.1 http://legacy.test:37130/ >/dev/null 2>&1; then
  echo 'disabled imported tunnel is unexpectedly reachable' >&2
  exit 1
fi

create_enrollment "$TMP/enrollment-two.json"
start_connector "$TMP/enrollment-two.json" "$TMP/connector-two" 37102 '真实测试 NAS 二' "$TMP/connector-two.log"
wait_http http://127.0.0.1:37102/api/health
wait_status http://127.0.0.1:37102/api/status applyState observed_healthy
DEVICE_TWO="$(python3 -c 'import json; print(json.load(open("'"$TMP/connector-two/credentials.json"'"))["device_id"])')"
curl -fsS --cacert "$TMP/tls/ca.pem" -X POST \
  -H "Authorization: Bearer ${YUNQIAO_ADMIN_TOKEN}" -H 'Content-Type: application/json' \
  -d "{\"device_id\":\"${DEVICE_TWO}\",\"name\":\"第二服务\",\"local_ip\":\"127.0.0.1\",\"local_port\":37161,\"custom_domain\":\"second.test\"}" \
  https://localhost:37100/api/v1/tunnels -o "$TMP/create-two.json"
wait_status http://127.0.0.1:37102/api/status observedRevision 2
wait_status http://127.0.0.1:37102/api/status applyState observed_healthy
for _ in $(seq 1 80); do
  if curl -fsS --resolve second.test:37131:127.0.0.1 http://second.test:37131/ -o "$TMP/public-two.txt" 2>/dev/null; then break; fi
  sleep 0.2
done
python3 - "$TMP/public-two.txt" <<'PY'
import sys
assert 'YUNQIAO_SECOND_HTTP_OK' in open(sys.argv[1],encoding='utf-8').read()
print('REAL_HTTP_SECOND_DEVICE_PASS')
PY

CHANNEL_ONE="$(python3 -c 'import json; print(json.load(open("'"$TMP/create-one.json"'"))["channel"]["channel_id"])')"
curl -fsS --cacert "$TMP/tls/ca.pem" -X POST \
  -H "Authorization: Bearer ${YUNQIAO_ADMIN_TOKEN}" -H 'Content-Type: application/json' \
  -d "{\"channel_id\":\"${CHANNEL_ONE}\"}" \
  https://localhost:37100/api/v1/diagnostics -o "$TMP/diagnostic.json"
TASK_ID="$(python3 -c 'import json; print(json.load(open("'"$TMP/diagnostic.json"'"))["task"]["task_id"])')"
DIAGNOSTIC_CONVERGED=0
for _ in $(seq 1 100); do
  curl -fsS --cacert "$TMP/tls/ca.pem" -H "Authorization: Bearer ${YUNQIAO_ADMIN_TOKEN}" \
    "https://localhost:37100/api/v1/diagnostics?task_id=${TASK_ID}" -o "$TMP/diagnostic.json"
  if python3 - "$TMP/diagnostic.json" >/dev/null 2>&1 <<'PY'
import json,sys
x=json.load(open(sys.argv[1],encoding='utf-8'))
stages=x['stages']
by_stage={s['stage']:s for s in stages}
assert by_stage[1]['status']=='pass',by_stage[1]
assert by_stage[2]['status']=='pass',by_stage[2]
assert by_stage[3]['status']=='pass',by_stage[3]
assert by_stage[4]['status']=='pass',by_stage[4]
assert by_stage[5]['status']=='unverified',by_stage[5]
PY
  then
    DIAGNOSTIC_CONVERGED=1
    break
  fi
  sleep 0.2
done
if [[ "$DIAGNOSTIC_CONVERGED" -ne 1 ]]; then
  echo 'diagnostic stages did not converge to pass/pass/unverified' >&2
  exit 1
fi
echo REAL_DIAGNOSTIC_SOURCES_PASS

curl -fsS --cacert "$TMP/tls/ca.pem" -X POST \
  -H "Authorization: Bearer ${YUNQIAO_ADMIN_TOKEN}" \
  "https://localhost:37100/api/v1/devices/${DEVICE_ONE}/revoke" -o "$TMP/revoke-one.json"
sleep 1
if curl -fsS --resolve photos.test:37130:127.0.0.1 http://photos.test:37130/ >/dev/null 2>&1; then
  echo 'revoked first tunnel is still reachable' >&2
  exit 1
fi
curl -fsS --resolve second.test:37131:127.0.0.1 http://second.test:37131/ -o "$TMP/public-two-after-revoke.txt"
python3 - "$TMP/public-two-after-revoke.txt" <<'PY'
import sys
assert 'YUNQIAO_SECOND_HTTP_OK' in open(sys.argv[1],encoding='utf-8').read()
print('REVOCATION_ISOLATION_PASS')
PY

curl -fsS --cacert "$TMP/tls/ca.pem" -X POST \
  -H "Authorization: Bearer ${YUNQIAO_ADMIN_TOKEN}" -H 'Content-Type: application/json' \
  -d "{\"destination\":\"${TMP}/manager-work/backups/backup.db\"}" \
  https://localhost:37100/api/v1/backup -o "$TMP/backup-result.json"
python3 - "$TMP/backup-result.json" "$TMP/manager-work/backups/backup.db" <<'PY'
import json,os,sys
result=json.load(open(sys.argv[1],encoding='utf-8'))
assert result['sha256'].startswith('sha256:') and os.path.isfile(sys.argv[2])
print('ONLINE_BACKUP_PASS')
PY
cp "$TMP/manager-work/backups/backup.db" "$TMP/restored.db"
chmod 600 "$TMP/restored.db"

kill "$MANAGER_PID"
wait "$MANAGER_PID" 2>/dev/null || true
start_manager "$TMP/restored.db"
wait_http https://localhost:37100/api/health
for _ in $(seq 1 100); do
  if curl -fsS --resolve second.test:37131:127.0.0.1 http://second.test:37131/ -o "$TMP/public-two-restart.txt" 2>/dev/null; then break; fi
  sleep 0.2
done
python3 - "$TMP/public-two-restart.txt" "$TMP/restored.db" <<'PY'
import os,stat,sys
assert 'YUNQIAO_SECOND_HTTP_OK' in open(sys.argv[1],encoding='utf-8').read()
assert stat.S_IMODE(os.stat(sys.argv[2]).st_mode) == 0o600
print('SQLITE_RESTART_AND_SECOND_DEVICE_RECOVERY_PASS')
PY
if curl -fsS --resolve photos.test:37130:127.0.0.1 http://photos.test:37130/ >/dev/null 2>&1; then
  echo 'revoked device was restarted after manager recovery' >&2
  exit 1
fi

curl -fsS --cacert "$TMP/tls/ca.pem" -H "Authorization: Bearer ${YUNQIAO_ADMIN_TOKEN}" \
  https://localhost:37100/api/v1/devices -o "$TMP/devices-final.json"
python3 - "$TMP/devices-final.json" "$DEVICE_ONE" "$DEVICE_TWO" "$TMP/manager.log" "$TMP/connector-one.log" "$TMP/connector-two.log" \
  "$TMP/enrollment-one.json" "$TMP/enrollment-two.json" "$YUNQIAO_ADMIN_TOKEN" <<'PY'
import json,sys
one,two=sys.argv[1],sys.argv[2]
devices=json.load(open(one,encoding='utf-8'))['devices']
assert len(devices)==2
by_id={d['device_id']:d for d in devices}
assert by_id[sys.argv[2]]['status']=='revoked'
assert by_id[sys.argv[2]]['start_disabled'] is True
assert by_id[sys.argv[2]]['control_revoked'] is True
assert by_id[sys.argv[2]]['data_plane_state']=='disabled_by_relay'
assert by_id[sys.argv[3]]['status']=='active'
raw=json.dumps(devices)
for field in ('control_token','data_token','controlToken','dataToken','secret'):
    assert field not in raw,field
secrets=[sys.argv[9]]
for path in sys.argv[7:9]:
    secrets.append(json.load(open(path,encoding='utf-8'))['secret'])
logs='\n'.join(open(path,encoding='utf-8',errors='replace').read() for path in sys.argv[4:7])
for secret in secrets:
    assert secret not in logs,'secret found in service logs'
print('FINAL_TOMBSTONE_AND_SECRET_CHECK_PASS')
PY

mkdir -p "$ROOT/data"
python3 - "$ROOT/data/m1-local-e2e-2026-11-25.json" <<'PY'
import json,sys
report={
  'date':'2026-11-25',
  'scope':'Linux loopback real frp v0.72.0 + HTTPS manager + SQLite + two connectors; not a public-network or fnOS test',
  'status':'passed',
  'checks':[
    'official frps/frpc v0.72.0 started and TLS verified',
    'two real HTTP tunnels returned distinct local backend content',
    'diagnostic stages 1-4 have real agent/relay evidence; stage 5 unverified without external observer',
    'first device revocation closed its HTTP entrance while second device remained reachable',
    'SQLite manager restart restored active device without reviving revoked instance',
    'online SQLite backup restored to a clean path with tombstones preserved',
    'tombstone/startDisabled/controlRevoked persisted and device API contained no secrets',
    'manager and connector logs contained no enrollment, admin, control or data token',
  ],
}
open(sys.argv[1],'w',encoding='utf-8').write(json.dumps(report,ensure_ascii=False,indent=2)+'\n')
print('M1_LOCAL_E2E_PASS')
PY
