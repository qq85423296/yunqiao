#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
GO_BIN="${GO_BIN:-/tmp/yunqiao-go1.27.4/go/bin/go}"
TMP="$(mktemp -d /tmp/yunqiao-gateway-test.XXXXXX)"
PID=""
cleanup() {
  if [[ -n "$PID" ]]; then kill "$PID" 2>/dev/null || true; wait "$PID" 2>/dev/null || true; fi
  rm -rf -- "$TMP"
}
trap cleanup EXIT INT TERM
cd "$ROOT"
"$GO_BIN" build -o "$TMP/yunqiao-connector" ./cmd/yunqiao-connector
"$TMP/yunqiao-connector" -addr 127.0.0.1:37302 -data-dir "$TMP/data" -gateway-socket "$TMP/app.sock" >"$TMP/connector.log" 2>&1 &
PID=$!
for _ in $(seq 1 50); do
  if curl -fsS --unix-socket "$TMP/app.sock" http://localhost/api/health >"$TMP/health.json" 2>/dev/null; then break; fi
  sleep 0.1
done
python3 - "$TMP/health.json" "$TMP/app.sock" <<'PY'
import json,os,stat,sys
health=json.load(open(sys.argv[1],encoding='utf-8'))
assert health['status'] == 'ok' and health['frpConnected'] is False
assert stat.S_IMODE(os.stat(sys.argv[2]).st_mode) == 0o600
print('FNOS_UNIX_GATEWAY_PASS')
PY
kill "$PID"
wait "$PID" 2>/dev/null || true
PID=""
[[ ! -e "$TMP/app.sock" ]] && echo GATEWAY_SOCKET_CLEANUP_PASS
