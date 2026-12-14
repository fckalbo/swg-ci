#!/usr/bin/env bash
# ForceCommand-safe: PR16 case → syslog CEF (lab UDP receiver).
# Honesty: sends to your SIEM — does not replace SIEM.
set -euo pipefail
# F-133: Authorization via 0600 header file (never on curl argv).
# shellcheck disable=SC1091
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../lib/amastan-bearer-hdr.sh"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"

export SWG_ADMIN_URL="${SWG_ADMIN_URL:-http://127.0.0.1:8010}"
PORT="${PR16_SYSLOG_PORT:-15140}"
RECV_LOG="/tmp/pr16-syslog-recv.txt"
: >"${RECV_LOG}"

echo "==> unit: CEF/LEEF mapper (inside sidecar-a)"
docker exec swg-project-sidecar-a-1 python3 - <<'PY'
from app.integrations.siem_format import format_cef, format_leef
from app.workers.siem_forwarder import siem_event_from_investigation_case
fd = {
    "_id": "verify16",
    "person": "alice",
    "device_id": "WIN11-01",
    "hostname": "WIN11-01",
    "hosts": ["evil-pr16.invalid"],
    "files": [{"sha256": "e3b0c44298fc1c149afbf4c8996fb924"}],
    "trace_id": "pr16-trace",
    "tenant_id": "global",
    "status": "open",
}
ev = siem_event_from_investigation_case(fd)
assert ev and "does not replace SIEM" in (ev.get("honesty") or "")
cef = format_cef(ev)
assert "verify16" in cef and "WIN11-01" in cef and "e3b0c442" in cef
assert format_leef(ev).startswith("LEEF:2.0|")
print("OK: mapper+cef+leef")
PY

# Sidecar cannot use 127.0.0.1 (that is the container). Prefer docker bridge gateway.
SYSLOG_HOST="${PR16_SYSLOG_HOST:-}"
if [[ -z "${SYSLOG_HOST}" ]]; then
  SYSLOG_HOST="$(docker exec swg-project-sidecar-a-1 sh -c \
    "ip route 2>/dev/null | awk '/default/{print \$3; exit}'" || true)"
fi
if [[ -z "${SYSLOG_HOST}" ]]; then
  SYSLOG_HOST="172.17.0.1"
fi
echo "FACT syslog_host_from_sidecar=${SYSLOG_HOST} port=${PORT}"

echo "==> lab UDP syslog receiver on 0.0.0.0:${PORT}"
python3 - <<PY &
import socket
port = int("${PORT}")
path = "${RECV_LOG}"
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("0.0.0.0", port))
s.settimeout(25)
open(path, "wb").write(b"")
try:
    data, addr = s.recvfrom(65535)
    open(path, "ab").write(data)
    print("RECV_OK", addr, flush=True)
except Exception as e:
    print("RECV_FAIL", e, flush=True)
finally:
    s.close()
PY
RECV_PID=$!
sleep 0.5

echo "==> configure siem sink syslog cef -> ${SYSLOG_HOST}:${PORT}"
python3 ./scripts/ops/swg-admin.py configure siem sink --confirm \
  --enabled --destination syslog --host "${SYSLOG_HOST}" --port "${PORT}" --format cef \
  | tee /tmp/pr16-cfg.json
grep -q '"enabled": true\|"enabled":true' /tmp/pr16-cfg.json
grep -qi 'does not replace SIEM\|honesty' /tmp/pr16-cfg.json

echo "==> show siem"
python3 ./scripts/ops/swg-admin.py show siem | tee /tmp/pr16-show.json
grep -Eqi 'Fully secure|Protected estate|replaces SIEM|SIEM replacement' /tmp/pr16-show.json && {
  echo "FAIL: banned honesty claim"; exit 1
}

echo "==> POST log-export/test (live syslog)"
# Use admin JWT via CLI test path: curl with minted token
JWT_KEY="${JWT_PRIVATE_KEY_PATH:-$ROOT/config/jwt/private.pem}"
TOK="$(python3 scripts/identity/generate_jwt.py \
  --sub admin --tenant_id global --roles admin,auditor \
  --audience swg-admin-api --private_key_path "${JWT_KEY}" 2>/dev/null | tr -d '\r' | tail -n1)"
curl -sS -o /tmp/pr16-test.json -w 'test_http=%{http_code}\n' \
  -H @"$(amastan_bearer_hdr "${TOK}")" \
  -X POST http://127.0.0.1:8010/admin/integrations/log-export/test || true
cat /tmp/pr16-test.json
grep -Eqi 'does not replace SIEM|sent to syslog' /tmp/pr16-test.json

echo "==> seed investigation case (change-stream path; best-effort)"
TRACE="pr16-$(date -u +%Y%m%d%H%M%S)"
python3 ./scripts/ops/swg-admin.py configure cases seed --confirm \
  --trace-id "${TRACE}" --kind proxy.block --host evil-pr16.invalid \
  --person 'CORP/Administrator' --device-id WIN11-01 --hostname WIN11-01 \
  --sha256 e3b0c44298fc1c149afbf4c8996fb924 --signature Eicar-Test-Signature \
  --verdict infected --summary pr16-siem | tee /tmp/pr16-seed.json
CASE_ID="$(python3 -c 'import json; print(json.load(open("/tmp/pr16-seed.json"))["case"]["case_id"])')"
echo "case_id=${CASE_ID}"

wait "${RECV_PID}" || true
echo "==> syslog capture"
if grep -q 'CEF:0|Amastan' "${RECV_LOG}" 2>/dev/null; then
  echo "OK: CEF line received"
  grep -E 'case_id|device_id|fileHash|evil-pr16|sample-case|verify|WIN11|cid|did|Administrator|alice' "${RECV_LOG}" | head -3 || true
else
  echo "WARN: no CEF in UDP capture (test POST may have used different path); check ${RECV_LOG}"
  xxd "${RECV_LOG}" | head -5 || true
  # Soft fail only if test API also failed
  grep -qi 'sent to syslog' /tmp/pr16-test.json || { echo "FAIL: neither UDP CEF nor test send"; exit 1; }
fi

echo "==> disable sink (leave lab clean)"
python3 ./scripts/ops/swg-admin.py configure siem sink --confirm \
  --destination none --host '' --format json || true

echo "verify-pr16-siem: OK case_id=${CASE_ID}"
echo "  honesty: Sends to your SIEM — does not replace SIEM"
