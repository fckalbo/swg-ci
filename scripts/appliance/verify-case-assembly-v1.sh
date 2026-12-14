#!/usr/bin/env bash
# ForceCommand-safe: PR11 Case Assembly v1 smoke (One Story timeline).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"

# P0.1b: data-plane :80 must answer before buyer/case smokes
"${ROOT}/scripts/appliance/preflight-envoy-listeners.sh"

READY="$(curl -sS -o /dev/null -w '%{http_code}' http://127.0.0.1:8010/ready || true)"
echo "==> /ready => ${READY}"
[[ "${READY}" == "200" ]] || { echo "FAIL: /ready"; exit 1; }

export SWG_ADMIN_URL="${SWG_ADMIN_URL:-http://127.0.0.1:8010}"
TRACE="pr11-$(date -u +%Y%m%d%H%M%S)"

echo "==> seed DNS + AV + pilot under one trace_id=${TRACE}"
python3 ./scripts/ops/swg-admin.py configure cases seed --confirm \
  --trace-id "${TRACE}" \
  --kind dns.block \
  --host evil-pr11.invalid \
  --person alice \
  --device-id WIN11-01 \
  --hostname WIN11-WORKSTATION \
  --site lab-single \
  --summary 'pr11 dns' | tee /tmp/pr11-dns.json

python3 ./scripts/ops/swg-admin.py configure cases seed --confirm \
  --trace-id "${TRACE}" \
  --kind scan.infected \
  --host evil-pr11.invalid \
  --person alice \
  --device-id WIN11-01 \
  --sha256 e3b0c44298fc1c149afbf4c8996fb924027066cc \
  --signature Eicar-Test-Signature \
  --verdict infected \
  --summary 'pr11 eicar' | tee /tmp/pr11-av.json

python3 ./scripts/ops/swg-admin.py configure cases seed --confirm \
  --trace-id "${TRACE}" \
  --kind pilot.heartbeat \
  --person alice \
  --device-id WIN11-01 \
  --hostname WIN11-WORKSTATION \
  --site lab-single \
  --summary 'pr11 pilot' | tee /tmp/pr11-pilot.json

CASE_ID="$(python3 - <<'PY'
import json
print(json.load(open("/tmp/pr11-pilot.json"))["case"]["case_id"])
PY
)"
echo "==> case_id=${CASE_ID}"

python3 ./scripts/ops/swg-admin.py show cases detail "${CASE_ID}" | tee /tmp/pr11-detail.json
grep -q 'alice' /tmp/pr11-detail.json
grep -q 'WIN11-01' /tmp/pr11-detail.json
grep -q 'evil-pr11.invalid\|e3b0c442\|Eicar\|lab-single\|timeline_by_source' /tmp/pr11-detail.json
grep -Eqi 'Fully secure|Protected estate' /tmp/pr11-detail.json && {
  echo "FAIL: honesty copy must not claim Fully secure / Protected estate"
  exit 1
}

MGMT_IP="${SWG_MGMT_IP:-192.168.122.78}"
if [[ -f config/dynamic/appliance-lan-ip.env ]]; then
  # shellcheck disable=SC1091
  set -a; source config/dynamic/appliance-lan-ip.env; set +a
  MGMT_IP="${SWG_MGMT_IP:-$MGMT_IP}"
fi
code="$(curl -sS -o /dev/null -w '%{http_code}' --connect-timeout 3 "http://${MGMT_IP}:8080/cases/${CASE_ID}" || true)"
echo "GET /cases/${CASE_ID} => ${code}"
[[ "${code}" == "200" || "${code}" == "304" ]] || { echo "FAIL: SPA case detail"; exit 1; }

echo "verify-case-assembly-v1: OK"
