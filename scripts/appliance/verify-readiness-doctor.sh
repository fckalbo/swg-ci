#!/usr/bin/env bash
# ForceCommand-safe: PR12 Readiness Doctor smoke.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"

READY="$(curl -sS -o /dev/null -w '%{http_code}' http://127.0.0.1:8010/ready || true)"
echo "==> /ready => ${READY}"
[[ "${READY}" == "200" ]] || { echo "FAIL: /ready"; exit 1; }

export SWG_ADMIN_URL="${SWG_ADMIN_URL:-http://127.0.0.1:8010}"

echo "==> show honesty (sensors)"
python3 ./scripts/ops/swg-admin.py show honesty | tee /tmp/pr12-honesty.json
grep -q 'doctor_v1\|"sensors"' /tmp/pr12-honesty.json
grep -q '"id": "clamav"\|"id":"clamav"' /tmp/pr12-honesty.json
grep -Eqi 'Fully secure|Protected estate' /tmp/pr12-honesty.json && {
  echo "FAIL: honesty must not claim Fully secure / Protected estate"
  exit 1
}

# OPA stop independence of /ready (if opa container present)
if docker ps --format '{{.Names}}' 2>/dev/null | grep -q '\-opa\-'; then
  echo "==> /ready independence (opa stop briefly)"
  docker stop "$(docker ps --format '{{.Names}}' | grep '\-opa\-' | head -1)" >/dev/null || true
  sleep 2
  READY2="$(curl -sS -o /dev/null -w '%{http_code}' http://127.0.0.1:8010/ready || true)"
  echo "/ready with opa stopped => ${READY2}"
  [[ "${READY2}" == "200" ]] || { echo "FAIL: /ready depended on opa"; exit 1; }
  python3 ./scripts/ops/swg-admin.py show honesty | tee /tmp/pr12-honesty-opa-down.json || true
  docker start "$(docker ps -a --format '{{.Names}}' | grep '\-opa\-' | head -1)" >/dev/null || true
fi

MGMT_IP="${SWG_MGMT_IP:-192.168.122.78}"
if [[ -f config/dynamic/appliance-lan-ip.env ]]; then
  # shellcheck disable=SC1091
  set -a; source config/dynamic/appliance-lan-ip.env; set +a
  MGMT_IP="${SWG_MGMT_IP:-$MGMT_IP}"
fi
code="$(curl -sS -o /dev/null -w '%{http_code}' --connect-timeout 3 "http://${MGMT_IP}:8080/honesty" || true)"
echo "GET /honesty => ${code}"
[[ "${code}" == "200" || "${code}" == "304" ]] || { echo "FAIL: SPA /honesty"; exit 1; }

echo "verify-readiness-doctor: OK"
