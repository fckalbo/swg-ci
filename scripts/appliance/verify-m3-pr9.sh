#!/usr/bin/env bash
# ForceCommand-safe: M3 PR9 smoke.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"

READY="$(curl -sS -o /dev/null -w '%{http_code}' http://127.0.0.1:8010/ready || true)"
echo "==> /ready => ${READY}"
[[ "${READY}" == "200" ]] || { echo "FAIL: /ready"; exit 1; }

export SWG_ADMIN_URL="${SWG_ADMIN_URL:-http://127.0.0.1:8010}"

echo "==> show casb/opa/sites"
python3 ./scripts/ops/swg-admin.py show casb status | tee /tmp/m3-casb.json
python3 ./scripts/ops/swg-admin.py show opa status | tee /tmp/m3-opa.json
python3 ./scripts/ops/swg-admin.py show sites | tee /tmp/m3-sites.json
grep -q 'casb-lite\|not_configured\|ff_casb' /tmp/m3-casb.json
grep -q 'opa\|not_configured\|ff_opa' /tmp/m3-opa.json
grep -q 'not_configured\|single_site\|honesty' /tmp/m3-sites.json

if grep -q '"ff_casb_enabled": true' /tmp/m3-casb.json || grep -q '"ff_casb_enabled":true' /tmp/m3-casb.json; then
  echo "==> import lab pack + casb decide"
  python3 ./scripts/ops/swg-admin.py configure packs import-demo --confirm
  python3 ./scripts/ops/swg-admin.py configure casb decide dropbox.com --path /upload/x | tee /tmp/m3-casb-decide.json
  grep -q 'block_upload\|action' /tmp/m3-casb-decide.json
fi

if grep -q '"ff_opa_enabled": true' /tmp/m3-opa.json || grep -q '"ff_opa_enabled":true' /tmp/m3-opa.json; then
  echo "==> opa evaluate"
  python3 ./scripts/ops/swg-admin.py configure opa evaluate --host example.com | tee /tmp/m3-opa-eval.json
  grep -q 'allow\|reason\|fail_open' /tmp/m3-opa-eval.json
fi

python3 ./scripts/ops/swg-admin.py show audit-bundle | tee /tmp/m3-audit.json
if grep -q '"ff_audit_bundle_enabled": true' /tmp/m3-audit.json || grep -q '"ff_audit_bundle_enabled":true' /tmp/m3-audit.json; then
  python3 ./scripts/ops/swg-admin.py configure audit-bundle create --confirm | tee /tmp/m3-audit-create.json
  grep -q 'sha256\|bundle' /tmp/m3-audit-create.json
fi

# /ready independence if opa stopped
if docker ps --format '{{.Names}}' 2>/dev/null | grep -q '\-opa\-'; then
  echo "==> /ready independence (opa stop briefly)"
  docker stop "$(docker ps --format '{{.Names}}' | grep '\-opa\-' | head -1)" >/dev/null || true
  sleep 2
  READY2="$(curl -sS -o /dev/null -w '%{http_code}' http://127.0.0.1:8010/ready || true)"
  echo "/ready with opa stopped => ${READY2}"
  [[ "${READY2}" == "200" ]] || { echo "FAIL: /ready depended on opa"; exit 1; }
  docker start "$(docker ps -a --format '{{.Names}}' | grep '\-opa\-' | head -1)" >/dev/null || true
fi

# compose honesty: opa must not publish ports
if grep -A25 '^  opa:' docker-compose.lab-appliance.yml | grep -v '^#' | grep -q 'ports:'; then
  echo "FAIL: opa must not publish ports"
  exit 1
fi

MGMT_IP="${SWG_MGMT_IP:-192.168.122.78}"
if [[ -f config/dynamic/appliance-lan-ip.env ]]; then
  # shellcheck disable=SC1091
  set -a; source config/dynamic/appliance-lan-ip.env; set +a
  MGMT_IP="${SWG_MGMT_IP:-$MGMT_IP}"
fi
for path in /security/casb /audit/bundle /fleet/sites; do
  code="$(curl -sS -o /dev/null -w '%{http_code}' --connect-timeout 3 "http://${MGMT_IP}:8080${path}" || true)"
  echo "GET ${path} => ${code}"
  [[ "${code}" == "200" || "${code}" == "304" ]] || { echo "FAIL: SPA ${path}"; exit 1; }
done

echo "verify-m3-pr9: OK"
