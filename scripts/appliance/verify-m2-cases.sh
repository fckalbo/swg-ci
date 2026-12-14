#!/usr/bin/env bash
# ForceCommand-safe: M2 One-story cases smoke.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"

READY="$(curl -sS -o /dev/null -w '%{http_code}' http://127.0.0.1:8010/ready || true)"
echo "==> /ready => ${READY}"
[[ "${READY}" == "200" ]] || { echo "FAIL: /ready"; exit 1; }

export SWG_ADMIN_URL="${SWG_ADMIN_URL:-http://127.0.0.1:8010}"

echo "==> seed case"
python3 ./scripts/ops/swg-admin.py configure cases seed --confirm \
  --host m2-demo.invalid --person alice --device-id WIN11-01 --summary 'm2 smoke'

echo "==> show cases"
python3 ./scripts/ops/swg-admin.py show cases --limit 10 | tee /tmp/m2-cases.json
grep -q 'm2-demo.invalid\|alice\|trace_id\|case_id' /tmp/m2-cases.json || {
  echo "FAIL: expected case fields"
  exit 1
}

echo "==> phish/webhooks honesty"
python3 - <<'PY'
import json, urllib.request, os, subprocess
# use CLI token path via curl + minted JWT
import pathlib
root = pathlib.Path('/home/swg/swg-project')
tok = subprocess.check_output([
  'python3', str(root/'scripts/identity/generate_jwt.py'),
  '--sub','admin','--tenant_id','global','--roles','admin,auditor',
  '--audience','swg-admin-api',
  '--private_key_path', str(root/'config/jwt/private.pem'),
], text=True).strip()
for path in ('/api/v1/security/phish/status','/api/v1/security/webhooks/status'):
  req = urllib.request.Request('http://127.0.0.1:8010'+path, headers={'Authorization':'Bearer '+tok})
  with urllib.request.urlopen(req, timeout=10) as r:
    body = json.load(r)
  assert body.get('status') == 'not_configured', body
  print(path, 'OK')
PY

MGMT_IP="${SWG_MGMT_IP:-192.168.122.78}"
if [[ -f config/dynamic/appliance-lan-ip.env ]]; then
  # shellcheck disable=SC1091
  set -a; source config/dynamic/appliance-lan-ip.env; set +a
  MGMT_IP="${SWG_MGMT_IP:-$MGMT_IP}"
fi
UI="$(curl -sS -o /dev/null -w '%{http_code}' --connect-timeout 3 "http://${MGMT_IP}:8080/cases" || true)"
echo "GET /cases => ${UI}"
[[ "${UI}" == "200" || "${UI}" == "304" ]] || { echo "FAIL: cases SPA"; exit 1; }

echo "verify-m2-cases: OK"
