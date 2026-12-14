#!/usr/bin/env bash
# ForceCommand-safe: PR13 single-case evidence ZIP smoke.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"

READY="$(curl -sS -o /dev/null -w '%{http_code}' http://127.0.0.1:8010/ready || true)"
echo "==> /ready => ${READY}"
[[ "${READY}" == "200" ]] || { echo "FAIL: /ready"; exit 1; }

export SWG_ADMIN_URL="${SWG_ADMIN_URL:-http://127.0.0.1:8010}"

echo "==> seed case for export"
python3 ./scripts/ops/swg-admin.py configure cases seed --confirm \
  --kind scan.infected \
  --person alice \
  --device-id WIN11-01 \
  --sha256 e3b0c44298fc1c149afbf4c8996fb924027066cc \
  --signature Eicar-Test-Signature \
  --verdict infected \
  --summary 'pr13 export seed' | tee /tmp/pr13-seed.json

CASE_ID="$(python3 - <<'PY'
import json
print(json.load(open("/tmp/pr13-seed.json"))["case"]["case_id"])
PY
)"
echo "case_id=${CASE_ID}"

echo "==> export without --confirm must fail"
if python3 ./scripts/ops/swg-admin.py configure cases export "${CASE_ID}" >/tmp/pr13-noconfirm.err 2>&1; then
  echo "FAIL: export without --confirm should fail"
  exit 1
fi
grep -qi 'confirm' /tmp/pr13-noconfirm.err

echo "==> export with --confirm"
python3 ./scripts/ops/swg-admin.py configure cases export "${CASE_ID}" --confirm | tee /tmp/pr13-export.json
grep -q 'sha256' /tmp/pr13-export.json
grep -qi 'honesty' /tmp/pr13-export.json
grep -Eqi 'Fully secure|Protected estate|SIEM replacement' /tmp/pr13-export.json && {
  echo "FAIL: banned Fully secure / Protected estate / SIEM replacement claim"
  exit 1
}

echo "verify-case-export: OK"
