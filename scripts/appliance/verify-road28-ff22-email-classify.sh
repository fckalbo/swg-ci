#!/usr/bin/env bash
# ForceCommand-safe: R28-E ff_22 email-link classify webhook (thin contract).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"
source "${ROOT}/scripts/appliance/lib-ff-exit-trap.sh"
ff_trap_capture FF_EMAIL_LINK_EMITTER

export SWG_ADMIN_URL="${SWG_ADMIN_URL:-http://127.0.0.1:8010}"
BANNED='mail gateway shipped|replaces mail server|Rspamd on-box by default|Mailcow'

echo "==> code contract present"
grep -q 'CLASSIFY_HONESTY\|classify_path' sidecar/app/integrations/email_emitter.py
grep -q 'classify_email_link\|/classify' sidecar/app/integrations/email_ingest_routes.py

echo "==> ensure emitter FF + accept"
python3 ./scripts/ops/swg-admin.py show email integration | tee /tmp/r28-email.json || true
STATUS="$(python3 -c 'import json;d=json.load(open("/tmp/r28-email.json"));print(d.get("status") or "not_configured")' 2>/dev/null || echo not_configured)"
if [[ "${STATUS}" != "active" ]]; then
  echo "==> enable FF via PR25 wrapper + HOT_PATCH restore + R28 hot-patch"
  ./scripts/appliance/apply-pr25-email-emitter-ff.sh || true
  # PR25 recreate can drop modules — restore then re-apply R28
  ./scripts/appliance/sidecar-hot-patch-restore.sh || true
  R28_SKIP_ADMIN_UI=1 ./scripts/appliance/apply-road28-band.sh
  for i in $(seq 1 60); do
    curl -sf -o /dev/null "http://127.0.0.1:8010/ready" && break
    sleep 1
  done
  python3 ./scripts/ops/swg-admin.py configure email integration accept --confirm --source-label r28-lab --rotate-token \
    | tee /tmp/r28-email-accept.json
  python3 ./scripts/ops/swg-admin.py show email integration | tee /tmp/r28-email.json
  STATUS="$(python3 -c 'import json;d=json.load(open("/tmp/r28-email.json"));print(d.get("status") or "not_configured")')"
  [[ "${STATUS}" == "active" ]] || { echo "FAIL: email still ${STATUS}"; exit 1; }
fi

TOKEN="$(python3 -c 'import json;d=json.load(open("/tmp/r28-email-accept.json"));print(d.get("emitter_token") or "")' 2>/dev/null || true)"
if [[ -z "${TOKEN}" ]]; then
  python3 ./scripts/ops/swg-admin.py configure email integration accept --confirm --source-label r28-lab --rotate-token \
    | tee /tmp/r28-email-accept.json
  TOKEN="$(python3 -c 'import json;d=json.load(open("/tmp/r28-email-accept.json"));print(d.get("emitter_token") or "")')"
fi
[[ -n "${TOKEN}" ]] || { echo "FAIL: no emitter token"; exit 1; }

echo "==> classify without token → 401"
code=$(curl -sS -o /tmp/r28-cls-401.json -w "%{http_code}" \
  -X POST "http://127.0.0.1:8010/api/v1/integrations/email/classify" \
  -H "Content-Type: application/json" \
  -d '{"url":"https://attacker-r27d.example.lab/phish"}' || true)
[[ "${code}" == "401" ]] || { echo "FAIL expected 401 got ${code}"; cat /tmp/r28-cls-401.json; exit 1; }

echo "==> classify with token"
curl -sS -X POST "http://127.0.0.1:8010/api/v1/integrations/email/classify" \
  -H "Content-Type: application/json" \
  -H "X-SWG-Email-Emitter-Token: ${TOKEN}" \
  -d '{"url":"https://attacker-r27d.example.lab/phish","mail_id":"m-r28-1","user_id":"u1"}' \
  | tee /tmp/r28-cls.json
python3 - <<'PY'
import json
d=json.load(open("/tmp/r28-cls.json"))
assert d.get("ok") is True
assert d.get("verdict") in ("warn","miss","block","allow"), d
assert d.get("trace_id")
claims=d.get("claims") or {}
assert claims.get("mail_gateway") is False
assert claims.get("on_box_mail_server") is False
hon=(d.get("honesty") or "").lower()
assert "do not run mail" in hon or "not a mail gateway" in hon or "external mailer" in hon
print("OK: classify", d.get("verdict"))
PY

python3 ./scripts/ops/swg-admin.py show email integration | tee /tmp/r28-email2.json
python3 - <<'PY'
import json
d=json.load(open("/tmp/r28-email2.json"))
assert int(d.get("classify_requests_received") or 0) >= 1
assert d.get("classify_path") == "/api/v1/integrations/email/classify"
print("OK: counters")
PY

if grep -Eqi "${BANNED}" /tmp/r28-cls.json; then
  if grep -Eqi "not a mail gateway|do not run mail|no on-box mail" /tmp/r28-cls.json; then
    echo "OK: banned only in honesty negation"
  else
    echo "FAIL banned"; exit 1
  fi
fi
echo "PASS verify-road28-ff22-email-classify"
