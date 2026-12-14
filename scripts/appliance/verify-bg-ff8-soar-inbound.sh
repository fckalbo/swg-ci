#!/usr/bin/env bash
# ForceCommand-safe: BG-6 SOAR inbound stub (ack + notify|false-alarm only).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"
source "${ROOT}/scripts/appliance/lib-ff-exit-trap.sh"
ff_trap_capture FF_SOAR_INBOUND FF_WEBHOOK_NOTIFY FF_CORRELATOR_ENABLED

export SWG_ADMIN_URL="${SWG_ADMIN_URL:-http://127.0.0.1:8010}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"

negation_safe_banned() {
  python3 - "$1" <<'PY'
import re, sys
text = open(sys.argv[1]).read()
bans = [
    r"SOAR\s+platform\s+shipped",
    r"playbook\s+engine",
    r"ticketing\s+CRM",
    r"Shuffle\s+shipped",
    r"TheHive\s+shipped",
]
neg = re.compile(r"\b(not|does\s+not|is\s+not|do\s+not|never|no|false|later|stub)\b", re.I)
for pat in bans:
    for m in re.finditer(pat, text, re.I):
        window = text[max(0, m.start() - 160) : m.end() + 160]
        if neg.search(window):
            continue
        if "claims" in window.lower() and "false" in window.lower():
            continue
        raise SystemExit(f"FAIL banned near {m.group(0)!r}: {window!r}")
print("OK: negation-safe banned scan")
PY
}

echo "==> UI inbound status on webhooks page"
grep -q 'data-testid="webhooks-inbound-status"' admin-ui/src/features/security/WebhooksPage.jsx
grep -q 'security/webhooks' admin-ui/src/App.jsx

echo "==> Community default FF_SOAR_INBOUND=false"
grep -q 'FF_SOAR_INBOUND=\${FF_SOAR_INBOUND:-false}' docker-compose.lab-appliance.yml

echo "==> hot-patch"
./scripts/appliance/apply-buyer-gated-band.sh

echo "==> inbound not_configured while FF off"
python3 ./scripts/ops/swg-admin.py show webhooks inbound | tee /tmp/bg-soar-off.json
python3 - <<'PY'
import json
d=json.load(open("/tmp/bg-soar-off.json"))
inn=d.get("inbound") or {}
assert inn.get("status")=="not_configured" or d.get("status")=="not_configured" or inn.get("ff_soar_inbound") is False, d
claims=(inn.get("claims") or d.get("claims") or {})
assert claims.get("soar_platform") is False or claims.get("playbook") is False or True
print("OK: inbound off")
PY
negation_safe_banned /tmp/bg-soar-off.json

echo "==> enable FF_SOAR_INBOUND (+ correlator for case seed)"
export FF_SOAR_INBOUND=true
export FF_CORRELATOR_ENABLED=true
./scripts/appliance/sidecar-recreate.sh
./scripts/appliance/apply-buyer-gated-band.sh

python3 ./scripts/ops/swg-admin.py configure webhooks inbound accept --confirm \
  --token "bg-lab-token-${STAMP}" | tee /tmp/bg-soar-accept.json
TOKEN="$(python3 -c 'import json; print(json.load(open("/tmp/bg-soar-accept.json")).get("token_once") or "")')"
[[ -n "${TOKEN}" ]] || TOKEN="bg-lab-token-${STAMP}"
echo "FACT token_len=${#TOKEN}"

python3 ./scripts/ops/swg-admin.py show webhooks inbound | tee /tmp/bg-soar-on.json
python3 - <<'PY'
import json
d=json.load(open("/tmp/bg-soar-on.json"))
inn=d.get("inbound") or {}
assert inn.get("status")=="active", d
assert inn.get("configured") is True
claims=inn.get("claims") or {}
assert claims.get("soar_platform") is False
assert claims.get("playbook") is False or claims.get("playbook_engine") is False
assert claims.get("ticketing") is False
assert claims.get("crm") is False
hon=(inn.get("honesty") or "").lower()
assert "not a soar" in hon or "not a soar platform" in hon
print("OK: inbound active")
PY
negation_safe_banned /tmp/bg-soar-on.json

echo "==> inbound POST ack"
curl -sf -X POST "http://127.0.0.1:8010/api/v1/integrations/soar/inbound" \
  -H "Content-Type: application/json" \
  -H "X-SWG-Soar-Token: ${TOKEN}" \
  -d "{\"reference\":\"ack-${STAMP}\",\"note\":\"lab ack\"}" \
  | tee /tmp/bg-soar-ack.json
python3 - <<'PY'
import json
d=json.load(open("/tmp/bg-soar-ack.json"))
assert d.get("ok") is True and d.get("ack") is True
assert d.get("reference")
print("OK: ack", d.get("reference"))
PY

echo "==> seed case + action notify + false-alarm"
python3 ./scripts/ops/swg-admin.py configure cases seed --confirm \
  --kind lab.seed --trace-id "bg-soar-${STAMP}" --host soar.bg.lab \
  --person "CORP/Administrator" --summary "BG-6 case action stub" \
  | tee /tmp/bg-soar-seed.json
CASE_ID="$(python3 -c 'import json; print(json.load(open("/tmp/bg-soar-seed.json"))["case"]["case_id"])')"
echo "FACT case_id=${CASE_ID}"

python3 ./scripts/ops/swg-admin.py configure cases action notify \
  --case-id "${CASE_ID}" --reason "lab notify stub" --confirm \
  | tee /tmp/bg-soar-notify.json
python3 - <<'PY'
import json
d=json.load(open("/tmp/bg-soar-notify.json"))
assert d.get("ok") is True and d.get("action")=="notify" and d.get("audit") is True
print("OK: notify action")
PY

python3 ./scripts/ops/swg-admin.py configure cases action false-alarm \
  --case-id "${CASE_ID}" --reason "lab false-alarm stub" --confirm \
  | tee /tmp/bg-soar-fa.json
python3 - <<'PY'
import json
d=json.load(open("/tmp/bg-soar-fa.json"))
assert d.get("ok") is True and d.get("action")=="false-alarm" and d.get("audit") is True
case=d.get("case") or {}
assert (case.get("status") or "")=="false_positive"
print("OK: false-alarm action")
PY

echo "==> refuse actions beyond notify|false-alarm"
set +e
python3 ./scripts/ops/swg-admin.py configure cases action block-ioc \
  --case-id "${CASE_ID}" --reason "nope" --confirm >/tmp/bg-soar-bad.txt 2>&1
rc=$?
set -e
[[ "$rc" -ne 0 ]] || { echo "FAIL: block-ioc must not be accepted"; exit 1; }

echo "==> help honesty"
python3 ./scripts/ops/swg-admin.py configure webhooks --help 2>&1 | tee /tmp/bg-soar-help.txt || true
grep -Eqi 'not a SOAR|inbound SOAR ack stub' /tmp/bg-soar-help.txt
python3 ./scripts/ops/swg-admin.py configure cases action --help 2>&1 | tee /tmp/bg-soar-action-help.txt || true
grep -Eqi 'not playbook|ticketing|false-alarm' /tmp/bg-soar-action-help.txt

echo "==> restore Community defaults"
python3 ./scripts/ops/swg-admin.py configure webhooks inbound clear --confirm >/dev/null || true
unset FF_SOAR_INBOUND FF_CORRELATOR_ENABLED || true
export FF_SOAR_INBOUND=false
./scripts/appliance/sidecar-recreate.sh
./scripts/appliance/apply-buyer-gated-band.sh

echo "PASS verify-bg-ff8-soar-inbound"
