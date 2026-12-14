#!/usr/bin/env bash
# ForceCommand-safe: BG-3 / ff_21 OPA apply enablement (beyond preview).
# Honesty: readable policy; not OT/NGFW; fail-open; /ready independent; Community FF_OPA=false.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"
source "${ROOT}/scripts/appliance/lib-ff-exit-trap.sh"
ff_trap_capture FF_OPA_ENABLED

export SWG_ADMIN_URL="${SWG_ADMIN_URL:-http://127.0.0.1:8010}"
BANNED='OT firewall shipped|NGFW replacement shipped|fail-closed by default|one-control-plane shipped|multi-site production'

negation_safe_banned() {
  python3 - "$1" <<'PY'
import re, sys
text = open(sys.argv[1]).read()
bans = [
    r"OT\s+firewall(?!\s*;|\s*—|\s+-|\s+not)",
    r"NGFW\s+replacement",
    r"fail-closed\s+by\s+default",
    r"multi-site\s+production",
    r"one-control-plane",
]
neg = re.compile(r"\b(not|does\s+not|is\s+not|do\s+not|never|no|false|later|gated)\b", re.I)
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

echo "==> UI readable-rules apply button present"
grep -q 'data-testid="readable-rules-page"' admin-ui/src/features/policies/ReadableRulesPage.jsx
grep -q 'data-testid="rego-apply-button"' admin-ui/src/features/policies/ReadableRulesPage.jsx
grep -q 'policy/readable-rules' admin-ui/src/App.jsx

echo "==> measurement pre-gates (informational)"
./scripts/appliance/verify-bg-a002-measurement.sh || true
./scripts/appliance/verify-bg-classify-steal-measurement.sh || true

echo "==> hot-patch buyer-gated modules"
./scripts/appliance/apply-buyer-gated-band.sh

echo "==> preview works with Community FF_OPA=false; apply refuses"
python3 ./scripts/ops/swg-admin.py configure policy rego --preview \
  --subject group --subject-value finance --host salesforce.com \
  | tee /tmp/bg-rego-preview.json
python3 - <<'PY'
import json
d=json.load(open("/tmp/bg-rego-preview.json"))
assert d.get("preview") is True
assert d.get("applied") is False
assert "package " in (d.get("rego") or "")
claims=d.get("claims") or {}
assert claims.get("ot_firewall") is False
assert claims.get("ngfw_replacement") is False
assert claims.get("ready_coupled_to_opa") is False
print("OK: preview")
PY
negation_safe_banned /tmp/bg-rego-preview.json

python3 ./scripts/ops/swg-admin.py configure policy rego --apply --confirm \
  --subject group --subject-value finance --host salesforce.com \
  | tee /tmp/bg-rego-apply-off.json || true
python3 - <<'PY'
import json
d=json.load(open("/tmp/bg-rego-apply-off.json"))
assert d.get("applied") is False
err=(d.get("error") or "")
assert err in ("opa_apply_disabled","confirm_required","opa_apply_buyer_gated"), d
print("OK: apply refused while FF off:", err)
PY

echo "==> enable FF_OPA via sidecar-recreate + apply"
export FF_OPA_ENABLED=true
./scripts/appliance/sidecar-recreate.sh
./scripts/appliance/apply-buyer-gated-band.sh

python3 ./scripts/ops/swg-admin.py configure policy rego --apply --confirm \
  --subject group --subject-value finance --host salesforce.com --method GET --action allow \
  | tee /tmp/bg-rego-apply-on.json
python3 - <<'PY'
import json
d=json.load(open("/tmp/bg-rego-apply-on.json"))
assert d.get("applied") is True, d
assert d.get("ok") is True, d
assert "amastan.readable" in (d.get("rego") or "") or d.get("policy_id")=="amastan-readable", d
claims=d.get("claims") or {}
assert claims.get("ot_firewall") is False
assert claims.get("fail_closed_default") is False
hon=(d.get("honesty") or "").lower()
assert "not" in hon and ("ot" in hon or "ngfw" in hon or "firewall" in hon), hon
print("OK: apply with FF+confirm")
PY
negation_safe_banned /tmp/bg-rego-apply-on.json

echo "==> apply without --confirm still refused (CLI gate)"
set +e
python3 ./scripts/ops/swg-admin.py configure policy rego --apply \
  --subject group --subject-value finance --host salesforce.com >/tmp/bg-rego-noconfirm.txt 2>&1
rc=$?
set -e
[[ "$rc" -ne 0 ]] || { echo "FAIL: apply without --confirm should fail"; exit 1; }
grep -qi 'confirm' /tmp/bg-rego-noconfirm.txt

echo "==> fail-open path documented; /ready independent"
curl -sf -o /dev/null "http://127.0.0.1:8010/ready"
READY_BODY="$(curl -sf "http://127.0.0.1:8010/ready")"
echo "${READY_BODY}" | tee /tmp/bg-ready.json
python3 - <<'PY'
import json
d=json.load(open("/tmp/bg-ready.json"))
blob=json.dumps(d).lower()
assert "opa" not in blob, d
assert "rspamd" not in blob
assert "urlvet" not in blob and "url.vet" not in blob
print("OK: /ready independent of OPA/Rspamd/url.vet")
PY

echo "==> restore Community FF_OPA=false"
unset FF_OPA_ENABLED || true
export FF_OPA_ENABLED=false
./scripts/appliance/sidecar-recreate.sh
./scripts/appliance/apply-buyer-gated-band.sh

echo "PASS verify-bg-ff21-opa-apply"
