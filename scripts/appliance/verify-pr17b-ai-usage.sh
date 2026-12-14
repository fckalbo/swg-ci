#!/usr/bin/env bash
# ForceCommand-safe: PR17b CASB-lite AI usage + per-host policy templates (Licensed).
# Honesty: not content inspection; not full SaaS API CASB; not "safe ChatGPT"; RBI = safety net.
# Preamble folds Envoy :80 preflight (lab-ops) — not a separate slice.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"

export SWG_ADMIN_URL="${SWG_ADMIN_URL:-http://127.0.0.1:8010}"
BANNED='Fully secure|safe ChatGPT shipped|full SaaS API CASB coverage|content inspection of prompts|replaces SIEM|CRM on appliance'
OUT_DIR="${PR17B_OUT_DIR:-${ROOT}/docs/audits/dlp-future-container-2026-10-27}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
ARTIFACT="${OUT_DIR}/measurements-pr17b-${STAMP}.md"
mkdir -p "${OUT_DIR}"

echo "==> P0 preamble: preflight-envoy-listeners (folded lab-ops)"
if [[ -x "${ROOT}/scripts/appliance/preflight-envoy-listeners.sh" ]]; then
  "${ROOT}/scripts/appliance/preflight-envoy-listeners.sh" || {
    echo "WARN: preflight-envoy-listeners non-zero (document; continue)" | tee -a "${ARTIFACT}"
  }
else
  echo "WARN: preflight-envoy-listeners.sh missing" | tee -a "${ARTIFACT}"
fi
echo "NOTE: ForceCommand may block interactive repair-envoy-proxy.sh — use preflight + doctor only." | tee -a "${ARTIFACT}"

echo "==> compose default: FF_CASB_AI_SAFE must default false (Community)"
grep -E 'FF_CASB_AI_SAFE=\$\{FF_CASB_AI_SAFE:-false\}' docker-compose.lab-appliance.yml >/dev/null \
  || { echo "FAIL: FF_CASB_AI_SAFE default not false in lab compose"; exit 1; }
echo "PASS: compose default FF_CASB_AI_SAFE=false"

echo "==> unit: templates + honesty (inside sidecar-a)"
docker exec swg-project-sidecar-a-1 python3 - <<'PY'
from app import config
from app.m3 import ai_safe

prev = bool(config.FF_CASB_AI_SAFE)
config.FF_CASB_AI_SAFE = False
p = ai_safe.status_payload()
assert p["configured"] is False and p["status"] == "not_configured", p
assert p["claims"]["content_inspection"] is False
assert p["claims"]["full_saas_api_casb"] is False
assert p["claims"]["safe_chatgpt"] is False
d = ai_safe.decide_ai_safe(host="chatgpt.com", method="GET")
assert d["action"] == "monitor" and d["mode"] == "detect_only", d

config.FF_CASB_AI_SAFE = True
assert ai_safe.decide_ai_safe(host="chatgpt.com", method="GET")["action"] == "allow_view"
assert ai_safe.decide_ai_safe(
    host="chatgpt.com", method="GET",
    policies={"chatgpt.com": {"template": "block_upload"}},
)["action"] == "block_upload"
assert ai_safe.decide_ai_safe(
    host="chatgpt.com", method="GET",
    policies={"chatgpt.com": {"template": "monitor"}},
)["action"] == "monitor"
config.FF_CASB_AI_SAFE = prev
print("OK: not_configured/monitor + templates")
PY

echo "==> show casb ai-safe"
python3 ./scripts/ops/swg-admin.py show casb ai-safe | tee /tmp/pr17b-ai-safe.json
grep -Eqi "${BANNED}" /tmp/pr17b-ai-safe.json && { echo "FAIL: banned honesty"; exit 1; }
python3 - <<'PY'
import json
d=json.load(open("/tmp/pr17b-ai-safe.json"))
assert "honesty" in d
assert d.get("claims", {}).get("content_inspection") is False
assert d.get("claims", {}).get("full_saas_api_casb") is False
st = d.get("status")
assert st in ("ok", "not_configured"), st
if not d.get("ff_casb_ai_safe"):
    assert d.get("configured") is False and st == "not_configured", d
print("OK: CLI ai-safe status=%s configured=%s" % (st, d.get("configured")))
PY

echo "==> refuse ai-policy without --confirm"
set +e
python3 ./scripts/ops/swg-admin.py configure casb ai-policy --host chatgpt.com --template allow_view \
  >/tmp/pr17b-no-confirm.txt 2>&1
rc=$?
set -e
[[ "$rc" -ne 0 ]] || { echo "FAIL: ai-policy should require --confirm"; cat /tmp/pr17b-no-confirm.txt; exit 1; }
grep -qi confirm /tmp/pr17b-no-confirm.txt
echo "PASS: --confirm required"

echo "==> seed usage + set policy (admin mutates)"
python3 ./scripts/ops/swg-admin.py configure casb ai-seed-usage --confirm | tee /tmp/pr17b-seed.json
grep -Eqi "${BANNED}" /tmp/pr17b-seed.json && { echo "FAIL: banned honesty"; exit 1; }
python3 ./scripts/ops/swg-admin.py configure casb ai-policy --host chatgpt.com --template allow_view --confirm \
  | tee /tmp/pr17b-policy.json
python3 - <<'PY'
import json
p=json.load(open("/tmp/pr17b-policy.json"))
assert p.get("host") == "chatgpt.com"
assert p.get("template") == "allow_view"
assert p.get("claims", {}).get("content_inspection") is False
print("OK: policy template set")
PY

echo "==> show casb ai-usage"
python3 ./scripts/ops/swg-admin.py show casb ai-usage --hours 24 | tee /tmp/pr17b-usage.json
grep -Eqi "${BANNED}" /tmp/pr17b-usage.json && { echo "FAIL: banned honesty"; exit 1; }
python3 - <<'PY'
import json
u=json.load(open("/tmp/pr17b-usage.json"))
assert u.get("content_inspection") is False
assert u.get("count", 0) >= 1, u
assert u.get("source_type") in ("seed", "proxy_logs"), u
hosts={h["host"] for h in u.get("hosts") or []}
assert "chatgpt.com" in hosts, hosts
# per-user rows present
chat=next(h for h in u["hosts"] if h["host"]=="chatgpt.com")
assert chat.get("unique_users", 0) >= 1
assert any(x.get("user_id") for x in chat.get("users") or [])
print("OK: usage source=%s hosts=%s" % (u.get("source_type"), sorted(hosts)))
PY

echo "==> block_upload template decide (FF may be off → monitor still ok)"
python3 ./scripts/ops/swg-admin.py configure casb ai-policy --host chatgpt.com --template block_upload --confirm \
  >/tmp/pr17b-pol2.json
python3 ./scripts/ops/swg-admin.py configure casb ai-safe chatgpt.com --method GET | tee /tmp/pr17b-decide.json
python3 - <<'PY'
import json
d=json.load(open("/tmp/pr17b-decide.json"))
# FF off → monitor; FF on + block_upload template → block_upload
assert d.get("action") in ("monitor", "block_upload"), d
assert d.get("claims", {}).get("content_inspection") is False
print("OK: decide action=%s" % d.get("action"))
PY

{
  echo "# PR17b CASB-lite AI deepen — ${STAMP}"
  echo
  echo "- compose default FF_CASB_AI_SAFE=false"
  echo "- usage source_type: \`$(python3 -c 'import json; print(json.load(open("/tmp/pr17b-usage.json")).get("source_type"))')\`"
  echo "- usage hosts: \`$(python3 -c 'import json; print(sorted(h["host"] for h in json.load(open("/tmp/pr17b-usage.json")).get("hosts") or []))')\`"
  echo "- policy template chatgpt.com: block_upload (after verify steps)"
  echo "- honesty: not content inspection; not full SaaS API CASB; not safe ChatGPT; RBI safety net"
} | tee "${ARTIFACT}"

echo "FACT artifact=${ARTIFACT}"
echo "PASS verify-pr17b-ai-usage"
