#!/usr/bin/env bash
# ForceCommand-safe: PR17 safer ChatGPT/Copilot + shadow IT score honesty.
# Honesty: allow_view/block_upload — not full SaaS API CASB. Not a CRM.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"

export SWG_ADMIN_URL="${SWG_ADMIN_URL:-http://127.0.0.1:8010}"
BANNED='Fully secure|Protected estate|full SaaS API CASB coverage shipped|replaces SIEM|CRM on appliance'

echo "==> unit: ai_safe + shadow catalog (inside sidecar-a)"
docker exec swg-project-sidecar-a-1 python3 - <<'PY'
from app import config
from app.m3 import ai_safe
from app.analytics.shadow_catalog import lookup_baseline

prev = bool(config.FF_CASB_AI_SAFE)
config.FF_CASB_AI_SAFE = False
d = ai_safe.decide_ai_safe(host="chatgpt.com", method="GET")
assert d["action"] == "monitor" and d["mode"] == "detect_only", d
assert "not full SaaS API CASB" in (d.get("honesty") or "")

config.FF_CASB_AI_SAFE = True
g = ai_safe.decide_ai_safe(host="chatgpt.com", method="GET")
assert g["action"] == "allow_view", g
p = ai_safe.decide_ai_safe(host="chatgpt.com", path="/backend-api/x", method="POST")
assert p["action"] == "block_upload", p
config.FF_CASB_AI_SAFE = prev

h, tier, score = lookup_baseline("chatgpt.com")
assert h == "chatgpt.com" and score >= 70, (h, tier, score)
print("OK: ai_safe detect/enforce + shadow chatgpt score")
PY

echo "==> show casb ai-safe"
python3 ./scripts/ops/swg-admin.py show casb ai-safe | tee /tmp/pr17-ai-safe.json
grep -Eqi "${BANNED}" /tmp/pr17-ai-safe.json && { echo "FAIL: banned honesty claim"; exit 1; }
grep -qi 'not full SaaS API CASB\|allow_view\|block_upload\|detect' /tmp/pr17-ai-safe.json

echo "==> configure casb ai-safe GET chatgpt.com"
python3 ./scripts/ops/swg-admin.py configure casb ai-safe chatgpt.com --method GET \
  | tee /tmp/pr17-decide-get.json
# When FF off → monitor; when on → allow_view
grep -Eq '"action": "(monitor|allow_view)"' /tmp/pr17-decide-get.json
grep -qi 'not full SaaS API CASB' /tmp/pr17-decide-get.json

echo "==> configure casb ai-safe POST chatgpt.com"
python3 ./scripts/ops/swg-admin.py configure casb ai-safe chatgpt.com \
  --path /backend-api/conversation --method POST | tee /tmp/pr17-decide-post.json
grep -Eq '"action": "(monitor|block_upload)"' /tmp/pr17-decide-post.json

echo "==> SaaS RBI hosts still list chatgpt (reuse Goblin)"
docker exec swg-project-sidecar-a-1 python3 - <<'PY'
from app import config
hosts = getattr(config, "DLP_SAAS_RBI_HOSTS", None) or frozenset()
assert "chatgpt.com" in hosts, sorted(hosts)
print("OK: DLP_SAAS_RBI_HOSTS includes chatgpt.com")
PY

echo "==> shadow catalog score for chatgpt (unit already); honesty on ledger shape"
docker exec swg-project-sidecar-a-1 python3 - <<'PY'
from app.analytics.shadow_catalog import lookup_baseline, SHADOW_SAAS_BASELINE
assert "chatgpt.com" in SHADOW_SAAS_BASELINE
assert "openai.com" in SHADOW_SAAS_BASELINE
assert "copilot.microsoft.com" in SHADOW_SAAS_BASELINE
print("OK: gen-AI hosts in shadow baseline")
PY

echo "==> show honesty includes FF_CASB_AI_SAFE"
python3 ./scripts/ops/swg-admin.py show honesty | tee /tmp/pr17-honesty.json
grep -q 'FF_CASB_AI_SAFE' /tmp/pr17-honesty.json
grep -Eqi 'Fully secure|Protected estate' /tmp/pr17-honesty.json && {
  echo "FAIL: banned honesty claim"; exit 1
}

echo "PASS verify-pr17-ai-safe"
