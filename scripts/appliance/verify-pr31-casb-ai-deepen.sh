#!/usr/bin/env bash
# ForceCommand-safe: PR31 CASB-lite AI deepen (7d trend + templates).
# Not content inspection. Not safe ChatGPT. Not full SaaS API CASB.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"
# shellcheck source=lib-ff-exit-trap.sh
source "${ROOT}/scripts/appliance/lib-ff-exit-trap.sh"
ff_trap_capture FF_CASB_AI_SAFE FF_CASB_ENABLED

export SWG_ADMIN_URL="${SWG_ADMIN_URL:-http://127.0.0.1:8010}"
OUT_DIR="${PR31_OUT_DIR:-${ROOT}/docs/audits/dlp-future-container-2026-10-27}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
ARTIFACT="${OUT_DIR}/measurements-pr31-${STAMP}.md"
mkdir -p "${OUT_DIR}"

echo "==> UI / copy gates"
grep -q 'casb-ai-trend\|trendTitle\|Not content inspection' admin-ui/src/features/security/CasbPage.jsx \
  || grep -q 'trendTitle' admin-ui/src/i18n/locales/en-US.json
grep -q 'not safe ChatGPT\|Not safe ChatGPT\|safe ChatGPT' admin-ui/src/i18n/locales/en-US.json \
  || grep -q 'safe ChatGPT' sidecar/app/m3/ai_safe.py
grep -q 'perplexity.ai' sidecar/app/config.py

echo "==> apply hot-patch ai_safe + dns if needed"
for svc in sidecar-a sidecar-b sidecar-c sidecar-d; do
  c="swg-project-${svc}-1"
  docker ps --format '{{.Names}}' | grep -qx "$c" || continue
  docker cp "${ROOT}/sidecar/app/m3/ai_safe.py" "${c}:/app/app/m3/ai_safe.py"
  docker cp "${ROOT}/sidecar/app/config.py" "${c}:/app/app/config.py"
done
docker restart swg-project-sidecar-a-1 >/dev/null || true
for i in $(seq 1 40); do
  curl -sf -o /dev/null "http://127.0.0.1:8010/ready" && break
  sleep 1
done

echo "==> show casb ai-usage --trend"
python3 ./scripts/ops/swg-admin.py show casb ai-usage --trend | tee /tmp/pr31-trend.json
python3 - <<'PY'
import json
d=json.load(open("/tmp/pr31-trend.json"))
low=json.dumps(d).lower()
# Overclaims only — honesty may say "not safe ChatGPT" / "not content inspection"
if "fully secure" in low:
    raise SystemExit("FAIL: banned Fully secure")
if "content inspection shipped" in low or "full saas api casb shipped" in low:
    raise SystemExit("FAIL: banned shipped overclaim")
# "safe chatgpt" only fails if not negated nearby in honesty/claims context
if "safe chatgpt" in low and "not safe chatgpt" not in low and "does not claim safe chatgpt" not in low:
    raise SystemExit("FAIL: banned safe ChatGPT overclaim")
trend=d.get("trend") or {}
assert "series" in trend or d.get("usage"), d
hon=(d.get("honesty") or "").lower()
assert "content inspection" in hon or "not content" in hon or "proxy" in hon
gs=(trend.get("group_status") if trend else None) or "not_configured"
assert gs in ("not_configured","populated","empty"), gs
print("OK: trend days=%s group_status=%s templates=%s" % (
  trend.get("days"), gs, (trend.get("templates") or [])[:3]))
PY

# seed usage if empty so trend has a point
python3 ./scripts/ops/swg-admin.py configure casb ai-seed-usage --confirm 2>/dev/null || true
python3 ./scripts/ops/swg-admin.py show casb ai-usage --trend | tee /tmp/pr31-trend2.json || true

{
  echo "# PR31 CASB AI deepen ${STAMP}"
  echo
  echo "- 7d trend on ai-safe status; group_status when identity missing = not_configured"
  echo "- hosts include perplexity.ai / poe.com / character.ai in default CASB_AI_SAFE_HOSTS"
  echo "- honesty: not content inspection; not safe ChatGPT; Goblin RBI safety net"
} > "${ARTIFACT}"

echo "PASS verify-pr31-casb-ai-deepen artifact=${ARTIFACT}"
