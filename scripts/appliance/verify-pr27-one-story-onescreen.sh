#!/usr/bin/env bash
# ForceCommand-safe: PR27 One Story one-screen.
# Honesty: correlates by trace_id — does NOT replace EDR or SIEM; not CRM; no agent.
# Note: docker exec heredoc stdin is empty under ForceCommand — prefer file + docker cp.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"

export SWG_ADMIN_URL="${SWG_ADMIN_URL:-http://127.0.0.1:8010}"
BANNED='Complete SOC|complete SOC|replaces endpoint EDR|replaces EDR|replaces SIEM|SIEM replacement|CRM on appliance|Fully secure|laptop EDR shipped'
OUT_DIR="${PR27_OUT_DIR:-${ROOT}/docs/audits/dlp-future-container-2026-10-27}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
ARTIFACT="${OUT_DIR}/measurements-pr27-${STAMP}.md"
mkdir -p "${OUT_DIR}"
TRACE="pr27-onescreen-${STAMP}"

echo "==> preamble: Envoy :80 (informational)"
curl -sS -o /dev/null -w "envoy_http=%{http_code}\n" --connect-timeout 2 "http://127.0.0.1:80/" || echo "envoy_http=unreachable"

echo "==> seed person+PC+site+file+email for one-screen"
python3 ./scripts/ops/swg-admin.py configure cases seed --confirm \
  --kind email.link \
  --trace-id "${TRACE}" \
  --host phish.example.lab \
  --person "CORP/Administrator" \
  --device-id "dev-pr27-${STAMP}" \
  --hostname "WIN11-PR27" \
  --site "lab" \
  --sha256 "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" \
  --signature "EICAR-Test-File" \
  --verdict "alert" \
  --message-id "<pr27-${STAMP}@lab.local>" \
  --mail-from "attacker@evil.example" \
  --subject "PR27 one-screen lure" \
  --link-url "https://phish.example.lab/lure" \
  --summary "PR27 one-screen seed" | tee /tmp/pr27-seed.json
grep -Eqi "${BANNED}" /tmp/pr27-seed.json && { echo "FAIL: banned honesty in seed"; exit 1; }

CASE_ID="$(python3 -c 'import json; print(json.load(open("/tmp/pr27-seed.json"))["case"]["case_id"])')"
echo "FACT case_id=${CASE_ID} trace=${TRACE}"

echo "==> CLI show cases detail (one_screen hydrate)"
python3 ./scripts/ops/swg-admin.py show cases detail "${CASE_ID}" | tee /tmp/pr27-detail.json
grep -Eqi "${BANNED}" /tmp/pr27-detail.json && { echo "FAIL: banned honesty in detail"; exit 1; }

python3 - <<'PY'
import json

d = json.load(open("/tmp/pr27-detail.json"))
c = d.get("case") or d
assert c.get("person"), c
assert c.get("device_id") or c.get("hostname"), c
assert c.get("site") or (c.get("hosts") or []), c
files = c.get("files") or []
assert files, "expected file fingerprint on case"
assert c.get("assembly") in ("v1-pr27", "v1-r27a"), c.get("assembly")
claims = c.get("claims") or {}
assert claims.get("crm") is False
assert claims.get("edr") is False
assert claims.get("siem") is False
assert claims.get("complete_soc") is False
oscreen = c.get("one_screen") or {}
assert oscreen.get("sources"), oscreen
ids = {s.get("id") for s in oscreen["sources"]}
for need in ("proxy", "dns", "av", "dlp", "rbi", "email"):
    assert need in ids, ids
# R27-A primary: populated|empty|not_configured; legacy live|seed|joined still accepted
allowed = {"populated", "empty", "not_configured", "live", "seed", "joined"}
for s in oscreen["sources"]:
    assert s.get("status") in allowed, s
email_src = next(s for s in oscreen["sources"] if s["id"] == "email")
assert email_src["status"] in (
    "populated", "joined", "seed", "live", "not_configured", "empty"
), email_src
assert (c.get("email_refs") or []), "email_refs required for one-panel email"
hon = (oscreen.get("honesty") or c.get("honesty") or "").lower()
assert "edr" in hon or "siem" in hon, hon
assert "crm" in hon, hon
# UI source markers (admin-ui rebuild may lag; API contract is the gate)
ui = open("admin-ui/src/features/cases/CaseDetailPage.jsx").read()
assert "one-story-identity" in ui and "one-story-sources" in ui and "one-story-linked" in ui
assert "Does not replace" in ui or "does not replace" in ui.lower() or "Not a complete SOC" in ui
print(
    "OK: assembly=%s sources=%s email_status=%s"
    % (c.get("assembly"), [(s["id"], s["status"]) for s in oscreen["sources"]], c.get("email_status"))
)
PY

echo "==> Admin UI one-screen markers present in tree"
grep -q 'data-testid="one-story-identity"' admin-ui/src/features/cases/CaseDetailPage.jsx
grep -q 'data-testid="one-story-sources"' admin-ui/src/features/cases/CaseDetailPage.jsx
grep -q 'oneScreenBadge' admin-ui/src/i18n/locales/en-US.json

{
  echo "# PR27 One Story one-screen ${STAMP}"
  echo
  echo "- case_id=${CASE_ID} trace=${TRACE}"
  echo "- assembly=v1-pr27; one_screen.sources present (proxy/dns/av/dlp/rbi/email)"
  echo "- claims: crm/edr/siem/complete_soc all false"
  echo "- honesty: correlates by trace_id; does not replace EDR or SIEM; not CRM"
} > "${ARTIFACT}"

echo "PASS verify-pr27-one-story-onescreen artifact=${ARTIFACT}"
