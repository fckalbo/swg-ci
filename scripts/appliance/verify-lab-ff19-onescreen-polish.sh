#!/usr/bin/env bash
# ForceCommand-safe: R-LC-A / ff_19 One Story UX polish.
# Ceiling: gateway event correlation by trace_id — not EDR/SIEM/CRM. No new store. No agent.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"
source "${ROOT}/scripts/appliance/lib-ff-exit-trap.sh"
ff_trap_capture FF_EMAIL_LINK_EMITTER

export SWG_ADMIN_URL="${SWG_ADMIN_URL:-http://127.0.0.1:8010}"
OUT_DIR="${LC_OUT_DIR:-${ROOT}/docs/audits/dlp-future-container-2026-10-27}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
ARTIFACT="${OUT_DIR}/measurements-lab-ff19-polish-${STAMP}.md"
mkdir -p "${OUT_DIR}"
TRACE="lc-a-proxy-dns-${STAMP}"

negation_safe_banned() {
  python3 - "$1" <<'PY'
import re, sys
text = open(sys.argv[1]).read()
bans = [
    r"complete\s+soc",
    r"single\s+pane\s+of\s+glass",
    r"replaces\s+(endpoint\s+)?edr",
    r"replaces\s+siem",
    r"replaces\s+crm",
    r"fully\s+secure",
]
neg = re.compile(r"\b(not|does\s+not|is\s+not|do\s+not|never|no)\b", re.I)
for pat in bans:
    for m in re.finditer(pat, text, re.I):
        window = text[max(0, m.start() - 120) : m.end() + 120]
        if neg.search(window):
            continue
        if re.search(r"false|:\s*false|complete_soc.?false", window, re.I):
            continue
        raise SystemExit(f"FAIL banned overclaim near: {m.group(0)!r}")
print("OK: negation-safe banned scan")
PY
}

echo "==> /ready start"
curl -sf -o /dev/null "http://127.0.0.1:8010/ready"

echo "==> apply polish hydrate (skip UI)"
LC_SKIP_ADMIN_UI=1 ./scripts/appliance/apply-lab-completable-band.sh

echo "==> seed proxy + DNS"
python3 ./scripts/ops/swg-admin.py configure cases seed --confirm \
  --kind proxy.block \
  --trace-id "${TRACE}" \
  --host lc-a.example.lab \
  --person "CORP/Administrator" \
  --device-id "dev-lc-a-${STAMP}" \
  --hostname "WIN11-LCA" \
  --site "lab" \
  --summary "R-LC-A proxy seed" | tee /tmp/lc-a-proxy-seed.json
python3 ./scripts/ops/swg-admin.py configure cases seed --confirm \
  --kind dns.query \
  --trace-id "${TRACE}" \
  --host lc-a.example.lab \
  --person "CORP/Administrator" \
  --device-id "dev-lc-a-${STAMP}" \
  --hostname "WIN11-LCA" \
  --site "lab" \
  --summary "R-LC-A dns seed" | tee /tmp/lc-a-dns-seed.json

CASE_ID="$(python3 -c 'import json; print(json.load(open("/tmp/lc-a-proxy-seed.json"))["case"]["case_id"])')"
echo "FACT case_id=${CASE_ID}"

echo "==> CLI show cases detail"
python3 ./scripts/ops/swg-admin.py show cases detail "${CASE_ID}" | tee /tmp/lc-a-detail.json
negation_safe_banned /tmp/lc-a-detail.json

python3 - <<'PY'
import json
d = json.load(open("/tmp/lc-a-detail.json"))
c = d.get("case") or d
assert c.get("assembly") == "v1-lc-a", c.get("assembly")
claims = c.get("claims") or {}
for k in ("crm", "edr", "siem", "complete_soc", "single_pane_of_glass"):
    assert claims.get(k) is False, (k, claims)
oscreen = c.get("one_screen") or {}
hon = (oscreen.get("honesty") or c.get("honesty") or "")
assert "Gateway event correlation by trace_id" in hon, hon
assert "not EDR" in hon and "not SIEM" in hon and "not CRM" in hon, hon
sources = oscreen.get("sources") or []
by = {s["id"]: s for s in sources}
for need in ("proxy", "dns", "av", "dlp", "rbi", "email"):
    assert need in by, by.keys()
    assert by[need]["status"] in ("populated", "empty", "not_configured"), by[need]
    assert by[need].get("href"), by[need]
assert by["proxy"]["status"] == "populated"
assert by["dns"]["status"] == "populated"
ss = c.get("source_status") or oscreen.get("source_status") or {}
assert ss.get("proxy") == "populated" and ss.get("dns") == "populated", ss
print("OK: assembly=v1-lc-a honesty banner + href chips")
PY

echo "==> UI tree markers"
grep -q 'data-testid="one-story-honesty-banner"' admin-ui/src/features/cases/CaseDetailPage.jsx
grep -q 'Gateway event correlation by trace_id' admin-ui/src/i18n/locales/en-US.json
grep -Eq 'Gateway event correlation by trace_id|Does not replace EDR' scripts/ops/swg-admin.py
negation_safe_banned scripts/ops/swg-admin.py
negation_safe_banned admin-ui/src/features/cases/CaseDetailPage.jsx

{
  echo "# lab-completable A ff_19 One Story UX polish ${STAMP}"
  echo
  echo "- assembly=v1-lc-a; honesty: Gateway event correlation by trace_id — not EDR, not SIEM, not CRM."
  echo "- per-source badges + href chips; no new store/joins; agent unchanged"
} > "${ARTIFACT}"

echo "PASS verify-lab-ff19-onescreen-polish artifact=${ARTIFACT}"
