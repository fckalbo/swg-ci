#!/usr/bin/env bash
# ForceCommand-safe: R27-A / ff_19 One Story per-source honesty (populated|empty|not_configured).
# Honesty: correlates by trace_id — does NOT replace EDR/SIEM; not CRM; not complete SOC.
# No agent change. No dlp-worker. No new correlator store.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"
source "${ROOT}/scripts/appliance/lib-ff-exit-trap.sh"
ff_trap_capture FF_EMAIL_LINK_EMITTER

export SWG_ADMIN_URL="${SWG_ADMIN_URL:-http://127.0.0.1:8010}"
# Negation-safe banned phrases — fail if claim appears without honesty negation nearby.
BANNED_RAW='Complete SOC|complete SOC|single pane of glass|replaces endpoint EDR|replaces EDR|replaces SIEM|SIEM replacement|CRM on appliance|Fully secure|laptop EDR shipped'
OUT_DIR="${R27A_OUT_DIR:-${ROOT}/docs/audits/dlp-future-container-2026-10-27}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
ARTIFACT="${OUT_DIR}/measurements-road27-ff19-${STAMP}.md"
mkdir -p "${OUT_DIR}"
TRACE="r27a-proxy-dns-${STAMP}"
TRACE_EMAIL="r27a-email-empty-${STAMP}"

negation_safe_banned() {
  local file="$1"
  python3 - "$file" <<'PY'
import re, sys
text = open(sys.argv[1]).read()
# Fail only when banned phrase appears without a negation within ±120 chars.
bans = [
    r"complete\s+soc",
    r"single\s+pane\s+of\s+glass",
    r"replaces\s+(endpoint\s+)?edr",
    r"replaces\s+siem",
    r"siem\s+replacement",
    r"crm\s+on\s+appliance",
    r"fully\s+secure",
    r"laptop\s+edr\s+shipped",
]
neg = re.compile(r"\b(not|does\s+not|is\s+not|do\s+not|never|no)\b", re.I)
for pat in bans:
    for m in re.finditer(pat, text, re.I):
        window = text[max(0, m.start() - 120) : m.end() + 120]
        if neg.search(window):
            continue
        # claims table / false flags
        if re.search(r"false|:\s*false|complete_soc.?false", window, re.I):
            continue
        raise SystemExit(f"FAIL banned overclaim near: {m.group(0)!r} :: {window!r}")
print("OK: negation-safe banned scan")
PY
}

echo "==> /ready start"
curl -sf -o /dev/null "http://127.0.0.1:8010/ready"

echo "==> Envoy :80 preflight (informational)"
./scripts/appliance/preflight-envoy-listeners.sh || echo "WARN: envoy preflight non-zero (lab NOSRV possible)"

echo "==> ensure R27-A hydrate on sidecars"
R27A_SKIP_ADMIN_UI="${R27A_SKIP_ADMIN_UI:-1}" ./scripts/appliance/apply-road27-ff19-onescreen.sh

echo "==> seed proxy + DNS only (no email/dlp/rbi)"
python3 ./scripts/ops/swg-admin.py configure cases seed --confirm \
  --kind proxy.block \
  --trace-id "${TRACE}" \
  --host r27a.example.lab \
  --person "CORP/Administrator" \
  --device-id "dev-r27a-${STAMP}" \
  --hostname "WIN11-R27A" \
  --site "lab" \
  --summary "R27-A proxy seed" | tee /tmp/r27a-proxy-seed.json
negation_safe_banned /tmp/r27a-proxy-seed.json

python3 ./scripts/ops/swg-admin.py configure cases seed --confirm \
  --kind dns.query \
  --trace-id "${TRACE}" \
  --host r27a.example.lab \
  --person "CORP/Administrator" \
  --device-id "dev-r27a-${STAMP}" \
  --hostname "WIN11-R27A" \
  --site "lab" \
  --summary "R27-A dns seed" | tee /tmp/r27a-dns-seed.json

CASE_ID="$(python3 -c 'import json; print(json.load(open("/tmp/r27a-proxy-seed.json"))["case"]["case_id"])')"
echo "FACT case_id=${CASE_ID} trace=${TRACE}"

echo "==> CLI show cases detail (per-source honesty)"
python3 ./scripts/ops/swg-admin.py show cases detail "${CASE_ID}" | tee /tmp/r27a-detail.json
negation_safe_banned /tmp/r27a-detail.json

python3 - <<'PY'
import json

d = json.load(open("/tmp/r27a-detail.json"))
c = d.get("case") or d
assert c.get("assembly") in ("v1-r27a", "v1-lc-a"), c.get("assembly")
claims = c.get("claims") or {}
for k in ("crm", "edr", "siem", "complete_soc", "single_pane_of_glass"):
    assert claims.get(k) is False, (k, claims)
oscreen = c.get("one_screen") or {}
sources = oscreen.get("sources") or []
assert sources, oscreen
by = {s["id"]: s for s in sources}
for need in ("proxy", "dns", "av", "dlp", "rbi", "email"):
    assert need in by, by.keys()
allowed = {"populated", "empty", "not_configured"}
for s in sources:
    assert s.get("status") in allowed, s
# Proxy + DNS must be populated on this seed
assert by["proxy"]["status"] == "populated", by["proxy"]
assert by["dns"]["status"] == "populated", by["dns"]
# Soft-join / unused sources must NOT claim populated
for sid in ("av", "dlp", "rbi", "email"):
    assert by[sid]["status"] != "populated", by[sid]
# Email: not_configured when emitter off; empty(+counters) when emitter accepted
email = by["email"]
if email.get("pack_configured"):
    assert email["status"] == "empty", email
    detail = (email.get("detail") or "").lower()
    assert "received=" in detail, detail
    assert "no email" not in detail, detail
    open("/tmp/r27a-email-already-empty", "w").write("1")
else:
    assert email["status"] == "not_configured", email
    open("/tmp/r27a-email-already-empty", "w").write("0")
# DLP/RBI: empty when pack on, not_configured when pack off — never populated here
assert by["dlp"]["status"] in ("empty", "not_configured"), by["dlp"]
assert by["rbi"]["status"] in ("empty", "not_configured"), by["rbi"]
# source_status map on case + one_screen
ss = c.get("source_status") or oscreen.get("source_status") or {}
assert ss.get("proxy") == "populated" and ss.get("dns") == "populated", ss
assert ss.get("email") == email["status"], ss
# Cross-source link chips (proxy↔dns host overlap)
links = oscreen.get("links") or []
assert any(l.get("id") == "proxy-dns" for l in links), links
hon = (oscreen.get("honesty") or c.get("honesty") or "").lower()
assert "not" in hon and ("edr" in hon or "siem" in hon), hon
assert "crm" in hon, hon
# UI markers (tree; rebuild may lag)
ui = open("admin-ui/src/features/cases/CaseDetailPage.jsx").read()
assert "one-story-identity" in ui and "one-story-sources" in ui
assert "populated" in ui and "not_configured" in ui
assert "Does not replace" in ui or "does not replace" in ui.lower()
print(
    "OK: assembly=%s sources=%s links=%s"
    % (c.get("assembly"), [(s["id"], s["status"]) for s in sources], [l.get("id") for l in links])
)
PY

echo "==> email emitter accepted + no correlated events → empty with received/correlated"
if [[ "$(cat /tmp/r27a-email-already-empty 2>/dev/null || echo 0)" == "1" ]]; then
  echo "FACT: emitter already accepted on proxy+dns case — reusing that empty+counters proof"
  cp /tmp/r27a-detail.json /tmp/r27a-email-empty-detail.json
else
  # Enable FF via sidecar-recreate (full HOT_PATCH restore) — not apply-pr25 alone.
  python3 ./scripts/ops/swg-admin.py show email integration | tee /tmp/r27a-email-status.json
  ff_on="$(python3 -c 'import json; print("true" if json.load(open("/tmp/r27a-email-status.json")).get("ff_email_link_emitter") else "false")')"
  if [[ "$ff_on" != "true" ]]; then
    echo "==> enabling FF_EMAIL_LINK_EMITTER via sidecar-recreate (HOT_PATCH restore)"
    export FF_EMAIL_LINK_EMITTER=true
    ./scripts/appliance/sidecar-recreate.sh
    R27A_SKIP_ADMIN_UI=1 ./scripts/appliance/apply-road27-ff19-onescreen.sh
    python3 ./scripts/ops/swg-admin.py show email integration | tee /tmp/r27a-email-status.json
  fi
  configured="$(python3 -c 'import json; print("true" if json.load(open("/tmp/r27a-email-status.json")).get("configured") else "false")')"
  if [[ "$configured" != "true" ]]; then
    python3 ./scripts/ops/swg-admin.py configure email integration accept \
      --source-label lab-r27a-mailer --rotate-token --confirm | tee /tmp/r27a-email-accept.json
  fi
  python3 ./scripts/ops/swg-admin.py configure cases seed --confirm \
    --kind proxy.block \
    --trace-id "${TRACE_EMAIL}" \
    --host r27a-empty-email.example.lab \
    --person "CORP/Administrator" \
    --summary "R27-A email empty counters" | tee /tmp/r27a-email-empty-seed.json
  CASE_EMAIL="$(python3 -c 'import json; print(json.load(open("/tmp/r27a-email-empty-seed.json"))["case"]["case_id"])')"
  python3 ./scripts/ops/swg-admin.py show cases detail "${CASE_EMAIL}" | tee /tmp/r27a-email-empty-detail.json
fi
negation_safe_banned /tmp/r27a-email-empty-detail.json

python3 - <<'PY'
import json
d = json.load(open("/tmp/r27a-email-empty-detail.json"))
c = d.get("case") or d
oscreen = c.get("one_screen") or {}
email = next(s for s in oscreen["sources"] if s["id"] == "email")
assert email["status"] == "empty", email
# Honest counters — never "no email" when emitter accepted
recv = int(email.get("received") or 0)
corr = int(email.get("correlated") or 0)
assert recv >= corr >= 0, (recv, corr)
detail = (email.get("detail") or c.get("email_detail") or "").lower()
assert "received=" in detail or "received" in detail, detail
assert "no email" not in detail, detail
assert "mail gateway" in detail or "not a mail" in (c.get("email_honesty") or "").lower()
print("OK: email empty received=%s correlated=%s detail=%r" % (recv, corr, email.get("detail")))
PY

echo "==> CLI help honesty (show cases)"
python3 ./scripts/ops/swg-admin.py show cases --help 2>&1 | tee /tmp/r27a-cases-help.txt || true
# argparse help may not include epilog; check source string via grep on tree
grep -Eq 'populated\|empty\|not_configured|Does not replace EDR' scripts/ops/swg-admin.py
negation_safe_banned scripts/ops/swg-admin.py

echo "==> UI tree markers"
grep -q 'data-testid="one-story-sources"' admin-ui/src/features/cases/CaseDetailPage.jsx
grep -q 'one-story-links' admin-ui/src/features/cases/CaseDetailPage.jsx
grep -q 'populated, empty, or not_configured' admin-ui/src/i18n/locales/en-US.json

echo "==> HOT_PATCH restore keeps /ready"
./scripts/appliance/sidecar-hot-patch-restore.sh
# hydrate must remain after restore (listed in HOT_PATCH)
R27A_SKIP_ADMIN_UI=1 ./scripts/appliance/apply-road27-ff19-onescreen.sh
curl -sf -o /dev/null "http://127.0.0.1:8010/ready"

{
  echo "# road_27 ff_19 One Story per-source ${STAMP}"
  echo
  echo "- assembly=v1-r27a; source_status populated|empty|not_configured"
  echo "- proxy+dns seed → populated; email → not_configured when pack off"
  echo "- email emitter accepted → empty with received/correlated (not 'no email')"
  echo "- cross-source link chips (proxy↔dns); no new store/joins"
  echo "- claims: crm/edr/siem/complete_soc/single_pane_of_glass all false"
  echo "- PARTIAL note: full SOC finish still honesty-gated; agent unchanged (rbi_launch already shipped)"
} > "${ARTIFACT}"

echo "PASS verify-road27-ff19-onescreen artifact=${ARTIFACT}"
