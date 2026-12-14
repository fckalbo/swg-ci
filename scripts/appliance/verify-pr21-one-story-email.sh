#!/usr/bin/env bash
# ForceCommand-safe: PR21 One Story email_refs deepen.
# Honesty: help with email links — does NOT replace a mail gateway; not CRM/EDR; no agent.
# Note: docker exec heredoc stdin is empty under ForceCommand — use docker cp + file exec.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"

export SWG_ADMIN_URL="${SWG_ADMIN_URL:-http://127.0.0.1:8010}"
SIDECAR="${PR21_SIDECAR:-swg-project-sidecar-a-1}"
BANNED='replaces mail gateway|mail gateway replacement shipped|CRM on appliance|Fully secure|laptop EDR shipped|on-box mail server'
OUT_DIR="${PR21_OUT_DIR:-${ROOT}/docs/audits/dlp-future-container-2026-10-27}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
ARTIFACT="${OUT_DIR}/measurements-pr21-${STAMP}.md"
mkdir -p "${OUT_DIR}"
TRACE="pr21-email-${STAMP}"

echo "==> unit: email kind + mail_pack (inside ${SIDECAR})"
docker cp "${ROOT}/scripts/appliance/pr21_check_email.py" "${SIDECAR}:/tmp/pr21_check_email.py"
docker exec -w /app -e PYTHONPATH=/app "${SIDECAR}" python3 /tmp/pr21_check_email.py \
  | tee /tmp/pr21-mail-pack.raw
grep -Eqi "${BANNED}" /tmp/pr21-mail-pack.raw && { echo "FAIL: banned honesty"; exit 1; }
python3 - <<'PY'
import json, re
raw=open("/tmp/pr21-mail-pack.raw").read()
m=re.search(r"PR21_MAIL_PACK_JSON=(\{.*\})", raw, re.S)
assert m, raw[:500]
open("/tmp/pr21-mail-pack.json","w").write(m.group(1))
print("OK: parsed mail_pack json")
PY
PACK_STATUS="$(python3 -c 'import json; print(json.load(open("/tmp/pr21-mail-pack.json")).get("status"))')"
echo "FACT mail_pack_status=${PACK_STATUS}"

echo "==> seed email.link → email_refs"
python3 ./scripts/ops/swg-admin.py configure cases seed --confirm \
  --kind email.link \
  --trace-id "${TRACE}" \
  --host phish.example.lab \
  --person "CORP/Administrator" \
  --message-id "<pr21-${STAMP}@lab.local>" \
  --mail-from "attacker@evil.example" \
  --subject "PR21 click this link" \
  --link-url "https://phish.example.lab/lure" \
  --summary "PR21 email link seed" | tee /tmp/pr21-seed.json
grep -Eqi "${BANNED}" /tmp/pr21-seed.json && { echo "FAIL: banned honesty in seed"; exit 1; }

CASE_ID="$(python3 -c 'import json; print(json.load(open("/tmp/pr21-seed.json"))["case"]["case_id"])')"
echo "FACT case_id=${CASE_ID} trace=${TRACE}"

python3 - <<'PY'
import json
d=json.load(open("/tmp/pr21-seed.json"))
case=d.get("case") or {}
refs=case.get("email_refs") or []
assert refs, case
assert any(r.get("message_id") for r in refs), refs
assert any("phish.example.lab" in str(r.get("link_url") or r.get("host") or "") for r in refs), refs
assert (case.get("claims") or {}).get("mail_gateway") is False
print("OK: seed email_refs count=%s" % len(refs))
PY

echo "==> show cases detail (hydrate email panel)"
python3 ./scripts/ops/swg-admin.py show cases detail "${CASE_ID}" | tee /tmp/pr21-detail.json
grep -Eqi "${BANNED}" /tmp/pr21-detail.json && { echo "FAIL: banned honesty in detail"; exit 1; }

python3 - <<'PY'
import json
d=json.load(open("/tmp/pr21-detail.json"))
c=d.get("case") or d
refs=c.get("email_refs") or []
assert refs, c
assert c.get("assembly") == "v1-pr21" or "pr21" in str(c.get("assembly") or ""), c.get("assembly")
assert (c.get("claims") or {}).get("mail_gateway") is False
assert (c.get("claims") or {}).get("crm") is False
pack=c.get("email_pack") or {}
status=c.get("email_status") or pack.get("status")
assert status in ("joined", "not_configured", "empty", "ready"), status
if not pack.get("configured", True):
    blob=json.dumps(c).lower()
    assert "not_configured" in blob or status == "joined", c.get("email_detail")
    print("OK: mail pack not_configured + email_refs joined status=%s" % status)
else:
    print("OK: mail pack configured; email_status=%s" % status)
hon=c.get("email_honesty") or c.get("honesty") or ""
assert "mail" in hon.lower() or "email" in hon.lower(), hon
print("OK: detail email_refs=%s email_status=%s" % (len(refs), c.get("email_status")))
PY

{
  echo "# PR21 One Story email_refs ${STAMP}"
  echo
  echo "- case_id=${CASE_ID} trace=${TRACE}"
  echo "- seed kind=email.link → email_refs populated"
  echo "- mail_pack_status=${PACK_STATUS} (lab defaults usually not_configured)"
  echo "- honesty: does not replace a mail gateway; not CRM/EDR; no agent"
} > "${ARTIFACT}"

echo "PASS verify-pr21-one-story-email artifact=${ARTIFACT}"
