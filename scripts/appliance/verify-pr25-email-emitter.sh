#!/usr/bin/env bash
# ForceCommand-safe: PR25 external email.link emitter.
# Honesty: external mailer integration; not a mail gateway; no on-box mail server; no Rspamd.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"
export SWG_ADMIN_URL="${SWG_ADMIN_URL:-http://127.0.0.1:8010}"
BANNED='mail gateway replacement shipped|on-box mail server shipped|Fully secure|Rspamd on appliance|CRM on appliance|email coverage complete'
OUT_DIR="${PR25_OUT_DIR:-${ROOT}/docs/audits/dlp-future-container-2026-10-27}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
ARTIFACT="${OUT_DIR}/measurements-pr25-${STAMP}.md"
mkdir -p "${OUT_DIR}"
EMAIL_ID="pr25-${STAMP}"

echo "==> P0 preamble: preflight-envoy-listeners"
[[ -x scripts/appliance/preflight-envoy-listeners.sh ]] && \
  ./scripts/appliance/preflight-envoy-listeners.sh || echo "WARN: preflight non-zero"
echo "NOTE: ForceCommand may block interactive repair-envoy-proxy.sh — use preflight + doctor only."

echo "==> compose default FF_EMAIL_LINK_EMITTER=false"
grep -E 'FF_EMAIL_LINK_EMITTER=\$\{FF_EMAIL_LINK_EMITTER:-false\}' docker-compose.lab-appliance.yml >/dev/null

echo "==> docs honesty present"
grep -Eqi 'not.*mail gateway' docs/ops/email-link-emitter.md
grep -Eqi 'on-box mail' docs/ops/email-link-emitter.md
grep -Eqi 'not.*crm|Not.*CRM' docs/ops/email-link-emitter.md

echo "==> show email integration (expect not_configured without accept/FF)"
python3 ./scripts/ops/swg-admin.py show email integration | tee /tmp/pr25-status.json
grep -Eqi "${BANNED}" /tmp/pr25-status.json && { echo "FAIL banned"; exit 1; }
python3 - <<'PY'
import json
d=json.load(open("/tmp/pr25-status.json"))
assert d.get("claims",{}).get("mail_gateway") is False
assert d.get("claims",{}).get("on_box_mail_server") is False
assert d.get("claims",{}).get("crm") is False
status=d.get("status")
assert status in ("not_configured","active"), status
if not d.get("configured"):
    assert status=="not_configured", d
    print("OK: not_configured without emitter (not empty)")
else:
    print("OK: already configured status=%s" % status)
hon=(d.get("honesty") or "").lower()
assert "mail" in hon or "mailer" in hon, hon
PY

ff_on="$(python3 -c 'import json; print("true" if json.load(open("/tmp/pr25-status.json")).get("ff_email_link_emitter") else "false")')"
if [[ "$ff_on" != "true" ]]; then
  echo "==> enabling FF_EMAIL_LINK_EMITTER for lab verify"
  APPLY_PR25_ENABLE_FF=1 ./scripts/appliance/apply-pr25-email-emitter.sh
  for i in $(seq 1 30); do
    curl -sf -o /dev/null "http://127.0.0.1:8010/ready" && break
    sleep 1
  done
  python3 ./scripts/ops/swg-admin.py show email integration | tee /tmp/pr25-status.json
fi

# Accept source if still not configured (FF on but no accept)
configured="$(python3 -c 'import json; print("true" if json.load(open("/tmp/pr25-status.json")).get("configured") else "false")')"
if [[ "$configured" != "true" ]]; then
  echo "==> configure email integration accept --confirm"
  python3 ./scripts/ops/swg-admin.py configure email integration accept \
    --source-label lab-external-mailer --rotate-token --confirm | tee /tmp/pr25-accept.json
  grep -Eqi "${BANNED}" /tmp/pr25-accept.json && { echo "FAIL banned accept"; exit 1; }
  python3 - <<'PY'
import json
d=json.load(open("/tmp/pr25-accept.json"))
assert d.get("configured") is True
assert d.get("status")=="active"
assert d.get("emitter_token"), d
print("OK: accepted source_label=%s" % d.get("source_label"))
PY
fi

echo "==> POST email.link sample → email_refs"
python3 ./scripts/ops/swg-admin.py configure email link --confirm \
  --email-id "${EMAIL_ID}" \
  --message-id "<${EMAIL_ID}@lab.local>" \
  --mail-from "attacker@evil.example" \
  --subject "PR25 click this link" \
  --link-url "https://phish.example.lab/lure" \
  --host phish.example.lab \
  --person "CORP/Administrator" \
  --summary "PR25 email.link emitter" | tee /tmp/pr25-link.json
grep -Eqi "${BANNED}" /tmp/pr25-link.json && { echo "FAIL banned link"; exit 1; }

CASE_ID="$(python3 -c 'import json; print(json.load(open("/tmp/pr25-link.json"))["case"]["case_id"])')"
echo "FACT case_id=${CASE_ID} email_id=${EMAIL_ID}"

python3 - <<'PY'
import json
d=json.load(open("/tmp/pr25-link.json"))
assert d.get("ok") is True
case=d.get("case") or {}
refs=case.get("email_refs") or []
assert refs, case
assert any(r.get("email_id") or r.get("message_id") for r in refs), refs
assert (d.get("claims") or {}).get("mail_gateway") is False
print("OK: email_refs count=%s" % len(refs))
PY

echo "==> duplicate email_id → 409"
set +e
python3 ./scripts/ops/swg-admin.py configure email link --confirm \
  --email-id "${EMAIL_ID}" \
  --host phish.example.lab \
  --subject "replay" > /tmp/pr25-dup.raw 2>&1
dup_rc=$?
set -e
if [[ "$dup_rc" -eq 0 ]]; then
  # Some helpers print JSON even on HTTP error — check body
  if grep -q 'duplicate_email_id' /tmp/pr25-dup.raw; then
    echo "OK: duplicate rejected (body)"
  else
    echo "FAIL: duplicate should not succeed silently"; cat /tmp/pr25-dup.raw; exit 1
  fi
else
  grep -Eqi 'duplicate_email_id|409|Conflict' /tmp/pr25-dup.raw || {
    echo "FAIL: expected duplicate_email_id"; cat /tmp/pr25-dup.raw; exit 1
  }
  echo "OK: duplicate rejected rc=${dup_rc}"
fi

echo "==> show email integration last_event_at"
python3 ./scripts/ops/swg-admin.py show email integration | tee /tmp/pr25-status2.json
python3 - <<'PY'
import json
d=json.load(open("/tmp/pr25-status2.json"))
assert d.get("configured") is True
assert d.get("last_event_at"), d
assert int(d.get("event_count") or 0) >= 1
print("OK: last_event_at=%s count=%s" % (d.get("last_event_at"), d.get("event_count")))
PY

echo "==> case detail email panel"
python3 ./scripts/ops/swg-admin.py show cases detail "${CASE_ID}" | tee /tmp/pr25-detail.json
grep -Eqi "${BANNED}" /tmp/pr25-detail.json && { echo "FAIL banned detail"; exit 1; }
python3 - <<'PY'
import json
d=json.load(open("/tmp/pr25-detail.json"))
c=d.get("case") or d
refs=c.get("email_refs") or []
assert refs, c
claims=c.get("claims") or {}
assert claims.get("mail_gateway") is False
status=c.get("email_status") or (c.get("email_pack") or {}).get("status")
# Hydrated detail preferred; raw serialize still has email_refs after emitter POST.
if status is None:
    assert refs and "email" in str(c.get("sources") or []), c
    print("OK: detail email_refs=%s (serialize path; hydrate fields optional)" % len(refs))
else:
    assert status in ("joined","ready","not_configured","empty","active"), status
    print("OK: detail email_refs=%s email_status=%s" % (len(refs), c.get("email_status")))
PY

{
  echo "# PR25 Email.link emitter ${STAMP}"
  echo
  echo "- case_id=${CASE_ID} email_id=${EMAIL_ID}"
  echo "- POST /api/v1/integrations/email/link → email_refs"
  echo "- duplicate email_id rejected"
  echo "- honesty: external mailer integration; not a mail gateway; no on-box mail server"
} > "${ARTIFACT}"

echo "PASS verify-pr25-email-emitter artifact=${ARTIFACT}"
