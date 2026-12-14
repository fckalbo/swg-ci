#!/usr/bin/env bash
# ForceCommand-safe: PR20 DLP compliance / to-do queue polish (Licensed).
# Honesty: operator queue over dlp_cases — not CRM / not ticketing; detect-only tap_stream.
# Preamble folds Envoy :80 preflight (lab-ops) — not a separate slice.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"

export SWG_ADMIN_URL="${SWG_ADMIN_URL:-http://127.0.0.1:8010}"
SIDECAR="${SIDECAR_URL:-http://127.0.0.1:8010}"
BANNED='CRM on appliance|ticketing system shipped|Fully secure|auto-resolved without operator|replaces SIEM'
OUT_DIR="${PR20_OUT_DIR:-${ROOT}/docs/audits/dlp-future-container-2026-10-27}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
ARTIFACT="${OUT_DIR}/measurements-pr20-${STAMP}.md"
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

echo "==> compose default: FF_DLP_QUEUE must default false (Community)"
grep -E 'FF_DLP_QUEUE=\$\{FF_DLP_QUEUE:-false\}' docker-compose.lab-appliance.yml >/dev/null \
  || { echo "FAIL: FF_DLP_QUEUE default not false in lab compose"; exit 1; }
echo "PASS: compose default FF_DLP_QUEUE=false"

echo "==> unit: normalize + queue payload (inside sidecar-a)"
docker exec swg-project-sidecar-a-1 python3 - <<'PY'
from app.dlp import cases as c
from app import config

assert c.normalize_case_status("new") == "open"
assert c.normalize_case_status("assigned") == "under_review"
assert c.normalize_case_status("false_positive") == "dismissed"
assert set(c.QUEUE_STATUSES) == {"open", "under_review", "dismissed", "resolved"}

prev = bool(getattr(config, "FF_DLP_QUEUE", False))
config.FF_DLP_QUEUE = False
p = c.queue_status_payload()
assert p["configured"] is False and p["status"] == "disabled", p
assert p["claims"]["crm"] is False and p["claims"]["ticketing"] is False
config.FF_DLP_QUEUE = True
p2 = c.queue_status_payload()
assert p2["status"] == "queue_ready", p2
config.FF_DLP_QUEUE = prev
print("OK: status model + FF payload")
PY

echo "==> show dlp queue status"
python3 ./scripts/ops/swg-admin.py show dlp queue status | tee /tmp/pr20-queue-status.json
grep -Eqi "${BANNED}" /tmp/pr20-queue-status.json && { echo "FAIL: banned honesty"; exit 1; }
python3 - <<'PY'
import json
d=json.load(open("/tmp/pr20-queue-status.json"))
assert "honesty" in d and d.get("claims", {}).get("crm") is False
assert "ff_dlp_queue" in d or "configured" in d
print("OK: CLI queue status configured=%s" % d.get("configured"))
PY

# Enable FF for live queue exercises when still off.
configured="$(python3 -c 'import json; print("true" if json.load(open("/tmp/pr20-queue-status.json")).get("configured") else "false")')"
if [[ "$configured" != "true" ]]; then
  echo "==> FF_DLP_QUEUE off — enabling for lab verify (APPLY_PR20_ENABLE_FF=1)"
  APPLY_PR20_ENABLE_FF=1 PR20_SKIP_ADMIN_UI=1 \
    ./scripts/appliance/apply-pr20-dlp-queue.sh
  python3 ./scripts/ops/swg-admin.py show dlp queue status | tee /tmp/pr20-queue-status.json
  configured="$(python3 -c 'import json; print("true" if json.load(open("/tmp/pr20-queue-status.json")).get("configured") else "false")')"
  [[ "$configured" == "true" ]] || { echo "FAIL: could not enable FF_DLP_QUEUE"; exit 1; }
fi

echo "==> refuse mutate without --confirm"
set +e
python3 ./scripts/ops/swg-admin.py configure dlp queue seed >/tmp/pr20-no-confirm.txt 2>&1
rc=$?
set -e
[[ "$rc" -ne 0 ]] || { echo "FAIL: seed without --confirm should fail"; exit 1; }
echo "PASS: --confirm required (rc=$rc)"

echo "==> seed queue row (tap_stream / alert / source_type=seed)"
python3 ./scripts/ops/swg-admin.py configure dlp queue seed --confirm \
  | tee /tmp/pr20-seed.json
grep -Eqi "${BANNED}" /tmp/pr20-seed.json && { echo "FAIL: banned honesty in seed"; exit 1; }
python3 - <<'PY'
import json
d=json.load(open("/tmp/pr20-seed.json"))
item=d.get("item") or {}
case=d.get("case") or {}
assert item.get("scan_path") == "tap_stream", item
assert item.get("risk_action") == "alert", item
assert item.get("triggered_rule"), item
assert (item.get("source_type") or d.get("source_type")) == "seed", d
assert case.get("case_status") == "open", case
assert (d.get("detect_only") or {}).get("detect_only") is True
eid=item.get("id")
assert eid, item
open("/tmp/pr20-event-id.txt","w").write(eid)
print("OK: seed event_id=%s" % eid)
PY
EVENT_ID="$(cat /tmp/pr20-event-id.txt)"

echo "==> show dlp queue lists seeded row"
python3 ./scripts/ops/swg-admin.py show dlp queue --limit 50 | tee /tmp/pr20-queue.json
python3 - <<PY
import json
d=json.load(open("/tmp/pr20-queue.json"))
assert d.get("configured") is True, d
items=d.get("items") or []
assert any((i.get("event_id")=="${EVENT_ID}" or i.get("triggered_rule")=="pr20.queue.seed") for i in items), items[:3]
row=next(i for i in items if i.get("event_id")=="${EVENT_ID}" or i.get("triggered_rule")=="pr20.queue.seed")
assert row.get("scan_path")=="tap_stream"
assert row.get("risk_action")=="alert"
assert row.get("source_type") in ("live","seed")
print("OK: queue row source_type=%s" % row.get("source_type"))
PY

echo "==> seed fresh open row for transition tests"
python3 ./scripts/ops/swg-admin.py configure dlp queue seed --confirm \
  --notes "PR20 transition seed" | tee /tmp/pr20-seed2.json >/dev/null
EVENT_ID="$(python3 -c 'import json; print(json.load(open("/tmp/pr20-seed2.json"))["item"]["id"])')"
echo "FACT transition_event_id=${EVENT_ID}"

echo "==> refuse silent resolved (no notes on this action)"
set +e
python3 ./scripts/ops/swg-admin.py configure dlp queue set \
  --event-id "${EVENT_ID}" --status resolved --confirm >/tmp/pr20-silent-resolve.txt 2>&1
rc=$?
set -e
[[ "$rc" -ne 0 ]] || { echo "FAIL: resolved without notes should fail"; cat /tmp/pr20-silent-resolve.txt; exit 1; }
grep -qi 'notes' /tmp/pr20-silent-resolve.txt || true
echo "PASS: silent resolve refused (rc=$rc)"

echo "==> status transitions with notes + audit trail"
python3 ./scripts/ops/swg-admin.py configure dlp queue set \
  --event-id "${EVENT_ID}" --status under_review --notes "PR20 review" --confirm \
  | tee /tmp/pr20-under.json
python3 ./scripts/ops/swg-admin.py configure dlp queue set \
  --event-id "${EVENT_ID}" --status resolved --notes "PR20 closed by verify" --confirm \
  | tee /tmp/pr20-resolved.json
python3 - <<'PY'
import json
d=json.load(open("/tmp/pr20-resolved.json"))
case=d.get("case") or {}
assert case.get("case_status")=="resolved", case
hist=case.get("status_history") or []
assert hist, "missing status_history"
assert any(h.get("to")=="resolved" for h in hist), hist
assert case.get("claims",{}).get("auto_resolved") is False
print("OK: resolved with history len=%s" % len(hist))
PY

echo "==> show honesty includes FF_DLP_QUEUE"
python3 ./scripts/ops/swg-admin.py show honesty | tee /tmp/pr20-honesty.json
grep -q 'FF_DLP_QUEUE' /tmp/pr20-honesty.json
grep -Eqi 'Fully secure|CRM on appliance' /tmp/pr20-honesty.json && {
  echo "FAIL: banned honesty claim"; exit 1
}

{
  echo "# PR20 DLP queue measurements ${STAMP}"
  echo
  echo "- compose default FF_DLP_QUEUE=false"
  echo "- seed event_id=${EVENT_ID} scan_path=tap_stream risk_action=alert source_type=seed"
  echo "- transitions open → under_review → resolved (notes required)"
  echo "- silent resolve refused"
  echo "- honesty: not CRM / not ticketing"
} >> "${ARTIFACT}"

echo "PASS verify-pr20-dlp-queue artifact=${ARTIFACT}"
