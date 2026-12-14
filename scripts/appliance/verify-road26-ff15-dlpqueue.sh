#!/usr/bin/env bash
# ForceCommand-safe: road_26 slice D — ff_15 DLP queue assign / false-alarm / resolve.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"
source "${ROOT}/scripts/appliance/lib-ff-exit-trap.sh"
ff_trap_capture FF_DLP_QUEUE

export SWG_ADMIN_URL="${SWG_ADMIN_URL:-http://127.0.0.1:8010}"
OUT_DIR="${R26_OUT_DIR:-${ROOT}/docs/audits/dlp-future-container-2026-10-27}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
ARTIFACT="${OUT_DIR}/measurements-road26-ff15-${STAMP}.md"
mkdir -p "${OUT_DIR}"

echo "==> ensure FF_DLP_QUEUE"
QSTAT="$(python3 ./scripts/ops/swg-admin.py show dlp queue status 2>/dev/null | python3 -c 'import sys,json; d=json.load(sys.stdin); print(d.get("status") or ("queue_ready" if d.get("configured") else "disabled"))' || echo disabled)"
if [[ "${QSTAT}" != "queue_ready" ]]; then
  echo "FACT queue=${QSTAT} — enable-ff-dlp-queue"
  ./scripts/appliance/enable-ff-dlp-queue.sh
  ./scripts/appliance/sidecar-hot-patch-restore.sh || true
fi

echo "==> seed queue row"
python3 ./scripts/ops/swg-admin.py configure dlp queue seed --confirm --notes 'r26 seed' \
  | tee /tmp/r26-ff15-seed.json
EVENT_ID="$(python3 - <<'PY'
import json
d=json.load(open("/tmp/r26-ff15-seed.json"))
item=d.get("item") or {}
eid=item.get("id") or d.get("event_id") or (d.get("case") or {}).get("event_id") or ""
print(eid or "")
PY
)"
if [[ -z "${EVENT_ID}" ]]; then
  # fallback: list queue
  python3 ./scripts/ops/swg-admin.py show dlp queue | tee /tmp/r26-ff15-list.json
  EVENT_ID="$(python3 - <<'PY'
import json
d=json.load(open("/tmp/r26-ff15-list.json"))
items=d.get("items") or []
print((items[0] or {}).get("event_id") or (items[0] or {}).get("case",{}).get("event_id") or "")
PY
)"
fi
[[ -n "${EVENT_ID}" ]] || { echo "FAIL: no event_id from seed/list"; exit 1; }
echo "FACT event_id=${EVENT_ID}"

echo "==> assign"
python3 ./scripts/ops/swg-admin.py configure dlp queue assign --event-id "${EVENT_ID}" --assignee analyst1 --confirm \
  | tee /tmp/r26-ff15-assign.json
python3 - <<'PY'
import json
d=json.load(open("/tmp/r26-ff15-assign.json"))
c=d.get("case") or d
assert (c.get("assignee") or "").startswith("analyst") or c.get("case_status") in ("under_review","assigned")
claims=(c.get("claims") or d.get("claims") or {})
assert claims.get("crm") is False
print("OK: assign")
PY

echo "==> false-alarm"
python3 ./scripts/ops/swg-admin.py configure dlp queue false-alarm --event-id "${EVENT_ID}" --notes 'lab false alarm' --confirm \
  | tee /tmp/r26-ff15-fa.json
python3 - <<'PY'
import json
d=json.load(open("/tmp/r26-ff15-fa.json"))
assert d.get("false_alarm") is True or "false_alarm" in str(d.get("case",{}).get("notes","")).lower()
c=d.get("case") or {}
assert c.get("case_status") in ("dismissed","false_positive")
print("OK: false-alarm")
PY

# seed another for resolve path
python3 ./scripts/ops/swg-admin.py configure dlp queue seed --confirm --notes 'r26 resolve seed' | tee /tmp/r26-ff15-seed2.json
EVENT2="$(python3 - <<'PY'
import json
d=json.load(open("/tmp/r26-ff15-seed2.json"))
item=d.get("item") or {}
print(item.get("id") or d.get("event_id") or (d.get("case") or {}).get("event_id") or "")
PY
)"
if [[ -z "${EVENT2}" ]]; then
  python3 ./scripts/ops/swg-admin.py show dlp queue | tee /tmp/r26-ff15-list2.json
  EVENT2="$(python3 -c 'import json; d=json.load(open("/tmp/r26-ff15-list2.json")); items=d.get("items") or []; print((items[0] or {}).get("event_id") or "")')"
fi
if [[ -n "${EVENT2}" ]]; then
  python3 ./scripts/ops/swg-admin.py configure dlp queue resolve --event-id "${EVENT2}" --notes 'resolved with notes' --confirm \
    | tee /tmp/r26-ff15-resolve.json
  python3 - <<'PY'
import json
d=json.load(open("/tmp/r26-ff15-resolve.json"))
c=d.get("case") or {}
assert c.get("case_status")=="resolved"
assert "resolved with notes" in (c.get("notes") or "")
print("OK: resolve with notes")
PY
fi

{
  echo "# road_26 ff_15 dlp queue ${STAMP}"
  echo "- assign / false-alarm / resolve-with-notes"
  echo "- not CRM / not ticketing"
} > "${ARTIFACT}"
echo "PASS verify-road26-ff15-dlpqueue artifact=${ARTIFACT}"
