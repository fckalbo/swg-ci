#!/usr/bin/env bash
# Live smoke for Reports API on appliance loopback :8010
set -euo pipefail
# F-133: Authorization via 0600 header file (never on curl argv).
# shellcheck disable=SC1091
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../lib/amastan-bearer-hdr.sh"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

BASE="${REPORTS_SMOKE_BASE:-http://127.0.0.1:8010}"
JWT_SCRIPT="${ROOT}/scripts/identity/generate_jwt.py"

if [[ ! -f "$JWT_SCRIPT" ]]; then
  echo "missing $JWT_SCRIPT" >&2
  exit 1
fi

JWT_KEY="${ROOT}/config/jwt/private.pem"
TOKEN="$(python3 "$JWT_SCRIPT" --sub reports-smoke --tenant_id global --roles admin,auditor,superadmin \
  --private_key_path "$JWT_KEY" --exp_minutes 30 2>/dev/null | tail -n1)"
[[ -n "$TOKEN" ]] || { echo "failed to mint JWT (need config/jwt/private.pem)" >&2; exit 1; }
AUTH_HDR="$(amastan_bearer_hdr "${TOKEN}")"
echo "==> GET /api/v1/reports/catalog"
curl -fsS -H @"$AUTH_HDR" "$BASE/api/v1/reports/catalog" | python3 -c '
import json,sys
d=json.load(sys.stdin)
assert d.get("ok")
assert len(d.get("items") or [])>=3
smtp=d.get("smtp") or {}
print("smtp_configured=", smtp.get("configured"), "status=", smtp.get("status"))
print("catalog_ok items=", len(d["items"]))
'

echo "==> GET /api/v1/reports/smtp/status"
curl -fsS -H @"$AUTH_HDR" "$BASE/api/v1/reports/smtp/status" | python3 -m json.tool | head -20

echo "==> POST job web_activity_summary daily csv"
JOB_JSON="$(curl -fsS -H @"$AUTH_HDR" -H "Content-Type: application/json" \
  -d '{"report_id":"web_activity_summary","period":"daily","boundary":"rolling","format":"csv"}' \
  "$BASE/api/v1/reports/jobs")"
echo "$JOB_JSON" | python3 -m json.tool | head -30
JOB_ID="$(echo "$JOB_JSON" | python3 -c 'import json,sys; d=json.load(sys.stdin); assert d.get("ok"), d; print(d["job_id"])')"

echo "==> POST job pdf"
curl -fsS -H @"$AUTH_HDR" -H "Content-Type: application/json" \
  -d '{"report_id":"web_activity_summary","period":"daily","boundary":"rolling","format":"pdf"}' \
  "$BASE/api/v1/reports/jobs" | python3 -c 'import json,sys; d=json.load(sys.stdin); assert d.get("ok"), d; print("pdf_job", d["job_id"], d.get("content_type"))'

echo "==> yearly hard-block expect 409"
CODE="$(curl -sS -o /tmp/reports-yearly.json -w '%{http_code}' -H @"$AUTH_HDR" -H "Content-Type: application/json" \
  -d '{"report_id":"web_activity_summary","period":"yearly","boundary":"rolling","format":"csv"}' \
  "$BASE/api/v1/reports/jobs")"
[[ "$CODE" == "409" ]] || { echo "expected 409 got $CODE"; cat /tmp/reports-yearly.json; exit 1; }
echo "yearly_hard_block_ok"

echo "==> download csv job"
curl -fsS -H @"$AUTH_HDR" -o /tmp/reports-smoke.csv "$BASE/api/v1/reports/jobs/${JOB_ID}/download"
head -3 /tmp/reports-smoke.csv
grep -q csv_schema_version /tmp/reports-smoke.csv

echo "==> email job (lab DebuggingServer)"
curl -fsS -H @"$AUTH_HDR" -H "Content-Type: application/json" \
  -d '{"recipients":["lab-ops@amastan.local"]}' \
  "$BASE/api/v1/reports/jobs/${JOB_ID}/email" | python3 -c '
import json,sys
d=json.load(sys.stdin)
assert d.get("ok"), d
print("email_ok", d.get("smtp",{}).get("status"))
'

echo "==> put schedule daily disabled (safe)"
curl -fsS -X PUT -H @"$AUTH_HDR" -H "Content-Type: application/json" \
  -d '{"enabled":false,"cadence":"daily","local_time":"08:00","email_enabled":false,"recipients":[]}' \
  "$BASE/api/v1/reports/schedules/web_activity_summary" | python3 -c 'import json,sys; d=json.load(sys.stdin); assert d.get("ok"), d; print("schedule_ok")'

echo "==> ops_brief html"
OPS="$(curl -fsS -H @"$AUTH_HDR" -H "Content-Type: application/json" \
  -d '{"report_id":"ops_brief","period":"daily","boundary":"rolling","format":"html"}' \
  "$BASE/api/v1/reports/jobs")"
echo "$OPS" | python3 -c 'import json,sys; d=json.load(sys.stdin); assert d.get("ok"), d; print("ops_brief_job", d["job_id"])'
OPS_ID="$(echo "$OPS" | python3 -c 'import json,sys; print(json.load(sys.stdin)["job_id"])')"
curl -fsS -H @"$AUTH_HDR" -o /tmp/ops_brief_smoke.html "$BASE/api/v1/reports/jobs/${OPS_ID}/download"
python3 - <<'PY'
from pathlib import Path
t = Path("/tmp/ops_brief_smoke.html").read_text(encoding="utf-8", errors="replace")
assert "Amastan Ops brief" in t or "Ops brief" in t, t[:200]
assert "Section manifest" in t or "section" in t.lower()
print("ops_brief_html_ok", len(t))
PY

echo "verify-reports-smoke: PASS"
