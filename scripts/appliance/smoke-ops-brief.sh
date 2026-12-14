#!/usr/bin/env bash
set -euo pipefail
# F-133: Authorization via 0600 header file (never on curl argv).
# shellcheck disable=SC1091
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../lib/amastan-bearer-hdr.sh"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"
BASE=http://127.0.0.1:8010
TOKEN="$(python3 scripts/identity/generate_jwt.py --sub reports-smoke --tenant_id global --roles admin,auditor,superadmin --private_key_path config/jwt/private.pem --exp_minutes 30 2>/dev/null | tail -n1)"
AUTH_HDR="$(amastan_bearer_hdr "${TOKEN}")"
echo "==> ops_brief html"
curl -fsS -H @"$AUTH_HDR" -H "Content-Type: application/json" \
  -d '{"report_id":"ops_brief","period":"daily","boundary":"rolling","format":"html"}' \
  "$BASE/api/v1/reports/jobs" | python3 -c 'import json,sys; d=json.load(sys.stdin); assert d.get("ok"), d; print("ops_brief", d["job_id"], d.get("content_type"), d.get("size_bytes"))'
echo "ops_brief_ok"
