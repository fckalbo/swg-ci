#!/usr/bin/env bash
set -euo pipefail
# F-133: Authorization via 0600 header file (never on curl argv).
# shellcheck disable=SC1091
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../lib/amastan-bearer-hdr.sh"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"
TOKEN="$(python3 scripts/identity/generate_jwt.py --sub p --tenant_id global --roles auditor,admin --private_key_path config/jwt/private.pem 2>/dev/null | tail -n1)"
echo "==> GET status"
curl -sS -H @"$(amastan_bearer_hdr "${TOKEN}")" http://127.0.0.1:8010/api/v1/security/phish/status | head -c 500; echo
echo "==> openapi paths with phish"
curl -sS http://127.0.0.1:8010/openapi.json | python3 -c 'import sys,json; d=json.load(sys.stdin); print([p for p in d.get("paths",{}) if "phish" in p])'
echo "==> import check"
docker exec swg-project-sidecar-a-1 python3 - <<'PY'
try:
    from app.phish.routes import api_v1_router
    print("api_v1_router ok", api_v1_router.prefix, [r.path for r in api_v1_router.routes])
except Exception as e:
    print("IMPORT FAIL", e)
from app import main
print("main has phish", hasattr(main, "phish_api_v1_router") or "phish" in open("/app/app/main.py").read())
PY
