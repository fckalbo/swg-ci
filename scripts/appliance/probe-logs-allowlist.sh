#!/usr/bin/env bash
# ForceCommand-safe: why Logs UI 400s "Service is not in the allowlist".
set -euo pipefail
# F-133: Authorization via 0600 header file (never on curl argv).
# shellcheck disable=SC1091
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../lib/amastan-bearer-hdr.sh"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"
SIDECAR="${SIDECAR_URL:-http://127.0.0.1:8010}"
JWT_KEY="${JWT_PRIVATE_KEY_PATH:-$ROOT/config/jwt/private.pem}"
JWT="$(python3 "${ROOT}/scripts/identity/generate_jwt.py" \
  --sub "logs-probe" --tenant_id global --roles auditor,admin \
  --audience swg-admin-api --private_key_path "${JWT_KEY}" 2>/dev/null | tail -n1)"
echo "FACT jwt_len=${#JWT}"
echo "==> GET /api/logs/services"
curl -sS --max-time 10 -H @"$(amastan_bearer_hdr "${JWT}")" "${SIDECAR}/api/logs/services" || true
echo
echo "==> GET /api/logs/query?service=sidecar (UI empty-field fallback)"
curl -sS --max-time 10 -o /tmp/logs-q-sidecar.json -w "HTTP:%{http_code}\n" \
  -H @"$(amastan_bearer_hdr "${JWT}")" \
  "${SIDECAR}/api/logs/query?service=sidecar&minutes=15&limit=5" || true
head -c 300 /tmp/logs-q-sidecar.json; echo
echo "==> GET /api/logs/query?service=all (placeholder typed)"
curl -sS --max-time 10 -o /tmp/logs-q-all.json -w "HTTP:%{http_code}\n" \
  -H @"$(amastan_bearer_hdr "${JWT}")" \
  "${SIDECAR}/api/logs/query?service=all&minutes=15&limit=5" || true
head -c 300 /tmp/logs-q-all.json; echo
echo "==> GET /api/logs/query?service=swg-sidecar-a"
curl -sS --max-time 10 -o /tmp/logs-q-a.json -w "HTTP:%{http_code}\n" \
  -H @"$(amastan_bearer_hdr "${JWT}")" \
  "${SIDECAR}/api/logs/query?service=swg-sidecar-a&minutes=15&limit=5" || true
head -c 400 /tmp/logs-q-a.json; echo
echo "==> sidecar LOG_SERVICE_ALLOWLIST env (first 200)"
docker exec swg-project-sidecar-a-1 printenv LOG_SERVICE_ALLOWLIST 2>/dev/null | head -c 200 || echo "<unset>"
echo
echo "==> docker labels ai.swg.logs"
docker ps --format '{{.Names}} {{.Label "ai.swg.logs"}}' | awk 'NF>1' | sort | head -40
echo "==> GET /api/logs/loki/stats"
curl -sS --max-time 10 -H @"$(amastan_bearer_hdr "${JWT}")" "${SIDECAR}/api/logs/loki/stats" || true
echo
echo "PROBE_LOGS_ALLOWLIST_DONE"
