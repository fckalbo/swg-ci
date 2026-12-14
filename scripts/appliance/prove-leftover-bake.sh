#!/usr/bin/env bash
# Wave A proof: exceptions OpenAPI, system-health extras from image, /health up.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"
SIDECAR="${SIDECAR_URL:-http://127.0.0.1:8010}"

echo "==> /health"
ok=0
for i in $(seq 1 40); do
  if curl -sf --max-time 3 "${SIDECAR}/health" >/dev/null; then
    curl -sf --max-time 5 "${SIDECAR}/health"
    echo
    ok=1
    break
  fi
  sleep 2
done
[[ "${ok}" -eq 1 ]] || { echo "FAIL: /health down" >&2; exit 1; }

echo "==> OpenAPI dlp/exceptions"
python3 - <<'PY'
import json, urllib.request
raw = urllib.request.urlopen("http://127.0.0.1:8010/openapi.json", timeout=8).read()
spec = json.loads(raw)
paths = spec.get("paths") or {}
key = "/api/v1/admin/dlp/exceptions"
print("FACT openapi_exceptions", key in paths, "methods", sorted((paths.get(key) or {}).keys()))
if key not in paths:
    raise SystemExit("FAIL: exceptions missing from OpenAPI")
PY

echo "==> system-health extras (image, not docker cp)"
python3 scripts/ops/swg-admin.py show system-health > /tmp/leftover-system-health.json
python3 - <<'PY'
import json
data = json.load(open("/tmp/leftover-system-health.json"))
comps = data.get("components") or []
ids = [c.get("id") for c in comps if isinstance(c, dict)]
print("FACT system_health_ids", ids)
need = {"cert_rotator", "goblin", "host_agent"}
missing = sorted(need - set(ids))
print("FACT models_ready", data.get("models_ready"), data.get("models_detail"))
if missing:
    raise SystemExit("FAIL: missing health extras " + ",".join(missing))
print("PASS bake extras present")
PY

echo "==> sidecar env FAIL_OPEN / timeout / workers"
docker exec swg-project-sidecar-a-1 printenv FAIL_OPEN TRITON_INFER_TIMEOUT_SEC GUNICORN_WORKERS SWG_SKU IDENTITY_SAAS_ALLOW_PATH || true
docker exec swg-project-sidecar-a-1 test -f /config/identity-saas-allow.txt && echo "FACT identity_saas_allow_in_image yes"
docker inspect swg-project-sidecar-a-1 --format 'Name={{.Name}} Status={{.State.Status}} Health={{if .State.Health}}{{.State.Health.Status}}{{else}}NONE{{end}} RestartCount={{.RestartCount}}'
echo "PASS leftover bake"
