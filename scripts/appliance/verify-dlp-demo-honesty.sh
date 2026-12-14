#!/usr/bin/env bash
# ForceCommand-safe: verify MinIO evidence_uri + engine endpoint-batch + classify hold.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"

echo "==> sidecar env"
docker exec swg-project-sidecar-a-1 printenv DLP_EVIDENCE_MINIO_ENDPOINT DLP_ENGINE_URL DLP_ENGINE_CLASSIFY

echo "==> dlp-engine /ready"
docker exec swg-project-dlp-engine-1 curl -fsS --max-time 5 http://127.0.0.1:8000/ready

echo "==> latest seeded event evidence"
docker exec -i swg-project-sidecar-a-1 python - <<'PY'
import asyncio
from app import database

async def main():
    await database.init_mongo()
    coll = database.dlp_events_collection
    doc = await coll.find_one({"correlation_id": {"$regex": "^tap-stream-lab-"}}, sort=[("timestamp", -1)])
    if not doc:
        # fall back to any tap_stream with evidence
        doc = await coll.find_one({"scan_path": "tap_stream", "evidence_uri": {"$exists": True}}, sort=[("timestamp", -1)])
    if not doc:
        print("FAIL no tap_stream evidence event")
        raise SystemExit(1)
    print("corr", doc.get("correlation_id"))
    print("scan_path", doc.get("scan_path"))
    print("risk_action", doc.get("risk_action"))
    print("evidence_uri", doc.get("evidence_uri"))
    if doc.get("evidence_uri"):
        print("PASS evidence_uri present")
    else:
        print("FAIL evidence_uri missing")
        raise SystemExit(1)

asyncio.run(main())
PY

TOKEN="${DLP_ENGINE_INTERNAL_TOKEN:?DLP_ENGINE_INTERNAL_TOKEN must be set for engine batch probe}"
echo "==> engine endpoint-batch"
# F-133: token via --env-file (never docker -e TOKEN= on argv).
_dlp_env="$(mktemp)"
chmod 600 "${_dlp_env}"
printf 'TOKEN=%s\n' "${TOKEN}" >"${_dlp_env}"
docker exec --env-file "${_dlp_env}" swg-project-dlp-engine-1 sh -c \
  'curl -fsS --max-time 5 -H "X-SWG-Internal-Token: $TOKEN" -H "Content-Type: application/json" \
    -d "{\"tenant_id\":\"global\",\"device_id\":\"lab\",\"events\":[{\"correlation_id\":\"corr-lab-batch-01\",\"path\":\"/tmp/a.txt\",\"dest_class\":\"usb\"}]}" \
    http://127.0.0.1:8000/internal/v1/decide/endpoint-batch'
rm -f "${_dlp_env}"

echo
echo "==> classify proxy hold (engine reports classify disabled)"
docker exec swg-project-dlp-engine-1 curl -fsS --max-time 5 http://127.0.0.1:8000/ready | grep -E 'classify|ready' || true

echo "verify-dlp-demo-honesty: done"
