#!/usr/bin/env bash
# ForceCommand-safe: Wave 1b lab smoke (no secrets printed).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"

echo "==> containers"
docker ps --format '{{.Names}} {{.Status}}' | grep -E 'dlp-worker|sidecar-a|admin-ui' || true

echo "==> dlp-worker env (keys only)"
docker exec swg-project-dlp-worker-1 /bin/sh -c \
  'env | grep -E "^DLP_|^REDIS|^MONGO" | sed -E "s/(PASSWORD|SECRET|TOKEN|HASH|URI)=.*/\1=***/"'

echo "==> sidecar-a DLP keys"
docker exec swg-project-sidecar-a-1 /bin/sh -c 'env | grep -E "^DLP_" | sort'

echo "==> endpoints"
curl -fsS -o /tmp/dlp-ready.json -w 'dlp_ready:%{http_code}\n' --max-time 5 http://127.0.0.1:8010/health || true
# dlp-worker is compose-internal; probe via docker exec
docker exec swg-project-dlp-worker-1 curl -fsS --max-time 3 http://127.0.0.1:8000/ready || true
echo
docker exec swg-project-dlp-worker-1 curl -fsS --max-time 3 http://127.0.0.1:8000/health || true
echo

echo "==> sidecar logs (gate)"
docker logs swg-project-sidecar-a-1 2>&1 | grep -E 'DLP_WORKER_EXTERNAL|skipping in-process dlp' | tail -5 || true

echo "==> dlp-worker logs (start)"
docker logs swg-project-dlp-worker-1 2>&1 | grep -E 'dlp-worker started|tap_stream|ERROR|Error' | tail -10 || true
