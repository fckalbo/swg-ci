#!/usr/bin/env bash
# Capture v2 pilot video screenshots on lab appliance.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT"

bash "$ROOT/docs/video/pilot-2026-07/patches/apply-v2-preflight-fixes.sh"

python3 "$ROOT/docs/video/pilot-2026-07/generate_architecture_diagram.py"

echo "==> Generate sample traffic"
for _ in $(seq 1 5); do curl -s -o /dev/null -x http://127.0.0.1:80 http://example.com/; done
curl -s -c /tmp/swg-cookies.txt -X POST http://127.0.0.1:8010/api/auth/login \
  -H 'Content-Type: application/json' -d '{"username":"admin","password":"CHANGE_ME_LAB_PASSWORD"}' >/dev/null
curl -sf -b /tmp/swg-cookies.txt -X POST http://127.0.0.1:8010/admin/blocklist/add \
  -H 'Content-Type: application/json' -d '{"domain":"video-demo-block.example.com"}' || true
sleep 5
curl -s -o /dev/null -x http://127.0.0.1:80 http://video-demo-block.example.com/ || true

docker ps --format 'table {{.Names}}\t{{.Status}}' | grep -E 'sidecar|envoy|haproxy|admin-ui|grafana|prometheus|loki' \
  > "$ROOT/docs/video/pilot-2026-07/.docker-ps.txt" || true

export PATH="/home/swg/.nvm/versions/node/v20.20.2/bin:$PATH"
cd "$ROOT/admin-ui"
docker run --rm --network host \
  -v "$ROOT:/work" -w /work/admin-ui \
  -e E2E_UI_URL=http://127.0.0.1:8080 \
  -e E2E_ADMIN_USER=admin -e E2E_ADMIN_PASSWORD='CHANGE_ME_LAB_PASSWORD' \
  -e E2E_PROXY_URL=http://127.0.0.1:80 \
  mcr.microsoft.com/playwright:v1.51.0-noble \
  npx playwright test e2e/capture-video-demo-screenshots.spec.ts \
    --config=e2e/playwright-video-capture.config.ts

echo "Captured $(ls "$ROOT/docs/video/pilot-2026-07/scenes"/*.png | wc -l) PNGs"
