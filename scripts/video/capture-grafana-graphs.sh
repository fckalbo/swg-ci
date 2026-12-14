#!/usr/bin/env bash
# Capture Grafana + dashboard graph scenes on lab appliance (requires live stack).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT"

bash "$ROOT/docs/video/pilot-2026-07/patches/apply-v2-preflight-fixes.sh" 2>/dev/null || true

echo "==> Warm traffic for dashboard charts"
for _ in $(seq 1 20); do curl -s -o /dev/null -x http://127.0.0.1:80 http://example.com/; done

curl -s -c /tmp/swg-cookies.txt -X POST http://127.0.0.1:8010/api/auth/login \
  -H 'Content-Type: application/json' -d '{"username":"admin","password":"CHANGE_ME_LAB_PASSWORD"}' >/dev/null

export PATH="/home/swg/.nvm/versions/node/v20.20.2/bin:$PATH"
cd "$ROOT/admin-ui"

docker run --rm --network host \
  -v "$ROOT:/work" -w /work/admin-ui \
  -e E2E_UI_URL=http://127.0.0.1:8080 \
  -e E2E_ADMIN_USER=admin -e E2E_ADMIN_PASSWORD='CHANGE_ME_LAB_PASSWORD' \
  -e E2E_PROXY_URL=http://127.0.0.1:80 \
  mcr.microsoft.com/playwright:v1.51.0-noble \
  npx playwright test e2e/capture-video-demo-screenshots.spec.ts \
    --config=e2e/playwright-video-capture.config.ts \
    -g "B — admin|E — Grafana|F — Grafana"

echo "==> Normalize dashboard crops"
python3 "$ROOT/docs/video/pilot-2026-07/crop_dashboard_scenes.py"

echo "Captured graph scenes:"
ls -1 "$ROOT/docs/video/pilot-2026-07/scenes"/{07a,07b,07c,07d,22,22b,22c,22d,23,23b,25,25b}.png 2>/dev/null || true
