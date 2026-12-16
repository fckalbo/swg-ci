#!/usr/bin/env bash
# ForceCommand-safe: upsert lab timesheets app with HTTPS from_url.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"
export SWG_ADMIN_URL="${SWG_ADMIN_URL:-http://127.0.0.1:8010}"
# A2: do not pass allowed_domains — grants + compile own the ACL.
python3 ./scripts/ops/swg-admin.py configure ztna upsert --confirm \
  --app-id timesheets \
  --name 'Timesheets (lab demo)' \
  --from-url "https://${SWG_DATA_IP:-192.168.122.79}:8445" \
  --to-url 'http://ztna-demo-app:80' \
  --allowed-domains ''
python3 ./scripts/ops/swg-admin.py show ztna apps
