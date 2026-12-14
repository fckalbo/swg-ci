#!/usr/bin/env bash
set -euo pipefail
echo "==> /health vs /ready (lab has models)"
curl -sS --max-time 5 http://127.0.0.1:8010/health; echo
code="$(curl -sS -o /tmp/ready.json -w '%{http_code}' --max-time 8 http://127.0.0.1:8010/ready || true)"
echo "FACT ready_http ${code} $(head -c 200 /tmp/ready.json)"
docker exec swg-project-sidecar-a-1 printenv FAIL_OPEN SWG_ML_DISABLED TRITON_SOFT_HEALTH || true
