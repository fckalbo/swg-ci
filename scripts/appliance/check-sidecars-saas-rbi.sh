#!/usr/bin/env bash
set -euo pipefail
# F-133: Authorization via 0600 header file (never on curl argv).
# shellcheck disable=SC1091
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../lib/amastan-bearer-hdr.sh"

CFG=/home/swg/swg-project/config/generated/wasm_plugin_config.json
JWT="$(python3 -c "import json; print(json.load(open('$CFG')).get('classify_jwt') or '')")"
for c in $(docker ps --format '{{.Names}}' | grep sidecar | sort); do
  echo "==== $c ===="
  docker inspect "$c" --format '{{range .Config.Env}}{{println .}}{{end}}' | grep -E 'DLP_SAAS_RBI|GOBLIN_OVERFLOW' || echo "(no DLP_SAAS env)"
  has=$(docker exec "$c" grep -c host_matches_saas_rbi /app/app/policy/service.py 2>/dev/null || echo 0)
  echo "host_matches_saas_rbi_count=$has"
  body=$(python3 -c "import json,sys; print(json.dumps({'url':'https://chatgpt.com:443','method':'CONNECT','channel':'web','jwt_token':sys.argv[1]}))" "$JWT")
  docker exec -i "$c" curl -sS --max-time 12 -X POST http://127.0.0.1:8000/classify/fast \
    -H 'content-type: application/json' -H @"$(amastan_bearer_hdr "$JWT")" -d "$body" || true
  echo
done
