#!/usr/bin/env bash
set -euo pipefail
echo "==> OIDC strings in admin-ui image"
docker exec swg-project-admin-ui-1 sh -c 'grep -l "192.168.122.78:8090" /usr/share/nginx/html/assets/*.js 2>/dev/null | head'
docker exec swg-project-admin-ui-1 sh -c 'grep -o "http://192.168.122.78:8090/realms/ai-swg" /usr/share/nginx/html/assets/*.js | head -5'
if docker exec swg-project-admin-ui-1 sh -c 'grep -q "http://192.168.122.78:8090/realms/ai-swg" /usr/share/nginx/html/assets/*.js'; then
  echo "FACT oidc_baked yes"
else
  echo "FACT oidc_baked no"
  docker exec swg-project-admin-ui-1 sh -c 'grep -o "localhost:8090[^\" ]*" /usr/share/nginx/html/assets/*.js | head -5 || true'
  exit 1
fi
