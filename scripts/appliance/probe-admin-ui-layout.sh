#!/usr/bin/env bash
set -euo pipefail
C=swg-project-admin-ui-1
docker exec "$C" sh -c 'pwd; ls -la; ls /usr/share/nginx/html 2>/dev/null | head; ls /app 2>/dev/null | head; find / -name "system-health" -type d 2>/dev/null | head'
