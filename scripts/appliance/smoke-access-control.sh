#!/usr/bin/env bash
set -euo pipefail
cd /home/swg/swg-project
echo "== health =="
curl -sf -m 5 http://127.0.0.1:8010/health
echo
echo "== openapi access paths =="
curl -sf -m 5 http://127.0.0.1:8010/openapi.json | python3 -c 'import json,sys; p=json.load(sys.stdin)["paths"]; print("\n".join(sorted(k for k in p if "/access" in k or "directory/groups" in k)))'
echo "== sidecars =="
docker ps --filter name=sidecar --format '{{.Names}} {{.Status}}'
echo "== no shadow routes.py in image =="
CID=$(docker create swg-project-sidecar-a:latest)
set +e
docker cp "$CID:/app/app/routes.py" /tmp/check-routes.py 2>/tmp/cp.err
RC=$?
docker rm -f "$CID" >/dev/null
set -e
if [[ $RC -eq 0 && -f /tmp/check-routes.py ]]; then
  echo "FAIL: routes.py still in image"
  exit 1
fi
echo "OK: no routes.py shadow"
echo "SMOKE_ACCESS_OK"
