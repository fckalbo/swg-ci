#!/usr/bin/env bash
set -euo pipefail
DEVICE_ID="${1:?device_id}"
PASS="$(grep -E '^REDIS_PASSWORD=' /home/swg/swg-project/.env 2>/dev/null | head -1 | cut -d= -f2- | tr -d '"' || true)"
AUTH=()
[[ -n "$PASS" ]] && AUTH=(-a "$PASS")
echo "==> redis pending device"
docker exec swg-project-redis-master-1 redis-cli "${AUTH[@]}" --no-auth-warning GET "swg:rbi:pending:device:${DEVICE_ID}"
echo "==> peek via python module"
docker exec -e DEVICE_ID="$DEVICE_ID" swg-project-sidecar-a-1 python3 -c "
import asyncio, os
from app.rbi_pending import peek_rbi_launch
from app.pilot.desired_state import build_desired_state
from app.pilot import store

async def main():
    did=os.environ['DEVICE_ID']
    p=await peek_rbi_launch(device_id=did, client_ip='192.168.122.21')
    print('peek', p)
    coll=store._endpoints_coll()
    doc=await coll.find_one({'device_id': did}) if coll else None
    print('last_ip', (doc or {}).get('last_ip'))
    if doc:
        body=await build_desired_state(doc.get('tenant_id') or 'global', did)
        print('rbi_launch', body.get('rbi_launch'))
asyncio.run(main())
"
