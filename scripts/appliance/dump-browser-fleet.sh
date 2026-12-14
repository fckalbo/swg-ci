#!/usr/bin/env bash
# List enrolled Windows vs fleet reachable (appliance only).
set -euo pipefail
# F-133: Authorization via 0600 header file (never on curl argv).
# shellcheck disable=SC1091
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../lib/amastan-bearer-hdr.sh"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"
TOKEN="$("${ROOT}/scripts/appliance/mint-lab-admin-jwt.sh")"
if [[ -z "${TOKEN}" ]]; then
  echo "ERROR: could not mint admin JWT" >&2
  exit 1
fi
echo "==> GET /admin/browsers/fleet"
curl -sS -H @"$(amastan_bearer_hdr "${TOKEN}")" "http://127.0.0.1:8010/admin/browsers/fleet" | python3 -c '
import json,sys
d=json.load(sys.stdin)
print("enrolled", d.get("enrolled"), "items", len(d.get("items") or []))
for row in d.get("items") or []:
    print("  fleet", row.get("hostname"), "reachable="+str(row.get("reachable")), "hb="+str(row.get("last_heartbeat")), "id="+str(row.get("device_id")))
'
echo "==> GET /admin/endpoints"
curl -sS -H @"$(amastan_bearer_hdr "${TOKEN}")" "http://127.0.0.1:8010/admin/endpoints?limit=50" | python3 -c '
import json,sys
d=json.load(sys.stdin)
rows=d.get("items") or []
print("registry", len(rows))
for row in rows:
    osname=str(row.get("os") or "")
    host=str(row.get("hostname") or "")
    if "win" in osname.lower() or host.upper().startswith("WIN"):
        print("  reg", host, "status="+str(row.get("status")), "os="+osname, "hb="+str(row.get("last_heartbeat")), "id="+str(row.get("device_id")))
'
FIRST="$(curl -sS -H @"$(amastan_bearer_hdr "${TOKEN}")" "http://127.0.0.1:8010/admin/browsers/fleet" | python3 -c '
import json,sys
d=json.load(sys.stdin)
items=d.get("items") or []
print(items[0]["device_id"] if items else "")
')"
if [[ -n "${FIRST}" ]]; then
  echo "==> GET /admin/browsers/devices/${FIRST}/software"
  curl -sS -H @"$(amastan_bearer_hdr "${TOKEN}")" "http://127.0.0.1:8010/admin/browsers/devices/${FIRST}/software" | python3 -c '
import json,sys
d=json.load(sys.stdin)
print("host", d.get("hostname"), "reachable="+str(d.get("reachable")), "installed", d.get("installed"), "available", [x.get("id") for x in (d.get("available") or [])])
'
fi
echo "OK: dump-browser-fleet"
