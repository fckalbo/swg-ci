#!/usr/bin/env bash
# Probe per-device software overlay + reject Opera (appliance only).
set -euo pipefail
# F-133: Authorization via 0600 header file (never on curl argv).
# shellcheck disable=SC1091
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../lib/amastan-bearer-hdr.sh"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"
TOKEN="$("${ROOT}/scripts/appliance/mint-lab-admin-jwt.sh")"
DEV="$(curl -sS -H @"$(amastan_bearer_hdr "${TOKEN}")" "http://127.0.0.1:8010/admin/browsers/fleet" | python3 -c 'import json,sys; d=json.load(sys.stdin); print((d.get("items") or [{}])[0].get("device_id") or "")')"
[[ -n "${DEV}" ]] || { echo "ERROR: no fleet device"; exit 1; }
echo "==> PUT opera rejected"
code="$(curl -sS -o /tmp/swg-soft.out -w '%{http_code}' -X PUT -H @"$(amastan_bearer_hdr "${TOKEN}")" -H "Content-Type: application/json" \
  -d '{"browser_ids":["opera"]}' "http://127.0.0.1:8010/admin/browsers/devices/${DEV}/software")"
echo "opera_http=${code}"
[[ "${code}" == "422" ]] || { echo "FAIL: opera should be 422"; cat /tmp/swg-soft.out; exit 1; }
echo "==> PUT chrome overlay"
code="$(curl -sS -o /tmp/swg-soft.out -w '%{http_code}' -X PUT -H @"$(amastan_bearer_hdr "${TOKEN}")" -H "Content-Type: application/json" \
  -d '{"browser_ids":["chrome"]}' "http://127.0.0.1:8010/admin/browsers/devices/${DEV}/software")"
echo "chrome_http=${code}"
[[ "${code}" == "200" ]] || { echo "FAIL: chrome overlay"; cat /tmp/swg-soft.out; exit 1; }
python3 -c '
import json
d=json.load(open("/tmp/swg-soft.out"))
ids=[x.get("id") for x in d.get("assigned") or []]
assert "chrome" in ids, ids
print("assigned", ids)
'
echo "==> POST /pilot/software/request without token"
code="$(curl -sS -o /tmp/swg-soft.out -w '%{http_code}' -X POST -H "Content-Type: application/json" \
  -d '{"browser_id":"chrome"}' "http://127.0.0.1:8010/pilot/software/request")"
echo "anon_http=${code}"
[[ "${code}" == "401" || "${code}" == "403" ]] || { echo "FAIL: request must require device token"; cat /tmp/swg-soft.out; exit 1; }
echo "OK: probe-device-software"
