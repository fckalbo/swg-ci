#!/usr/bin/env bash
set -euo pipefail
# F-133: Authorization via 0600 header file (never on curl argv).
# shellcheck disable=SC1091
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../lib/amastan-bearer-hdr.sh"

# Read token from stdin; print status+detail only.
# Data-plane address comes from SWG_DATA_IP (or config/dynamic/appliance-lan-ip.env); no lab literal.
ROOT=/home/swg/swg-project
if [[ -z "${SWG_DATA_IP:-}" && -f "${ROOT}/config/dynamic/appliance-lan-ip.env" ]]; then
  SWG_DATA_IP="$(sed -n 's/^SWG_DATA_IP=//p' "${ROOT}/config/dynamic/appliance-lan-ip.env" | tail -1)"
fi
: "${SWG_DATA_IP:?set SWG_DATA_IP (data-plane address)}"
tok="$(cat)"
for u in "http://${SWG_DATA_IP}:8010/pilot/status" "https://${SWG_DATA_IP}:8443/pilot/status"; do
  extra=()
  [[ "$u" == https* ]] && extra=(--cacert "${ROOT}/certs/ca.crt")
  body="$(curl -sS -o /tmp/pbody.json -w '%{http_code}' "${extra[@]}" -H @"$(amastan_bearer_hdr "${tok}")" "$u" || true)"
  detail="$(python3 -c "import json; d=json.load(open('/tmp/pbody.json')); print(d.get('detail') or d.get('device_id') or list(d)[:3])" 2>/dev/null || echo parse_fail)"
  echo "U=$u http=$body detail=$detail"
done
rm -f /tmp/pbody.json
