#!/usr/bin/env bash
# Print token_gen fields for a device_id (read from any mongo-rs member).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"
[[ -f .env ]] && { set -a; # shellcheck disable=SC1091
  source .env; set +a; }
DEVICE_ID="${1:?device_id}"
for MONGO in swg-project-mongo-rs-0-1 swg-project-mongo-rs-1-1 swg-project-mongo-rs-2-1; do
  # F-133: mongosh password on stdin (never -p on argv), same as mongo-rs-init-compose.sh.
  out="$(printf '%s\n' "${MONGODB_ROOT_PASSWORD}" | docker exec -i "$MONGO" mongosh --quiet -u "${MONGODB_ROOT_USER}" --password --authenticationDatabase admin \
    --eval "const d=db.getSiblingDB('swg').pilot_endpoints.findOne({device_id:'${DEVICE_ID}'},{device_id:1,hostname:1,status:1,token_gen:1,prev_token_gen:1,prev_token_gen_expires:1,server:1}); printjson(d);" 2>/dev/null || true)"
  if [[ -n "$out" && "$out" != "null" ]]; then
    echo "$out"
    exit 0
  fi
done
echo "FAIL: device not found" >&2
exit 1
