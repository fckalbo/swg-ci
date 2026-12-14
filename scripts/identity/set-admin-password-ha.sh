#!/usr/bin/env bash
# Set admin password when Mongo is only reachable inside the HA Docker network.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck disable=SC1091
source "${ROOT}/scripts/lib/amastan-secret-env.sh"

PASSWORD="${1:-}"
USER="${ADMIN_USERNAME:-admin}"

if [[ -z "$PASSWORD" ]]; then
  echo "Usage: $0 'YourPassword'" >&2
  echo "  (console password policy; sets swg.admin_users for username ${USER})" >&2
  exit 1
fi
# Same rules as sidecar password_policy / set_admin_password.py (min 12, max 72 UTF-8 bytes).
if [[ ${#PASSWORD} -lt 12 ]]; then
  echo "error: password must be at least 12 characters" >&2
  exit 1
fi
BYTE_LEN="$(printf '%s' "$PASSWORD" | wc -c | tr -d ' ')"
if [[ "$BYTE_LEN" -gt 72 ]]; then
  echo "error: password must be at most 72 bytes (bcrypt limit)" >&2
  exit 1
fi

find_primary() {
  local c primary
  for c in swg-project-mongo-rs-0-1 swg-project-mongo-rs-1-1 swg-project-mongo-rs-2-1; do
    if ! docker ps --format '{{.Names}}' | grep -qx "$c"; then
      continue
    fi
    primary="$(docker exec "$c" mongosh --quiet --eval \
      'try{var s=rs.status();var p=s.members.find(m=>m.stateStr==="PRIMARY");print(p?p.name:"")}catch(e){print("")}' 2>/dev/null | tail -1 | tr -d '\r')"
    if [[ -n "$primary" ]]; then
      echo "$primary"
      return 0
    fi
  done
  return 1
}

PRIMARY=""
for attempt in $(seq 1 30); do
  PRIMARY="$(find_primary || true)"
  if [[ -n "$PRIMARY" ]]; then
    break
  fi
  if [[ "$attempt" -eq 1 ]]; then
    echo "waiting for Mongo replica set PRIMARY (members may still be electing)..." >&2
  fi
  sleep 2
done

if [[ -z "$PRIMARY" ]]; then
  echo "error: no Mongo PRIMARY after 60s." >&2
  echo "  Fix RS, then retry:" >&2
  echo "    docker compose -p swg-project -f docker-compose.yml -f compose/archive/docker-compose.ha-data.yml \\" >&2
  echo "      --profile ha --profile ha-redundant run --rm mongo-rs-init" >&2
  exit 1
fi

case "$PRIMARY" in
  mongo-rs-0:27017) PRIMARY_CONTAINER="swg-project-mongo-rs-0-1" ;;
  mongo-rs-1:27017) PRIMARY_CONTAINER="swg-project-mongo-rs-1-1" ;;
  mongo-rs-2:27017) PRIMARY_CONTAINER="swg-project-mongo-rs-2-1" ;;
  *)
    echo "error: unknown primary ${PRIMARY}" >&2
    exit 1
    ;;
esac

if ! docker ps --format '{{.Names}}' | grep -qx swg-project-sidecar-a-1; then
  echo "error: swg-project-sidecar-a-1 is not running" >&2
  exit 1
fi

# Prefer the shared policy module inside the sidecar (NFKC + common-list + username).
# F-133: password via --env-file (never docker -e ADMIN_PW= on argv).
_admin_env="$(amastan_env_file "ADMIN_PW=${PASSWORD}" "ADMIN_USER=${USER}")"
HASH="$(docker exec --env-file "${_admin_env}" swg-project-sidecar-a-1 python3 -c '
import os, sys
sys.path.insert(0, "/app")
from sidecar.app.password_policy import validate_password
import bcrypt
pw = validate_password(os.environ["ADMIN_PW"], os.environ.get("ADMIN_USER", "admin"))
print(bcrypt.hashpw(pw.encode(), bcrypt.gensalt()).decode())
')"

docker exec "$PRIMARY_CONTAINER" mongosh --quiet swg --eval \
  "db.admin_users.updateOne({username:'${USER}'},{\$set:{password_hash:'${HASH}'}})"

echo "ok: updated password_hash for username=${USER} on ${PRIMARY_CONTAINER} (primary=${PRIMARY})"
