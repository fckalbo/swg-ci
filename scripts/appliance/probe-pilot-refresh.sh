#!/usr/bin/env bash
# Synthetic device JWT 30d + generation/grace on loopback :8010. Do not touch WIN11-01.
set -euo pipefail
# F-133: Authorization via 0600 header file (never on curl argv).
# shellcheck disable=SC1091
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../lib/amastan-bearer-hdr.sh"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"
SIDECAR="${SIDECAR_URL:-http://127.0.0.1:8010}"
[[ -f .env ]] && { set -a; # shellcheck disable=SC1091
  source .env; set +a; }

JWT="$(python3 "$ROOT/scripts/identity/generate_jwt.py" \
  --sub lab-refresh --tenant_id global --roles admin --audience swg-admin-api \
  --private_key_path "$ROOT/config/jwt/private.pem" | tail -1)"
[[ "$JWT" == eyJ* ]] || { echo "FAIL: admin jwt" >&2; exit 1; }

CODE_JSON="$(curl -sf -X POST "${SIDECAR}/admin/endpoints/enrollment-codes" \
  -H @"$(amastan_bearer_hdr "${JWT}")" -H 'Content-Type: application/json' \
  -d '{"ttl_minutes":30,"max_uses":1}')"
CODE="$(python3 -c 'import json,sys; print(json.load(sys.stdin)["code"])' <<<"${CODE_JSON}")"
[[ -n "$CODE" ]] || { echo "FAIL: enroll code" >&2; echo "${CODE_JSON}" >&2; exit 1; }

HOST="wave-b-gen-$(date +%s)"
ENROLL="$(curl -sf -X POST "${SIDECAR}/pilot/enroll" \
  -H 'Content-Type: application/json' \
  -d "{\"code\":\"${CODE}\",\"hostname\":\"${HOST}\",\"os\":\"linux\"}")"
DEVICE_ID="$(python3 -c 'import json,sys; print(json.load(sys.stdin)["device_id"])' <<<"${ENROLL}")"
OLD_TOK="$(python3 -c 'import json,sys; print(json.load(sys.stdin)["device_token"])' <<<"${ENROLL}")"
[[ -n "$DEVICE_ID" && "$OLD_TOK" == eyJ* ]] || { echo "FAIL: enroll" >&2; echo "${ENROLL}" >&2; exit 1; }

python3 - "$OLD_TOK" <<'PY'
import json, sys, time, base64
tok = sys.argv[1]
payload = tok.split(".")[1] + "=" * (-len(tok.split(".")[1]) % 4)
claims = json.loads(base64.urlsafe_b64decode(payload))
gen = claims.get("gen")
if gen not in (0, None):
    raise SystemExit(f"FAIL: enroll gen={gen!r} want 0")
ttl = int(claims["exp"]) - int(claims["iat"])
if ttl < 2500000 or ttl > 2700000:
    raise SystemExit(f"FAIL: enroll ttl={ttl} want ~2592000")
print(f"enroll_claims gen={gen if gen is not None else 0} ttl={ttl}")
PY

hb() {
  local tok="$1"
  curl -s -o /tmp/swg-refresh-hb.json -w '%{http_code}' -X POST "${SIDECAR}/pilot/heartbeat" \
    -H @"$(amastan_bearer_hdr "${tok}")" -H 'Content-Type: application/json' \
    -d "{\"device_id\":\"${DEVICE_ID}\"}"
}

code="$(hb "${OLD_TOK}")"
[[ "$code" == "200" ]] || { echo "FAIL: heartbeat old=${code}" >&2; exit 1; }

sleep 1
REFRESH="$(curl -sf -X POST "${SIDECAR}/pilot/refresh" \
  -H @"$(amastan_bearer_hdr "${OLD_TOK}")")"
NEW_TOK="$(python3 -c 'import json,sys; print(json.load(sys.stdin)["device_token"])' <<<"${REFRESH}")"
[[ "$NEW_TOK" == eyJ* && "$NEW_TOK" != "$OLD_TOK" ]] || { echo "FAIL: refresh token" >&2; echo "${REFRESH}" >&2; exit 1; }

python3 - "$NEW_TOK" <<'PY'
import json, sys, base64
tok = sys.argv[1]
payload = tok.split(".")[1] + "=" * (-len(tok.split(".")[1]) % 4)
claims = json.loads(base64.urlsafe_b64decode(payload))
if int(claims.get("gen") or -1) != 1:
    raise SystemExit(f"FAIL: refresh gen={claims.get('gen')!r} want 1")
print("refresh_claims gen=1")
PY

code="$(hb "${NEW_TOK}")"
[[ "$code" == "200" ]] || { echo "FAIL: heartbeat new=${code}" >&2; exit 1; }
code="$(hb "${OLD_TOK}")"
[[ "$code" == "200" ]] || { echo "FAIL: old gen should work in grace, got ${code}" >&2; exit 1; }

MONGO_CANDIDATES=(swg-project-mongo-rs-0-1 swg-project-mongo-rs-1-1 swg-project-mongo-rs-2-1 swg-project-mongodb-1)
EXPIRED=""
for MONGO in "${MONGO_CANDIDATES[@]}"; do
  # F-133: mongosh password on stdin (never -p on argv).
  out="$(printf '%s\n' "${MONGODB_ROOT_PASSWORD}" | docker exec -i "$MONGO" mongosh --quiet -u "${MONGODB_ROOT_USER}" --password --authenticationDatabase admin \
    --eval "const r = db.getSiblingDB('swg').pilot_endpoints.updateOne({device_id: '${DEVICE_ID}'}, {\$set: {prev_token_gen_expires: new Date(0)}}); print('expired_grace matched=' + r.matchedCount);" 2>/dev/null || true)"
  if [[ "$out" == *"expired_grace matched=1"* ]]; then
    echo "$out"
    EXPIRED=1
    break
  fi
done
[[ "$EXPIRED" == "1" ]] || { echo "FAIL: mongo primary for grace expire" >&2; docker ps; exit 1; }

code="$(hb "${OLD_TOK}")"
[[ "$code" == "401" ]] || { echo "FAIL: old gen after grace want 401 got ${code}" >&2; cat /tmp/swg-refresh-hb.json >&2; exit 1; }
code="$(hb "${NEW_TOK}")"
[[ "$code" == "200" ]] || { echo "FAIL: new gen after grace=${code}" >&2; exit 1; }

curl -sf -X POST "${SIDECAR}/admin/endpoints/${DEVICE_ID}/revoke" \
  -H @"$(amastan_bearer_hdr "${JWT}")" >/dev/null
code="$(curl -s -o /dev/null -w '%{http_code}' -X POST "${SIDECAR}/pilot/refresh" \
  -H @"$(amastan_bearer_hdr "${NEW_TOK}")")"
[[ "$code" == "404" || "$code" == "401" ]] || { echo "FAIL: refresh after revoke=${code}" >&2; exit 1; }

echo "OK: synthetic gen/grace device_id=${DEVICE_ID} revoked"
