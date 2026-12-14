#!/usr/bin/env bash
# Gate C — Mongo RS backup/restore + audit chain verify (RTO budget).
#
#   ./scripts/appliance/pilot-dr-backup-restore-drill.sh
#   DR_RTO_MAX_SEC=1800 ./scripts/appliance/pilot-dr-backup-restore-drill.sh
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

MONGO_C="${MONGO_CONTAINER:-swg-project-mongo-rs-0-1}"
DB="${MONGO_DB:-swg}"
DR_RTO_MAX_SEC="${DR_RTO_MAX_SEC:-1800}"
OUT="${OUT_DIR:-${ROOT}/benchmark-results/pilot-dr-$(date +%Y%m%d-%H%M%S)}"
MARKER_COLL="${DR_MARKER_COLL:-dr_drill_markers}"
MARKER_ID="pilot-dr-$(date +%s)"

mkdir -p "$OUT"
t0=$SECONDS

if [[ -z "${MONGODB_URI:-}" && -f "$ROOT/.env" ]]; then
  MONGODB_URI="$(grep -E '^MONGODB_URI=' "$ROOT/.env" | tail -1 | cut -d= -f2-)"
  MONGODB_ROOT_USER="$(grep -E '^MONGODB_ROOT_USER=' "$ROOT/.env" | tail -1 | cut -d= -f2-)"
  MONGODB_ROOT_PASSWORD="$(grep -E '^MONGODB_ROOT_PASSWORD=' "$ROOT/.env" | tail -1 | cut -d= -f2-)"
fi
MONGODB_URI="${MONGODB_URI:-mongodb://${MONGODB_ROOT_USER}:${MONGODB_ROOT_PASSWORD}@localhost:27017/?authSource=admin}"
MONGO_LOCAL_URI="${MONGODB_URI/mongo-rs-0/localhost}"
MONGO_LOCAL_URI="${MONGO_LOCAL_URI/mongo-rs-1/localhost}"
MONGO_LOCAL_URI="${MONGO_LOCAL_URI/mongo-rs-2/localhost}"

log() { echo "$@" | tee -a "$OUT/drill.log"; }

mongo_eval() {
  local js="$1"
  docker exec "$MONGO_C" mongosh --quiet "$MONGO_LOCAL_URI" --eval "$js"
}

mongo_dump() {
  docker exec "$MONGO_C" mongodump --quiet --uri="$MONGO_LOCAL_URI" --db="$DB" \
    --collection=admin_audit --archive="/tmp/dr-drill.gz" --gzip
}

mongo_restore() {
  docker exec "$MONGO_C" mongorestore --quiet --uri="$MONGO_LOCAL_URI" --gzip \
    --archive="/tmp/dr-drill.gz" --nsInclude="${DB}.admin_audit" --drop
}

log "==> Pilot DR backup/restore drill → $OUT"
log "    mongo=$MONGO_C db=$DB rto_max=${DR_RTO_MAX_SEC}s"

if ! docker ps --format '{{.Names}}' | grep -qx "$MONGO_C"; then
  echo "FAIL: mongo container $MONGO_C not running" | tee "$OUT/result.txt"
  exit 1
fi

primary="$(mongo_eval 'rs.status().members.find(m=>m.stateStr==="PRIMARY").name' 2>/dev/null | tr -d '\r' || true)"
log "    rs primary: ${primary:-unknown}"

log "==> seed marker doc"
mongo_eval "db.getSiblingDB('${DB}').${MARKER_COLL}.insertOne({_id:'${MARKER_ID}',ts:new Date()})" \
  >>"$OUT/drill.log" 2>&1

log "==> mongodump admin_audit archive"
mongo_eval "db.getSiblingDB('${DB}').getCollectionNames()" >/dev/null
mongo_dump
docker cp "${MONGO_C}:/tmp/dr-drill.gz" "$OUT/admin_audit.gz"

log "==> simulate collection loss"
mongo_eval "db.getSiblingDB('${DB}').${MARKER_COLL}.drop()" >>"$OUT/drill.log" 2>&1

if mongo_eval "db.getSiblingDB('${DB}').${MARKER_COLL}.countDocuments({})" 2>/dev/null | grep -q '^0$'; then
  log "PASS: marker collection dropped"
else
  echo "FAIL: marker collection still present" | tee "$OUT/result.txt"
  exit 1
fi

log "==> mongorestore admin_audit"
docker cp "$OUT/admin_audit.gz" "${MONGO_C}:/tmp/dr-drill.gz"
mongo_restore

log "==> audit chain verify"
if AUDIT_AUTO_REPAIR=0 "$ROOT/scripts/ops/verify-audit-chain.sh" >>"$OUT/drill.log" 2>&1; then
  log "PASS: audit chain verify"
else
  echo "FAIL: audit chain verify after restore" | tee "$OUT/result.txt"
  exit 1
fi

elapsed=$((SECONDS - t0))
log "    elapsed_sec=$elapsed"
if [[ "$elapsed" -gt "$DR_RTO_MAX_SEC" ]]; then
  echo "FAIL: RTO ${elapsed}s > ${DR_RTO_MAX_SEC}s" | tee "$OUT/result.txt"
  exit 1
fi

echo "PASS: DR drill elapsed=${elapsed}s archive=$OUT/admin_audit.gz" | tee "$OUT/result.txt"
