#!/usr/bin/env bash
# Daily automated backup: sidecar policy snapshot (API) + MongoDB mongodump when available.
# Copies artifacts to BACKUP_OFFSITE_DIR with UTC timestamps. Cron via install-backup-cron.sh.
#
# Env:
#   BACKUP_OFFSITE_DIR  default /home/swg/backups-offsite
#   SIDECAR_URL         default http://127.0.0.1:8010
#   MONGO_CONTAINER     default swg-project-mongo-rs-0-1
#   MONGO_DB            default swg
#   SWG_PROJECT_DIR     repo root (auto-detected)
set -euo pipefail

# F-133: Authorization via 0600 header file (never on curl argv).
# shellcheck disable=SC1091
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../lib/amastan-bearer-hdr.sh"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PROJECT="${SWG_PROJECT_DIR:-${ROOT}}"
OFFSITE="${BACKUP_OFFSITE_DIR:-/home/swg/backups-offsite}"
SIDECAR="${SIDECAR_URL:-http://127.0.0.1:8010}"
MONGO_C="${MONGO_CONTAINER:-swg-project-mongo-rs-0-1}"
DB="${MONGO_DB:-swg}"
TS="$(date -u +%Y%m%dT%H%M%SZ)"
STAMP_DIR="${OFFSITE}/${TS}"

log() { echo "[$(date -u +%Y-%m-%dT%H:%M:%SZ)] $*"; }

mkdir -p "${STAMP_DIR}"

if [[ -z "${MONGODB_URI:-}" && -f "${PROJECT}/.env" ]]; then
  MONGODB_URI="$(grep -E '^MONGODB_URI=' "${PROJECT}/.env" | tail -1 | cut -d= -f2- || true)"
  MONGODB_ROOT_USER="$(grep -E '^MONGODB_ROOT_USER=' "${PROJECT}/.env" | tail -1 | cut -d= -f2- || true)"
  MONGODB_ROOT_PASSWORD="$(grep -E '^MONGODB_ROOT_PASSWORD=' "${PROJECT}/.env" | tail -1 | cut -d= -f2- || true)"
fi
MONGODB_URI="${MONGODB_URI:-mongodb://${MONGODB_ROOT_USER}:${MONGODB_ROOT_PASSWORD}@localhost:27017/?authSource=admin}"
MONGO_LOCAL_URI="${MONGODB_URI/mongo-rs-0/localhost}"
MONGO_LOCAL_URI="${MONGO_LOCAL_URI/mongo-rs-1/localhost}"
MONGO_LOCAL_URI="${MONGO_LOCAL_URI/mongo-rs-2/localhost}"

policy_ok=0
mongo_ok=0

if curl -sf --max-time 5 "${SIDECAR}/health" >/dev/null 2>&1; then
  if TOKEN="$(python3 "${PROJECT}/scripts/identity/generate_jwt.py" --sub automated-backup --tenant_id global --roles superadmin \
      --audience swg-admin-api --private_key_path "${PROJECT}/config/jwt/private.pem" 2>/dev/null | tail -1)"; then
    if RESP="$(curl -sf --max-time 120 -X POST "${SIDECAR}/api/backup/create" \
        -H @"$(amastan_bearer_hdr "${TOKEN}")" -H "Content-Type: application/json")"; then
      FILENAME="$(python3 -c "import json,sys; print(json.loads(sys.argv[1]).get('filename',''))" "${RESP}" 2>/dev/null || true)"
      if [[ -n "${FILENAME}" ]]; then
        curl -sf --max-time 120 -H @"$(amastan_bearer_hdr "${TOKEN}")" \
          "${SIDECAR}/api/backup/download/${FILENAME}" -o "${STAMP_DIR}/${FILENAME}"
        policy_ok=1
        log "OK: sidecar policy backup ${FILENAME}"
      fi
    fi
  fi
fi
if [[ "${policy_ok}" -eq 0 ]]; then
  log "WARN: sidecar policy backup skipped or failed"
fi

if docker ps --format '{{.Names}}' | grep -qx "${MONGO_C}"; then
  ARCHIVE="${STAMP_DIR}/mongo-${DB}-${TS}.archive.gz"
  if docker exec "${MONGO_C}" mongodump --quiet --uri="${MONGO_LOCAL_URI}" --db="${DB}" \
      --archive="/tmp/swg-auto-backup.gz" --gzip; then
    docker cp "${MONGO_C}:/tmp/swg-auto-backup.gz" "${ARCHIVE}"
    docker exec "${MONGO_C}" rm -f /tmp/swg-auto-backup.gz 2>/dev/null || true
    mongo_ok=1
    log "OK: mongodump ${DB} -> $(basename "${ARCHIVE}")"
  else
    log "WARN: mongodump failed"
  fi
else
  log "WARN: mongo container ${MONGO_C} not running; mongodump skipped"
fi

if [[ "${policy_ok}" -eq 0 && "${mongo_ok}" -eq 0 ]]; then
  log "FAIL: no backup artifacts produced"
  exit 1
fi

log "DONE: artifacts in ${STAMP_DIR}"
