#!/usr/bin/env bash
# Daily automated backup: sidecar configuration snapshot (API) + MongoDB mongodump when available.
# Copies artifacts to BACKUP_OFFSITE_DIR with UTC timestamps. Cron via install-backup-cron.sh.
#
# Env:
#   BACKUP_OFFSITE_DIR     default /home/swg/backups-offsite
#   SIDECAR_URL            default http://127.0.0.1:8010 (empty string is refused)
#   AMASTAN_ADMIN_TOKEN / SWG_ADMIN_TOKEN / BACKUP_TOKEN_FILE
#                          preferred token sources (never on argv). JWT mint is a fallback
#                          for interactive lab use only when BACKUP_REQUIRE_TOKEN is unset.
#   BACKUP_REQUIRE_TOKEN=1 refuse unless a token env/file is present (no JWT mint).
#   MONGO_CONTAINER        default swg-project-mongo-rs-0-1
#   MONGO_DB               default swg
#   SWG_PROJECT_DIR        repo root (auto-detected)
#
# Usage:
#   ./scripts/appliance/run-automated-backup.sh
#   ./scripts/appliance/run-automated-backup.sh --dry-run
set -euo pipefail

# F-133: Authorization via 0600 header file (never on curl argv).
# shellcheck disable=SC1091
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../lib/amastan-bearer-hdr.sh"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PROJECT="${SWG_PROJECT_DIR:-${ROOT}}"
OFFSITE="${BACKUP_OFFSITE_DIR:-/home/swg/backups-offsite}"
MONGO_C="${MONGO_CONTAINER:-swg-project-mongo-rs-0-1}"
DB="${MONGO_DB:-swg}"
DRY_RUN=0

log() { echo "[$(date -u +%Y-%m-%dT%H:%M:%SZ)] $*"; }

usage() {
  cat <<'EOF'
Usage: run-automated-backup.sh [--dry-run]

  --dry-run   Validate SIDECAR_URL and token sources; write nothing; exit 0 when OK.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run) DRY_RUN=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *)
      log "FAIL: unknown argument: $1"
      usage >&2
      exit 2
      ;;
  esac
done

# Explicit empty SIDECAR_URL is a misconfiguration (do not silently fall back).
if [[ -v SIDECAR_URL && -z "${SIDECAR_URL}" ]]; then
  log "FAIL: SIDECAR_URL is empty — refuse (no silent skip)"
  exit 1
fi
SIDECAR="${SIDECAR_URL:-http://127.0.0.1:8010}"
if [[ -z "${SIDECAR}" ]]; then
  log "FAIL: SIDECAR_URL / API URL missing — refuse (no silent skip)"
  exit 1
fi

resolve_token() {
  if [[ -n "${AMASTAN_ADMIN_TOKEN:-}" ]]; then
    printf '%s' "${AMASTAN_ADMIN_TOKEN}"
    return 0
  fi
  if [[ -n "${SWG_ADMIN_TOKEN:-}" ]]; then
    printf '%s' "${SWG_ADMIN_TOKEN}"
    return 0
  fi
  if [[ -n "${BACKUP_TOKEN_FILE:-}" ]]; then
    if [[ ! -f "${BACKUP_TOKEN_FILE}" ]]; then
      return 1
    fi
    # shellcheck disable=SC2002
    tr -d '\r\n' <"${BACKUP_TOKEN_FILE}"
    return 0
  fi
  return 1
}

TOKEN=""
if TOKEN="$(resolve_token)"; then
  :
else
  TOKEN=""
fi

if [[ "${BACKUP_REQUIRE_TOKEN:-}" == "1" || "${DRY_RUN}" -eq 1 ]]; then
  if [[ -z "${TOKEN}" ]]; then
    log "FAIL: admin token missing (set AMASTAN_ADMIN_TOKEN, SWG_ADMIN_TOKEN, or BACKUP_TOKEN_FILE) — refuse (no silent skip)"
    exit 1
  fi
fi

if [[ "${DRY_RUN}" -eq 1 ]]; then
  log "dry-run OK: SIDECAR_URL=${SIDECAR}; token source present; would create configuration backup via API (nothing written)"
  exit 0
fi

TS="$(date -u +%Y%m%dT%H%M%SZ)"
STAMP_DIR="${OFFSITE}/${TS}"
mkdir -p "${STAMP_DIR}"

MONGODB_ROOT_USER="${MONGODB_ROOT_USER:-}"
MONGODB_ROOT_PASSWORD="${MONGODB_ROOT_PASSWORD:-}"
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

if [[ -z "${TOKEN}" ]]; then
  if TOKEN="$(python3 "${PROJECT}/scripts/identity/generate_jwt.py" --sub automated-backup --tenant_id global --roles superadmin \
      --audience swg-admin-api --private_key_path "${PROJECT}/config/jwt/private.pem" 2>/dev/null | tail -1)"; then
    :
  else
    TOKEN=""
  fi
fi

if [[ -z "${TOKEN}" ]]; then
  log "FAIL: could not obtain admin token for sidecar backup API"
  exit 1
fi

if curl -sf --max-time 5 "${SIDECAR}/health" >/dev/null 2>&1; then
  if RESP="$(curl -sf --max-time 120 -X POST "${SIDECAR}/api/backup/create" \
      -H @"$(amastan_bearer_hdr "${TOKEN}")" -H "Content-Type: application/json")"; then
    FILENAME="$(python3 -c "import json,sys; print(json.loads(sys.argv[1]).get('filename',''))" "${RESP}" 2>/dev/null || true)"
    if [[ -n "${FILENAME}" ]]; then
      curl -sf --max-time 120 -H @"$(amastan_bearer_hdr "${TOKEN}")" \
        "${SIDECAR}/api/backup/download/${FILENAME}" -o "${STAMP_DIR}/${FILENAME}"
      policy_ok=1
      log "OK: sidecar configuration backup ${FILENAME}"
    fi
  fi
fi
if [[ "${policy_ok}" -eq 0 ]]; then
  log "FAIL: sidecar configuration backup failed (API URL ${SIDECAR})"
fi

# W7 AS-10 (design §3.10, E33): the endpoint activity store is never in a backup (a backup would
# outlive its retention). The same names as NEVER_IN_BACKUP in sidecar/app/backup_api.py;
# sidecar/tests/test_w7_as10_backup_never_activity.py runs this dump and checks them.
NEVER_IN_BACKUP=(endpoint_activity)
MONGO_EXCLUDE=()
for coll in "${NEVER_IN_BACKUP[@]}"; do
  MONGO_EXCLUDE+=("--excludeCollection=${coll}")
done

if docker ps --format '{{.Names}}' 2>/dev/null | grep -qx "${MONGO_C}"; then
  ARCHIVE="${STAMP_DIR}/mongo-${DB}-${TS}.archive.gz"
  if docker exec "${MONGO_C}" mongodump --quiet --uri="${MONGO_LOCAL_URI}" --db="${DB}" \
      "${MONGO_EXCLUDE[@]}" --archive="/tmp/swg-auto-backup.gz" --gzip; then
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
if [[ "${policy_ok}" -eq 0 ]]; then
  exit 1
fi

log "DONE: artifacts in ${STAMP_DIR}"
