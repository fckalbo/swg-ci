#!/usr/bin/env bash
# N5 honest naming / stubs — ForceCommand-safe.
# Recreate admin-ui only, drop DebuggingServer, prove EMAIL_FAIL_OPEN_ENABLED=0.
# Does not run full HA. Does not set FAIL_OPEN or EMAIL_FAIL_OPEN_ENABLED.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"

HA_COMPOSE=(
  docker compose -p swg-project
  -f docker-compose.yml
  -f docker-compose.no-gpu.local.yml
  -f docker-compose.stabilization.yml
  -f compose/archive/docker-compose.email.yml
  -f compose/archive/docker-compose.ha-data.yml
  -f docker-compose.lab-appliance.yml
  --profile appliance --profile ha --profile ha-redundant --profile email
)

SIDECAR="${SIDECAR_CONTAINER:-swg-project-sidecar-a-1}"
INGESTER="${EMAIL_INGESTER_CONTAINER:-swg-project-email-ingester-1}"

if [[ -f "${ROOT}/config/dynamic/appliance-lan-ip.env" ]]; then
  set -a
  # shellcheck disable=SC1091
  source "${ROOT}/config/dynamic/appliance-lan-ip.env" || true
  set +a
fi
if [[ -f "${ROOT}/.env" ]]; then
  set -a
  # shellcheck disable=SC1091
  source "${ROOT}/.env" || true
  set +a
fi

container_env() {
  local name="$1" key="$2"
  docker inspect "${name}" --format '{{range .Config.Env}}{{println .}}{{end}}' 2>/dev/null \
    | sed -n "s/^${key}=//p" | head -1 || true
}

if [[ -z "${ADMIN_DEV_PASSWORD:-}" ]]; then
  ADMIN_DEV_PASSWORD="$(container_env "${SIDECAR}" ADMIN_DEV_PASSWORD)"
fi
if [[ -z "${ADMIN_PASSWORD_HASH:-}" ]]; then
  ADMIN_PASSWORD_HASH="$(container_env "${SIDECAR}" ADMIN_PASSWORD_HASH)"
fi
[[ -n "${ADMIN_DEV_PASSWORD:-}" ]] && export ADMIN_DEV_PASSWORD
[[ -n "${ADMIN_PASSWORD_HASH:-}" ]] && export ADMIN_PASSWORD_HASH
if [[ -z "${ADMIN_DEV_PASSWORD:-}" || -z "${ADMIN_PASSWORD_HASH:-}" ]]; then
  echo "ERROR: ADMIN_DEV_PASSWORD or ADMIN_PASSWORD_HASH empty (needed for compose interpolate; not printed)" >&2
  exit 1
fi
echo "preflight: ADMIN_DEV_PASSWORD=set ADMIN_PASSWORD_HASH=set (from sidecar inspect / .env; values not printed)"

section() { printf '\n======== %s ========\n' "$1"; }

section "compose profiles for mail-processing-sidecar (must not include appliance)"
SERVICES="$("${HA_COMPOSE[@]}" config --services)"
echo "${SERVICES}" | grep -E 'mail-processing|email-ingester' || echo "(no mail-processing/email-ingester lines in config --services)"
if echo "${SERVICES}" | grep -qx 'mail-processing-sidecar'; then
  echo "FAIL: mail-processing-sidecar still rendered for appliance/ha/email profiles" >&2
  exit 1
fi
if ! echo "${SERVICES}" | grep -qx 'email-ingester'; then
  echo "FAIL: email-ingester missing from rendered profiles (must keep)" >&2
  exit 1
fi
echo "PASS: DebuggingServer not in appliance profile set; email-ingester still rendered"

section "stop DebuggingServer if running (keep email-ingester)"
docker ps -a --filter name=mail-processing-sidecar --format '{{.Names}} {{.Status}} {{.Image}}' || true
docker rm -f swg-project-mail-processing-sidecar-1 2>/dev/null || true
docker ps -a --filter name=mail-processing-sidecar --format '{{.Names}}' | while read -r n; do
  [[ -n "${n}" ]] && docker rm -f "${n}" || true
done
echo "email-ingester after DebuggingServer removal:"
docker ps --filter name=email-ingester --format '{{.Names}} {{.Status}} {{.Ports}}' || true
if ! docker ps --filter name=email-ingester --filter status=running --format '{{.Names}}' | grep -q email-ingester; then
  echo "WARN: email-ingester is not running (kept in compose; not started by this script)" >&2
fi

section "EMAIL_FAIL_OPEN_ENABLED on sidecar-a (must be 0; do not flip)"
echo -n "EMAIL_FAIL_OPEN_ENABLED="
docker exec "${SIDECAR}" printenv EMAIL_FAIL_OPEN_ENABLED || echo "(unset)"
echo -n "EMAIL_FAIL_OPEN="
docker exec "${SIDECAR}" printenv EMAIL_FAIL_OPEN || echo "(unset)"
echo -n "FAIL_OPEN="
docker exec "${SIDECAR}" printenv FAIL_OPEN || echo "(unset)"
echo "--- all FAIL_OPEN* on sidecar-a ---"
docker exec "${SIDECAR}" sh -c 'printenv | grep -E "FAIL_OPEN" | sort' || true
echo "--- EMAIL_FAIL_OPEN_ENABLED on email-ingester (evidence only; no write) ---"
echo -n "ingester EMAIL_FAIL_OPEN_ENABLED="
docker exec "${INGESTER}" printenv EMAIL_FAIL_OPEN_ENABLED 2>/dev/null || echo "(container missing or unset)"

FO="$(docker exec "${SIDECAR}" printenv EMAIL_FAIL_OPEN_ENABLED 2>/dev/null || true)"
if [[ "${FO}" == "0" ]]; then
  echo "PASS: sidecar-a EMAIL_FAIL_OPEN_ENABLED=0"
else
  echo "WARN: sidecar-a EMAIL_FAIL_OPEN_ENABLED=${FO:-unset} (expected 0). Not flipping." >&2
fi

section "rebuild admin-ui only (no full HA)"
"${HA_COMPOSE[@]}" build admin-ui
"${HA_COMPOSE[@]}" up -d --no-deps --force-recreate admin-ui

section "post-recreate docker ps (admin-ui / email / mail-processing)"
docker ps -a --filter name=swg-project-admin-ui --filter name=email-ingester --filter name=mail-processing --format '{{.Names}} {{.Status}} {{.Ports}}'

section "re-verify EMAIL_FAIL_OPEN_ENABLED after admin-ui recreate (must still be 0)"
echo -n "EMAIL_FAIL_OPEN_ENABLED="
FO2="$(docker exec "${SIDECAR}" printenv EMAIL_FAIL_OPEN_ENABLED 2>/dev/null || true)"
echo "${FO2:-unset}"
if [[ "${FO2}" != "0" ]]; then
  echo "FAIL: sidecar-a EMAIL_FAIL_OPEN_ENABLED=${FO2:-unset} (expected 0). Did not set it." >&2
  exit 1
fi
echo "PASS: sidecar-a EMAIL_FAIL_OPEN_ENABLED=0"
echo "done"
