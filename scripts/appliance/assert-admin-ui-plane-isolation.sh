#!/usr/bin/env bash
# Refuse deploy when HTTPS Admin UI would collide with the data-plane :8443 role.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck disable=SC1091
source "${ROOT}/scripts/appliance/lib-runtime-env.sh"

SCHEME="$(amastan_admin_ui_scheme)"
MGMT="$(amastan_read_public_env_key SWG_MGMT_IP)"
DATA="$(amastan_read_public_env_key SWG_DATA_IP)"

if [[ "${SCHEME}" != "https" ]]; then
  exit 0
fi

if [[ -z "${MGMT}" || -z "${DATA}" ]]; then
  echo "ERROR: SWG_MGMT_IP and SWG_DATA_IP required when ADMIN_UI_SCHEME=https" >&2
  exit 2
fi

if [[ "${MGMT}" == "${DATA}" ]]; then
  echo "ERROR: SWG_MGMT_IP and SWG_DATA_IP must differ when ADMIN_UI_SCHEME=https (got ${MGMT})" >&2
  exit 2
fi

escaped_data="$(printf '%s' "${DATA}" | sed 's/[.[\^$*|+?(){}]/\\&/g')"
if docker ps --format '{{.Names}} {{.Ports}}' 2>/dev/null | grep -E "${escaped_data}.*:8443" | grep -qi admin; then
  echo "ERROR: Admin UI published on data address ${DATA}:8443" >&2
  exit 2
fi

if ! docker ps --format '{{.Names}} {{.Ports}}' 2>/dev/null | grep -E "${escaped_data}.*:8443" | grep -qi haproxy; then
  echo "WARN: data ${DATA}:8443 not listed on haproxy yet (pre-admin-ui or still starting)" >&2
fi

echo "OK: Admin UI HTTPS uses management ${MGMT}:8443; data ${DATA}:8443 remains agent control plane"
