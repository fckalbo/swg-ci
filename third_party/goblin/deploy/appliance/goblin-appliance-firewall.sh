#!/usr/bin/env bash
# Host-side appliance firewall + status file (GOBLIN_HOME layout).
set -euo pipefail

ROOT="${GOBLIN_HOME:-}"
if [[ -z "$ROOT" || ! -d "$ROOT" ]]; then
  echo "GOBLIN_HOME must point at the installed Goblin tree (contains control/ and scripts/)" >&2
  exit 1
fi

ROOT_LIB="$(cd "$(dirname "$0")" && pwd)/appliance-host-firewall-lib.sh"
# shellcheck source=appliance-host-firewall-lib.sh
. "$ROOT_LIB"

ENV_FILE="${GOBLIN_ENV_FILE:-/etc/goblin/appliance.env}"
CALLER_PREFIX="${GOBLIN_FIREWALL_CHAIN_PREFIX:-}"
CALLER_BRIDGE="${GOBLIN_SESSION_BRIDGE:-}"
PRINT=0
REMOVE=0
VERIFY=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --print) PRINT=1 ;;
    --remove) REMOVE=1 ;;
    --verify) VERIFY=1 ;;
    *) echo "Usage: $0 [--print|--remove|--verify]" >&2; exit 2 ;;
  esac
  shift
done

if [[ -f "$ENV_FILE" ]]; then
  set -a
  # shellcheck disable=SC1090
  source "$ENV_FILE"
  set +a
fi

if [[ -n "$CALLER_PREFIX" && -n "${GOBLIN_FIREWALL_CHAIN_PREFIX:-}" && "$CALLER_PREFIX" != "${GOBLIN_FIREWALL_CHAIN_PREFIX}" ]]; then
  echo "GOBLIN_FIREWALL_CHAIN_PREFIX mismatch: caller=$CALLER_PREFIX env_file=${GOBLIN_FIREWALL_CHAIN_PREFIX}" >&2
  exit 1
fi
if [[ -n "$CALLER_BRIDGE" && -n "${GOBLIN_SESSION_BRIDGE:-}" && "$CALLER_BRIDGE" != "${GOBLIN_SESSION_BRIDGE}" ]]; then
  echo "GOBLIN_SESSION_BRIDGE mismatch: caller=$CALLER_BRIDGE env_file=${GOBLIN_SESSION_BRIDGE}" >&2
  exit 1
fi

export GOBLIN_ENV_FILE="$ENV_FILE"
PUBLIC_IP="${GOBLIN_PUBLIC_IP:-${SWG_DATA_IP:-}}"
export GOBLIN_BIND_IP="${GOBLIN_BIND_IP:-$PUBLIC_IP}"
export SWG_DATA_IP="${SWG_DATA_IP:-$PUBLIC_IP}"
export GOBLIN_APPLIANCE=1

appliance_host_firewall_paths
STATUS_DIR="$FIREWALL_STATUS_DIR"
STATUS_PATH="$FIREWALL_STATUS_PATH"

if [[ -z "${PYTHON:-}" ]]; then
  PYTHON="${ROOT}/.venv/bin/python"
  [[ -x "$PYTHON" ]] || PYTHON="python3"
fi
export PYTHON
export PYTHONPATH="${PYTHONPATH:-$ROOT}"

if [[ "$REMOVE" == 1 ]]; then
  rm -f "$STATUS_PATH"
  export GOBLIN_BIND_IP="${GOBLIN_BIND_IP:-${GOBLIN_PUBLIC_IP:-${SWG_DATA_IP:-}}}"
  exec bash "${ROOT}/scripts/g0-session-firewall.sh" --remove
fi

if [[ "$PRINT" == 1 ]]; then
  exec bash "${ROOT}/scripts/g0-session-firewall.sh" --print
fi

if [[ -z "${GOBLIN_INTERNAL_BLOCK_SUBNETS:-}" || -z "${GOBLIN_APPLIANCE_HOST_IPS:-}" ]]; then
  echo "GOBLIN_INTERNAL_BLOCK_SUBNETS and GOBLIN_APPLIANCE_HOST_IPS must be set" >&2
  exit 1
fi

if [[ "$VERIFY" == 1 ]]; then
  cd "$ROOT"
  GOBLIN_ENV_FILE="$ENV_FILE" GOBLIN_FIREWALL_HOST_DIR="$STATUS_DIR" "$PYTHON" -m control.firewall --verify
  exit $?
fi

bash "${ROOT}/scripts/g0-session-firewall.sh"

HASH="$(cd "$ROOT" && GOBLIN_ENV_FILE="$ENV_FILE" GOBLIN_FIREWALL_HOST_DIR="$STATUS_DIR" "$PYTHON" -m control.firewall --status-hash)"
mkdir -p "$STATUS_DIR"
printf 'hash=%s\nts=%s\n' "$HASH" "$(date -u +%s)" >"$STATUS_PATH"
chmod 644 "$STATUS_PATH"
echo "wrote $STATUS_PATH"