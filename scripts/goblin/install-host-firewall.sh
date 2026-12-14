#!/usr/bin/env bash
# Install vendored Goblin under /opt/goblin and enable session firewall systemd units.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
DEST="/opt/goblin"
SYSTEMD="/etc/systemd/system"
INSTALL_ROOT="${AMASTAN_INSTALL_ROOT:-/opt/amastan}"
FW_DIR="${INSTALL_ROOT}/run/goblin-fw"
# Production render (amastan-priv goblin-render-env) writes appliance.env under
# /etc/amastan/goblin; the units must read that file (the vendored units default to
# /etc/goblin/appliance.env) and write the status where goblin-control mounts it
# (GOBLIN_FIREWALL_HOST_DIR_HOST in the same file).
GOBLIN_ENV_FILE_PATH="${GOBLIN_ENV_FILE:-}"
if [[ -z "${GOBLIN_ENV_FILE_PATH}" ]]; then
  for cand in /etc/amastan/goblin/appliance.env /etc/goblin/appliance.env; do
    if [[ -s "${cand}" ]]; then GOBLIN_ENV_FILE_PATH="${cand}"; break; fi
  done
fi
if [[ -n "${GOBLIN_ENV_FILE_PATH}" ]]; then
  rendered_fw="$(sed -n 's/^GOBLIN_FIREWALL_HOST_DIR_HOST=//p' "${GOBLIN_ENV_FILE_PATH}" | tail -1)"
  [[ -n "${rendered_fw}" ]] && FW_DIR="${rendered_fw}"
fi

if [[ "$(id -u)" -ne 0 ]]; then
  echo "ERROR: install-host-firewall.sh requires root" >&2
  exit 1
fi

mkdir -p "${DEST}"
# .venv is the host Python environment for the firewall scripts (created at
# image build, see packaging/image/scripts/01-install-amastan-host.sh): keep it.
rsync -a --delete \
  --exclude PIN \
  --exclude .venv \
  "${ROOT}/third_party/goblin/" "${DEST}/"

# The firewall unit runs these two things on the host. If either is missing no
# status file is ever written and goblin-control refuses every session with
# 503 firewall_unavailable, so stop here with a clear message instead.
if [[ ! -f "${DEST}/scripts/g0-session-firewall.sh" ]]; then
  echo "ERROR: ${DEST}/scripts/g0-session-firewall.sh is missing (re-vendor Goblin with scripts/goblin/vendor.sh)" >&2
  exit 1
fi
FW_PYTHON="${DEST}/.venv/bin/python"
[[ -x "${FW_PYTHON}" ]] || FW_PYTHON="python3"
if ! "${FW_PYTHON}" -c 'import pydantic_settings, dotenv' >/dev/null 2>&1; then
  echo "ERROR: ${FW_PYTHON} cannot import pydantic_settings/dotenv, which the Goblin host firewall needs." >&2
  echo "       Appliance images create ${DEST}/.venv at build; elsewhere install third_party/goblin/requirements.txt." >&2
  exit 1
fi

for unit in goblin-session-firewall.service goblin-session-firewall.timer goblin-session-firewall-verify.service; do
  install -m 0644 "${DEST}/deploy/appliance/${unit}" "${SYSTEMD}/${unit}"
done

mkdir -p "${FW_DIR}"
chmod 0755 "${FW_DIR}"

for unit in goblin-session-firewall.service goblin-session-firewall-verify.service; do
  dropin="${SYSTEMD}/${unit}.d"
  mkdir -p "${dropin}"
  {
    echo "[Service]"
    if [[ -n "${GOBLIN_ENV_FILE_PATH}" ]]; then
      echo "EnvironmentFile=${GOBLIN_ENV_FILE_PATH}"
      echo "Environment=GOBLIN_ENV_FILE=${GOBLIN_ENV_FILE_PATH}"
    fi
    echo "Environment=GOBLIN_FIREWALL_HOST_DIR=${FW_DIR}"
  } >"${dropin}/firewall-dir.conf"
done

systemctl daemon-reload
systemctl enable goblin-session-firewall.service
systemctl enable goblin-session-firewall.timer
# First boot runs this before the stack exists; amastan-stack-up applies the
# firewall again right after `docker compose up`. Report a failure here, but do
# not stop Setup for it.
if ! systemctl start goblin-session-firewall.service; then
  echo "WARN: goblin-session-firewall.service did not start yet (journalctl -u goblin-session-firewall); it is retried when the stack starts" >&2
fi
systemctl start goblin-session-firewall.timer || true

echo "OK: Goblin host firewall units installed (GOBLIN_HOME=${DEST})"