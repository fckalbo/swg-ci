#!/usr/bin/env bash
# Publish sidecar pilot/admin API on LAN for WinVM01 agent enroll (8011 -> 127.0.0.1:8010).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
LAB_IP="${SWG_LAB_IP:-192.168.122.79}"
APPLIANCE="${SWG_APPLIANCE:-${LAB_IP}}"
LAN_PORT="${PILOT_LAN_PORT:-8011}"
TARGET_PORT="${PILOT_TARGET_PORT:-8010}"
SSH_USER="${SWG_SSH_USER:-swg}"

ALLOW_FILE="${ROOT}/config/pilot-allowlist.txt"
if [[ ! -f "${ALLOW_FILE}" ]] || ! grep -vE '^[[:space:]]*(#|$)' "${ALLOW_FILE}" | grep -q .; then
  echo "FAIL: ${ALLOW_FILE} missing or has no allow entries (fail-closed)" >&2
  exit 1
fi
# Best-effort host firewall drop for non-allowlisted sources
if [[ -x "${ROOT}/scripts/appliance/ensure-pilot-firewall-iptables.sh" ]]; then
  "${ROOT}/scripts/appliance/ensure-pilot-firewall-iptables.sh" || echo "WARN: iptables allowlist not applied" >&2
fi

check_health() {
  curl -sf --max-time 5 "http://${LAB_IP}:${LAN_PORT}/health" >/dev/null 2>&1
}

start_local() {
  local log="${HOME}/lab-port-forward.log"
  local forward_py="${ROOT}/scripts/appliance/lab-port-forward.py"
  if ss -ltn | grep -qE ":${LAN_PORT} .*0.0.0.0"; then
    if curl -sf --max-time 3 "http://127.0.0.1:${LAN_PORT}/health" >/dev/null; then
      return 0
    fi
    pkill -f "lab-port-forward.py --port ${LAN_PORT}" 2>/dev/null || true
    sleep 1
  fi
  nohup python3 "${forward_py}" --port "${LAN_PORT}" --target-port "${TARGET_PORT}" \
    --allow-file "${ROOT}/config/pilot-allowlist.txt" >>"${log}" 2>&1 &
  sleep 2
  curl -sf --max-time 5 "http://127.0.0.1:${LAN_PORT}/health" >/dev/null
}

start_remote() {
  ssh -o BatchMode=yes "${SSH_USER}@${APPLIANCE}" bash -s <<EOF
set -euo pipefail
LAN_PORT="${LAN_PORT}"
TARGET_PORT="${TARGET_PORT}"
LOG="\${HOME}/lab-port-forward.log"
FORWARD_PY="\${HOME}/swg-project/scripts/appliance/lab-port-forward.py"
if ss -ltn | grep -qE ":\${LAN_PORT} .*0.0.0.0"; then
  if curl -sf --max-time 3 "http://127.0.0.1:\${LAN_PORT}/health" >/dev/null; then
    exit 0
  fi
  pkill -f "lab-port-forward.py --port \${LAN_PORT}" 2>/dev/null || true
  sleep 1
fi
nohup python3 "\${FORWARD_PY}" --port "\${LAN_PORT}" --target-port "\${TARGET_PORT}" \
  --allow-file "\${HOME}/swg-project/config/pilot-allowlist.txt" >>"\${LOG}" 2>&1 &
sleep 2
curl -sf --max-time 5 "http://127.0.0.1:\${LAN_PORT}/health" >/dev/null
EOF
}

if check_health; then
  echo "OK: pilot LAN forward already up (${LAB_IP}:${LAN_PORT} -> 127.0.0.1:${TARGET_PORT})"
  exit 0
fi

if [[ "$APPLIANCE" == "127.0.0.1" || "$APPLIANCE" == "localhost" ]] || \
   { curl -sf --max-time 2 "http://127.0.0.1:8010/health" >/dev/null 2>&1; }; then
  if start_local; then
    echo "OK: pilot API http://${LAB_IP}:${LAN_PORT} -> 127.0.0.1:${TARGET_PORT}"
    exit 0
  fi
else
  if start_remote; then
    if check_health; then
      echo "OK: pilot API http://${LAB_IP}:${LAN_PORT} -> 127.0.0.1:${TARGET_PORT} (via ${APPLIANCE})"
      exit 0
    fi
  fi
fi

echo "FAIL: pilot LAN forward did not start on ${APPLIANCE}" >&2
exit 1
