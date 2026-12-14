#!/usr/bin/env bash
# Pilot access control — IP allowlist via filtered port forwards (no sudo required).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

MODE="${1:-apply}"
PILOT_PORT="${PILOT_LAN_PORT:-8011}"
# Libvirt guests often cannot reach Docker-published :80/:443 on the appliance; forward
# HTTP proxy on a host-bound port (default 8088) to loopback HAProxy instead.
PROXY_PORT="${PILOT_PROXY_LAN_PORT:-8088}"
PROXY_TARGET_PORT="${PILOT_PROXY_TARGET_PORT:-80}"
KEYCLOAK_PORT="${PILOT_KEYCLOAK_PORT:-8090}"
ALLOW_FILE="${PILOT_ALLOW_FILE:-${ROOT}/config/pilot-allowlist.txt}"
FORWARD_PY="${ROOT}/scripts/appliance/lab-port-forward.py"

start_forward() {
  local port="$1" target_port="$2" label="$3"
  local log="${HOME}/lab-port-forward-${port}.log"
  pkill -f "lab-port-forward.py --port ${port}" 2>/dev/null || true
  sleep 1
  nohup python3 "${FORWARD_PY}" --port "${port}" --target-port "${target_port}" \
    --allow-file "${ALLOW_FILE}" >>"${log}" 2>&1 &
  sleep 2
  if pgrep -f "lab-port-forward.py --port ${port}" >/dev/null; then
    echo "OK: filtered forward :${port} -> 127.0.0.1:${target_port} (${label})"
  else
    echo "FAIL: forward :${port} did not start — see ${log}" >&2
    return 1
  fi
}

try_iptables() {
  # F-133: password on sudo stdin (never echo … | sudo -S).
  [[ -n "${SWG_SUDO_PASS:-}" ]] && sudo -S true <<<"${SWG_SUDO_PASS}" 2>/dev/null
}

verify_app() {
  local ok=0 fail=0
  [[ -f "$ALLOW_FILE" ]] && echo "PASS: allowlist $ALLOW_FILE" && ok=$((ok + 1)) || { echo "FAIL: missing $ALLOW_FILE" >&2; fail=$((fail + 1)); }
  if pgrep -f "lab-port-forward.py --port ${PILOT_PORT}" >/dev/null; then
    echo "PASS: filtered forward :${PILOT_PORT} running"
    ok=$((ok + 1))
  else
    echo "FAIL: no forward on :${PILOT_PORT}" >&2
    fail=$((fail + 1))
  fi
  if pgrep -f "lab-port-forward.py --port ${PROXY_PORT}" >/dev/null; then
    echo "PASS: filtered proxy forward :${PROXY_PORT} -> :${PROXY_TARGET_PORT}"
    ok=$((ok + 1))
  else
    echo "FAIL: no proxy forward on :${PROXY_PORT}" >&2
    fail=$((fail + 1))
  fi
  echo "WARN: :${KEYCLOAK_PORT} Keycloak — use Admin UI :5173 for pilot login"
  echo "==> verify summary ok=$ok fail=$fail"
  [[ "$fail" -eq 0 ]]
}

apply_app() {
  [[ -f "$ALLOW_FILE" ]] || { echo "FAIL: missing $ALLOW_FILE" >&2; exit 1; }
  chmod +x "$FORWARD_PY" 2>/dev/null || true
  start_forward "$PILOT_PORT" 8010 "pilot API"
  start_forward "$PROXY_PORT" "$PROXY_TARGET_PORT" "HTTP proxy (WinVM -> HAProxy)"
}

case "$MODE" in
  apply)
    if try_iptables && [[ -x "${ROOT}/scripts/appliance/ensure-pilot-firewall-iptables.sh" ]]; then
      if SWG_SUDO_PASS="${SWG_SUDO_PASS}" "${ROOT}/scripts/appliance/ensure-pilot-firewall-iptables.sh" apply; then
        exit 0
      fi
    fi
    echo "NOTE: app-level allowlist forwards (sudo unavailable)"
    apply_app
    ;;
  verify) verify_app ;;
  *) echo "usage: $0 apply|verify" >&2; exit 2 ;;
esac
