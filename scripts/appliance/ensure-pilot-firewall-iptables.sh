#!/usr/bin/env bash
# Optional iptables IP allowlist (requires sudo). Used when SWG_SUDO_PASS works.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

MODE="${1:-apply}"
PILOT_PORT="${PILOT_LAN_PORT:-8011}"
KEYCLOAK_PORT="${PILOT_KEYCLOAK_PORT:-8090}"
ALLOW_FILE="${PILOT_ALLOW_FILE:-${ROOT}/config/pilot-allowlist.txt}"
MARKER="swg-pilot-firewall"

sudo_ipt() {
  # F-133: password on sudo stdin (never echo … | sudo -S).
  sudo -S iptables "$@" <<<"${SWG_SUDO_PASS}" 2>/dev/null
}

load_allowlist() {
  local ips=()
  if [[ -n "${PILOT_ALLOW_IPS:-}" ]]; then
    IFS=',' read -ra ips <<<"${PILOT_ALLOW_IPS}"
  elif [[ -f "$ALLOW_FILE" ]]; then
    while IFS= read -r line || [[ -n "$line" ]]; do
      line="${line%%#*}"
      line="$(echo "$line" | xargs)"
      [[ -n "$line" ]] && ips+=("$line")
    done <"$ALLOW_FILE"
  fi
  printf '%s\n' "${ips[@]}"
}

rule_comment() { echo "$MARKER: $1"; }

apply_input_8011() {
  mapfile -t ALLOW < <(load_allowlist)
  for ip in "${ALLOW[@]}"; do
    sudo_ipt -I INPUT -p tcp -s "$ip" --dport "$PILOT_PORT" -j ACCEPT -m comment --comment "$(rule_comment allow-8011-${ip})" || return 1
  done
  sudo_ipt -A INPUT -p tcp --dport "$PILOT_PORT" -j DROP -m comment --comment "$(rule_comment drop-8011)" || return 1
  echo "OK: iptables INPUT :${PILOT_PORT}"
}

apply_docker_user_8090() {
  mapfile -t ALLOW < <(load_allowlist)
  sudo_ipt -N DOCKER-USER 2>/dev/null || true
  for ip in "${ALLOW[@]}"; do
    sudo_ipt -I DOCKER-USER 1 -p tcp -s "$ip" --dport "$KEYCLOAK_PORT" -j RETURN -m comment --comment "$(rule_comment allow-8090-${ip})" || return 1
  done
  sudo_ipt -I DOCKER-USER -p tcp --dport "$KEYCLOAK_PORT" -j DROP -m comment --comment "$(rule_comment drop-8090)" || return 1
  echo "OK: iptables DOCKER-USER :${KEYCLOAK_PORT}"
}

case "$MODE" in
  apply)
    apply_input_8011
    apply_docker_user_8090
    ;;
  *) echo "usage: $0 apply" >&2; exit 2 ;;
esac
