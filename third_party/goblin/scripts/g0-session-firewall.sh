#!/usr/bin/env bash
# Idempotent session egress firewall for the Goblin session bridge.
# Rules come from: python -m control.firewall (single source of truth).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

PREFIX="${GOBLIN_FIREWALL_CHAIN_PREFIX:-GOBLIN-SESSIONS}"
CHAIN_FWD="${PREFIX}-FWD"
CHAIN_IN="${PREFIX}-IN"
BRIDGE="${GOBLIN_SESSION_BRIDGE:-goblin-sess0}"
SUBNET="${GOBLIN_SESSION_SUBNET:-172.30.0.0/24}"
BIND_IP="${GOBLIN_BIND_IP:-}"
TURN=0
REMOVE=0
PRINT=0

usage() {
  echo "Usage: $0 [--print] [--remove]" >&2
  exit 2
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --print) PRINT=1 ;;
    --remove) REMOVE=1 ;;
    -h|--help) usage ;;
    *) echo "unknown arg: $1" >&2; usage ;;
  esac
  shift
done

if [[ "$BIND_IP" == "192.168.122.78" || "$BIND_IP" == "192.168.122.79" || "$BIND_IP" == "0.0.0.0" ]]; then
  echo "refusing bind IP $BIND_IP" >&2
  exit 1
fi

if [[ -f "$ROOT/.env" ]]; then
  set -a
  # shellcheck disable=SC1091
  source "$ROOT/.env"
  set +a
fi

if [[ -z "$BIND_IP" ]]; then
  if [[ -f "$ROOT/.env" ]]; then
    BIND_IP="$(grep -E '^GOBLIN_BIND_IP=' "$ROOT/.env" | head -1 | cut -d= -f2- | tr -d '"' || true)"
  fi
fi
if [[ -z "$BIND_IP" ]]; then
  echo "set GOBLIN_BIND_IP or pass via .env" >&2
  exit 1
fi

if [[ -n "${GOBLIN_TURN_URL:-}" ]]; then
  TURN=1
elif [[ -f "$ROOT/.env" ]] && grep -qE '^GOBLIN_TURN_URL=.+' "$ROOT/.env"; then
  TURN=1
fi

if [[ -n "${PYTHON:-}" && -x "${PYTHON}" ]]; then
  :
elif [[ -x "${ROOT}/.venv/bin/python" ]]; then
  PYTHON="${ROOT}/.venv/bin/python"
else
  PYTHON="python3"
fi

PROXY_IP="${GOBLIN_PROXY_IP:-}"
PROXY_ARGS=()
if [[ "${GOBLIN_PROXY_ENABLED:-}" == "true" || "${GOBLIN_PROXY_ENABLED:-}" == "1" || "${GOBLIN_PROXY_ENABLED:-}" == "yes" ]]; then
  PROXY_ARGS=(--proxy-ip "${PROXY_IP:-172.30.0.2}")
fi
# F-018: standalone path previously dropped the data-proxy ACCEPT; always forward when set.
DATA_PROXY_IP="${GOBLIN_DATA_PROXY_IP:-}"

emit_rules() {
  export PYTHONPATH="${ROOT}${PYTHONPATH:+:$PYTHONPATH}"
  if [[ -n "${GOBLIN_ENV_FILE:-}" && -f "${GOBLIN_ENV_FILE}" ]]; then
    export GOBLIN_APPLIANCE="${GOBLIN_APPLIANCE:-1}"
    "$PYTHON" -m control.firewall --print
    return
  fi
  if [[ "${GOBLIN_APPLIANCE:-}" == "1" ]]; then
    "$PYTHON" -m control.firewall --print
    return
  fi
  local cmd=(
    "$PYTHON" -m control.firewall
    --print
    --subnet "$SUBNET"
    --bridge "$BRIDGE"
    --bind-ip "$BIND_IP"
    --chain-prefix "$PREFIX"
  )
  [[ "$TURN" == 1 ]] && cmd+=(--turn)
  if ((${#PROXY_ARGS[@]})); then cmd+=("${PROXY_ARGS[@]}"); fi
  if [[ -n "$DATA_PROXY_IP" ]]; then
    cmd+=(--data-proxy-ip "$DATA_PROXY_IP")
  fi
  IFS=',' read -r -a _blk_cidr <<<"${GOBLIN_INTERNAL_BLOCK_SUBNETS:-}"
  for c in "${_blk_cidr[@]}"; do
    [[ -n "$c" ]] && cmd+=(--block-cidr "$c")
  done
  IFS=',' read -r -a _blk_host <<<"${GOBLIN_APPLIANCE_HOST_IPS:-}"
  for h in "${_blk_host[@]}"; do
    [[ -n "$h" ]] && cmd+=(--block-host "$h")
  done
  "${cmd[@]}"
}

iptables_cmd() {
  if command -v sudo >/dev/null 2>&1; then
    sudo -n iptables "$@"
  else
    iptables "$@"
  fi
}

ensure_chain() {
  local chain="$1"
  if ! iptables_cmd -S "$chain" >/dev/null 2>&1; then
    iptables_cmd -N "$chain"
  fi
}

flush_chain() {
  local chain="$1"
  if iptables_cmd -S "$chain" >/dev/null 2>&1; then
    iptables_cmd -F "$chain"
  fi
}

delete_chain() {
  local chain="$1"
  if iptables_cmd -S "$chain" >/dev/null 2>&1; then
    iptables_cmd -F "$chain"
    iptables_cmd -X "$chain"
  fi
}

add_rule() {
  local args=("$@")
  if [[ "${args[0]:-}" != "-A" ]]; then
    echo "unexpected rule prefix: $*" >&2
    exit 1
  fi
  local chain="${args[1]}"
  local rest=("${args[@]:2}")
  if iptables_cmd -C "$chain" "${rest[@]}" 2>/dev/null; then
    return 0
  fi
  iptables_cmd -A "$chain" "${rest[@]}"
}

rule_present() {
  local chain="$1"
  shift
  iptables_cmd -C "$chain" "$@" 2>/dev/null
}

ensure_jump() {
  local table_chain="$1"
  shift
  local target="$1"
  shift
  local args=("$@")
  if iptables_cmd -C "$table_chain" "${args[@]}" -j "$target" 2>/dev/null; then
    return 0
  fi
  iptables_cmd -I "$table_chain" "${args[@]}" -j "$target"
}

remove_jump() {
  local table_chain="$1"
  local target="$2"
  shift 2
  local args=("$@")
  while iptables_cmd -C "$table_chain" "${args[@]}" -j "$target" 2>/dev/null; do
    iptables_cmd -D "$table_chain" "${args[@]}" -j "$target"
  done
}

capture_rules_or_die() {
  local rules
  if ! rules="$(emit_rules 2>&1)"; then
    echo "rule generator failed: $rules" >&2
    exit 1
  fi
  if [[ -z "${rules//[[:space:]]/}" ]]; then
    echo "rule generator returned no lines" >&2
    exit 1
  fi
  printf '%s\n' "$rules"
}

verify_rules_applied() {
  while IFS= read -r line; do
    [[ -z "$line" ]] && continue
    # shellcheck disable=SC2206
    local parts=($line)
    if [[ "${parts[0]:-}" != "-A" ]]; then
      echo "bad generated rule: $line" >&2
      exit 1
    fi
    local chain="${parts[1]}"
    local rest=("${parts[@]:2}")
    if ! rule_present "$chain" "${rest[@]}"; then
      echo "verification failed, rule not in iptables: $line" >&2
      exit 1
    fi
  done
}

if [[ "$PRINT" == 1 ]]; then
  capture_rules_or_die
  exit 0
fi

if [[ "$REMOVE" == 1 ]]; then
  remove_jump DOCKER-USER "$CHAIN_FWD" -i "$BRIDGE"
  remove_jump INPUT "$CHAIN_IN" -i "$BRIDGE"
  delete_chain "$CHAIN_FWD"
  delete_chain "$CHAIN_IN"
  exit 0
fi

RULE_LINES="$(capture_rules_or_die)"

ensure_chain "$CHAIN_FWD"
ensure_chain "$CHAIN_IN"
flush_chain "$CHAIN_FWD"
flush_chain "$CHAIN_IN"

while IFS= read -r line; do
  [[ -z "$line" ]] && continue
  # shellcheck disable=SC2206
  parts=($line)
  add_rule "${parts[@]}"
done <<<"$RULE_LINES"

ensure_jump DOCKER-USER "$CHAIN_FWD" -i "$BRIDGE"
ensure_jump INPUT "$CHAIN_IN" -i "$BRIDGE"

printf '%s\n' "$RULE_LINES" | verify_rules_applied

UNIT_INSTALLED=no
UNIT_PATH="/etc/systemd/system/goblin-session-firewall.service"
if [[ "${INSTALL_UNIT:-0}" == 1 ]]; then
  unit_body="$(cat <<EOF
[Unit]
Description=Goblin session egress firewall
After=docker.service
PartOf=docker.service

[Service]
Type=oneshot
RemainAfterExit=yes
WorkingDirectory=${ROOT}
EnvironmentFile=-${ROOT}/.env
ExecStart=${ROOT}/scripts/g0-session-firewall.sh
ExecReload=${ROOT}/scripts/g0-session-firewall.sh
ExecStop=${ROOT}/scripts/g0-session-firewall.sh --remove

[Install]
WantedBy=multi-user.target
EOF
)"
  if ! printf '%s\n' "$unit_body" | sudo -n tee "$UNIT_PATH" >/dev/null; then
    echo "failed to write systemd unit at $UNIT_PATH (sudo -n tee)" >&2
    exit 1
  fi
  sudo -n systemctl daemon-reload
  sudo -n systemctl enable goblin-session-firewall.service
  sudo -n systemctl start goblin-session-firewall.service
  if ! sudo -n systemctl is-active --quiet goblin-session-firewall.service; then
    echo "goblin-session-firewall.service is not active after start" >&2
    sudo -n systemctl status goblin-session-firewall.service --no-pager >&2 || true
    exit 1
  fi
  UNIT_INSTALLED=yes
fi

echo "installed chains $CHAIN_FWD and $CHAIN_IN for bridge $BRIDGE subnet $SUBNET (systemd unit: $UNIT_INSTALLED)"