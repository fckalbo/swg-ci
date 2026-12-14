# Shared host-side appliance firewall environment (sim, systemd, tests, goblin-appliance-firewall.sh).
# shellcheck shell=bash

appliance_require_firewall_host_dir() {
  if [[ -z "${GOBLIN_FIREWALL_HOST_DIR:-}" ]]; then
    echo "GOBLIN_FIREWALL_HOST_DIR must be set for host firewall commands (export or systemd Environment=)" >&2
    return 1
  fi
}

appliance_host_firewall_paths() {
  appliance_require_firewall_host_dir || return 1
  FIREWALL_STATUS_DIR="$GOBLIN_FIREWALL_HOST_DIR"
  FIREWALL_STATUS_PATH="${FIREWALL_STATUS_DIR}/firewall.status"
  export GOBLIN_FIREWALL_STATUS_PATH="$FIREWALL_STATUS_PATH"
}

appliance_sim_host_firewall_env() {
  local sim_env="$1" sim_dir="$2" goblin_home="$3" chain_prefix="$4" session_bridge="$5"
  set -a
  # shellcheck disable=SC1090
  source "$sim_env"
  set +a
  export GOBLIN_HOME="$goblin_home"
  export GOBLIN_ENV_FILE="$sim_env"
  export GOBLIN_FIREWALL_CHAIN_PREFIX="$chain_prefix"
  export GOBLIN_SESSION_BRIDGE="$session_bridge"
  export GOBLIN_FIREWALL_HOST_DIR="$sim_dir/fw"
  export GOBLIN_APPLIANCE=1
  appliance_host_firewall_paths || return 1
  local py="${PYTHON:-}"
  if [[ -z "$py" ]]; then
    py="${goblin_home}/.venv/bin/python"
    [[ -x "$py" ]] || py="python3"
  fi
  export PYTHON="$py"
  export PYTHONPATH="${PYTHONPATH:-$goblin_home}"
}