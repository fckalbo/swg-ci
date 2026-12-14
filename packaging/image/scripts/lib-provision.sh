#!/usr/bin/env bash
# Shared helpers for Packer shell provisioners (sourced, not executed).
set -euo pipefail

die() { echo "${AMASTAN_PROVISION_SCRIPT:-lib-provision}: $*" >&2; exit 1; }

AMASTAN_APT_OPTS=(-o DPkg::Lock::Timeout=120)

amastan_provision_tty() {
  local msg=$1
  if [[ -w /dev/ttyS0 ]]; then
    printf '%s\n' "$msg" >/dev/ttyS0 2>/dev/null || true
  fi
}

amastan_provision_begin() {
  amastan_provision_tty "amastan-provision: ${AMASTAN_PROVISION_SCRIPT:-$0} start"
}

amastan_provision_end() {
  amastan_provision_tty "amastan-provision: ${AMASTAN_PROVISION_SCRIPT:-$0} end"
}

amastan_apt_get() {
  apt-get "${AMASTAN_APT_OPTS[@]}" "$@"
}

amastan_ensure_docker_running() {
  if command -v systemctl >/dev/null 2>&1; then
    systemctl enable docker.service 2>/dev/null || true
    if ! systemctl is-active --quiet docker.service 2>/dev/null; then
      systemctl start docker.service
    fi
  fi
}