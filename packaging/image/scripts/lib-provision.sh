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

# W6R-ENVOY-REACH: Docker's networks stay inside 172.16.0.0/12, which the Envoy proxy guard denies. Docker's
# built-in pools end with 192.168.0.0/16: once its 172 pools are used up, swg-network (no fixed subnet) would land
# there, outside the deny list, and Envoy refuses to start. These keep Docker's usual first choices
# (172.17.0.0/16, then 172.18-172.29 as /16s), then /20s from the upper halves of 172.30 and 172.31: 29 networks
# (Docker's default 172 pools give 15), clear of the fixed compose subnets (172.30.0.0/24 goblin sessions,
# 172.31.1.0/28 goblin hop, 172.31.2.0/29 tls-bump, 172.31.3.0/29 ai-guard).
AMASTAN_DOCKER_ADDRESS_POOLS='[{"base": "172.17.0.0/16", "size": 16}, {"base": "172.18.0.0/15", "size": 16}, {"base": "172.20.0.0/14", "size": 16}, {"base": "172.24.0.0/14", "size": 16}, {"base": "172.28.0.0/15", "size": 16}, {"base": "172.30.128.0/17", "size": 20}, {"base": "172.31.128.0/17", "size": 20}]'

# W9-SEC1: a test-gated path (amastan-test-env-vars.list) is honoured only under a valid disposable-VM
# marker (the helper's switch, from the fixed install root, else this file's own source tree). An image
# build runs before /opt/amastan is staged, from /var/lib/amastan-build, and never with the marker: there
# it is always the fixed path. An ignored value is named on stderr. Prints the value.  Args: VAR FIXED
_PROVISION_SELF_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
provision_test_gated_path() {
  local helper
  [[ -n ${!1:-} && ${!1} != "$2" ]] || { printf '%s' "$2"; return 0; }
  for helper in /opt/amastan/scripts/productization/amastan-test-env.sh \
    "$_PROVISION_SELF_DIR/../../../scripts/productization/amastan-test-env.sh"; do
    if [[ -f $helper ]]; then
      # shellcheck source=scripts/productization/amastan-test-env.sh
      (source "$helper" && amastan_test_gated_path "$1" "$2" "${AMASTAN_PROVISION_SCRIPT:-lib-provision}")
      return
    fi
  done
  printf '%s: %s from the environment ignored (no test-env helper): using %s\n' "${AMASTAN_PROVISION_SCRIPT:-lib-provision}" "$1" "$2" >&2
  printf '%s' "$2"
}

# amastan_docker_pin_address_pools [--no-restart]: set "default-address-pools" in Docker's daemon.json
# (/etc/docker/daemon.json; AMASTAN_DOCKER_DAEMON_JSON in a test, test-gated) and leave every other key as it is (an empty
# file is an empty object). Docker is restarted only when the file changed, and never with --no-restart (the
# caller restarts it). A file that is not a JSON object stops the provisioner and is left as it is.
# 00-install-docker.sh runs it on both paths (fresh install, Docker already present).
amastan_docker_pin_address_pools() {
  local path restart=1 rc=0
  path=$(provision_test_gated_path AMASTAN_DOCKER_DAEMON_JSON /etc/docker/daemon.json)
  if [[ ${1:-} == --no-restart ]]; then
    restart=0
  elif (($#)); then
    die "amastan_docker_pin_address_pools: unknown argument '$1'"
  fi
  install -d -m 0755 "$(dirname "$path")"
  python3 -I - "$path" "$AMASTAN_DOCKER_ADDRESS_POOLS" <<'PY' || rc=$?
import json, os, sys
from pathlib import Path

path, pools = Path(sys.argv[1]), json.loads(sys.argv[2])
data, mode = {}, 0o644
if path.exists():
    mode = path.stat().st_mode & 0o7777
    try:
        text = path.read_text(encoding="utf-8")
        data = json.loads(text) if text.strip() else {}
    except ValueError as exc:   # also a file that is not UTF-8
        sys.exit(f"{path} is not valid JSON ({exc}); left as it is")
if not isinstance(data, dict):
    sys.exit(f"{path} is not a JSON object; left as it is")
if data.get("default-address-pools") == pools:
    sys.exit(3)
data["default-address-pools"] = pools
tmp = path.with_name(path.name + ".amastan-new")
tmp.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
os.chmod(tmp, mode)
os.replace(tmp, path)
PY
  case $rc in
    0) echo "${AMASTAN_PROVISION_SCRIPT:-lib-provision}: Docker default-address-pools set in $path" ;;
    3)
      echo "${AMASTAN_PROVISION_SCRIPT:-lib-provision}: Docker default-address-pools already set in $path"
      return 0
      ;;
    *) die "cannot set Docker default-address-pools in $path (see above)" ;;
  esac
  if ((restart)); then
    systemctl restart docker.service 2>/dev/null || amastan_ensure_docker_running
  fi
}