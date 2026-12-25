# shellcheck shell=bash
# Shared test-env policy (sourced by lib-disposable-vm-guard.sh).

# Production paths (never taken from environment unless test overrides are active).
readonly _AMASTAN_PROD_DISPOSABLE_MARKER=/etc/amastan/disposable-vm-test
readonly _AMASTAN_PROD_LAB_MARKER=/etc/amastan/lab-appliance
readonly _AMASTAN_PROD_IMAGE_BUILD_MARKER=/etc/amastan/image-build-in-progress
readonly _AMASTAN_PROD_IMAGE_BUILD_HOSTNAME=amastan
readonly _AMASTAN_PROD_INSTALL_ROOT=/opt/amastan

amastan__marker_file_valid() {
  local p=$1
  [[ -e $p ]] || return 1
  [[ -L $p ]] && return 1
  [[ -f $p ]] || return 1
  local uid mode
  read -r uid mode < <(stat -c '%u %a' "$p" 2>/dev/null || echo "x x")
  [[ $uid == 0 ]] || return 1
  [[ $uid =~ ^[0-9]+$ ]] || return 1
  [[ $mode =~ ^[0-9]+$ ]] || return 1
  if (( (8#$mode & 8#022) != 0 )); then
    return 1
  fi
  if (( (8#$mode & 8#777) > 8#644 )); then
    return 1
  fi
  return 0
}

amastan_prod_disposable_marker_valid() {
  [[ -f $_AMASTAN_PROD_LAB_MARKER ]] && return 1
  amastan__marker_file_valid "$_AMASTAN_PROD_DISPOSABLE_MARKER"
}

amastan_image_build_marker_valid_at() {
  local p=$1
  [[ -e $p ]] || return 1
  [[ -L $p ]] && return 1
  [[ -f $p ]] || return 1
  [[ -f $_AMASTAN_PROD_LAB_MARKER ]] && return 1
  [[ -e $_AMASTAN_PROD_DISPOSABLE_MARKER ]] && return 1
  local uid mode size
  read -r uid mode size < <(stat -c '%u %a %s' "$p" 2>/dev/null || echo "x x x")
  [[ $uid == 0 ]] || return 1
  [[ $mode == 600 ]] || return 1
  [[ "${size:-0}" -gt 0 ]] || return 1
  return 0
}

# Honour AMASTAN_* path overrides only with a valid disposable-vm marker at the production path (S1).
amastan_test_env_overrides_active() {
  amastan_prod_disposable_marker_valid
}
# Ruling W9-1 GATE-BEFORE-SOURCE: the switch and what it calls cannot be redefined once sourced
# (a redefinition fails; under set -e the shell stops). Sourced once per shell, or in a subshell.
readonly -f amastan__marker_file_valid amastan_prod_disposable_marker_valid amastan_test_env_overrides_active

# W9-SEC1: a test-gated value (amastan-test-env-vars.list) for a reader without a gate of its own:
# VAR's value only while test overrides are active, else FIXED; an ignored value is named on stderr
# as "TAG: VAR from the environment ignored". Prints the value.  Args: VAR FIXED TAG
amastan_test_gated_path() {
  local var=$1 fixed=$2 tag=$3 val=${!1:-}
  if [[ -n $val && $val != "$fixed" ]]; then
    if amastan_test_env_overrides_active; then
      printf '%s' "$val"
      return 0
    fi
    printf '%s: %s from the environment ignored (no disposable-VM marker): using %s\n' "$tag" "$var" "$fixed" >&2
  fi
  printf '%s' "$fixed"
}
readonly -f amastan_test_gated_path

amastan_init_marker_paths() {
  DISPOSABLE_VM_MARKER=$_AMASTAN_PROD_DISPOSABLE_MARKER
  LAB_APPLIANCE_MARKER=$_AMASTAN_PROD_LAB_MARKER
  IMAGE_BUILD_MARKER=$_AMASTAN_PROD_IMAGE_BUILD_MARKER
  IMAGE_BUILD_HOSTNAME=$_AMASTAN_PROD_IMAGE_BUILD_HOSTNAME
  if amastan_test_env_overrides_active; then
    DISPOSABLE_VM_MARKER="${AMASTAN_DISPOSABLE_VM_MARKER:-$DISPOSABLE_VM_MARKER}"
    LAB_APPLIANCE_MARKER="${AMASTAN_LAB_APPLIANCE_MARKER:-$LAB_APPLIANCE_MARKER}"
    IMAGE_BUILD_MARKER="${AMASTAN_IMAGE_BUILD_MARKER:-$IMAGE_BUILD_MARKER}"
    IMAGE_BUILD_HOSTNAME="${AMASTAN_IMAGE_BUILD_HOSTNAME:-$IMAGE_BUILD_HOSTNAME}"
  fi
}

amastan_init_marker_paths

amastan_disposable_marker_valid() {
  local p=$DISPOSABLE_VM_MARKER
  [[ -f $LAB_APPLIANCE_MARKER ]] && return 1
  amastan__marker_file_valid "$p"
}

amastan_image_build_marker_valid() {
  amastan_image_build_marker_valid_at "$_AMASTAN_PROD_IMAGE_BUILD_MARKER"
}

amastan_image_build_active() {
  [[ ${AMASTAN_IMAGE_BUILD:-0} == 1 ]] || return 1
  amastan_image_build_marker_valid || return 1
  [[ "${AMASTAN_IMAGE_BUILD_HOSTNAME_ACTUAL:-$(hostname 2>/dev/null || echo)}" == \
    "${AMASTAN_IMAGE_BUILD_HOSTNAME:-$_AMASTAN_PROD_IMAGE_BUILD_HOSTNAME}" ]] || return 1
  return 0
}

amastan_resolve_install_root() {
  local explicit=${1:-}
  if [[ -n $explicit ]]; then
    printf '%s' "$explicit"
    return 0
  fi
  if amastan_test_env_overrides_active; then
    printf '%s' "${AMASTAN_INSTALL_ROOT:-$_AMASTAN_PROD_INSTALL_ROOT}"
  else
    printf '%s' "$_AMASTAN_PROD_INSTALL_ROOT"
  fi
}

amastan_strip_test_gated_env() {
  local list="${1:-}"
  [[ -n $list && -r $list ]] || return 0
  local v
  while IFS= read -r v || [[ -n $v ]]; do
    v=${v%%#*}
    v=$(echo "$v" | tr -d '[:space:]')
    [[ -n $v ]] || continue
    unset -v "$v" 2>/dev/null || true
  done <"$list"
  amastan_init_marker_paths
}