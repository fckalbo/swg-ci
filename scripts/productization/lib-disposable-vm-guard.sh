# shellcheck shell=bash
# Shared guard for productization scripts that mutate the host disk or branding.

# shellcheck source=scripts/productization/amastan-test-env.sh
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/amastan-test-env.sh"

amastan_productization_die() {
  printf 'amastan-productization: %s\n' "$*" >&2
  exit 1
}

amastan_productization_lab_block() {
  if [[ -f $LAB_APPLIANCE_MARKER ]]; then
    amastan_productization_die "refusing: /etc/amastan/lab-appliance present (lab break-glass host)"
  fi
}

# --i-am-a-disposable-vm alone is never enough on a live host (validated marker file required).
amastan_disposable_vm_active() {
  local flag=${1:-0}
  [[ $flag -eq 1 ]] && amastan_disposable_marker_valid
}

amastan_productization_require_staging_root() {
  local root_override=${1:-}
  [[ -n $root_override ]] || return 0
  if [[ $root_override == / || $root_override == // ]]; then
    amastan_productization_die "refusing: --root must not be /"
  fi
  if [[ $(realpath -m "$root_override") == / ]]; then
    amastan_productization_die "refusing: --root must not be /"
  fi
  if ! amastan_disposable_marker_valid; then
    amastan_productization_die "refusing: --root staging requires valid $DISPOSABLE_VM_MARKER"
  fi
  mkdir -p "$root_override"
}

# Destructive host mutations (branding, accept tests): disposable flag or --root staging.
amastan_productization_preflight_destructive() {
  local root_override=${1:-}
  local disposable=${2:-0}
  if [[ -n $root_override ]]; then
    amastan_productization_require_staging_root "$root_override"
    return 0
  fi
  if [[ ${EUID:-0} -ne 0 ]]; then
    amastan_productization_die "run as root on the target host"
  fi
  amastan_productization_lab_block
  if amastan_image_build_active; then
    return 0
  fi
  if ! amastan_disposable_vm_active "$disposable"; then
    amastan_productization_die "refusing: pass --i-am-a-disposable-vm and install $DISPOSABLE_VM_MARKER, or run under G2 image build (AMASTAN_IMAGE_BUILD=1 + $IMAGE_BUILD_MARKER)"
  fi
}

# LUKS first-boot enrol on a customer appliance: via amastan-priv only (or disposable/--root for tests).
amastan_productization_preflight_enrol() {
  local root_override=${1:-}
  local disposable=${2:-0}
  if [[ -n $root_override ]]; then
    amastan_productization_require_staging_root "$root_override"
    return 0
  fi
  if [[ ${EUID:-0} -ne 0 ]]; then
    amastan_productization_die "run as root on the target host"
  fi
  amastan_productization_lab_block
  if amastan_disposable_vm_active "$disposable"; then
    return 0
  fi
  if [[ -z ${AMASTAN_PRIV_INVOKED:-} ]]; then
    amastan_productization_die "refusing: invoke disk enrolment via amastan-priv disk-enrol-step (customer first-boot)"
  fi
}

# Interrupted reencrypt resume: systemd oneshot as root with INVOCATION_ID only.
amastan_productization_preflight_resume_reencrypt() {
  local root_override=${1:-}
  local disposable=${2:-0}
  if [[ -n $root_override ]]; then
    amastan_productization_require_staging_root "$root_override"
    return 0
  fi
  if [[ ${EUID:-0} -ne 0 ]]; then
    amastan_productization_die "run as root on the target host"
  fi
  amastan_productization_lab_block
  if amastan_disposable_vm_active "$disposable"; then
    return 0
  fi
  if [[ -n ${INVOCATION_ID:-} ]]; then
    return 0
  fi
  amastan_productization_die "refusing: --resume-reencrypt only via systemd"
}

# Deprecated alias — branding and tests should call preflight_destructive explicitly.
amastan_productization_preflight() {
  amastan_productization_preflight_destructive "$@"
}