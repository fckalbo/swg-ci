# shellcheck shell=bash
# Installs /etc/amastan/disposable-vm-test for fixture tests (requires root).
install_disposable_marker_etc() {
  if [[ -f /etc/amastan/disposable-vm-test ]]; then
    return 0
  fi
  if [[ ${EUID:-0} -ne 0 ]]; then
    printf 'FAIL: need root to install /etc/amastan/disposable-vm-test (use sudo)\n' >&2
    exit 1
  fi
  mkdir -p /etc/amastan
  install -m 0644 /dev/null /etc/amastan/disposable-vm-test
  DISPOSABLE_MARKER_INSTALLED=1
}

cleanup_disposable_marker_etc() {
  [[ ${DISPOSABLE_MARKER_INSTALLED:-0} -eq 1 ]] && rm -f /etc/amastan/disposable-vm-test
}