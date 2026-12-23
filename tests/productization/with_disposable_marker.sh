#!/usr/bin/env bash
# Runs "$@" with a valid disposable-VM marker (/etc/amastan/disposable-vm-test, root-owned 0644),
# the one switch under which scripts/productization/amastan-test-env.sh honours test-gated
# AMASTAN_* overrides (appliance-cli/internal/diskencrypt/amastan-test-env-vars.list).
#
# How the marker is staged, as the other fixture harnesses do it:
#   1. already valid on this host (a disposable test VM): run as is;
#   2. a user+mount namespace over an overlay of /etc (test_install_host_branding_grub.sh): the
#      host /etc is never written; the command runs as root of that namespace;
#   3. sudo -n (lib_install_disposable_marker.sh, CI runners): the marker is installed, the command
#      runs as the calling user, and the marker is removed again.
# --as-user skips 2: for a harness whose semantics need a non-root caller (the stack-prepare tests:
# as namespace root, the secrets writer really chowns to service uids the namespace cannot map).
# None of them possible: FAIL (a test that cannot stage the marker cannot verify).
set -euo pipefail
as_user=0
if [[ ${1:-} == --as-user ]]; then as_user=1; shift; fi
[[ $# -ge 1 ]] || { echo "usage: with_disposable_marker.sh [--as-user] <command> [args...]" >&2; exit 2; }
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
MARKER=/etc/amastan/disposable-vm-test

# shellcheck source=scripts/productization/amastan-test-env.sh
if (source "$REPO_ROOT/scripts/productization/amastan-test-env.sh" && amastan_prod_disposable_marker_valid); then
  exec "$@"
fi
if [[ -f /etc/amastan/lab-appliance ]]; then
  echo "FAIL: this host has the lab marker: the disposable marker is never valid here" >&2
  exit 1
fi

ov="$(mktemp -d "${TMPDIR:-/tmp}/marker-ov.XXXXXX")"
cleanup() { chmod -R u+rwX "$ov" 2>/dev/null || true; rm -rf "$ov"; }
trap cleanup EXIT
mkdir -p "$ov/u" "$ov/w"
_ns() {
  # shellcheck disable=SC2016 # expanded by the inner shell
  unshare -rm bash -c '
    set -euo pipefail
    mount -t overlay overlay -o "lowerdir=/etc,upperdir=$1/u,workdir=$1/w" /etc
    mkdir -p /etc/amastan
    install -m 0644 /dev/null /etc/amastan/disposable-vm-test
    shift
    exec "$@"' _ "$ov" "$@"
}
if ((!as_user)) && _ns true 2>/dev/null; then
  rc=0
  _ns "$@" || rc=$?
  exit "$rc"
fi

if sudo -n true 2>/dev/null; then
  installed=0
  if [[ ! -e $MARKER ]]; then
    sudo -n install -D -m 0644 -o root -g root /dev/null "$MARKER"
    installed=1
  fi
  rc=0
  "$@" || rc=$?
  ((installed)) && sudo -n rm -f "$MARKER"
  exit "$rc"
fi

if ((as_user)); then
  echo "FAIL: cannot stage $MARKER for a non-root caller (no sudo -n; a namespace would run it as root): the test cannot verify" >&2
else
  echo "FAIL: cannot stage $MARKER (no user+mount namespace, no sudo -n): the test cannot verify" >&2
fi
exit 1
