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
# --ns (RULING (CTO) Q-BRIDGE-CI-ROOT) is 2 only, for a harness that needs root of the namespace (the
# Goblin bridge test's hold cases): 1 and 3 are never used, and when 2 cannot be staged it FAILs and
# says why. In --ns mode a host /etc/amastan (a sudo run of 3 leaves the directory behind; the
# namespace cannot write into a directory whose owner it does not map) is covered by a fresh
# namespace-owned directory, so the namespace sees only the marker there.
set -euo pipefail
as_user=0
ns_only=0
if [[ ${1:-} == --as-user ]]; then as_user=1; shift; fi
if [[ ${1:-} == --ns ]] && ((!as_user)); then ns_only=1; shift; fi
[[ $# -ge 1 && $1 != --as-user && $1 != --ns ]] || { echo "usage: with_disposable_marker.sh [--as-user | --ns] <command> [args...]" >&2; exit 2; }
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
MARKER=/etc/amastan/disposable-vm-test

# shellcheck source=scripts/productization/amastan-test-env.sh
if ((!ns_only)) && (source "$REPO_ROOT/scripts/productization/amastan-test-env.sh" && amastan_prod_disposable_marker_valid); then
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
    if [[ $2 == 1 && -d /etc/amastan ]]; then
      mkdir -p "$1/amastan"
      mount --bind "$1/amastan" /etc/amastan
    fi
    mkdir -p /etc/amastan
    install -m 0644 /dev/null /etc/amastan/disposable-vm-test
    shift 2
    exec "$@"' _ "$ov" "$ns_only" "$@"
}
if ((ns_only)); then
  if ! ns_err=$(_ns true 2>&1); then
    echo "FAIL: --ns: cannot stage $MARKER in a user+mount namespace over an overlay of /etc: ${ns_err:-no error text}" >&2
    exit 1
  fi
fi
if ((!as_user)) && _ns true 2>/dev/null; then
  rc=0
  _ns "$@" || rc=$?
  exit "$rc"
fi
if ((ns_only)); then
  echo "FAIL: --ns: the user+mount namespace could not be staged a second time: the test cannot verify" >&2
  exit 1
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
