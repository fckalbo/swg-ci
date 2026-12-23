#!/usr/bin/env bash
# Runs "$@" with <tree> at the fixed install root /opt/amastan and WITHOUT the disposable-VM marker:
# the case where a shipped start must ignore a test AMASTAN_STACK_ROOT and use the fixed root, its
# library and its test-env helper (ruling W9-1 GATE-ROOT). The host's /opt is never written.
#
# How /opt/amastan is staged, as with_disposable_marker.sh stages its marker:
#   1. a user+mount namespace over an overlay of /opt, <tree> bind-mounted at /opt/amastan; the
#      command runs as root of that namespace (which still cannot write the host's /run or /etc);
#   2. sudo -n: /opt/amastan is made, <tree> bind-mounted on it, the command runs as the calling
#      user, then it is unmounted and removed again.
# Refused when this host has /opt/amastan (an installed tree) or a valid marker. None possible: FAIL
# (a test that cannot stage the fixed root cannot verify).
set -euo pipefail
[[ $# -ge 2 ]] || { echo "usage: with_fixed_install_root.sh <tree> <command> [args...]" >&2; exit 2; }
tree=$(cd "$1" && pwd)
shift
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
FIXED=/opt/amastan

if [[ -e $FIXED ]]; then
  echo "FAIL: $FIXED exists on this host: the fixed root cannot be staged without touching it" >&2
  exit 1
fi
# shellcheck source=scripts/productization/amastan-test-env.sh
if (source "$REPO_ROOT/scripts/productization/amastan-test-env.sh" && amastan_prod_disposable_marker_valid); then
  echo "FAIL: this host has a valid disposable-VM marker: a without-marker case cannot verify here" >&2
  exit 1
fi

ov="$(mktemp -d "${TMPDIR:-/tmp}/root-ov.XXXXXX")"
cleanup() { chmod -R u+rwX "$ov" 2>/dev/null || true; rm -rf "$ov"; }
trap cleanup EXIT
mkdir -p "$ov/u" "$ov/w"
_ns() {
  # shellcheck disable=SC2016 # expanded by the inner shell
  unshare -rm bash -c '
    set -euo pipefail
    mount -t overlay overlay -o "lowerdir=/opt,upperdir=$1/u,workdir=$1/w" /opt
    mkdir -p /opt/amastan
    mount --bind "$2" /opt/amastan
    shift 2
    exec "$@"' _ "$ov" "$tree" "$@"
}
if _ns true 2>/dev/null; then
  rc=0
  _ns "$@" || rc=$?
  exit "$rc"
fi

if sudo -n true 2>/dev/null; then
  sudo -n mkdir "$FIXED"
  rc=0
  if sudo -n mount --bind "$tree" "$FIXED"; then
    "$@" || rc=$?
    sudo -n umount "$FIXED" || rc=1
  else
    rc=1
  fi
  sudo -n rmdir "$FIXED" || rc=1
  exit "$rc"
fi

echo "FAIL: cannot stage $FIXED (no user+mount namespace, no sudo -n): the test cannot verify" >&2
exit 1
