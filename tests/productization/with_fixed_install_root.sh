#!/usr/bin/env bash
# Runs "$@" with <tree> at the fixed install root /opt/amastan and WITHOUT the disposable-VM marker:
# the case where a shipped start must ignore a test AMASTAN_STACK_ROOT and use the fixed root, its
# library and its test-env helper (ruling W9-1 GATE-ROOT). The host's /opt is never written.
# --runtime FILE also stages FILE as the fixed /etc/amastan/runtime.env (ruling W9-1
# GATE-BEFORE-SOURCE: a test AMASTAN_STACK_RUNTIME is ignored without the marker too).
#
# How /opt/amastan is staged, as with_disposable_marker.sh stages its marker:
#   1. a user+mount namespace over an overlay of /opt (and of /etc with --runtime), <tree>
#      bind-mounted at /opt/amastan; the command runs as root of that namespace (which still
#      cannot write the host's /run, nor its /etc);
#   2. sudo -n: /opt/amastan is made, <tree> bind-mounted on it (FILE installed as the runtime),
#      the command runs as the calling user, then all of it is removed again.
# Refused when this host has /opt/amastan (an installed tree), a runtime.env (with --runtime) or a
# valid marker. None possible: FAIL (a test that cannot stage the fixed root cannot verify).
set -euo pipefail
runtime=""
if [[ ${1:-} == --runtime ]]; then
  [[ $# -ge 2 && -f $2 ]] || { echo "usage: --runtime needs an existing file" >&2; exit 2; }
  runtime=$(realpath -e -- "$2")
  shift 2
fi
[[ $# -ge 2 ]] || { echo "usage: with_fixed_install_root.sh [--runtime FILE] <tree> <command> [args...]" >&2; exit 2; }
tree=$(cd "$1" && pwd)
shift
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
FIXED=/opt/amastan

FIXED_RUNTIME=/etc/amastan/runtime.env

if [[ -e $FIXED ]]; then
  echo "FAIL: $FIXED exists on this host: the fixed root cannot be staged without touching it" >&2
  exit 1
fi
if [[ -n $runtime && -e $FIXED_RUNTIME ]]; then
  echo "FAIL: $FIXED_RUNTIME exists on this host: the fixed runtime cannot be staged without touching it" >&2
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
mkdir -p "$ov/u" "$ov/w" "$ov/eu" "$ov/ew"
_ns() {
  # shellcheck disable=SC2016 # expanded by the inner shell
  unshare -rm bash -c '
    set -euo pipefail
    mount -t overlay overlay -o "lowerdir=/opt,upperdir=$1/u,workdir=$1/w" /opt
    mkdir -p /opt/amastan
    mount --bind "$2" /opt/amastan
    if [[ -n $3 ]]; then
      mount -t overlay overlay -o "lowerdir=/etc,upperdir=$1/eu,workdir=$1/ew" /etc
      mkdir -p /etc/amastan
      install -m 0644 "$3" /etc/amastan/runtime.env
    fi
    shift 3
    exec "$@"' _ "$ov" "$tree" "$runtime" "$@"
}
if _ns true 2>/dev/null; then
  rc=0
  _ns "$@" || rc=$?
  exit "$rc"
fi

if sudo -n true 2>/dev/null; then
  sudo -n mkdir "$FIXED"
  rc=0
  made_etc=0
  if [[ -n $runtime ]]; then
    [[ -d /etc/amastan ]] || made_etc=1
    sudo -n install -D -m 0644 -o root -g root "$runtime" "$FIXED_RUNTIME" || rc=1
  fi
  if ((rc == 0)) && sudo -n mount --bind "$tree" "$FIXED"; then
    "$@" || rc=$?
    sudo -n umount "$FIXED" || rc=1
  else
    rc=1
  fi
  sudo -n rmdir "$FIXED" || rc=1
  if [[ -n $runtime ]]; then
    sudo -n rm -f "$FIXED_RUNTIME" || rc=1
    ((made_etc)) && { sudo -n rmdir /etc/amastan || rc=1; }
  fi
  exit "$rc"
fi

echo "FAIL: cannot stage $FIXED (no user+mount namespace, no sudo -n): the test cannot verify" >&2
exit 1
