#!/usr/bin/env bash
# blk_parent (first-boot-enrol.sh, amastan-data-disk-enrol) returns a sysfs name that the callers use as
# /dev/<name>. A slave entry or partition disk directory whose name is not a kernel block name
# ([A-Za-z0-9._:-]+, not . or ..) must make blk_parent fail, never be printed.
# Uses tests/fixtures/blockdev (make-hostile-sysfs.sh renames dm-1's slave and vda3's disk to NAME).
set -euo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
ENROL_SH="$REPO_ROOT/scripts/productization/disk-encryption/first-boot-enrol.sh"
DATA_SH="$REPO_ROOT/packaging/image/files/amastan-data-disk-enrol"
FX="$REPO_ROOT/tests/fixtures/blockdev"
ME=test_blockdev_parent_names
die() { printf '%s: FAIL: %s\n' "$ME" "$*" >&2; exit 1; }
pass() { printf '%s: OK: %s\n' "$ME" "$*"; }

tmp=$(mktemp -d "${TMPDIR:-/tmp}/blockdev-names.XXXXXX")
trap 'rm -rf "$tmp"' EXIT

extract() { # FILE FUNC... -> stdout
  local f=$1; shift
  local re
  re=$(printf '%s|' "$@"); re=${re%|}
  awk -v re="^(${re})\\\\(\\\\)" '$0 ~ re {grab=1} grab {print} grab && /^}/ {grab=0}' "$f"
}

# blk_parent DEV under the given sysfs, from SCRIPT; prints "rc=<rc> out=<out>".
parent_of() { # SCRIPT SYS DEV
  local lib=$tmp/lib.sh rc out
  {
    printf 'SYSFS_BLOCK=%q\n' "$2"
    extract "$1" blk_one blk_name_ok blk_parent
  } >"$lib"
  grep -q '^blk_parent()' "$lib" || die "could not extract blk_parent from $1"
  set +e
  out=$(PATH="$FX/bin:/usr/bin:/bin" LC_ALL=C.UTF-8 bash -c "source '$lib'; blk_parent '$3'" 2>/dev/null)
  rc=$?
  set -e
  printf 'rc=%s out=%s' "$rc" "$out"
}

# Good layout still walks (both scripts).
bash "$FX/make-sysfs.sh" "$tmp/good"
for script in "$ENROL_SH" "$DATA_SH"; do
  for pair in /dev/mapper/vg0-root=dm-0 /dev/dm-0=vda3 /dev/vda3=vda; do
    got=$(parent_of "$script" "$tmp/good/sys/class/block" "${pair%%=*}")
    [[ $got == "rc=0 out=${pair#*=}" ]] || die "${script#"$REPO_ROOT"/}: blk_parent ${pair%%=*}: $got (want rc=0 out=${pair#*=})"
  done
done
pass "good layout: vg0-root -> dm-0 -> vda3 -> vda in both scripts"

n=0
fails=()
for bad in 'bad name' 'a;b' 'dm-0*' $'dm\t0' $'dm-0\nvda3' 'é' '$(id)'; do
  n=$((n + 1))
  d=$tmp/bad$n
  bash "$FX/make-hostile-sysfs.sh" "$d" "$bad"
  for script in "$ENROL_SH" "$DATA_SH"; do
    for dev in /dev/mapper/vg0-root /dev/dm-1 /dev/vda3; do
      got=$(parent_of "$script" "$d/sys/class/block" "$dev")
      [[ $got == rc=0* ]] && fails+=("${script#"$REPO_ROOT"/}: blk_parent $dev with name $(printf '%q' "$bad"): $(printf '%q' "$got")")
    done
    # The untouched part of the tree still walks.
    got=$(parent_of "$script" "$d/sys/class/block" /dev/dm-0)
    [[ $got == "rc=0 out=vda3" ]] || fails+=("${script#"$REPO_ROOT"/}: blk_parent /dev/dm-0 beside $(printf '%q' "$bad"): $got")
  done
done
if ((${#fails[@]})); then
  for f in "${fails[@]}"; do printf '%s: FAIL: %s\n' "$ME" "$f" >&2; done
  exit 1
fi
pass "$n bad sysfs names refused by blk_parent in both scripts (slave entry and partition disk)"
echo "$ME: OK"
