#!/usr/bin/env bash
# W4-HW-d round 5: RootSourceDevice / detect_luks_via_lvm_walk must tell apart
# (a) root NOT on LUKS (exit 2) from (b) probe error (exit 1).
# Fakes only — never touches a real disk.
set -euo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
ENROL_SH="$REPO_ROOT/scripts/productization/disk-encryption/first-boot-enrol.sh"
ME=test_w4hwd_root_luks_probe_r5
die() { printf '%s: FAIL: %s\n' "$ME" "$*" >&2; exit 1; }
pass() { printf '%s: OK: %s\n' "$ME" "$*"; }

[[ -f $ENROL_SH ]] || die "missing $ENROL_SH"
grep -q 'detect_luks_via_lvm_walk' "$ENROL_SH" || die "enrol must define detect_luks_via_lvm_walk"

tmp=$(mktemp -d "${TMPDIR:-/tmp}/root-luks-r5.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/bin"

# Source only the walk function + die helper by extracting a runnable snippet.
# The enrol script has heavy guards; we redefine the function under PATH stubs.
extract_walk() {
  # shellcheck disable=SC1090
  # Pull the function body by sourcing a trimmed copy.
  # The walk and its helpers (blk_one, blk_name_ok, blk_parent); sysfs comes from $tmp/sys (SYSFS_BLOCK).
  printf 'SYSFS_BLOCK=%q\n' "$tmp/sys" >"$tmp/walk.sh"
  awk '
    /^(blk_one|blk_name_ok|blk_parent|detect_luks_via_lvm_walk)\(\)/ {grab=1}
    grab {print}
    grab && /^}/ {grab=0}
  ' "$ENROL_SH" >>"$tmp/walk.sh"
  [[ -s $tmp/walk.sh ]] || die "could not extract detect_luks_via_lvm_walk"
}

extract_walk

run_walk() {
  local rc
  set +e
  (
    # shellcheck disable=SC1090
    source "$tmp/walk.sh"
    detect_luks_via_lvm_walk >/dev/null
  )
  rc=$?
  set -e
  printf '%s' "$rc"
}

# --- (a) plain partition: successful probe, not LUKS → exit 2 ---
cat >"$tmp/bin/findmnt" <<'STUB'
#!/usr/bin/env bash
echo /dev/sda1
STUB
cat >"$tmp/bin/lsblk" <<'STUB'
#!/usr/bin/env bash
case "$*" in
  *-ndo\ TYPE\ /dev/sda1|*-ndo\ TYPE*)
    echo part
    ;;
  *)
    exit 1
    ;;
esac
STUB
chmod +x "$tmp/bin"/*
export PATH="$tmp/bin:/usr/bin:/bin"
rc=$(run_walk)
[[ $rc == 2 ]] || die "plain partition must exit 2 (not encrypted), got $rc"
pass "plain partition → exit 2 (not encrypted)"

# --- (a) LVM without crypt → exit 2 ---
cat >"$tmp/bin/findmnt" <<'STUB'
#!/usr/bin/env bash
echo /dev/mapper/vg0-root
STUB
cat >"$tmp/bin/lsblk" <<'STUB'
#!/usr/bin/env bash
case "$*" in
  *-ndo\ TYPE\ /dev/mapper/vg0-root|*-ndo\ TYPE\ /dev/dm-1)
    echo lvm
    ;;
  # Real util-linux 2.39: no PKNAME for a dm node named alone; the PV comes from sysfs slaves.
  *-ndo\ PKNAME*)
    echo
    ;;
  *-ndo\ KNAME\ /dev/mapper/vg0-root)
    echo dm-1
    ;;
  *-ndo\ TYPE\ /dev/sda2)
    echo part
    ;;
  *)
    exit 1
    ;;
esac
STUB
chmod +x "$tmp/bin"/*
rm -rf "$tmp/sys"; mkdir -p "$tmp/sys/dm-1/slaves/sda2"
rc=$(run_walk)
[[ $rc == 2 ]] || die "LVM without crypt must exit 2 (not encrypted), got $rc"
pass "LVM without crypt → exit 2 (not encrypted)"

# --- LVM-in-LUKS still resolves (exit 0): built-appliance fixture, real util-linux 2.39 answers ---
FX="$REPO_ROOT/tests/fixtures/blockdev"
rm -rf "$tmp/sys" "$tmp/fx"; mkdir -p "$tmp/fx"
bash "$FX/make-sysfs.sh" "$tmp/fx"
ln -s "$tmp/fx/sys/class/block" "$tmp/sys"
set +e
out=$(
  # shellcheck disable=SC1090
  PATH="$FX/bin:/usr/bin:/bin"
  source "$tmp/walk.sh"
  detect_luks_via_lvm_walk
)
rc=$?
set -e
[[ $rc == 0 ]] || die "LVM-in-LUKS must exit 0, got $rc"
[[ $out == /dev/vda3 ]] || die "LVM-in-LUKS want /dev/vda3, got $out"
pass "LVM-in-LUKS → exit 0 + /dev/vda3"

# --- (b) lsblk probe error → exit 1 (not 2) ---
cat >"$tmp/bin/findmnt" <<'STUB'
#!/usr/bin/env bash
echo /dev/sda1
STUB
cat >"$tmp/bin/lsblk" <<'STUB'
#!/usr/bin/env bash
exit 1
STUB
# hide cryptsetup so default branch cannot soft-pass
rm -f "$tmp/bin/cryptsetup"
chmod +x "$tmp/bin"/*
rc=$(run_walk)
[[ $rc == 1 ]] || die "lsblk failure must exit 1 (probe error), got $rc"
pass "lsblk failure → exit 1 (probe error)"

# Contract comments in the function
grep -qE 'exit 2|return 2|not encrypted|not LUKS' "$ENROL_SH" || \
  die "detect_luks_via_lvm_walk must document return 2 = not encrypted"
pass "enrol documents not-encrypted return"

echo "$ME: OK"
