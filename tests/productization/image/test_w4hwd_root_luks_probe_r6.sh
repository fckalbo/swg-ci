#!/usr/bin/env bash
# W4-HW-d round 6: non-/dev/ SOURCE and multi-line/odd lsblk TYPE are probe errors
# (exit 1), never encrypted and never "not encrypted" (exit 2).
# Fakes only — never touches a real disk.
set -euo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
ENROL_SH="$REPO_ROOT/scripts/productization/disk-encryption/first-boot-enrol.sh"
ME=test_w4hwd_root_luks_probe_r6
die() { printf '%s: FAIL: %s\n' "$ME" "$*" >&2; exit 1; }
pass() { printf '%s: OK: %s\n' "$ME" "$*"; }

[[ -f $ENROL_SH ]] || die "missing $ENROL_SH"
grep -q 'detect_luks_via_lvm_walk' "$ENROL_SH" || die "enrol must define detect_luks_via_lvm_walk"

tmp=$(mktemp -d "${TMPDIR:-/tmp}/root-luks-r6.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/bin"

extract_walk() {
  # The walk and its helpers (blk_one, blk_parent); sysfs comes from $tmp/sys (SYSFS_BLOCK).
  printf 'SYSFS_BLOCK=%q\n' "$tmp/sys" >"$tmp/walk.sh"
  awk '
    /^(blk_one|blk_parent|detect_luks_via_lvm_walk)\(\)/ {grab=1}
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

# --- P2: overlay / non-/dev/ SOURCE → exit 1 (probe error) ---
cat >"$tmp/bin/findmnt" <<'STUB'
#!/usr/bin/env bash
echo overlay
STUB
cat >"$tmp/bin/lsblk" <<'STUB'
#!/usr/bin/env bash
echo crypt
STUB
cat >"$tmp/bin/cryptsetup" <<'STUB'
#!/usr/bin/env bash
echo "  device:  /dev/vda3"
exit 0
STUB
chmod +x "$tmp/bin"/*
export PATH="$tmp/bin:/usr/bin:/bin"
rc=$(run_walk)
[[ $rc == 1 ]] || die "overlay SOURCE must exit 1 (probe error), got $rc"
pass "overlay SOURCE → exit 1 (probe error)"

# --- P3: multi-line TYPE → exit 1 (not head -n1 → part → exit 2) ---
cat >"$tmp/bin/findmnt" <<'STUB'
#!/usr/bin/env bash
echo /dev/sda1
STUB
cat >"$tmp/bin/lsblk" <<'STUB'
#!/usr/bin/env bash
case "$*" in
  *-ndo\ TYPE*)
    printf 'part\ncrypt\n'
    ;;
  *)
    exit 1
    ;;
esac
STUB
rm -f "$tmp/bin/cryptsetup"
chmod +x "$tmp/bin"/*
rc=$(run_walk)
[[ $rc == 1 ]] || die "multi-line TYPE must exit 1 (probe error), got $rc"
pass "multi-line TYPE → exit 1 (probe error)"

# --- P3: odd/unknown TYPE → exit 1 ---
cat >"$tmp/bin/findmnt" <<'STUB'
#!/usr/bin/env bash
echo /dev/mapper/weird
STUB
cat >"$tmp/bin/lsblk" <<'STUB'
#!/usr/bin/env bash
case "$*" in
  *-ndo\ TYPE*)
    echo loop
    ;;
  *)
    exit 0
    ;;
esac
STUB
cat >"$tmp/bin/cryptsetup" <<'STUB'
#!/usr/bin/env bash
echo "  device:  /dev/vda3"
exit 0
STUB
chmod +x "$tmp/bin"/*
rc=$(run_walk)
[[ $rc == 1 ]] || die "odd TYPE must exit 1 (probe error), got $rc"
pass "odd TYPE → exit 1 (probe error)"

# --- r5 regression: plain part still exit 2 ---
cat >"$tmp/bin/findmnt" <<'STUB'
#!/usr/bin/env bash
echo /dev/sda1
STUB
cat >"$tmp/bin/lsblk" <<'STUB'
#!/usr/bin/env bash
case "$*" in
  *-ndo\ TYPE*)
    echo part
    ;;
  *)
    exit 1
    ;;
esac
STUB
rm -f "$tmp/bin/cryptsetup"
chmod +x "$tmp/bin"/*
rc=$(run_walk)
[[ $rc == 2 ]] || die "plain partition must still exit 2, got $rc"
pass "plain partition → exit 2 (not encrypted)"

echo "$ME: OK"
