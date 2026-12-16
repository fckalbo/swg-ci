#!/usr/bin/env bash
# proof33 (2026-12-16): Setup stopped on every built 4b appliance at the disk-encryption step.
#  1. The LVM-in-LUKS walks asked `lsblk -ndo PKNAME <dm node>` (util-linux 2.39 prints nothing) and
#     `lsblk -no TYPE|NAME` without -d (prints every descendant): "cannot detect LUKS device".
#  2. tee_reencrypt_progress ran `python3 - <<PY` on the right of a pipe: the heredoc became python's stdin,
#     the pipe was never read and cryptsetup reencrypt died of SIGPIPE at its first progress line.
# Uses tests/fixtures/blockdev (lsblk/findmnt/cryptsetup answering like the appliance did, fake sysfs).
set -euo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
ENROL_SH="$REPO_ROOT/scripts/productization/disk-encryption/first-boot-enrol.sh"
DATA_SH="$REPO_ROOT/packaging/image/files/amastan-data-disk-enrol"
FX="$REPO_ROOT/tests/fixtures/blockdev"
ME=test_w4hwd_blockdev_real_lsblk
die() { printf '%s: FAIL: %s\n' "$ME" "$*" >&2; exit 1; }
pass() { printf '%s: OK: %s\n' "$ME" "$*"; }

tmp=$(mktemp -d "${TMPDIR:-/tmp}/blockdev-real.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
bash "$FX/make-sysfs.sh" "$tmp"
SYS="$tmp/sys/class/block"

extract() { # FILE FUNC... -> stdout
  local f=$1; shift
  local re
  re=$(printf '%s|' "$@"); re=${re%|}
  awk -v re="^(${re})\\\\(\\\\)" '$0 ~ re {grab=1} grab {print} grab && /^}/ {grab=0}' "$f"
}

# The fixture really answers like util-linux 2.39 on the appliance (the cause stays reproducible).
[[ -z $("$FX/bin/lsblk" -ndo PKNAME /dev/mapper/vg0-root) ]] || die "fixture must print no PKNAME for vg0-root"
[[ $("$FX/bin/lsblk" -no TYPE /dev/dm-0 | wc -l) -gt 1 ]] || die "fixture must print the dm-0 subtree without -d"

# 1a. first-boot-enrol.sh walk resolves the LUKS partition.
{
  printf 'SYSFS_BLOCK=%q\n' "$SYS"
  extract "$ENROL_SH" blk_one blk_name_ok blk_parent detect_luks_via_lvm_walk
} >"$tmp/enrol-walk.sh"
set +e
out=$(PATH="$FX/bin:/usr/bin:/bin" bash -c "source '$tmp/enrol-walk.sh'; detect_luks_via_lvm_walk")
rc=$?
set -e
[[ $rc -eq 0 && $out == /dev/vda3 ]] || die "enrol walk on the appliance layout: rc=$rc out=$out (want 0 /dev/vda3)"
pass "first-boot-enrol walk: vg0-root -> cryptroot -> /dev/vda3"

# 1b. amastan-data-disk-enrol finds the system disk behind / (else no data disk can ever be added).
{
  printf 'SYSFS_BLOCK=%q\n' "$SYS"
  echo 'die() { printf "DIE %s\n" "$*" >&2; exit 1; }'
  extract "$DATA_SH" blk_one blk_name_ok blk_parent root_whole_disk
} >"$tmp/data-walk.sh"
set +e
out=$(PATH="$FX/bin:/usr/bin:/bin" bash -c "set -euo pipefail; source '$tmp/data-walk.sh'; root_whole_disk" 2>&1)
rc=$?
set -e
[[ $rc -eq 0 && $out == /dev/vda ]] || die "data-disk system disk walk: rc=$rc out=$out (want 0 /dev/vda)"
pass "amastan-data-disk-enrol system disk: /dev/vda"
grep -q 'blk_one TYPE "$DEV"' "$DATA_SH" || die "the data disk's own TYPE must be one row (-nd), not its partitions"

# 2. The reencrypt progress filter reads the whole pipe; the writer is never killed.
{
  printf 'FAKE_ROOT=%q\n' "$tmp/root"
  extract "$ENROL_SH" prefix reencrypt_progress_path tee_reencrypt_progress
} >"$tmp/tee.sh"
set +e
lines=$(bash -c "set -o pipefail; source '$tmp/tee.sh'
  for i in \$(seq 1 200); do printf '{\"type\":\"progress\",\"bytes\":%d}\n' \"\$i\"; done | tee_reencrypt_progress" | wc -l)
rc=${PIPESTATUS[0]}
set -e
[[ $rc -eq 0 ]] || die "progress pipeline rc=$rc (141 = cryptsetup killed by SIGPIPE)"
[[ $lines -eq 200 ]] || die "progress filter forwarded $lines of 200 lines"
grep -q '"bytes":200' "$tmp/root/run/amastan/reencrypt-progress.json" || die "progress file lacks the last line"
pass "reencrypt progress: 200/200 lines forwarded, last line recorded, writer not killed"

# No product script feeds a pipe into a `python3 -` heredoc that reads stdin (same trap).
bad=""
while IFS= read -r f; do
  if awk '/^[[:space:]]*#/ {next} /python3 -( |$).*<</ {inpy=1} inpy && /sys\.stdin/ {found=1} inpy && /^(PY|EOF|PYEOF)$/ {inpy=0} END {exit !found}' "$f"; then
    bad+=" ${f#"$REPO_ROOT"/}"
  fi
done < <(grep -rlE 'python3 -( |$).*<<' "$REPO_ROOT/scripts" "$REPO_ROOT/packaging" 2>/dev/null)
[[ -z $bad ]] || die "python3 - heredoc reading stdin (pipe never read):$bad"
pass "no python3 - heredoc reads stdin in scripts/ or packaging/"
echo "$ME: OK"
