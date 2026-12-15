#!/usr/bin/env bash
# W4-OS-CIS §3 / W4-HW-d: separate mounts as LVM inside the LUKS2 container.
set -euo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
USER_DATA="$REPO_ROOT/packaging/image/http/user-data"
EXCEPTIONS="$REPO_ROOT/packaging/image/cis-exceptions.txt"
ME=test_w4_os_cis_lvm_layout

die() { printf '%s: FAIL: %s\n' "$ME" "$*" >&2; exit 1; }
pass() { printf '%s: OK: %s\n' "$ME" "$*"; }

[[ -f $USER_DATA ]] || die "missing $USER_DATA"

# LUKS2 still wraps the root volume group.
grep -q 'dm_crypt\|dm-crypt\|type: dm_crypt' "$USER_DATA" || die "user-data must keep dm_crypt/LUKS"
grep -qE 'lvm_volgroup|type:[[:space:]]*lvm_volgroup' "$USER_DATA" || die "user-data must define an LVM volume group inside LUKS"

need_mounts=(/tmp /var /var/tmp /var/log /var/log/audit /home)
for m in "${need_mounts[@]}"; do
  # Inline YAML maps use path: /tmp, … — allow comma or space after the path.
  grep -qE "path:[[:space:]]*$m([[:space:],]|$)" "$USER_DATA" || die "user-data missing mount $m"
done
pass "required CIS mounts present in autoinstall"

# Docker data on its own volume.
grep -qE 'path:[[:space:]]*/var/lib/docker' "$USER_DATA" || \
  grep -qE 'lv-?docker|docker' "$USER_DATA" || \
  die "user-data must place Docker data on its own LVM volume"
pass "Docker data volume referenced"

# Mount options where the benchmark asks (nodev,nosuid,noexec on /tmp and /var/tmp at least).
grep -qE 'nodev' "$USER_DATA" || die "user-data must set nodev on restricted mounts"
grep -qE 'nosuid' "$USER_DATA" || die "user-data must set nosuid on restricted mounts"
pass "nodev/nosuid present"

# Partition exceptions (full XCCDF ids, OpenSCAP list) must not claim "not used" once LVM layout lands.
# Non-vacuous: the OpenSCAP list must carry all six partition rules (they moved out of the baseline list).
OSCAP_EXCEPTIONS="$REPO_ROOT/packaging/image/cis-oscap-exceptions.txt"
[[ -f $OSCAP_EXCEPTIONS ]] || die "missing $OSCAP_EXCEPTIONS"
for r in tmp var var_tmp var_log var_log_audit home; do
  grep -qE "^xccdf_org\.ssgproject\.content_rule_partition_for_${r}"$'\t' "$OSCAP_EXCEPTIONS" || \
    die "cis-oscap-exceptions.txt lacks content_rule_partition_for_${r}"
done
if grep -E 'content_rule_partition_for_' "$OSCAP_EXCEPTIONS" "$EXCEPTIONS" | grep -qi 'not used'; then
  die "partition exceptions still excuse missing partitions as 'not used' — remove or rewrite after LVM layout"
fi
pass "partition exceptions name the LVM layout, never 'not used'"


# Baseline (check-cis-l1.sh, every image build) checks the 1.1.x partitions in /etc/fstab — no skips.
BASE="$REPO_ROOT/packaging/image/scripts/check-cis-l1.sh"
OK_ROOT="$REPO_ROOT/tests/productization/image/fixtures/hardening/cis-ok-rootfs"
"$BASE" --rootfs "$OK_ROOT" --exceptions "$EXCEPTIONS" >/dev/null || die "baseline must pass on the LVM fstab fixture"
skipped=$("$BASE" --list-skipped-ids --rootfs "$OK_ROOT")
printf '%s\n' "$skipped" | grep -qE '^1\.1\.[2-7]$' && die "1.1.2-1.1.7 must be checked, not skipped"
neg=$(mktemp -d); trap 'rm -rf "$neg"' EXIT
cp -a "$OK_ROOT/." "$neg/"
grep -v ' /tmp ' "$OK_ROOT/etc/fstab" >"$neg/etc/fstab"
out=$("$BASE" --rootfs "$neg" --exceptions "$EXCEPTIONS" 2>&1) && die "baseline must fail when /tmp is not a separate mount"
printf '%s\n' "$out" | grep -q '1.1.2' || die "the failure must name 1.1.2"
sed 's#^\(.* /var/log \S*\) nodev,nosuid,noexec#\1 nodev,nosuid#' "$OK_ROOT/etc/fstab" >"$neg/etc/fstab"
"$BASE" --rootfs "$neg" --exceptions "$EXCEPTIONS" >/dev/null 2>&1 && die "baseline must fail when /var/log lacks noexec"
rm -f "$neg/etc/fstab"
"$BASE" --rootfs "$neg" --exceptions "$EXCEPTIONS" >/dev/null 2>&1 && die "baseline must fail without /etc/fstab"

# Fixed LV sizes must fit the smallest build disk with room for Docker (a real Lite build failed: 82G fixed on an 80G disk).
python3 - "$REPO_ROOT/packaging/image/http/user-data" "$REPO_ROOT/scripts/productization/image/build-qcow2.sh" <<'PY' || die "LVM sizes do not fit the smallest build disk"
import re, sys
ud = open(sys.argv[1]).read(); bq = open(sys.argv[2]).read()
def gib(v):
    m = re.fullmatch(r"(\d+(?:\.\d+)?)([MG])", v)
    return float(m.group(1)) / (1024 if m.group(2) == "M" else 1)
disk = min(gib(x) for x in re.findall(r"DISK_SIZE=(\d+G)", bq))
parts = sum(gib(x) for x in re.findall(r"type: partition, id: partition-(?:efi|boot)[^}]*size: (\d+[MG])", ud))
fixed = 0.0
for name, size in re.findall(r"type: lvm_partition, id: (lv-[a-z-]+)[^}]*size: (-1|\d+[MG])", ud):
    if size != "-1":
        fixed += gib(size)
luks_and_lvm_overhead = 1.0
docker = disk - parts - luks_and_lvm_overhead - fixed
print(f"smallest build disk {disk}G: partitions {parts}G, fixed LVs {fixed}G, docker {docker:.1f}G")
assert docker >= 20, f"docker LV would get {docker:.1f}G (< 20G) on a {disk}G build disk"
PY
pass "LVM layout fits the smallest build disk with >= 20G for Docker"

# Packer build staging (/var/lib/amastan-build) must sit on a mount without noexec; /tmp stays noexec.
python3 - "$USER_DATA" <<'PY' || die "build staging mount is wrong"
import re, sys
mounts = {m.group(1): (m.group(2) or "") for m in re.finditer(
    r"type: mount, id: [a-z-]+, device: [a-z-]+, path: (/[^,}\s]*)(?:, options: '([^']*)')?", open(sys.argv[1]).read())}
stage = "/var/lib/amastan-build"
owner = max((p for p in mounts if stage == p or stage.startswith(p.rstrip("/") + "/")), key=len)
assert "noexec" not in mounts[owner].split(","), f"{stage} is on {owner} mounted {mounts[owner]}"
assert "noexec" in mounts.get("/tmp", "").split(","), "/tmp must stay noexec"
print(f"build staging {stage} on {owner} ({mounts[owner] or 'defaults'}); /tmp {mounts['/tmp']}")
PY
pass "build staging is on an exec mount; /tmp stays noexec"
echo "$ME: OK"
