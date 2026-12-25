#!/usr/bin/env bash
# W4-HW-d round 2: data-disk enrol confinement, TPM unlock model, missing-disk fail-closed.
# Fakes only — never touches a real disk.
set -euo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
# W9-SEC1 R2: the step's test values (staging root, sysfs, keys, passphrase, PCRs) are test-gated:
# every run of the step is under the disposable-VM marker (the harness first: the test PATH's fakes
# are for the step, not for the harness).
MARK="$REPO_ROOT/tests/productization/with_disposable_marker.sh"
ENROL="$REPO_ROOT/packaging/image/files/amastan-data-disk-enrol"
BOOT="$REPO_ROOT/packaging/image/files/amastan-data-disk-boot"
ME=test_w4hwd_data_disk_r2
die() { printf '%s: FAIL: %s\n' "$ME" "$*" >&2; exit 1; }
pass() { printf '%s: OK: %s\n' "$ME" "$*"; }

[[ -x $ENROL ]] || die "missing $ENROL"
[[ -x $BOOT ]] || die "missing $BOOT"

tmp=$(mktemp -d "${TMPDIR:-/tmp}/data-disk-r2.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/bin" "$tmp/root"

# Stub dangerous tools so a confinement miss never touches a real disk.
cat >"$tmp/bin/cryptsetup" <<'STUB'
#!/usr/bin/env bash
echo "cryptsetup $*" >>"${CALL_LOG:?}"
exit 1
STUB
chmod +x "$tmp/bin/cryptsetup"
export CALL_LOG="$tmp/calls"
: >"$CALL_LOG"

# --- Enrol refuses without Go approval stamp ---
set +e
err=$("$MARK" env AMASTAN_DATA_DISK_ROOT="$tmp/root" PATH="$tmp/bin:$PATH" bash "$ENROL" /dev/sdb 2>&1)
rc=$?
set -e
[[ $rc -ne 0 ]] || die "enrol must refuse when no approval stamp is present"
echo "$err" | grep -qiE 'approv|refus|not approved|validator' || die "enrol refusal must mention approval/validator: $err"
pass "enrol refuses without approval stamp"

# --- Enrol refuses traversal / mapper even if stamped for a different device ---
mkdir -p "$tmp/root/run/amastan"
printf '%s\n' '/dev/sdb' >"$tmp/root/run/amastan/data-disk-approved"
set +e
err=$("$MARK" env AMASTAN_DATA_DISK_ROOT="$tmp/root" PATH="$tmp/bin:$PATH" bash "$ENROL" '/dev/../sda' 2>&1)
rc=$?
set -e
[[ $rc -ne 0 ]] || die "enrol must refuse /dev/../sda"
pass "enrol refuses /dev/../sda"

set +e
err=$("$MARK" env AMASTAN_DATA_DISK_ROOT="$tmp/root" PATH="$tmp/bin:$PATH" bash "$ENROL" /dev/mapper/cryptroot 2>&1)
rc=$?
set -e
[[ $rc -ne 0 ]] || die "enrol must refuse mapper"
pass "enrol refuses /dev/mapper/cryptroot"

# --- Unlock model: TPM/clevis + recovery/passphrase; no key-only-in-/run ---
grep -qE 'clevis luks bind|tpm2' "$ENROL" || die "enrol must TPM2-bind the data disk (same PCR policy as root)"
grep -qiE 'recovery|passphrase|disk-recovery-pending|disk-passphrase' "$ENROL" || \
  die "enrol must add the box recovery/passphrase as a second keyslot"
if grep -qE 'dd if=/dev/urandom' "$ENROL"; then
  die "enrol must not generate a random keyfile as the sole unlock"
fi
pass "enrol references TPM bind + recovery/passphrase"

# Key material must never be logged (no echo of key file contents).
if grep -nE 'log .*\$pf|log .*passphrase|echo "\$pf"|printf .*\$pf' "$ENROL" "$BOOT"; then
  die "scripts must not log key material"
fi
pass "no key material logged"

# --- Missing data disk: message, marker, no writable root redirect ---
mkdir -p "$tmp/bootroot/etc/amastan" "$tmp/bootroot/run/amastan"
printf '%s\n' '/dev/disk/by-id/FAKE-MISSING' >"$tmp/bootroot/etc/amastan/data-disk.device"
set +e
out=$("$MARK" env AMASTAN_DATA_DISK_ROOT="$tmp/bootroot" PATH="$tmp/bin:$PATH" bash "$BOOT" 2>&1)
rc=$?
set -e
echo "$out" | grep -qi 'data disk missing' || die "boot must say data disk missing, got: $out"
[[ -f $tmp/bootroot/run/amastan/data-disk-missing ]] || die "boot must write data-disk-missing marker"
# Must NOT leave a writable data tree on the root FS for services to fill.
if [[ -d $tmp/bootroot/var/lib/amastan/data ]] && [[ -w $tmp/bootroot/var/lib/amastan/data ]]; then
  # writable empty dir on root is a silent redirect — forbidden when missing marker is set
  die "missing disk must not leave a writable data path on the root filesystem"
fi
pass "missing data disk: message + marker, no silent root redirect"

# Stack unit must refuse to start when the missing marker is present.
STACK="$REPO_ROOT/packaging/image/files/amastan-stack.service"
grep -q 'ConditionPathExists=!/run/amastan/data-disk-missing' "$STACK" || \
  die "amastan-stack.service must not start when data-disk-missing marker is present"
pass "stack unit gated on data-disk-missing marker"

# --- first-boot-enrol LVM-aware LUKS detect ---
ENROL_SH="$REPO_ROOT/scripts/productization/disk-encryption/first-boot-enrol.sh"
grep -qE 'detect_luks_via_lvm_walk|PKNAME|lvm' "$ENROL_SH" || \
  die "first-boot-enrol.sh must walk LVM (LV→PV→crypt) to find the LUKS device"
pass "first-boot-enrol.sh mentions LVM walk"

echo "$ME: OK"
