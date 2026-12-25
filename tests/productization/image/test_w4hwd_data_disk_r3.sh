#!/usr/bin/env bash
# W4-HW-d round 3: HMAC approval, shell re-checks fail-closed, mount gating when enrolled.
# Fakes only — never touches a real disk.
set -euo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
# W9-SEC1 R2: the step's test values (staging root, sysfs, keys, passphrase, PCRs) are test-gated:
# every run of the step is under the disposable-VM marker (the harness first: the test PATH's fakes
# are for the step, not for the harness).
MARK="$REPO_ROOT/tests/productization/with_disposable_marker.sh"
ENROL="$REPO_ROOT/packaging/image/files/amastan-data-disk-enrol"
BOOT="$REPO_ROOT/packaging/image/files/amastan-data-disk-boot"
STACK="$REPO_ROOT/packaging/image/files/amastan-stack.service"
ME=test_w4hwd_data_disk_r3
die() { printf '%s: FAIL: %s\n' "$ME" "$*" >&2; exit 1; }
pass() { printf '%s: OK: %s\n' "$ME" "$*"; }

[[ -x $ENROL ]] || die "missing $ENROL"
[[ -x $BOOT ]] || die "missing $BOOT"

tmp=$(mktemp -d "${TMPDIR:-/tmp}/data-disk-r3.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/bin" "$tmp/root/run/amastan" "$tmp/root/var/lib/amastan" "$tmp/root/etc/amastan"

# Stub tools: record calls; default to "empty disk" answers so confinement gaps are visible.
export CALL_LOG="$tmp/calls"
: >"$CALL_LOG"

cat >"$tmp/bin/cryptsetup" <<'STUB'
#!/usr/bin/env bash
echo "cryptsetup $*" >>"${CALL_LOG:?}"
# Pretend format would proceed — tests must refuse before this for forged/stale cases.
exit 0
STUB
chmod +x "$tmp/bin/cryptsetup"

cat >"$tmp/bin/lsblk" <<'STUB'
#!/usr/bin/env bash
echo "lsblk $*" >>"${CALL_LOG:?}"
# Default: whole disk, no partitions, not root.
case "$*" in
  *-no\ TYPE*|*TYPE*)
    printf 'disk\n'
    ;;
  *-ndo\ PKNAME*|*PKNAME*)
    printf '\n'
    ;;
  *-no\ NAME,TYPE*|*NAME,TYPE*)
    printf 'sdb disk\n'
    ;;
  *-bno\ SIZE*|*SIZE*)
    # 60 GiB
    printf '%s\n' $((60*1024*1024*1024))
    ;;
  *-ndo\ SERIAL*|*SERIAL*|*WWN*|*wwn*)
    printf 'FAKEWWN001\n'
    ;;
  *)
    printf 'sdb\n'
    ;;
esac
exit 0
STUB
chmod +x "$tmp/bin/lsblk"

cat >"$tmp/bin/wipefs" <<'STUB'
#!/usr/bin/env bash
echo "wipefs $*" >>"${CALL_LOG:?}"
# Empty = no signature
exit 0
STUB
chmod +x "$tmp/bin/wipefs"

cat >"$tmp/bin/blkid" <<'STUB'
#!/usr/bin/env bash
echo "blkid $*" >>"${CALL_LOG:?}"
exit 2
STUB
chmod +x "$tmp/bin/blkid"

cat >"$tmp/bin/findmnt" <<'STUB'
#!/usr/bin/env bash
echo "findmnt $*" >>"${CALL_LOG:?}"
# Not mounted / root SOURCE for root-walk tests
if [[ $* == *SOURCE* ]]; then
  printf '/dev/mapper/vg0-root\n'
  exit 0
fi
exit 1
STUB
chmod +x "$tmp/bin/findmnt"

# Approval key (0600) — product must use HMAC, not plaintext path stamp.
KEY="$tmp/root/var/lib/amastan/data-disk-approval.key"
printf 'test-approval-key-material-32b!!' >"$KEY"
chmod 0600 "$KEY"

# --- Plaintext stamp (legacy) must not unlock enrol ---
printf '%s\n' '/dev/sdb' >"$tmp/root/run/amastan/data-disk-approved"
set +e
err=$("$MARK" env AMASTAN_DATA_DISK_ROOT="$tmp/root" PATH="$tmp/bin:$PATH" bash "$ENROL" /dev/sdb 2>&1)
rc=$?
set -e
[[ $rc -ne 0 ]] || die "plaintext approval stamp must be refused"
echo "$err" | grep -qiE 'approv|hmac|signature|invalid|refus' || die "refusal must mention approval/hmac: $err"
pass "plaintext stamp refused"

# --- Forged HMAC approval refused ---
# Product writes HMAC tokens; a hand-edited line must not pass.
printf 'v1|/dev/sdb|wwn-FAKE|64424509440|9999999999|deadbeef|0000000000000000000000000000000000000000000000000000000000000000\n' \
  >"$tmp/root/run/amastan/data-disk-approved"
set +e
err=$("$MARK" env AMASTAN_DATA_DISK_ROOT="$tmp/root" PATH="$tmp/bin:$PATH" bash "$ENROL" /dev/sdb 2>&1)
rc=$?
set -e
[[ $rc -ne 0 ]] || die "forged HMAC approval must be refused"
pass "forged HMAC approval refused"

# --- Enrol must delete approval on failure (single-use / no leftover forge target) ---
[[ ! -f $tmp/root/run/amastan/data-disk-approved ]] || \
  die "approval must be deleted on use or failure (still present after forged attempt)"
pass "approval deleted after failed enrol"

# --- Signed approval + wipefs probe failure → refuse (re-check fail-closed) ---
# Hex key matching Go EnsureApprovalKey encoding.
printf '%s\n' '00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff' >"$KEY"
chmod 0600 "$KEY"
SIZE=$((60*1024*1024*1024))
ID=serial-FAKEWWN001
TS=$(date +%s)
NONCE=aabbccddeeff00112233445566778899
PAYLOAD=$(printf 'v1|%s|%s|%s|%s|%s' /dev/sdb "$ID" "$SIZE" "$TS" "$NONCE")
MAC=$(printf '%s' "$PAYLOAD" | openssl dgst -sha256 -mac HMAC -macopt "hexkey:$(tr -d '\n' <"$KEY")" | awk '{print $NF}')
printf '%s|%s\n' "$PAYLOAD" "$MAC" >"$tmp/root/run/amastan/data-disk-approved"

cat >"$tmp/bin/wipefs" <<'STUB'
#!/usr/bin/env bash
echo "wipefs $*" >>"${CALL_LOG:?}"
echo "wipefs: probe error" >&2
exit 1
STUB
chmod +x "$tmp/bin/wipefs"
set +e
err=$("$MARK" env AMASTAN_DATA_DISK_ROOT="$tmp/root" PATH="$tmp/bin:$PATH" bash "$ENROL" /dev/sdb 2>&1)
rc=$?
set -e
[[ $rc -ne 0 ]] || die "signed device must still refuse when wipefs re-check fails"
echo "$err" | grep -qiE 'wipefs|signature probe|probe failed' || die "refusal must cite wipefs/probe: $err"
pass "signed approval refused when wipefs re-check fails"
rm -f "$tmp/root/run/amastan/data-disk-approved"

# Restore clean wipefs
cat >"$tmp/bin/wipefs" <<'STUB'
#!/usr/bin/env bash
echo "wipefs $*" >>"${CALL_LOG:?}"
exit 0
STUB
chmod +x "$tmp/bin/wipefs"

# --- Enrol script must independently re-check whole-disk/signature/mount/size/root ---
grep -qE 'wipefs|blkid' "$ENROL" || die "enrol must re-check signatures (wipefs/blkid)"
grep -qE 'findmnt|/proc/mounts' "$ENROL" || die "enrol must re-check not mounted"
grep -qE '50|DataDiskMin|min.*GB|GiB' "$ENROL" || die "enrol must re-check size >= 50 GB"
grep -qE 'PKNAME|RootWhole|system disk|root disk' "$ENROL" || die "enrol must re-check not root disk via PKNAME walk"
grep -qiE 'hmac|openssl dgst|HMAC' "$ENROL" || die "enrol must verify HMAC approval"
pass "enrol re-checks and HMAC present in script"

# --- When enrolled, writers require ConditionPathIsMountPoint ---
# Drop-ins or unit fragments must gate stack + docker on the data mount.
DROP_STACK="$REPO_ROOT/packaging/image/files/amastan-stack.service.d-data-disk-mount.conf"
DROP_DOCKER="$REPO_ROOT/packaging/image/files/docker.service.d-data-disk-mount.conf"
[[ -f $DROP_STACK ]] || die "missing stack data-disk mount drop-in template $DROP_STACK"
[[ -f $DROP_DOCKER ]] || die "missing docker data-disk mount drop-in template $DROP_DOCKER"
grep -q 'ConditionPathIsMountPoint=/var/lib/amastan/data' "$DROP_STACK" || \
  die "stack drop-in must ConditionPathIsMountPoint=/var/lib/amastan/data"
grep -q 'ConditionPathIsMountPoint=/var/lib/amastan/data' "$DROP_DOCKER" || \
  die "docker drop-in must ConditionPathIsMountPoint=/var/lib/amastan/data"
grep -q 'ConditionPathIsMountPoint=/var/lib/amastan/data' "$ENROL" || \
  grep -q 'data-disk-mount.conf' "$ENROL" || \
  die "enrol must install mount drop-ins when a data disk is enrolled"
pass "mount ConditionPathIsMountPoint drop-ins present and installed by enrol"

# Boot must not claim ConditionPathIsMountPoint is already on units (false comment).
if grep -n 'ConditionPathIsMountPoint' "$BOOT" | grep -qi 'units'; then
  # Allow only if it does not claim units already have it as a done fact.
  if grep -E 'Leave \$MOUNT|units ConditionPathIsMountPoint' "$BOOT"; then
    die "boot script still has the false ConditionPathIsMountPoint comment"
  fi
fi
# Explicit: the known false comment text must be gone.
if grep -q 'units ConditionPathIsMountPoint=/var/lib/amastan/data' "$BOOT"; then
  die "remove false comment claiming units already have ConditionPathIsMountPoint"
fi
pass "false ConditionPathIsMountPoint comment removed from boot"

# Stack still refuses when missing marker is set (kept from r2).
grep -q 'ConditionPathExists=!/run/amastan/data-disk-missing' "$STACK" || \
  die "stack must keep data-disk-missing gate"
pass "stack missing-marker gate kept"

echo "$ME: OK"
