#!/usr/bin/env bash
# W4-HW-d round 4: fail-closed lsblk probes, boot mount drop-ins on upgrade,
# shared WWN→serial→by-id identity, constant-time HMAC compare.
# Fakes only — never touches a real disk.
set -euo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
# W9-SEC1 R2: the step's test values (staging root, sysfs, keys, passphrase, PCRs) are test-gated:
# every run of the step is under the disposable-VM marker (the harness first: the test PATH's fakes
# are for the step, not for the harness).
MARK="$REPO_ROOT/tests/productization/with_disposable_marker.sh"
ENROL="$REPO_ROOT/packaging/image/files/amastan-data-disk-enrol"
BOOT="$REPO_ROOT/packaging/image/files/amastan-data-disk-boot"
DROP_STACK="$REPO_ROOT/packaging/image/files/amastan-stack.service.d-data-disk-mount.conf"
DROP_DOCKER="$REPO_ROOT/packaging/image/files/docker.service.d-data-disk-mount.conf"
ME=test_w4hwd_data_disk_r4
die() { printf '%s: FAIL: %s\n' "$ME" "$*" >&2; exit 1; }
pass() { printf '%s: OK: %s\n' "$ME" "$*"; }

[[ -x $ENROL ]] || die "missing $ENROL"
[[ -x $BOOT ]] || die "missing $BOOT"
[[ -f $DROP_STACK && -f $DROP_DOCKER ]] || die "missing mount drop-in templates"

tmp=$(mktemp -d "${TMPDIR:-/tmp}/data-disk-r4.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/bin" "$tmp/root/run/amastan" "$tmp/root/var/lib/amastan" \
  "$tmp/root/etc/amastan" "$tmp/by-id" "$tmp/proc"

export CALL_LOG="$tmp/calls"
: >"$CALL_LOG"

# --- Baseline stubs (empty whole disk) ---
cat >"$tmp/bin/cryptsetup" <<'STUB'
#!/usr/bin/env bash
echo "cryptsetup $*" >>"${CALL_LOG:?}"
case "$*" in
  *luksFormat*) exit 0 ;;
  isLuks*) exit 1 ;;  # not yet LUKS
  *) exit 0 ;;
esac
STUB
chmod +x "$tmp/bin/cryptsetup"

cat >"$tmp/bin/lsblk" <<'STUB'
#!/usr/bin/env bash
echo "lsblk $*" >>"${CALL_LOG:?}"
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
    printf '%s\n' $((60*1024*1024*1024))
    ;;
  *-ndo\ WWN*|*WWN*)
    printf 'DEADBEEF001\n'
    ;;
  *-ndo\ SERIAL*|*SERIAL*)
    printf 'SERIALONLY\n'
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
if [[ $* == *SOURCE* ]]; then
  printf '/dev/mapper/vg0-root\n'
  exit 0
fi
exit 1
STUB
chmod +x "$tmp/bin/findmnt"

cat >"$tmp/bin/mkfs.ext4" <<'STUB'
#!/usr/bin/env bash
echo "mkfs.ext4 $*" >>"${CALL_LOG:?}"
exit 0
STUB
chmod +x "$tmp/bin/mkfs.ext4"

cat >"$tmp/bin/mount" <<'STUB'
#!/usr/bin/env bash
echo "mount $*" >>"${CALL_LOG:?}"
exit 0
STUB
chmod +x "$tmp/bin/mount"

KEY="$tmp/root/var/lib/amastan/data-disk-approval.key"
printf '%s\n' '00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff' >"$KEY"
chmod 0600 "$KEY"

# Passphrase so a confinement miss that reaches format would continue past key checks.
printf 'test-passphrase-not-real\n' >"$tmp/root/run/amastan/disk-passphrase"
chmod 0600 "$tmp/root/run/amastan/disk-passphrase"

sign_approval() {
  local path=$1 id=$2 size=$3
  local ts nonce payload mac
  ts=$(date +%s)
  nonce=aabbccddeeff00112233445566778899
  payload=$(printf 'v1|%s|%s|%s|%s|%s' "$path" "$id" "$size" "$ts" "$nonce")
  mac=$(printf '%s' "$payload" | openssl dgst -sha256 -mac HMAC -macopt "hexkey:$(tr -d '\n' <"$KEY")" | awk '{print $NF}')
  printf '%s|%s\n' "$payload" "$mac" >"$tmp/root/run/amastan/data-disk-approved"
}

SIZE=$((60*1024*1024*1024))

# =============================================================================
# P1: lsblk NAME,TYPE probe error must refuse BEFORE luksFormat
# =============================================================================
sign_approval /dev/sdb "wwn-DEADBEEF001" "$SIZE"
cat >"$tmp/bin/lsblk" <<'STUB'
#!/usr/bin/env bash
echo "lsblk $*" >>"${CALL_LOG:?}"
case "$*" in
  *-no\ TYPE*|*-ndo\ TYPE*|*[[:space:]]TYPE)
    # Whole-disk TYPE ok so we reach the partition re-check.
    if [[ $* == *NAME,TYPE* ]]; then
      echo "lsblk: NAME,TYPE probe error" >&2
      exit 1
    fi
    printf 'disk\n'
    ;;
  *-no\ NAME,TYPE*|*NAME,TYPE*)
    echo "lsblk: NAME,TYPE probe error" >&2
    exit 1
    ;;
  *-ndo\ PKNAME*|*PKNAME*)
    printf '\n'
    ;;
  *-bno\ SIZE*|*SIZE*)
    printf '%s\n' $((60*1024*1024*1024))
    ;;
  *-ndo\ WWN*|*WWN*)
    printf 'DEADBEEF001\n'
    ;;
  *-ndo\ SERIAL*|*SERIAL*)
    printf 'SERIALONLY\n'
    ;;
  *)
    printf 'sdb\n'
    ;;
esac
exit 0
STUB
chmod +x "$tmp/bin/lsblk"
: >"$CALL_LOG"
set +e
err=$("$MARK" env AMASTAN_DATA_DISK_ROOT="$tmp/root" PATH="$tmp/bin:$PATH" bash "$ENROL" /dev/sdb 2>&1)
rc=$?
set -e
[[ $rc -ne 0 ]] || die "lsblk NAME,TYPE error must refuse enrol (got rc=0)"
echo "$err" | grep -qiE 'lsblk|partition probe|probe failed|NAME,TYPE' || \
  die "refusal must cite lsblk/partition probe: $err"
if grep -q 'luksFormat' "$CALL_LOG"; then
  die "lsblk NAME,TYPE failure must not reach cryptsetup luksFormat (CALL_LOG has it)"
fi
pass "lsblk NAME,TYPE error refuses before luksFormat"
rm -f "$tmp/root/run/amastan/data-disk-approved"

# Restore clean lsblk
cat >"$tmp/bin/lsblk" <<'STUB'
#!/usr/bin/env bash
echo "lsblk $*" >>"${CALL_LOG:?}"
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
    printf '%s\n' $((60*1024*1024*1024))
    ;;
  *-ndo\ WWN*|*WWN*)
    printf 'DEADBEEF001\n'
    ;;
  *-ndo\ SERIAL*|*SERIAL*)
    printf 'SERIALONLY\n'
    ;;
  *)
    printf 'sdb\n'
    ;;
esac
exit 0
STUB
chmod +x "$tmp/bin/lsblk"

# Probe-error matrix: each of these must refuse and never luksFormat.
probe_refuse() {
  local name=$1
  shift
  sign_approval /dev/sdb "wwn-DEADBEEF001" "$SIZE"
  # Apply probe override hooks from caller via env PROBE_HOOK script snippet path
  local hook=$1
  # shellcheck disable=SC1090
  source "$hook"
  : >"$CALL_LOG"
  set +e
  err=$("$MARK" env AMASTAN_DATA_DISK_ROOT="$tmp/root" PATH="$tmp/bin:$PATH" bash "$ENROL" /dev/sdb 2>&1)
  rc=$?
  set -e
  [[ $rc -ne 0 ]] || die "$name: probe error must refuse"
  if grep -q 'luksFormat' "$CALL_LOG"; then
    die "$name: must not reach luksFormat"
  fi
  pass "$name refuses before luksFormat"
  rm -f "$tmp/root/run/amastan/data-disk-approved"
  # restore baseline stubs after each hook
  cat >"$tmp/bin/wipefs" <<'STUB'
#!/usr/bin/env bash
echo "wipefs $*" >>"${CALL_LOG:?}"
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
if [[ $* == *SOURCE* ]]; then
  printf '/dev/mapper/vg0-root\n'
  exit 0
fi
exit 1
STUB
  chmod +x "$tmp/bin/findmnt"
  cat >"$tmp/bin/lsblk" <<'STUB'
#!/usr/bin/env bash
echo "lsblk $*" >>"${CALL_LOG:?}"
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
    printf '%s\n' $((60*1024*1024*1024))
    ;;
  *-ndo\ WWN*|*WWN*)
    printf 'DEADBEEF001\n'
    ;;
  *-ndo\ SERIAL*|*SERIAL*)
    printf 'SERIALONLY\n'
    ;;
  *)
    printf 'sdb\n'
    ;;
esac
exit 0
STUB
  chmod +x "$tmp/bin/lsblk"
}

cat >"$tmp/hook_wipefs.sh" <<'HOOK'
cat >"$tmp/bin/wipefs" <<'STUB'
#!/usr/bin/env bash
echo "wipefs $*" >>"${CALL_LOG:?}"
exit 1
STUB
chmod +x "$tmp/bin/wipefs"
HOOK

cat >"$tmp/hook_type.sh" <<'HOOK'
cat >"$tmp/bin/lsblk" <<'STUB'
#!/usr/bin/env bash
echo "lsblk $*" >>"${CALL_LOG:?}"
case "$*" in
  *-no\ TYPE*|*TYPE*)
    if [[ $* == *NAME,TYPE* ]]; then
      printf 'sdb disk\n'
      exit 0
    fi
    echo "lsblk TYPE failed" >&2
    exit 1
    ;;
  *-no\ NAME,TYPE*|*NAME,TYPE*)
    printf 'sdb disk\n'
    ;;
  *-ndo\ PKNAME*|*PKNAME*)
    printf '\n'
    ;;
  *-bno\ SIZE*|*SIZE*)
    printf '%s\n' $((60*1024*1024*1024))
    ;;
  *-ndo\ WWN*|*WWN*)
    printf 'DEADBEEF001\n'
    ;;
  *-ndo\ SERIAL*|*SERIAL*)
    printf 'SERIALONLY\n'
    ;;
  *)
    printf 'sdb\n'
    ;;
esac
exit 0
STUB
chmod +x "$tmp/bin/lsblk"
HOOK

cat >"$tmp/hook_size.sh" <<'HOOK'
cat >"$tmp/bin/lsblk" <<'STUB'
#!/usr/bin/env bash
echo "lsblk $*" >>"${CALL_LOG:?}"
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
    echo "lsblk SIZE failed" >&2
    exit 1
    ;;
  *-ndo\ WWN*|*WWN*)
    printf 'DEADBEEF001\n'
    ;;
  *-ndo\ SERIAL*|*SERIAL*)
    printf 'SERIALONLY\n'
    ;;
  *)
    printf 'sdb\n'
    ;;
esac
exit 0
STUB
chmod +x "$tmp/bin/lsblk"
HOOK

cat >"$tmp/hook_findmnt_root.sh" <<'HOOK'
cat >"$tmp/bin/findmnt" <<'STUB'
#!/usr/bin/env bash
echo "findmnt $*" >>"${CALL_LOG:?}"
if [[ $* == *SOURCE* ]]; then
  echo "findmnt: SOURCE probe failed" >&2
  exit 1
fi
exit 1
STUB
chmod +x "$tmp/bin/findmnt"
HOOK

probe_refuse "wipefs error" "$tmp/hook_wipefs.sh"
probe_refuse "lsblk TYPE error" "$tmp/hook_type.sh"
probe_refuse "lsblk SIZE error" "$tmp/hook_size.sh"
probe_refuse "findmnt root SOURCE error" "$tmp/hook_findmnt_root.sh"

# Empty TYPE output (err==nil equivalent: exit 0, blank) must refuse.
sign_approval /dev/sdb "wwn-DEADBEEF001" "$SIZE"
cat >"$tmp/bin/lsblk" <<'STUB'
#!/usr/bin/env bash
echo "lsblk $*" >>"${CALL_LOG:?}"
case "$*" in
  *-no\ TYPE*|*TYPE*)
    if [[ $* == *NAME,TYPE* ]]; then
      printf 'sdb disk\n'
      exit 0
    fi
    printf '\n'  # empty type
    exit 0
    ;;
  *-no\ NAME,TYPE*|*NAME,TYPE*)
    printf 'sdb disk\n'
    ;;
  *-ndo\ PKNAME*|*PKNAME*)
    printf '\n'
    ;;
  *-bno\ SIZE*|*SIZE*)
    printf '%s\n' $((60*1024*1024*1024))
    ;;
  *-ndo\ WWN*|*WWN*)
    printf 'DEADBEEF001\n'
    ;;
  *-ndo\ SERIAL*|*SERIAL*)
    printf 'SERIALONLY\n'
    ;;
  *)
    printf 'sdb\n'
    ;;
esac
exit 0
STUB
chmod +x "$tmp/bin/lsblk"
: >"$CALL_LOG"
set +e
err=$("$MARK" env AMASTAN_DATA_DISK_ROOT="$tmp/root" PATH="$tmp/bin:$PATH" bash "$ENROL" /dev/sdb 2>&1)
rc=$?
set -e
[[ $rc -ne 0 ]] || die "empty lsblk TYPE must refuse"
if grep -q 'luksFormat' "$CALL_LOG"; then
  die "empty TYPE must not reach luksFormat"
fi
pass "empty lsblk TYPE refuses before luksFormat"
rm -f "$tmp/root/run/amastan/data-disk-approved"

# Restore lsblk baseline
cat >"$tmp/bin/lsblk" <<'STUB'
#!/usr/bin/env bash
echo "lsblk $*" >>"${CALL_LOG:?}"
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
    printf '%s\n' $((60*1024*1024*1024))
    ;;
  *-ndo\ WWN*|*WWN*)
    printf 'DEADBEEF001\n'
    ;;
  *-ndo\ SERIAL*|*SERIAL*)
    printf 'SERIALONLY\n'
    ;;
  *)
    printf 'sdb\n'
    ;;
esac
exit 0
STUB
chmod +x "$tmp/bin/lsblk"

# =============================================================================
# P2: boot ensures docker+stack mount drop-ins when enrol record present (upgrade)
# =============================================================================
bootroot="$tmp/boot_upgrade"
mkdir -p "$bootroot/etc/amastan" "$bootroot/run/amastan" "$bootroot/usr/lib/amastan" \
  "$bootroot/etc/systemd/system"
printf '%s\n' '/dev/disk/by-id/FAKE-MISSING' >"$bootroot/etc/amastan/data-disk.device"
cp "$DROP_STACK" "$bootroot/usr/lib/amastan/amastan-stack.service.d-data-disk-mount.conf"
cp "$DROP_DOCKER" "$bootroot/usr/lib/amastan/docker.service.d-data-disk-mount.conf"
# Simulate pre-r3 enrol: record present, drop-ins NOT installed under /etc/systemd.
[[ ! -e $bootroot/etc/systemd/system/docker.service.d/50-data-disk-mount.conf ]] || \
  die "precondition: docker drop-in must be absent before boot"
[[ ! -e $bootroot/etc/systemd/system/amastan-stack.service.d/50-data-disk-mount.conf ]] || \
  die "precondition: stack drop-in must be absent before boot"
# Point boot at templates via copying script dir layout: boot looks next to itself and /usr/lib/amastan.
# Use AMASTAN_DATA_DISK_ROOT; boot must also find templates under prefix/usr/lib/amastan OR we
# install a wrapper. Product boot should search prefix + /usr/lib/amastan.
set +e
out=$("$MARK" env AMASTAN_DATA_DISK_ROOT="$bootroot" PATH="$tmp/bin:$PATH" bash "$BOOT" 2>&1)
set -e
echo "$out" | grep -qi 'data disk missing' || die "boot should still report missing disk, got: $out"
[[ -f $bootroot/etc/systemd/system/docker.service.d/50-data-disk-mount.conf ]] || \
  die "boot must install docker mount drop-in when enrol record present (upgrade path)"
[[ -f $bootroot/etc/systemd/system/amastan-stack.service.d/50-data-disk-mount.conf ]] || \
  die "boot must install stack mount drop-in when enrol record present (upgrade path)"
grep -q 'ConditionPathIsMountPoint=/var/lib/amastan/data' \
  "$bootroot/etc/systemd/system/docker.service.d/50-data-disk-mount.conf" || \
  die "docker drop-in must gate on data mount"
grep -q 'ConditionPathIsMountPoint=/var/lib/amastan/data' \
  "$bootroot/etc/systemd/system/amastan-stack.service.d/50-data-disk-mount.conf" || \
  die "stack drop-in must gate on data mount"
pass "boot installs mount drop-ins on upgrade when enrol record present"

# Without enrol record, boot must not install drop-ins (behaviour unchanged).
bootclean="$tmp/boot_clean"
mkdir -p "$bootclean/etc/amastan" "$bootclean/run/amastan" "$bootclean/etc/systemd/system"
set +e
"$MARK" env AMASTAN_DATA_DISK_ROOT="$bootclean" PATH="$tmp/bin:$PATH" bash "$BOOT" >/dev/null 2>&1
set -e
[[ ! -e $bootclean/etc/systemd/system/docker.service.d/50-data-disk-mount.conf ]] || \
  die "boot must not install docker drop-in when no enrol record"
[[ ! -e $bootclean/etc/systemd/system/amastan-stack.service.d/50-data-disk-mount.conf ]] || \
  die "boot must not install stack drop-in when no enrol record"
pass "boot leaves units ungated when no data disk enrolled"

# =============================================================================
# P3: identity order WWN → serial → by-id path (shell matches Go fixture)
# Fixture values must match TestPickDeviceIdentitySharedFixture in Go.
# =============================================================================
# Documented order must appear in both Go and shell.
grep -qE 'WWN.*serial|wwn.*serial|Device identity preference' \
  "$REPO_ROOT/appliance-cli/internal/datadisk/validate.go" || \
  die "Go must document identity order WWN then serial then by-id"
grep -qE 'WWN.*serial|wwn.*serial|identity preference|Device identity' "$ENROL" || \
  die "enrol must document identity order WWN then serial then by-id"

# Behavioral: by-id has only ata-OLD (serial-like); lsblk WWN present → must prefer wwn-*.
# Approval stamped with wwn-DEADBEEF001 must pass identity; ata-OLD must fail.
mkdir -p "$tmp/dev/disk/by-id"
ln -sfn /dev/sdb "$tmp/dev/disk/by-id/ata-OLD"
# Identity probe in product reads host /dev/disk/by-id; we cannot remount that here.
# Instead assert the shell function preference via a sourced unit test of the algorithm
# by running enrol with AMASTAN_DATA_DISK_BY_ID override (product must honour for tests)
# OR by checking that with no by-id available, WWN from lsblk is used — and that
# Go PickDeviceIdentity matches the same fixture table (tested in Go).
#
# Shell behavioural gate without host by-id: when by-id dir empty/missing, identity
# must be wwn-<lsblk WWN>. Sign with that and ensure we get past identity (fail later
# only on missing crypt tools chain is OK — we stop before format via wipefs error? 
# Better: check mismatch refuses ata-OLD while wwn works past identity).

# Prefer: stamp with wrong by-id-style identity while lsblk reports WWN → identity mismatch.
sign_approval /dev/sdb "ata-OLD" "$SIZE"
: >"$CALL_LOG"
set +e
err=$("$MARK" env AMASTAN_DATA_DISK_ROOT="$tmp/root" PATH="$tmp/bin:$PATH" bash "$ENROL" /dev/sdb 2>&1)
rc=$?
set -e
[[ $rc -ne 0 ]] || die "approval id ata-OLD must mismatch when live identity prefers WWN"
echo "$err" | grep -qiE 'identity' || die "must cite identity mismatch: $err"
if grep -q 'luksFormat' "$CALL_LOG"; then
  die "identity mismatch must not reach luksFormat"
fi
pass "shell prefers WWN over serial-like by-id name (ata-OLD mismatch)"
rm -f "$tmp/root/run/amastan/data-disk-approved"

# Stamp with WWN from lsblk — identity must match (may still fail later for other reasons
# in stubbed env; must NOT fail with identity mismatch).
sign_approval /dev/sdb "wwn-DEADBEEF001" "$SIZE"
# Make wipefs fail so we stop safely after identity.
cat >"$tmp/bin/wipefs" <<'STUB'
#!/usr/bin/env bash
echo "wipefs $*" >>"${CALL_LOG:?}"
exit 1
STUB
chmod +x "$tmp/bin/wipefs"
set +e
err=$("$MARK" env AMASTAN_DATA_DISK_ROOT="$tmp/root" PATH="$tmp/bin:$PATH" bash "$ENROL" /dev/sdb 2>&1)
rc=$?
set -e
[[ $rc -ne 0 ]] || die "expected wipefs refuse after identity ok"
echo "$err" | grep -qiE 'identity' && die "WWN approval must not fail identity: $err"
echo "$err" | grep -qiE 'wipefs|probe failed|signature' || die "expected wipefs refusal: $err"
pass "shell identity matches wwn-DEADBEEF001 from lsblk WWN"
rm -f "$tmp/root/run/amastan/data-disk-approved"
cat >"$tmp/bin/wipefs" <<'STUB'
#!/usr/bin/env bash
echo "wipefs $*" >>"${CALL_LOG:?}"
exit 0
STUB
chmod +x "$tmp/bin/wipefs"

# =============================================================================
# P4: constant-time HMAC compare in shell (HMAC(key,a) vs HMAC(key,b) or helper)
# =============================================================================
grep -qE 'hmac_hex|HMAC\(key|constant.time|hmac_equal|compare.*HMAC' "$ENROL" || \
  die "enrol must use constant-time HMAC compare (HMAC both sides or helper)"
# Must not rely solely on [[ \$GOT == \"\$A_MAC\" ]] as the only compare.
if grep -nE '\[\[.*\$GOT == \"\$A_MAC\"\]\]|\[\[.*\$GOT == \$A_MAC\]\]' "$ENROL"; then
  # Allow only if preceded by HMAC-of-both pattern in nearby lines — else fail.
  if ! grep -qE 'hmac_hex|HMAC both|mac_a|mac_b|H1=|H2=' "$ENROL"; then
    die "direct MAC string compare without constant-time helper is forbidden"
  fi
fi
pass "enrol uses constant-time HMAC compare pattern"

echo "$ME: OK"
