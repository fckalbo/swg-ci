#!/usr/bin/env bash
# luks-loop-test.sh — real cryptsetup/clevis enrolment on a disposable loop device (needs root).
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=scripts/productization/lib-install-disk-encryption-tree.sh
source "$REPO_ROOT/scripts/productization/lib-install-disk-encryption-tree.sh"
ENROL="$REPO_ROOT/scripts/productization/disk-encryption/first-boot-enrol.sh"

log() { printf 'luks-loop-test: %s\n' "$*"; }
die() { printf 'luks-loop-test: %s\n' "$*" >&2; exit 1; }

if [[ ${EUID:-0} -ne 0 ]]; then
  die "run as root (sudo) — losetup and cryptsetup require it"
fi
DISPOSABLE_VM_MARKER=/etc/amastan/disposable-vm-test
mkdir -p /etc/amastan
: >"$DISPOSABLE_VM_MARKER"
chmod 0644 "$DISPOSABLE_VM_MARKER"
modprobe dm_mod 2>/dev/null || true
modprobe dm_crypt 2>/dev/null || true
if ! modprobe dm_delay 2>/dev/null && [[ ! -d /sys/module/dm_delay ]]; then
  die "kernel module dm_delay is required for interrupted reencrypt resume test (modprobe dm_delay failed)"
fi
if ! dmsetup version >/dev/null 2>&1; then
  die "device-mapper unavailable (no dm_mod in this kernel — run on ubuntu-24.04 GitHub Actions or bare metal)"
fi

require_cmd() {
  command -v "$1" >/dev/null 2>&1 || die "missing command: $1"
}

for c in cryptsetup losetup mkfs.ext4 mount umount jq python3 sha256sum dmsetup blockdev systemd-run; do
  require_cmd "$c"
done
if command -v udevadm >/dev/null 2>&1; then
  HAVE_UDEVADM=1
else
  HAVE_UDEVADM=0
fi

dm_settle() {
  sync 2>/dev/null || true
  if [[ $HAVE_UDEVADM -eq 1 ]]; then
    udevadm settle --timeout=60 2>/dev/null || true
  fi
}

wait_pid_gone() {
  local pid=$1
  [[ -n $pid ]] || return 0
  wait "$pid" 2>/dev/null || true
  local i=0
  while kill -0 "$pid" 2>/dev/null && [[ $i -lt 600 ]]; do
    i=$((i + 1))
    if [[ $((i % 50)) -eq 0 ]]; then
      sleep 0.01
    fi
  done
  kill -0 "$pid" 2>/dev/null && die "process $pid still running after SIGKILL wait"
  dm_settle
}

dm_dev_holders() {
  local map_path=$1
  [[ -e $map_path ]] || return 0
  local majmin holders_dir
  majmin=$(dmsetup info -c --noheadings -o major,minor "$map_path" 2>/dev/null | tr -d '[:space:]')
  [[ -n $majmin ]] || return 0
  holders_dir="/sys/dev/block/${majmin}/holders"
  if [[ -d $holders_dir ]]; then
    ls -A "$holders_dir" 2>/dev/null || true
  fi
}

close_luks_mapping_retry() {
  local map_name=$1
  [[ -n $map_name ]] || return 0
  local tries=0
  while [[ $tries -lt 30 ]]; do
    if ! cryptsetup status "$map_name" >/dev/null 2>&1; then
      dm_settle
      return 0
    fi
    umount -f "$(findmnt -n -o TARGET -S "/dev/mapper/$map_name" 2>/dev/null | head -n1)" 2>/dev/null || true
    cryptsetup luksClose "$map_name" 2>/dev/null || true
    if ! cryptsetup status "$map_name" >/dev/null 2>&1; then
      dm_settle
      return 0
    fi
    local holders
    holders=$(dm_dev_holders "/dev/mapper/$map_name" | tr '\n' ' ' | xargs)
    [[ -n $holders ]] && log "dm-crypt $map_name still has holders: $holders"
    tries=$((tries + 1))
    dm_settle
  done
  die "could not close dm-crypt mapping $map_name"
}

remove_delay_map() {
  local map_name=$1
  [[ -n $map_name ]] || return 0
  local tries=0
  while [[ $tries -lt 30 ]]; do
    if ! dmsetup info "$map_name" >/dev/null 2>&1; then
      return 0
    fi
    local holders
    holders=$(dm_dev_holders "/dev/mapper/$map_name" | tr '\n' ' ' | xargs)
    if [[ -n $holders ]]; then
      log "delay map $map_name still has holders: $holders"
      tries=$((tries + 1))
      dm_settle
      continue
    fi
    if dmsetup remove --retry "$map_name" 2>/dev/null; then
      dm_settle
      return 0
    fi
    tries=$((tries + 1))
    dm_settle
  done
  die "could not remove dm map $map_name (still in use)"
}

cleanup_loop2_stack() {
  umount -f "$WORKDIR/mnt2" 2>/dev/null || true
  if cryptsetup status loopcrypt2 >/dev/null 2>&1; then
    log "teardown: cryptsetup luksClose loopcrypt2"
    cryptsetup luksClose loopcrypt2 2>/dev/null || true
  fi
  dm_settle
  remove_delay_map "luks-delay2"
  if [[ -n ${LOOP2_RAW:-} ]]; then
    losetup -d "$LOOP2_RAW" 2>/dev/null || true
  fi
}

luks_reencrypt_active_on() {
  local dev=$1
  cryptsetup luksDump --dump-json-metadata "$dev" | python3 -c '
import json,sys
d=json.load(sys.stdin)
sys.exit(0 if any(v.get("type")=="reencrypt" for v in d.get("keyslots",{}).values()) else 1)
'
}

# Wrap a loop device in dm-delay (milliseconds per I/O) so reencrypt progress is pollable.
stack_dm_delay() {
  local loop_dev=$1 map_name=$2 delay_ms=${3:-20}
  local sz
  sz=$(blockdev --getsz "$loop_dev")
  dmsetup create "$map_name" --table "0 $sz delay $loop_dev 0 $delay_ms $loop_dev 0 $delay_ms"
  printf '/dev/mapper/%s' "$map_name"
}

# Run resume-only until progress-json percent_complete >= target%, then SIGKILL (no sleep).
interrupt_reencrypt_at_percent() {
  local dev=$1 keyfile=$2 target_pct=${3:-10}
  local pipe="$WORKDIR/reenc-progress.pipe"
  mkfifo "$pipe"
  cryptsetup reencrypt --resume-only "$dev" --key-file="$keyfile" --resilience journal --progress-json - >"$pipe" &
  local repid=$!
  if ! python3 -c '
import json, os, signal, sys
repid = int(sys.argv[1])
target = float(sys.argv[2])
killed = False
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    try:
        o = json.loads(line)
    except json.JSONDecodeError:
        continue
    pc = None
    if o.get("type") == "progress":
        pc = o.get("percent_complete", o.get("percent"))
    if pc is None:
        db = o.get("device_bytes")
        ds = o.get("device_size")
        if db is not None and ds:
            pc = 100.0 * float(db) / float(ds)
    if pc is None:
        if o.get("type") == "end":
            break
        continue
    if isinstance(pc, str):
        pc = pc.rstrip("%").strip()
    pc = float(pc)
    if pc >= target:
        os.kill(repid, signal.SIGKILL)
        killed = True
        break
sys.exit(0 if killed else 2)
' "$repid" "$target_pct" <"$pipe"; then
    wait_pid_gone "$repid"
    rm -f "$pipe"
    die "reencrypt finished before ${target_pct}% (increase dm-delay or image size)"
  fi
  wait_pid_gone "$repid"
  rm -f "$pipe"
  log "reencrypt interrupt: cryptsetup exited; settling device-mapper"
}

luks_dump_redacted() {
  cryptsetup luksDump "$1" | grep -Ev 'Key:|Salt:|Digest:|MK digest|UUID|Cipher|Subsystem|Version|Flags|Payload offset' || true
}

volume_key_sha256() {
  local dev=$1 keyfile=$2
  cryptsetup luksDump --dump-volume-key --key-file="$keyfile" "$dev" 2>/dev/null | sha256sum | awk '{print $1}'
}

WORKDIR=$(mktemp -d)
LOOP2_RAW=""
LOOP2=""
cleanup_on_exit() {
  umount -f "$WORKDIR/mnt" 2>/dev/null || true
  cryptsetup luksClose loopcrypt 2>/dev/null || true
  cleanup_loop2_stack
  losetup -d "${LOOP_DEV:-}" 2>/dev/null || true
  rm -f "${DISPOSABLE_VM_MARKER:-}"
  rm -rf "$WORKDIR"
}
trap cleanup_on_exit EXIT

IMG="$WORKDIR/disk.img"
BOOTSTRAP="$WORKDIR/bootstrap.key"
MANUAL_PP="$WORKDIR/manual.pass"
RECOVERY="$WORKDIR/recovery.pending"
MARKER="amastan-luks-loop-marker"
CALL_LOG="$WORKDIR/enrol-calls.log"
export AMASTAN_DISK_CALL_LOG="$CALL_LOG"

dd if=/dev/urandom of="$IMG" bs=1M count=256 status=none
dd if=/dev/urandom of="$BOOTSTRAP" bs=64 count=1 status=none
MANUAL_PP_PASS="secret-pass-e1-extra"
printf '%s' "$MANUAL_PP_PASS" >"$MANUAL_PP"
chmod 600 "$BOOTSTRAP" "$MANUAL_PP"

cryptsetup luksFormat -q --type luks2 "$IMG" "$BOOTSTRAP"

LOOP_DEV=$(losetup -f --show "$IMG")
export AMASTAN_BOOTSTRAP_KEY_FILE="$BOOTSTRAP"
mkdir -p /run/amastan
printf '%s' "$MANUAL_PP_PASS" >/run/amastan/disk-passphrase
chmod 600 /run/amastan/disk-passphrase
export AMASTAN_SKIP_INITRAMFS=1
export AMASTAN_RECOVERY_PENDING="$RECOVERY"
export AMASTAN_PRINT_TTY=/dev/null
export AMASTAN_FORCE_TPM_ABSENT=1

log "LUKS metadata BEFORE enrolment (no secrets):"
luks_dump_redacted "$LOOP_DEV"
cryptsetup luksDump --dump-json-metadata "$LOOP_DEV" | jq '{keyslots: (.keyslots | keys), tokens: (.tokens | keys), digest0: .digests."0".digest}'

VK_SHA_BEFORE=$(volume_key_sha256 "$LOOP_DEV" "$BOOTSTRAP") || die "volume key dump failed before enrolment"
[[ -n $VK_SHA_BEFORE ]] || die "empty volume key fingerprint before enrolment"

cryptsetup luksOpen --key-file="$BOOTSTRAP" "$LOOP_DEV" loopcrypt
mkfs.ext4 -q /dev/mapper/loopcrypt
mkdir -p "$WORKDIR/mnt"
mount /dev/mapper/loopcrypt "$WORKDIR/mnt"
echo "$MARKER" >"$WORKDIR/mnt/$MARKER"

TPM_NOTE="TPM not exercised (AMASTAN_FORCE_TPM_ABSENT=1; runners lack /dev/tpmrm0 for Clevis)"

log "running first-boot enrolment on $LOOP_DEV ($TPM_NOTE)"
export AMASTAN_PRIV_INVOKED=1
export AMASTAN_I_AM_A_DISPOSABLE_VM=1
export AMASTAN_DISK_DEVICE="$LOOP_DEV"
ENROL_LOG="$WORKDIR/enrol-main.log"
"$ENROL" --i-am-a-disposable-vm --device "$LOOP_DEV" --step unlock-bootstrap 2>&1 | tee -a "$ENROL_LOG"
"$ENROL" --i-am-a-disposable-vm --device "$LOOP_DEV" --step reencrypt 2>&1 | tee -a "$ENROL_LOG"
RECOVERY_CODE=$(cd "$REPO_ROOT/appliance-cli" && AMASTAN_PRIV_INVOKED=1 AMASTAN_I_AM_A_DISPOSABLE_VM=1 \
  AMASTAN_DISK_DEVICE="$LOOP_DEV" AMASTAN_DISK_ENROL_SCRIPT="$ENROL" AMASTAN_BOOTSTRAP_KEY_FILE="$BOOTSTRAP" \
  go run ./cmd/luks-loop-enrol begin-recovery)
[[ -n $RECOVERY_CODE ]] || die "Go begin-recovery returned empty code"
umask 077
VERIFY="/run/amastan/recovery-verify"
mkdir -p /run/amastan
printf '%s' "$RECOVERY_CODE" >"$VERIFY"
chmod 600 "$VERIFY"
"$ENROL" --i-am-a-disposable-vm --device "$LOOP_DEV" --step tpm-bind 2>&1 | tee -a "$ENROL_LOG"
"$ENROL" --i-am-a-disposable-vm --device "$LOOP_DEV" --step remove-bootstrap 2>&1 | tee -a "$ENROL_LOG"
"$ENROL" --i-am-a-disposable-vm --device "$LOOP_DEV" --step finalize 2>&1 | tee -a "$ENROL_LOG"

[[ -e /run/amastan/disk-recovery-pending ]] && die "recovery pending file still present at /run/amastan/disk-recovery-pending"

# Volume key rotated (compare SHA-256 of luksDump --dump-volume-key, not JSON digest0)
REC_KEY="$WORKDIR/recovery.key"
printf '%s' "$RECOVERY_CODE" >"$REC_KEY"
chmod 600 "$REC_KEY"
VK_SHA_AFTER=$(volume_key_sha256 "$LOOP_DEV" "$REC_KEY") || die "volume key dump failed after enrolment"
rm -f "$REC_KEY"
[[ -n $VK_SHA_AFTER && "$VK_SHA_AFTER" != "$VK_SHA_BEFORE" ]] || die "volume key SHA-256 unchanged after reencrypt"

if cryptsetup open --test-passphrase --key-file="$BOOTSTRAP" "$LOOP_DEV" 2>/dev/null; then
  die "bootstrap key still opens header"
fi
printf '%s' "$RECOVERY_CODE" | cryptsetup open --test-passphrase --key-file=- "$LOOP_DEV" || die "recovery code does not unlock (stdin)"

[[ -r "$WORKDIR/mnt/$MARKER" ]] || die "marker file missing after enrolment"

STATE="/var/lib/amastan/disk-encryption.json"
[[ -s $STATE ]] || die "state file missing"
KS=$(cryptsetup luksDump --dump-json-metadata "$LOOP_DEV" | python3 -c "
import json,sys
d=json.load(sys.stdin)
print(sum(1 for v in d.get('keyslots',{}).values() if v.get('type')=='luks2'))
")
STATE_KS=$(jq -r '.keyslot_count // empty' "$STATE")
[[ -n $STATE_KS && "$STATE_KS" == "$KS" ]] || die "state keyslot_count ($STATE_KS) != header ($KS)"

if grep -qF "$RECOVERY_CODE" "$CALL_LOG" 2>/dev/null; then
  die "recovery code appeared in enrol call log"
fi
if grep -qF "$MANUAL_PP_PASS" "$CALL_LOG" 2>/dev/null; then
  die "manual passphrase appeared in enrol call log"
fi
printf '%s' "$MANUAL_PP_PASS" | cryptsetup open --test-passphrase --key-file=- "$LOOP_DEV" || die "manual passphrase stdin unlock failed"

log "keyslot count after enrolment: $KS ($TPM_NOTE)"
log "volume key SHA-256 rotated (before=$VK_SHA_BEFORE after=$VK_SHA_AFTER — fingerprints only)"

log "LUKS metadata AFTER enrolment (no secrets):"
luks_dump_redacted "$LOOP_DEV"
cryptsetup luksDump --dump-json-metadata "$LOOP_DEV" | jq '{keyslots: (.keyslots | keys), tokens: (.tokens | keys), digest0: .digests."0".digest}'

# --- interrupted reencrypt resume (dm-delay + progress-json kill, no sleep) ---
log "interrupted reencrypt resume test (second loop device)"
IMG2="$WORKDIR/disk2.img"
BOOT2="$WORKDIR/bootstrap2.key"
dd if=/dev/urandom of="$IMG2" bs=1M count=512 status=none
dd if=/dev/urandom of="$BOOT2" bs=64 count=1 status=none
chmod 600 "$BOOT2"
LOOP2_RAW=$(losetup -f --show "$IMG2")
LOOP2=$(stack_dm_delay "$LOOP2_RAW" luks-delay2 25)
export AMASTAN_BOOTSTRAP_KEY_FILE="$BOOT2"
cryptsetup luksFormat -q --type luks2 "$LOOP2" "$BOOT2"
VK2_BEFORE=$(volume_key_sha256 "$LOOP2" "$BOOT2") || die "vk dump loop2 before"
cryptsetup luksOpen --key-file="$BOOT2" "$LOOP2" loopcrypt2
mkfs.ext4 -q /dev/mapper/loopcrypt2
mkdir -p "$WORKDIR/mnt2"
mount /dev/mapper/loopcrypt2 "$WORKDIR/mnt2"
echo "$MARKER-2" >"$WORKDIR/mnt2/$MARKER"

log "isolated state for second loop device (one LUKS root per appliance)"
LOOP1_STATE_BACKUP="$WORKDIR/disk-encryption-loop1.json"
cp -a "$STATE" "$LOOP1_STATE_BACKUP"
mkdir -p /var/lib/amastan
printf '%s\n' '{}' >"$STATE"
chmod 600 "$STATE"

log "record baseline fingerprint (same as start of first reencrypt step)"
export AMASTAN_DISK_DEVICE="$LOOP2"
export AMASTAN_DISK_MAPPER=loopcrypt2
export AMASTAN_BOOTSTRAP_KEY_FILE="$BOOT2"
"$ENROL" --i-am-a-disposable-vm --device "$LOOP2" --step unlock-bootstrap 2>&1 | tee -a "$WORKDIR/resume-prep.log"
"$ENROL" --i-am-a-disposable-vm --device "$LOOP2" --step record-reencrypt-baseline 2>&1 | tee -a "$WORKDIR/resume-prep.log"
STORED_BASELINE=$(python3 -c "import json; print(json.load(open('/var/lib/amastan/disk-encryption.json'))['reencrypt']['volume_key_sha256_before'])")
[[ -n $STORED_BASELINE && ${#STORED_BASELINE} -eq 64 && "$STORED_BASELINE" == "$VK2_BEFORE" ]] \
  || die "baseline fingerprint not stored correctly (got=${STORED_BASELINE:-empty})"

cryptsetup reencrypt "$LOOP2" --key-file="$BOOT2" --resilience journal --init-only -q
luks_reencrypt_active_on "$LOOP2" || die "reencrypt segment missing after --init-only"

interrupt_reencrypt_at_percent "$LOOP2" "$BOOT2" 10
luks_reencrypt_active_on "$LOOP2" || die "reencrypt segment not active after interrupt (expected partial job)"

log "simulate power loss: close dm-crypt (killed reencrypt must not leave a stale map)"
umount "$WORKDIR/mnt2" 2>/dev/null || true
close_luks_mapping_retry loopcrypt2
cryptsetup status loopcrypt2 >/dev/null 2>&1 && die "loopcrypt2 still active after simulated power loss"

log "simulate initramfs: cryptsetup open on $LOOP2 (journal replay), remount root"
cryptsetup luksOpen --key-file="$BOOT2" "$LOOP2" loopcrypt2 || die "post-boot open failed"
mount /dev/mapper/loopcrypt2 "$WORKDIR/mnt2"
[[ "$(cat "$WORKDIR/mnt2/$MARKER")" == "$MARKER-2" ]] || die "marker missing after post-boot open"

export AMASTAN_PRIV_INVOKED=1
export AMASTAN_I_AM_A_DISPOSABLE_VM=1
export AMASTAN_DISK_DEVICE="$LOOP2"
export AMASTAN_DISK_MAPPER=loopcrypt2
export AMASTAN_BOOTSTRAP_KEY_FILE="$BOOT2"
RESUME_LOG="$WORKDIR/resume.log"
CALL_LOG_RESUME="$WORKDIR/resume-calls.log"
export AMASTAN_DISK_CALL_LOG="$CALL_LOG_RESUME"
install_disk_encryption_tree "$REPO_ROOT"
mkdir -p /run/amastan
install -m 0600 "$BOOT2" /run/amastan/bootstrap.key
log "systemd resume hook: ExecStart --resume-reencrypt (no test env)"
unset AMASTAN_PRIV_INVOKED AMASTAN_DISK_MAPPER AMASTAN_BOOTSTRAP_KEY_FILE AMASTAN_DISK_DEVICE
systemd-run --wait --pipe --unit="amastan-luks-loop-resume-$$" \
  /opt/amastan/scripts/productization/disk-encryption/first-boot-enrol.sh --resume-reencrypt 2>&1 | tee -a "$RESUME_LOG"
grep -q 'resuming online reencrypt' "$RESUME_LOG" || die "resume path did not run (expected resuming log line)"
REENC_CALLS=$(grep -c 'cryptsetup reencrypt' "$CALL_LOG_RESUME" 2>/dev/null || echo 0)
export AMASTAN_PRIV_INVOKED=1
"$ENROL" --i-am-a-disposable-vm --device "$LOOP2" --step reencrypt 2>&1 | tee -a "$RESUME_LOG"
REENC_CALLS_AFTER=$(grep -c 'cryptsetup reencrypt' "$CALL_LOG_RESUME" 2>/dev/null || echo 0)
[[ "$REENC_CALLS" == "$REENC_CALLS_AFTER" ]] || die "step reencrypt after resume must be no-op (calls before=$REENC_CALLS after=$REENC_CALLS_AFTER)"
luks_reencrypt_active_on "$LOOP2" && die "reencrypt segment still active after enrol resume (expected complete)"
dm_settle

VK2_AFTER=$(volume_key_sha256 "$LOOP2" "$BOOT2") || die "vk dump loop2 after"
[[ "$VK2_AFTER" != "$VK2_BEFORE" ]] || die "final volume key fingerprint matches pre-first-reencrypt original (expected rotation)"
[[ "$(python3 -c 'import json; print(json.load(open("/var/lib/amastan/disk-encryption.json"))["reencrypt"]["volume_key_sha256_after"])')" == "$VK2_AFTER" ]] \
  || die "state file volume_key_sha256_after does not match live fingerprint"
[[ -r "$WORKDIR/mnt2/$MARKER" ]] || die "data lost after resumed reencrypt (mounted ext4)"
MARKER_READ=$(cat "$WORKDIR/mnt2/$MARKER")
[[ "$MARKER_READ" == "$MARKER-2" ]] || die "marker content corrupted after resume"

log "resume post-check: close and reopen via $LOOP2"
umount "$WORKDIR/mnt2"
cryptsetup luksClose loopcrypt2
dm_settle
cryptsetup luksOpen --key-file="$BOOT2" "$LOOP2" loopcrypt2 || die "bootstrap key does not open LUKS on delay device after resume"
mount /dev/mapper/loopcrypt2 "$WORKDIR/mnt2"
[[ "$(cat "$WORKDIR/mnt2/$MARKER")" == "$MARKER-2" ]] || die "marker wrong after luksClose/luksOpen cycle"
VK2_LATE=$(volume_key_sha256 "$LOOP2" "$BOOT2") || die "vk dump after reopen"
[[ "$VK2_LATE" == "$VK2_AFTER" ]] || die "volume key fingerprint changed across reopen"
[[ "$VK2_LATE" != "$VK2_BEFORE" ]] || die "pre-resume volume key fingerprint still current"

log "teardown: loop2 stack (close crypt, delay map, loop)"
cleanup_loop2_stack
LOOP2_RAW=""
LOOP2=""

log "initramfs hook smoke (clevis-premount)"
HOOK_SRC="$REPO_ROOT/packaging/host/initramfs/clevis-premount"
sudo install -D -m 0755 "$HOOK_SRC" /etc/initramfs-tools/hooks/amastan-clevis-premount
sudo update-initramfs -u -k all 2>&1 | tail -20

log "OK: luks-loop-test passed ($TPM_NOTE)"