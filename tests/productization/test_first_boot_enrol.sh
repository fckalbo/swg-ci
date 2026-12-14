#!/usr/bin/env bash
# Fixture test: first-boot-enrol.sh with stub cryptsetup/clevis (no secrets on argv).
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=tests/productization/lib_install_disposable_marker.sh
source "$REPO_ROOT/tests/productization/lib_install_disposable_marker.sh"
ENROL="$REPO_ROOT/scripts/productization/disk-encryption/first-boot-enrol.sh"
install_disposable_marker_etc
trap cleanup_disposable_marker_etc EXIT
STUB_BIN=$(mktemp -d)
ROOT=$(mktemp -d)
CALL_LOG="$ROOT/calls.log"
export AMASTAN_DISK_CALL_LOG="$CALL_LOG"
export PATH="$STUB_BIN:$PATH"

mkdir -p "$ROOT/run/amastan"
dd if=/dev/urandom of="$ROOT/run/amastan/bootstrap.key" bs=64 count=1 status=none
chmod 600 "$ROOT/run/amastan/bootstrap.key"
export AMASTAN_BOOTSTRAP_KEY_FILE="$ROOT/run/amastan/bootstrap.key"

cat >"$STUB_BIN/cryptsetup" <<'STUB'
#!/usr/bin/env bash
echo "cryptsetup $*" >>"${AMASTAN_DISK_CALL_LOG:?}"
dev="${AMASTAN_STUB_DEVICE:-/dev/sda3}"
reject_flag() {
  for a in "$@"; do
  case "$a" in
    --bogus|--mode) echo "cryptsetup: unknown option $a" >&2; exit 1 ;;
  esac
  done
}
reject_flag "$@"
# Key slots as real cryptsetup keeps them (F-068 finalize compares them with the enrolment record):
# one id per line in AMASTAN_STUB_SLOTS; slot 0 is the factory bootstrap key.
slots_file="${AMASTAN_STUB_SLOTS:?}"
add_slot() { local n=0; while grep -qx "$n" "$slots_file"; do n=$((n + 1)); done; echo "$n" >>"$slots_file"; }
slots_json() {
  local first=1 id out=""
  while read -r id; do
    [[ -n $id ]] || continue
    [[ $first -eq 1 ]] || out+=","
    out+="\"$id\":{\"type\":\"luks2\"}"; first=0
  done <"$slots_file"
  printf '{%s}' "$out"
}
case "$1" in
  open)
    [[ "$*" == *--test-passphrase* ]] || { echo "cryptsetup: expected --test-passphrase" >&2; exit 1; }
    if [[ "$*" == *--token-only* ]]; then
      # Ubuntu ships no clevis token plugin for libcryptsetup.
      echo "No usable token is available." >&2
      exit 1
    fi
  key=""
  for a in "$@"; do
    [[ "$a" == --key-file=* ]] && key="${a#--key-file=}"
  done
    if [[ "$key" == "-" ]]; then
      stdin_key=$(cat)
      if [[ "$*" == *"--key-slot 1"* ]]; then
        # clevis slot: only the TPM-decrypted passphrase opens it.
        [[ "$stdin_key" == stub-clevis-pass ]] || exit 2
      fi
      exit 0
    fi
    [[ -r $key ]] || { echo "cryptsetup: Cannot read keyfile" >&2; exit 1; }
    if [[ -f "${AMASTAN_STUB_BOOTSTRAP_KILLED:-}" ]] && [[ "$key" == "${AMASTAN_BOOTSTRAP_KEY_FILE:-}" ]]; then
      exit 1
    fi
    exit 0 ;;
  luksAddKey)
    got_old=0 got_new=0
    for a in "$@"; do
      [[ "$a" == --key-file=* ]] && got_old=1
      [[ "$a" == --new-keyfile=* ]] && got_new=1
    done
    [[ $got_old -eq 1 && $got_new -eq 1 ]] || { echo "cryptsetup: luksAddKey needs --key-file and --new-keyfile" >&2; exit 1; }
    add_slot
    exit 0 ;;
  luksRemoveKey)
    has=0
    for a in "$@"; do [[ "$a" == --key-file=* ]] && has=1; done
    [[ $has -eq 1 ]] || { echo "cryptsetup: luksRemoveKey needs --key-file" >&2; exit 1; }
    sed -i '/^0$/d' "$slots_file"   # the bootstrap key (slot 0) is the one removed
    touch "${AMASTAN_STUB_BOOTSTRAP_KILLED:-/tmp/bootstrap-killed}"
    exit 0 ;;
  reencrypt)
    has_key=0
    for a in "$@"; do [[ "$a" == --key-file=* ]] && has_key=1; done
    [[ $has_key -eq 1 ]] || { echo "cryptsetup: reencrypt needs --key-file" >&2; exit 1; }
    if [[ "$*" != *--resume-only* ]]; then
      touch "${AMASTAN_DISK_REENC_STAMP:-/tmp/amastan-reenc.stamp}"
      rm -f "${AMASTAN_DISK_REENC_STAMP:-/tmp/amastan-reenc.stamp}"
      touch "${AMASTAN_DISK_AFTER_REENC:-/tmp/amastan-after-reenc.stamp}"
    fi
    exit 0 ;;
  luksDump)
    if [[ "$*" == *--dump-volume-key* ]]; then
      if [[ -f "${AMASTAN_DISK_AFTER_REENC:-}" ]]; then
        printf 'stub-volume-key-rotated\n'
      else
        printf 'stub-volume-key-original\n'
      fi
      exit 0
    fi
    if [[ "${2:-}" == --dump-json-metadata ]] || [[ "$*" == *--dump-json-metadata* ]]; then
      if [[ -f "${AMASTAN_DISK_REENC_STAMP:-/tmp/amastan-reenc.stamp}" ]]; then
        echo '{"keyslots":{"2":{"type":"reencrypt"}},"digests":{"0":{"digest":"before"}},"tokens":{}}'
      elif [[ -f "${AMASTAN_STUB_CLEVIS_TOKEN:-}" ]]; then
        echo "{\"keyslots\":$(slots_json),\"digests\":{\"0\":{\"digest\":\"after\"}},\"tokens\":{\"0\":{\"type\":\"clevis\"}}}"
      elif [[ -f "${AMASTAN_DISK_AFTER_REENC:-/tmp/amastan-after-reenc.stamp}" ]]; then
        echo "{\"keyslots\":$(slots_json),\"digests\":{\"0\":{\"digest\":\"after\"}},\"tokens\":{}}"
      else
        echo "{\"keyslots\":$(slots_json),\"digests\":{\"0\":{\"digest\":\"before\"}},\"tokens\":{}}"
      fi
      exit 0
    fi
    if [[ -f "${AMASTAN_DISK_REENC_STAMP:-/tmp/amastan-reenc.stamp}" ]]; then
      echo "reencryption"
    fi
    exit 0 ;;
  status) echo "device: /dev/sda3"; exit 0 ;;
esac
exit 1
STUB
export AMASTAN_DISK_REENC_STAMP="$ROOT/reenc.stamp"
export AMASTAN_DISK_AFTER_REENC="$ROOT/after-reenc"
export AMASTAN_STUB_DEVICE="/dev/sda3"
export AMASTAN_STUB_BOOTSTRAP_KILLED="$ROOT/bootstrap-killed"
chmod +x "$STUB_BIN/cryptsetup"
export AMASTAN_STUB_CLEVIS_TOKEN="$ROOT/clevis-token"
export AMASTAN_STUB_SLOTS="$ROOT/luks-slots"
printf '0\n' >"$AMASTAN_STUB_SLOTS"   # a fresh install: only the factory bootstrap slot
for c in tpm2_getcap update-initramfs findmnt; do
  printf '#!/usr/bin/env bash\necho "%s $*" >>"%s"\nif [[ "$1" == bind ]] && [[ "$*" != *"-k"* ]]; then echo "clevis: missing -k" >&2; exit 1; fi\nif [[ "$1" == bind ]] || [[ "$1" == luks ]] && [[ "$2" == bind ]]; then touch "${AMASTAN_STUB_CLEVIS_TOKEN:?}"; fi\nexit 0\n' "$c" "$CALL_LOG" >"$STUB_BIN/$c"
  chmod +x "$STUB_BIN/$c"
done
# clevis stub that parses "luks bind" options like the real one (getopts stops
# at the first non-option word, the pin). An -k after the pin is ignored and the
# real clevis then fails silently on a non-tty stdin, so the stub does too.
cat >"$STUB_BIN/clevis" <<'STUB'
#!/usr/bin/env bash
echo "clevis $*" >>"${AMASTAN_DISK_CALL_LOG:?}"
if [[ "${1:-}" == luks && "${2:-}" == bind ]]; then
  shift 2
  key=""
  while [[ $# -gt 0 ]]; do
    case "$1" in
      -y|-f|-h) shift ;;
      -d|-s|-t|-e) shift 2 ;;
      -k) key=${2:-}; shift 2 ;;
      -*) echo "clevis: unknown option $1" >&2; exit 2 ;;
      *) break ;;
    esac
  done
  [[ "${1:-}" == tpm2 && -n "${2:-}" ]] || { echo "clevis: missing PIN/CFG" >&2; exit 2; }
  [[ -n $key && -r $key ]] || exit 1
  n=0; while grep -qx "$n" "${AMASTAN_STUB_SLOTS:?}"; do n=$((n + 1)); done; echo "$n" >>"$AMASTAN_STUB_SLOTS"
  touch "${AMASTAN_STUB_CLEVIS_TOKEN:?}"
  exit 0
fi
token="${AMASTAN_STUB_CLEVIS_TOKEN:?}"
case "${1:-} ${2:-}" in
  "luks unlock")
    # Real clevis runs `cryptsetup open DEV luks-UUID`; the root device is
    # already active, so this always fails on a running appliance.
    echo "Device /dev/sda3 is already in use." >&2
    exit 1 ;;
  "luks list")
    [[ -f $token ]] && echo "1: tpm2 '{\"hash\":\"sha256\",\"key\":\"ecc\",\"pcr_bank\":\"sha256\",\"pcr_ids\":\"7\"}'"
    exit 0 ;;
  "luks pass")
    [[ -f $token && "$*" == *"-s 1"* ]] || exit 1
    printf '%s' stub-clevis-pass
    exit 0 ;;
esac
exit 0
STUB
chmod +x "$STUB_BIN/clevis"
mkdir -p "$ROOT/dev" "$ROOT/run/amastan" "$ROOT/etc/amastan"
touch "$ROOT/dev/tpm0"
printf '%s' '2345-ABCD-WXYZ-2345-ABCD-WXYZ' >"$ROOT/run/amastan/disk-recovery-pending"
chmod 600 "$ROOT/run/amastan/disk-recovery-pending"
export AMASTAN_DISK_ENROL_SCRIPT="$ENROL"
export AMASTAN_RECOVERY_PENDING="$ROOT/run/amastan/disk-recovery-pending"
printf '%s' '2345-ABCD-WXYZ-2345-ABCD-WXYZ' >"$ROOT/run/amastan/recovery-verify"
chmod 600 "$ROOT/run/amastan/recovery-verify"
export AMASTAN_DISK_PASSPHRASE_FILE="$ROOT/run/amastan/manual.pass"
dd if=/dev/urandom of="$ROOT/run/amastan/manual.pass" bs=32 count=1 status=none
chmod 600 "$ROOT/run/amastan/manual.pass"

# Installer layout (packaging/image/http/user-data): crypttab names the factory key file.
mkdir -p "$ROOT/etc/cryptsetup-initramfs"
printf 'cryptroot UUID=1111-2222 /etc/cryptsetup-initramfs/cryptroot.key luks,discard\n' >"$ROOT/etc/crypttab"
printf 'factory\n' >"$ROOT/etc/cryptsetup-initramfs/cryptroot.key"
# ... and a persistent copy of the factory key (user-data installs it under /etc/amastan).
mkdir -p "$ROOT/etc/amastan"; printf 'factory\n' >"$ROOT/etc/amastan/bootstrap-luks.key"

OPTS=(--i-am-a-disposable-vm --root "$ROOT" --device /dev/sda3)
"$ENROL" "${OPTS[@]}" --step unlock-bootstrap
"$ENROL" "${OPTS[@]}" --step reencrypt
"$ENROL" "${OPTS[@]}" --step add-recovery
# recovery file removed by script; recreate for tpm if needed
"$ENROL" "${OPTS[@]}" --step tpm-bind
"$ENROL" "${OPTS[@]}" --step remove-bootstrap
# F-068: finalize compares the live key slots with the enrolment record. Prove it refuses a
# disk that lost the TPM slot, and one that still holds an extra slot, before the real finalize.
cp "$AMASTAN_STUB_SLOTS" "$ROOT/slots.ok"
printf '1\n' >"$AMASTAN_STUB_SLOTS"
if out=$("$ENROL" "${OPTS[@]}" --step finalize 2>&1); then
  echo "FAIL: finalize accepted a disk without the TPM key slot" >&2; exit 1
fi
grep -q 'fewer key slots (1) than enrolment recorded (2)' <<<"$out" || { echo "FAIL: wrong refusal: $out" >&2; exit 1; }
printf '0\n1\n2\n' >"$AMASTAN_STUB_SLOTS"
if out=$("$ENROL" "${OPTS[@]}" --step finalize 2>&1); then
  echo "FAIL: finalize accepted a disk with an extra key slot" >&2; exit 1
fi
grep -q 'unexpected key slot is present' <<<"$out" || { echo "FAIL: wrong refusal: $out" >&2; exit 1; }
cp "$ROOT/slots.ok" "$AMASTAN_STUB_SLOTS"
"$ENROL" "${OPTS[@]}" --step finalize

if rg -n '2345-ABCD|disk-recovery-pending.*[A-Z]{4}|--key-file=-[^ ]' "$CALL_LOG" >/dev/null 2>&1; then
  echo "FAIL: secret-like material in call log" >&2
  cat "$CALL_LOG"
  exit 1
fi
grep -q 'test-passphrase' "$CALL_LOG"
grep -q 'luksRemoveKey' "$CALL_LOG"
grep -q 'clevis luks pass -d /dev/sda3 -s 1' "$CALL_LOG"
grep -q -- 'open --test-passphrase --key-slot 1 --key-file=- /dev/sda3' "$CALL_LOG"
if grep -q 'clevis luks unlock' "$CALL_LOG"; then
  echo "FAIL: verify must not open a second mapping (clevis luks unlock)" >&2
  exit 1
fi
grep -q -- '--new-keyfile=' "$CALL_LOG"
# The fake disk ends as a real one does: bootstrap slot gone, recovery + TPM slots (F-068).
[[ "$(sort -n "$AMASTAN_STUB_SLOTS" | paste -sd,)" == "1,2" ]] || { echo "FAIL: key slots $(paste -sd, "$AMASTAN_STUB_SLOTS"), want 1,2" >&2; exit 1; }

# Reboot path: after the bootstrap slot is removed, crypttab must not name the factory
# key file (else the initramfs never prompts, so clevis and the recovery code never run).
if [[ "$(awk '$1=="cryptroot"{print $3}' "$ROOT/etc/crypttab")" != "none" ]]; then
  echo "FAIL: crypttab still names a key file after remove-bootstrap:" >&2
  cat "$ROOT/etc/crypttab" >&2
  exit 1
fi
grep -q 'luks,discard' "$ROOT/etc/crypttab" || { echo "FAIL: crypttab options lost" >&2; exit 1; }
if [[ -e "$ROOT/etc/amastan/bootstrap-luks.key" ]]; then
  echo "FAIL: factory bootstrap key copy left at /etc/amastan/bootstrap-luks.key after remove-bootstrap" >&2
  exit 1
fi
if [[ -e "$ROOT/etc/cryptsetup-initramfs/cryptroot.key" ]]; then
  echo "FAIL: factory key file still on disk after remove-bootstrap" >&2
  exit 1
fi

STATE="$ROOT/var/lib/amastan/disk-encryption.json"
test -s "$STATE"
stat -c%a "$STATE" | grep -q 600
python3 -c "import json; s=json.load(open('$STATE')); assert s['bootstrap_removed']"
[[ ! -e $ROOT/run/amastan/disk-recovery-pending ]]
echo "OK: first-boot-enrol fixture"