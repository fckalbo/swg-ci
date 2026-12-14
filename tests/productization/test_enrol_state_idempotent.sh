#!/usr/bin/env bash
# State deep-merge: prior steps/keyslots/reencrypt survive later mark_step; rerun is no-op.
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

# Reuse stub from test_first_boot_enrol.sh (abbreviated).
cat >"$STUB_BIN/cryptsetup" <<'STUB'
#!/usr/bin/env bash
echo "cryptsetup $*" >>"${AMASTAN_DISK_CALL_LOG:?}"
# Key slots as real cryptsetup keeps them (F-068 finalize compares them with the enrolment
# record): one id per line in AMASTAN_STUB_SLOTS; slot 0 is the factory bootstrap key.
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
    if [[ "$*" == *--test-passphrase* ]]; then
      key=""
      for a in "$@"; do [[ "$a" == --key-file=* ]] && key="${a#--key-file=}"; done
      if [[ -f "${AMASTAN_STUB_BOOTSTRAP_KILLED:-}" && "$key" == "${AMASTAN_BOOTSTRAP_KEY_FILE:-}" ]]; then
        exit 1
      fi
    fi
    exit 0 ;;
  luksAddKey) add_slot; exit 0 ;;
  luksRemoveKey) sed -i '/^0$/d' "$slots_file"; touch "${AMASTAN_STUB_BOOTSTRAP_KILLED:-/tmp/bootstrap-killed}"; exit 0 ;;
  reencrypt)
    if [[ "$*" != *--resume-only* ]]; then
      touch "${AMASTAN_DISK_AFTER_REENC:-}"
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
    if [[ "$*" == *--dump-json-metadata* ]]; then
      if [[ -f "${AMASTAN_DISK_REENC_STAMP:-}" ]]; then
        echo '{"keyslots":{"2":{"type":"reencrypt"}},"digests":{},"tokens":{}}'
      elif [[ -f "${AMASTAN_STUB_CLEVIS_TOKEN:-}" ]]; then
        echo "{\"keyslots\":$(slots_json),\"digests\":{},\"tokens\":{\"0\":{\"type\":\"clevis\"}}}"
      else
        echo "{\"keyslots\":$(slots_json),\"digests\":{},\"tokens\":{}}"
      fi
      exit 0
    fi
    exit 0 ;;
  status) echo "device: /dev/sda3"; exit 0 ;;
esac
exit 1
STUB
chmod +x "$STUB_BIN/cryptsetup"
export AMASTAN_DISK_REENC_STAMP="$ROOT/reenc.stamp"
export AMASTAN_DISK_AFTER_REENC="$ROOT/after-reenc"
export AMASTAN_STUB_DEVICE="/dev/sda3"
export AMASTAN_STUB_BOOTSTRAP_KILLED="$ROOT/bootstrap-killed"
export AMASTAN_STUB_CLEVIS_TOKEN="$ROOT/clevis-token"
export AMASTAN_STUB_SLOTS="$ROOT/luks-slots"
printf '0\n' >"$AMASTAN_STUB_SLOTS"   # a fresh install: only the factory bootstrap slot
for c in tpm2_getcap update-initramfs findmnt; do
  printf '#!/usr/bin/env bash\nexit 0\n' >"$STUB_BIN/$c"
  chmod +x "$STUB_BIN/$c"
done
# clevis luks bind adds a key slot and its token, as the real clevis does.
cat >"$STUB_BIN/clevis" <<'STUB'
#!/usr/bin/env bash
if [[ "$1" == bind ]] || [[ "$1" == luks && "$2" == bind ]]; then
  n=0; while grep -qx "$n" "${AMASTAN_STUB_SLOTS:?}"; do n=$((n + 1)); done; echo "$n" >>"$AMASTAN_STUB_SLOTS"
  touch "${AMASTAN_STUB_CLEVIS_TOKEN:?}"
fi
exit 0
STUB
chmod +x "$STUB_BIN/clevis"
mkdir -p "$ROOT/dev" "$ROOT/run/amastan"
touch "$ROOT/dev/tpm0"
printf '%s' '2345-ABCD-WXYZ-2345-ABCD-WXYZ' >"$ROOT/run/amastan/disk-recovery-pending"
chmod 600 "$ROOT/run/amastan/disk-recovery-pending"
export AMASTAN_RECOVERY_PENDING="$ROOT/run/amastan/disk-recovery-pending"
printf '%s' '2345-ABCD-WXYZ-2345-ABCD-WXYZ' >"$ROOT/run/amastan/recovery-verify"
chmod 600 "$ROOT/run/amastan/recovery-verify"
printf '%s' 'secret-disk-passphrase12' >"$ROOT/run/amastan/disk-passphrase"
chmod 600 "$ROOT/run/amastan/disk-passphrase"

OPTS=(--i-am-a-disposable-vm --root "$ROOT" --device /dev/sda3)
run_all_steps() {
  "$ENROL" "${OPTS[@]}" --step unlock-bootstrap
  "$ENROL" "${OPTS[@]}" --step record-reencrypt-baseline
  "$ENROL" "${OPTS[@]}" --step reencrypt
  touch "$AMASTAN_DISK_AFTER_REENC"
  "$ENROL" "${OPTS[@]}" --step add-recovery
  "$ENROL" "${OPTS[@]}" --step tpm-bind
  "$ENROL" "${OPTS[@]}" --step remove-bootstrap
  "$ENROL" "${OPTS[@]}" --step finalize
}

rm -f "$CALL_LOG"
run_all_steps
STATE="$ROOT/var/lib/amastan/disk-encryption.json"
python3 - "$STATE" <<'PY'
import json, sys
st = json.load(open(sys.argv[1]))
for need in ("unlock-bootstrap", "reencrypt", "add-recovery", "tpm-bind", "remove-bootstrap", "finalize"):
    assert need in st.get("steps", {}), need
assert "bootstrap" in st.get("keyslots", {}) or st.get("bootstrap_removed")
rec = st.get("reencrypt", {})
assert rec.get("volume_key_sha256_before")
assert rec.get("volume_key_sha256_after")
print("merge OK")
PY

before=$(grep -c 'cryptsetup reencrypt' "$CALL_LOG" 2>/dev/null || echo 0)
run_all_steps
after=$(grep -c 'cryptsetup reencrypt' "$CALL_LOG" 2>/dev/null || echo 0)
if [[ "$before" != "$after" ]]; then
  echo "FAIL: rerun invoked reencrypt (before=$before after=$after)" >&2
  exit 1
fi
echo "OK: enrol state idempotent"