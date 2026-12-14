#!/usr/bin/env bash
# W2-M (F-068): every copy of an image shares the factory disk key until Setup's Storage step
# re-encrypts the disk and removes the factory key slot. Setup writes its secrets only once the
# enrolment state records "finalize" (FullApply refuses before that), so first-boot-enrol.sh must
# record finalize only when the chain is proven: every earlier step done, the volume key rotated,
# no re-encryption in progress on the live header, the factory slot and key files gone.
# Also pins the TPM binding to PCR 7 (CTO ruling Q10: no more PCRs before a signed update path).
#
# Stub cryptsetup/clevis on a fake root: no block device, no real key. first-boot-enrol.sh --root
# needs a root-owned /etc/amastan/disposable-vm-test; without root the test re-runs itself in a
# user+mount namespace over an overlay of /etc, so the host /etc is never written.
#
# Run: /home/odinzero/vm-work/team/bin/capped -m 4G -- bash tests/productization/test_enrol_finalize_gate.sh
set -euo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
ENROL="$REPO_ROOT/scripts/productization/disk-encryption/first-boot-enrol.sh"
SELF="$REPO_ROOT/tests/productization/test_enrol_finalize_gate.sh"

if [[ ${AMASTAN_FINALIZE_TEST_INNER:-0} != 1 && ! -f /etc/amastan/disposable-vm-test ]]; then
  if [[ ${EUID:-0} -eq 0 ]]; then
    echo "FAIL: run as a normal user (the test makes its own namespace) or install /etc/amastan/disposable-vm-test"; exit 1
  fi
  unshare -rm true 2>/dev/null || { echo "FAIL: unshare -rm unavailable: cannot stage the disposable marker"; exit 1; }
  ov="$(mktemp -d "${TMPDIR:-/tmp}/finalize-gate-ov.XXXXXX")"
  mkdir -p "$ov/u" "$ov/w"
  rc=0
  unshare -rm bash -c '
    set -euo pipefail
    mount -t overlay overlay -o "lowerdir=/etc,upperdir=$1/u,workdir=$1/w" /etc
    mkdir -p /etc/amastan
    install -m 0644 /dev/null /etc/amastan/disposable-vm-test
    AMASTAN_FINALIZE_TEST_INNER=1 exec bash "$2"' _ "$ov" "$SELF" || rc=$?
  chmod -R u+rwX "$ov" 2>/dev/null || true
  rm -rf "$ov"
  exit "$rc"
fi

WORK="$(mktemp -d "${TMPDIR:-/tmp}/finalize-gate.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT
STUB_BIN="$WORK/bin"
mkdir -p "$STUB_BIN"
export PATH="$STUB_BIN:$PATH"
fail=0
pass() { printf 'PASS: %s\n' "$*"; }
bad() { printf 'FAIL: %s\n' "$*"; fail=1; }

# cryptsetup stub: the bootstrap key opens the header until luksRemoveKey; reencrypt rotates
# the stub volume key; luksDump shows a reencrypt keyslot while $AMASTAN_DISK_REENC_STAMP exists
# and fails while $AMASTAN_STUB_LUKSDUMP_FAIL exists.
cat >"$STUB_BIN/cryptsetup" <<'STUB'
#!/usr/bin/env bash
echo "cryptsetup $*" >>"${AMASTAN_DISK_CALL_LOG:?}"
case "$1" in
  open)
    [[ "$*" == *--test-passphrase* ]] || exit 1
    [[ "$*" == *--token-only* ]] && exit 1
    key=""
    for a in "$@"; do [[ "$a" == --key-file=* ]] && key="${a#--key-file=}"; done
    if [[ "$key" == "-" ]]; then
      stdin_key=$(cat)
      if [[ "$*" == *"--key-slot 1"* ]]; then [[ "$stdin_key" == stub-clevis-pass ]] || exit 2; fi
      exit 0
    fi
    [[ -r $key ]] || exit 1
    if [[ -f "${AMASTAN_STUB_BOOTSTRAP_KILLED:?}" && "$key" == "${AMASTAN_BOOTSTRAP_KEY_FILE:?}" ]]; then exit 1; fi
    exit 0 ;;
  luksAddKey) exit 0 ;;
  luksRemoveKey) touch "${AMASTAN_STUB_BOOTSTRAP_KILLED:?}"; exit 0 ;;
  reencrypt)
    if [[ "$*" != *--resume-only* ]]; then
      touch "${AMASTAN_DISK_AFTER_REENC:?}"
    fi
    exit 0 ;;
  luksDump)
    if [[ "$*" == *--dump-volume-key* ]]; then
      if [[ -f "${AMASTAN_DISK_AFTER_REENC:?}" ]]; then echo stub-volume-key-rotated; else echo stub-volume-key-original; fi
      exit 0
    fi
    if [[ -f "${AMASTAN_STUB_LUKSDUMP_FAIL:?}" ]]; then echo "Device /dev/sda3 is not a valid LUKS device." >&2; exit 1; fi
    if [[ -f "${AMASTAN_DISK_REENC_STAMP:?}" ]]; then
      echo '{"keyslots":{"0":{"type":"luks2"},"2":{"type":"reencrypt"}},"tokens":{}}'
    elif [[ -f "${AMASTAN_STUB_CLEVIS_TOKEN:?}" ]]; then
      if [[ -f "${AMASTAN_STUB_BOOTSTRAP_KILLED:?}" ]]; then
        echo '{"keyslots":{"0":{"type":"luks2"},"1":{"type":"luks2"}},"tokens":{"0":{"type":"clevis"}}}'
      else
        echo '{"keyslots":{"0":{"type":"luks2"},"1":{"type":"luks2"},"2":{"type":"luks2"}},"tokens":{"0":{"type":"clevis"}}}'
      fi
    else
      echo '{"keyslots":{"0":{"type":"luks2"}},"tokens":{}}'
    fi
    exit 0 ;;
  status) exit 1 ;;
esac
exit 1
STUB
cat >"$STUB_BIN/clevis" <<'STUB'
#!/usr/bin/env bash
echo "clevis $*" >>"${AMASTAN_DISK_CALL_LOG:?}"
case "${1:-} ${2:-}" in
  "luks bind") touch "${AMASTAN_STUB_CLEVIS_TOKEN:?}"; exit 0 ;;
  "luks list")
    [[ -f ${AMASTAN_STUB_CLEVIS_TOKEN:?} ]] && echo "1: tpm2 '{\"pcr_bank\":\"sha256\",\"pcr_ids\":\"7\"}'"
    exit 0 ;;
  "luks pass")
    [[ -f ${AMASTAN_STUB_CLEVIS_TOKEN:?} && "$*" == *"-s 1"* ]] || exit 1
    printf '%s' stub-clevis-pass
    exit 0 ;;
esac
exit 0
STUB
for c in update-initramfs findmnt tpm2_getcap; do
  printf '#!/usr/bin/env bash\necho "%s $*" >>"${AMASTAN_DISK_CALL_LOG:?}"\nexit 0\n' "$c" >"$STUB_BIN/$c"
done
chmod +x "$STUB_BIN"/*

# Fixture recovery code: a format-valid throwaway value for the stub, not a credential.
FIXTURE_CODE='2345-ABCD-WXYZ-2345-ABCD-WXYZ'

R=""
OPTS=()
new_root() { # name: a fake root in the installer's factory layout, TPM present
  R="$WORK/$1"
  mkdir -p "$R/run/amastan" "$R/dev" "$R/etc/amastan" "$R/etc/cryptsetup-initramfs"
  export AMASTAN_DISK_CALL_LOG="$R/calls.log"
  export AMASTAN_BOOTSTRAP_KEY_FILE="$R/run/amastan/bootstrap.key"
  export AMASTAN_DISK_REENC_STAMP="$R/reenc.stamp"
  export AMASTAN_DISK_AFTER_REENC="$R/after-reenc"
  export AMASTAN_STUB_BOOTSTRAP_KILLED="$R/bootstrap-killed"
  export AMASTAN_STUB_CLEVIS_TOKEN="$R/clevis-token"
  export AMASTAN_STUB_LUKSDUMP_FAIL="$R/luksdump-fail"
  export AMASTAN_RECOVERY_PENDING="$R/run/amastan/disk-recovery-pending"
  export AMASTAN_SKIP_INITRAMFS=1
  head -c 64 /dev/urandom >"$AMASTAN_BOOTSTRAP_KEY_FILE"
  chmod 600 "$AMASTAN_BOOTSTRAP_KEY_FILE"
  touch "$R/dev/tpm0"
  printf '%s' "$FIXTURE_CODE" >"$AMASTAN_RECOVERY_PENDING"
  printf '%s' "$FIXTURE_CODE" >"$R/run/amastan/recovery-verify"
  chmod 600 "$AMASTAN_RECOVERY_PENDING" "$R/run/amastan/recovery-verify"
  printf 'cryptroot UUID=1111-2222 /etc/cryptsetup-initramfs/cryptroot.key luks,discard\n' >"$R/etc/crypttab"
  printf 'factory\n' >"$R/etc/cryptsetup-initramfs/cryptroot.key"
  printf 'factory\n' >"$R/etc/amastan/bootstrap-luks.key"
  OPTS=(--i-am-a-disposable-vm --root "$R" --device /dev/sda3)
}
step() { "$ENROL" "${OPTS[@]}" --step "$1"; }
steps_before() { # run every step in order up to (not including) $1
  local s
  for s in unlock-bootstrap reencrypt add-recovery tpm-bind remove-bootstrap finalize; do
    [[ $s == "$1" ]] && return 0
    step "$s" >/dev/null || { bad "setup: step $s failed in $R"; return 1; }
  done
}
state() { printf '%s' "$R/var/lib/amastan/disk-encryption.json"; }
finalize_recorded() {
  python3 -c 'import json,sys; sys.exit(0 if "finalize" in json.load(open(sys.argv[1])).get("steps", {}) else 1)' "$(state)"
}
patch_state() { # python statement on st
  python3 - "$(state)" "$1" <<'PY'
import json, sys
path, stmt = sys.argv[1], sys.argv[2]
st = json.load(open(path))
exec(stmt)
json.dump(st, open(path, "w"), indent=2)
PY
}
expect_finalize_refused() { # label, substring of the refusal
  local out rc=0
  out=$(step finalize 2>&1) || rc=$?
  if [[ $rc -eq 0 ]]; then
    bad "$1: finalize succeeded"
  elif finalize_recorded; then
    bad "$1: finalize recorded in the state"
  elif [[ $out != *"$2"* ]]; then
    bad "$1: refusal does not say \"$2\": $out"
  else
    pass "$1"
  fi
}

expect_verify_refused() {
  local out rc=0
  out=$(step verify-finalized 2>&1) || rc=$?
  if [[ $rc -eq 0 ]]; then
    bad "$1: verify-finalized succeeded"
  elif [[ $out != *"$2"* ]]; then
    bad "$1: refusal does not say \"$2\": $out"
  else
    pass "$1"
  fi
}

# 1. Normal order: finalize succeeds, PCR 7 only.
new_root happy
if steps_before none && finalize_recorded; then
  pass "full enrolment in order records finalize"
else
  bad "full enrolment in order did not record finalize"
fi
if grep -qF 'clevis luks bind -y -k' "$R/calls.log" && grep -qF "tpm2 {\"pcr_bank\":\"sha256\",\"pcr_ids\":\"7\"}" "$R/calls.log"; then
  pass "TPM binding uses PCR 7 only (Q10)"
else
  bad "TPM binding is not exactly PCR 7: $(grep 'clevis luks bind' "$R/calls.log" || true)"
fi
if python3 -c 'import json,sys; sys.exit(0 if json.load(open(sys.argv[1])).get("pcrs") == ["7"] else 1)' "$(state)"; then
  pass "state records pcrs [7]"
else
  bad "state pcrs is not [7]"
fi
if step finalize >/dev/null 2>&1; then pass "finalize is idempotent once recorded"; else bad "second finalize failed"; fi

# 2. Before re-encryption: the factory volume key is still the volume key.
new_root before-reencrypt
steps_before reencrypt
expect_finalize_refused "finalize refused before re-encryption" "step reencrypt not completed"

# 3. Re-encrypted, but the factory key slot is still there.
new_root before-remove-bootstrap
steps_before remove-bootstrap
expect_finalize_refused "finalize refused while the factory key slot remains" "step remove-bootstrap not completed"

# 4. Live header still shows a re-encryption in progress.
new_root reencrypt-active
steps_before finalize
touch "$AMASTAN_DISK_REENC_STAMP"
expect_finalize_refused "finalize refused while the header shows re-encryption in progress" "re-encryption still in progress"

# 5. Header unreadable: fail closed.
new_root header-unreadable
steps_before finalize
touch "$AMASTAN_STUB_LUKSDUMP_FAIL"
expect_finalize_refused "finalize refused when the LUKS header cannot be read" "cannot read the LUKS header"

# 6. Re-encryption record says the volume key did not change.
new_root vk-unchanged
steps_before finalize
patch_state 'st["reencrypt"]["volume_key_sha256_after"] = st["reencrypt"]["volume_key_sha256_before"]'
expect_finalize_refused "finalize refused when the volume key was not rotated" "volume key not rotated"

# 7. Re-encryption record incomplete.
new_root reencrypt-incomplete
steps_before finalize
patch_state 'st["reencrypt"]["completed"] = False'
expect_finalize_refused "finalize refused when the re-encryption record is incomplete" "re-encryption not completed"

# 8. Bootstrap slot not recorded as removed.
new_root bootstrap-not-removed
steps_before finalize
patch_state 'st["bootstrap_removed"] = False'
expect_finalize_refused "finalize refused when the bootstrap slot is not recorded as removed" "bootstrap key slot not removed"

# 9. A copy of the factory key is back on disk.
new_root factory-key-copy
steps_before finalize
printf 'factory\n' >"$R/etc/amastan/bootstrap-luks.key"
expect_finalize_refused "finalize refused while a factory key file is on disk" "factory key material still present"

# 10. verify-finalized (read-only): happy path after a real enrolment.
new_root verify-ok
steps_before none
if step verify-finalized >/dev/null 2>&1; then
  pass "verify-finalized succeeds after a complete enrolment"
else
  bad "verify-finalized failed after complete enrolment"
fi

# 11. Forged state: bootstrap_removed recorded, factory key files deleted, bootstrap slot still on the header.
new_root forged-bootstrap-slot
steps_before remove-bootstrap
rm -f "$AMASTAN_BOOTSTRAP_KEY_FILE" "$R/etc/amastan/bootstrap-luks.key" "$R/etc/cryptsetup-initramfs/cryptroot.key"
patch_state 'st["steps"]["remove-bootstrap"] = {"completed_at": "2020-01-01T00:00:00+00:00"}
st["bootstrap_removed"] = True
st["keyslots"]["bootstrap"] = "removed"
st["steps"]["finalize"] = {"completed_at": "2020-01-01T00:00:00+00:00"}
st["setup_done"] = True'
expect_verify_refused "verify-finalized refuses extra bootstrap keyslot on header" "an unexpected key slot is present on the disk"

# 12. verify-finalized mirrors assert_ready_to_finalize on a forged reencrypt record.
new_root verify-vk-unchanged
steps_before finalize
patch_state 'st["reencrypt"]["volume_key_sha256_after"] = st["reencrypt"]["volume_key_sha256_before"]'
expect_verify_refused "verify-finalized refuses unchanged volume key" "volume key not rotated"

# 13. verify-finalized: unreadable LUKS header -> refused (fail closed).
new_root verify-header-unreadable
steps_before none
touch "$AMASTAN_STUB_LUKSDUMP_FAIL"
expect_verify_refused "verify-finalized refused when LUKS header cannot be read" "cannot read the LUKS header"

[[ $fail -eq 0 ]] && echo "OK: enrol finalize gate" || { echo "FAILED: enrol finalize gate"; exit 1; }
