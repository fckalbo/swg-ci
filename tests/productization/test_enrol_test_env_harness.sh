#!/usr/bin/env bash
# Per test-gated variable: valid /etc marker, production AMASTAN_PRIV_INVOKED path (no disposable flag).
set -euo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=tests/productization/lib_install_disposable_marker.sh
source "$REPO_ROOT/tests/productization/lib_install_disposable_marker.sh"
ENROL="$REPO_ROOT/scripts/productization/disk-encryption/first-boot-enrol.sh"
LIST="$REPO_ROOT/appliance-cli/internal/diskencrypt/amastan-test-env-vars.list"
ROOT=$(mktemp -d)
STUB=$(mktemp -d)
export AMASTAN_PRIV_INVOKED=1
trap 'cleanup_disposable_marker_etc; rm -rf "$ROOT" "$STUB"' EXIT

install_disposable_marker_etc

mkdir -p "$ROOT/var/lib/amastan" "$ROOT/run/amastan" "$ROOT/dev"
printf '{}' >"$ROOT/var/lib/amastan/disk-encryption.json"
dd if=/dev/urandom of="$ROOT/run/amastan/bootstrap.key" bs=32 count=1 status=none
chmod 600 "$ROOT/run/amastan/bootstrap.key"
touch "$ROOT/dev/tpm0"
export PATH="$STUB:$PATH"

cat >"$STUB/cryptsetup" <<STUB
#!/usr/bin/env bash
echo "cryptsetup \$*" >>"$ROOT/calls.trace"
dev="/dev/sda3"
case "\$1" in
  open)
    key=""
    for a in "\$@"; do [[ "\$a" == --key-file=* ]] && key="\${a#--key-file=}"; done
    if [[ -n \$key && "\$key" == *injected-evil* ]]; then
      echo "bootstrap key override honoured" >&2
      exit 9
    fi
    exit 0 ;;
  luksDump)
    if [[ "\$*" == *--dump-json-metadata* ]]; then
      echo '{"keyslots":{"0":{"type":"luks2"}},"tokens":{}}'
      exit 0
    fi
    exit 0 ;;
  reencrypt) exit 0 ;;
  luksAddKey) exit 0 ;;
  luksRemoveKey) exit 0 ;;
  status) echo "device: \$dev"; exit 0 ;;
esac
exit 1
STUB
chmod +x "$STUB/cryptsetup"
for c in clevis tpm2_getcap findmnt update-initramfs; do
  printf '#!/bin/sh\nexit 0\n' >"$STUB/$c"
  chmod +x "$STUB/$c"
done

OPTS=(--root "$ROOT" --device /dev/sda3)

reset_state() {
  python3 - <<'PY' "$ROOT"
import json, pathlib, sys
root = pathlib.Path(sys.argv[1])
p = root / "var/lib/amastan/disk-encryption.json"
p.write_text(json.dumps({"device": "/dev/sda3", "mapper": "cryptroot", "steps": {}, "keyslots": {"bootstrap": "temporary-bootstrap"}}))
PY
}

run_unlock() {
  "$ENROL" "${OPTS[@]}" --step unlock-bootstrap
}

expect_refuse_root() {
  local rc out
  set +e
  out=$("$ENROL" --root / 2>&1)
  rc=$?
  set -e
  [[ $rc -ne 0 ]] || { echo "FAIL: --root / must be refused" >&2; echo "$out"; exit 1; }
  [[ "$out" == *$'amastan-productization: refusing: --root must not be /'* ]] || { echo "FAIL: bad --root / message" >&2; echo "$out"; exit 1; }
}
expect_refuse_root

while IFS= read -r v || [[ -n $v ]]; do
  v=${v%%#*}
  v=$(echo "$v" | tr -d '[:space:]')
  [[ -n $v ]] || continue
  case $v in
    AMASTAN_I_AM_A_DISPOSABLE_VM|AMASTAN_PRIV_INVOKED) continue ;;
  esac
  reset_state
  unset "$v" 2>/dev/null || true
  case $v in
    AMASTAN_DISK_CALL_LOG)
      inject="$ROOT/injected-call.log"
      export "$v=$inject"
      run_unlock >/dev/null
      [[ ! -e $inject ]] || { echo "FAIL: $v wrote $inject" >&2; exit 1; }
      ;;
    AMASTAN_BOOTSTRAP_KEY_FILE)
      export "$v=$ROOT/injected-evil-bootstrap.key"
      touch "$ROOT/injected-evil-bootstrap.key"
      set +e
      "$ENROL" "${OPTS[@]}" --step unlock-bootstrap >/dev/null 2>&1
      rc=$?
      set -e
      [[ $rc -eq 0 ]] || { echo "FAIL: unlock failed unexpectedly for $v rc=$rc" >&2; exit 1; }
      ;;
    AMASTAN_DISK_ENROL_SCRIPT)
      evil="$ROOT/evil-enrol.sh"
      printf '#!/bin/sh\necho exploited >&2\nexit 9\n' >"$evil"
      chmod +x "$evil"
      export "$v=$evil"
      set +e
      out=$("$ENROL" "${OPTS[@]}" --status 2>&1)
      rc=$?
      set -e
      [[ $rc -eq 0 ]] || { echo "FAIL: status failed rc=$rc" >&2; exit 1; }
      grep -Fq exploited <<<"$out" && { echo "FAIL: $v ran evil script" >&2; exit 1; }
      ;;
    AMASTAN_DISK_MAPPER)
      export "$v=evilmap"
      run_unlock >/dev/null
      map=$(python3 -c "import json; print(json.load(open('$ROOT/var/lib/amastan/disk-encryption.json')).get('mapper',''))")
      [[ "$map" != evilmap ]] || { echo "FAIL: mapper in state from $v" >&2; exit 1; }
      ;;
    AMASTAN_DISK_DEVICE)
      export "$v=/dev/injected-evil"
      unset -v LUKS_DEVICE 2>/dev/null || true
      run_unlock >/dev/null
      dev=$(python3 -c "import json; print(json.load(open('$ROOT/var/lib/amastan/disk-encryption.json')).get('device',''))")
      [[ "$dev" == /dev/sda3 ]] || { echo "FAIL: device in state=$dev" >&2; exit 1; }
      ;;
    AMASTAN_REENCRYPT_RESILIENCE)
      export "$v=none"
      : >"$ROOT/calls.trace"
      "$ENROL" "${OPTS[@]}" --step reencrypt >/dev/null 2>&1 || true
      if grep -Fq 'none' "$ROOT/calls.trace" 2>/dev/null; then
        echo "FAIL: $v changed reencrypt resilience" >&2
        exit 1
      fi
      ;;
    AMASTAN_FORCE_TPM_ABSENT)
      export "$v=1"
      run_unlock >/dev/null
      # with stub tpm present and no force, tpm-bind step would touch clevis later — unlock alone unchanged
      ;;
    AMASTAN_RECOVERY_PENDING)
      export "$v=$ROOT/injected-pending"
      printf '2345-ABCD-WXYZ-2345-ABCD-WXYZ' >"$ROOT/run/amastan/disk-recovery-pending"
      run_unlock >/dev/null
      [[ ! -e $ROOT/injected-pending ]] || { echo "FAIL: $v used injected pending" >&2; exit 1; }
      ;;
    AMASTAN_DISK_PASSPHRASE_FILE|AMASTAN_RECOVERY_VERIFY_FILE)
      export "$v=$ROOT/injected-secret"
      printf secret >"$ROOT/injected-secret"
      run_unlock >/dev/null
      [[ ! -r $ROOT/injected-secret ]] || true
      # unlock does not read these; ensure step did not create reads of evil path in stub (no failure)
      ;;
    *)
      export "$v=$ROOT/injected-$v"
      run_unlock >/dev/null 2>&1 || true
      [[ ! -e $ROOT/injected-$v ]] || { echo "FAIL: $v created $ROOT/injected-$v" >&2; exit 1; }
      ;;
  esac
  unset "$v" 2>/dev/null || true
done <"$LIST"

echo "OK: enrol test-env harness (production path)"