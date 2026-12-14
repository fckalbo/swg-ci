#!/usr/bin/env bash
# Assert record-reencrypt-baseline stores non-empty 64-hex fingerprint; resume accepts it.
set -euo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=tests/productization/lib_install_disposable_marker.sh
source "$REPO_ROOT/tests/productization/lib_install_disposable_marker.sh"
ENROL="$REPO_ROOT/scripts/productization/disk-encryption/first-boot-enrol.sh"
install_disposable_marker_etc
trap cleanup_disposable_marker_etc EXIT
ROOT=$(mktemp -d)
STUB_BIN=$(mktemp -d)
export PATH="$STUB_BIN:$PATH"
mkdir -p "$ROOT/run/amastan" "$ROOT/var/lib/amastan"
dd if=/dev/urandom of="$ROOT/run/amastan/bootstrap.key" bs=64 count=1 status=none
chmod 600 "$ROOT/run/amastan/bootstrap.key"
export AMASTAN_BOOTSTRAP_KEY_FILE="$ROOT/run/amastan/bootstrap.key"

cat >"$STUB_BIN/cryptsetup" <<'STUB'
#!/usr/bin/env bash
case "$1" in
  open) exit 0 ;;
  reencrypt)
    rm -f "${AMASTAN_REENC:-}"
    touch "${AMASTAN_AFTER:-}"
    exit 0 ;;
  luksDump)
    if [[ "$*" == *--dump-volume-key* ]]; then
      if [[ -f "${AMASTAN_AFTER:-}" ]]; then echo rotated-vk; else echo original-vk; fi
      exit 0
    fi
    if [[ "$*" == *--dump-json-metadata* ]]; then
      if [[ -f "${AMASTAN_REENC:-}" ]]; then
        echo '{"keyslots":{"9":{"type":"reencrypt"}},"tokens":{}}'
      else
        echo '{"keyslots":{"0":{"type":"luks2"}},"tokens":{}}'
      fi
      exit 0
    fi
    exit 0 ;;
  status) echo "device: /dev/sda3"; exit 0 ;;
esac
exit 1
STUB
chmod +x "$STUB_BIN/cryptsetup"
export AMASTAN_STUB_DEVICE=/dev/sda3
export AMASTAN_REENC="$ROOT/reenc.on"
export AMASTAN_AFTER="$ROOT/after"

VK_BEFORE=$(echo original-vk | sha256sum | awk '{print $1}')

"$ENROL" --root "$ROOT" --device /dev/sda3 --i-am-a-disposable-vm --step unlock-bootstrap
"$ENROL" --root "$ROOT" --device /dev/sda3 --i-am-a-disposable-vm --step record-reencrypt-baseline

STORED=$(python3 -c "import json; fp=json.load(open('$ROOT/var/lib/amastan/disk-encryption.json'))['reencrypt']['volume_key_sha256_before']; print(fp)")
[[ -n "$STORED" && "$STORED" == "$VK_BEFORE" && ${#STORED} -eq 64 ]] || {
  echo "FAIL: baseline fingerprint stored=$STORED want=$VK_BEFORE" >&2
  exit 1
}

touch "$AMASTAN_REENC"
export AMASTAN_DISK_MAPPER=stubcrypt
"$ENROL" --root "$ROOT" --device /dev/sda3 --i-am-a-disposable-vm --resume-reencrypt

touch "$AMASTAN_AFTER"
grep -q 'reencrypt' "$ROOT/var/lib/amastan/disk-encryption.json" || exit 1
LOG="$ROOT/reenc-step.log"
"$ENROL" --root "$ROOT" --device /dev/sda3 --i-am-a-disposable-vm --step reencrypt 2>&1 | tee "$LOG"
if grep -q 'starting online LUKS2 reencrypt' "$LOG"; then
  echo "FAIL: step reencrypt should be no-op after resume" >&2
  exit 1
fi
echo "OK: baseline + resume + reencrypt no-op"