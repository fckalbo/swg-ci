#!/usr/bin/env bash
set -euo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=scripts/productization/lib-install-disk-encryption-tree.sh
source "$REPO_ROOT/scripts/productization/lib-install-disk-encryption-tree.sh"
ENROL="$REPO_ROOT/scripts/productization/disk-encryption/first-boot-enrol.sh"
MSG_REFUSE=$'amastan-productization: refusing: --resume-reencrypt only via systemd'

expect_exact() {
  local want_rc=$1 want_msg=$2
  shift 2
  local out rc
  set +e
  out=$("$@" 2>&1)
  rc=$?
  set -e
  if [[ $rc -ne $want_rc ]]; then
    echo "FAIL: expected exit $want_rc got $rc for: $*" >&2
    printf '%s\n' "$out" >&2
    exit 1
  fi
  out=${out//$'\r'/}
  local line
  if [[ "$out" == *$'\n'* ]]; then
    line=$(printf '%s\n' "$out" | tail -n1)
  else
    line=$out
  fi
  if [[ "$line" != "$want_msg" ]]; then
    echo "FAIL: expected exact message:" >&2
    printf '%q\n' "$want_msg" >&2
    printf 'got last line:\n%s\nfull:\n%s\n' "$line" "$out" >&2
    exit 1
  fi
}

WORKDIR=$(mktemp -d)
trap 'rm -rf "$WORKDIR"' EXIT

INSTALL_ROOT="$WORKDIR/opt/amastan"
install_disk_encryption_tree "$REPO_ROOT" "$INSTALL_ROOT"
PROD_ENROL="$INSTALL_ROOT/scripts/productization/disk-encryption/first-boot-enrol.sh"
[[ -x $PROD_ENROL ]] || { echo "missing $PROD_ENROL" >&2; exit 1; }

mkdir -p "$WORKDIR/var/lib/amastan"
if [[ $EUID -eq 0 ]]; then
  mkdir -p /etc/amastan
  install -m 0644 /dev/null /etc/amastan/disposable-vm-test
fi

LOOP=/dev/loop999
python3 - "$LOOP" "$WORKDIR/var/lib/amastan/disk-encryption.json" <<'PY'
import json, sys
dev, path = sys.argv[1], sys.argv[2]
st = {"device": dev, "mapper": "cryptroot", "steps": {}, "reencrypt": {}}
open(path, "w").write(json.dumps(st))
PY

if [[ $EUID -eq 0 ]]; then
  # The production invocation (systemd, no --root) reads the real state path; put the
  # loop999 state there for this run so the device is known without a LUKS root disk
  # (CI runners have none), and restore whatever was there afterwards.
  REAL_STATE=/var/lib/amastan/disk-encryption.json
  if [[ -e $REAL_STATE ]]; then cp -a "$REAL_STATE" "$WORKDIR/state.backup"; fi
  restore_real_state() {
    if [[ -e $WORKDIR/state.backup ]]; then cp -a "$WORKDIR/state.backup" "$REAL_STATE"; else rm -f "$REAL_STATE"; fi
    rm -rf "$WORKDIR"
  }
  trap restore_real_state EXIT
  mkdir -p /var/lib/amastan
  cp "$WORKDIR/var/lib/amastan/disk-encryption.json" "$REAL_STATE"
  expect_exact 1 "$MSG_REFUSE" "$ENROL" --resume-reencrypt

  if command -v systemd-run >/dev/null 2>&1; then
    expect_exact 0 'first-boot-enrol: no interrupted reencrypt' systemd-run --quiet --wait --pipe --unit=amastan-luks-resume-gate-ci \
      "$PROD_ENROL" --resume-reencrypt
  else
    expect_exact 0 'first-boot-enrol: no interrupted reencrypt' "$PROD_ENROL" --resume-reencrypt
  fi

  rm -f /etc/amastan/disposable-vm-test
  expect_exact 1 "$MSG_REFUSE" "$ENROL" --i-am-a-disposable-vm --resume-reencrypt
else
  printf 'test_resume_reencrypt_gate: SKIP systemd resume-reencrypt refuse cases (not root)\n'
  expect_exact 1 'amastan-productization: run as root on the target host' "$ENROL" --resume-reencrypt
  printf 'test_resume_reencrypt_gate: SKIP staging resume success (disposable-vm marker must be root-owned)\n'
fi

echo "OK: resume-reencrypt gate"