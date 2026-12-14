#!/usr/bin/env bash
# Run on KVM host WITH SUDO when swg@192.168.122.79 SSH fails with:
#   ssh-appliance-force-command.sh: No such file or directory
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
QCOW2="${SWG_QCOW2:-/home/odinzero/Documents/swgProject/swgProject-restored-test.qcow2}"
DOMAIN="${SWG_DOMAIN:-swgProject}"
MNT="${SWG_GUEST_MNT:-/tmp/swg-guest-mnt-$$}"

[[ $(id -u) -eq 0 ]] || { echo "Run: sudo $0" >&2; exit 1; }
[[ -f "$QCOW2" ]] || { echo "Missing qcow2: $QCOW2" >&2; exit 1; }

if [[ $(virsh domstate "$DOMAIN" 2>/dev/null || echo unknown) != "shut off" ]]; then
  echo "==> shutting down $DOMAIN"
  virsh shutdown "$DOMAIN" 2>/dev/null || true
  for _ in $(seq 1 30); do
    [[ $(virsh domstate "$DOMAIN") == "shut off" ]] && break
    sleep 2
  done
  [[ $(virsh domstate "$DOMAIN") != "shut off" ]] && virsh destroy "$DOMAIN"
fi

cleanup() { guestunmount "$MNT" 2>/dev/null || true; rmdir "$MNT" 2>/dev/null || true; }
ensure_vm_running() {
  if [[ $(virsh domstate "$DOMAIN" 2>/dev/null || echo unknown) == "shut off" ]]; then
    echo "==> restarting $DOMAIN after error"
    virsh start "$DOMAIN" 2>/dev/null || true
  fi
}
on_err() { cleanup; ensure_vm_running; }
trap cleanup EXIT
trap on_err ERR
mkdir -p "$MNT"

echo "==> mounting $QCOW2 (inspect root)"
guestmount -a "$QCOW2" -i --rw "$MNT"

OPS="$MNT/home/swg/swg-project/scripts/ops"
mkdir -p "$OPS"
install -m 755 "$ROOT/scripts/ops/ssh-appliance-force-command.sh" "$OPS/"
install -m 755 "$ROOT/scripts/ops/swg-admin.py" "$OPS/"
install -m 644 "$ROOT/scripts/ops/swg-system-shell.rc" "$OPS/" 2>/dev/null || true
echo "==> restored $OPS/ssh-appliance-force-command.sh"

guestunmount "$MNT"
trap - EXIT
rmdir "$MNT"

echo "==> starting $DOMAIN"
virsh start "$DOMAIN"

echo "==> wait SSH"
for _ in $(seq 1 40); do
  if ssh -o BatchMode=yes -o ConnectTimeout=3 swg@192.168.122.79 'echo SSH_OK' 2>/dev/null; then
    echo "SSH OK — run: ssh swg@192.168.122.79 'cd ~/swg-project && git pull'"
    exit 0
  fi
  sleep 3
done
echo "VM up; SSH not ready yet — retry in 1 min" >&2
