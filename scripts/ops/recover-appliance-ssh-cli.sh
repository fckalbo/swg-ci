#!/usr/bin/env bash
# Recover lab appliance SSH when authorized_keys forced-command blocks rsync/scp.
# Run on the KVM hypervisor (where swgProject qcow2 lives) with sudo.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
Qcow2="${SWG_QCOW2:-/home/odinzero/Documents/swgProject/swgProject-restored-test.qcow2}"
DOMAIN="${SWG_DOMAIN:-swgProject}"
MNT="${SWG_GUEST_MNT:-/tmp/swg-guest-mnt-$$}"

if [[ ! -f "$Qcow2" ]]; then
  echo "error: qcow2 not found: $Qcow2" >&2
  exit 1
fi

if [[ $(virsh domstate "$DOMAIN" 2>/dev/null || echo unknown) != "shut off" ]]; then
  echo "==> shutting down $DOMAIN"
  virsh shutdown "$DOMAIN" 2>/dev/null || true
  for _ in $(seq 1 20); do
    [[ $(virsh domstate "$DOMAIN") == "shut off" ]] && break
    sleep 2
  done
  if [[ $(virsh domstate "$DOMAIN") != "shut off" ]]; then
    virsh destroy "$DOMAIN"
  fi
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
echo "==> mounting root from $Qcow2 (inspect root)"
guestmount -a "$Qcow2" -i --rw "$MNT"

GUEST_HOME="$MNT/home/swg"
GUEST_OPS="$GUEST_HOME/swg-project/scripts/ops"
mkdir -p "$GUEST_OPS"

echo "==> copying fixed CLI scripts"
install -m 755 "$ROOT/scripts/ops/swg-admin.py" "$GUEST_OPS/swg-admin.py"
install -m 755 "$ROOT/scripts/ops/ssh-appliance-force-command.sh" "$GUEST_OPS/ssh-appliance-force-command.sh"
install -m 755 "$ROOT/scripts/ops/install-appliance-cli-login.sh" "$GUEST_OPS/install-appliance-cli-login.sh"
install -m 755 "$ROOT/scripts/ops/fix-ssh-authorized-keys.py" "$GUEST_OPS/fix-ssh-authorized-keys.py"
install -m 644 "$ROOT/scripts/ops/swg-system-shell.rc" "$GUEST_OPS/swg-system-shell.rc"

AUTH_DIR="$GUEST_HOME/.ssh"
AUTH="$AUTH_DIR/authorized_keys"
mkdir -p "$AUTH_DIR"
chmod 700 "$AUTH_DIR"

# Restore pre-forced-command backup if present, then re-wrap with wrapper (rsync-safe).
backup="$(ls -1 "$AUTH_DIR"/authorized_keys.bak.* 2>/dev/null | sort | tail -1 || true)"
if [[ -n "$backup" ]]; then
  echo "==> restoring $AUTH from $(basename "$backup")"
  cp -a "$backup" "$AUTH"
else
  echo "WARN: no authorized_keys backup; keeping existing keys if any" >&2
fi

WRAPPER="$GUEST_OPS/ssh-appliance-force-command.sh"
FC="command=\"${WRAPPER}\",no-port-forwarding,no-X11-forwarding,no-agent-forwarding"
python3 - <<PY "$AUTH" "$FC"
import pathlib, sys
auth = pathlib.Path(sys.argv[1])
fc = sys.argv[2]
lines_out = []
for line in auth.read_text(encoding="utf-8").splitlines() if auth.is_file() else []:
    s = line.strip()
    if not s or s.startswith("#"):
        lines_out.append(line)
        continue
    if s.startswith("command="):
        lines_out.append(f'{fc} {s.split(" ", 1)[-1]}' if " " in s else line)
        continue
    parts = s.split()
    if parts and parts[0].startswith(("ssh-", "ecdsa-", "sk-")):
        lines_out.append(f"{fc} {s}")
    else:
        lines_out.append(line)
if not lines_out:
    raise SystemExit("error: no keys in authorized_keys after restore")
auth.write_text("\n".join(lines_out) + "\n", encoding="utf-8")
auth.chmod(0o600)
print(f"Updated {auth}")
PY

echo "==> starting $DOMAIN"
guestunmount "$MNT"
trap - EXIT
rmdir "$MNT"
virsh start "$DOMAIN"

echo "==> waiting for SSH on 192.168.122.79"
for _ in $(seq 1 30); do
  if ssh -o BatchMode=yes -o ConnectTimeout=3 -o StrictHostKeyChecking=no swg@192.168.122.79 true 2>/dev/null; then
    echo "SSH OK"
    exit 0
  fi
  sleep 3
done
echo "WARN: SSH not ready yet; VM is up — retry: ssh swg@192.168.122.79" >&2
