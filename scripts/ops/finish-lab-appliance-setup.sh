#!/usr/bin/env bash
# One-shot: recover SSH if locked out, sync code, enable CLI login, rebuild sidecars, run QA.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
LAB="${LAB:-swg@192.168.122.79}"
SSH_ID="${SSH_ID:-$HOME/.ssh/swg-vm-ed25519}"
SSH_OPTS=(-i "$SSH_ID" -o StrictHostKeyChecking=no -o BatchMode=yes)

echo "==> Step 1: recover SSH forced-command (needs hypervisor sudo if rsync/scp fail)"
if ! ssh "${SSH_OPTS[@]}" -o ConnectTimeout=5 "$LAB" 'test ! -f ~/.ssh/authorized_keys || head -1 ~/.ssh/authorized_keys | grep -q ssh-appliance-force-command'; then
  echo "    Running offline disk recovery (sudo required on KVM host)..."
  sudo bash "$ROOT/scripts/ops/recover-appliance-ssh-cli.sh"
fi

echo "==> Step 2: rsync code to appliance"
rsync -avz -e "ssh -i $SSH_ID -o StrictHostKeyChecking=no" \
  "$ROOT/scripts/ops/swg-admin.py" \
  "$ROOT/scripts/ops/ssh-appliance-force-command.sh" \
  "$ROOT/scripts/ops/install-appliance-cli-login.sh" \
  "$ROOT/scripts/ops/fix-ssh-authorized-keys.py" \
  "$ROOT/scripts/ops/swg-system-shell.rc" \
  "$ROOT/scripts/ops/sshd-swg-cli.conf" \
  "$LAB:/home/swg/swg-project/scripts/ops/"

rsync -avz -e "ssh -i $SSH_ID -o StrictHostKeyChecking=no" \
  "$ROOT/sidecar/app/admin.py" \
  "$ROOT/sidecar/app/admin_whitelist.py" \
  "$ROOT/sidecar/app/policy_set_export.py" \
  "$ROOT/sidecar/app/backup_api.py" \
  "$LAB:/home/swg/swg-project/sidecar/app/"

rsync -avz -e "ssh -i $SSH_ID -o StrictHostKeyChecking=no" \
  "$ROOT/admin-ui/src/features/network/components/ApplianceNetworkWizard.jsx" \
  "$ROOT/admin-ui/src/features/network/NetworkWorkspace.jsx" \
  "$ROOT/admin-ui/src/i18n/locales/en-US.json" \
  "$LAB:/home/swg/swg-project/admin-ui/src/features/network/components/" \
  "$LAB:/home/swg/swg-project/admin-ui/src/features/network/" \
  "$LAB:/home/swg/swg-project/admin-ui/src/i18n/locales/" 2>/dev/null || true

echo "==> Step 3: SSH CLI login (no-root installer)"
ssh -i "$SSH_ID" -o StrictHostKeyChecking=no "$LAB" \
  'bash /home/swg/swg-project/scripts/ops/install-appliance-cli-login.sh'

echo "==> Step 4: rebuild sidecars + deploy"
ssh -i "$SSH_ID" -o StrictHostKeyChecking=no "$LAB" \
  'cd /home/swg/swg-project && ./scripts/appliance/deploy-lab-appliance-ha.sh'

echo "==> Step 5: lab QA manifest"
ssh -i "$SSH_ID" -o StrictHostKeyChecking=no "$LAB" \
  'cd /home/swg/swg-project && ./scripts/appliance/run-lab-qa-manifest.sh' || true

echo "==> Done. Test: ssh $LAB  (should land at swg-admin>)"
