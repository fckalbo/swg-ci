#!/usr/bin/env bash
# Configure SSH → swg-admin CLI without root (uses ~/.ssh/authorized_keys forced command).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
CLI="${ROOT}/scripts/ops/swg-admin.py"
RC="${ROOT}/scripts/ops/swg-system-shell.rc"
ENV_DIR="${HOME}/.swg"
ENV_FILE="${ENV_DIR}/cli.env"
AUTH="${HOME}/.ssh/authorized_keys"
AUTH_BAK="${HOME}/.ssh/authorized_keys.bak.$(date +%Y%m%dT%H%M%S)"

mkdir -p "${ENV_DIR}" "${HOME}/.ssh"
chmod 700 "${HOME}/.ssh" "${ENV_DIR}"

if [[ ! -f "${ENV_FILE}" ]]; then
  PASS="$(openssl rand -base64 18 | tr -d '/+=' | head -c 16)"
  cat >"${ENV_FILE}" <<EOF
# Sourced by ~/.bashrc for swg-admin / swg-shell (mode 600)
export SWG_ADMIN_URL=http://127.0.0.1:8010
export SWG_SYSTEM_SHELL_RC=${RC}
export SWG_SHELL_PASSWORD=${PASS}
export SWG_CLI_ROLES=superadmin,admin,policy_editor,auditor
export SWG_ADMIN_ROLES=superadmin,admin,policy_editor,auditor
EOF
  chmod 600 "${ENV_FILE}"
  echo "Created ${ENV_FILE}"
  echo "swg-shell password (save this): ${PASS}"
else
  echo "Keeping existing ${ENV_FILE}"
fi

# Source cli.env from bash login/interactive
MARK="# SWG operator CLI environment"
if ! grep -qF "${MARK}" "${HOME}/.bashrc" 2>/dev/null; then
  cat >>"${HOME}/.bashrc" <<'EOF'

# SWG operator CLI environment
[[ -f ~/.swg/cli.env ]] && source ~/.swg/cli.env
# SSH login fallback if authorized_keys command= is not set
if [[ -n "${SSH_CONNECTION:-}" && -z "${SWG_CLI_SESSION:-}" && -z "${SWG_SYSTEM_SHELL:-}" && -z "${SSH_ORIGINAL_COMMAND:-}" ]]; then
  export SWG_CLI_SESSION=1
  exec /home/swg/swg-project/scripts/ops/ssh-appliance-force-command.sh
fi
EOF
  echo "Updated ~/.bashrc"
fi

WRAPPER="${ROOT}/scripts/ops/ssh-appliance-force-command.sh"
chmod +x "${WRAPPER}" 2>/dev/null || true

FC="command=\"${WRAPPER}\",no-port-forwarding,no-X11-forwarding,no-agent-forwarding"

if [[ -f "${AUTH}" ]]; then
  cp -a "${AUTH}" "${AUTH_BAK}"
  echo "Backup: ${AUTH_BAK}"
fi

python3 - <<'PY' "${AUTH}" "${FC}"
import pathlib
import re
import sys

auth = pathlib.Path(sys.argv[1])
fc = sys.argv[2]
KEY_TYPES = ("ssh-", "ecdsa-", "sk-")


def bare_key_line(line: str) -> str | None:
    s = line.strip()
    if not s or s.startswith("#"):
        return None
    if s.startswith("command="):
        # Strip forced-command prefix/options; keep the public-key tail.
        m = re.search(r"\s((?:ssh-|ecdsa-|sk-)\S+\s+\S+(?:\s+\S+)?)\s*$", s)
        return m.group(1).strip() if m else None
    parts = s.split()
    if parts and parts[0].startswith(KEY_TYPES):
        return s
    return None


lines_out: list[str] = []
if auth.is_file():
    for line in auth.read_text(encoding="utf-8").splitlines():
        if line.strip().startswith("#") or not line.strip():
            lines_out.append(line)
            continue
        key = bare_key_line(line)
        if key:
            lines_out.append(f"{fc} {key}")
        else:
            lines_out.append(line)
else:
    lines_out.append("# Add your pubkey below; installer will wrap with forced command on re-run.")
auth.write_text("\n".join(lines_out) + "\n", encoding="utf-8")
auth.chmod(0o600)
print(f"Updated {auth}")
PY


# CLI audit log: prefer /var/log/swg-cli.log when sudo available; else ~/.swg/cli-audit.log fallback
AUDIT_LOG="/var/log/swg-cli.log"
if [[ ! -w "${AUDIT_LOG}" ]] && command -v sudo >/dev/null 2>&1 && sudo -n true 2>/dev/null; then
  sudo install -m 0666 /dev/null "${AUDIT_LOG}" 2>/dev/null || true
fi
if [[ -w "${AUDIT_LOG}" ]]; then
  echo "Audit log: ${AUDIT_LOG}"
else
  echo "Audit log: ~/.swg/cli-audit.log (fallback; optional: sudo install -m 0666 /dev/null ${AUDIT_LOG})"
fi

echo ""
echo "Done. Test: ssh $(whoami)@$(hostname -I | awk '{print $1}')"
echo "Break-glass bash: use console/serial or a second authorized_keys line WITHOUT command= (manual)."
