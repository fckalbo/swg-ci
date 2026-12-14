#!/usr/bin/env bash
# SSH ForceCommand — mode-aware allowlist (off/readonly/breakglass).
# Mode file: /run/ai-swg/ssh-mode (written by host-agent). Default: readonly.
#
# readonly: fixed menu, argv exec without a shell — read-only git, docker ps|logs|inspect,
#           scp/rsync downloads only, a short list of read-only scripts (S2 / P1-04)
# breakglass: time-boxed wider docker allowlist; audited
# off: should not reach here (sshd stopped); deny if invoked
set -euo pipefail
ROOT="/home/swg/swg-project"
CLI="${ROOT}/scripts/ops/swg-admin.py"
CMD="${SSH_ORIGINAL_COMMAND:-}"
MODE_FILE="/run/ai-swg/ssh-mode"
STATE_FILE="/var/lib/ai-swg/host-agent/ssh_mode.json"
AUDIT_LOG="${HOME}/.swg/ssh-force-command.log"

mode="readonly"
if [[ -f "${MODE_FILE}" ]]; then
  mode="$(tr -d '[:space:]' < "${MODE_FILE}" | tr '[:upper:]' '[:lower:]')"
elif [[ -f "${STATE_FILE}" ]] && command -v python3 >/dev/null 2>&1; then
  mode="$(python3 -c "import json; print(json.load(open('${STATE_FILE}')).get('mode','readonly'))" 2>/dev/null || echo readonly)"
fi

audit() {
  mkdir -p "$(dirname "${AUDIT_LOG}")" 2>/dev/null || true
  printf '%s mode=%s user=%s cmd=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "${mode}" "${USER:-?}" "${1:-}" >>"${AUDIT_LOG}" 2>/dev/null || true
}

deny() {
  echo "Command not permitted by ssh force-command (mode=${mode}): ${CMD}" >&2
  audit "DENIED:${CMD}"
  exit 1
}

if [[ "${mode}" == "off" ]]; then
  echo "SSH is disabled (mode=off)." >&2
  audit "DENIED:mode=off"
  exit 1
fi

# Expire breakglass via host-agent state if present
if [[ "${mode}" == "breakglass" && -f "${STATE_FILE}" ]] && command -v python3 >/dev/null 2>&1; then
  expired="$(python3 - <<'PY' 2>/dev/null || echo 0
import json, time
from datetime import datetime
doc=json.load(open("/var/lib/ai-swg/host-agent/ssh_mode.json"))
exp=doc.get("breakglass_expires_at") or ""
if not exp:
    print(1); raise SystemExit
ts=exp.replace("Z","+00:00")
print(1 if datetime.fromisoformat(ts).timestamp() <= time.time() else 0)
PY
)"
  if [[ "${expired}" == "1" ]]; then
    mode="readonly"
    echo "readonly" >"${MODE_FILE}" 2>/dev/null || true
  fi
fi

if [[ -z "${CMD}" ]]; then
  [[ -f "${HOME}/.swg/cli.env" ]] && source "${HOME}/.swg/cli.env"
  audit "interactive-swg-admin"
  exec python3 "${CLI}" --interactive --base-url "${SWG_ADMIN_URL:-http://127.0.0.1:8010}"
fi

read -r argv0 rest <<< "${CMD}" || true
if [[ -z "${argv0}" ]]; then
  deny
fi

# ---------- readonly: fixed menu, argv exec, no shell (S2 / P1-04) ----------
# Before S2 every allowed command ran through `bash -c "$CMD"`, so `git --version; <anything>`
# was a full shell, `git -c alias.x='!sh' x` was a shell, and scp/rsync could write a script into
# scripts/ that readonly then executed. Now the command is split into argv (shlex) and exec'd
# directly; nothing a client sends is ever interpreted by a shell in readonly.
readonly_split_argv() {
  python3 -c 'import shlex, sys
try:
    args = shlex.split(sys.argv[1])
except ValueError:
    sys.exit(1)
sys.stdout.write("".join(a + "\0" for a in args))' "${CMD}"
}

READONLY_SCRIPTS=(
  scripts/ops/swg-admin.py
  scripts/ops/health-check.sh
  scripts/ops/verify-observability.sh
  scripts/ops/verify-audit-chain.sh
  scripts/appliance/verify-logs-picker-coverage.sh
  scripts/appliance/verify-features-off-not-listening.sh
  scripts/appliance/verify-qa-manifest-drift.sh
  scripts/appliance/probe-windows-enroll-e2e.sh
)

readonly_script_ok() {
  local rel="$1"
  local s
  for s in "${READONLY_SCRIPTS[@]}"; do [[ "${rel}" == "${s}" ]] && return 0; done
  if [[ "${rel}" == "scripts/ops/amastanctl" ]]; then
    # status verbs only; apply-sku only as the validate-only plan (no --apply)
    case "${ARGV[1]:-}" in
      health) return 0 ;;
      license|rbi) [[ "${ARGV[2]:-}" == "status" && ${#ARGV[@]} -eq 3 ]] && return 0 ;;
      backup) [[ "${ARGV[2]:-}" == "list" && ${#ARGV[@]} -eq 3 ]] && return 0 ;;
      apply-sku) [[ " ${ARGV[*]} " != *" --apply "* ]] && return 0 ;;
    esac
  fi
  return 1
}

git_readonly_ok() {
  # Global options: only -C <path> and --no-pager. No -c/--config-env/--exec-path (alias '!sh').
  local i=1 sub=""
  while (( i < ${#ARGV[@]} )); do
    case "${ARGV[i]}" in
      -C) i=$((i + 2)) ;;
      --no-pager) i=$((i + 1)) ;;
      -*) return 1 ;;
      *) sub="${ARGV[i]}"; break ;;
    esac
  done
  case "${sub}" in
    status|log|diff|show|rev-parse|describe|ls-files|hash-object|cat-file|branch|tag|remote|fetch) ;;
    bundle) [[ "${ARGV[i+1]:-}" == "verify" || "${ARGV[i+1]:-}" == "list-heads" ]] || return 1 ;;
    *) return 1 ;;
  esac
  local a
  for a in "${ARGV[@]:i+1}"; do
    case "${a}" in --upload-pack*|--receive-pack*|--exec*|--output*|-o|--ext-diff|--textconv) return 1 ;; esac
  done
  [[ "${sub}" == "branch" || "${sub}" == "tag" ]] && { for a in "${ARGV[@]:i+1}"; do [[ "${a}" == -* && "${a}" != "-l" && "${a}" != "--list" && "${a}" != "-a" && "${a}" != "-v" ]] && return 1; done; }
  return 0
}

docker_readonly_ok() {
  local a
  for a in "${ARGV[@]}"; do [[ "${a}" == -H* || "${a}" == --host* || "${a}" == --context* ]] && return 1; done
  case "${ARGV[1]:-}" in
    ps|logs|inspect|version|info) return 0 ;;
    compose)
      local j=2
      while (( j < ${#ARGV[@]} )) && [[ "${ARGV[j]}" == -* ]]; do
        case "${ARGV[j]}" in -p|-f|--profile|--project-name|--file) j=$((j + 2)) ;; *) j=$((j + 1)) ;; esac
      done
      case "${ARGV[j]:-}" in ps|logs|config) return 0 ;; *) return 1 ;; esac
      ;;
  esac
  return 1
}

if [[ "${mode}" == "readonly" ]]; then
  ARGV=()
  readonly_split_argv >/dev/null || deny          # unbalanced quotes etc.
  mapfile -d '' -t ARGV < <(readonly_split_argv)  # NUL-separated; bash vars cannot hold NUL
  (( ${#ARGV[@]} > 0 )) || deny
  argv0="${ARGV[0]}"
  case "${argv0}" in
    docker)
      docker_readonly_ok || deny
      ;;
    git)
      git_readonly_ok || deny
      ;;
    scp)
      # Downloads only (scp -f = source mode). Uploads (-t) need break-glass.
      [[ " ${ARGV[*]} " == *" -f "* && " ${ARGV[*]} " != *" -t "* ]] || deny
      ;;
    rsync)
      # Only the sender side of `rsync --server` (appliance -> client). Pushes need break-glass.
      [[ "${ARGV[1]:-}" == "--server" && " ${ARGV[*]} " == *" --sender "* ]] || deny
      ;;
    ./scripts/*|/home/swg/swg-project/scripts/*)
      [[ "${argv0}" == *..* ]] && deny
      rel="${argv0#./}"; rel="${rel#/home/swg/swg-project/}"
      readonly_script_ok "${rel}" || deny
      cd "${ROOT}"
      ARGV[0]="${ROOT}/${rel}"
      ;;
    *)
      deny
      ;;
  esac
  audit "ALLOW:${CMD}"
  exec "${ARGV[@]}"
fi

# breakglass: same allowlist as historical ForceCommand (docker unrestricted within argv0)
allowed=0
case "${argv0}" in
  docker|git|scp|rsync)
    allowed=1
    ;;
  ./scripts/appliance/*|./scripts/ops/*)
    allowed=1
    CMD="cd \"${ROOT}\" && ${CMD}"
    ;;
  /home/swg/swg-project/scripts/*)
    allowed=1
    ;;
esac

if [[ "${allowed}" -ne 1 ]]; then
  deny
fi

audit "ALLOW-BG:${CMD}"
exec /bin/bash -c "${CMD}"
