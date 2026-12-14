#!/usr/bin/env bash
# Pilot agent enroll + heartbeat on WinVM01 (SWG-ID-02, SWG-ID-03).
set -euo pipefail

# F-133: Authorization via 0600 header file (never on curl argv).
# shellcheck disable=SC1091
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../lib/amastan-bearer-hdr.sh"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
WINVM_IP="${WINVM01_IP:-192.168.122.21}"
WINVM_USER="${WINVM01_USER:-CORP\\Administrator}"
WINVM_PASS="${WINVM01_PASS:-CHANGE_ME_LAB_PASSWORD}"
APPLIANCE="${SWG_APPLIANCE:-192.168.122.79}"
PILOT_LAN_PORT="${PILOT_LAN_PORT:-8010}"
# When manifest runs on-appliance with SWG_APPLIANCE=127.0.0.1, WinVM must still reach DATA :8010.
_pilot_host() {
  local ap="${1:-$APPLIANCE}"
  case "$ap" in
    127.0.0.1|localhost) echo "${SWG_LAB_IP:-192.168.122.79}" ;;
    *) echo "$ap" ;;
  esac
}
PILOT_HOST="$(_pilot_host "$APPLIANCE")"
if [[ -z "${PYTHON:-}" ]]; then
  if [[ -x /tmp/winrm-venv/bin/python ]] && /tmp/winrm-venv/bin/python -c "import winrm" 2>/dev/null; then
    PYTHON=/tmp/winrm-venv/bin/python
  elif python3 -c "import winrm" 2>/dev/null; then
    PYTHON=python3
  else
    PYTHON=/tmp/winrm-venv/bin/python
  fi
fi
SIDECAR_URL="${SIDECAR_URL:-http://127.0.0.1:8010}"

_on_appliance() {
  curl -sf --max-time 2 "${SIDECAR_URL}/health" >/dev/null 2>&1
}

sidecar_curl() {
  local method="$1" path="$2" token="$3" body="${4:-}"
  local hdr=() data=()
  [[ -n "$token" ]] && hdr=(-H @"$(amastan_bearer_hdr "${token}")")
  if [[ -n "$body" ]]; then
    data=(-H "Content-Type: application/json" -d "$body")
  fi
  if _on_appliance; then
    curl -sS -o /tmp/swg-agent-body.txt -w '%{http_code}' -X "$method" "${hdr[@]}" "${data[@]}" \
      "${SIDECAR_URL}${path}" 2>/dev/null
    echo
    cat /tmp/swg-agent-body.txt
    return
  fi
  if curl -sf --max-time 2 "${SIDECAR_URL}/health" >/dev/null 2>&1; then
    curl -sS -o /tmp/swg-agent-body.txt -w '%{http_code}' -X "$method" "${hdr[@]}" "${data[@]}" \
      "${SIDECAR_URL}${path}" 2>/dev/null
    echo
    cat /tmp/swg-agent-body.txt
    return
  fi
  local body_b64=""
  [[ -n "$body" ]] && body_b64="$(printf '%s' "$body" | base64 -w0 2>/dev/null || printf '%s' "$body" | base64)"
  ssh -i "${SWG_SSH_KEY:-$HOME/.ssh/swg-vm-ed25519}" -o BatchMode=yes -o StrictHostKeyChecking=no "swg@${APPLIANCE}" \
    bash -s -- "$method" "$path" "$token" "$body_b64" <<'REMOTE'
set -euo pipefail
method=$1
path=$2
token=$3
body_b64="${4-}"
body=""
if [[ -n "$body_b64" ]]; then
  body="$(printf '%s' "$body_b64" | base64 -d 2>/dev/null || printf '%s' "$body_b64" | base64 -D 2>/dev/null || true)"
fi
hdr=()
data=()
[[ -n "$token" ]] && hdr=(-H @"$(amastan_bearer_hdr "${token}")")
if [[ -n "$body" ]]; then
  data=(-H "Content-Type: application/json" -d "$body")
fi
curl -sS -o /tmp/swg-agent-body.txt -w '%{http_code}' -X "$method" "${hdr[@]}" "${data[@]}" \
  "http://127.0.0.1:8010${path}" 2>/dev/null
echo
cat /tmp/swg-agent-body.txt
REMOTE
}

mint_admin_jwt() {
  if _on_appliance || curl -sf --max-time 2 "${SIDECAR_URL}/health" >/dev/null 2>&1; then
    (cd "$ROOT" && python3 scripts/identity/generate_jwt.py --sub winvm-agent --tenant_id global --roles admin \
      --audience swg-admin-api --private_key_path config/jwt/private.pem 2>/dev/null | tail -1)
    return
  fi
  ssh -o BatchMode=yes -o StrictHostKeyChecking=no "swg@${APPLIANCE}" \
    "cd ~/swg-project && python3 scripts/identity/generate_jwt.py --sub winvm-agent --tenant_id global --roles admin --audience swg-admin-api --private_key_path config/jwt/private.pem 2>/dev/null | tail -1"
}

if ! ping -c 1 -W 2 "$WINVM_IP" >/dev/null 2>&1; then
  : # WinVM often blocks ICMP; WinRM probe below is authoritative.
fi
if [[ ! -x "$PYTHON" ]] && ! python3 -c "import winrm" 2>/dev/null; then
  echo "FAIL: pywinrm required" >&2
  exit 1
fi
[[ -x "$PYTHON" ]] || PYTHON=python3

ADMIN_JWT="$(mint_admin_jwt)"
[[ -n "$ADMIN_JWT" && "$ADMIN_JWT" == eyJ* ]] || { echo "FAIL: could not mint admin JWT on appliance" >&2; exit 1; }

CODE_RESP="$(sidecar_curl POST "/admin/endpoints/enrollment-codes" "$ADMIN_JWT" '{"ttl_minutes":60,"max_uses":1}')"
CODE_HTTP="$(echo "$CODE_RESP" | head -1 | tr -d '\r\n')"
CODE_BODY="$(echo "$CODE_RESP" | tail -n +2)"
[[ "$CODE_HTTP" == "200" ]] || { echo "FAIL: enrollment-codes http=$CODE_HTTP $CODE_BODY" >&2; exit 1; }
ENROLL_CODE="$(python3 -c "import json,sys; print(json.load(sys.stdin)['code'])" <<<"$CODE_BODY")"
[[ -n "$ENROLL_CODE" ]] || { echo "FAIL: empty enrollment code" >&2; exit 1; }

# Sidecar /pilot is published on DATA :8010. Do not start legacy :8011 forwarder if healthy.
if curl -sf --max-time 5 "http://${PILOT_HOST}:${PILOT_LAN_PORT}/health" >/dev/null 2>&1; then
  echo "OK: pilot API http://${PILOT_HOST}:${PILOT_LAN_PORT}"
elif [[ -x "$ROOT/scripts/appliance/ensure-pilot-lan-forward.sh" ]]; then
  SWG_LAB_IP="${SWG_LAB_IP:-192.168.122.79}" SWG_APPLIANCE="${APPLIANCE}" \
    "$ROOT/scripts/appliance/ensure-pilot-lan-forward.sh" || { echo "SKIP: pilot LAN forward failed" >&2; exit 2; }
elif ! curl -sf --max-time 5 "http://${APPLIANCE}:${PILOT_LAN_PORT}/health" >/dev/null 2>&1; then
  echo "SKIP: pilot API not published on LAN (http://${APPLIANCE}:${PILOT_LAN_PORT})" >&2
  exit 2
fi
PILOT_SERVER="http://${PILOT_HOST}:${PILOT_LAN_PORT}"

"$PYTHON" - "$WINVM_IP" "$WINVM_USER" "$WINVM_PASS" "$ENROLL_CODE" "$PILOT_SERVER" <<'PY'
import sys
import winrm

ip, user, pw, code, server = sys.argv[1:6]
ps = f"""
$cli = 'C:\\Program Files\\AI-SWG\\SWG-Agent-CLI.exe'
if (-not (Test-Path $cli)) {{ $cli = 'C:\\Program Files\\AI-SWG\\pilot-connect.exe' }}
if (-not (Test-Path $cli)) {{ Write-Output 'MISSING_CLI=1'; exit 2 }}
$stateDir = 'C:\\ProgramData\\AI-SWG\\pilot'
New-Item -ItemType Directory -Force -Path $stateDir | Out-Null
$env:PILOT_STATE_DIR = $stateDir
& $cli enroll --code {code} --server {server} 2>&1 | ForEach-Object {{ Write-Output ("ENROLL=" + $_) }}
if ($LASTEXITCODE -ne 0) {{ exit $LASTEXITCODE }}
& $cli heartbeat 2>&1 | ForEach-Object {{ Write-Output ("HEARTBEAT=" + $_) }}
if ($LASTEXITCODE -ne 0) {{ exit $LASTEXITCODE }}
& $cli status 2>&1 | ForEach-Object {{ Write-Output ("STATUS=" + $_) }}
Write-Output 'AGENT_OK=1'
"""
s = winrm.Session(
    f"http://{ip}:5985/wsman",
    auth=(user, pw),
    transport="ntlm",
    server_cert_validation="ignore",
    read_timeout_sec=240,
    operation_timeout_sec=200,
)
r = s.run_ps(ps)
out = r.std_out.decode("utf-8", errors="replace") if r.std_out else ""
print(out)
if "MISSING_CLI=1" in out:
    print("SKIP: SWG-Agent-CLI not installed on WinVM01 (run install-pilot-windows-clients.sh)", file=sys.stderr)
    sys.exit(2)
if r.status_code != 0 or "AGENT_OK=1" not in out:
    err = r.std_err.decode("utf-8", errors="replace") if r.std_err else ""
    print(err[:500], file=sys.stderr)
    sys.exit(1)
PY

LIST_RESP="$(sidecar_curl GET "/admin/endpoints?limit=50" "$ADMIN_JWT")"
LIST_HTTP="$(echo "$LIST_RESP" | head -1 | tr -d '\r\n')"
LIST="$(echo "$LIST_RESP" | tail -n +2)"
[[ "$LIST_HTTP" == "200" ]] || { echo "FAIL: admin/endpoints http=$LIST_HTTP" >&2; exit 1; }
python3 -c "
import json, sys
d = json.load(sys.stdin)
devices = d.get('items') or d.get('devices') or d.get('endpoints') or []
recent = [x for x in devices if x.get('last_heartbeat') or x.get('hostname')]
print(f'devices={len(devices)} with_heartbeat={len(recent)}')
if not recent:
    raise SystemExit('no device with heartbeat in admin list')
" <<<"$LIST"

echo "PASS: SWG-ID-02 enroll ok"
echo "PASS: SWG-ID-03 heartbeat ok"
