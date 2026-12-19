#!/usr/bin/env bash
# Revoked device cannot heartbeat (SWG-ID-05).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
WINVM_IP="${WINVM01_IP:-192.168.122.21}"
WINVM_USER="${WINVM01_USER:-CORP\\Administrator}"
WINVM_PASS="${WINVM01_PASS:-CHANGE_ME_LAB_PASSWORD}"
APPLIANCE="${SWG_APPLIANCE:-192.168.122.79}"
PILOT_LAN_PORT="${PILOT_LAN_PORT:-8010}"
_pilot_host() {
  local ap="${1:-$APPLIANCE}"
  case "$ap" in
    127.0.0.1|localhost) echo "${SWG_LAB_IP:-192.168.122.79}" ;;
    *) echo "$ap" ;;
  esac
}
PILOT_HOST="$(_pilot_host "$APPLIANCE")"
if [[ -z "${WINRM_PYTHON:-}" ]]; then
  if [[ -x /tmp/winrm-venv/bin/python ]] && /tmp/winrm-venv/bin/python -c "import winrm" 2>/dev/null; then
    PYTHON=/tmp/winrm-venv/bin/python
  elif python3 -c "import winrm" 2>/dev/null; then
    PYTHON=python3
  else
    PYTHON=/tmp/winrm-venv/bin/python
  fi
else
  PYTHON="${WINRM_PYTHON}"
fi
SIDECAR_URL="${SIDECAR_URL:-http://127.0.0.1:8010}"

_on_appliance() {
  curl -sf --max-time 2 "${SIDECAR_URL}/health" >/dev/null 2>&1
}

sidecar_curl() {
  # Bearer never on a command line (F-133): local curl uses -H @file; over SSH the
  # Authorization header is delivered on the remote's stdin (OpenSSH-compatible).
  local method="$1" path="$2" token="$3" body="${4:-}"
  local auth_hdr data=() body_b64=""
  auth_hdr=$(mktemp)
  chmod 600 "$auth_hdr"
  if [[ -n "$token" ]]; then
    printf 'Authorization: Bearer %s\n' "$token" >"$auth_hdr"
  else
    : >"$auth_hdr"
  fi
  if [[ -n "$body" ]]; then
    data=(-H "Content-Type: application/json" -d "$body")
  fi
  if _on_appliance; then
    curl -sS -o /tmp/swg-revoke-body.txt -w '%{http_code}' -X "$method" \
      -H @"$auth_hdr" "${data[@]}" "${SIDECAR_URL}${path}" 2>/dev/null
    echo
    head -c 4000 /tmp/swg-revoke-body.txt
    rm -f "$auth_hdr"
    return
  fi
  if curl -sf --max-time 2 "${SIDECAR_URL}/health" >/dev/null 2>&1; then
    curl -sS -o /tmp/swg-revoke-body.txt -w '%{http_code}' -X "$method" \
      -H @"$auth_hdr" "${data[@]}" "${SIDECAR_URL}${path}" 2>/dev/null
    echo
    head -c 4000 /tmp/swg-revoke-body.txt
    rm -f "$auth_hdr"
    return
  fi
  [[ -n "$body" ]] && body_b64="$(printf '%s' "$body" | base64 -w0 2>/dev/null || printf '%s' "$body" | base64)"
  # Embed non-secret method/path/body_b64 into the remote script (printf %q). Bearer only on stdin.
  local q_method q_path q_body
  q_method=$(printf '%q' "$method")
  q_path=$(printf '%q' "$path")
  q_body=$(printf '%q' "$body_b64")
  ssh -i "${SWG_SSH_KEY:-$HOME/.ssh/swg-vm-ed25519}" -o BatchMode=yes -o StrictHostKeyChecking=no "swg@${APPLIANCE}" \
    "set -euo pipefail
     method=${q_method}
     path=${q_path}
     body_b64=${q_body}
     body=\"\"
     if [[ -n \"\$body_b64\" ]]; then
       body=\"\$(printf '%s' \"\$body_b64\" | base64 -d 2>/dev/null || printf '%s' \"\$body_b64\" | base64 -D 2>/dev/null || true)\"
     fi
     hdr=\$(mktemp)
     trap 'rm -f \"\$hdr\"' EXIT
     chmod 600 \"\$hdr\"
     cat >\"\$hdr\"
     if [[ -n \"\$body\" ]]; then
       curl -sS -o /tmp/swg-revoke-body.txt -w '%{http_code}' -X \"\$method\" \
         -H @\"\$hdr\" -H 'Content-Type: application/json' -d \"\$body\" \
         \"http://127.0.0.1:8010\${path}\" 2>/dev/null
     else
       curl -sS -o /tmp/swg-revoke-body.txt -w '%{http_code}' -X \"\$method\" \
         -H @\"\$hdr\" \"http://127.0.0.1:8010\${path}\" 2>/dev/null
     fi
     echo
     head -c 4000 /tmp/swg-revoke-body.txt" \
    <"$auth_hdr"
  rm -f "$auth_hdr"
}

mint_admin_jwt() {
  if _on_appliance || curl -sf --max-time 2 "${SIDECAR_URL}/health" >/dev/null 2>&1; then
    (cd "$ROOT" && python3 scripts/identity/generate_jwt.py --sub winvm-revoke --tenant_id global --roles admin \
      --audience swg-admin-api --private_key_path config/jwt/private.pem 2>/dev/null | tail -1)
    return
  fi
  ssh -o BatchMode=yes -o StrictHostKeyChecking=no "swg@${APPLIANCE}" \
    "cd ~/swg-project && python3 scripts/identity/generate_jwt.py --sub winvm-revoke --tenant_id global --roles admin --audience swg-admin-api --private_key_path config/jwt/private.pem 2>/dev/null | tail -1"
}

if ! ping -c 1 -W 2 "$WINVM_IP" >/dev/null 2>&1; then
  : # WinVM often blocks ICMP; WinRM probe below is authoritative.
fi
"$PYTHON" -c "import winrm" 2>/dev/null || { echo "FAIL: pywinrm required" >&2; exit 1; }

if curl -sf --max-time 5 "http://${PILOT_HOST}:${PILOT_LAN_PORT}/health" >/dev/null 2>&1; then
  echo "OK: pilot API http://${PILOT_HOST}:${PILOT_LAN_PORT}"
elif [[ -x "$ROOT/scripts/appliance/ensure-pilot-lan-forward.sh" ]]; then
  SWG_LAB_IP="${SWG_LAB_IP:-192.168.122.79}" SWG_APPLIANCE="${APPLIANCE}" \
    "$ROOT/scripts/appliance/ensure-pilot-lan-forward.sh" || exit 2
fi
PILOT_SERVER="http://${PILOT_HOST}:${PILOT_LAN_PORT}"

ADMIN_JWT="$(mint_admin_jwt)"
[[ -n "$ADMIN_JWT" && "$ADMIN_JWT" == eyJ* ]] || { echo "FAIL: admin JWT" >&2; exit 1; }

CODE_RESP="$(sidecar_curl POST "/admin/endpoints/enrollment-codes" "$ADMIN_JWT" '{"ttl_minutes":30,"max_uses":1}')"
CODE_HTTP="$(echo "$CODE_RESP" | head -1 | tr -d '\r\n')"
CODE_BODY="$(echo "$CODE_RESP" | tail -n +2)"
[[ "$CODE_HTTP" == "200" ]] || { echo "FAIL: enrollment-codes http=$CODE_HTTP" >&2; exit 1; }
ENROLL_CODE="$(python3 -c "import json,sys; print(json.load(sys.stdin)['code'])" <<<"$CODE_BODY")"

# F-179: capture the device token from the enrol HTTP response, never from state.json.
# Token is written only to a 0600 file — never printed (no DEVICE_TOKEN=/PARSED_DEVICE_TOKEN=).
_TOKEN_FILE=$(mktemp)
_HDR=$(mktemp)
cleanup_revoke_secrets() {
  rm -f "${_TOKEN_FILE:-}" "${_HDR:-}"
}
trap cleanup_revoke_secrets EXIT
chmod 600 "$_TOKEN_FILE" "$_HDR"

ENROLL_OUT="$("$PYTHON" - "$_TOKEN_FILE" "$WINVM_IP" "$WINVM_USER" "$WINVM_PASS" "$ENROLL_CODE" "$PILOT_SERVER" <<'PY'
import os
import sys
import winrm

token_path, ip, user, pw, code, server = sys.argv[1:7]
state_dir = r"C:\ProgramData\AI-SWG\pilot"
remote_token = r"C:\ProgramData\AI-SWG\pilot\enrol-token.tmp"
ps = f"""
$cli = 'C:\\Program Files\\AI-SWG\\SWG-Agent-CLI.exe'
if (-not (Test-Path $cli)) {{ $cli = 'C:\\Program Files\\AI-SWG\\pilot-connect.exe' }}
if (-not (Test-Path $cli)) {{ Write-Output 'MISSING_CLI=1'; exit 2 }}
$env:PILOT_STATE_DIR = '{state_dir}'
$server = '{server}'.TrimEnd('/')
# F-208: never write clear device_token into state.json. Enrol via the CLI (DPAPI).
# The post-revoke API bearer proof still needs the enrol token in the clear: capture it
# from the enrol HTTP response into a 0600 temp file only (never into state.json).
$enrollUrl = $server + '/pilot/enroll'
$body = (@{{ code = '{code}'; hostname = $env:COMPUTERNAME; os = 'windows' }} | ConvertTo-Json)
try {{
  $resp = Invoke-RestMethod -Method POST -Uri $enrollUrl -Body $body -ContentType 'application/json'
}} catch {{
  Write-Output ('ENROLL_HTTP_FAIL=1')
  exit 1
}}
if (-not $resp.device_id) {{ Write-Output 'NO_DEVICE_ID=1'; exit 1 }}
if (-not $resp.device_token) {{ Write-Output 'EMPTY_TOKEN=1'; exit 1 }}
# Token only on disk on the WinVM for the follow-up API proof; never Write-Output the value.
New-Item -ItemType Directory -Force -Path '{state_dir}' | Out-Null
[System.IO.File]::WriteAllText('{remote_token}', [string]$resp.device_token)
# Protected state.json via LocalMachine DPAPI (same scope as the agent). Refuse clear fallback.
try {{
  Add-Type -AssemblyName System.Security
  $plain = [Text.Encoding]::UTF8.GetBytes([string]$resp.device_token)
  $enc = [Security.Cryptography.ProtectedData]::Protect(
    $plain, $null, [Security.Cryptography.DataProtectionScope]::LocalMachine)
  $encB64 = [Convert]::ToBase64String($enc)
  (@{{
    device_id = $resp.device_id
    device_token_enc = $encB64
    server = $server
  }} | ConvertTo-Json) | Set-Content -Path (Join-Path '{state_dir}' 'state.json') -Encoding utf8
}} catch {{
  Write-Output 'REFUSE_CLEAR_TOKEN=1'
  exit 3
}}
# Confirm state.json has no clear device_token key with a value.
$st = Get-Content -Raw (Join-Path '{state_dir}' 'state.json') | ConvertFrom-Json
if ($st.PSObject.Properties.Name -contains 'device_token' -and $st.device_token) {{
  Write-Output 'REFUSE_CLEAR_TOKEN=1'
  exit 3
}}
& $cli heartbeat 2>&1 | Out-Null
if ($LASTEXITCODE -ne 0) {{ exit $LASTEXITCODE }}
Write-Output ('DEVICE_ID=' + $resp.device_id)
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
# Never print(out): it must not carry a token. Only emit safe markers.
if "MISSING_CLI=1" in out:
    print("MISSING_CLI=1")
    sys.exit(2)
if "EMPTY_TOKEN=1" in out:
    print("EMPTY_TOKEN=1")
    sys.exit(4)
if "REFUSE_CLEAR_TOKEN=1" in out:
    print("REFUSE_CLEAR_TOKEN=1")
    sys.exit(3)
if r.status_code != 0:
    sys.exit(1)
device_id = ""
for line in out.splitlines():
    if line.startswith("DEVICE_ID="):
        device_id = line.split("=", 1)[1].strip()
if not device_id:
    sys.exit(1)
# Read token from the WinVM temp file into this process only; write 0600 locally; never print.
tr = s.run_ps(
    f"if (Test-Path '{remote_token}') {{ Get-Content -Raw '{remote_token}'; Remove-Item -Force '{remote_token}' }}"
)
device_token = (tr.std_out.decode("utf-8", errors="replace") if tr.std_out else "").strip()
if not device_token:
    print("EMPTY_TOKEN=1")
    sys.exit(4)
fd = os.open(token_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
try:
    os.write(fd, device_token.encode("utf-8"))
finally:
    os.close(fd)
print(f"PARSED_DEVICE_ID={device_id}")
PY
)"

if echo "$ENROLL_OUT" | grep -q MISSING_CLI; then
  echo "SKIP: SWG-Agent-CLI not on WinVM01" >&2
  exit 2
fi
if echo "$ENROLL_OUT" | grep -q REFUSE_CLEAR_TOKEN; then
  echo "FAIL: WinVM could not DPAPI-protect device_token_enc (refused clear device_token in state.json)" >&2
  exit 3
fi

PARSED_ID="$(echo "$ENROLL_OUT" | grep '^PARSED_DEVICE_ID=' | cut -d= -f2- || true)"
[[ -n "$PARSED_ID" ]] || { echo "FAIL: no device_id after enroll" >&2; exit 1; }
# Empty token is a FAIL (F-179): never count a 401 for an empty bearer as revoke ok.
if [[ ! -s $_TOKEN_FILE ]] || echo "$ENROLL_OUT" | grep -q EMPTY_TOKEN; then
  echo "FAIL: empty device token after enroll (cannot prove revoke; state.json under DPAPI is not the enrol token)" >&2
  exit 1
fi

REV_RESP="$(sidecar_curl POST "/admin/endpoints/${PARSED_ID}/revoke" "$ADMIN_JWT")"
REV_HTTP="$(echo "$REV_RESP" | head -1 | tr -d '\r\n')"
[[ "$REV_HTTP" == "200" ]] || { echo "FAIL: revoke http=$REV_HTTP" >&2; exit 1; }

# WinVM heartbeat should fail after revoke
if ! "$PYTHON" - "$WINVM_IP" "$WINVM_USER" "$WINVM_PASS" <<'PY'
import sys
import winrm

ip, user, pw = sys.argv[1:4]
ps = """
$cli = 'C:\\Program Files\\AI-SWG\\SWG-Agent-CLI.exe'
if (-not (Test-Path $cli)) { $cli = 'C:\\Program Files\\AI-SWG\\pilot-connect.exe' }
$env:PILOT_STATE_DIR = 'C:\\ProgramData\\AI-SWG\\pilot'
& $cli heartbeat 2>&1 | ForEach-Object { Write-Output $_ }
Write-Output ("EXIT=" + $LASTEXITCODE)
"""
s = winrm.Session(
    f"http://{ip}:5985/wsman",
    auth=(user, pw),
    transport="ntlm",
    server_cert_validation="ignore",
    read_timeout_sec=120,
    operation_timeout_sec=90,
)
r = s.run_ps(ps)
out = r.std_out.decode("utf-8", errors="replace") if r.std_out else ""
print(out)
if "EXIT=0" in out:
    sys.exit(1)
sys.exit(0)
PY
then
  echo "FAIL: heartbeat still succeeds after revoke" >&2
  exit 1
fi

# API heartbeat with the enrol token → 404/401/403. Token never on a command line (F-133):
# curl reads the Authorization header from a 0600 file (-H @file), never from argv.
# Build the header file without storing the token in a shell variable.
{
  printf 'Authorization: Bearer '
  cat "$_TOKEN_FILE"
  printf '\n'
} >"$_HDR"
# Drop the raw token file once the header exists.
rm -f "$_TOKEN_FILE"
_TOKEN_FILE=""

if _on_appliance || curl -sf --max-time 2 "${SIDECAR_URL}/health" >/dev/null 2>&1; then
  API_HTTP="$(curl -sS -o /dev/null -w '%{http_code}' -X POST "${SIDECAR_URL}/pilot/heartbeat" \
    -H @"$_HDR" -H "Content-Type: application/json" -d '{}' 2>/dev/null || echo 0)"
else
  # One OpenSSH-compatible path: header on the remote's stdin only (never argv, never fd 3,
  # never $(... <"$_HDR") after a heredoc — that form appends the bearer to the capture).
  API_HTTP="$(ssh -o BatchMode=yes -o StrictHostKeyChecking=no "swg@${APPLIANCE}" \
    'set -euo pipefail
     hdr=$(mktemp)
     trap "rm -f \"$hdr\"" EXIT
     chmod 600 "$hdr"
     cat >"$hdr"
     curl -sS -o /dev/null -w "%{http_code}" -X POST "http://127.0.0.1:8010/pilot/heartbeat" \
       -H @"$hdr" -H "Content-Type: application/json" -d "{}" 2>/dev/null || echo 0' \
    <"$_HDR")" || API_HTTP=0
fi
rm -f "$_HDR"
_HDR=""

if [[ "$API_HTTP" == "404" || "$API_HTTP" == "401" || "$API_HTTP" == "403" ]]; then
  echo "PASS: SWG-ID-05 revoke ok (api heartbeat http=${API_HTTP})"
else
  # Never interpolate a value that might hold a token or header (only allow a 3-digit status).
  if [[ "$API_HTTP" =~ ^[0-9]{3}$ ]]; then
    echo "FAIL: SWG-ID-05 expected 404/401 after revoke, got http=${API_HTTP}" >&2
  else
    echo "FAIL: SWG-ID-05 expected 404/401 after revoke, got a non-numeric status" >&2
  fi
  exit 1
fi
