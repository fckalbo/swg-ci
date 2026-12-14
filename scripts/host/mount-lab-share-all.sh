#!/usr/bin/env bash
# Mount/map the KVM lab Samba share on swgProject + WinServer + WinVM01/02.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SHARE_HOST="${SWG_LAB_SHARE_HOST:-192.168.122.78}"
SHARE_NAME="${SWG_LAB_SHARE_NAME:-swg-lab}"
SMB_USER="${SWG_LAB_SHARE_USER:-swg}"
SMB_PASS="${SWG_LAB_SHARE_PASS:-swg}"
UNC="//${SHARE_HOST}/${SHARE_NAME}"

mount_linux() {
  local host="$1" user="$2" mnt="${3:-/mnt/swg-lab}"
  echo "========== ${host} (Linux) -> ${mnt} =========="
  if [[ "${host}" == "192.168.122.78" ]]; then
    ssh -o BatchMode=yes "${user}@${host}" "bash -s" <<'REMOTE'
set -euo pipefail
DIR="${HOME}/swg-lab-share"
mkdir -p "${DIR}"
rm -rf "${HOME}/mnt-swg-lab"
ln -sfn "${DIR}" "${HOME}/mnt-swg-lab"
ls -la "${HOME}/mnt-swg-lab" | head -5
echo "OK: appliance local path ${HOME}/mnt-swg-lab -> ${DIR}"
REMOTE
    return
  fi
  # F-133: SMB password via scp'd 0600 file (never in the ssh command string).
  _smb_dir="$(mktemp -d "${TMPDIR:-/tmp}/amastan-smb.XXXXXX")"
  chmod 700 "${_smb_dir}"
  printf '%s\n' "${SMB_PASS}" >"${_smb_dir}/pass"
  chmod 600 "${_smb_dir}/pass"
  _remote_pass="/tmp/amastan-smb-pass.$$"
  scp -o BatchMode=yes "${_smb_dir}/pass" "${user}@${host}:${_remote_pass}"
  rm -rf "${_smb_dir}"
  ssh -o BatchMode=yes "${user}@${host}" "SHARE_HOST='${SHARE_HOST}' SHARE_NAME='${SHARE_NAME}' SMB_USER='${SMB_USER}' MNT='${mnt}' PASSFILE='${_remote_pass}' bash -s" <<'REMOTE'
set -euo pipefail
CREDS=/etc/swg-lab-share.credentials
MNT="${MNT:-/mnt/swg-lab}"
SMB_PASS="$(cat "${PASSFILE}")"
rm -f "${PASSFILE}"
sudo install -d -m 0755 "${MNT}"
if ! dpkg -s cifs-utils >/dev/null 2>&1; then
  sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq cifs-utils >/dev/null
fi
printf 'username=%s\npassword=%s\ndomain=WORKGROUP\n' "${SMB_USER}" "${SMB_PASS}" | sudo tee "${CREDS}" >/dev/null
sudo chmod 0600 "${CREDS}"
FSTAB_LINE="//${SHARE_HOST}/${SHARE_NAME} ${MNT} cifs credentials=${CREDS},uid=$(id -u),gid=$(id -g),file_mode=0664,dir_mode=0775,nofail,x-systemd.automount 0 0"
grep -qF "${MNT} cifs" /etc/fstab 2>/dev/null || echo "${FSTAB_LINE}" | sudo tee -a /etc/fstab >/dev/null
sudo mount "${MNT}" 2>/dev/null || sudo mount -a
mountpoint -q "${MNT}"
ls -la "${MNT}" | head -5
echo "OK: ${MNT}"
REMOTE
}

map_windows() {
  local ip="$1" win_user="$2" win_pw="$3" label="$4" letter="${5:-S}"
  echo "========== ${label} (${ip}) -> ${letter}: =========="
  # F-133: WinRM + SMB passwords via 0600 file (never on the local python argv).
  local _sec_dir _sec
  _sec_dir="$(mktemp -d "${TMPDIR:-/tmp}/amastan-winrm.XXXXXX")"
  chmod 700 "${_sec_dir}"
  _sec="${_sec_dir}/pass"
  printf '%s\n%s\n' "${win_pw}" "${SMB_PASS}" >"${_sec}"
  chmod 600 "${_sec}"
  # shellcheck disable=SC2064
  trap "rm -rf '${_sec_dir}'" RETURN
  /tmp/winrm-venv/bin/python - "$ip" "$win_user" "${_sec}" "$SHARE_HOST" "$SHARE_NAME" "$SMB_USER" "$letter" <<'PY'
import sys, winrm
ip, user, sec_path, host, share, smb_user, letter = sys.argv[1:8]
with open(sec_path, encoding="utf-8") as fh:
    pw = fh.readline().rstrip("\n")
    smb_pass = fh.readline().rstrip("\n")
ps = f"""
$ErrorActionPreference = 'Stop'
$unc = '\\\\{host}\\{share}'
$letter = '{letter}'
$sec = ConvertTo-SecureString '{smb_pass}' -AsPlainText -Force
$cred = New-Object System.Management.Automation.PSCredential('WORKGROUP\\{smb_user}', $sec)
$scriptDir = 'C:\\Program Files\\AI-SWG'
$script = Join-Path $scriptDir 'map-lab-share-logon.ps1'
New-Item -ItemType Directory -Force -Path $scriptDir | Out-Null
@'
$ErrorActionPreference = 'SilentlyContinue'
$unc = '\\{host}\\{share}'
$user = 'WORKGROUP\\{smb_user}'
$pass = '{smb_pass}'
cmd.exe /c 'net use * /delete /y' 2>$null
Remove-Item 'HKCU:\\Network\\S' -Recurse -Force -ErrorAction SilentlyContinue
1..20 | ForEach-Object {{
  if (Test-NetConnection {host} -Port 445 -WarningAction SilentlyContinue | Select-Object -ExpandProperty TcpTestSucceeded) {{ break }}
  Start-Sleep -Seconds 1
}}
cmd.exe /c "net use S: `"$unc`" /user:$user `"$pass`" /persistent:yes"
'@ | Set-Content -Path $script -Encoding UTF8
Unregister-ScheduledTask -TaskName 'SWG Lab Share' -Confirm:$false -ErrorAction SilentlyContinue
$action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$script`""
Remove-ItemProperty -Path 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run' -Name 'SWG-Lab-Share' -ErrorAction SilentlyContinue
$trigger = New-ScheduledTaskTrigger -AtLogOn
$principal = New-ScheduledTaskPrincipal -GroupId 'BUILTIN\\Users' -RunLevel Limited
Register-ScheduledTask -TaskName 'SWG Lab Share' -Action $action -Trigger $trigger -Principal $principal -Force | Out-Null
cmd.exe /c 'net use * /delete /y' 2>$null
Remove-Item 'HKCU:\\Network\\S' -Recurse -Force -ErrorAction SilentlyContinue
cmd.exe /c "net use ${{letter}}: `"$unc`" /user:WORKGROUP\\{smb_user} `"{smb_pass}`" /persistent:yes"
if (-not (Test-Path "${{letter}}:\\")) {{ throw "Failed to map ${{letter}}:" }}
Get-ChildItem "${{letter}}:" | Select-Object -First 5 | Format-Table Name,Length -AutoSize | Out-String
Write-Output "OK mapped ${{letter}}: + logon task installed"
"""
s = winrm.Session(f"http://{ip}:5985/wsman", auth=(user, pw), transport="ntlm",
                  server_cert_validation="ignore", read_timeout_sec=120, operation_timeout_sec=100)
r = s.run_ps(ps)
print(r.std_out.decode("utf-8", errors="replace"))
if r.status_code != 0:
    print("ERR", r.std_err.decode("utf-8", errors="replace")[:800])
    raise SystemExit(r.status_code)
PY
  rm -rf "${_sec_dir}"
}

# Quick probe — share must exist.
if ! nc -z "${SHARE_HOST}" 445 2>/dev/null; then
  echo "SMB port 445 not open on ${SHARE_HOST}." >&2
  echo "Run: ./scripts/host/setup-lab-share-appliance.sh" >&2
  exit 1
fi
if ! ssh -o BatchMode=yes "swg@${SHARE_HOST}" "docker ps --filter name=swg-lab-share --format '{{.Status}}'" 2>/dev/null | grep -qi up; then
  echo "Samba container not running on ${SHARE_HOST}." >&2
  echo "Run: ./scripts/host/setup-lab-share-appliance.sh" >&2
  exit 1
fi

mount_linux "192.168.122.78" "swg" "/mnt/swg-lab"
map_windows "192.168.122.10" 'SWG\\Administrateur' 'CHANGE_ME_LAB_PASSWORD' "WinServer DC01" "S" \
  || echo "WARN: DC01 WinRM failed — map S: manually in RDP (use SWG_LAB_SHARE_* env; do not echo the password)" >&2
map_windows "192.168.122.11" 'Win01VM\\Administrateur' 'CHANGE_ME_LAB_PASSWORD' "WinVM01" "S"
map_windows "192.168.122.12" 'Win02VM\\Administrator' 'CHANGE_ME_LAB_PASSWORD' "WinVM02" "S"

echo ""
echo "mount-lab-share-all.sh: done"
echo "  Windows: S: -> \\\\${SHARE_HOST}\\${SHARE_NAME}"
echo "  Linux:   /mnt/swg-lab on swgProject"
