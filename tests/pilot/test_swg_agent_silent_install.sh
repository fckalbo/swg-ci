#!/usr/bin/env bash
# shellcheck disable=SC2016
# SC2016: the patterns are literal PowerShell text ($var), never expanded here.
# W7-SILENT-INSTALL (P2): Intune, GPO, an RMM tool, WinRM and the MSI (SwgInstall: deferred,
# Impersonate="no", Return="check") run Install-SWG-Agent.ps1 as SYSTEM or in session 0, often with
# nobody logged on. The installer started the tray through explorer.exe, threw when it did not stay
# running, and the readiness check required the tray: the install failed. With a user logged on,
# explorer.exe started from session 0 never reaches that user's desktop.
# The fix: detect SYSTEM / session 0; never throw for the tray there; register the tray logon task as
# today; when a user is logged on, start the tray in that user's session through the scheduled task;
# the readiness check needs the tray only when the install started it interactively (service, pipe
# and proxy stay required). Interactive installs (admin double-click, Setup wizard) are unchanged.
# Round 2: the same rule for Enroll-SWG-Agent.ps1 (MSI SwgEnroll) and Update-SWG-Agent-InPlace.ps1
# (WinRM, session 0), with the enrol checks unchanged; and every MSI CustomAction command line must
# survive the Windows argument rule "a backslash before a closing quote escapes it" (a directory
# property always ends with a backslash, so "[INSTALLDIR]" handed PowerShell ...\AgentPackage").
# Round 3 (W6F-INSTALL-R3): on a never-enrolled PC the service stopped itself, so the install's readiness
# check (service Running + pipe) failed: the service now waits for the enrolment (Go test
# internal/app/not_enrolled_service_test.go) and the install says "not enrolled yet" as information;
# SwgEnroll hides its command line (HideTarget); SwgUninstall writes its output to a named log and its
# failure fails the MSI; Enroll refuses the management address by the appliance's answer, not a literal.
# Round 4 (W6F-INSTALL-R4): no built-in lab gateway. The installer sets a proxy only when the package
# names the appliance's data gateway (appliance.json, from the appliance download) or a lab override is
# set; readiness needs the proxy only then; lab-only scripts ship only in a lab build; no lab address in
# any file that ships to customers (sections 16-19).
# Round 5 (W6F-INSTALL-R5): the installer locks the state folder (F-227) and the tray's own files move to
# its 'user' subfolder; the waiting service takes only a DPAPI enrolment (Go tests); the PC refuses the
# same data addresses as the appliance; the enrol guard needs http and port 8010 (sections 20-22).
# Static checks: no Windows or PowerShell on the runner (python3 simulates the documented argv rules).
# The live checks (L9) are in the W7 report.
# Every check runs and is reported; the exit code is 1 when any check fails.
# Run: bash tests/pilot/test_swg_agent_silent_install.sh
set -uo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
P="${REPO_ROOT}/scripts/pilot"
INST="${P}/Install-SWG-Agent.ps1"
COMMON="${P}/SWG-Agent-Common.ps1"
ENR="${P}/Enroll-SWG-Agent.ps1"
UPD="${P}/Update-SWG-Agent-InPlace.ps1"
WXS="${REPO_ROOT}/packaging/windows/SWG-Agent.wxs"
MSIB="${P}/build-swg-agent-msi.sh"
APPGO="${REPO_ROOT}/pilot-connector/internal/app/app.go"
WF="${REPO_ROOT}/.github/workflows/test.yml"

failures=0
fail() { printf 'FAIL: %s\n' "$*"; failures=$((failures + 1)); }
ok() { printf 'ok: %s\n' "$*"; }

for f in "${INST}" "${COMMON}" "${ENR}" "${UPD}" "${WXS}" "${MSIB}" "${APPGO}" "${WF}"; do
  [[ -f "${f}" ]] || { printf 'FAIL: missing %s\n' "${f}"; exit 1; }
done

# PowerShell without comment lines (a call named in a comment is not code).
code_of() { grep -vE '^[[:space:]]*#'; }
# First line number of a fixed string in a file ("" when absent).
line_of() { grep -nF -- "$2" "$1" | head -1 | cut -d: -f1; }
# Body of a top-level PowerShell function: "function NAME {" .. the first "}" in column 0.
fn_body() {
  awk -v name="$2" '
    !on && index($0, "function " name " {") == 1 { on = 1 }
    on { print }
    on && /^}/ { exit }' "$1"
}
# The Nth top-level block that opens with the exact line HEAD, up to its closing "}" alone in column 0.
nth_block() {
  awk -v head="$2" -v n="$3" '
    !on && $0 == head { c++; if (c == n) on = 1 }
    on { print }
    on && /^}$/ { exit }' "$1"
}
# Line number of the first match of an ERE in a text on stdin ("" when absent).
first_re() { grep -nE -- "$1" | head -1 | cut -d: -f1; }
before() { [[ -n "$1" && -n "$2" ]] && (($1 < $2)); }

# --- 1. The finding: the MSI runs the installer as SYSTEM, non-interactive ------------------------
msi_ca="$(grep -A1 -F '<CustomAction Id="SwgInstall"' "${WXS}")"
if grep -qF 'Impersonate="no"' <<<"${msi_ca}" && grep -qF 'Execute="deferred"' <<<"${msi_ca}" \
  && grep -qF -- '-NonInteractive' <<<"${msi_ca}" && grep -qF 'Install-SWG-Agent.ps1' <<<"${msi_ca}"; then
  ok "the MSI SwgInstall action runs Install-SWG-Agent.ps1 as SYSTEM (deferred, Impersonate=no, -NonInteractive)"
else
  fail "SwgInstall marker moved: expected a deferred, Impersonate=no, -NonInteractive run of Install-SWG-Agent.ps1"
fi

# --- 2. Detection: SYSTEM or session 0 is an unattended run ---------------------------------------
det="$(fn_body "${COMMON}" Get-SWGUnattendedReason | code_of)"
if [[ -z "${det}" ]]; then
  fail "SWG-Agent-Common.ps1 must define Get-SWGUnattendedReason (SYSTEM / session 0 detection)"
else
  if grep -qF '[Security.Principal.WindowsIdentity]::GetCurrent()' <<<"${det}" && grep -qF "'S-1-5-18'" <<<"${det}"; then
    ok "Get-SWGUnattendedReason: LocalSystem (S-1-5-18) is unattended"
  else
    fail "Get-SWGUnattendedReason must treat the LocalSystem SID S-1-5-18 as unattended"
  fi
  if grep -qF '[System.Diagnostics.Process]::GetCurrentProcess().SessionId -eq 0' <<<"${det}"; then
    ok "Get-SWGUnattendedReason: session 0 (WinRM, services, RMM) is unattended"
  else
    fail "Get-SWGUnattendedReason must treat session 0 as unattended (no user desktop there)"
  fi
  if [[ "$(grep -vE '^[[:space:]]*$' <<<"${det}" | tail -2 | head -1)" =~ ^[[:space:]]+return\ \$null$ ]]; then
    ok "Get-SWGUnattendedReason returns \$null for an interactive run"
  else
    fail "Get-SWGUnattendedReason must end with return \$null (interactive run)"
  fi
fi

# --- 3. The installer: one decision, two tray paths, readiness by path ----------------------------
inst_code="$(code_of <"${INST}")"
stamp_ln="$(line_of "${INST}" "Destination (Join-Path \$dir 'SWG-Agent.version')")"
det_ln="$(grep -nxF '$unattended = Get-SWGUnattendedReason' "${INST}" | head -1 | cut -d: -f1)"
blk_ln="$(grep -nxF 'if ($unattended) {' "${INST}" | head -1 | cut -d: -f1)"
ready_ln="$(grep -nxF '$check = Test-SWGAgentReady -TrayOptional:([bool]$unattended)' "${INST}" | head -1 | cut -d: -f1)"
if before "${stamp_ln}" "${det_ln}" && before "${det_ln}" "${blk_ln}" && before "${blk_ln}" "${ready_ln}"; then
  ok "installer: decides attended/unattended after the F-117 stamp, before the tray step and the readiness check"
else
  fail "installer needs: stamp, then \$unattended = Get-SWGUnattendedReason, then if (\$unattended) {, then \$check = Test-SWGAgentReady -TrayOptional:([bool]\$unattended) (stamp=${stamp_ln} det=${det_ln} if=${blk_ln} ready=${ready_ln})"
fi
if [[ "$(grep -cE '^\$unattended[[:space:]]*=' <<<"${inst_code}")" == 1 ]]; then
  ok "installer: \$unattended is set once (never forced)"
else
  fail "installer must set \$unattended exactly once, from Get-SWGUnattendedReason"
fi
if [[ "$(grep -cF 'Test-SWGAgentReady' <<<"${inst_code}")" == 1 && -n "${ready_ln}" ]]; then
  ok "installer: the readiness check needs the tray only for an interactive install (-TrayOptional:([bool]\$unattended))"
else
  fail "installer must run one readiness check: \$check = Test-SWGAgentReady -TrayOptional:([bool]\$unattended)"
fi

tray_blk="$(nth_block "${INST}" 'if ($unattended) {' 1)"
un_at="$(first_re '^  \$tray = Start-SWGTrayUnattended -AgentExe \$agent$' <<<"${tray_blk}")"
else_at="$(first_re '^\} else \{$' <<<"${tray_blk}")"
ia_at="$(first_re '^  Start-SWGTrayNow -AgentExe \$agent \| Out-Null$' <<<"${tray_blk}")"
if before "${un_at}" "${else_at}" && before "${else_at}" "${ia_at}"; then
  ok "installer: unattended -> Start-SWGTrayUnattended; interactive -> Start-SWGTrayNow as today"
else
  fail "tray step must be: if (\$unattended) { \$tray = Start-SWGTrayUnattended -AgentExe \$agent } else { Start-SWGTrayNow -AgentExe \$agent | Out-Null } (un=${un_at} else=${else_at} interactive=${ia_at})"
fi
if [[ "$(grep -cF 'Start-SWGTrayNow' <<<"${inst_code}")" == 1 && "$(grep -cF 'Start-SWGTrayUnattended' <<<"${inst_code}")" == 1 ]]; then
  ok "installer: each tray path is called once (no unconditional Start-SWGTrayNow left)"
else
  fail "installer must call Start-SWGTrayNow once (interactive branch) and Start-SWGTrayUnattended once (unattended branch)"
fi
if grep -qi 'explorer' <<<"${inst_code}"; then
  fail "installer must not start explorer.exe itself"
else
  ok "installer never starts explorer.exe itself"
fi

sum_blk="$(nth_block "${INST}" 'if ($unattended) {' 2)"
msg_at="$(first_re '^  Write-Host "  Tray: \$\(\$tray\.Message\)"' <<<"${sum_blk}")"
selse_at="$(first_re '^\} else \{$' <<<"${sum_blk}")"
old_at="$(first_re 'Tray should be in the notification area\.' <<<"${sum_blk}")"
if before "${msg_at}" "${selse_at}" && before "${selse_at}" "${old_at}" \
  && [[ "$(grep -cF 'Tray should be in the notification area' <<<"${inst_code}")" == 1 ]]; then
  ok "installer summary: unattended prints what the tray step did; the interactive line is unchanged"
else
  fail "summary must print \$tray.Message when unattended and keep 'Tray should be in the notification area.' for interactive only (msg=${msg_at} else=${selse_at} old=${old_at})"
fi

# --- 4. The unattended tray step: never throws, never explorer.exe, logon task, user session -------
un="$(fn_body "${COMMON}" Start-SWGTrayUnattended | code_of)"
if [[ -z "${un}" ]]; then
  fail "SWG-Agent-Common.ps1 must define Start-SWGTrayUnattended"
else
  if grep -qwi 'throw' <<<"${un}"; then fail "Start-SWGTrayUnattended must never throw for the tray"; else ok "Start-SWGTrayUnattended never throws"; fi
  if grep -qi 'explorer' <<<"${un}"; then fail "Start-SWGTrayUnattended must not use explorer.exe (session 0 never reaches a user desktop)"; else ok "Start-SWGTrayUnattended does not use explorer.exe"; fi
  if grep -qiE 'Start-Process|Invoke-Item|& \$AgentExe' <<<"${un}"; then fail "Start-SWGTrayUnattended must not launch the tray itself (it would run as SYSTEM / in session 0)"; else ok "Start-SWGTrayUnattended never launches the tray in its own session"; fi
  if grep -qF 'open-ui' <<<"${un}"; then fail "Start-SWGTrayUnattended must not request the UI window (silent install)"; else ok "Start-SWGTrayUnattended opens no window on a user's desktop (no open-ui request)"; fi

  reg_at="$(first_re '^    Register-SWGTrayLogonTask -AgentExe \$AgentExe \| Out-Null$' <<<"${un}")"
  if [[ -n "${reg_at}" ]]; then
    ok "Start-SWGTrayUnattended registers the tray logon task as today (Register-SWGTrayLogonTask)"
  else
    fail "Start-SWGTrayUnattended must call Register-SWGTrayLogonTask -AgentExe \$AgentExe | Out-Null"
  fi
  if grep -qxF "    \$task = 'SWG Agent'" <<<"${un}" \
    && grep -qxF "    \$task = 'SWG Agent'" <<<"$(fn_body "${COMMON}" Register-SWGTrayLogonTask)"; then
    ok "Start-SWGTrayUnattended starts the task Register-SWGTrayLogonTask registers ('SWG Agent')"
  else
    fail "Start-SWGTrayUnattended and Register-SWGTrayLogonTask must name the same task 'SWG Agent'"
  fi

  sess_at="$(first_re '^    \$sessions = @\(Get-SWGDesktopSession\)$' <<<"${un}")"
  none_blk="$(awk '/^    if \(\$sessions\.Count -eq 0\) \{$/{on=1} on{print} on&&/^    \}$/{exit}' <<<"${un}")"
  none_at="$(first_re '^    if \(\$sessions\.Count -eq 0\) \{$' <<<"${un}")"
  start_at="$(first_re 'Start-ScheduledTask -TaskName \$task' <<<"${un}")"
  if before "${reg_at}" "${sess_at}" && before "${sess_at}" "${none_at}" && before "${none_at}" "${start_at}" \
    && grep -qF 'next logon' <<<"${none_blk}" && grep -qE '^        return ' <<<"${none_blk}"; then
    ok "nobody logged on: logon task registered, says the tray starts at the next logon, returns without starting it"
  else
    fail "need: register, \$sessions = @(Get-SWGDesktopSession), if (\$sessions.Count -eq 0) { ...next logon...; return }, then Start-ScheduledTask (reg=${reg_at} sess=${sess_at} none=${none_at} start=${start_at})"
  fi
  if [[ -n "${start_at}" ]] && sed -n "$((start_at - 1))p" <<<"${un}" | grep -qxE '[[:space:]]+try \{' \
    && sed -n "${start_at}p" <<<"${un}" | grep -qF -- '-ErrorAction Stop'; then
    ok "user logged on: Task Scheduler starts the tray in the user's session (Start-ScheduledTask in try, -ErrorAction Stop)"
  else
    fail "Start-ScheduledTask -TaskName \$task -ErrorAction Stop must sit inside try { } (a scheduler error must not end the install)"
  fi
  if grep -qF 'Get-Process -Name SWG-Agent -ErrorAction SilentlyContinue | Where-Object { $ids -contains [int]$_.SessionId }' <<<"${un}" \
    && grep -qF '$ids = @($sessions | ForEach-Object { [int]$_.SessionId })' <<<"${un}"; then
    ok "the started tray is counted only in a logged-on user's session (never session 0)"
  else
    fail "Start-SWGTrayUnattended must count SWG-Agent only in the logged-on sessions (\$ids -contains [int]\$_.SessionId)"
  fi
  if [[ "$(grep -cF 'next logon' <<<"${un}")" -ge 2 ]] && [[ "$(grep -cE 'Write-Host|Write-Warning' <<<"${un}")" -ge 3 ]] \
    && [[ "$(grep -cF 'Message = $msg' <<<"${un}")" -ge 3 ]]; then
    ok "Start-SWGTrayUnattended prints what was done and what waits for the next logon, and returns it"
  else
    fail "Start-SWGTrayUnattended must print (Write-Host / Write-Warning) and return (Message = \$msg) each outcome, naming the next logon when the tray waits"
  fi
fi

ds="$(fn_body "${COMMON}" Get-SWGDesktopSession | code_of)"
if grep -qF "Get-CimInstance Win32_Process -Filter \"Name = 'explorer.exe'\"" <<<"${ds}" \
  && grep -qF 'GetOwner' <<<"${ds}" && grep -qF 'if ($sessionId -eq 0' <<<"${ds}"; then
  ok "Get-SWGDesktopSession lists the users with a desktop (explorer.exe owner), never session 0"
else
  fail "SWG-Agent-Common.ps1 must define Get-SWGDesktopSession (explorer.exe owner per session, session 0 skipped)"
fi

# --- 5. Interactive installs behave exactly as today (incl. the throw when the tray dies) ----------
# Pinned bodies from a9e65f52. Change them only with the W7 live checks re-run (report: L9-C).
# Round 5 changed only where Start-SWGTrayNow writes open-ui and names tray.log: the state folder's
# 'user' subfolder (section 20; a9e65f52 pin was c1bfefe3...cf79). The live L9-C re-run is owed.
declare -A pin=(
  [Start-SWGTrayNow]=6338f2804de25131097b28abe34fc508527eff4043a6a6331c5b2d7f9b01c7d2
  [Register-SWGTrayLogonTask]=5869b59a752887c8506ea17b904d1eea4db64dc1f9f7df72758bdef448c0b007
  [Register-SWGTrayUserPersistence]=ca5427ba9410b2ebad79eb5680689df31cd7745fe13130f52390337d10006003
)
for fn in Start-SWGTrayNow Register-SWGTrayLogonTask Register-SWGTrayUserPersistence; do
  got="$(fn_body "${COMMON}" "${fn}" | sha256sum | cut -c1-64)"
  if [[ "${got}" == "${pin[${fn}]}" ]]; then
    ok "${fn} is unchanged (interactive path and logon task as today)"
  else
    fail "${fn} changed (sha256 ${got}): interactive installs must behave exactly as today"
  fi
done
now="$(fn_body "${COMMON}" Start-SWGTrayNow)"
if grep -qF 'Start-Process -FilePath "$env:SystemRoot\explorer.exe"' <<<"${now}" \
  && grep -qF 'throw "Tray process did not stay running (unelevated).' <<<"${now}"; then
  ok "interactive Start-SWGTrayNow still starts the tray unelevated through explorer.exe and throws when it dies"
else
  fail "interactive Start-SWGTrayNow lost its explorer.exe start or its throw"
fi

# --- 6. Readiness: only the tray becomes optional, and only on request -----------------------------
rd="$(fn_body "${COMMON}" Test-SWGAgentReady | code_of)"
if grep -qxE '[[:space:]]+\[switch\]\$TrayOptional' <<<"${rd}"; then
  ok "Test-SWGAgentReady -TrayOptional is a switch (default: tray required, as today)"
else
  fail "Test-SWGAgentReady must take [switch]\$TrayOptional"
fi
tray_err_at="$(first_re "Tray process SWG-Agent\.exe is not running" <<<"${rd}")"
if [[ -n "${tray_err_at}" ]] && sed -n "$((tray_err_at - 1))p" <<<"${rd}" | grep -qxF '    if (-not $trayRunning -and -not $TrayOptional) {'; then
  ok "the tray error is skipped only with -TrayOptional"
else
  fail "the tray error must stay, guarded by: if (-not \$trayRunning -and -not \$TrayOptional) {"
fi
bad_opt="$(grep -F 'TrayOptional' <<<"${rd}" | sed -E 's/^[[:space:]]+//' \
  | grep -vxF -e '[switch]$TrayOptional' -e 'if (-not $trayRunning -and -not $TrayOptional) {' \
    -e 'TrayOptional = [bool]$TrayOptional' || true)"
if [[ -z "${bad_opt}" ]]; then
  ok "-TrayOptional touches the tray check only"
else
  fail "-TrayOptional must not gate any other check: ${bad_opt//$'\n'/ | }"
fi
for s in '    foreach ($f in @('"'SWG-Agent.exe', 'SWG-Agent-Service.exe', 'SWG-Agent-CLI.exe', 'ca.crt'"')) {' \
  '    if (-not $svc) {' \
  "        \$errors.Add('Service SWGAgent is not installed') | Out-Null" \
  "    } elseif (\$svc.Status -ne 'Running') {" \
  "    if (\$svc -and \$svc.Status -eq 'Running' -and -not (Test-Path \$pipe)) {" \
  "            \$errors.Add('Named pipe \\\\.\\pipe\\swg-agent is missing') | Out-Null" \
  '    if ($gateway -and -not (Test-SWGProxyWritten)) {' \
  '    if ($RequireEnroll) {'; do
  if grep -qxF -- "${s}" <<<"${rd}"; then
    ok "still required: ${s#"${s%%[![:space:]]*}"}"
  else
    fail "Test-SWGAgentReady lost a required check: ${s#"${s%%[![:space:]]*}"}"
  fi
done
if grep -qE '^[[:space:]]+Ok[[:space:]]+= \(\$errors\.Count -eq 0\)$' <<<"${rd}"; then
  ok "Ok is still: no errors"
else
  fail "Test-SWGAgentReady Ok must stay (\$errors.Count -eq 0)"
fi

wr="$(fn_body "${COMMON}" Write-SWGAgentReady | code_of)"
opt_at="$(first_re '^        if \(\$Result\.TrayOptional -and -not \$Result\.TrayRunning\) \{$' <<<"${wr}")"
opt_msg="$( [[ -n "${opt_at}" ]] && sed -n "$((opt_at + 1))p" <<<"${wr}")"
if grep -qF "Write-Host 'SWG Agent ready: service, tray, proxy, and pipe are up.' -ForegroundColor Green" <<<"${wr}" \
  && grep -qF 'next logon' <<<"${opt_msg}" && ! grep -qiE 'tray, |tray are' <<<"${opt_msg}"; then
  ok "Write-SWGAgentReady never says the tray is up when it waits for the next logon"
else
  fail "Write-SWGAgentReady must keep its line for a running tray and say the tray waits for the next logon otherwise (line='${opt_msg}')"
fi

# --- 7. Names other scripts dot-source from SWG-Agent-Common.ps1 are kept --------------------------
missing=""
for fn in Get-SWGInstallDir Get-SWGStateDir Get-SWGAgentPackageVersion Compare-SWGAgentVersion \
  Assert-SWGAgentNotDowngrade Test-SWGAdmin Get-SWGInteractiveUser Set-SWGProxyOnKey \
  Set-SWGProxyForUserAndMachine Install-SWGWindowsService Set-SWGServiceFailureActions \
  Stop-SWGAgentBeforeCopy Register-SWGTrayLogonTask Register-SWGTrayUserPersistence Start-SWGTrayNow \
  New-SWGAgentShortcuts Remove-SWGAgentShortcuts Test-SWGProxyWritten Test-SWGAgentReady Write-SWGAgentReady; do
  grep -qE "^function ${fn} \{" "${COMMON}" || missing="${missing} ${fn}"
done
for v in SWGInstallDir SWGStateDir SWGServiceName SWGServiceDisplay SWGDefaultGateway SWGDefaultGatewayPort SWGProxyOverride; do
  grep -qE "^\\\$script:${v} = " "${COMMON}" || missing="${missing} \$script:${v}"
done
if [[ -z "${missing}" ]]; then
  ok "every function and \$script: value of a9e65f52 is still defined (Uninstall, Enroll, Setup, Update dot-source them)"
else
  fail "SWG-Agent-Common.ps1 lost:${missing}"
fi

# --- 8. Frozen Windows baseline and ASCII ---------------------------------------------------------
both_code="$(code_of <"${COMMON}"; code_of <"${INST}"; code_of <"${ENR}"; code_of <"${UPD}")"
if grep -qE 'ApplyPACForCurrentUser|labDirectProxy|-Name AutoConfigURL -Value|https://[^ ]*:8010' <<<"${both_code}"; then
  fail "frozen baseline: no PAC, no labDirectProxy, no AutoConfigURL write, :8010 never TLS"
else
  ok "frozen baseline kept (no PAC / labDirectProxy / AutoConfigURL write / TLS :8010)"
fi
if grep -qF "\$script:SWGDefaultGatewayPort = \$(if (\$env:SWG_LAB_GATEWAY_PORT) { \$env:SWG_LAB_GATEWAY_PORT } else { '80' })" "${COMMON}"; then
  ok "direct proxy port default stays 80"
else
  fail "direct proxy port default must stay 80"
fi
ascii_bad=""
for f in "${INST}" "${COMMON}" "${ENR}" "${UPD}"; do
  if LC_ALL=C grep -qP '[^\x00-\x7F]' "${f}"; then ascii_bad="${ascii_bad} ${f##*/}"; fi
done
if [[ -z "${ascii_bad}" ]]; then
  ok "Install, Common, Enroll and Update scripts are ASCII (Windows PowerShell 5.1)"
else
  fail "non-ASCII in:${ascii_bad}"
fi

# --- 9. CI runs this test in the pilot-connect job -----------------------------------------------
job="$(awk '/^  pilot-connect:$/{on=1; print; next} on && /^  [A-Za-z0-9_-]+:$/{exit} on{print}' "${WF}")"
if grep -qE '^[[:space:]]+run: bash tests/pilot/test_swg_agent_silent_install\.sh$' <<<"${job}"; then
  ok "the pilot-connect CI job runs this test"
else
  fail "add 'run: bash tests/pilot/test_swg_agent_silent_install.sh' to the pilot-connect job"
fi

# --- 10. Round 2: enrolment as SYSTEM / session 0 (MSI SwgEnroll) never fails for the tray ----------
enr_code="$(code_of <"${ENR}")"
# Everything up to the service (re)start is pinned: admin check, mandatory -Code and -Server, CLI
# present, never the management plane (:8080 refused; the management address refused by the appliance's
# answer since round 3, section 15), proxy, enrol and its exit code, the service (re)start.
# Round 3 changed only the server guard (a9e65f52/fb870b10 pin was f2b8f29c...d016). Round 5 changed
# only the guard again: http and port 8010 required (section 22; round 3-4 pin was 79ad8ca1...74be).
# P3 ENROL-CODE-PS-EVENTLOG changed only how the code arrives: SWG_ENROLL_CODE instead of -Code, and
# set for the CLI only (tests/pilot/test_swg_agent_enrol_code.sh; round 5 pin was 4406d938...5d72).
# P2 B2-FAILED-MSI-REPLACES-AGENT-BINARIES (W6F run 5b) moved the server guard (unchanged) above the agent
# files / admin / CLI steps and added -CheckServer, which stops right after it (MSI SwgPrecheck, before
# SwgInstall; tests/pilot/test_swg_agent_msi_rollback.sh section 7; P3 pin was 540fdb8a...2ded).
svc_end="$(grep -nxF "  Restart-Service -Name 'SWGAgent' -Force" "${ENR}" | head -1 | cut -d: -f1)"
enr_pin="$( [[ -n "${svc_end}" ]] && head -n "$((svc_end + 1))" "${ENR}" | sha256sum | cut -c1-64)"
if [[ "${enr_pin}" == 9d93f2f1d22f4b088cdd800bfbf4ccfb1af1af447ac15902dcd8f8e4703cba93 ]]; then
  ok "Enroll: admin, server (never :8080 / mgmt), enrol and service steps are unchanged (pinned)"
else
  fail "Enroll: the strict part (start of file to the service restart) changed (sha256 ${enr_pin:-none})"
fi
e_det="$(grep -nxF '$unattended = Get-SWGUnattendedReason' "${ENR}" | head -1 | cut -d: -f1)"
e_blk="$(grep -nxF 'if (-not (Get-Process -Name SWG-Agent -ErrorAction SilentlyContinue)) {' "${ENR}" | head -1 | cut -d: -f1)"
e_hb="$(grep -nxF '& $cli heartbeat' "${ENR}" | head -1 | cut -d: -f1)"
e_ready="$(grep -nxF '$check = Test-SWGAgentReady -RequireEnroll -TrayOptional:([bool]$unattended)' "${ENR}" | head -1 | cut -d: -f1)"
if before "${svc_end}" "${e_det}" && before "${e_det}" "${e_blk}" && before "${e_blk}" "${e_hb}" && before "${e_hb}" "${e_ready}" \
  && [[ "$(grep -cE '^\$unattended[[:space:]]*=' <<<"${enr_code}")" == 1 ]] \
  && [[ "$(grep -cF 'Test-SWGAgentReady' <<<"${enr_code}")" == 1 ]]; then
  ok "Enroll: decides once after the service step; readiness needs the tray only when interactive"
else
  fail "Enroll needs: service step, \$unattended = Get-SWGUnattendedReason, tray block, & \$cli heartbeat, \$check = Test-SWGAgentReady -RequireEnroll -TrayOptional:([bool]\$unattended) (svc=${svc_end} det=${e_det} tray=${e_blk} hb=${e_hb} ready=${e_ready})"
fi
e_tray="$(nth_block "${ENR}" 'if (-not (Get-Process -Name SWG-Agent -ErrorAction SilentlyContinue)) {' 1)"
e_un="$(first_re '^  if \(\$unattended\) \{$' <<<"${e_tray}")"
e_un2="$(first_re '^    \$tray = Start-SWGTrayUnattended -AgentExe \$agent$' <<<"${e_tray}")"
e_else="$(first_re '^  \} else \{$' <<<"${e_tray}")"
e_ia="$(first_re '^    Start-SWGTrayNow -AgentExe \$agent \| Out-Null$' <<<"${e_tray}")"
if before "${e_un}" "${e_un2}" && before "${e_un2}" "${e_else}" && before "${e_else}" "${e_ia}" \
  && [[ "$(grep -cF 'Start-SWGTrayNow' <<<"${enr_code}")" == 1 && "$(grep -cF 'Start-SWGTrayUnattended' <<<"${enr_code}")" == 1 ]]; then
  ok "Enroll: no tray yet -> unattended: Start-SWGTrayUnattended; interactive: Start-SWGTrayNow as today"
else
  fail "Enroll tray block must be: if (\$unattended) { \$tray = Start-SWGTrayUnattended -AgentExe \$agent } else { Start-SWGTrayNow -AgentExe \$agent | Out-Null } (un=${e_un} call=${e_un2} else=${e_else} interactive=${e_ia})"
fi
e_chk="$(awk '/^if \(-not \$check\.Ok\) \{$/{on=1} on{print} on&&/^}$/{exit}' "${ENR}")"
if grep -qxF "  throw 'Enroll finished but health checks failed.'" <<<"${e_chk}" && grep -qxF '& $cli status' "${ENR}"; then
  ok "Enroll: still throws when the enrolled agent is not ready (heartbeat, status, -RequireEnroll kept)"
else
  fail "Enroll must keep & \$cli status and: if (-not \$check.Ok) { throw 'Enroll finished but health checks failed.' }"
fi
if grep -qi 'explorer' <<<"${enr_code}"; then fail "Enroll must not start explorer.exe itself"; else ok "Enroll never starts explorer.exe itself"; fi

# --- 11. Round 2: in-place update over WinRM / as SYSTEM never fails for the tray -------------------
upd_code="$(code_of <"${UPD}")"
u_stamp="$(line_of "${UPD}" 'Copy-Item -Force (Join-Path $src $verName) (Join-Path $dir $verName)')"
u_det="$(grep -nxF '$unattended = Get-SWGUnattendedReason' "${UPD}" | head -1 | cut -d: -f1)"
u_blk="$(grep -nxF 'if ($unattended) {' "${UPD}" | head -1 | cut -d: -f1)"
u_ready="$(grep -nxF '$ready = Test-SWGAgentReady -TrayOptional:([bool]$unattended)' "${UPD}" | head -1 | cut -d: -f1)"
if before "${u_stamp}" "${u_det}" && before "${u_det}" "${u_blk}" && before "${u_blk}" "${u_ready}" \
  && [[ "$(grep -cE '^\$unattended[[:space:]]*=' <<<"${upd_code}")" == 1 ]] \
  && [[ "$(grep -cF 'Test-SWGAgentReady' <<<"${upd_code}")" == 1 ]]; then
  ok "Update: decides once after the F-117 stamp; readiness needs the tray only when interactive"
else
  fail "Update needs: stamp, \$unattended = Get-SWGUnattendedReason, if (\$unattended) {, \$ready = Test-SWGAgentReady -TrayOptional:([bool]\$unattended) (stamp=${u_stamp} det=${u_det} if=${u_blk} ready=${u_ready})"
fi
u_tray="$(nth_block "${UPD}" 'if ($unattended) {' 1)"
u_un="$(first_re '^  Start-SWGTrayUnattended -AgentExe \$exe \| Out-Null$' <<<"${u_tray}")"
u_else="$(first_re '^\} else \{$' <<<"${u_tray}")"
u_ia="$(first_re '^  Start-SWGTrayNow -AgentExe \$exe \| Out-Null$' <<<"${u_tray}")"
if before "${u_un}" "${u_else}" && before "${u_else}" "${u_ia}" \
  && [[ "$(grep -cF 'Start-SWGTrayNow' <<<"${upd_code}")" == 1 && "$(grep -cF 'Start-SWGTrayUnattended' <<<"${upd_code}")" == 1 ]]; then
  ok "Update: unattended -> Start-SWGTrayUnattended; interactive -> Start-SWGTrayNow as today"
else
  fail "Update tray step must be: if (\$unattended) { Start-SWGTrayUnattended -AgentExe \$exe | Out-Null } else { Start-SWGTrayNow -AgentExe \$exe | Out-Null } (un=${u_un} else=${u_else} interactive=${u_ia})"
fi
if [[ "$(grep -vE '^[[:space:]]*$' "${UPD}" | tail -1)" == "Write-Output UPDATE_DONE" ]] && ! grep -qi 'explorer' <<<"${upd_code}"; then
  ok "Update still ends with UPDATE_DONE and never starts explorer.exe itself"
else
  fail "Update must end with Write-Output UPDATE_DONE and not start explorer.exe itself"
fi

# --- 12. Round 2: MSI CustomAction command lines survive the Windows argument rules -----------------
# Windows Installer gives directory properties with a trailing backslash, and powershell.exe splits
# its command line with the MSVC rules: a backslash before a quote escapes it. So -Source "[INSTALLDIR]"
# reached the installer as ...\AgentPackage" and Resolve-Path failed. python3 applies the documented
# rules to every ExeCommand of the .wxs with sample values (directories end with a backslash).
src_ln="$(grep -nxF '$Source = (Resolve-Path -LiteralPath $Source).Path' "${INST}" | head -1 | cut -d: -f1)"
dot_ln="$(grep -nxF ". (Join-Path \$Source 'SWG-Agent-Common.ps1')" "${INST}" | head -1 | cut -d: -f1)"
if before "${src_ln}" "${dot_ln}"; then
  ok "installer normalises -Source with Resolve-Path before using it (<dir>\\. -> <dir>)"
else
  fail "installer must resolve \$Source (Resolve-Path -LiteralPath) before its first use (resolve=${src_ln} dot-source=${dot_ln})"
fi
if command -v python3 >/dev/null 2>&1; then
  sim="$(python3 -I - "${WXS}" 2>&1 <<'PY'
import ntpath
import re
import sys
import xml.etree.ElementTree as ET


def argv(cmd):
    """Split a command line (after the program name) the way the MSVC C runtime does, which
    powershell.exe uses (Microsoft Learn, "Parsing C++ command-line arguments"): 2n backslashes
    and a quote give n backslashes and toggle quoting; 2n+1 backslashes and a quote give n
    backslashes and a literal quote; "" inside quotes gives a literal quote."""
    args, i, n = [], 0, len(cmd)
    while True:
        while i < n and cmd[i] in " \t":
            i += 1
        if i >= n:
            return args
        cur, inq = [], False
        while i < n and (inq or cmd[i] not in " \t"):
            c = cmd[i]
            if c == "\\":
                j = i
                while j < n and cmd[j] == "\\":
                    j += 1
                nb = j - i
                if j < n and cmd[j] == '"':
                    cur.append("\\" * (nb // 2))
                    if nb % 2:
                        cur.append('"')
                        i = j + 1
                    else:
                        i = j
                else:
                    cur.append("\\" * nb)
                    i = j
            elif c == '"':
                if inq and i + 1 < n and cmd[i + 1] == '"':
                    cur.append('"')
                    i += 2
                else:
                    inq = not inq
                    i += 1
            else:
                cur.append(c)
                i += 1
        args.append("".join(cur))


def say(good, msg):
    print(("ok: " if good else "FAIL: ") + msg)


def cmd_c(line):
    """What `cmd.exe /d /c LINE` runs (cmd /?): when the text after /c does not start with a quote,
    cmd keeps every quote; outside quotes it takes > file and 2>&1 as redirections and expands
    %VAR% (and ^ escapes) anywhere. Returns (program, its arguments, stdout file, stderr merged), or
    (None, why) when LINE is not that simple form."""
    if not line.startswith("/d /c "):
        return None, "does not start with /d /c"
    rest = line[len("/d /c "):]
    if rest.startswith('"'):
        return None, "the text after /c starts with a quote (cmd would strip the first and last quote)"
    if "%" in rest or "^" in rest:
        return None, "has % or ^ (cmd expands / escapes them)"
    inq, cut = False, None
    for i, c in enumerate(rest):
        if c == '"':
            inq = not inq
        elif not inq and c in "<>|&":
            cut = i
            break
    if cut is None:
        return None, "no redirection"
    m = re.fullmatch(r'> "([^"]+)" 2>&1', rest[cut:])
    if not m:
        return None, "redirection is not exactly > \"file\" 2>&1: %r" % rest[cut:]
    words = argv(rest[:cut])
    return (words[0], words[1:], m.group(1), True), ""


docs = [
    (r'"abc" d e', ["abc", "d", "e"]),
    (r'a\\b d"e f"g h', [r"a\\b", "de fg", "h"]),
    (r'a\\\"b c d', [r'a\"b', "c", "d"]),
    (r'a\\\\"b c" d e', [r"a\\b c", "d", "e"]),
    (r'a"b"" c d', ['ab" c d']),
]
bad = [(c, argv(c), w) for c, w in docs if argv(c) != w]
say(not bad, "argv simulation matches the documented MSVC examples" + (" %r" % bad if bad else ""))
old = argv(r'-Source "C:\Program Files\Amastan\AgentPackage\"')
say(old == ["-Source", 'C:\\Program Files\\Amastan\\AgentPackage"'],
    "rule: -Source \"<folder>\\\" reaches PowerShell as %r" % old[-1])

W = "{http://schemas.microsoft.com/wix/2006/wi}"
root = ET.parse(sys.argv[1]).getroot()
dirs = {d.get("Id") for d in root.iter(W + "Directory")}
inst = "C:\\Program Files\\Amastan\\AgentPackage\\"
psexe = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"
values = {"INSTALLDIR": inst, "ENROLLCODE": "ABCD-2345", "SERVER": "http://10.0.0.5:8010",
          "SWGPS": psexe, "WindowsFolder": "C:\\Windows\\"}
user_values = {"ENROLLCODE", "SERVER"}  # typed by the admin on the msiexec line, never a folder
ps = ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass"]
uninstall_log = "C:\\Windows\\Logs\\Amastan-Agent-Uninstall.log"
rollback_log = "C:\\Windows\\Logs\\Amastan-Agent-Rollback.log"
cmd_logs = {"SwgUninstall": uninstall_log, "SwgRollback": rollback_log, "SwgRollbackPurge": rollback_log}
# Which program each custom action starts (its Property), and what that property holds.
# P3 ENROL-CODE-PS-EVENTLOG: SwgEnroll is a JScript action now (no command line; checked by
# tests/pilot/test_swg_agent_enrol_code.sh).
# P2 M3-ROLLBACK-LEFTOVERS: SwgRollback / SwgRollbackPurge run the same uninstaller through cmd.exe,
# output in their own log (tests/pilot/test_swg_agent_msi_rollback.sh checks when they run).
want_prop = {"SwgInstall": "SWGPS", "SwgUninstall": "SWGCMD", "SwgRollback": "SWGCMD", "SwgRollbackPurge": "SWGCMD"}
want_set = {"SWGPS": "[System64Folder]WindowsPowerShell\\v1.0\\powershell.exe", "SWGCMD": "[System64Folder]cmd.exe"}
sets = {ca.get("Property"): ca.get("Value") for ca in root.iter(W + "CustomAction") if ca.get("ExeCommand") is None}
for prop, val in want_set.items():
    say(sets.get(prop) == val, "%s is set to %s (got %r)" % (prop, val, sets.get(prop)))
want = {
    "SwgInstall": ps + ["-File", inst + "Install-SWG-Agent.ps1", "-Source", inst.rstrip("\\")],
    "SwgUninstall": ps + ["-File", inst + "Uninstall-SWG-Agent.ps1"],
    "SwgRollback": ps + ["-File", inst + "Uninstall-SWG-Agent.ps1"],
    "SwgRollbackPurge": ps + ["-File", inst + "Uninstall-SWG-Agent.ps1", "-PurgeState"],
}
seen = set()
for ca in root.iter(W + "CustomAction"):
    cid = ca.get("Id")
    cmd = ca.get("ExeCommand")
    if cmd is None and ca.get("BinaryKey"):
        continue
    if cmd is None:
        say('"' not in (ca.get("Value") or ""), "%s: sets a property, no command line" % cid)
        continue
    seen.add(cid)
    tail = [p for p in re.findall(r'\[([^\]]+)\]"', cmd) if p not in user_values]
    say(not tail, "%s: no quoted argument ends with a folder property%s"
        % (cid, " (ends with %s)" % tail if tail else ""))
    unknown = [p for p in re.findall(r"\[([^\]]+)\]", cmd) if p not in values and p not in dirs]
    if unknown:
        say(False, "%s: property %s has no sample value in this test" % (cid, unknown))
        continue
    line = re.sub(r"\[([^\]]+)\]", lambda m: values.get(m.group(1), "C:\\Dir\\%s\\" % m.group(1)), cmd)
    got = argv(line)
    stray = [a for a in got if '"' in a]
    say(not stray, "%s: no argument reaches PowerShell with a stray quote%s" % (cid, " %r" % stray if stray else ""))
    if cid not in want:
        say(False, "%s: new CustomAction command line; add its expected arguments to this test" % cid)
        continue
    say(ca.get("Property") == want_prop.get(cid), "%s: starts %s (Property=%r)" % (cid, want_prop.get(cid), ca.get("Property")))
    if cid in cmd_logs:
        # W6F-INSTALL-R3: cmd.exe /d /c runs PowerShell with stdout and stderr in the uninstall log.
        run, why = cmd_c(line)
        if run is None:
            say(False, "%s: not a plain cmd /d /c PowerShell > \"log\" 2>&1 line: %s" % (cid, why))
            continue
        prog, got, logfile, merged = run
        say(prog == psexe, "%s: cmd starts %r (want PowerShell %r)" % (cid, prog, psexe))
        say(logfile == cmd_logs[cid] and merged,
            "%s: the uninstaller's output and errors go to %r (want %r, 2>&1)" % (cid, logfile, cmd_logs[cid]))
    if cid == "SwgInstall" and "-Source" in got and got.index("-Source") + 1 < len(got):
        k = got.index("-Source") + 1
        got = got[:k] + [ntpath.normpath(got[k])] + got[k + 1:]
    say(got == want[cid], "%s: PowerShell gets %r%s" % (cid, got, "" if got == want[cid] else ", want %r" % want[cid]))
for cid in want:
    if cid not in seen:
        say(False, "%s: no CustomAction with this command line in the .wxs" % cid)
PY
)"
  py_rc=$?
  while IFS= read -r line; do
    case "${line}" in
      "ok: "*) ok "${line#ok: }" ;;
      "FAIL: "*) fail "${line#FAIL: }" ;;
      "") ;;
      *) fail "python3: ${line}" ;;
    esac
  done <<<"${sim}"
  if ((py_rc != 0)); then fail "the command-line simulation exited ${py_rc}"; fi
else
  fail "python3 is needed to check the MSI command lines (a check that cannot run must fail)"
fi

# --- 13. Round 3: install on a never-enrolled PC (P1 INSTALL-FRESH-PC, confirmed live 20 Dec) -------
# Install as SYSTEM on a fresh PC exited 1 with "Service SWGAgent is Stopped": RunService returned
# "not enrolled" at once (SCM 1066, code 1) while the readiness check needs the service Running with
# its pipe before anyone can enrol. The service now waits for the enrolment (behaviour proved by
# pilot-connector/internal/app/not_enrolled_service_test.go). Here: the install keeps its strict check
# and says "not enrolled yet" as information only; an enrolment still (re)starts the service.
run_svc="$(awk '/^func \(a \*App\) RunService\(/{on=1} on{print} on&&/^}$/{exit}' "${APPGO}" | grep -vE '^[[:space:]]*//')"
if [[ -n "${run_svc}" ]] && ! grep -qF 'not enrolled' <<<"${run_svc}"; then
  ok "service: RunService no longer stops with \"not enrolled\" (it waits for the enrolment)"
else
  fail "service: RunService still returns \"not enrolled\" on a fresh PC (pilot-connector/internal/app/app.go)"
fi
if grep -qF 'RequireEnroll' <<<"${inst_code}"; then
  fail "installer readiness must not require an enrolment (an install never enrols)"
else
  ok "installer readiness needs the service, pipe and proxy (and the tray when interactive), never an enrolment"
fi
isvc="$(fn_body "${COMMON}" Install-SWGWindowsService | code_of)"
if grep -qF 'throw "Service $name is not Running"' <<<"${isvc}"; then
  ok "Install-SWGWindowsService still throws when the service does not stay Running"
else
  fail "Install-SWGWindowsService lost its throw when the service is not Running"
fi
i_throw="$(grep -nxF "  throw 'Install finished but health checks failed. Fix the errors above before enrolling.'" "${INST}" | head -1 | cut -d: -f1)"
i_state="$(grep -nxF "\$stateFile = Join-Path \$stateDir 'state.json'" "${INST}" | head -1 | cut -d: -f1)"
i_enr="$(grep -nxF '  $enrolled = [bool](Get-Content -Raw -LiteralPath $stateFile | ConvertFrom-Json).device_id' "${INST}" | head -1 | cut -d: -f1)"
i_info="$(grep -nxF 'if (-not $enrolled) {' "${INST}" | head -1 | cut -d: -f1)"
i_blk="$(nth_block "${INST}" 'if (-not $enrolled) {' 1)"
if before "${i_throw}" "${i_state}" && before "${i_state}" "${i_enr}" && before "${i_enr}" "${i_info}" \
  && grep -qE '^  Write-Host "  Not enrolled yet - enrol next' <<<"${i_blk}" \
  && ! grep -qiE 'throw|errors\.Add|Write-Error|Write-Warning|exit' <<<"${i_blk}" \
  && [[ "$(grep -cE '^\$enrolled[[:space:]]*=' <<<"${inst_code}")" == 1 ]]; then
  ok "installer: after the strict check, a PC not enrolled yet (no device_id in state.json) gets 'Not enrolled yet - enrol next' as information"
else
  fail "installer must, after the readiness throw, read device_id from state.json and only Write-Host 'Not enrolled yet - enrol next' when it is empty (throw=${i_throw} state=${i_state} enrolled=${i_enr} info=${i_info})"
fi
e_cli="$(grep -nxF '  & $cli enroll --server $Server' "${ENR}" | head -1 | cut -d: -f1)"
e_prev="${e_cli}"
e_restart_ok=1
for s in "\$svc = Get-Service -Name 'SWGAgent' -ErrorAction SilentlyContinue" 'if (-not $svc) {' \
  '  Install-SWGWindowsService -BinPath $svcExe' "} elseif (\$svc.Status -ne 'Running') {" \
  "  Start-Service -Name 'SWGAgent'" '} else {' "  Restart-Service -Name 'SWGAgent' -Force"; do
  n="$(grep -nxF -- "${s}" "${ENR}" | head -1 | cut -d: -f1)"
  if before "${e_prev}" "${n}"; then e_prev="${n}"; else e_restart_ok=0; fi
done
if ((e_restart_ok)); then
  ok "Enroll: after the enrolment it still starts the service, or restarts it when it runs (a waiting service is restarted)"
else
  fail "Enroll must keep, after & \$cli enroll: install the service if missing, Start-Service if not Running, else Restart-Service -Force"
fi

# --- 14. Round 3: MSI tables (P4 MSI-HIDETARGET, P4 MSI-UNINSTALL-LOG) --------------------------------
# CustomAction.Type as wixl writes it from the .wxs (the 20 Dec build had SwgInstall and SwgEnroll 3122,
# SwgUninstall 3186): type 50 (exe named by a property) + 0x400 deferred + 0x800 no impersonation, + 0x40
# for Return="ignore". wixl does not write HideTarget (0x2000): the build script sets it with msibuild and
# fails the build unless the table holds it. HideTarget keeps the formatted command line, -Code
# "[ENROLLCODE]" included, out of /l*v logs; MsiHiddenProperties only covers the property dumps.
if command -v python3 >/dev/null 2>&1; then
  tab="$(python3 -I - "${WXS}" "${MSIB}" 2>&1 <<'PY'
import re
import sys
import xml.etree.ElementTree as ET


def say(good, msg):
    print(("ok: " if good else "FAIL: ") + msg)


W = "{http://schemas.microsoft.com/wix/2006/wi}"
root = ET.parse(sys.argv[1]).getroot()
build = open(sys.argv[2], encoding="utf-8").read()
HIDE, IGNORE = 0x2000, 0x40


def wixl_type(ca):
    t = 50
    if ca.get("Execute") == "deferred":
        t |= 0x400
    if ca.get("Impersonate") == "no":
        t |= 0x800
    if ca.get("Return") == "ignore":
        t |= IGNORE
    return t


cas = {ca.get("Id"): ca for ca in root.iter(W + "CustomAction") if ca.get("ExeCommand") is not None}
updates = {a: int(t) for t, a in re.findall(r"UPDATE CustomAction SET Type=(\d+) WHERE Action='(\w+)'", build)}
# P3 ENROL-CODE-PS-EVENTLOG: SwgEnroll (JScript) and SwgEnrollData (type 51) are not EXE actions; their
# types are checked by tests/pilot/test_swg_agent_enrol_code.sh.
enrol = {"SwgEnroll", "SwgEnrollData"}
# P2 B2-FAILED-MSI-REPLACES-AGENT-BINARIES: SwgPrecheck / SwgPrecheckData have the same types (JScript and
# type 51), checked by tests/pilot/test_swg_agent_msi_rollback.sh section 7.
enrol |= {"SwgPrecheck", "SwgPrecheckData"}
# P2 M3-ROLLBACK-LEFTOVERS: wixl drops Execute="rollback"; the build sets SwgRollback / SwgRollbackPurge
# to 3378 (rollback 0x100 + in-script 0x400 + 0x800 + 50), checked by tests/pilot/test_swg_agent_msi_rollback.sh.
rollback = {"SwgRollback", "SwgRollbackPurge"}
for cid, t in updates.items():
    if cid in enrol or cid in rollback:
        continue
    ca = cas.get(cid)
    say(ca is not None and t & ~HIDE == wixl_type(ca),
        "build script: %s Type=%d only adds HideTarget to what wixl writes (%s)" % (cid, t, wixl_type(ca) if ca is not None else "no such action"))
final = {cid: updates.get(cid, wixl_type(ca)) for cid, ca in cas.items()}


def verified(cid, t):
    return ("grep -qE '^%s[[:space:]]+%d[[:space:]]' CustomAction.idt" % (cid, t)) in build


e = updates.get("SwgEnroll")
say(e is not None and bool(e & HIDE) and "SwgEnroll" not in cas and e == 11269,
    "SwgEnroll: CustomAction.Type %s = JScript 5 + 0x400 + 0x800 + HideTarget 0x2000 (want 11269): its data never reaches /l*v" % e)
say(e is not None and verified("SwgEnroll", e), "build fails unless CustomAction.idt has SwgEnroll %s" % e)
u = final.get("SwgUninstall")
say(u is not None and not u & IGNORE and cas["SwgUninstall"].get("Return") == "check",
    "SwgUninstall: Type %s, Return=%r: a failed uninstall fails the MSI (before RemoveFiles)" % (u, cas["SwgUninstall"].get("Return") if "SwgUninstall" in cas else None))
say(u is not None and not u & HIDE, "SwgUninstall: no HideTarget, so its line in /l*v names the uninstall log")
say(u is not None and verified("SwgUninstall", u), "build fails unless CustomAction.idt has SwgUninstall %s" % u)
say(not final.get("SwgInstall", 0) & IGNORE, "SwgInstall: its result is still checked")
hidden = {p.get("Id"): p.get("Value") for p in root.iter(W + "Property")}.get("MsiHiddenProperties")
say(hidden == "ENROLLCODE;SwgEnroll;SwgPrecheck", "MsiHiddenProperties is ENROLLCODE;SwgEnroll;SwgPrecheck (got %r)" % hidden)
seq = {c.get("Action"): int(c.get("Sequence")) for c in root.iter(W + "Custom") if c.get("Sequence")}
fixed = {a: int(s) for s, a in re.findall(r"UPDATE InstallExecuteSequence SET Sequence=(\d+) WHERE Action='(\w+)'", build)}
say(seq.get("SetCmdPath") == fixed.get("SetCmdPath") == 1002 and fixed.get("SetPsPath") == 1001
    and fixed.get("SetCmdPath", 0) < fixed.get("SwgUninstall", 0)
    and "grep -q '^SetCmdPath.*1002' InstallExecuteSequence.idt" in build,
    "SetCmdPath runs at 1002, after SetPsPath (1001) and before SwgUninstall (%s), and the build checks it" % fixed.get("SwgUninstall"))
PY
)"
  py_rc=$?
  while IFS= read -r line; do
    case "${line}" in
      "ok: "*) ok "${line#ok: }" ;;
      "FAIL: "*) fail "${line#FAIL: }" ;;
      "") ;;
      *) fail "python3: ${line}" ;;
    esac
  done <<<"${tab}"
  if ((py_rc != 0)); then fail "the MSI table check exited ${py_rc}"; fi
else
  fail "python3 is needed to check the MSI tables (a check that cannot run must fail)"
fi

# --- 15. Round 3: Enroll refuses the management address by the appliance's answer (P3 GUARD-LITERAL) --
# Enroll-SWG-Agent.ps1:31 refused the management address only as the lab literal 192.168.122.78: on
# lab1 (management .88) -Server http://<mgmt>:8010 passed the script. Now: no address is written in the
# script; :8080 stays refused; before the proxy is written and before the code is sent, the server must
# answer GET /health as the appliance's data-plane enrolment listener (no proxy, no redirect, 5 s).
if grep -qE '192\.168\.122\.' "${ENR}" || grep -qE '(^|[^0-9.])[0-9]{1,3}(\.[0-9]{1,3}){3}([^0-9.]|$)' <<<"${enr_code}"; then
  fail "Enroll-SWG-Agent.ps1 still names an address (lab 192.168.122.x or an IPv4 literal)"
else
  ok "Enroll-SWG-Agent.ps1 names no address (no lab literal, no IPv4 literal in code)"
fi
g8080="$(grep -nxF "if (\$Server -match ':8080') {" "${ENR}" | head -1 | cut -d: -f1)"
g_call="$(grep -nxF '$listenerProblem = Get-SWGEnrolListenerProblem -Url $Server' "${ENR}" | head -1 | cut -d: -f1)"
g_if="$(grep -nxF 'if ($listenerProblem) {' "${ENR}" | head -1 | cut -d: -f1)"
g_proxy="$(grep -nxF 'Set-SWGProxyForUserAndMachine | Out-Null' "${ENR}" | head -1 | cut -d: -f1)"
if [[ -n "${g8080}" ]] && sed -n "$((g8080 + 1))p" "${ENR}" | grep -qE '^  throw ".*:8080' \
  && [[ -n "${g_if}" ]] && sed -n "$((g_if + 1))p" "${ENR}" | grep -qF "  throw \"Server \$Server is not the appliance's data-plane enrolment listener: \$listenerProblem. Nothing was sent." \
  && before "${g8080}" "${g_call}" && before "${g_call}" "${g_if}" && before "${g_if}" "${g_proxy}" && before "${g_proxy}" "${e_cli}"; then
  ok "Enroll: :8080 refused, then the enrolment listener asked, both before the proxy is written and before the code is sent"
else
  fail "Enroll needs: if (\$Server -match ':8080') { throw }, \$listenerProblem = Get-SWGEnrolListenerProblem -Url \$Server, if (\$listenerProblem) { throw }, then the proxy, then & \$cli enroll (8080=${g8080} call=${g_call} if=${g_if} proxy=${g_proxy} enroll=${e_cli})"
fi
probe="$(fn_body "${ENR}" Get-SWGEnrolListenerProblem | code_of)"
probe_bad=""
for s in '  param([Parameter(Mandatory = $true)][string]$Url, [int]$TimeoutMs = 5000)' \
  "  if (\$base.AbsolutePath -ne '/' -or \$base.Query -or \$base.Fragment) {" \
  "  \$req = [System.Net.HttpWebRequest]::Create((New-Object System.Uri(\$base, '/health')))" \
  '  $req.Proxy = $null' '  $req.AllowAutoRedirect = $false' '  $req.Timeout = $TimeoutMs' \
  '  $req.ReadWriteTimeout = $TimeoutMs' '  if ($code -ne 200) {' \
  "  if (\"\$(\$health.status)\" -ne 'ok') {" '  return $null'; do
  grep -qxF -- "${s}" <<<"${probe}" || probe_bad="${probe_bad} [${s#"${s%%[![:space:]]*}"}]"
done
if [[ -n "${probe}" && -z "${probe_bad}" ]] && ! grep -qF '$Code' <<<"${probe}" \
  && [[ "$(grep -vE '^[[:space:]]*$' <<<"${probe}" | tail -2 | head -1)" == '  return $null' ]]; then
  ok "Get-SWGEnrolListenerProblem: GET <server>/health directly (no proxy, no redirect, 5 s), 200 + status ok or a reason; never sends the code"
else
  fail "Get-SWGEnrolListenerProblem must ask GET /health with no proxy, no redirect, a 5 s timeout, want 200 and status ok, return \$null only then, and never use \$Code; missing:${probe_bad:- (function absent or uses \$Code)}"
fi

# --- 16. Round 4: no built-in gateway; the proxy is the package's data gateway or none (P2) ---------
# SWG-Agent-Common.ps1 defaulted the gateway to the lab data address with the lab subnet in the bypass
# list; Install-SWG-Agent.ps1 applied it before enrolment and readiness required it, so a customer PC
# pointed at a lab address until it enrolled. Now: a lab override (SWG_LAB_GATEWAY) or the gateway
# the package names (appliance.json, written by the appliance download from SWG_DATA_IP, sidecar
# test_agent_package_appliance_file.py), else no proxy at install (the agent applies
# proxy_mode=direct from desired state after enrolment, frozen baseline).
common_code="$(code_of <"${COMMON}")"
if grep -qE '192\.168\.122\.|amastan\.local' <<<"${common_code}"; then
  fail "SWG-Agent-Common.ps1 still names a lab address or a lab domain (*.amastan.local)"
else
  ok "SWG-Agent-Common.ps1 names no lab address and no lab domain (*.amastan.local)"
fi
for s in "\$script:SWGDefaultGateway = \$(if (\$env:SWG_LAB_GATEWAY) { \$env:SWG_LAB_GATEWAY } else { '' })" \
  "\$script:SWGProxyOverride = '<local>;localhost;127.*'" \
  "\$script:SWGApplianceFile = 'appliance.json'"; do
  if grep -qxF -- "${s}" "${COMMON}"; then ok "Common: ${s}"; else fail "Common must set: ${s}"; fi
done
ai="$(fn_body "${COMMON}" Get-SWGApplianceInfo | code_of)"
ai_bad=""
for s in '    param([string]$Dir = $script:SWGInstallDir)' \
  '    $path = Join-Path $Dir $script:SWGApplianceFile' \
  '    if (-not (Test-Path -LiteralPath $path)) {' \
  '    if (-not [System.Net.IPAddress]::TryParse([string]$j.data_address, [ref]$ip) -or' \
  '        -not [int]::TryParse([string]$j.data_gateway_port, [ref]$port) -or $port -lt 1 -or $port -gt 65535 -or' \
  "        -not [Uri]::TryCreate([string]\$j.enroll_server_url, [UriKind]::Absolute, [ref]\$url) -or \$url.Scheme -ne 'http' -or" \
  "        \$url.Host.Trim('[', ']') -ne \$ip.ToString() -or -not (Test-SWGUsableDataAddress -Address \$ip)) {"; do
  grep -qxF -- "${s}" <<<"${ai}" || ai_bad="${ai_bad} [${s#"${s%%[![:space:]]*}"}]"
done
if [[ -n "${ai}" && -z "${ai_bad}" ]] && [[ "$(grep -cxF '        throw $bad' <<<"${ai}")" -ge 2 ]]; then
  ok "Get-SWGApplianceInfo: \$null without appliance.json; an IP data address, a port and an http enrolment URL on that address, else it throws (never a guessed gateway)"
else
  fail "Get-SWGApplianceInfo must read appliance.json from the install dir, return \$null without it, and throw \$bad unless data_address is an IP the appliance would use (Test-SWGUsableDataAddress), data_gateway_port is 1-65535 and enroll_server_url is http on that address; missing:${ai_bad:- (function absent or no throw)}"
fi
gw="$(fn_body "${COMMON}" Get-SWGGateway | code_of)"
gw_lab="$(first_re '^    if \(\$script:SWGDefaultGateway\) \{$' <<<"${gw}")"
gw_info="$(first_re '^    \$info = Get-SWGApplianceInfo -Dir \$Dir$' <<<"${gw}")"
gw_none="$(first_re '^    if \(-not \$info\) \{$' <<<"${gw}")"
if before "${gw_lab}" "${gw_info}" && before "${gw_info}" "${gw_none}" \
  && [[ "$( [[ -n "${gw_none}" ]] && sed -n "$((gw_none + 1))p" <<<"${gw}")" == '        return $null' ]] \
  && ! grep -qE '[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+' <<<"${gw}"; then
  ok "Get-SWGGateway: the lab override, else the package's appliance.json, else \$null (no address in code)"
else
  fail "Get-SWGGateway must be: if (\$script:SWGDefaultGateway) { lab override }, \$info = Get-SWGApplianceInfo -Dir \$Dir, if (-not \$info) { return \$null } (lab=${gw_lab} info=${gw_info} none=${gw_none})"
fi
sp="$(fn_body "${COMMON}" Set-SWGProxyForUserAndMachine | code_of)"
sp_none="$(first_re '^    if \(-not \$gateway\) \{$' <<<"${sp}")"
sp_first="$(first_re 'Set-SWGProxyOnKey|netsh|Remove-ItemProperty' <<<"${sp}")"
sp_keys="$(grep -c 'Set-SWGProxyOnKey ' <<<"${sp}")"
sp_over="$(grep -c 'Set-SWGProxyOnKey .* -Override \$override$' <<<"${sp}")"
if before "${sp_none}" "${sp_first}" \
  && [[ "$(sed -n "$((sp_none + 1))p" <<<"${sp}")" == '        return $null' ]] \
  && grep -qxF '    $override = "$($script:SWGProxyOverride);$($gateway.BypassHost)"' <<<"${sp}" \
  && ((sp_keys >= 6 && sp_keys == sp_over)) && grep -qxF '    netsh winhttp set proxy $proxy $override | Out-Null' <<<"${sp}"; then
  ok "Set-SWGProxyForUserAndMachine: no gateway -> writes nothing and returns \$null; else every key and WinHTTP bypass <local>;localhost;127.* plus the data address"
else
  fail "Set-SWGProxyForUserAndMachine must return \$null before any write when there is no gateway, and pass -Override \$override (<local>;localhost;127.* + the data address) to every key and netsh (none=${sp_none} first-write=${sp_first} keys=${sp_keys} with-override=${sp_over})"
fi
rd_gw="$(grep -nxF '    $gateway = Get-SWGGateway' <<<"${rd}" | head -1 | cut -d: -f1)"
rd_px="$(grep -nxF '    if ($gateway -and -not (Test-SWGProxyWritten)) {' <<<"${rd}" | head -1 | cut -d: -f1)"
if before "${rd_gw}" "${rd_px}" && grep -qE '^[[:space:]]+ProxyApplied[[:space:]]+= \[bool\]\$gateway$' <<<"${rd}" \
  && ! grep -qF 'SWGDefaultGateway' <<<"${rd}"; then
  ok "readiness needs the proxy only when one was set at install (a package or lab gateway), and says so (ProxyApplied)"
else
  fail "Test-SWGAgentReady must: \$gateway = Get-SWGGateway; if (\$gateway -and -not (Test-SWGProxyWritten)) { error }; ProxyApplied = [bool]\$gateway (gw=${rd_gw} check=${rd_px})"
fi
pw="$(fn_body "${COMMON}" Test-SWGProxyWritten | code_of)"
if grep -qxF '    $gateway = Get-SWGGateway' <<<"${pw}" && grep -qxF '    $want = $gateway.Proxy' <<<"${pw}" \
  && ! grep -qF 'SWGDefaultGateway' <<<"${pw}"; then
  ok "Test-SWGProxyWritten compares with the gateway the install set, never a built-in one"
else
  fail "Test-SWGProxyWritten must take \$want from Get-SWGGateway"
fi
no_px="$(awk '$0 == "        if (-not $Result.ProxyApplied) {" {on=1} on{print} on && /^        }$/{exit}' <<<"${wr}")"
if grep -qF "\$(if (\$Result.ProxyApplied) { ', proxy,' })" <<<"${opt_msg}" \
  && grep -qE "Write-Host \"SWG Agent ready: service, tray, and pipe are up\.\\\$proxyNote\"" <<<"${wr}" \
  && [[ -n "${no_px}" ]] && ! grep -qF 'proxy, and pipe' <<<"${no_px}"; then
  ok "Write-SWGAgentReady names the proxy only when one was set at install"
else
  fail "Write-SWGAgentReady must say 'proxy' only when \$Result.ProxyApplied (tray-optional line and a no-proxy branch)"
fi

# --- 17. Round 4: the installer copies the package's appliance file, keeps no stale one ---------------
inst_files="$(awk '/^\$files = @\($/{on=1} on{print} on&&/^\)$/{exit}' "${INST}")"
st_blk="$(nth_block "${INST}" "foreach (\$f in @('appliance.json', 'Apply-SWG-Lab-Proxy.ps1')) {" 1)"
st_at="$(grep -nxF "foreach (\$f in @('appliance.json', 'Apply-SWG-Lab-Proxy.ps1')) {" "${INST}" | head -1 | cut -d: -f1)"
copy_at="$(grep -nxF '  Copy-Item $src (Join-Path $dir $f) -Force' "${INST}" | head -1 | cut -d: -f1)"
px_at="$(grep -nxF '$proxy = Set-SWGProxyForUserAndMachine' "${INST}" | head -1 | cut -d: -f1)"
task_at="$(grep -nxF 'if (Test-Path $proxyScript) {' "${INST}" | head -1 | cut -d: -f1)"
if grep -qxF "  'appliance.json'," <<<"${inst_files}" && before "${copy_at}" "${st_at}" && before "${st_at}" "${px_at}" \
  && before "${px_at}" "${task_at}" \
  && grep -qxF '  $stale = Join-Path $dir $f' <<<"${st_blk}" \
  && grep -qxF '  if (-not (Test-Path -LiteralPath (Join-Path $Source $f)) -and (Test-Path -LiteralPath $stale)) {' <<<"${st_blk}" \
  && grep -qxF '    Remove-Item -LiteralPath $stale -Force' <<<"${st_blk}"; then
  ok "installer: copies appliance.json; a stale appliance.json or lab proxy script from an earlier install is removed before the proxy and the logon task"
else
  fail "installer must copy 'appliance.json' and, after the copy and before the proxy/task steps, remove appliance.json and Apply-SWG-Lab-Proxy.ps1 left in \$dir when this package has none (copy=${copy_at} stale=${st_at} proxy=${px_at} task=${task_at})"
fi
sum_px="$(nth_block "${INST}" 'if ($proxy) {' 1)"
sum_px_at="$(grep -nxF 'if ($proxy) {' "${INST}" | head -1 | cut -d: -f1)"
if [[ -n "${sum_px_at}" ]] && grep -qF '  Write-Host "  Proxy written: $proxy (Settings -> Network -> Proxy)"' <<<"${sum_px}" \
  && sed -n "${sum_px_at},\$p" "${INST}" | grep -qE '^  Write-Host "  No proxy set at install: '; then
  ok "installer summary: 'Proxy written' only when it set one, else says the agent sets it after enrolment"
else
  fail "installer summary must print 'Proxy written: \$proxy' only if (\$proxy), else 'No proxy set at install: ...'"
fi
nx_info="$(grep -nxF '$applianceInfo = Get-SWGApplianceInfo -Dir $dir' "${INST}" | head -1 | cut -d: -f1)"
nx_hint="$(grep -nxF 'Write-Host "  Enroll-SWG-Agent.bat YOUR_ENROLLMENT_CODE $enrolUrl"' "${INST}" | head -1 | cut -d: -f1)"
if before "${nx_info}" "${nx_hint}" \
  && grep -qxF "\$enrolUrl = if (\$applianceInfo) { \$applianceInfo.EnrollServerUrl } else { 'THE_ENROLMENT_ADDRESS_SHOWN_IN_THE_ADMIN_UI' }" "${INST}" \
  && ! grep -qE '192\.168\.122\.' "${INST}"; then
  ok "installer 'Next' hint: the package's enrolment URL, else a placeholder in words; no lab address"
else
  fail "installer 'Next' hint must print the package's enrolment URL (Get-SWGApplianceInfo) or THE_ENROLMENT_ADDRESS_SHOWN_IN_THE_ADMIN_UI, never a lab address (info=${nx_info} hint=${nx_hint})"
fi

# --- 18. Round 4: the setup wizard takes the enrolment address from the package ---------------------
SETUP="${P}/Setup-SWG-Agent.ps1"
su_info="$(grep -nxF '  $info = Get-SWGApplianceInfo -Dir $here' "${SETUP}" | head -1 | cut -d: -f1)"
su_box="$(grep -nxF '$serverBox.Text = $packageServer' "${SETUP}" | head -1 | cut -d: -f1)"
if before "${su_info}" "${su_box}" && ! grep -qE '192\.168\.122\.' "${SETUP}" \
  && grep -qxF '  $packageServer = $info.EnrollServerUrl' "${SETUP}"; then
  ok "setup wizard: the Server box is the package's enrolment URL (empty without one); no lab address"
else
  fail "Setup-SWG-Agent.ps1 must fill the Server box from Get-SWGApplianceInfo -Dir \$here and name no lab address (info=${su_info} box=${su_box})"
fi

# --- 19. Round 4: lab-only scripts and lab addresses never ship to customers ------------------------
# The shipped file list is what package-swg-agent-windows.sh copies into the package outside its
# SWG_AGENT_LAB=1 block, plus what build-swg-agent-msi.sh adds; the setup wizard runs from that same
# folder. The three binaries are built from pilot-connector (its non-test Go sources are scanned).
PKGSH="${P}/package-swg-agent-windows.sh"
if command -v python3 >/dev/null 2>&1; then
  shiplist="$(python3 -I - "${PKGSH}" "${MSIB}" 2>&1 <<'PY'
import re
import shlex
import sys

LAB_IF = 'if [[ "${SWG_AGENT_LAB:-}" == "1" ]]; then'


def cp_sources(path):
    """(source, in_lab_block) for every cp into ${PKG} in a bash script."""
    out, lab, buf = [], False, ""
    for raw in open(path, encoding="utf-8").read().splitlines():
        if raw == LAB_IF:
            lab = True
            continue
        if lab and raw == "fi":
            lab = False
            continue
        line = buf + raw.strip()
        if line.endswith("\\"):
            buf = line[:-1] + " "
            continue
        buf = ""
        if not line.startswith("cp "):
            continue
        words = shlex.split(line)
        if "${PKG}" not in words[-1]:
            continue
        for w in words[1:-1]:
            if not w.startswith("-"):
                out.append((w, lab))
    return out


for script in sys.argv[1:3]:
    for src, lab in cp_sources(script):
        m = re.fullmatch(r"\$\{ROOT\}/(.+)", src)
        print(("lab " if lab else "ship ") + (m.group(1) if m else "?" + src))
PY
)"
  py_rc=$?
else
  shiplist="" py_rc=127
fi
ship="$(sed -n 's/^ship //p' <<<"${shiplist}")"
lab="$(sed -n 's/^lab //p' <<<"${shiplist}")"
need_ok=1
for n in scripts/pilot/Install-SWG-Agent.ps1 scripts/pilot/SWG-Agent-Common.ps1 scripts/pilot/Enroll-SWG-Agent.ps1 \
  scripts/pilot/Enroll-SWG-Agent.bat scripts/pilot/Setup-SWG-Agent.ps1 scripts/pilot/SWG-Agent-Windows-README.txt \
  scripts/pilot/Uninstall-SWG-Agent.ps1 scripts/pilot/Collect-SWG-Support.ps1 bin/SWG-Agent-Service.exe; do
  grep -qxF "${n}" <<<"${ship}" || need_ok=0
done
if ((py_rc != 0 || need_ok == 0)) || grep -q '^?' <<<"${ship}"; then
  fail "cannot read the shipped file list from package-swg-agent-windows.sh / build-swg-agent-msi.sh (rc=${py_rc}): ${shiplist//$'\n'/ | }"
else
  ok "shipped file list read: $(wc -l <<<"${ship}") files from the package and MSI scripts"
fi
lab_shipped=""
for n in Apply-SWG-Lab-Proxy.ps1 Fix-SWG-Lab-Now.bat Fix-Firefox-Online-Install.ps1 Update-SWG-Agent-InPlace.ps1; do
  grep -qxF "scripts/pilot/${n}" <<<"${ship}" && lab_shipped="${lab_shipped} ${n}"
done
if [[ -z "${lab_shipped}" ]] && grep -qxF scripts/pilot/Apply-SWG-Lab-Proxy.ps1 <<<"${lab}" \
  && grep -qxF scripts/pilot/Fix-SWG-Lab-Now.bat <<<"${lab}"; then
  ok "lab-only scripts (Apply-SWG-Lab-Proxy.ps1, Fix-SWG-Lab-Now.bat) are copied only with SWG_AGENT_LAB=1"
else
  fail "lab-only scripts must be copied into the package only inside if [[ \"\${SWG_AGENT_LAB:-}\" == \"1\" ]]; then ... fi (shipped:${lab_shipped:- none}; lab block: ${lab//$'\n'/ })"
fi
if grep -qF 'Apply-SWG-Lab-Proxy.ps1|Fix-SWG-Lab-Now.bat) [[ "${SWG_AGENT_LAB:-}" == "1" ]] || continue ;;' "${MSIB}"; then
  ok "the MSI build leaves lab-only scripts out unless SWG_AGENT_LAB=1, even if a lab package folder holds them"
else
  fail "build-swg-agent-msi.sh must skip Apply-SWG-Lab-Proxy.ps1 and Fix-SWG-Lab-Now.bat unless SWG_AGENT_LAB=1"
fi
lit=""
while IFS= read -r n; do
  [[ -n "${n}" ]] || continue
  case "${n}" in
    bin/*) continue ;;  # built from pilot-connector: scanned below
    certs/*) [[ -f "${REPO_ROOT}/${n}" ]] || continue ;;  # PEM; the download ships the appliance's CA
  esac
  if [[ ! -f "${REPO_ROOT}/${n}" ]]; then
    lit="${lit} [missing ${n}]"
  elif hits="$(grep -nE '192\.168\.122\.|amastan\.local' "${REPO_ROOT}/${n}")"; then
    lit="${lit} [${n}: $(head -2 <<<"${hits}" | tr '\n' ' ')]"
  fi
done <<<"${ship}"
go_lit="$(grep -rlE '192\.168\.122\.|amastan\.local' "${REPO_ROOT}/pilot-connector" --include='*.go' | grep -v '_test\.go$' || true)"
[[ -z "${go_lit}" ]] || lit="${lit} [Go: ${go_lit//$'\n'/ }]"
if grep -qE '192\.168\.122\.' "${REPO_ROOT}/sidecar/app/pilot/agent_package.py"; then lit="${lit} [agent_package.py]"; fi
if [[ -n "${ship}" && -z "${lit}" ]]; then
  ok "no 192.168.122.* or a lab domain (*.amastan.local) in any shipped file, the agent's Go sources or the appliance file writer"
else
  fail "lab address in a file that ships to customers:${lit:- (no shipped list)}"
fi

# --- 20. Round 5: the state folder is locked; the tray's own files live in its 'user' subfolder (F-227)
# The service trusts state.json, and the waiting service takes an enrolment from it without a restart.
# The installer set no ACL on C:\ProgramData\AI-SWG\pilot, and the tray wrote open-ui and tray.log
# there as the interactive user. Now Install-SWG-Agent.ps1 (also run by the MSI, SwgInstall) locks the
# folder and its parent before anything writes state.json: SYSTEM and Administrators full, Users read;
# the 'user' subfolder is the one place a user writes. The waiting service takes only device_id plus
# the DPAPI blob (Go: internal/app/not_enrolled_service_test.go); the tray paths: internal/tray/paths_test.go.
for s in "\$script:SWGStateDirSddl = 'D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FRFX;;;BU)(A;OICI;FRFX;;;OW)'" \
  "\$script:SWGStateFileSddl = 'D:PAI(A;;FA;;;SY)(A;;FA;;;BA)(A;;FRFX;;;BU)(A;;FRFX;;;OW)'" \
  "\$script:SWGUserDirName = 'user'" \
  "\$script:SWGUserDirSddl = 'D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;SDFRFWFX;;;BU)'" \
  'function Get-SWGUserDir { Join-Path $script:SWGStateDir $script:SWGUserDirName }'; do
  if grep -qxF -- "${s}" "${COMMON}"; then ok "Common: ${s}"; else fail "Common must set: ${s}"; fi
done
# What the SDDL strings grant, decoded (python3): a check that cannot run fails.
if command -v python3 >/dev/null 2>&1; then
  sd="$(python3 -I - "${COMMON}" 2>&1 <<'PY'
import re
import sys

text = open(sys.argv[1], encoding="ascii").read()
RIGHTS = {"FA": 0x1F01FF, "FR": 0x120089, "FW": 0x120116, "FX": 0x1200A0, "SD": 0x10000, "RC": 0x20000,
          "WD": 0x40000, "WO": 0x80000, "GA": 0x10000000, "GW": 0x40000000, "GR": 0x80000000, "GX": 0x20000000}
# Write, delete or ACL rights: WriteData, AppendData, WriteEA, DeleteChild, WriteAttributes, DELETE,
# WRITE_DAC, WRITE_OWNER, GENERIC_ALL, GENERIC_WRITE.
WRITE = 0x2 | 0x4 | 0x10 | 0x40 | 0x100 | 0x10000 | 0x40000 | 0x80000 | 0x10000000 | 0x40000000
ACL_CHANGE = 0x40000 | 0x80000 | 0x10000000
ADMINS = {"SY", "BA"}


def say(good, msg):
    print(("ok: " if good else "FAIL: ") + msg)


def mask(r):
    if r.startswith("0x"):
        return int(r, 16)
    parts = [r[i:i + 2] for i in range(0, len(r), 2)]
    if any(p not in RIGHTS for p in parts):
        raise ValueError("unknown right " + r)
    m = 0
    for p in parts:
        m |= RIGHTS[p]
    return m


def parse(var):
    m = re.search(r"^\$script:" + var + r" = '([^']*)'$", text, re.M)
    if not m:
        return None, None
    d = re.fullmatch(r"D:([A-Z]*)((?:\([^)]*\))+)", m.group(1))
    if not d:
        return None, None
    aces = []
    for ace in re.findall(r"\(([^)]*)\)", d.group(2)):
        typ, flags, rights, _obj, _inh, sid = ace.split(";")
        aces.append((typ, flags, mask(rights), sid))
    return d.group(1), aces


for var, users_write, inherit in (("SWGStateDirSddl", False, "OICI"), ("SWGStateFileSddl", False, ""),
                                  ("SWGUserDirSddl", True, "OICI")):
    try:
        ctl, aces = parse(var)
    except ValueError as exc:
        say(False, "%s: %s" % (var, exc))
        continue
    if aces is None:
        say(False, "%s: not a D: SDDL string" % var)
        continue
    say("P" in ctl, "%s: protected (P): nothing inherited from ProgramData" % var)
    say(all(t == "A" for t, _, _, _ in aces), "%s: allow ACEs only" % var)
    say(all(f == inherit for _, f, _, _ in aces), "%s: every ACE flags %r" % (var, inherit))
    full = {s for _, _, m, s in aces if m & 0x1F01FF == 0x1F01FF}
    say(full == ADMINS, "%s: full control for SYSTEM and Administrators only (got %s)" % (var, sorted(full)))
    others = [(s, m) for _, _, m, s in aces if s not in ADMINS]
    bu = [m for s, m in others if s == "BU"]
    say(len(bu) == 1 and bu[0] & 0x120089 == 0x120089, "%s: Users (BU) read" % var)
    if users_write:
        say(all(s == "BU" for s, _ in others) and bu and bu[0] & 0x2 and not bu[0] & ACL_CHANGE,
            "%s: Users may write files (the tray's own), never change an ACL or owner" % var)
    else:
        bad = [s for s, m in others if m & WRITE]
        say(not bad, "%s: nobody but SYSTEM and Administrators may write, delete or change the ACL (writers: %s)" % (var, bad or "none"))
PY
)"
  sd_rc=$?
  while IFS= read -r line; do
    case "${line}" in
      "ok: "*) ok "${line#ok: }" ;;
      "FAIL: "*) fail "${line#FAIL: }" ;;
      "") ;;
      *) fail "python3: ${line}" ;;
    esac
  done <<<"${sd}"
  ((sd_rc == 0)) || fail "the SDDL check exited ${sd_rc}"
else
  fail "python3 is needed to decode the state folder SDDL (a check that cannot run must fail)"
fi
psd="$(fn_body "${COMMON}" Set-SWGPathSddl | code_of)"
psd_bad=""
for s in '    if ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {' \
  '    $acl.SetSecurityDescriptorSddlForm($Sddl, [System.Security.AccessControl.AccessControlSections]::Access)' \
  '    $acl.SetAccessRuleProtection($true, $false)' '    $item.SetAccessControl($acl)'; do
  grep -qxF -- "${s}" <<<"${psd}" || psd_bad="${psd_bad} [${s#"${s%%[![:space:]]*}"}]"
done
rp="$(first_re 'ReparsePoint' <<<"${psd}")"
sa="$(first_re 'SetAccessControl' <<<"${psd}")"
if [[ -n "${psd}" && -z "${psd_bad}" ]] && before "${rp}" "${sa}" && sed -n "$((rp + 1))p" <<<"${psd}" | grep -qE '^        throw '; then
  ok "Set-SWGPathSddl: refuses a link (reparse point), then sets only the DACL, protected"
else
  fail "Set-SWGPathSddl must throw on a reparse point before it sets the DACL (Access only, protected); missing:${psd_bad:- (order or throw)}"
fi
plp="$(fn_body "${COMMON}" Get-SWGPathLockProblem | code_of)"
if grep -qxF '    if (-not $acl.AreAccessRulesProtected) {' <<<"${plp}" \
  && grep -qF "\$sid -notin @('S-1-5-18', 'S-1-5-32-544')" <<<"${plp}" \
  && grep -qF '$writeMask = 0x2 -bor 0x4 -bor 0x10 -bor 0x40 -bor 0x100 -bor 0x10000 -bor 0x40000 -bor 0x80000 -bor 0x10000000 -bor 0x40000000' <<<"${plp}"; then
  ok "Get-SWGPathLockProblem reads the ACL back: inheritance off, no writer but SYSTEM and Administrators"
else
  fail "Get-SWGPathLockProblem must read the ACL back and report inheritance or any writer other than SYSTEM/Administrators"
fi
pst="$(fn_body "${COMMON}" Protect-SWGStateDir | code_of)"
pst_bad=""
for s in '    $parent = Split-Path -Parent $script:SWGStateDir' '    foreach ($d in @($parent, $script:SWGStateDir)) {' \
  '        Set-SWGPathSddl -Path $d -Sddl $script:SWGStateDirSddl' '    $userDir = Get-SWGUserDir' \
  '    Set-SWGPathSddl -Path $userDir -Sddl $script:SWGUserDirSddl' \
  "    \$stateFile = Join-Path \$script:SWGStateDir 'state.json'" \
  '        Set-SWGPathSddl -Path $stateFile -Sddl $script:SWGStateFileSddl' \
  '        $problem = Get-SWGPathLockProblem -Path $p' '            throw "The agent state is not locked: $problem."'; do
  grep -qxF -- "${s}" <<<"${pst}" || pst_bad="${pst_bad} [${s#"${s%%[![:space:]]*}"}]"
done
if [[ -n "${pst}" && -z "${pst_bad}" ]]; then
  ok "Protect-SWGStateDir: parent and state folder Users-read, 'user' subfolder Users-write, state.json when present; throws unless the lock reads back"
else
  fail "Protect-SWGStateDir is missing:${pst_bad:- (function absent)}"
fi
p_new="$(grep -nxF 'New-Item -ItemType Directory -Force -Path $dir, $stateDir | Out-Null' "${INST}" | head -1 | cut -d: -f1)"
p_lock="$(grep -nxF 'Protect-SWGStateDir' "${INST}" | head -1 | cut -d: -f1)"
p_ca="$(grep -nxF '& $cli install-ca --ca $ca --system' "${INST}" | head -1 | cut -d: -f1)"
p_svc="$(grep -nxF 'Install-SWGWindowsService -BinPath $svcExe' "${INST}" | head -1 | cut -d: -f1)"
if before "${p_new}" "${p_lock}" && before "${p_lock}" "${p_ca}" && before "${p_lock}" "${p_svc}" \
  && grep -qF 'ExeCommand="-NoProfile -NonInteractive -ExecutionPolicy Bypass -File &quot;[INSTALLDIR]Install-SWG-Agent.ps1&quot;' "${WXS}"; then
  ok "installer (and the MSI, which runs it) locks the state folder before install-ca writes state.json and before the service starts"
else
  fail "Install-SWG-Agent.ps1 must call Protect-SWGStateDir after creating \$stateDir and before & \$cli install-ca and the service (new=${p_new} lock=${p_lock} ca=${p_ca} svc=${p_svc})"
fi
TRAYGO="${REPO_ROOT}/pilot-connector/internal/tray"
now_code="$(fn_body "${COMMON}" Start-SWGTrayNow | code_of)"
common_code="$(code_of <"${COMMON}")"
if grep -qxF "    Set-Content -Path (Join-Path (Get-SWGUserDir) 'open-ui') -Value 'open' -Encoding ascii" <<<"${now_code}" \
  && grep -qxF "        \$log = Join-Path (Get-SWGUserDir) 'tray.log'" <<<"${now_code}" \
  && ! grep -qE "SWGStateDir[^A-Za-z]+'(open-ui|tray\.log)'" <<<"${common_code}" \
  && grep -qxF 'echo open> "%PILOT_STATE_DIR%\user\open-ui"' "${P}/Start-SWG-Tray.bat" \
  && grep -qF "Get-ChildItem -Path (Join-Path \$stateDir 'user') -Filter *.log" "${P}/Collect-SWG-Support.ps1"; then
  ok "scripts write open-ui and read tray.log in the 'user' subfolder (Start-SWGTrayNow, Start-SWG-Tray.bat, support bundle)"
else
  fail "open-ui / tray.log must be in the state folder's 'user' subfolder in Start-SWGTrayNow, Start-SWG-Tray.bat and Collect-SWG-Support.ps1"
fi
if grep -qxF 'const UserDirName = "user"' "${TRAYGO}/paths.go" 2>/dev/null \
  && ! grep -qE '"(open-ui|tray\.log)"' "${TRAYGO}/tray_windows.go"; then
  ok "tray (Go): UserDirName is 'user' as in Common; open-ui and tray.log only through paths.go"
else
  fail "pilot-connector/internal/tray: paths.go must define const UserDirName = \"user\" and tray_windows.go must not name open-ui or tray.log itself"
fi
wfe="$(awk '/^func \(a \*App\) waitForEnrolment\(/{on=1} on{print} on&&/^}$/{exit}' "${APPGO}" | grep -vE '^[[:space:]]*//')"
eod="$(awk '/^func \(a \*App\) enrolmentOnDisk\(/{on=1} on{print} on&&/^}$/{exit}' "${APPGO}" | grep -vE '^[[:space:]]*//')"
if grep -qF 'a.enrolmentOnDisk()' <<<"${wfe}" && ! grep -qF 'a.Store.Load(' <<<"${wfe}" \
  && grep -qF 'case strings.TrimSpace(f.DeviceToken) != "":' <<<"${eod}" \
  && grep -qF 'case f.DeviceID == "" || f.Server == "" || len(f.DeviceTokenEnc) == 0:' <<<"${eod}" \
  && grep -qF 'a.Store.UnprotectToken(f.DeviceTokenEnc)' <<<"${eod}" && ! grep -qF 'Store.Load(' <<<"${eod}"; then
  ok "waiting service: takes device_id + device_token_enc that opens here, refuses a clear token, never reads it through Store.Load"
else
  fail "waitForEnrolment must decide with enrolmentOnDisk (device_id, server, device_token_enc that UnprotectToken opens; a clear device_token refused; no Store.Load)"
fi

# --- 21. Round 5: the PC refuses the data addresses the appliance refuses (P3) -----------------------
# agent_package._data_address refuses loopback, unspecified, link-local and multicast; the PC refused
# only loopback. Behaviour is checked against the appliance in sidecar
# tests/test_agent_package_appliance_file.py (test_pc_refuses_what_the_appliance_refuses).
ua="$(fn_body "${COMMON}" Test-SWGUsableDataAddress | code_of)"
ua_bad=""
for s in '    if ([System.Net.IPAddress]::IsLoopback($Address)) { return $false }' \
  '    if ($Address.Equals([System.Net.IPAddress]::Any) -or $Address.Equals([System.Net.IPAddress]::IPv6Any)) { return $false }' \
  '    if ($Address.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) {' \
  '        if ($b[0] -eq 169 -and $b[1] -eq 254) { return $false }  # link-local 169.254.0.0/16' \
  '        if ($b[0] -ge 224 -and $b[0] -le 239) { return $false }  # multicast 224.0.0.0/4' \
  '    if ($Address.IsIPv6LinkLocal -or $Address.IsIPv6Multicast) { return $false }  # fe80::/10, ff00::/8'; do
  grep -qxF -- "${s}" <<<"${ua}" || ua_bad="${ua_bad} [${s#"${s%%[![:space:]]*}"}]"
done
if [[ -n "${ua}" && -z "${ua_bad}" ]] && [[ "$(grep -vE '^[[:space:]]*$' <<<"${ua}" | tail -2 | head -1)" == '    return $true' ]]; then
  ok "Test-SWGUsableDataAddress refuses loopback, unspecified, link-local and multicast (IPv4 and IPv6), as the appliance does"
else
  fail "Test-SWGUsableDataAddress must refuse loopback, unspecified, link-local and multicast for IPv4 and IPv6; missing:${ua_bad:- (function absent)}"
fi

# --- 22. Round 5: the enrol guard needs http and port 8010 (the data-plane enrolment listener) --------
# Round 3 let https and any port through: any listener answering 200 + {"status":"ok"} got the code.
# Frozen baseline: enrolment is plain http on data :8010; :8443 TLS is the control plane after it.
g_http="$(grep -nxF "  if (-not [Uri]::TryCreate(\$Url, [UriKind]::Absolute, [ref]\$base) -or \$base.Scheme -ne 'http') {" <<<"${probe}" | head -1 | cut -d: -f1)"
g_port="$(grep -nxF '  if ($base.Port -ne 8010) {' <<<"${probe}" | head -1 | cut -d: -f1)"
g_req="$(grep -nF '$req = [System.Net.HttpWebRequest]::Create(' <<<"${probe}" | head -1 | cut -d: -f1)"
if before "${g_http}" "${g_port}" && before "${g_port}" "${g_req}" \
  && sed -n "$((g_http + 1))p" <<<"${probe}" | grep -qE "^    return '" \
  && sed -n "$((g_port + 1))p" <<<"${probe}" | grep -qE "^    return '" \
  && ! grep -qF "'https'" <<<"${probe}"; then
  ok "Enroll guard: only http:// on port 8010 is asked (and sent the code); https or another port is refused before any request"
else
  fail "Get-SWGEnrolListenerProblem must refuse a scheme other than http and a port other than 8010 before the /health request (http=${g_http} port=${g_port} request=${g_req})"
fi

if ((failures > 0)); then
  printf 'test_swg_agent_silent_install: %d failure(s)\n' "${failures}"
  exit 1
fi
echo "test_swg_agent_silent_install: OK"
