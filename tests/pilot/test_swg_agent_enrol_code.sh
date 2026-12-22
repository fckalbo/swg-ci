#!/usr/bin/env bash
# shellcheck disable=SC2016
# SC2016: the patterns are literal PowerShell / cmd / JScript text, never expanded here.
# P3 ENROL-CODE-PS-EVENTLOG (W6F live run 3, C-enrol): the enrolment code was in the "Windows
# PowerShell" event log (events 400, 403 and 600: HostApplication is the whole powershell.exe command
# line), which every interactive user of the PC can read. Enroll-SWG-Agent.bat ran
#   powershell.exe ... -File Enroll-SWG-Agent.ps1 -Code "%~1" -Server "%~2"
# and the MSI SwgEnroll action ran the same command line with -Code "[ENROLLCODE]". An unused code (after
# a failed enrolment) could be read by a standard user and used to enrol another device.
# The rule checked here: no shipped script and no MSI action puts the code on a process command line
# or in a log. The code travels in the environment of the one child that needs it (SWG_ENROLL_CODE),
# is read once and removed at once:
#   Enroll-SWG-Agent.bat / Setup wizard / MSI SwgEnroll (JScript, CustomActionData)
#     -> Enroll-SWG-Agent.ps1 (reads SWG_ENROLL_CODE, removes it)
#     -> SWG-Agent-CLI.exe enroll --server URL (SWG_ENROLL_CODE set only around this call; the CLI
#        reads it and unsets it: Go test cmd/swg-agent-cli/enroll_code_env_test.go).
# Static checks: no Windows, PowerShell or msiexec on the runner. What only a live Windows run proves
# (event log, msiexec /l*v log) is listed in the W6F report.
# Every check runs and is reported; the exit code is 1 when any check fails.
# Run: bash tests/pilot/test_swg_agent_enrol_code.sh
set -uo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
P="${REPO_ROOT}/scripts/pilot"
BAT="${P}/Enroll-SWG-Agent.bat"
ENR="${P}/Enroll-SWG-Agent.ps1"
SETUP="${P}/Setup-SWG-Agent.ps1"
REINST="${P}/Reinstall-SWG-Agent-Live.ps1"
SMOKE="${P}/smoke-dlp-day1.ps1"
HOSTRE="${REPO_ROOT}/scripts/host/reinstall-amastan-win11-agent.sh"
README="${P}/SWG-Agent-Windows-README.txt"
WXS="${REPO_ROOT}/packaging/windows/SWG-Agent.wxs"
JS="${REPO_ROOT}/packaging/windows/swg-enroll-ca.js"
MSIB="${P}/build-swg-agent-msi.sh"
PKGSH="${P}/package-swg-agent-windows.sh"
CLI="${REPO_ROOT}/pilot-connector/cmd/swg-agent-cli/main.go"
WF="${REPO_ROOT}/.github/workflows/test.yml"

failures=0
fail() { printf 'FAIL: %s\n' "$*"; failures=$((failures + 1)); }
ok() { printf 'ok: %s\n' "$*"; }

for f in "${BAT}" "${ENR}" "${SETUP}" "${REINST}" "${SMOKE}" "${HOSTRE}" "${README}" "${WXS}" "${MSIB}" "${PKGSH}" "${CLI}" "${WF}"; do
  [[ -f "${f}" ]] || { printf 'FAIL: missing %s\n' "${f}"; exit 1; }
done

# Code without comment lines (PowerShell '#', cmd '::' / 'rem', JScript '//').
code_of() { grep -vE '^[[:space:]]*(#|::|[Rr][Ee][Mm]([[:space:]]|$)|//)'; }
# First line number of an exact line in a file ("" when absent).
line_x() { grep -nxF -- "$2" "$1" | head -1 | cut -d: -f1; }
before() { [[ -n "$1" && -n "$2" ]] && (($1 < $2)); }
# First line number after line AFTER that is exactly TEXT ("" when absent).
line_after() { grep -nxF -- "$2" "$1" | awk -F: -v a="${3:-0}" '$1 > a {print $1; exit}'; }

# --- 1. Enroll-SWG-Agent.bat: same usage, the code never on the powershell.exe line ---------------
bat_code="$(code_of <"${BAT}" | tr -d '\r')"
ps_lines="$(grep -iE 'powershell(\.exe)?[[:space:]]' <<<"${bat_code}")"
if [[ -n "${ps_lines}" ]] && ! grep -qE '%~?1|-Code' <<<"${ps_lines}"; then
  ok "Enroll-SWG-Agent.bat: the powershell.exe line carries neither %1 nor -Code"
else
  fail "Enroll-SWG-Agent.bat: the powershell.exe command line must not carry the code (%1 / -Code): ${ps_lines:-no powershell line}"
fi
if [[ "$(grep -cE '%~?1' <<<"${bat_code}")" == 2 ]] && grep -qxF 'if "%~1"=="" goto usage' <<<"${bat_code}" \
  && grep -qxF 'if "%~2"=="" goto usage' <<<"${bat_code}"; then
  ok "Enroll-SWG-Agent.bat: %1 is read only by the usage check and the environment hand-over"
else
  fail "Enroll-SWG-Agent.bat: %1 must appear only in 'if \"%~1\"==\"\" goto usage' and 'set \"SWG_ENROLL_CODE=%~1\"'"
fi
b_echo="$(head -1 "${BAT}" | tr -d '\r')"
b_local="$(line_x "${BAT}" 'setlocal')"
b_set="$(line_x "${BAT}" 'set "SWG_ENROLL_CODE=%~1"')"
b_ps="$(line_x "${BAT}" 'powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Enroll-SWG-Agent.ps1" -Server "%~2"')"
b_clear="$(line_x "${BAT}" 'set "SWG_ENROLL_CODE="')"
b_end="$(line_after "${BAT}" 'endlocal' "${b_clear:-0}")"
b_pause="$(line_after "${BAT}" 'pause' "${b_clear:-0}")"
if [[ "${b_echo}" == '@echo off' ]] && before "${b_local}" "${b_set}" && before "${b_set}" "${b_ps}" \
  && before "${b_ps}" "${b_clear}" && before "${b_clear}" "${b_end}" && before "${b_end}" "${b_pause}" \
  && [[ "$((b_ps - b_set))" == 1 && "$((b_clear - b_ps))" == 1 ]]; then
  ok "Enroll-SWG-Agent.bat: @echo off; setlocal; SWG_ENROLL_CODE set just before PowerShell and cleared just after"
else
  fail "Enroll-SWG-Agent.bat needs @echo off, setlocal, set \"SWG_ENROLL_CODE=%~1\", the powershell.exe line with only -Server, set \"SWG_ENROLL_CODE=\", endlocal, then pause (echo='${b_echo}' setlocal=${b_local} set=${b_set} ps=${b_ps} clear=${b_clear} endlocal=${b_end} pause=${b_pause})"
fi
# Review W6F-ENROL-CODE (b): a SERVER with a double quote would end the quoted -Server argument and add
# arguments of its own. Checked first, with delayed expansion (no parse on the value), before %~2 is
# used anywhere else: refused with exit 3, nothing run.
q_dx="$(line_x "${BAT}" 'setlocal EnableDelayedExpansion')"
q_arg="$(line_x "${BAT}" 'set "SWG_SERVER_ARG=%~2"')"
q_nq="$(line_x "${BAT}" 'set "SWG_SERVER_NQ=!SWG_SERVER_ARG:"=!"')"
q_if="$(line_x "${BAT}" 'if not "!SWG_SERVER_NQ!"=="!SWG_SERVER_ARG!" goto badserver')"
q_end="$(line_x "${BAT}" 'endlocal')"
q_use="$(grep -nF '%~2' "${BAT}" | grep -vF 'set "SWG_SERVER_ARG=%~2"' | grep -v ':::' | head -1 | cut -d: -f1)"
q_lbl="$(line_x "${BAT}" ':badserver')"
q_blk="$( [[ -n "${q_lbl}" ]] && tail -n "+${q_lbl}" "${BAT}" | tr -d '\r')"
if [[ "$((q_arg - q_dx))" == 1 && "$((q_nq - q_arg))" == 1 && "$((q_if - q_nq))" == 1 && "$((q_end - q_if))" == 1 ]] \
  && before "${q_end}" "${q_use}" && before "${b_pause}" "${q_lbl}" \
  && grep -qE '^echo .*double quote.*Nothing was sent' <<<"${q_blk}" && [[ "$(tail -1 <<<"${q_blk}")" == 'exit /b 3' ]] \
  && ! grep -qiE 'powershell|goto' <<<"${q_blk}"; then
  ok "Enroll-SWG-Agent.bat: a SERVER_URL with a double quote is refused first (exit 3, nothing run)"
else
  fail "Enroll-SWG-Agent.bat: setlocal EnableDelayedExpansion; set \"SWG_SERVER_ARG=%~2\"; set \"SWG_SERVER_NQ=!SWG_SERVER_ARG:\"=!\"; if not \"!SWG_SERVER_NQ!\"==\"!SWG_SERVER_ARG!\" goto badserver; endlocal - before any other %~2, and :badserver (after the main pause) echoes the refusal and ends with exit /b 3 (dx=${q_dx} arg=${q_arg} nq=${q_nq} if=${q_if} end=${q_end} first-use=${q_use} label=${q_lbl})"
fi
if grep -qxF 'echo Usage: Enroll-SWG-Agent.bat ENROLLMENT_CODE SERVER_URL' <<<"${bat_code}" \
  && grep -qxF 'if "%~2"=="" goto usage' <<<"${bat_code}"; then
  ok "Enroll-SWG-Agent.bat: user-facing usage unchanged (Enroll-SWG-Agent.bat CODE SERVER)"
else
  fail "Enroll-SWG-Agent.bat: the usage 'Enroll-SWG-Agent.bat ENROLLMENT_CODE SERVER_URL' must stay"
fi

# --- 2. Enroll-SWG-Agent.ps1: the code from the environment, read once, never on a command line ----
enr_code="$(code_of <"${ENR}")"
if grep -qE '\-\-code' <<<"${enr_code}"; then
  fail "Enroll-SWG-Agent.ps1 still hands the code to SWG-Agent-CLI.exe as --code (a process command line)"
else
  ok "Enroll-SWG-Agent.ps1 never runs SWG-Agent-CLI.exe with --code"
fi
e_read="$(line_x "${ENR}" '$enrolCode = $env:SWG_ENROLL_CODE')"
e_rm1="$(line_x "${ENR}" 'Remove-Item -Path Env:\SWG_ENROLL_CODE -ErrorAction SilentlyContinue')"
e_none="$(line_x "${ENR}" 'if (-not $enrolCode) {')"
e_admin="$(line_x "${ENR}" 'if (-not (Test-SWGAdmin)) {')"
e_probe="$(line_x "${ENR}" '$listenerProblem = Get-SWGEnrolListenerProblem -Url $Server')"
e_proxy="$(line_x "${ENR}" 'Set-SWGProxyForUserAndMachine | Out-Null')"
if before "${e_read}" "${e_rm1}" && [[ "$((e_rm1 - e_read))" == 1 ]] && before "${e_rm1}" "${e_none}" \
  && before "${e_none}" "${e_admin}" && before "${e_none}" "${e_probe}" && before "${e_none}" "${e_proxy}" \
  && [[ "$(grep -cF '$env:SWG_ENROLL_CODE' <<<"${enr_code}")" == 2 ]]; then
  ok "Enroll-SWG-Agent.ps1: reads SWG_ENROLL_CODE once and removes it at once, before any network or proxy step"
else
  fail "Enroll-SWG-Agent.ps1 must start with \$enrolCode = \$env:SWG_ENROLL_CODE, then Remove-Item -Path Env:\\SWG_ENROLL_CODE, then refuse an empty code, before the admin check, the listener probe and the proxy (read=${e_read} rm=${e_rm1} none=${e_none} admin=${e_admin} probe=${e_probe} proxy=${e_proxy})"
fi
if [[ -n "${e_none}" ]] && sed -n "$((e_none + 1))p" "${ENR}" | grep -qE "^  throw '"; then
  ok "Enroll-SWG-Agent.ps1: no code in the environment -> throws before anything is sent"
else
  fail "Enroll-SWG-Agent.ps1: if (-not \$enrolCode) { throw '...' } (fail closed, nothing sent)"
fi
# A caller that still passes -Code: refused before anything is sent, told the code is now in a log.
c_trap="$(line_x "${ENR}" "if (\$PSBoundParameters.ContainsKey('Code')) {")"
if [[ -n "${c_trap}" ]] && before "${c_trap}" "${e_read}" \
  && sed -n "$((c_trap + 1))p" "${ENR}" | grep -qE "^  throw '-Code is refused.*Revoke" \
  && [[ "$(grep -cE '\$Code\b' <<<"${enr_code}")" == 1 ]] && grep -qxF '  [string]$Code,' <<<"${enr_code}"; then
  ok "Enroll-SWG-Agent.ps1: -Code is refused first (nothing sent; the message says to revoke that code) and \$Code is never used"
else
  fail "Enroll-SWG-Agent.ps1: a -Code argument must be refused first with a message to revoke the code, and \$Code never used (trap=${c_trap})"
fi
e_set="$(line_x "${ENR}" '$env:SWG_ENROLL_CODE = $enrolCode')"
e_try="$(line_x "${ENR}" 'try {')"
e_cli="$(line_x "${ENR}" '  & $cli enroll --server $Server')"
e_fin="$(line_x "${ENR}" '} finally {')"
e_rm2="$(grep -nxF '  Remove-Item -Path Env:\SWG_ENROLL_CODE -ErrorAction SilentlyContinue' "${ENR}" | head -1 | cut -d: -f1)"
e_null="$(line_x "${ENR}" '  $enrolCode = $null')"
e_exit="$(line_x "${ENR}" 'if ($LASTEXITCODE -ne 0) {')"
e_hb="$(line_x "${ENR}" '& $cli heartbeat')"
if before "${e_proxy}" "${e_set}" && [[ "$((e_try - e_set))" == 1 && "$((e_cli - e_try))" == 1 && "$((e_fin - e_cli))" == 1 ]] \
  && [[ "$((e_rm2 - e_fin))" == 1 && "$((e_null - e_rm2))" == 1 ]] && before "${e_null}" "${e_exit}" && before "${e_exit}" "${e_hb}" \
  && [[ "$(grep -cF '& $cli enroll' <<<"${enr_code}")" == 1 ]]; then
  ok "Enroll-SWG-Agent.ps1: SWG_ENROLL_CODE is set only around '& \$cli enroll --server \$Server' and removed in finally"
else
  fail "Enroll-SWG-Agent.ps1 needs: \$env:SWG_ENROLL_CODE = \$enrolCode; try { & \$cli enroll --server \$Server } finally { Remove-Item ...; \$enrolCode = \$null }, then the exit-code check (set=${e_set} try=${e_try} cli=${e_cli} finally=${e_fin} rm=${e_rm2} null=${e_null} exit=${e_exit})"
fi

# --- 3. No shipped script writes the code to the console, a transcript or a log --------------------
ship_ps=()
for f in "${P}"/*.ps1; do
  n="$(basename "${f}")"
  grep -qF "scripts/pilot/${n}" "${PKGSH}" "${MSIB}" && ship_ps+=("${f}")
done
ship_ps+=("${REINST}" "${SMOKE}")
leak=""
for f in "${ship_ps[@]}"; do
  if code_of <"${f}" | grep -qE 'Start-Transcript'; then leak="${leak} ${f##*/}:Start-Transcript"; fi
  if code_of <"${f}" | grep -E '(Write-(Host|Output|Verbose|Warning|Error|Information|Debug|Progress)|throw|Out-File|Add-Content|Set-Content|Tee-Object|Write-EventLog|\| *Out-)' \
    | grep -qE '\$(Code|enrolCode|enrollCode)\b|\$env:SWG_ENROLL_CODE|codeBox\.Text'; then
    leak="${leak} ${f##*/}:writes-the-code"
  fi
done
if ((${#ship_ps[@]} >= 6)) && [[ -z "${leak}" ]]; then
  ok "no shipped script (${#ship_ps[@]} .ps1) starts a transcript or writes the code to output, an error or a file"
else
  fail "the code must reach no transcript, console, error text or file (shipped .ps1=${#ship_ps[@]}):${leak:- none found}"
fi
# The Go CLI never prints or logs the code it read.
cli_enrol="$(awk '/^func cmdEnroll\(/{on=1} on{print} on&&/^}$/{exit}' "${CLI}")"
if [[ -n "${cli_enrol}" ]] && ! grep -E 'Print|Fprint|log\.|Errorf' <<<"${cli_enrol}" | grep -qE '[(, ]code[,)]'; then
  ok "SWG-Agent-CLI enroll never prints or logs the code"
else
  fail "SWG-Agent-CLI cmdEnroll must not print, log or wrap the code in an error"
fi

# --- 4. No shipped caller puts the code on a powershell.exe / CLI command line --------------------
argv_bad=""
for f in "${ship_ps[@]}" "${P}"/*.bat "${P}"/*.cmd; do
  [[ -f "${f}" ]] || continue
  if code_of <"${f}" | grep -qE "(^|[[:space:]\`\"])-Code[[:space:]]+[\`\"\$'%]|--code"; then
    argv_bad="${argv_bad} ${f##*/}"
  fi
done
if [[ -z "${argv_bad}" ]]; then
  ok "no shipped script or Reinstall-SWG-Agent-Live.ps1 runs Enroll-SWG-Agent.ps1 -Code or the CLI with --code"
else
  fail "the code is still put on a command line by:${argv_bad}"
fi
s_arg="$(line_x "${SETUP}" '  $arg = "-NoProfile -ExecutionPolicy Bypass -File `"$enroll`" -Server `"$server`""')"
s_set="$(line_x "${SETUP}" '  $env:SWG_ENROLL_CODE = $enrollCode')"
s_try="$(grep -nxF '  try {' "${SETUP}" | awk -F: -v s="${s_set:-0}" '$1 > s {print $1; exit}')"
s_run="$(line_x "${SETUP}" "    \$proc = Start-Process -FilePath 'powershell.exe' -Wait -PassThru -WindowStyle Hidden -ArgumentList \$arg")"
s_fin="$(grep -nxF '  } finally {' "${SETUP}" | awk -F: -v s="${s_run:-0}" '$1 > s {print $1; exit}')"
s_rm="$(grep -nxF '    Remove-Item -Path Env:\SWG_ENROLL_CODE -ErrorAction SilentlyContinue' "${SETUP}" | head -1 | cut -d: -f1)"
if before "${s_arg}" "${s_set}" && [[ "$((s_try - s_set))" == 1 && "$((s_run - s_try))" == 1 && "$((s_fin - s_run))" == 1 && "$((s_rm - s_fin))" == 1 ]]; then
  ok "Setup wizard: the code goes to the enrol child in its environment and is removed after it exits"
else
  fail "Setup-SWG-Agent.ps1: \$arg with only -Server, then \$env:SWG_ENROLL_CODE = \$enrollCode; try { Start-Process ... } finally { Remove-Item -Path Env:\\SWG_ENROLL_CODE } (arg=${s_arg} set=${s_set} try=${s_try} run=${s_run} finally=${s_fin} rm=${s_rm})"
fi
r_set="$(line_x "${REINST}" '$env:SWG_ENROLL_CODE = $enrolCode')"
r_run="$(line_x "${REINST}" "  powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path \$src 'Enroll-SWG-Agent.ps1') -Server \$Server")"
r_rm="$(line_x "${REINST}" '  Remove-Item -Path Env:\SWG_ENROLL_CODE -ErrorAction SilentlyContinue')"
if before "${r_set}" "${r_run}" && before "${r_run}" "${r_rm}" && [[ "$((r_rm - r_run))" == 2 ]]; then
  ok "Reinstall-SWG-Agent-Live.ps1: the inner Enroll-SWG-Agent.ps1 run gets the code in its environment, not as -Code"
else
  fail "Reinstall-SWG-Agent-Live.ps1: \$env:SWG_ENROLL_CODE = \$enrolCode; try { powershell.exe ... -Server \$Server } finally { Remove-Item ... } (set=${r_set} run=${r_run} rm=${r_rm})"
fi
# Review W6F-ENROL-CODE (a): the lab entry points take the code from the environment only, as
# Enroll-SWG-Agent.ps1 does: -Code refused first, SWG_ENROLL_CODE read once and removed at once.
for f in "${REINST}" "${SMOKE}"; do
  fc="$(code_of <"${f}")"
  t="$(line_x "${f}" "if (\$PSBoundParameters.ContainsKey('Code')) {")"
  rd="$(line_x "${f}" '$enrolCode = $env:SWG_ENROLL_CODE')"
  rm1="$(line_x "${f}" 'Remove-Item -Path Env:\SWG_ENROLL_CODE -ErrorAction SilentlyContinue')"
  no="$(line_x "${f}" 'if (-not $enrolCode) {')"
  if [[ -n "${t}" ]] && sed -n "$((t + 1))p" "${f}" | grep -qE "^  throw '-Code is refused.*Revoke" \
    && before "${t}" "${rd}" && [[ "$((rm1 - rd))" == 1 ]] && before "${rm1}" "${no}" \
    && sed -n "$((no + 1))p" "${f}" | grep -qE "^  throw '" \
    && [[ "$(grep -cE '\$Code\b' <<<"${fc}")" == 1 ]] && grep -qE '^  \[string\]\$Code,$' <<<"${fc}" \
    && [[ "$(grep -cF '$env:SWG_ENROLL_CODE' <<<"${fc}")" == 2 ]]; then
    ok "${f##*/}: -Code refused first (revoke message); the code comes only from SWG_ENROLL_CODE, read once and removed"
  else
    fail "${f##*/}: refuse -Code first, then \$enrolCode = \$env:SWG_ENROLL_CODE; Remove-Item -Path Env:\\SWG_ENROLL_CODE; if (-not \$enrolCode) { throw } (trap=${t} read=${rd} rm=${rm1} none=${no})"
  fi
done
m_set="$(line_x "${SMOKE}" '$env:SWG_ENROLL_CODE = $enrolCode')"
m_cli="$(line_x "${SMOKE}" '  & $cli enroll --server $Server')"
m_rm="$(line_after "${SMOKE}" '  Remove-Item -Path Env:\SWG_ENROLL_CODE -ErrorAction SilentlyContinue' "${m_cli:-0}")"
if [[ "$((m_cli - m_set))" == 2 && "$((m_rm - m_cli))" == 2 ]] && ! code_of <"${SMOKE}" | grep -qF -- '--code'; then
  ok "smoke-dlp-day1.ps1: the CLI gets the code in SWG_ENROLL_CODE around 'enroll --server', never --code"
else
  fail "smoke-dlp-day1.ps1: \$env:SWG_ENROLL_CODE = \$enrolCode; try { & \$cli enroll --server \$Server } finally { Remove-Item ... }, no --code (set=${m_set} cli=${m_cli} rm=${m_rm})"
fi
if grep -F 'Reinstall-SWG-Agent-Live.ps1' "${HOSTRE}" | grep -F 'powershell.exe' | grep -qF -- "-Code" \
  || ! grep -qF "\$env:SWG_ENROLL_CODE='{code}'; powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path \$d 'Reinstall-SWG-Agent-Live.ps1') -Server '{server}'" "${HOSTRE}"; then
  fail "scripts/host/reinstall-amastan-win11-agent.sh must hand Reinstall-SWG-Agent-Live.ps1 the code in SWG_ENROLL_CODE, not -Code"
else
  ok "scripts/host/reinstall-amastan-win11-agent.sh hands Reinstall-SWG-Agent-Live.ps1 the code in SWG_ENROLL_CODE (WinRM text still carries it: lab residual)"
fi
if grep -qxF '  Enroll-SWG-Agent.bat YOUR_CODE http://DATA-ADDRESS:8010' "${README}" \
  && ! grep -qE 'Enroll-SWG-Agent\.ps1 .*-Code|--code' "${README}"; then
  ok "README: the silent path is still Enroll-SWG-Agent.bat YOUR_CODE http://DATA-ADDRESS:8010, never -Code / --code"
else
  fail "README must keep 'Enroll-SWG-Agent.bat YOUR_CODE http://DATA-ADDRESS:8010' and never tell anyone to pass -Code / --code"
fi

# --- 5. MSI: no CustomAction puts [ENROLLCODE] on a command line; hidden from the /l*v log ----------
if command -v python3 >/dev/null 2>&1; then
  msi="$(python3 -I - "${WXS}" "${MSIB}" "${JS}" 2>&1 <<'PY'
import os
import re
import sys
import xml.etree.ElementTree as ET


def say(good, msg):
    print(("ok: " if good else "FAIL: ") + msg)


W = "{http://schemas.microsoft.com/wix/2006/wi}"
root = ET.parse(sys.argv[1]).getroot()
build = open(sys.argv[2], encoding="utf-8").read()
js = open(sys.argv[3], encoding="utf-8").read() if os.path.exists(sys.argv[3]) else ""
cas = {ca.get("Id"): ca for ca in root.iter(W + "CustomAction")}
DEFER, NOIMP, HIDE, IGNORE = 0x400, 0x800, 0x2000, 0x40

# Properties whose value holds the code: ENROLLCODE and any property set from it.
secret = {"ENROLLCODE"}
for ca in cas.values():
    if ca.get("Value") and re.search(r"\[ENROLLCODE\]", ca.get("Value")):
        secret.add(ca.get("Property"))
leaks = [cid for cid, ca in cas.items()
         if any(re.search(r"\[%s\]" % re.escape(p), ca.get("ExeCommand") or "") for p in secret)]
say(not leaks, "no CustomAction ExeCommand (a process command line) formats %s%s"
    % (sorted(secret), " (found in %s)" % leaks if leaks else ""))

e = cas.get("SwgEnroll")
say(e is not None and e.get("ExeCommand") is None and e.get("BinaryKey") and e.get("JScriptCall") == "SwgEnroll"
    and e.get("Execute") == "deferred" and e.get("Impersonate") == "no" and e.get("Return") == "check",
    "SwgEnroll is a deferred JScript action (Binary %r, function SwgEnroll) as SYSTEM, result checked"
    % (e.get("BinaryKey") if e is not None else None))
bins = {b.get("Id"): b.get("SourceFile") for b in root.iter(W + "Binary")}
say(e is not None and bins.get(e.get("BinaryKey")) == "swg-enroll-ca.js"
    and 'cp "${ROOT}/packaging/windows/swg-enroll-ca.js" "${WORK}/"' in build,
    "SwgEnroll's Binary is packaging/windows/swg-enroll-ca.js, copied next to the .wxs by the build")
d = cas.get("SwgEnrollData")
say(d is not None and d.get("Property") == "SwgEnroll" and d.get("Value") == "[ENROLLCODE]|[SERVER]|[SWGPS]|[INSTALLDIR]",
    "SwgEnrollData sets SwgEnroll's CustomActionData = [ENROLLCODE]|[SERVER]|[SWGPS]|[INSTALLDIR] (got %r)"
    % (d.get("Value") if d is not None else None))

hidden = {p.get("Id"): p.get("Value") for p in root.iter(W + "Property")}.get("MsiHiddenProperties") or ""
say(set(hidden.split(";")) == {"ENROLLCODE", "SwgEnroll"},
    "MsiHiddenProperties = ENROLLCODE;SwgEnroll: the code and the CustomActionData built from it never reach the log (got %r)" % hidden)
upd = {a: int(t) for t, a in re.findall(r"UPDATE CustomAction SET Type=(\d+) WHERE Action='(\w+)'", build)}
want_e = 5 | DEFER | NOIMP | HIDE        # JScript in a Binary stream, deferred, no impersonation, HideTarget
want_d = 51 | HIDE                       # set a property from a formatted value, HideTarget
say(upd.get("SwgEnroll") == want_e and "grep -qE '^SwgEnroll[[:space:]]+%d[[:space:]]' CustomAction.idt" % want_e in build,
    "build: SwgEnroll Type %s (want %d = 5 + 0x400 + 0x800 + HideTarget 0x2000) and the build checks it" % (upd.get("SwgEnroll"), want_e))
say(upd.get("SwgEnrollData") == want_d and "grep -qE '^SwgEnrollData[[:space:]]+%d[[:space:]]' CustomAction.idt" % want_d in build,
    "build: SwgEnrollData Type %s (want %d = 51 + HideTarget) and the build checks it" % (upd.get("SwgEnrollData"), want_d))
seq = {a: int(s) for s, a in re.findall(r"UPDATE InstallExecuteSequence SET Sequence=(\d+) WHERE Action='(\w+)'", build)}
say(seq.get("SetPsPath", 0) < seq.get("SwgEnrollData", 0) < seq.get("SwgEnroll", 0) == 4020
    and "grep -q '^SwgEnrollData.*4015' InstallExecuteSequence.idt" in build and seq.get("SwgEnrollData") == 4015,
    "SwgEnrollData runs at 4015, after SetPsPath and before SwgEnroll (4020), and the build checks it (%r)" % seq)
conds = {c.get("Action"): (c.text or "").strip() for c in root.iter(W + "Custom")}
say(conds.get("SwgEnrollData") == conds.get("SwgEnroll") == "NOT REMOVE AND ENROLLCODE AND SERVER",
    "SwgEnrollData and SwgEnroll run only on install with ENROLLCODE and SERVER (%r)" % conds.get("SwgEnrollData"))
say("WIX_DOWNGRADE_DETECTED;WIX_UPGRADE_DETECTED;ENROLLCODE;SERVER" in build,
    "SecureCustomProperties still lists ENROLLCODE;SERVER (the public properties reach the elevated server)")

# The JScript action: code into its own process environment, PowerShell started with -Server only.
body = "\n".join(l for l in js.splitlines() if not l.strip().startswith("//"))
say(bool(body), "packaging/windows/swg-enroll-ca.js exists")
fn = re.search(r"function SwgEnroll\(\) \{(.*)\n\}", body, re.S)
fb = fn.group(1) if fn else ""
say('var d = String(Session.Property("CustomActionData")).split("|");' in fb,
    "JScript: reads CustomActionData once (code|server|powershell|installdir)")
s_env = fb.find('env("SWG_ENROLL_CODE") = d[0];')
s_run = fb.find("rc = sh.Run(")
s_fin = fb.find("} finally {")
s_rm = fb.find('env.Remove("SWG_ENROLL_CODE");')
s_q = fb.find('if (d[1].indexOf("\\"") >= 0 || d[2].indexOf("\\"") >= 0 || d[3].indexOf("\\"") >= 0) {')
say(-1 < s_q < fb.find('var sh = new ActiveXObject') and fb[s_q:].split("}", 1)[0].strip().endswith("return 3;"),
    "JScript: a double quote in the server, powershell path or folder -> return 3 before anything is set or run")
say('var env = sh.Environment("PROCESS");' in fb and -1 < s_env < s_run < s_fin < s_rm,
    "JScript: SWG_ENROLL_CODE set in the action's own process environment, PowerShell run, then removed in finally")
run = re.search(r"rc = sh\.Run\((.*?), 0, true\);", fb, re.S)
rarg = run.group(1) if run else ""
say(bool(rarg) and "d[0]" not in rarg and "-Server" in rarg and "-Code" not in rarg
    and "Enroll-SWG-Agent.ps1" in rarg and "-NonInteractive" in rarg,
    "JScript: the PowerShell command line names d[3]Enroll-SWG-Agent.ps1 and -Server d[1], never d[0] (the code)")
say(fb.count("d[0]") == 3 and 'd[0] == ""' in fb and 'd[0] = "";' in fb,
    "JScript: the code (d[0]) is only checked, put in the environment and wiped")
say("Session.Message" not in body and "Session.Log" not in body and "WScript.Echo" not in body,
    "JScript: writes nothing to the MSI log")
say(re.search(r"return rc == 0 \? 1 : 3;\s*$", fb) is not None,
    "JScript: returns 1 (success) only when Enroll-SWG-Agent.ps1 exits 0, else 3 (fails the install)")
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
  done <<<"${msi}"
  if ((py_rc != 0)); then fail "the MSI check exited ${py_rc}"; fi
else
  fail "python3 is needed to check the MSI (a check that cannot run must fail)"
fi
# JScript syntax (ES3 subset): node parses it; a CA that does not parse fails every MSI enrolment.
if [[ -f "${JS}" ]] && command -v node >/dev/null 2>&1; then
  if node -e 'new Function(require("fs").readFileSync(process.argv[1], "utf8"))' "${JS}" 2>/dev/null; then
    ok "swg-enroll-ca.js parses"
  else
    fail "swg-enroll-ca.js does not parse"
  fi
  # Run it with stand-ins for the MSI Session and WScript.Shell. JScript's COM put env("X") = v has no
  # node equivalent: that one line becomes env.put("X", v) (and must exist exactly once).
  sim="$(node - "${JS}" 2>&1 <<'JSIM'
const fs = require("fs");
const say = (good, msg) => console.log((good ? "ok: " : "FAIL: ") + msg);
const put = 'env("SWG_ENROLL_CODE") = d[0];';
const raw = fs.readFileSync(process.argv[2], "utf8");
say(raw.split(put).length === 2, "JScript sim: exactly one COM put of SWG_ENROLL_CODE");
const src = raw.replace(put, 'env.put("SWG_ENROLL_CODE", d[0]);');
const code = "-Zx9_secret-CODE_42";
const ps = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe";
const inst = "C:\\Program Files\\Amastan\\AgentPackage\\";
function run(data, rc, boom) {
  const vars = {}; const runs = [];
  const env = { put: (k, v) => { vars[k] = v; }, Remove: (k) => { delete vars[k]; } };
  const shell = {
    Environment: (scope) => { if (scope !== "PROCESS") throw new Error("scope " + scope); return env; },
    Run: (cmd, style, wait) => { runs.push({ cmd, style, wait, env: vars.SWG_ENROLL_CODE }); if (boom) throw new Error("boom"); return rc; },
  };
  const Session = { Property: (n) => (n === "CustomActionData" ? data : "") };
  function ActiveXObject(name) { if (name !== "WScript.Shell") throw new Error(name); return shell; }
  let ret, err;
  try { ret = new Function("Session", "ActiveXObject", src + "\nreturn SwgEnroll();")(Session, ActiveXObject); } catch (e) { err = e; }
  return { ret, err, runs, left: Object.prototype.hasOwnProperty.call(vars, "SWG_ENROLL_CODE") };
}
const data = [code, "http://10.0.0.5:8010", ps, inst].join("|");
const want = '"' + ps + '" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + inst +
  'Enroll-SWG-Agent.ps1" -Server "http://10.0.0.5:8010"';
let r = run(data, 0);
say(r.runs.length === 1 && r.runs[0].cmd === want && !r.runs[0].cmd.includes(code),
  "JScript sim: PowerShell command line is exactly " + want + " (no code)" + (r.runs[0] ? "" : " - not run"));
say(r.runs.length === 1 && r.runs[0].env === code && r.runs[0].style === 0 && r.runs[0].wait === true,
  "JScript sim: SWG_ENROLL_CODE holds the code while PowerShell runs (hidden window, waited for)");
say(r.ret === 1 && !r.left, "JScript sim: exit 0 -> 1 (success), SWG_ENROLL_CODE removed afterwards");
r = run(data, 1);
say(r.ret === 3 && !r.left, "JScript sim: exit 1 -> 3 (install fails), SWG_ENROLL_CODE removed");
r = run(data, 0, true);
say(r.err && !r.left, "JScript sim: Run throws -> the error propagates (install fails), SWG_ENROLL_CODE removed");
for (const bad of [[code, 'http://x:8010" -Code "y', ps, inst].join("|"), [code, "http://x:8010", ps + '"', inst].join("|"),
  [code, "http://x:8010", ps, 'C:\\Evil" -X "\\'].join("|"), "", "|http://x:8010|" + ps + "|" + inst, code + "|http://x:8010|" + ps, code + "||" + ps + "|" + inst]) {
  r = run(bad, 0);
  say(r.ret === 3 && r.runs.length === 0 && !r.left, "JScript sim: CustomActionData " + JSON.stringify(bad.replace(code, "<code>")) + " -> 3, nothing run");
}
JSIM
)"
  while IFS= read -r line; do
    case "${line}" in
      "ok: "*) ok "${line#ok: }" ;;
      "FAIL: "*) fail "${line#FAIL: }" ;;
      "") ;;
      *) fail "node: ${line}" ;;
    esac
  done <<<"${sim}"
elif [[ -f "${JS}" ]]; then
  ok "swg-enroll-ca.js parse check skipped (no node on this runner)"
else
  fail "packaging/windows/swg-enroll-ca.js missing"
fi
if LC_ALL=C grep -qP '[^\x00-\x7F]' "${JS}" 2>/dev/null || LC_ALL=C grep -qP '[^\x00-\x7F]' "${BAT}" "${ENR}" "${SETUP}"; then
  fail "non-ASCII in the .bat, the enrol .ps1, Setup or the JScript action"
else
  ok "the .bat, Enroll, Setup and the JScript action are ASCII"
fi

# --- 6. Frozen baseline untouched ---------------------------------------------------------------
if grep -qxF "if (\$Server -match ':8080') {" "${ENR}" && grep -qF "if (\$base.Port -ne 8010) {" "${ENR}" \
  && ! code_of <"${ENR}" | grep -qE 'https://[^ ]*:8010|AutoConfigURL|ApplyPACForCurrentUser|labDirectProxy'; then
  ok "frozen baseline: enrolment stays http data :8010 (never :8080, never TLS :8010), no PAC"
else
  fail "frozen baseline: Enroll-SWG-Agent.ps1 must keep the :8080 refusal and port 8010, and no PAC / TLS :8010"
fi

# --- 7. CI runs this test ------------------------------------------------------------------------
if grep -qF 'run: bash tests/pilot/test_swg_agent_enrol_code.sh' "${WF}"; then
  ok "CI runs tests/pilot/test_swg_agent_enrol_code.sh"
else
  fail "add 'run: bash tests/pilot/test_swg_agent_enrol_code.sh' to the pilot-connect job"
fi

if ((failures > 0)); then
  printf 'test_swg_agent_enrol_code: %d failure(s)\n' "${failures}"
  exit 1
fi
echo "test_swg_agent_enrol_code: OK"
