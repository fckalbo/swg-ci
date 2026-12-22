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
# Review r2 (P2): an argument must never be re-embedded as %~1 / %~2 inside quotes the .bat adds: an
# embedded quote ends that quote, and set "X=%~2" with CODE "http://x""&echo INJECTED&rem" ran the
# trailing command elevated. Each argument is used once, as the raw %1 / %2 in a FOR set with delayed
# expansion off: the raw token keeps the quoting it had on the caller's command line (what the caller
# quoted stays quoted, an odd quote only breaks the FOR line), and %%~A is expanded after cmd has
# parsed the line. Each value is then allowlisted with delayed expansion on (expanded, never parsed);
# anything else is refused with exit 3 before PowerShell runs. No cmd.exe on the runner: static checks
# and a python model of the allowlist; the cmd behaviour itself is proved in the live lab run (QA), not here.
# The whole file, comments included: cmd expands an argument reference even on a comment line.
args_use="$(tr -d '\r' <"${BAT}" | grep -E '%~?[0-9*]|%%~')"
want_use=$'for %%A in (%1) do set "SWG_ENROLL_CODE=%%~A"\nfor %%A in (%2) do set "SWG_SERVER_ARG=%%~A"'
if [[ "${args_use}" == "${want_use}" ]]; then
  ok "Enroll-SWG-Agent.bat: %1 and %2 are used only once each, raw, in a FOR set (never %~1 / %~2 in quotes)"
else
  fail "Enroll-SWG-Agent.bat: the only lines using an argument must be the two FOR loads; found: ${args_use//$'\n'/ | }"
fi
load=('setlocal DisableDelayedExpansion' 'set "SWG_ENROLL_CODE="' 'set "SWG_SERVER_ARG="'
  'for %%A in (%1) do set "SWG_ENROLL_CODE=%%~A"' 'for %%A in (%2) do set "SWG_SERVER_ARG=%%~A"'
  'if not defined SWG_ENROLL_CODE goto usage' 'if not defined SWG_SERVER_ARG goto usage'
  'setlocal EnableDelayedExpansion' 'set "SWG_LEFT=!SWG_ENROLL_CODE!"')
AZ09='a b c d e f g h i j k l m n o p q r s t u v w x y z 0 1 2 3 4 5 6 7 8 9'
v_code="for %%c in (${AZ09} _ -) do if defined SWG_LEFT set \"SWG_LEFT=!SWG_LEFT:%%c=!\""
v_srv="for %%c in (${AZ09} _ - . : / [ ]) do if defined SWG_LEFT set \"SWG_LEFT=!SWG_LEFT:%%c=!\""
load+=("${v_code}" 'if defined SWG_LEFT goto badarg' 'set "SWG_LEFT=!SWG_SERVER_ARG!"' "${v_srv}"
  'if defined SWG_LEFT goto badarg' 'endlocal'
  'powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Enroll-SWG-Agent.ps1" -Server "%SWG_SERVER_ARG%"'
  'set "SWG_ENROLL_CODE="' 'endlocal' 'pause' 'goto :eof')
b_first="$(line_x "${BAT}" "${load[0]}")"
b_bad=""
if [[ -n "${b_first}" ]]; then
  i=0
  while IFS= read -r l; do
    [[ "${l}" == "${load[i]}" ]] || b_bad="${b_bad} [line $((b_first + i)): want '${load[i]}']"
    i=$((i + 1))
  done < <(tail -n "+${b_first}" "${BAT}" | tr -d '\r' | head -n "${#load[@]}")
  ((i == ${#load[@]})) || b_bad="${b_bad} [short]"
else
  b_bad=" [no 'setlocal DisableDelayedExpansion']"
fi
b_head="$(head -n "$(( ${b_first:-1} - 1 ))" "${BAT}" | tr -d '\r' | code_of)"
if [[ "$(head -1 "${BAT}" | tr -d '\r')" == '@echo off' && "${b_head}" == '@echo off' && -z "${b_bad}" ]]; then
  ok "Enroll-SWG-Agent.bat: @echo off; clear, load (FOR, delayed off), require, allowlist (delayed on), then PowerShell with -Server only, SWG_ENROLL_CODE cleared right after"
else
  fail "Enroll-SWG-Agent.bat must be @echo off, comments, then exactly the load / allowlist / run / clear sequence:${b_bad}"
fi
b_lbl="$(line_x "${BAT}" ':badarg')"
b_blk="$( [[ -n "${b_lbl}" ]] && tail -n "+${b_lbl}" "${BAT}" | tr -d '\r')"
if before "$((b_first + ${#load[@]}))" "${b_lbl}" && grep -qE '^echo .*Nothing was sent' <<<"${b_blk}" \
  && [[ "$(tail -1 <<<"${b_blk}")" == 'exit /b 3' ]] && ! grep -qiE 'powershell|goto|%' <<<"${b_blk}"; then
  ok "Enroll-SWG-Agent.bat: :badarg says nothing was sent and exits 3 (no PowerShell, no argument echoed)"
else
  fail "Enroll-SWG-Agent.bat: :badarg (after the main path) must echo '... Nothing was sent.', never run PowerShell or echo an argument, and end with exit /b 3 (label=${b_lbl})"
fi
if command -v python3 >/dev/null 2>&1; then
  allow="$(python3 -I - "${AZ09}" <<'PY'
import secrets
import sys

az = sys.argv[1].split()
code = set(az + ["_", "-"])
srv = set(az + ["_", "-", ".", ":", "/", "[", "]"])


def left(value, allowed):
    # cmd's !V:c=! substitution is case-insensitive: model it on the lower-case value.
    return "".join(ch for ch in value.lower() if ch not in allowed)


ok = all(left(secrets.token_urlsafe(18), code) == "" for _ in range(500))
ok &= all(left(s, srv) == "" for s in ("http://10.0.0.5:8010", "http://data.example.lan:8010", "http://[fd00::5]:8010"))
bad = '"&|<>^%!()*?, ;=`$' + "'\t"
ok &= all(left("abc" + ch, code) and left("http://x:8010" + ch, srv) for ch in bad)
ok &= left('http://127.0.0.1:8010"&echo INJECTED&rem', srv) != ""
print("yes" if ok else "no")
PY
)"
  if [[ "${allow}" == yes ]]; then
    ok "allowlist model: every token_urlsafe code and http://<IPv4|name|[IPv6]>:8010 pass; quote, & | < > ^ % ! ( ) * ? , ; = space are refused"
  else
    fail "allowlist model: the .bat allowlists refuse a valid code/server or let a cmd special through (${allow})"
  fi
else
  fail "python3 is needed for the allowlist model (a check that cannot run must fail)"
fi
if grep -qxF 'echo Usage: Enroll-SWG-Agent.bat ENROLLMENT_CODE SERVER_URL' <<<"${bat_code}"; then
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
# B2 (W6F run 5b): -CheckServer (MSI SwgPrecheck) needs no code; it stops after the server checks,
# before anything uses one (tests/pilot/test_swg_agent_msi_rollback.sh section 7).
e_none="$(line_x "${ENR}" 'if (-not $enrolCode -and -not $CheckServer) {')"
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
  fail "Enroll-SWG-Agent.ps1: if (-not \$enrolCode -and -not \$CheckServer) { throw '...' } (fail closed, nothing sent)"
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
# Review r2 (P3): a double quote in the wizard's server box would end the quoted -Server argument.
s_q="$(line_x "${SETUP}" "  if (\$server.Contains('\"')) {")"
s_empty="$(line_x "${SETUP}" '  if (-not $enrollCode -or -not $server) {')"
s_arg="$(line_x "${SETUP}" '  $arg = "-NoProfile -ExecutionPolicy Bypass -File `"$enroll`" -Server `"$server`""')"
if before "${s_empty}" "${s_q}" && before "${s_q}" "${s_arg}" \
  && sed -n "$((s_q + 1)),$((s_q + 5))p" "${SETUP}" | grep -qF 'double quote' \
  && [[ "$(sed -n "$((s_q + 1)),$((s_q + 6))p" "${SETUP}" | grep -nxF '    return' | head -1 | cut -d: -f1)" != "" ]]; then
  ok "Setup wizard: a server with a double quote is refused (message, return) before the enrol command line is built"
else
  fail "Setup-SWG-Agent.ps1: after the empty check, if (\$server.Contains('\"')) { MessageBox '... double quote ...'; return } before \$arg (empty=${s_empty} quote=${s_q} arg=${s_arg})"
fi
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
say(set(hidden.split(";")) == {"ENROLLCODE", "SwgEnroll", "SwgPrecheck"},
    "MsiHiddenProperties = ENROLLCODE;SwgEnroll;SwgPrecheck: the code and the CustomActionData built from it (and SERVER's copy) never reach the log (got %r)" % hidden)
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
# P3 M3 (W6F run 4): a refused or failed enrolment gave a 1603 with no reason in the MSI log. The action
# now writes one line saying why, through SwgLog only (Session.Message, msiMessageTypeError / Info);
# its text is fixed, the server (after the address check) or an exit code: never d[0] or the data.
# Review R2 (P4, consequent pin change): SwgLog takes the action name; SwgEnroll's calls pass none and keep
# the 'SwgEnroll: ' prefix, SwgPrecheck's pass "SwgPrecheck".
say(body.count("Session.Message(") == 1 and "Session.Log" not in body and "WScript.Echo" not in body
    and re.search(r"function SwgLog\(type, text, action\) \{[^}]*Session\.Message\(type, rec\);\s*\}", body) is not None
    and 'rec.StringData(1) = (action || "SwgEnroll") + ": " + text;' in body,
    "JScript: writes to the MSI log only through SwgLog (one Session.Message), prefixed with the action name (default SwgEnroll)")
say(re.search(r"^var SWG_MSG_ERROR = 0x01000000;$", body, re.M) is not None
    and re.search(r"^var SWG_MSG_INFO = 0x04000000;$", body, re.M) is not None,
    "JScript: SwgLog types are msiMessageTypeError 0x01000000 and msiMessageTypeInfo 0x04000000")
logs = re.findall(r"SwgLog\((.*?)\);", fb, re.S)
say(not any(re.search(r',\s*"Swg\w+"\s*$', a) for a in logs),
    "JScript: SwgEnroll's SwgLog calls pass no action name (its lines stay 'SwgEnroll: ...')")
say(len(re.findall(r"SwgLog\(", body.split("function SwgPrecheck()", 1)[-1].split("function SwgEnroll()", 1)[0])) >= 5
    and all(re.search(r',\s*"SwgPrecheck"\s*$', a) for a in re.findall(r"SwgLog\((.*?)\);", body.split("function SwgPrecheck()", 1)[-1].split("function SwgEnroll()", 1)[0], re.S)),
    "JScript: every SwgLog call in SwgPrecheck passes \"SwgPrecheck\" (its lines read 'SwgPrecheck: ...')")
say(len(logs) >= 4 and not any("d[0]" in a or "CustomActionData" in a or re.search(r"\bd\b(?!\[1\])", a) for a in logs),
    "JScript: no SwgLog call names d[0], d or the CustomActionData (%d calls)" % len(logs))
s_form = fb.find("if (!SwgIsEnrolUrl(d[1])) {")
say(-1 < s_q < s_form < fb.find("var sh = new ActiveXObject") and fb[s_form:].split("}", 1)[0].strip().endswith("return 3;")
    and "d[1]" not in fb[s_form:].split("}", 1)[0].split("{", 1)[1],
    "JScript: a SERVER that is not http://<host>:8010 -> refused (return 3) before anything is set or run, without echoing it")
say(re.search(r"return rc == 0 \? 1 : 3;\s*$", fb) is not None,
    "JScript: returns 1 (success) only when Enroll-SWG-Agent.ps1 exits 0, else 3 (fails the install)")
# B2 (W6F run 5b): SwgPrecheck (before SwgInstall) checks SERVER and never touches the code. It sits
# before SwgEnroll in the file (SwgEnroll's body above runs to the end of the file).
pm = re.search(r"function SwgPrecheck\(\) \{(.*?)\n\}\n", body, re.S)
pb = pm.group(1) if pm else ""
say(bool(pb) and body.find("function SwgPrecheck()") < body.find("function SwgEnroll()"),
    "JScript: function SwgPrecheck exists, before SwgEnroll")
say(bool(pb) and "SWG_ENROLL_CODE" not in pb and "Environment(" not in pb and "-Code" not in pb,
    "JScript SwgPrecheck: no code in its data, no environment set, no -Code: nothing can be sent")
p_form = pb.find("if (!SwgIsEnrolUrl(server)) {")
p_info = pb.find("SwgLog(SWG_MSG_INFO")
say(-1 < p_form < p_info < pb.find("var sh = new ActiveXObject") and "server" not in pb[p_form:].split("}", 1)[0].split("{", 1)[1],
    "JScript SwgPrecheck: a SERVER that is not http://<host>:8010 is refused before it is logged or PowerShell runs, without echoing it")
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
  # node equivalent: that one line becomes env.put("X", v) (and must exist exactly once); the same for
  # SwgLog's two record puts rec.StringData(N) = v (Session.Installer.CreateRecord, Session.Message).
  sim="$(node - "${JS}" 2>&1 <<'JSIM'
const fs = require("fs");
const say = (good, msg) => console.log((good ? "ok: " : "FAIL: ") + msg);
const put = 'env("SWG_ENROLL_CODE") = d[0];';
const raw = fs.readFileSync(process.argv[2], "utf8");
say(raw.split(put).length === 2, "JScript sim: exactly one COM put of SWG_ENROLL_CODE");
const recPut = /rec\.StringData\(([01])\) = (.*);/g;
say((raw.match(recPut) || []).length === 2, "JScript sim: exactly two record puts (SwgLog fields 0 and 1)");
const src = raw.replace(put, 'env.put("SWG_ENROLL_CODE", d[0]);').replace(recPut, "rec.put($1, $2);");
const ERR = 0x01000000, INFO = 0x04000000;
const code = "-Zx9_secret-CODE_42";
const ps = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe";
const inst = "C:\\Program Files\\Amastan\\AgentPackage\\";
function run(data, rc, boom, fn) {
  const vars = {}; const runs = [];
  const env = { put: (k, v) => { vars[k] = v; }, Remove: (k) => { delete vars[k]; } };
  const shell = {
    Environment: (scope) => { if (scope !== "PROCESS") throw new Error("scope " + scope); return env; },
    Run: (cmd, style, wait) => { runs.push({ cmd, style, wait, env: vars.SWG_ENROLL_CODE }); if (boom) throw new Error("boom"); return rc; },
  };
  const msgs = [];
  const Session = {
    Property: (n) => (n === "CustomActionData" ? data : ""),
    Installer: { CreateRecord: (n) => { const f = {}; return { n, f, put: (i, v) => { f[i] = String(v); } }; } },
    Message: (type, rec) => { msgs.push({ type, f0: rec.f[0], text: rec.f[1] }); return 1; },
  };
  function ActiveXObject(name) { if (name !== "WScript.Shell") throw new Error(name); return shell; }
  let ret, err;
  try { ret = new Function("Session", "ActiveXObject", src + "\nreturn " + (fn || "SwgEnroll") + "();")(Session, ActiveXObject); } catch (e) { err = e; }
  return { ret, err, runs, msgs, fn: fn || "SwgEnroll", left: Object.prototype.hasOwnProperty.call(vars, "SWG_ENROLL_CODE") };
}
// Every MSI log line: template "[1]" (the text is printed as it is), prefixed, never the code or the data.
const all = [];
const errs = (r) => r.msgs.filter((m) => m.type === ERR);
const data = [code, "http://10.0.0.5:8010", ps, inst].join("|");
const want = '"' + ps + '" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + inst +
  'Enroll-SWG-Agent.ps1" -Server "http://10.0.0.5:8010"';
let r = run(data, 0);
all.push(r);
say(r.msgs.length === 1 && r.msgs[0].type === INFO && r.msgs[0].text.includes("http://10.0.0.5:8010"),
  "JScript sim: success -> one Info line naming the server, no Error line " + JSON.stringify(r.msgs.map((m) => m.text)));
say(r.runs.length === 1 && r.runs[0].cmd === want && !r.runs[0].cmd.includes(code),
  "JScript sim: PowerShell command line is exactly " + want + " (no code)" + (r.runs[0] ? "" : " - not run"));
say(r.runs.length === 1 && r.runs[0].env === code && r.runs[0].style === 0 && r.runs[0].wait === true,
  "JScript sim: SWG_ENROLL_CODE holds the code while PowerShell runs (hidden window, waited for)");
say(r.ret === 1 && !r.left, "JScript sim: exit 0 -> 1 (success), SWG_ENROLL_CODE removed afterwards");
r = run(data, 1);
all.push(r);
say(r.ret === 3 && !r.left, "JScript sim: exit 1 -> 3 (install fails), SWG_ENROLL_CODE removed");
say(errs(r).length === 1 && errs(r)[0].text.includes("enrolment failed: Enroll-SWG-Agent.ps1 exit 1"),
  "JScript sim: exit 1 -> Error line 'enrolment failed: Enroll-SWG-Agent.ps1 exit 1' " + JSON.stringify(errs(r).map((m) => m.text)));
say(errs(r).length === 1 && errs(r)[0].text.includes("The install was stopped; C:\\Windows\\Logs\\Amastan-Agent-Rollback.log lists what was undone")
  && !errs(r)[0].text.includes("rolled back"),
  "JScript sim: exit 1 -> the line says the install was stopped and names the rollback log (no 'rolled back' claim)");
r = run(data, 0, true);
all.push(r);
say(!r.err && r.ret === 3 && !r.left && errs(r).length === 1 && errs(r)[0].text.includes("enrolment failed: PowerShell could not be started"),
  "JScript sim: Run throws -> 3 (install fails) with one Error line saying why, SWG_ENROLL_CODE removed " + JSON.stringify(errs(r).map((m) => m.text)));
// Both failure lines after PowerShell was asked for carry the same caveat: nothing is undone when an agent
// was already installed (upgrade, zip / script install).
const caveat = "The install was stopped; C:\\Windows\\Logs\\Amastan-Agent-Rollback.log lists what was undone (nothing when an agent was already installed).";
say(errs(r).length === 1 && errs(r)[0].text.includes(caveat) && errs(run(data, 1)).every((m) => m.text.includes(caveat)),
  "JScript sim: Run throw and exit N lines both end with the same caveat: " + caveat);
for (const bad of [[code, 'http://x:8010" -Code "y', ps, inst].join("|"), [code, "http://x:8010", ps + '"', inst].join("|"),
  [code, "http://x:8010", ps, 'C:\\Evil" -X "\\'].join("|"), "", "|http://x:8010|" + ps + "|" + inst, code + "|http://x:8010|" + ps, code + "||" + ps + "|" + inst]) {
  r = run(bad, 0);
  all.push(r);
  say(r.ret === 3 && r.runs.length === 0 && !r.left, "JScript sim: CustomActionData " + JSON.stringify(bad.replace(code, "<code>")) + " -> 3, nothing run");
  say(errs(r).length === 1 && /^SwgEnroll: enrolment (refused|not started): /.test(errs(r)[0].text),
    "JScript sim: " + JSON.stringify(bad.replace(code, "<code>")) + " -> one Error line saying why " + JSON.stringify(errs(r).map((m) => m.text)));
}
// P3 M3 (W6F run 4): SERVER = the management address / Admin UI :8080 gave 1603 with no reason. Any
// SERVER that is not http://<host>:8010 is refused here with the reason, before PowerShell runs; a
// SERVER holding the code by mistake (ENROLLCODE and SERVER swapped) is never echoed.
for (const srv of ["http://10.0.0.6:8080", "https://10.0.0.5:8010", "http://10.0.0.5", "http://10.0.0.5:8010/enroll",
  "http://10.0.0.5:8010?x=1", "10.0.0.5:8010", code]) {
  r = run([code, srv, ps, inst].join("|"), 0);
  all.push(r);
  say(r.ret === 3 && r.runs.length === 0 && !r.left && errs(r).length === 1
    && errs(r)[0].text.includes("enrolment refused: SERVER is not the data-plane enrolment address http://<data address>:8010"),
    "JScript sim: SERVER " + JSON.stringify(srv.replace(code, "<code>")) + " -> refused with the reason, nothing run " + JSON.stringify(errs(r).map((m) => m.text.replace(code, "<code>"))));
}
for (const srv of ["http://[fd00::5]:8010", "HTTP://agent-gw.example:8010/", "http://10.0.0.5:8010/"]) {
  r = run([code, srv, ps, inst].join("|"), 0);
  all.push(r);
  say(r.ret === 1 && r.runs.length === 1 && errs(r).length === 0, "JScript sim: SERVER " + srv + " is an enrolment address -> run");
}
// B2 (W6F run 5b): SwgPrecheck, before SwgInstall: server | powershell | folder, never the code.
// PowerShell runs Enroll-SWG-Agent.ps1 -CheckServer (no SWG_ENROLL_CODE); a refusal fails the install.
const pdata = ["http://10.0.0.5:8010", ps, inst].join("|");
const pwant = '"' + ps + '" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + inst +
  'Enroll-SWG-Agent.ps1" -Server "http://10.0.0.5:8010" -CheckServer';
r = run(pdata, 0, false, "SwgPrecheck");
all.push(r);
say(r.ret === 1 && r.runs.length === 1 && r.runs[0].cmd === pwant && r.runs[0].env === undefined && r.runs[0].style === 0 && r.runs[0].wait === true,
  "JScript sim SwgPrecheck: runs exactly " + pwant + " (hidden, waited for, no SWG_ENROLL_CODE) and exit 0 -> 1");
say(r.msgs.length === 1 && r.msgs[0].type === INFO && r.msgs[0].text.includes("http://10.0.0.5:8010"),
  "JScript sim SwgPrecheck: success -> one Info line naming the server " + JSON.stringify(r.msgs.map((m) => m.text)));
const untouched = "the install was stopped before it changed anything";
r = run(pdata, 1, false, "SwgPrecheck");
all.push(r);
say(r.ret === 3 && errs(r).length === 1 && errs(r)[0].text.includes("did not answer as the data-plane enrolment listener")
  && errs(r)[0].text.includes("-CheckServer exit 1") && errs(r)[0].text.includes(untouched) && errs(r)[0].text.includes("Nothing was sent")
  && !errs(r)[0].text.includes("Rollback.log"),
  "JScript sim SwgPrecheck: exit 1 -> 3 with one Error line (not the listener, nothing sent, stopped before any change) " + JSON.stringify(errs(r).map((m) => m.text)));
r = run(pdata, 0, true, "SwgPrecheck");
all.push(r);
say(!r.err && r.ret === 3 && errs(r).length === 1 && errs(r)[0].text.includes("PowerShell could not be started") && errs(r)[0].text.includes(untouched),
  "JScript sim SwgPrecheck: Run throws -> 3 with one Error line " + JSON.stringify(errs(r).map((m) => m.text)));
for (const srv of ["http://10.0.0.6:8080", "https://10.0.0.5:8010", "http://10.0.0.5", "http://10.0.0.5:8010/enroll",
  "http://10.0.0.5:8010?x=1", "10.0.0.5:8010", code]) {
  r = run([srv, ps, inst].join("|"), 0, false, "SwgPrecheck");
  all.push(r);
  say(r.ret === 3 && r.runs.length === 0 && errs(r).length === 1 && errs(r)[0].text.includes(untouched)
    && errs(r)[0].text.includes("enrolment refused: SERVER is not the data-plane enrolment address http://<data address>:8010"),
    "JScript sim SwgPrecheck: SERVER " + JSON.stringify(srv.replace(code, "<code>")) + " -> refused before PowerShell, install stopped " + JSON.stringify(errs(r).map((m) => m.text.replace(code, "<code>"))));
}
// SwgEnroll's data (code first) handed to SwgPrecheck by mistake: refused, nothing run, the code not logged.
for (const bad of [data, "", "http://x:8010|" + ps, 'http://x:8010" -X "|' + ps + "|" + inst, "http://x:8010|" + ps + '"|' + inst,
  "http://x:8010|" + ps + '|C:\\Evil" -X "\\', "|" + ps + "|" + inst]) {
  r = run(bad, 0, false, "SwgPrecheck");
  all.push(r);
  say(r.ret === 3 && r.runs.length === 0 && errs(r).length === 1 && /^SwgPrecheck: (address check (refused|not started)|enrolment refused): /.test(errs(r)[0].text),
    "JScript sim SwgPrecheck: CustomActionData " + JSON.stringify(bad.replace(code, "<code>")) + " -> 3, nothing run, one Error line " + JSON.stringify(errs(r).map((m) => m.text)));
}
const lines = all.flatMap((x) => x.msgs.map((m) => Object.assign({ fn: x.fn }, m)));
// Review R2 (P4): each line names its action: 'SwgEnroll: ...' (unchanged) or 'SwgPrecheck: ...'.
say(lines.length > 0 && lines.every((m) => m.f0 === "[1]" && m.text.startsWith(m.fn + ": ") && (m.type === ERR || m.type === INFO))
  && lines.some((m) => m.fn === "SwgPrecheck") && lines.some((m) => m.fn === "SwgEnroll"),
  "JScript sim: every MSI log line is template [1] + '<its action>: ...' (SwgEnroll / SwgPrecheck), type Error or Info (" + lines.length + " lines)");
say(lines.every((m) => !m.text.includes(code) && !m.text.includes("|")),
  "JScript sim: no MSI log line holds the code or the CustomActionData");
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
