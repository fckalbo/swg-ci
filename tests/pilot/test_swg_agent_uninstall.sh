#!/usr/bin/env bash
# shellcheck disable=SC2016,SC2015
# SC2016: the patterns are literal PowerShell / cmd text ($var, %var%), never expanded here.
# SC2015: "check && ok || fail": ok only prints, so fail runs only when the check fails.
# W6F (P2): Uninstall-SWG-Agent.bat / .ps1 must undo what Install-SWG-Agent.ps1 and the agent add to a
# PC, and only that (finding: the PC kept trusting and routing to the appliance after uninstall).
# Round 2 (review): the .bat never waits in an unattended run (SYSTEM, -NoPause, input not a console);
# an unexpected error still prints the report and exits 1; the user Root store (the agent's CA install
# fallback) and the HKCU\SOFTWARE\AI-SWG intent fallback are undone too.
# Static checks: no cmd.exe or PowerShell on the runner. The live check is on a lab PC (W6F report).
# Every check runs and is reported; the exit code is the number of failures (capped at 1).
# Run: bash tests/pilot/test_swg_agent_uninstall.sh
set -uo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
P="${REPO_ROOT}/scripts/pilot"
BAT="${P}/Uninstall-SWG-Agent.bat"
PS1="${P}/Uninstall-SWG-Agent.ps1"
INST="${P}/Install-SWG-Agent.ps1"
COMMON="${P}/SWG-Agent-Common.ps1"
UPD="${P}/Update-SWG-Agent-InPlace.ps1"
README="${P}/SWG-Agent-Windows-README.txt"
ENFORCER="${REPO_ROOT}/pilot-connector/internal/engine/trust/enforcer.go"
ROTATION="${REPO_ROOT}/pilot-connector/internal/app/ca_rotation.go"
NETWORK="${REPO_ROOT}/pilot-connector/internal/engine/network/platform_windows.go"
DNSGO="${REPO_ROOT}/pilot-connector/internal/engine/dns/platform_windows.go"
CAINST="${REPO_ROOT}/pilot-connector/internal/ca/install_windows.go"
RBI="${REPO_ROOT}/pilot-connector/internal/engine/rbiopen/open_windows.go"
WXS="${REPO_ROOT}/packaging/windows/SWG-Agent.wxs"

failures=0
fail() { printf 'FAIL: %s\n' "$*"; failures=$((failures + 1)); }
ok() { printf 'ok: %s\n' "$*"; }

for f in "${BAT}" "${PS1}" "${INST}" "${COMMON}" "${UPD}" "${README}" "${ENFORCER}" "${ROTATION}" "${NETWORK}" "${DNSGO}" "${CAINST}" "${RBI}"; do
  [[ -f "${f}" ]] || { printf 'FAIL: missing %s\n' "${f}"; exit 1; }
done

# PowerShell without comment lines (a removal named in a comment is not code).
ps_code() { grep -vE '^[[:space:]]*#' "${PS1}"; }
# First line number of a fixed string in a file ("" when absent).
line_of() { grep -nF -- "$2" "$1" | head -1 | cut -d: -f1; }
# Body of a top-level PowerShell function: "function NAME {" .. the first "}" in column 0.
fn_body() {
  awk -v name="$2" '
    !on && index($0, "function " name " {") == 1 { on = 1 }
    on { print }
    on && /^}/ { exit }' "$1"
}
# Line number of the first match of an ERE inside a text on stdin ("" when absent).
first_re() { grep -nE -- "$1" | head -1 | cut -d: -f1; }
before() { [[ -n "$1" && -n "$2" ]] && (($1 < $2)); }

# --- 1. The .bat forwards its arguments and returns the .ps1 exit code ----------------------------
# Finding: line 3 dropped -PurgeState; the .ps1 deleted the folder the .bat ran from, so cmd could
# not read the next line and exited 1 ("The system cannot find the path specified") after a success.
ps_ln="$(grep -nE '^powershell\.exe ' "${BAT}" | head -1 | cut -d: -f1)"
if grep -qE '^powershell\.exe .*-File "[^"]*Uninstall-SWG-Agent\.ps1" %\*[[:space:]]*$' "${BAT}"; then
  ok ".bat forwards all its arguments (%*) to the .ps1"
else
  fail ".bat must pass %* to Uninstall-SWG-Agent.ps1 (-PurgeState was dropped)"
fi

guard_ln="$(line_of "${BAT}" 'if /i not "%~nx0"=="Uninstall-SWG-Agent-run.bat" (')"
copy_ln="$(line_of "${BAT}" 'copy /y "%~f0" "%TEMP%\Uninstall-SWG-Agent-run.bat" >nul || exit /b 1')"
chain_ln="$(grep -nE '^[[:space:]]+"%TEMP%\\Uninstall-SWG-Agent-run\.bat" %\*[[:space:]]*$' "${BAT}" | head -1 | cut -d: -f1)"
if before "${guard_ln}" "${copy_ln}" && before "${copy_ln}" "${chain_ln}" && before "${chain_ln}" "${ps_ln}"; then
  ok ".bat re-runs from a copy in %TEMP% before the .ps1 deletes the install folder"
else
  fail ".bat must hand over to a %TEMP% copy (guard/copy/chain) before running the .ps1 (guard=${guard_ln} copy=${copy_ln} chain=${chain_ln} ps=${ps_ln})"
fi
if grep -qiE '^[[:space:]]*call[[:space:]]' "${BAT}"; then
  fail ".bat must hand over without CALL (CALL returns to the deleted file)"
else
  ok ".bat hands over without CALL (cmd never reads the original file again)"
fi

rc_var=""
if [[ -n "${ps_ln}" ]]; then
  rc_var="$(sed -n "$((ps_ln + 1))p" "${BAT}" | sed -nE 's/^set "([A-Za-z_]+)=%errorlevel%"[[:space:]]*$/\1/p')"
fi
last_line="$(grep -vE '^[[:space:]]*$' "${BAT}" | tail -1 | tr -d '\r')"
if [[ -n "${rc_var}" && "${last_line}" == "exit /b %${rc_var}%" ]]; then
  ok ".bat keeps the .ps1 exit code and ends with exit /b %${rc_var}%"
else
  fail ".bat must save %errorlevel% right after the .ps1 and end with exit /b of it (rc_var='${rc_var}' last='${last_line}')"
fi

# Round 2 (P2): a wait after a failure hung unattended runs (Intune / GPO startup / RMM as SYSTEM, or
# input that is not a console). The only wait is a bounded "timeout" (it gives up at once on redirected
# input), behind one flag that is cleared on success, for SYSTEM and for -NoPause.
bat_code="$(grep -vE '^[[:space:]]*(::|@echo |rem[[:space:]])' "${BAT}" | tr -d '\r')"
if grep -qiE '(^|[[:space:]&|(])pause([[:space:]]|$)' <<<"${bat_code}"; then
  fail ".bat must not use pause (it waits for ever when nobody is at the console)"
else
  ok ".bat has no unbounded pause"
fi
waits="$(grep -ciE '(^|[[:space:]&|(])timeout[[:space:]]' <<<"${bat_code}")"
wait_line="$(grep -iE '(^|[[:space:]&|(])timeout[[:space:]]' <<<"${bat_code}" | head -1)"
wait_var="$(sed -nE 's/^if defined ([A-Za-z_]+) timeout \/t ([0-9]+)( 2>nul)?[[:space:]]*$/\1/p' <<<"${wait_line}")"
wait_s="$(sed -nE 's/^if defined ([A-Za-z_]+) timeout \/t ([0-9]+)( 2>nul)?[[:space:]]*$/\2/p' <<<"${wait_line}")"
if [[ "${waits}" == 1 && -n "${wait_var}" && -n "${wait_s}" ]] && ((wait_s > 0 && wait_s <= 900)); then
  ok ".bat waits at most ${wait_s}s, only while %${wait_var}% is set"
else
  fail ".bat must wait once, as: if defined VAR timeout /t N (N <= 900) (waits=${waits} line='${wait_line}')"
fi
w_set="$(grep -nxF "set \"${wait_var:-NONE}=1\"" <<<"${bat_code}" | head -1 | cut -d: -f1)"
w_at="$(grep -niE '(^|[[:space:]&|(])timeout[[:space:]]' <<<"${bat_code}" | head -1 | cut -d: -f1)"
for rule in "if \"%${rc_var:-NONE}%\"==\"0\" set \"${wait_var:-NONE}=\"" \
  "if /i \"%USERNAME%\"==\"%COMPUTERNAME%\$\" set \"${wait_var:-NONE}=\""; do
  r_at="$(grep -nxF -- "${rule}" <<<"${bat_code}" | head -1 | cut -d: -f1)"
  if before "${w_set}" "${r_at}" && before "${r_at}" "${w_at}"; then
    ok ".bat does not wait when: ${rule}"
  else
    fail ".bat must clear the wait flag before waiting: ${rule} (set=${w_set} rule=${r_at} wait=${w_at})"
  fi
done
np_at="$(grep -nE "^for %%([A-Za-z]) in \(%\*\) do if /i \"%%~\\1\"==\"-NoPause\" set \"${wait_var:-NONE}=\"\$" <<<"${bat_code}" | head -1 | cut -d: -f1)"
if before "${w_set}" "${np_at}" && before "${np_at}" "${w_at}"; then
  ok ".bat does not wait when -NoPause is among its arguments"
else
  fail ".bat must clear the wait flag when an argument is -NoPause (set=${w_set} nopause=${np_at} wait=${w_at})"
fi
# %* reaches the .ps1 too, so the .ps1 must accept -NoPause, and never wait itself.
if grep -qE '^[[:space:]]*\[switch\]\$NoPause,?[[:space:]]*$' "${PS1}"; then
  ok ".ps1 accepts -NoPause (the .bat forwards it)"
else
  fail ".ps1 must declare [switch]\$NoPause: the .bat forwards %* and PowerShell rejects an unknown parameter"
fi
if ps_code | grep -qiE 'Read-Host|ReadKey|(^|[[:space:]])pause([[:space:]]|$)'; then
  fail ".ps1 must never wait for a key (the MSI runs it as SYSTEM)"
else
  ok ".ps1 never waits for a key"
fi
bat_notes="$(grep -E '^::' "${BAT}")"
if grep -qF -- '-NoPause' <<<"${bat_notes}" && grep -qF 'SYSTEM' <<<"${bat_notes}" && grep -qiF 'limit' <<<"${bat_notes}"; then
  ok ".bat comment explains the wait rule (-NoPause, SYSTEM) and its limit"
else
  fail ".bat comment must explain when it waits (-NoPause, SYSTEM) and the limit of that rule"
fi

# --- 2. -PurgeState keeps its meaning (state kept by default) -------------------------------------
if grep -qE '^[[:space:]]*\[switch\]\$PurgeState,?[[:space:]]*$' "${PS1}"; then
  ok "-PurgeState is a switch with no default (state kept unless asked)"
else
  fail "-PurgeState must stay a plain [switch] (default off)"
fi
purge_block="$(awk '/^if \(\$PurgeState\) \{/{on=1} on{print} on&&/^}/{exit}' "${PS1}")"
if [[ "$(ps_code | grep -cF 'Remove-Item -LiteralPath $stateDir')" == 1 ]] \
  && grep -qF 'Remove-Item -LiteralPath $stateDir' <<<"${purge_block}"; then
  ok "the state folder is removed only under if (\$PurgeState)"
else
  fail "the state folder must be removed once, inside if (\$PurgeState) { ... }"
fi
grep -qF 'run with -PurgeState to remove' "${PS1}" \
  && ok "a kept state folder is printed as left" \
  || fail "a kept state folder must be printed as left (with the -PurgeState hint)"

# --- 3. Root CA: only certificates this install's files name, by thumbprint -----------------------
root_files="$(awk '/^\$rootFiles = @\(/{on=1} on{print} on&&/^\)/{exit}' "${PS1}")"
# The bundle CA the installer trusts (certutil -addstore Root $ca, install-ca --system).
grep -qF "\$ca = Join-Path \$dir 'ca.crt'" "${INST}" || fail "installer marker \$ca = Join-Path \$dir 'ca.crt' moved"
grep -qF "(Join-Path \$dir 'ca.crt')" <<<"${root_files}" \
  && ok "Root: the bundle CA (install folder ca.crt) is identified" \
  || fail "Root: \$rootFiles must hold (Join-Path \$dir 'ca.crt')"
# The CAs the agent installs itself, from the Go source of truth.
agent_ca_files=()
for c in NextCAFile InterceptionCAFile NextInterceptionCAFile; do
  n="$(sed -nE "s/^const ${c} = \"([^\"]+)\"$/\1/p" "${ENFORCER}")"
  [[ -n "${n}" ]] && agent_ca_files+=("${n}") || fail "enforcer.go: const ${c} not found"
done
n="$(grep -oE 'filepath\.Join\(state\.Dir\(\), "[^"]+\.crt"\)' "${ROTATION}" | head -1 | sed -nE 's/.*"([^"]+)"\)$/\1/p')"
[[ -n "${n}" ]] && agent_ca_files+=("${n}") || fail "ca_rotation.go: promoted CA file not found"
for n in "${agent_ca_files[@]}"; do
  if grep -qF "(Join-Path \$stateDir '${n}')" <<<"${root_files}"; then
    ok "Root: the agent CA file ${n} is identified"
  else
    fail "Root: \$rootFiles must hold (Join-Path \$stateDir '${n}') (agent installs it in Root)"
  fi
done

thumbs_ln="$(line_of "${PS1}" '$rootThumbs = @(Get-SWGPemThumbprints -Paths $rootFiles)')"
leaf_ln="$(line_of "${PS1}" "\$leafThumbs = @(Get-SWGPemThumbprints -Paths @((Join-Path \$dir 'codesign-leaf.crt')))")"
dir_rm_ln="$(line_of "${PS1}" 'Remove-Item -LiteralPath $dir -Recurse -Force')"
state_rm_ln="$(line_of "${PS1}" 'Remove-Item -LiteralPath $stateDir -Recurse -Force')"
if before "${thumbs_ln}" "${dir_rm_ln}" && before "${thumbs_ln}" "${state_rm_ln}" \
  && before "${leaf_ln}" "${dir_rm_ln}"; then
  ok "certificate thumbprints are read before the install and state folders are deleted"
else
  fail "thumbprints must be read before the folders go (root=${thumbs_ln} leaf=${leaf_ln} dir_rm=${dir_rm_ln} state_rm=${state_rm_ln})"
fi

rm_cert="$(fn_body "${PS1}" Remove-SWGMachineCert)"
if grep -qF "[ValidatePattern('^[0-9A-Fa-f]{40}\$')][string]\$Thumbprint" <<<"${rm_cert}" \
  && grep -qF '$key = "HKLM:\SOFTWARE\Microsoft\SystemCertificates\$Store\Certificates\$Thumbprint"' <<<"${rm_cert}" \
  && grep -qF 'Remove-Item -LiteralPath $key' <<<"${rm_cert}" \
  && [[ "$(grep -cE 'Remove-Item|delstore' <<<"${rm_cert}")" == 1 ]]; then
  ok "certificates are removed by SHA-1 thumbprint from the machine registry store only"
else
  fail "Remove-SWGMachineCert must delete only HKLM\\SOFTWARE\\Microsoft\\SystemCertificates\\<Store>\\Certificates\\<40-hex thumbprint>"
fi
if ps_code | grep -qiE 'delstore|Cert:.*Remove-Item|Remove-Item.*Cert:|\|[[:space:]]*Remove-Item'; then
  fail "no certificate may be removed by name, by store dump or through Cert:\\ (only by thumbprint)"
else
  ok "no removal by subject name, store enumeration or Cert:\\ path"
fi
left_body="$(fn_body "${PS1}" Add-SWGCertsLeft)"
if [[ -n "${left_body}" ]] && ! grep -qE 'Remove-|delstore' <<<"${left_body}"; then
  ok "appliance-named certificates no file names are only listed as left"
else
  fail "Add-SWGCertsLeft must exist and only list (never remove)"
fi

# Every store the installer or the in-place update adds to is undone, from its own thumbprint list.
stores="$(grep -hoE 'certutil -addstore( -f)? [A-Za-z]+' "${INST}" "${UPD}" | awk '{print $NF}' | sort -u)"
[[ -n "${stores}" ]] || fail "no certutil -addstore found in the installer"
for s in ${stores}; do
  if ps_code | grep -qiF "Remove-SWGMachineCert -Store '${s}'"; then
    ok "store ${s} (installer certutil -addstore) is undone"
  else
    fail "store ${s}: the installer adds to it, the uninstaller never removes from it"
  fi
done
ps_code | grep -qF "foreach (\$t in \$rootThumbs) { Remove-SWGMachineCert -Store 'Root' -Thumbprint \$t }" \
  && ok "Root removals come only from \$rootThumbs" \
  || fail "Root removals must iterate \$rootThumbs only"
ps_code | grep -qF "foreach (\$t in \$leafThumbs) { Remove-SWGMachineCert -Store 'TrustedPublisher' -Thumbprint \$t }" \
  && ok "TrustedPublisher removals come only from the install folder codesign-leaf.crt" \
  || fail "TrustedPublisher removals must iterate \$leafThumbs (codesign-leaf.crt) only"
[[ -n "${leaf_ln}" ]] || fail "TrustedPublisher: \$leafThumbs must come from (Join-Path \$dir 'codesign-leaf.crt')"
grep -qF "Join-Path \$dir 'codesign-leaf.crt'" "${INST}" || fail "installer marker codesign-leaf.crt moved"

# Round 2 (P3): the agent's CA install falls back to the user Root store (certutil -addstore -user
# Root) of whoever ran it. Undo that from each loaded user hive: the same thumbprints, nothing else.
grep -qF '"certutil", "-addstore", "-user", "Root"' "${CAINST}" || fail "agent marker: install_windows.go -user Root fallback moved"
urm="$(fn_body "${PS1}" Remove-SWGUserRootCert)"
if grep -qF "[ValidatePattern('^[0-9A-Fa-f]{40}\$')][string]\$Thumbprint" <<<"${urm}" \
  && grep -qF "[ValidatePattern('^S-1-(5-18|5-21-[0-9-]+|12-1-[0-9-]+)\$')][string]\$Sid" <<<"${urm}" \
  && grep -qF '$key = "Registry::HKEY_USERS\$Sid\Software\Microsoft\SystemCertificates\Root\Certificates\$Thumbprint"' <<<"${urm}" \
  && grep -qF 'Remove-Item -LiteralPath $key' <<<"${urm}" \
  && [[ "$(grep -cE 'Remove-Item|delstore' <<<"${urm}")" == 1 ]]; then
  ok "user Root: removed by SHA-1 thumbprint from HKU\\<sid>\\...\\SystemCertificates\\Root\\Certificates only"
else
  fail "Remove-SWGUserRootCert must delete only HKU\\<user SID>\\Software\\Microsoft\\SystemCertificates\\Root\\Certificates\\<40-hex thumbprint>"
fi
u_call="foreach (\$t in \$rootThumbs) { Remove-SWGUserRootCert -Sid \$sid -Thumbprint \$t }"
u_calls="$(ps_code | grep -cF 'Remove-SWGUserRootCert -')"
u_outer="$(ps_code | sed -E 's/^[[:space:]]+//' | grep -B1 -xF -- "${u_call}" | head -1)"
if [[ "${u_calls}" == 1 && "${u_outer}" == 'foreach ($sid in $sids) {' ]]; then
  ok "user Root removals come only from \$rootThumbs, in each loaded user hive (\$sids)"
else
  fail "user Root removals must be: foreach (\$sid in \$sids) { ${u_call} } and nothing else (calls=${u_calls} outer='${u_outer}')"
fi
uleft="$(fn_body "${PS1}" Add-SWGUserRootCertsLeft)"
if [[ -n "${uleft}" ]] && ! grep -qE 'Remove-|delstore' <<<"${uleft}" \
  && grep -qF '\Software\Microsoft\SystemCertificates\Root\Certificates' <<<"${uleft}" \
  && ps_code | grep -qxF 'Add-SWGUserRootCertsLeft -Sids $sids -Ours $rootThumbs'; then
  ok "user Root: appliance-named certificates no file names are only listed as left"
else
  fail "Add-SWGUserRootCertsLeft must list (never remove) appliance-named user Root certificates not in \$rootThumbs"
fi

# --- 4. WinHTTP: reset only while it still points at a value the agent writes ---------------------
grep -qF 'netsh winhttp set proxy $proxy $override' "${COMMON}" || fail "installer marker netsh winhttp set proxy moved"
grep -qF 'SOFTWARE\Policies\AI-SWG\Network' "${NETWORK}" && grep -qF '_ = key.SetStringValue("ProxyServer", proxy)' "${NETWORK}" \
  || fail "agent marker: writeMachineDirectIntent ProxyServer moved"
resets="$(ps_code | grep -cF 'winhttp reset proxy')"
win_body="$(fn_body "${PS1}" Reset-SWGWinHttpProxyIfAgent)"
w_guard="$(first_re '^[[:space:]]+if \(-not \(Test-SWGWinHttpProxyIs -Lines \$lines -Proxies \$Proxies\)\) \{' <<<"${win_body}")"
w_ret="$(first_re '^[[:space:]]+return[[:space:]]*$' <<<"${win_body}")"
w_reset="$(first_re 'winhttp reset proxy' <<<"${win_body}")"
if [[ "${resets}" == 1 ]] && before "${w_guard}" "${w_ret}" && before "${w_ret}" "${w_reset}"; then
  ok "netsh winhttp reset proxy runs once, only after the agent-value check"
else
  fail "WinHTTP reset must be conditional (resets=${resets} guard=${w_guard} return=${w_ret} reset=${w_reset})"
fi
prox_body="$(fn_body "${PS1}" Get-SWGAgentProxies)"
if grep -qF "'{0}:{1}' -f \$script:SWGDefaultGateway, \$script:SWGDefaultGatewayPort" <<<"${prox_body}" \
  && grep -qF "'HKLM:\SOFTWARE\Policies\AI-SWG\Network'" <<<"${prox_body}" \
  && grep -qF '$intent.ProxyServer' <<<"${prox_body}"; then
  ok "agent proxy values = installer gateway (Common.ps1) + the agent's recorded ProxyServer"
else
  fail "Get-SWGAgentProxies must return the installer gateway and HKLM:\\SOFTWARE\\Policies\\AI-SWG\\Network ProxyServer"
fi
before "$(line_of "${PS1}" '$agentProxies = @(Get-SWGAgentProxies')" \
  "$(line_of "${PS1}" "Remove-Item -LiteralPath 'HKLM:\SOFTWARE\Policies\AI-SWG'")" \
  && ok "agent proxy values are read before the agent policy key is removed" \
  || fail "\$agentProxies must be read before HKLM:\\SOFTWARE\\Policies\\AI-SWG is removed"

# Round 2 (P3): writeMachineDirectIntent (and the PAC / DNS intent) fall back to HKCU\SOFTWARE\AI-SWG\...
# when the HKLM Policies key cannot be written. That ProxyServer is an agent value too (read from each
# loaded hive before anything is deleted), and the key is the agent's: removed like the Policies key.
go_fallback() { awk -v f="$2" 'index($0, "func " f "(") == 1 {on = 1} on {print} on && /^}/ {exit}' "$1" \
  | grep -A1 -F 'registry.CURRENT_USER,' | grep -oE '`[^`]+`' | tr -d '`' | head -1; }
net_fb="$(go_fallback "${NETWORK}" writeMachineDirectIntent)"
dns_fb="$(go_fallback "${DNSGO}" applyWinDNS)"
[[ -n "${net_fb}" ]] || fail "agent marker: writeMachineDirectIntent HKCU fallback not found"
[[ -n "${dns_fb}" ]] || fail "agent marker: applyWinDNS HKCU fallback not found"
if [[ -n "${net_fb}" ]] && grep -qF "\"Registry::HKEY_USERS\\\$sid\\${net_fb}\"" <<<"${prox_body}" \
  && grep -qE '^[[:space:]]*param\(\[string\[\]\]\$Sids\)' <<<"${prox_body}"; then
  ok "agent proxy values include the HKCU fallback ProxyServer of each loaded hive (${net_fb})"
else
  fail "Get-SWGAgentProxies must also read \"Registry::HKEY_USERS\\\$sid\\${net_fb}\" ProxyServer for each SID"
fi
sids_ln="$(line_of "${PS1}" '$sids = @(Get-SWGUserHiveSids)')"
ap_ln="$(line_of "${PS1}" '$agentProxies = @(Get-SWGAgentProxies -Sids $sids)')"
main_ln="$(line_of "${PS1}" '$dir = Get-SWGInstallDir')"
first_change="$(awk -v s="${main_ln:-0}" 'NR > s && !/^[[:space:]]*#/ && /(Remove-|Stop-Process|Unregister-|sc\.exe|netsh|Set-ItemProperty|SetEnvironmentVariable)/ {print NR; exit}' "${PS1}")"
if before "${sids_ln}" "${ap_ln}" && before "${ap_ln}" "${first_change}" && before "${thumbs_ln}" "${first_change}" \
  && before "${leaf_ln}" "${first_change}"; then
  ok "user hives, agent proxy values and thumbprints are all read before the first change (line ${first_change})"
else
  fail "read \$sids, then \$agentProxies (with -Sids), thumbprints, before any change (sids=${sids_ln} proxies=${ap_ln} root=${thumbs_ln} leaf=${leaf_ln} first change=${first_change})"
fi
u_key="$(ps_code | sed -nE 's/^[[:space:]]*\$userKey = "Registry::HKEY_USERS\\\$sid\\([^"]+)"[[:space:]]*$/\1/p' | head -1)"
u_rm_ln="$(line_of "${PS1}" 'Remove-Item -LiteralPath $userKey -Recurse -Force')"
covered=1
for fb in "${net_fb}" "${dns_fb}"; do
  [[ -n "${fb}" && -n "${u_key}" ]] && [[ "${fb}" == "${u_key}" || "${fb}" == "${u_key}\\"* ]] || covered=0
done
if ((covered)) && [[ "${u_key}" == *AI-SWG* ]] && [[ -n "${u_rm_ln}" ]] && before "${ap_ln}" "${u_rm_ln}"; then
  ok "the HKCU fallback key (${u_key}) is removed in each loaded hive, after its ProxyServer is read"
else
  fail "HKU\\<sid>\\${net_fb} and \\${dns_fb} must be removed (\$userKey = \"Registry::HKEY_USERS\\\$sid\\...AI-SWG...\" + Remove-Item) after \$agentProxies (key='${u_key}' rm=${u_rm_ln})"
fi

# --- 5. Per-user and policy proxy keys: only the values the agent wrote --------------------------
set_proxy="$(fn_body "${COMMON}" Set-SWGProxyForUserAndMachine)"
mapfile -t inst_keys < <(grep -oE "\-KeyPath '(HKLM|HKCU):[^']+'" <<<"${set_proxy}" | sed -E "s/^-KeyPath '//; s/'$//")
[[ "${#inst_keys[@]}" -ge 4 ]] || fail "Set-SWGProxyForUserAndMachine key list not found (${#inst_keys[@]})"
undo_calls="$(ps_code | grep -F 'Undo-SWGProxyOnKey -KeyPath')"
for k in "${inst_keys[@]}"; do
  case "${k}" in
    HKLM:*) want="'${k}'" ;;
    HKCU:*) want="\"Registry::HKEY_USERS\\\$sid${k#HKCU:}\"" ;;
  esac
  if grep -qF -- "${want}" <<<"${undo_calls}"; then
    ok "proxy key undone: ${want}"
  else
    fail "proxy key the installer writes is never undone: ${want}"
  fi
done
pol_calls="$(grep -cF 'Policies' <<<"${undo_calls}")"
pol_flag="$(grep -F 'Policies' <<<"${undo_calls}" | grep -cE -- ' -Policy[[:space:]]*$')"
if [[ "${pol_calls}" -ge 2 && "${pol_calls}" == "${pol_flag}" ]]; then
  ok "Policies keys are undone with -Policy (values removed, never set to 0)"
else
  fail "Policies keys must be undone with -Policy (calls=${pol_calls} with -Policy=${pol_flag})"
fi
sid_body="$(fn_body "${PS1}" Get-SWGUserHiveSids)"
grep -qF "'Registry::HKEY_USERS'" <<<"${sid_body}" && grep -qF '5-21-' <<<"${sid_body}" && grep -qF '5-18' <<<"${sid_body}" \
  && grep -qF '12-1-' <<<"${sid_body}" \
  && ok "every loaded user hive (S-1-5-21-*, Entra ID S-1-12-1-*, SYSTEM) is visited" \
  || fail "Get-SWGUserHiveSids must enumerate HKEY_USERS (S-1-5-21-*, Entra ID S-1-12-1-*, S-1-5-18)"
undo_body="$(fn_body "${PS1}" Undo-SWGProxyOnKey)"
u_guard="$(first_re '^[[:space:]]+if \(\$Proxies -notcontains \$server\) \{' <<<"${undo_body}")"
u_ret="$(first_re '^[[:space:]]+return[[:space:]]*$' <<<"${undo_body}")"
u_write="$(first_re '(Remove|Set)-ItemProperty' <<<"${undo_body}")"
if before "${u_guard}" "${u_write}" && before "${u_ret}" "${u_write}"; then
  ok "a proxy key is changed only when its ProxyServer is one of the agent's values"
else
  fail "Undo-SWGProxyOnKey must check ProxyServer against the agent values before any change (guard=${u_guard} return=${u_ret} write=${u_write})"
fi
mapfile -t written < <(fn_body "${COMMON}" Set-SWGProxyOnKey | grep -oE 'Set-ItemProperty -Path \$KeyPath -Name [A-Za-z]+' | awk '{print $NF}' | sort -u)
mapfile -t touched < <(grep -oE '(Remove|Set)-ItemProperty -LiteralPath \$KeyPath -Name [A-Za-z]+' <<<"${undo_body}" | awk '{print $NF}' | sort -u)
[[ "${#written[@]}" -ge 4 ]] || fail "Set-SWGProxyOnKey value list not found"
for v in "${written[@]}"; do
  printf '%s\n' "${touched[@]}" | grep -qx "${v}" && ok "proxy value undone: ${v}" || fail "proxy value the installer writes is never undone: ${v}"
done
for v in "${touched[@]}"; do
  printf '%s\n' "${written[@]}" | grep -qx "${v}" || fail "Undo-SWGProxyOnKey touches ${v}, which the installer never writes"
done

# --- 6. Scheduled tasks: the product's, never the lab's ------------------------------------------
product_tasks=()
t="$(sed -nE "s/^[[:space:]]*\\\$task = '([^']+)'$/\1/p" "${COMMON}" | head -1)"; product_tasks+=("${t}")
t="$(sed -nE "s/^\\\$proxyTask = '([^']+)'$/\1/p" "${INST}" | head -1)"; product_tasks+=("${t}")
t="$(grep -oE "Register-ScheduledTask -TaskName '[^']+'" "${RBI}" | head -1 | sed -E "s/.*'([^']+)'$/\1/")"; product_tasks+=("${t}")
task_list="$(ps_code | grep -E '^\$productTasks = @\(')"
for t in "${product_tasks[@]}"; do
  if [[ -n "${t}" ]] && grep -qF "'${t}'" <<<"${task_list}"; then
    ok "product scheduled task removed: ${t}"
  else
    fail "product scheduled task not removed: '${t}' (Common.ps1 / Install-SWG-Agent.ps1 / rbiopen/open_windows.go)"
  fi
done
grep -qF '"SWG Agent Tray $(' "${COMMON}" || fail "installer marker 'SWG Agent Tray <user>' moved"
ps_code | grep -qF "(\$productTasks -contains \$_.TaskName) -or (\$_.TaskName -like 'SWG Agent Tray*')" \
  && ok "tasks matched by exact product name, plus the per-user 'SWG Agent Tray <user>'" \
  || fail "tasks must be matched exactly (\$productTasks -contains) plus 'SWG Agent Tray*'"
lab_hits=0
for lab in 'SWG-Tray-Now' 'SWGOpenKasm' 'SWGStartTray' 'SWG-RBI-Launch2' 'SWG Lab Share' 'SWG-RBI-Launch*'; do
  if ps_code | grep -qF -- "${lab}"; then
    fail "lab-only task touched by the product uninstaller: ${lab}"
    lab_hits=$((lab_hits + 1))
  fi
done
((lab_hits == 0)) && ok "lab-only tasks (SWG-Tray-Now, SWGOpenKasm*, SWGStartTray, SWG-RBI-Launch2, SWG Lab Share) are left alone"

# --- 7. Other installer additions, and the report --------------------------------------------------
grep -qF "SetEnvironmentVariable('PILOT_STATE_DIR', \$stateDir, 'Machine')" "${INST}" || fail "installer marker PILOT_STATE_DIR moved"
ps_code | grep -qF "[Environment]::SetEnvironmentVariable('PILOT_STATE_DIR', \$null, 'Machine')" \
  && ok "machine variable PILOT_STATE_DIR is removed" || fail "machine variable PILOT_STATE_DIR the installer sets is never removed"
ps_code | grep -qF '"Registry::HKEY_USERS\$sid\Software\Microsoft\Windows\CurrentVersion\Run"' \
  && ok "per-user Run value SWG-Agent (Register-SWGTrayUserPersistence) is removed" \
  || fail "per-user Run values SWG-Agent the installer writes for each logged-on user are never removed"
report_body="$(fn_body "${PS1}" Write-SWGUninstallReport)"
for s in "Write-Host 'Removed:'" "Write-Host 'Left on this PC:'" "Write-Host 'Could not remove:' -ForegroundColor Red"; do
  grep -qF -- "${s}" <<<"${report_body}" && ok "Write-SWGUninstallReport prints: ${s#Write-Host }" \
    || fail "Write-SWGUninstallReport must print ${s#Write-Host }"
done
# Round 2 (P2): an unexpected error after partial work still prints the report and exits 1.
lists_ln="$(line_of "${PS1}" '$script:Failed = New-Object System.Collections.Generic.List[string]')"
rfn_ln="$(line_of "${PS1}" 'function Write-SWGUninstallReport {')"
trap_ln="$(grep -nE '^trap \{' "${PS1}" | head -1 | cut -d: -f1)"
common_ln="$(grep -nE '^\. \$common[[:space:]]*$' "${PS1}" | head -1 | cut -d: -f1)"
trap_blk="$(awk '/^trap \{/{on=1} on{print} on&&/^}/{exit}' "${PS1}")"
if before "${lists_ln}" "${rfn_ln}" && before "${rfn_ln}" "${trap_ln}" && before "${trap_ln}" "${common_ln}" \
  && grep -qF '$script:Failed.Add(' <<<"${trap_blk}" && grep -qE '^[[:space:]]+Write-SWGUninstallReport[[:space:]]*$' <<<"${trap_blk}" \
  && grep -qE '^[[:space:]]+exit 1[[:space:]]*$' <<<"${trap_blk}"; then
  ok "a script-wide trap records an unexpected error, prints the report and exits 1"
else
  fail "need lists, then Write-SWGUninstallReport, then trap { Failed.Add; Write-SWGUninstallReport; exit 1 }, all before . \$common (lists=${lists_ln} report=${rfn_ln} trap=${trap_ln} common=${common_ln})"
fi
casts="$(ps_code | grep -nE '\[int\][[:space:]]*\$' || true)"
if [[ -z "${casts}" ]]; then
  ok "no [int] cast of a registry value (a non-number would throw half-way)"
else
  fail "registry values must be read without [int] casts (use -as [int]): ${casts//$'\n'/ | }"
fi
fail_blk="$(awk '/^if \(\$script:Failed\.Count -gt 0\) \{/{on=1} on{print} on&&/^}/{exit}' "${PS1}")"
end_report_ln="$(grep -nE '^Write-SWGUninstallReport[[:space:]]*$' "${PS1}" | tail -1 | cut -d: -f1)"
fail_blk_ln="$(grep -nE '^if \(\$script:Failed\.Count -gt 0\) \{' "${PS1}" | head -1 | cut -d: -f1)"
if before "${end_report_ln}" "${fail_blk_ln}" && grep -qE '^[[:space:]]+exit 1$' <<<"${fail_blk}" \
  && [[ "$(grep -vE '^[[:space:]]*$' "${PS1}" | tail -1)" == "exit 0" ]]; then
  ok ".ps1 exits 1 when something could not be removed, 0 otherwise"
else
  fail ".ps1 must exit 1 from the failure block and end with exit 0"
fi

# --- 8. Restricted policy (README), no machine policy change, MSI path, ASCII --------------------
if grep -qF 'Restricted' "${README}" && grep -qF 'Uninstall-SWG-Agent.bat' "${README}" \
  && grep -qiF 'no machine policy is changed' "${README}"; then
  ok "README: run the .bat; the .ps1 alone is blocked by the Restricted policy; no policy change"
else
  fail "README must say to run Uninstall-SWG-Agent.bat (Restricted policy blocks the .ps1 alone; no machine policy change)"
fi
readme_un="$(awk '/^Uninstall$/{on=1} on{print}' "${README}")"
if grep -qF -- '-NoPause' <<<"${readme_un}" && grep -qF 'SYSTEM' <<<"${readme_un}"; then
  ok "README explains when the .bat waits (-NoPause, SYSTEM)"
else
  fail "README Uninstall section must explain the wait rule (-NoPause, SYSTEM) for unattended runs"
fi
if grep -lF 'Set-ExecutionPolicy' "${P}"/*.ps1 "${P}"/*.bat 2>/dev/null | grep -q .; then
  fail "a shipped script changes the execution policy"
else
  ok "no shipped script runs Set-ExecutionPolicy"
fi
grep -qF 'Uninstall-SWG-Agent.ps1' "${WXS}" \
  && ok "the MSI uninstall action runs the same Uninstall-SWG-Agent.ps1" \
  || fail "the MSI uninstall action must run Uninstall-SWG-Agent.ps1"
ascii_hits=0
for f in "${BAT}" "${PS1}"; do
  if LC_ALL=C grep -nP '[^\x00-\x7F]' "${f}" >/dev/null; then
    fail "non-ASCII in ${f##*/} (Windows PowerShell 5.1 / cmd read it in the ANSI code page)"
    ascii_hits=$((ascii_hits + 1))
  fi
done
# The README title predates W6F (UTF-8 dash); its Uninstall section must be ASCII.
if LC_ALL=C grep -qP '[^\x00-\x7F]' <<<"$(awk '/^Uninstall$/{on=1} on{print}' "${README}")"; then
  fail "non-ASCII in the README Uninstall section"
  ascii_hits=$((ascii_hits + 1))
fi
((ascii_hits == 0)) && ok "Uninstall .bat, .ps1 and the README Uninstall section are ASCII"

if ((failures > 0)); then
  printf 'test_swg_agent_uninstall: %d FAILED\n' "${failures}"
  exit 1
fi
echo "test_swg_agent_uninstall: OK"
