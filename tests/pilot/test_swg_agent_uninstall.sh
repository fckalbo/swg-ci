#!/usr/bin/env bash
# shellcheck disable=SC2016,SC2015
# SC2016: the patterns are literal PowerShell / cmd text ($var, %var%), never expanded here.
# SC2015: "check && ok || fail": ok only prints, so fail runs only when the check fails.
# W6F (P2): Uninstall-SWG-Agent.bat / .ps1 must undo what Install-SWG-Agent.ps1 and the agent add to a
# PC, and only that (finding: the PC kept trusting and routing to the appliance after uninstall).
# Round 2 (review): the .bat never waits in an unattended run (SYSTEM, -NoPause, input not a console);
# an unexpected error still prints the report and exits 1; the user Root store (the agent's CA install
# fallback) and the HKCU\SOFTWARE\AI-SWG intent fallback are undone too.
# Round 3 (live, pc02): run as SYSTEM, the hives of users who are not signed in are loaded, get the same
# per-user steps and are unloaded; the WinHTTP proxy is read without netsh text, and direct access is
# not listed as left.
# Round 6 (after the install fix): the agent's proxies come from the gateway the install and the agent
# recorded (appliance.json, runtime-status.json, AI-SWG Network), never a built-in one; no readable
# record -> a proxy still set is "Could not remove".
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
# Round 5: the PowerShell is %SWG_PS% (the 64-bit one, section 10).
ps_ln="$(grep -nE '^"%SWG_PS%" ' "${BAT}" | head -1 | cut -d: -f1)"
if grep -qE '^"%SWG_PS%" .*-File "[^"]*Uninstall-SWG-Agent\.ps1" %\*[[:space:]]*$' "${BAT}"; then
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
# Round 3: -Sid is a user SID, or the temporary name of a not signed-in user's hive (section 9).
if grep -qF "[ValidatePattern('^[0-9A-Fa-f]{40}\$')][string]\$Thumbprint" <<<"${urm}" \
  && grep -qF "[ValidatePattern('^(S-1-(5-18|5-21-[0-9-]+|12-1-[0-9-]+)|AI-SWG-Uninstall-[0-9a-f]{32})\$')][string]\$Sid" <<<"${urm}" \
  && grep -qF '$key = "Registry::HKEY_USERS\$Sid\Software\Microsoft\SystemCertificates\Root\Certificates\$Thumbprint"' <<<"${urm}" \
  && grep -qF 'Remove-Item -LiteralPath $key' <<<"${urm}" \
  && [[ "$(grep -cE 'Remove-Item|delstore' <<<"${urm}")" == 1 ]]; then
  ok "user Root: removed by SHA-1 thumbprint from HKU\\<sid>\\...\\SystemCertificates\\Root\\Certificates only"
else
  fail "Remove-SWGUserRootCert must delete only HKU\\<user SID or AI-SWG-Uninstall-<32 hex>>\\Software\\Microsoft\\SystemCertificates\\Root\\Certificates\\<40-hex thumbprint>"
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
# Round 3: the value is read with Get-SWGWinHttpProxy (section 9), then compared with the agent values.
w_read="$(first_re '^[[:space:]]+\$server = Get-SWGWinHttpProxy[[:space:]]*$' <<<"${win_body}")"
w_guard="$(first_re '^[[:space:]]+if \(\$Proxies -notcontains \$server\) \{' <<<"${win_body}")"
w_ret="$(awk -v g="${w_guard:-999999}" 'NR > g && /^[[:space:]]+return[[:space:]]*$/ {print NR; exit}' <<<"${win_body}")"
w_reset="$(first_re 'winhttp reset proxy' <<<"${win_body}")"
if [[ "${resets}" == 1 ]] && before "${w_read}" "${w_guard}" && before "${w_guard}" "${w_ret}" && before "${w_ret}" "${w_reset}"; then
  ok "netsh winhttp reset proxy runs once, only after the agent-value check"
else
  fail "WinHTTP reset must be conditional (resets=${resets} read=${w_read} guard=${w_guard} return=${w_ret} reset=${w_reset})"
fi
prox_body="$(fn_body "${PS1}" Get-SWGAgentProxies)"
# Round 6 (retarget): the installer gateway comes from appliance.json (section 11), not from
# $script:SWGDefaultGateway.
if grep -qF '$info = Get-SWGApplianceInfo -Dir $installDir' <<<"${prox_body}" \
  && grep -qF "'HKLM:\SOFTWARE\Policies\AI-SWG\Network'" <<<"${prox_body}" \
  && grep -qF '$intent.ProxyServer' <<<"${prox_body}"; then
  ok "agent proxy values = installer gateway (appliance.json) + the agent's recorded ProxyServer"
else
  fail "Get-SWGAgentProxies must return the installer gateway (appliance.json) and HKLM:\\SOFTWARE\\Policies\\AI-SWG\\Network ProxyServer"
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

# --- 9. Round 3 (live, pc02): not signed-in users' hives; WinHTTP without netsh text -------------
# First line number of a fixed string inside a text on stdin ("" when absent).
first_fx() { grep -nF -- "$1" | head -1 | cut -d: -f1; }

# P2 UNINSTALL-OFFLINE-PROFILES: run as SYSTEM (Intune, MSI), the uninstaller only listed the profiles
# of users who were not signed in as "not checked"; their hives kept the agent's proxy (ProxyEnable=1
# in HKCU and HKCU Policies) and Run SWG-Agent. Each such NTUSER.DAT is loaded under a new, unique
# HKEY_USERS name, joins $sids (so exactly the same per-user steps run on it) and is unloaded after.
mount_body="$(fn_body "${PS1}" Mount-SWGOfflineHives)"
# Round 5: ProfileList is read in the 64-bit view (Open-SWGMachineKey, section 10).
if grep -qF "Open-SWGMachineKey -SubKey 'SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList'" <<<"${mount_body}" \
  && grep -qF "if (\$sid -notmatch '^S-1-(5-21-[0-9-]+|12-1-[0-9-]+)\$' -or \$Loaded -contains \$sid) { continue }" <<<"${mount_body}"; then
  ok "not signed-in users: each real-user ProfileList entry (S-1-5-21-*, S-1-12-1-*) whose hive is not loaded"
else
  fail "Mount-SWGOfflineHives must walk ProfileList, real users only (S-1-5-21-*, S-1-12-1-*), and skip loaded hives"
fi
m_nodat="$(first_fx 'if (-not (Test-Path -LiteralPath $dat -PathType Leaf)) {' <<<"${mount_body}")"
m_dat="$(first_fx "\$dat = Join-Path \$path 'NTUSER.DAT'" <<<"${mount_body}")"
m_name="$(first_fx "\$mount = 'AI-SWG-Uninstall-' + [guid]::NewGuid().ToString('N')" <<<"${mount_body}")"
m_load="$(first_fx "\$rc = Invoke-SWGReg -RegArgs @('load', \"HKU\\\$mount\", \$dat)" <<<"${mount_body}")"
m_fail="$(first_fx 'if ($rc -ne 0) {' <<<"${mount_body}")"
m_keep="$(first_fx '$script:SWGMounts += [pscustomobject]@{ Sid = $sid; Path = $path; Mount = $mount }' <<<"${mount_body}")"
if before "${m_dat}" "${m_nodat}" && before "${m_nodat}" "${m_name}" && before "${m_name}" "${m_load}" \
  && before "${m_load}" "${m_fail}" && before "${m_fail}" "${m_keep}"; then
  ok "NTUSER.DAT is loaded under a new AI-SWG-Uninstall-<guid> name, kept for unloading only once loaded"
else
  fail "Mount-SWGOfflineHives: NTUSER.DAT check, unique AI-SWG-Uninstall-<guid> name, reg load, failure branch, then \$script:SWGMounts (dat=${m_dat} nodat=${m_nodat} name=${m_name} load=${m_load} fail=${m_fail} keep=${m_keep})"
fi
m_nodat_blk="$(sed -n "${m_nodat:-1},${m_name:-1}p" <<<"${mount_body}")"
m_fail_blk="$(sed -n "${m_fail:-1},${m_keep:-1}p" <<<"${mount_body}")"
if grep -qF '$script:Left.Add(' <<<"${m_nodat_blk}" && grep -qF '$script:Left.Add(' <<<"${m_fail_blk}" \
  && grep -qF 'could not be loaded' <<<"${m_fail_blk}" && grep -qF '$sid' <<<"${m_fail_blk}" \
  && ! grep -qE 'Remove-|Set-ItemProperty' <<<"${mount_body}"; then
  ok "a profile that cannot be loaded (no NTUSER.DAT, reg load failed) is listed under Left with the reason; loading changes nothing"
else
  fail "Mount-SWGOfflineHives must list a profile it cannot load under Left, naming it and the reason, and change nothing"
fi
mnt_ln="$(line_of "${PS1}" '$sids += @(Mount-SWGOfflineHives -Loaded $sids)')"
if before "${sids_ln}" "${mnt_ln}" && before "${mnt_ln}" "${ap_ln}"; then
  ok "not signed-in users' hives join \$sids before the agent proxy values are read (same rules as loaded hives)"
else
  fail "\$sids += @(Mount-SWGOfflineHives -Loaded \$sids) must come after \$sids is read and before \$agentProxies (sids=${sids_ln} mount=${mnt_ln} proxies=${ap_ln})"
fi
if ps_code | grep -qF 'not checked (user not logged on)'; then
  fail "a not signed-in user's profile must be loaded and cleaned, not only listed as 'not checked'"
else
  ok "no blanket 'not checked (user not logged on)' line any more"
fi

reg_body="$(fn_body "${PS1}" Invoke-SWGReg)"
if grep -qF "\$ErrorActionPreference = 'Continue'" <<<"${reg_body}" && grep -qF '& reg.exe @RegArgs 2>&1 | Out-Null' <<<"${reg_body}" \
  && grep -qF 'return $LASTEXITCODE' <<<"${reg_body}" && [[ "$(ps_code | grep -cF 'reg.exe')" == 1 ]]; then
  ok "reg.exe runs only through Invoke-SWGReg: exit code kept, translated messages dropped, no throw on its stderr"
else
  fail "Invoke-SWGReg must run reg.exe with \$ErrorActionPreference 'Continue', drop its output (2>&1 | Out-Null) and return \$LASTEXITCODE; no other reg.exe call"
fi

dis_body="$(fn_body "${PS1}" Dismount-SWGOfflineHives)"
d_loop="$(first_re '^[[:space:]]+for \(\$try = 1; \$try -le ([2-9]|10) -and \$rc -ne 0; \$try\+\+\) \{' <<<"${dis_body}")"
d_ind="$(sed -n "${d_loop:-0}p" <<<"${dis_body}" | sed -E 's/^([[:space:]]*).*/\1/')"
d_end="$(awk -v s="${d_loop:-999999}" -v ind="${d_ind}" 'NR > s && $0 == ind "}" {print NR; exit}' <<<"${dis_body}")"
d_gc="$(first_fx '[GC]::Collect()' <<<"${dis_body}")"
d_fin="$(first_fx '[GC]::WaitForPendingFinalizers()' <<<"${dis_body}")"
d_unl="$(first_fx "\$rc = Invoke-SWGReg -RegArgs @('unload', \"HKU\\\$(\$m.Mount)\")" <<<"${dis_body}")"
if before "${d_loop}" "${d_gc}" && before "${d_gc}" "${d_fin}" && before "${d_fin}" "${d_unl}" && before "${d_unl}" "${d_end}"; then
  ok "unload: this process's registry handles are released (GC), then reg unload is retried (bounded)"
else
  fail "Dismount-SWGOfflineHives must retry (for \$try = 1; \$try -le N(2-10) -and \$rc -ne 0) [GC]::Collect, WaitForPendingFinalizers, reg unload (loop=${d_loop} gc=${d_gc} fin=${d_fin} unload=${d_unl} end=${d_end})"
fi
d_rel="$(first_fx '$list[$i] = $list[$i].Replace($m.Mount, $m.Sid)' <<<"${dis_body}")"
d_lists="$(first_fx 'foreach ($list in @($script:Removed, $script:Left, $script:Failed)) {' <<<"${dis_body}")"
# Round 4 (CTO): a hive that stays loaded makes the run exit 1 (Could not remove): until it is
# unloaded that user signs in to a temporary profile. The line keeps the reason and tells the
# operator to restart the PC, then run the uninstall again.
d_left="$(grep -nF '$script:Failed.Add(' <<<"${dis_body}" | grep -F 'HKEY_USERS\$($m.Mount)' | head -1 | cut -d: -f1)"
d_leftif="$(awk -v s="${d_rel:-999999}" 'NR > s && /^[[:space:]]+if \(\$rc -ne 0\) \{/ {print NR; exit}' <<<"${dis_body}")"
d_left_txt="$(sed -n "${d_left:-0}p" <<<"${dis_body}")"
if before "${d_lists}" "${d_rel}" && before "${d_rel}" "${d_leftif}" && before "${d_leftif}" "${d_left}" \
  && grep -qF '$m.Path' <<<"$(sed -n "${d_rel:-1}p" <<<"${dis_body}")" && grep -qE '^[[:space:]]+\$script:SWGMounts = @\(\)[[:space:]]*$' <<<"${dis_body}"; then
  ok "Removed / Left / Could not remove lines name the profile (SID, folder); a hive that stays loaded is under Could not remove (exit 1)"
else
  fail "Dismount-SWGOfflineHives must rename the temporary hive to the profile (SID + folder) in all three lists, then put a hive still loaded under Could not remove (\$script:Failed) with its temporary name (lists=${d_lists} relabel=${d_rel} if=${d_leftif} failed=${d_left})"
fi
if ! grep -qF '$script:Left.Add(' <<<"${dis_body}" && grep -qF 'reg unload exit $rc' <<<"${d_left_txt}" \
  && grep -qiF 'temporary profile' <<<"${d_left_txt}" && grep -qiF 'restart the PC' <<<"${d_left_txt}" \
  && grep -qiF 'run this uninstall again' <<<"${d_left_txt}"; then
  ok "a hive still loaded: the reason, the temporary-profile risk, and 'restart the PC, then run this uninstall again'"
else
  fail "the still-loaded line must keep the reason (reg unload exit \$rc), say the user would get a temporary profile, and say: restart the PC, then run this uninstall again; and not be under Left"
fi
dis_ln="$(grep -nE '^Dismount-SWGOfflineHives[[:space:]]*$' "${PS1}" | head -1 | cut -d: -f1)"
dis_n="$(grep -cE '^Dismount-SWGOfflineHives[[:space:]]*$' "${PS1}")"
last_sids="$(awk -v s="${main_ln:-0}" 'NR > s && !/^[[:space:]]*#/ && index($0, "$sids") {n = NR} END {print n}' "${PS1}")"
if [[ "${dis_n}" == 1 ]] && before "${last_sids}" "${dis_ln}" && before "${u_rm_ln}" "${dis_ln}" && before "${dis_ln}" "${dir_rm_ln}"; then
  ok "the hives are unloaded once, after the last per-user step (line ${last_sids}) and before the files go"
else
  fail "Dismount-SWGOfflineHives must run once at top level after the last use of \$sids and before the install folder is removed (dismount=${dis_ln} count=${dis_n} last_sids=${last_sids} userkey=${u_rm_ln} dir=${dir_rm_ln})"
fi
init_ln="$(line_of "${PS1}" '$script:SWGMounts = @()')"
t_if="$(first_re '^[[:space:]]+if \(\$script:SWGMounts\.Count -gt 0\) \{' <<<"${trap_blk}")"
t_dis="$(first_fx 'Dismount-SWGOfflineHives' <<<"${trap_blk}")"
t_rep="$(first_re '^[[:space:]]+Write-SWGUninstallReport[[:space:]]*$' <<<"${trap_blk}")"
if before "${init_ln}" "${trap_ln}" && before "${t_if}" "${t_dis}" && before "${t_dis}" "${t_rep}"; then
  ok "a run that stops early still unloads (or lists) the hives it loaded before it reports"
else
  fail "\$script:SWGMounts = @() must be set before the trap, and the trap must call Dismount-SWGOfflineHives (when any) before Write-SWGUninstallReport (init=${init_ln} trap=${trap_ln} if=${t_if} dismount=${t_dis} report=${t_rep})"
fi
if grep -qiF 'not signed in' <<<"${readme_un}" && ! grep -qF 'whose settings cannot be read' <<<"${readme_un}"; then
  ok "README: profiles of users who are not signed in are cleaned too"
else
  fail "README Uninstall section must say not signed-in users' profiles are loaded and cleaned (no longer 'cannot be read')"
fi
# Round 4: the README says a profile that could not be unloaded fails the run (exit 1), and what to do.
if grep -qF 'could not be unloaded' <<<"${readme_un}" && grep -qiF 'restart the PC, then run' <<<"${readme_un}" \
  && ! grep -qF 'could not be loaded or unloaded' <<<"${readme_un}"; then
  ok "README: a profile that could not be unloaded is under Could not remove: restart the PC, then run it again"
else
  fail "README Uninstall section must say a profile that could not be unloaded is listed under Could not remove (exit 1): restart the PC, then run the uninstall again"
fi

# P4 (live, French pc02): the Left line echoed netsh's translated text, garbled ("ParamA"tres ...
# AccA"s direct"), and listed a direct (no proxy) WinHTTP as left behind. The proxy is read from the
# value netsh writes (WinHttpSettings), never from netsh's text; only the proxy server is printed.
if [[ "$(ps_code | grep -ciF 'winhttp show proxy')" == 0 ]]; then
  ok "no netsh winhttp show proxy text is read, so none is printed"
else
  fail "the uninstaller must not read netsh winhttp show proxy (translated labels; garbled on a French PC)"
fi
get_body="$(fn_body "${PS1}" Get-SWGWinHttpProxy)"
# Round 5: read in the 64-bit view (Open-SWGMachineKey, section 10), not through the HKLM: provider.
if grep -qF "Open-SWGMachineKey -SubKey 'SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\Connections'" <<<"${get_body}" \
  && grep -qF "\$raw = \$key.GetValue('WinHttpSettings')" <<<"${get_body}" \
  && ! grep -qF 'HKLM:' <<<"${get_body}" \
  && grep -qF '[BitConverter]::ToInt32($blob, 8) -band 2' <<<"${get_body}" \
  && grep -qF '[BitConverter]::ToInt32($blob, 12)' <<<"${get_body}" \
  && grep -qF '[System.Text.Encoding]::ASCII.GetString($blob, 16, $len)' <<<"${get_body}" \
  && grep -qE "^[[:space:]]+if \(\\\$null -eq \\\$raw\) \{ return '' \}" <<<"${get_body}" \
  && grep -qE '^[[:space:]]+(if .*\{ )?return \$null( \})?[[:space:]]*$' <<<"${get_body}" \
  && ! grep -qiF 'netsh' <<<"${get_body}"; then
  ok "Get-SWGWinHttpProxy reads WinHttpSettings (flags at 8, length at 12, server at 16): '' = direct, \$null = unknown layout"
else
  fail "Get-SWGWinHttpProxy must read HKLM:\\...\\Internet Settings\\Connections WinHttpSettings (flags at 8, length at 12, ASCII server at 16), '' when absent or direct, \$null on an unknown layout"
fi
w_null="$(first_re '^[[:space:]]+if \(\$null -eq \$server\) \{' <<<"${win_body}")"
w_nullf="$(awk -v s="${w_null:-999999}" 'NR > s && /\$script:Failed\.Add\(/ {print NR; exit}' <<<"${win_body}")"
w_nullr="$(awk -v s="${w_null:-999999}" 'NR > s && /^[[:space:]]+return[[:space:]]*$/ {print NR; exit}' <<<"${win_body}")"
w_direct="$(first_re "^[[:space:]]+if \(\\\$server -eq ''\) \{ return \}[[:space:]]*\$" <<<"${win_body}")"
w_left1="$(first_re '\$script:Left\.Add\(' <<<"${win_body}")"
if before "${w_read}" "${w_null}" && before "${w_null}" "${w_nullf}" && before "${w_nullf}" "${w_nullr}" \
  && before "${w_nullr}" "${w_direct}" && before "${w_direct}" "${w_left1}" && before "${w_direct}" "${w_reset}"; then
  ok "WinHTTP: an unreadable value fails (cannot verify), direct access lists nothing"
else
  fail "Reset-SWGWinHttpProxyIfAgent: \$null -> Failed + return, then if (\$server -eq '') { return } before any Left line (read=${w_read} null=${w_null} failed=${w_nullf} return=${w_nullr} direct=${w_direct} left=${w_left1})"
fi
w_lines="$(grep -E '\$script:(Left|Removed|Failed)\.Add\(' <<<"${win_body}")"
w_after="$(first_re '^[[:space:]]+\$after = Get-SWGWinHttpProxy[[:space:]]*$' <<<"${win_body}")"
w_ok="$(first_re "^[[:space:]]+if \(\\\$after -eq ''\) \{" <<<"${win_body}")"
if grep -qF '$script:Left.Add("WinHTTP proxy $server (not a value the agent writes)")' <<<"${w_lines}" \
  && ! grep -qE '\$(lines|shown)' <<<"${win_body}" \
  && before "${w_reset}" "${w_after}" && before "${w_after}" "${w_ok}"; then
  ok "WinHTTP lines print the proxy value only; reported removed only when it reads back as direct"
else
  fail "Reset-SWGWinHttpProxyIfAgent must print only \$server (no netsh text) and re-read the value after the reset (after=${w_after} ok=${w_ok})"
fi

# --- 10. Round 5 (review 3): 64-bit view, WinHttpSettings bounds and bytes -----------------------
# P2/P3: every bound of the WinHttpSettings parse is required, and the server bytes are checked
# (0x21-0x7E) BEFORE decoding: ASCII.GetString turns a byte above 127 into '?', which would pass a
# check on the decoded text. Each missing line makes the value read as something it is not.
g_short="$(first_fx 'if ($null -eq $blob -or $blob.Length -lt 16) { return $null }' <<<"${get_body}")"
g_len="$(first_fx '$len = [BitConverter]::ToInt32($blob, 12)' <<<"${get_body}")"
g_bound="$(first_fx 'if ($len -lt 0 -or 16 + $len -gt $blob.Length) { return $null }' <<<"${get_body}")"
g_loop="$(first_fx 'for ($i = 16; $i -lt 16 + $len; $i++) {' <<<"${get_body}")"
g_byte="$(first_fx 'if ($blob[$i] -lt 0x21 -or $blob[$i] -gt 0x7E) { return $null }' <<<"${get_body}")"
g_dec="$(first_fx '[System.Text.Encoding]::ASCII.GetString($blob, 16, $len)' <<<"${get_body}")"
if before "${g_short}" "${g_len}" && before "${g_len}" "${g_bound}" && before "${g_bound}" "${g_loop}"; then
  ok "WinHttpSettings: shorter than 16 bytes or a length past the end -> \$null (failure), before any byte is read"
else
  fail "Get-SWGWinHttpProxy must return \$null when the value is under 16 bytes or the length runs past its end, before reading the server (short=${g_short} len=${g_len} bound=${g_bound} loop=${g_loop})"
fi
if before "${g_loop}" "${g_byte}" && before "${g_byte}" "${g_dec}" && ! grep -qF -- '-notmatch' <<<"${get_body}"; then
  ok "WinHttpSettings: each server byte must be 0x21-0x7E before decoding, else \$null (failure)"
else
  fail "Get-SWGWinHttpProxy must check each raw server byte (0x21-0x7E, else return \$null) before ASCII.GetString, not the decoded text (loop=${g_loop} byte=${g_byte} decode=${g_dec})"
fi

# P1: a 32-bit PowerShell on a 64-bit Windows (Intune's agent, a 32-bit RMM or cmd) reads the
# WOW6432Node view of HKLM\SOFTWARE and runs the 32-bit netsh: WinHttpSettings read as "direct",
# ProfileList could come back empty, and the run passed with the agent's keys still there.
mk_body="$(fn_body "${PS1}" Open-SWGMachineKey)"
if grep -qF 'if ([Environment]::Is64BitOperatingSystem) { $view = [Microsoft.Win32.RegistryView]::Registry64 }' <<<"${mk_body}" \
  && grep -qF '$base = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, $view)' <<<"${mk_body}" \
  && grep -qF 'return $base.OpenSubKey($SubKey)' <<<"${mk_body}"; then
  ok "Open-SWGMachineKey opens HKLM in the 64-bit view (Registry64) on a 64-bit Windows"
else
  fail "Open-SWGMachineKey must open HKLM with [Microsoft.Win32.RegistryKey]::OpenBaseKey(LocalMachine, Registry64 on a 64-bit OS)"
fi
if [[ "$(ps_code | grep -cF 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList')" == 0 ]] \
  && [[ "$(ps_code | grep -ciF 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\Connections')" == 0 ]] \
  && ! grep -qF 'HKLM:' <<<"${mount_body}" \
  && grep -qF '$plKey.GetSubKeyNames()' <<<"${mount_body}"; then
  ok "ProfileList and WinHttpSettings are never read through the HKLM: provider (which follows this process's bitness)"
else
  fail "ProfileList and Connections\\WinHttpSettings must be read only through Open-SWGMachineKey (\$plKey.GetSubKeyNames()), never HKLM:"
fi
pl_null="$(first_re '^[[:space:]]+if \(\$null -eq \$plKey\) \{' <<<"${mount_body}")"
pl_fail="$(awk -v s="${pl_null:-999999}" 'NR > s && /\$script:Failed\.Add\(/ {print NR; exit}' <<<"${mount_body}")"
pl_ret="$(awk -v s="${pl_null:-999999}" 'NR > s && /^[[:space:]]+return[[:space:]]*$/ {print NR; exit}' <<<"${mount_body}")"
if before "${pl_null}" "${pl_fail}" && before "${pl_fail}" "${pl_ret}"; then
  ok "ProfileList that cannot be read is a failure (not checked users), never an empty list"
else
  fail "Mount-SWGOfflineHives: if (\$null -eq \$plKey) must add to \$script:Failed and return (null=${pl_null} failed=${pl_fail} return=${pl_ret})"
fi
# Every other HKLM\SOFTWARE key (Run, Internet Settings, Policies\AI-SWG, the IE lock, the machine
# certificate stores) and netsh / sc follow the bitness of the process: a 32-bit process on a 64-bit
# Windows stops (trap: Could not remove, exit 1) before the first read.
b_ln="$(grep -nxF 'if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {' "${PS1}" | head -1 | cut -d: -f1)"
b_thr="$(sed -n "$(( ${b_ln:-0} + 1 ))p" "${PS1}")"
if before "${trap_ln}" "${b_ln}" && before "${common_ln}" "${b_ln}" && before "${b_ln}" "${main_ln}" \
  && grep -qE '^[[:space:]]+throw ".*32-bit PowerShell on a 64-bit Windows.*Uninstall-SWG-Agent\.bat.*Sysnative' <<<"${b_thr}"; then
  ok "a 32-bit PowerShell on a 64-bit Windows stops before any read (exit 1, says to run the .bat or Sysnative PowerShell)"
else
  fail "after the trap and . \$common, before step 1: if (64-bit OS -and -not 64-bit process) { throw '... 32-bit PowerShell on a 64-bit Windows ... Uninstall-SWG-Agent.bat ... Sysnative ...' } (trap=${trap_ln} common=${common_ln} guard=${b_ln} step1=${main_ln})"
fi
# The .bat starts the 64-bit PowerShell: Sysnative when it exists (a 32-bit cmd), System32 otherwise.
s32_ln="$(line_of "${BAT}" 'set "SWG_PS=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"')"
s64_ln="$(line_of "${BAT}" 'if exist "%SystemRoot%\Sysnative\WindowsPowerShell\v1.0\powershell.exe" set "SWG_PS=%SystemRoot%\Sysnative\WindowsPowerShell\v1.0\powershell.exe"')"
if before "${chain_ln}" "${s32_ln}" && before "${s32_ln}" "${s64_ln}" && before "${s64_ln}" "${ps_ln}" \
  && ! grep -qiE '^[[:space:]]*powershell(\.exe)?[[:space:]]' "${BAT}"; then
  ok ".bat runs %SystemRoot%\\Sysnative PowerShell when it exists (32-bit parent), System32 otherwise; no bare powershell.exe"
else
  fail ".bat must set SWG_PS to System32, then to Sysnative if it exists, before running \"%SWG_PS%\" (chain=${chain_ln} system32=${s32_ln} sysnative=${s64_ln} ps=${ps_ln})"
fi
# P4: the README says which PowerShell runs.
if grep -qF 'Sysnative' <<<"${readme_un}" && grep -qF '64-bit Windows PowerShell' <<<"${readme_un}" \
  && grep -qF 'MSI' <<<"${readme_un}" && grep -qF '32-bit PowerShell' <<<"${readme_un}"; then
  ok "README: the .bat and the MSI run the 64-bit Windows PowerShell; a 32-bit PowerShell stops with exit 1"
else
  fail "README Uninstall section must say the .bat (Sysnative from a 32-bit parent) and the MSI run the 64-bit Windows PowerShell, and that a 32-bit PowerShell on a 64-bit Windows stops"
fi

# --- 11. Round 6 (after the install fix): the gateway the install and the agent recorded ---------
# The install fix (feat/w7-silent-install, W6F-INSTALL-R4) took the lab gateway out of
# SWG-Agent-Common.ps1: the install's proxy is the data gateway the package names (appliance.json,
# copied into the install folder) or the lab override SWG_LAB_GATEWAY, else none. Get-SWGAgentProxies
# still built '{0}:{1}' -f $script:SWGDefaultGateway, ...: ':80' with the new Common (the installer's
# proxy then read as "not the agent's" and stayed), and the lab address with an older Common. The
# uninstall must take the agent's proxies only from what was recorded: appliance.json, the agent's
# runtime-status.json (gateway_host, http_port) and its AI-SWG Network ProxyServer. When no record
# can be read, a proxy still set is under "Could not remove" with what to do: never removed, never
# passed as someone else's, never a success.
RUNTIME_GO="${REPO_ROOT}/pilot-connector/internal/state/runtime.go"
RECONCILE_GO="${REPO_ROOT}/pilot-connector/internal/engine/health/reconcile.go"
INTENT_GO="${REPO_ROOT}/pilot-connector/internal/app/proxy_intent.go"
for f in "${RUNTIME_GO}" "${RECONCILE_GO}" "${INTENT_GO}"; do
  [[ -f "${f}" ]] || fail "missing ${f}"
done
# Markers on the install and agent side: what the uninstall reads is what they write.
grep -qF "\$script:SWGDefaultGateway = \$(if (\$env:SWG_LAB_GATEWAY) { \$env:SWG_LAB_GATEWAY } else { '' })" "${COMMON}" \
  || fail "install marker moved: SWGDefaultGateway is the SWG_LAB_GATEWAY override or ''"
grep -qF '$info = Get-SWGApplianceInfo -Dir $Dir' "${COMMON}" || fail "install marker moved: Get-SWGGateway reads appliance.json"
grep -qxF "  'appliance.json'," "${INST}" || fail "install marker moved: Install-SWG-Agent.ps1 copies appliance.json into the install folder"
rs_file="$(sed -nE 's/^[[:space:]]*return filepath\.Join\(Dir\(\), "([^"]+)"\)$/\1/p' "${RUNTIME_GO}" | head -1)"
grep -qF 'GatewayHost   string `json:"gateway_host,omitempty"`' "${RUNTIME_GO}" \
  && grep -qF 'HTTPPort      int    `json:"http_port,omitempty"`' "${RUNTIME_GO}" \
  && grep -qF 'GatewayHost:   desired.Network.GatewayHost,' "${RECONCILE_GO}" \
  && grep -qF 'HTTPPort:      desired.Network.HTTPPort,' "${RECONCILE_GO}" \
  && grep -qF 'body.DirectGateway = net.JoinHostPort(host, strconv.Itoa(ds.Network.HTTPPort))' "${INTENT_GO}" \
  && [[ "${rs_file}" == "runtime-status.json" ]] \
  || fail "agent marker moved: runtime-status.json gateway_host/http_port (state/runtime.go, health/reconcile.go) or net.JoinHostPort (app/proxy_intent.go) (file='${rs_file}')"

# a) No built-in gateway: $script:SWGDefaultGateway(Port) is never read (an older Common still holds the
#    lab address there) and the script names no IPv4 literal or lab domain.
if ps_code | grep -qE '\$script:SWGDefaultGateway'; then
  fail "the uninstaller must not read \$script:SWGDefaultGateway(Port): an older SWG-Agent-Common.ps1 holds the lab gateway there, the new one '' (proxy ':80')"
else
  ok "the uninstaller never reads \$script:SWGDefaultGateway (no built-in gateway)"
fi
if ps_code | grep -qE '([0-9]{1,3}\.){3}[0-9]{1,3}|amastan\.local'; then
  fail "Uninstall-SWG-Agent.ps1 names an IPv4 address or a lab domain"
else
  ok "Uninstall-SWG-Agent.ps1 names no IPv4 address and no lab domain"
fi
prox_code="$(grep -vE '^[[:space:]]*#' <<<"${prox_body}")"
# b) The install's gateway: appliance.json in the install folder, through the install's own reader,
#    which throws on a file that names no usable gateway: caught, recorded as a problem, never fatal.
p_dir="$(first_re '^[[:space:]]+\$installDir = Get-SWGInstallDir[[:space:]]*$' <<<"${prox_code}")"
p_try="$(first_re '^[[:space:]]+try \{[[:space:]]*$' <<<"${prox_code}")"
p_info="$(first_re '^[[:space:]]+\$info = Get-SWGApplianceInfo -Dir \$installDir[[:space:]]*$' <<<"${prox_code}")"
p_add="$(first_re '^[[:space:]]+if \(\$info\) \{ \$list \+= Format-SWGProxyValue -GatewayHost \$info\.DataAddress -GatewayPort \$info\.GatewayPort \}[[:space:]]*$' <<<"${prox_code}")"
p_catch="$(awk -v s="${p_info:-999999}" 'NR > s && /^[[:space:]]+\} catch \{[[:space:]]*$/ {print NR; exit}' <<<"${prox_code}")"
p_cprob="$(awk -v s="${p_catch:-999999}" 'NR == s + 1 && /^[[:space:]]+\$problems \+= / {print NR; exit}' <<<"${prox_code}")"
p_old="$(first_re '^[[:space:]]+if \(-not \(Get-Command Get-SWGApplianceInfo -ErrorAction SilentlyContinue\)\) \{[[:space:]]*$' <<<"${prox_code}")"
p_oldp="$(awk -v s="${p_old:-999999}" 'NR == s + 1 && /^[[:space:]]+\$problems \+= / {print NR; exit}' <<<"${prox_code}")"
if before "${p_dir}" "${p_try}" && before "${p_try}" "${p_info}" && before "${p_info}" "${p_add}" && before "${p_add}" "${p_catch}" \
  && [[ -n "${p_cprob}" ]] && before "${p_old}" "${p_try}" && [[ -n "${p_oldp}" ]]; then
  ok "the installer's gateway is read from appliance.json in the install folder (Get-SWGApplianceInfo); a bad file or an older Common is a recorded problem, not a stop"
else
  fail "Get-SWGAgentProxies: \$installDir = Get-SWGInstallDir (not \$dir: step 1 starts at that line); if (-not (Get-Command Get-SWGApplianceInfo ...)) { \$problems += ... } else { try { \$info = Get-SWGApplianceInfo -Dir \$installDir; if (\$info) { \$list += Format-SWGProxyValue ... } } catch { \$problems += ... } } (dir=${p_dir} old=${p_old}/${p_oldp} try=${p_try} info=${p_info} add=${p_add} catch=${p_catch} problem=${p_cprob})"
fi
# c) The gateway the agent was last sent: runtime-status.json in the state folder (gateway_host,
#    http_port), validated (host characters, port 1-65535); a file that cannot be read is a problem.
if grep -qF "\$rsPath = Join-Path \$stateDir '${rs_file:-runtime-status.json}'" <<<"${prox_code}" \
  && grep -qxF '  $stateDir = Get-SWGStateDir' <<<"${prox_code}" \
  && grep -qF '$rs = Get-Content -Raw -LiteralPath $rsPath -ErrorAction Stop | ConvertFrom-Json' <<<"${prox_code}" \
  && grep -qF '$gh = [string]$rs.gateway_host' <<<"${prox_code}" \
  && grep -qF "if (\$gh -notmatch '^[A-Za-z0-9.:-]+\$' -or -not [int]::TryParse([string]\$rs.http_port, [ref]\$port) -or \$port -lt 1 -or \$port -gt 65535) {" <<<"${prox_code}" \
  && grep -qF '$list += Format-SWGProxyValue -GatewayHost $gh -GatewayPort ([string]$port)' <<<"${prox_code}" \
  && [[ "$(grep -cE '^[[:space:]]+\$problems \+= "\$rsPath ' <<<"${prox_code}")" -ge 2 ]]; then
  ok "the agent's last gateway is read from ${rs_file} in the state folder (gateway_host, http_port, validated); unreadable or invalid is a problem"
else
  fail "Get-SWGAgentProxies must read \$stateDir\\${rs_file} gateway_host + http_port (host [A-Za-z0-9.:-], port 1-65535) into \$list, and add a \$problems line when it cannot be read or is invalid"
fi
# d) Every value is formatted as the installer (New-SWGGateway) and the agent (net.JoinHostPort) write
#    it: host:port, IPv6 in brackets. Only the recorded ProxyServer values go in as they are.
fmt_body="$(fn_body "${PS1}" Format-SWGProxyValue)"
mapfile -t list_adds < <(grep -E '\$list \+= ' <<<"${prox_code}" | sed -E 's/^[[:space:]]+//')
bad_add=""
for a in "${list_adds[@]}"; do
  case "${a}" in
    *'Format-SWGProxyValue -GatewayHost '*|'$list += [string]$intent.ProxyServer') ;;
    *) bad_add="${bad_add} [${a}]" ;;
  esac
done
if grep -qF "if (\$GatewayHost.Contains(':') -and -not \$GatewayHost.StartsWith('[')) { \$GatewayHost = \"[\$GatewayHost]\" }" <<<"${fmt_body}" \
  && grep -qF 'return "${GatewayHost}:${GatewayPort}"' <<<"${fmt_body}" \
  && [[ "${#list_adds[@]}" -ge 4 && -z "${bad_add}" ]]; then
  ok "every gateway goes in as host:port (IPv6 in brackets) through Format-SWGProxyValue; recorded ProxyServer values as written"
else
  fail "Format-SWGProxyValue must bracket an IPv6 host and return host:port, and every \$list += must use it (or be the recorded ProxyServer) (adds=${#list_adds[@]} other:${bad_add})"
fi
# e) The lab override only from the environment (as Get-SWGGateway), never from a constant.
if grep -qF "if (\$env:SWG_LAB_GATEWAY) {" <<<"${prox_code}" \
  && grep -qF "\$list += Format-SWGProxyValue -GatewayHost \$env:SWG_LAB_GATEWAY -GatewayPort \$(if (\$env:SWG_LAB_GATEWAY_PORT) { \$env:SWG_LAB_GATEWAY_PORT } else { '80' })" <<<"${prox_code}"; then
  ok "the lab override comes from SWG_LAB_GATEWAY / SWG_LAB_GATEWAY_PORT only"
else
  fail "Get-SWGAgentProxies must take the lab override from \$env:SWG_LAB_GATEWAY (port \$env:SWG_LAB_GATEWAY_PORT, else 80)"
fi
# f) Nothing recorded at all is a problem too; any problem is kept for the proxy steps.
p_empty="$(first_re '^[[:space:]]+if \(\$list\.Count -eq 0 -and \$problems\.Count -eq 0\) \{[[:space:]]*$' <<<"${prox_code}")"
p_eprob="$(awk -v s="${p_empty:-999999}" 'NR == s + 1 && /^[[:space:]]+\$problems \+= "no gateway is recorded/ {print NR; exit}' <<<"${prox_code}")"
p_set="$(first_re "^[[:space:]]+if \(\\\$problems\.Count -gt 0\) \{ \\\$script:SWGGatewayProblem = \\\$problems -join '; ' \}[[:space:]]*\$" <<<"${prox_code}")"
p_ret="$(first_re '^[[:space:]]+return \$list[[:space:]]*$' <<<"${prox_code}")"
init_ln="$(grep -nxF '$script:SWGGatewayProblem = $null' "${PS1}" | head -1 | cut -d: -f1)"
if [[ -n "${p_eprob}" ]] && before "${p_empty}" "${p_set}" && before "${p_set}" "${p_ret}" && before "${init_ln}" "${trap_ln}"; then
  ok "no recorded gateway at all, or one that cannot be read, sets \$script:SWGGatewayProblem (initialised to \$null before the trap)"
else
  fail "Get-SWGAgentProxies: if (\$list.Count -eq 0 -and \$problems.Count -eq 0) { \$problems += \"no gateway is recorded...\" }, then set \$script:SWGGatewayProblem before return \$list; \$script:SWGGatewayProblem = \$null before the trap (empty=${p_empty}/${p_eprob} set=${p_set} return=${p_ret} init=${init_ln} trap=${trap_ln})"
fi
# g) With a problem, a proxy that matches no recorded value is "Could not remove" (with the next step),
#    before it could be listed as left, and is never changed.
for fn in Reset-SWGWinHttpProxyIfAgent Undo-SWGProxyOnKey; do
  body="$(fn_body "${PS1}" "${fn}")"
  g_guard="$(first_re '^[[:space:]]+if \(\$Proxies -notcontains \$server\) \{' <<<"${body}")"
  g_prob="$(awk -v s="${g_guard:-999999}" 'NR == s + 1 && /^[[:space:]]+if \(\$script:SWGGatewayProblem\) \{[[:space:]]*$/ {print NR; exit}' <<<"${body}")"
  g_fail="$(awk -v s="${g_prob:-999999}" 'NR == s + 1 && /^[[:space:]]+\$script:Failed\.Add\(\(Get-SWGUnprovenProxyLine -What .* -Server \$server\)\)[[:space:]]*$/ {print NR; exit}' <<<"${body}")"
  g_ret="$(awk -v s="${g_fail:-999999}" 'NR == s + 1 && /^[[:space:]]+return[[:space:]]*$/ {print NR; exit}' <<<"${body}")"
  g_left="$(first_re '\$script:Left\.Add\(' <<<"${body}")"
  g_write="$(first_re '(Remove|Set)-ItemProperty|winhttp reset proxy' <<<"${body}")"
  if [[ -n "${g_prob}" && -n "${g_fail}" && -n "${g_ret}" ]] && before "${g_ret}" "${g_left}" && before "${g_ret}" "${g_write}"; then
    ok "${fn}: no readable gateway record -> an unmatched proxy is Could not remove (with the next step), never left silently or changed"
  else
    fail "${fn}: right after if (\$Proxies -notcontains \$server) {, if (\$script:SWGGatewayProblem) { \$script:Failed.Add((Get-SWGUnprovenProxyLine -What ... -Server \$server)); return } before any Left line or change (guard=${g_guard} problem=${g_prob} failed=${g_fail} return=${g_ret} left=${g_left} write=${g_write})"
  fi
done
un_body="$(fn_body "${PS1}" Get-SWGUnprovenProxyLine)"
if grep -qF '$script:SWGGatewayProblem' <<<"${un_body}" && grep -qF 'README' <<<"${un_body}" \
  && grep -qF 'appliance.json' <<<"${un_body}" && grep -qF 'run this uninstall again' <<<"${un_body}" \
  && grep -qF '$(Get-SWGInstallDir)' <<<"${un_body}"; then
  ok "the Could not remove line says why (the record problem) and what to do (by hand, or appliance.json back + run again)"
else
  fail "Get-SWGUnprovenProxyLine must name \$script:SWGGatewayProblem, the hand removal (README; the netsh line there, not in code: section 4 counts one reset) and the retry (appliance.json in \$(Get-SWGInstallDir), run this uninstall again)"
fi
# h) README: where the agent's gateway comes from, and the honest failure.
if grep -qF 'appliance.json' <<<"${readme_un}" && grep -qF 'runtime-status.json' <<<"${readme_un}" \
  && grep -qiF 'no gateway' <<<"${readme_un}" && grep -qF 'netsh winhttp reset proxy' <<<"${readme_un}"; then
  ok "README: the agent's gateway is read from appliance.json and runtime-status.json; no gateway record -> Could not remove"
else
  fail "README Uninstall section must say the agent's gateway comes from appliance.json / runtime-status.json, what happens when no gateway record can be read, and the hand removal (netsh winhttp reset proxy)"
fi

# --- 12. W7 AS-10 DV-T02 (design E24, E25): endpoint activity, with and without -PurgeState ---------
# The activity spool is the activity recorded on the PC: personal data, not enrolment state. It is
# always deleted and listed as removed; the ETW trace session is always stopped by name ("not running"
# is not a failure; a session still there after the stop is). Everything else about -PurgeState stays
# as it was (#308 rules, exit codes): its two blocks are pinned to the bytes they had on 7bf1419ff.
# Names come from the agent's own source (pilot-connector/internal/activity): spool.go here; the
# session name from AS-5's etwabi.go (SessionName), a hard check: a missing etwabi.go, no SessionName, or a
# name other than the one the uninstaller stops fails (no SKIP, no fallback name).
ACT_DIR="${REPO_ROOT}/pilot-connector/internal/activity"
if ! command -v python3 >/dev/null 2>&1; then
  fail "python3 is needed for section 12 (a check that cannot run must fail)"
else
  out12="$(python3 -I - "${PS1}" "${ACT_DIR}" 2>&1 <<'PY'
import hashlib
import os
import re
import sys

ps1, act = sys.argv[1], sys.argv[2]
lines = open(ps1, encoding="utf-8").read().split("\n")


def say(good, msg):
    print(("ok: " if good else "FAIL: ") + msg)


def go_const(path, name):
    if not os.path.isfile(path):
        return None
    m = re.search(r"\b%s\s*=\s*\"([^\"]+)\"" % name, open(path, encoding="utf-8").read())
    return m.group(1) if m else None


spool_go = os.path.join(act, "spool.go")
spool, quar = go_const(spool_go, "SpoolFile"), go_const(spool_go, "QuarantineFile")
tmp_m = re.search(r'os\.CreateTemp\(dir, "([^"]+)"\)', open(spool_go, encoding="utf-8").read()) if os.path.isfile(spool_go) else None
tmp_pat = tmp_m.group(1) if tmp_m else None
say(spool == "activity-spool.v1.enc" and quar == "activity-spool.quarantine" and tmp_pat == ".activity-*.tmp",
    "spool.go names the spool %r, the quarantine %r and the writeAtomic temp %r" % (spool, quar, tmp_pat))
etwabi_go = os.path.join(act, "etwabi.go")
session = go_const(etwabi_go, "SessionName")
ps1_sessions = [m.group(1) for m in (re.match(r"^\$activitySession = '([^']*)'$", ln) for ln in lines) if m]
say(os.path.isfile(etwabi_go) and session is not None and ps1_sessions == [session],
    "AS-5's SessionName in etwabi.go (%r, file present: %s) is the one session the uninstaller stops (%r)"
    % (session, os.path.isfile(etwabi_go), ps1_sessions))


def line_no(pred):
    hits = [i for i, ln in enumerate(lines) if pred(ln)]
    return hits[0] if len(hits) == 1 else None


def block(start):
    """Lines of the column-0 block that starts at ``start``, up to its column-0 closing brace."""
    if start is None:
        return []
    for j in range(start, len(lines)):
        if lines[j] == "}":
            return lines[start : j + 1]
    return lines[start:]


def sha(ls):
    return hashlib.sha256(("\n".join(ls) + "\n").encode()).hexdigest()


purge_at = line_no(lambda ln: ln == "if ($PurgeState) {")
purge = block(purge_at)
tail_at = line_no(lambda ln: ln == "if (-not $PurgeState -and (Test-Path -LiteralPath $stateDir)) {")
tail = list(lines[tail_at:]) if tail_at is not None else []
while tail and tail[-1] == "":
    tail.pop()

# a) -PurgeState is unchanged: its block, and the kept-state line, report and exit codes after it.
say(sha(purge) == "45e52feaf5a148ad6e03c0de3477abc140959ab23e52bf265f5e6ef4bcf56980",
    "the if ($PurgeState) block is byte for byte the one on 7bf1419ff (sha256 %s)" % sha(purge)[:12])
say(sha(tail) == "abab9979f2867e4062e72a158e73771dddb6b6be216237a9af155e68b43476c8",
    "the kept-state line, the report and the exit codes (0 done, 1 not finished) are those of 7bf1419ff "
    "(sha256 %s)" % sha(tail)[:12])
uses = [ln for ln in lines if "$PurgeState" in ln and not re.match(r"^\s*#", ln)]
say(uses == ["  [switch]$PurgeState,", "if ($PurgeState) {",
             "if (-not $PurgeState -and (Test-Path -LiteralPath $stateDir)) {", "if (-not $PurgeState) {"],
    "nothing new depends on -PurgeState (the same four lines read it): %r" % uses)

# b) The trace session: stopped by name, on both paths, after the service is gone.
fn = block(line_no(lambda ln: ln == "function Invoke-SWGLogman {"))
say("  $ErrorActionPreference = 'Continue'" in fn and "  & logman.exe @LogmanArgs 2>&1 | Out-Null" in fn
    and "  return $LASTEXITCODE" in fn,
    "Invoke-SWGLogman runs logman.exe with its translated messages dropped (no throw under Stop) and returns its exit code")
name_at = line_no(lambda ln: ln == "$activitySession = '%s'" % session)
stop_at = line_no(lambda ln: ln == "$stopRc = Invoke-SWGLogman -LogmanArgs @('stop', $activitySession, '-ets')")
query_at = line_no(lambda ln: ln == "if ((Invoke-SWGLogman -LogmanArgs @('query', $activitySession, '-ets')) -eq 0) {")
svc_at = line_no(lambda ln: ln.strip() == "& sc.exe delete SWGAgent | Out-Null")
say(None not in (name_at, stop_at, query_at, svc_at, purge_at) and svc_at < name_at < stop_at < query_at < purge_at,
    "the session %r is stopped by name at top level (both paths), after sc delete SWGAgent and before -PurgeState "
    "(svc=%s name=%s stop=%s query=%s purge=%s)" % (session, svc_at, name_at, stop_at, query_at, purge_at))
q = block(query_at)
say(len(q) >= 4 and q[1].startswith('  $script:Failed.Add("ETW trace session $activitySession')
    and q[2] == "} elseif ($stopRc -eq 0) {" and q[3].startswith('  $script:Removed.Add("ETW trace session $activitySession'),
    "a session still there after the stop is Could not remove (exit 1); one that stopped is listed as removed; "
    "not running is neither: %r" % q)

# c) The spool: deleted and listed on both paths, before -PurgeState removes the folder.
list_at = line_no(lambda ln: ln.startswith("$activitySpool = @("))
lst = lines[list_at] if list_at is not None else ""
say(list_at is not None and "'%s'" % spool in lst and "'%s'" % quar in lst and "Join-Path $stateDir $_" in lst,
    "the spool list holds %s and %s in the agent state folder: %r" % (spool, quar, lst))
near = lines[list_at : list_at + 4] if list_at is not None else []
say(tmp_pat is not None and any("-Filter '%s'" % tmp_pat in ln and "-LiteralPath $stateDir" in ln for ln in near),
    "a writeAtomic temp (%s) a crash left in the state folder is on the list too" % tmp_pat)
loop_at = line_no(lambda ln: ln == "foreach ($spool in $activitySpool) {")
loop = block(loop_at)
loop_text = "\n".join(loop)
dir_rm_at = line_no(lambda ln: ln == "  Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue")
say(None not in (loop_at, dir_rm_at, purge_at, list_at) and dir_rm_at < list_at < loop_at and loop_at + len(loop) <= purge_at,
    "the spool goes at top level after the agent's files and before if ($PurgeState) (dir=%s list=%s loop=%s purge=%s)"
    % (dir_rm_at, list_at, loop_at, purge_at))
say("Remove-Item -LiteralPath $spool -Force -ErrorAction SilentlyContinue" in loop_text and "-Recurse" not in loop_text
    and '$script:Removed.Add("$spool (endpoint activity spool)")' in loop_text
    and loop_text.count("$script:Failed.Add(") == 2 and "-PathType Container" in loop_text,
    "each spool file is removed (never -Recurse; a folder in its place is not touched), listed as removed, "
    "and one that stays is Could not remove")
say(purge and not any(x in "\n".join(purge) for x in ("activity", "logman")),
    "the -PurgeState block itself names no activity step (the spool and the session are on both paths)")
PY
)"
  py12_rc=$?
  while IFS= read -r line; do
    case "${line}" in
      "ok: "*) ok "${line#ok: }" ;;
      "FAIL: "*) fail "${line#FAIL: }" ;;
      "") ;;
      *) fail "python3: ${line}" ;;
    esac
  done <<<"${out12}"
  if ((py12_rc != 0)); then fail "section 12 check exited ${py12_rc}"; fi
fi

if ((failures > 0)); then
  printf 'test_swg_agent_uninstall: %d FAILED\n' "${failures}"
  exit 1
fi
echo "test_swg_agent_uninstall: OK"
