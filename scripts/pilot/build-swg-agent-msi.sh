#!/usr/bin/env bash
# Build Amastan-Agent-<version>.msi from dist/SWG-Agent-Windows (P7).
# Uses wixl (msitools) in a throwaway Debian container, so no Windows / WiX toolset is needed.
# Signing (optional via SWG_CODESIGN_PFX): use the appliance Pilot CA or the customer's
# enterprise CA — see docs/ops/windows-agent-mass-deploy.md §2. A purchased / Azure
# Trusted Signing cert is only needed for public downloads to unmanaged PCs.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PKG="${ROOT}/dist/SWG-Agent-Windows"
# ProductVersion from the same VERSION file the packager uses (override with SWG_AGENT_MSI_VERSION).
# shellcheck source=scripts/pilot/lib-swg-agent-version.sh
source "${ROOT}/scripts/pilot/lib-swg-agent-version.sh"
if [[ -n "${SWG_AGENT_MSI_VERSION:-}" ]]; then
  VERSION="${SWG_AGENT_MSI_VERSION}"
else
  VERSION="$(swg_agent_version_file_base "${ROOT}")"
fi
OUT="${ROOT}/dist/Amastan-Agent-${VERSION}.msi"
WXS_TPL="${ROOT}/packaging/windows/SWG-Agent.wxs"

[[ -d "${PKG}" ]] || "${ROOT}/scripts/pilot/package-swg-agent-windows.sh"
cp "${ROOT}/scripts/pilot/Collect-SWG-Support.ps1" "${PKG}/"
for f in SWG-Agent.exe SWG-Agent-Service.exe SWG-Agent-CLI.exe Install-SWG-Agent.ps1 Enroll-SWG-Agent.ps1 Uninstall-SWG-Agent.ps1 SWG-Agent-Common.ps1 ca.crt; do
  [[ -f "${PKG}/${f}" ]] || { echo "ERROR: ${PKG}/${f} missing" >&2; exit 1; }
done

WORK="$(mktemp -d)"
trap 'rm -rf "${WORK}"' EXIT
# One component per file; ids derived from the file name (stable across builds).
files="" refs=""
for p in "${PKG}"/*; do
  [[ -f "$p" ]] || continue
  name="$(basename "$p")"
  # W6F-INSTALL-R4: lab-only scripts go into the MSI only for a lab build, even when the package
  # folder holds them (scripts/appliance/ensure-windows-agent-package.sh adds them on the lab box).
  case "$name" in
    Apply-SWG-Lab-Proxy.ps1|Fix-SWG-Lab-Now.bat) [[ "${SWG_AGENT_LAB:-}" == "1" ]] || continue ;;
  esac
  id="f_$(printf '%s' "$name" | tr -c 'A-Za-z0-9' '_')"
  files+="            <Component Id=\"c${id}\" Guid=\"*\" Win64=\"yes\"><File Id=\"${id}\" Name=\"${name}\" Source=\"pkg/${name}\" KeyPath=\"yes\" /></Component>"$'\n'
  refs+="      <ComponentRef Id=\"c${id}\" />"$'\n'
done
python3 - "$WXS_TPL" "${WORK}/agent.wxs" "$files" "$refs" <<'PY'
import sys
tpl, out, files, refs = sys.argv[1:5]
s = open(tpl).read().replace("<!--FILES-->", files.rstrip("\n")).replace("<!--REFS-->", refs.rstrip("\n"))
open(out, "w").write(s)
PY
cp -r "${PKG}" "${WORK}/pkg"
cp "${ROOT}/packaging/windows/swg-enroll-ca.js" "${WORK}/"
docker run --rm -v "${WORK}:/w" -w /w debian:bookworm-slim sh -c \
  "apt-get update -qq >/dev/null && apt-get install -y -qq wixl msitools >/dev/null 2>&1 \
   && wixl -a x64 -D Version=${VERSION} -o /w/out.msi /w/agent.wxs \
   && msibuild /w/out.msi -q \"UPDATE InstallExecuteSequence SET Sequence=1001 WHERE Action='SetPsPath'\" \
   && msibuild /w/out.msi -q \"UPDATE InstallExecuteSequence SET Sequence=1002 WHERE Action='SetCmdPath'\" \
   && msibuild /w/out.msi -q \"UPDATE InstallExecuteSequence SET Sequence=3490 WHERE Action='SwgUninstall'\" \
   && msibuild /w/out.msi -q \"UPDATE InstallExecuteSequence SET Sequence=4002 WHERE Action='SwgPrecheckData'\" \
   && msibuild /w/out.msi -q \"UPDATE InstallExecuteSequence SET Sequence=4003 WHERE Action='SwgPrecheck'\" \
   && msibuild /w/out.msi -q \"UPDATE InstallExecuteSequence SET Sequence=4005 WHERE Action='SwgRollback'\" \
   && msibuild /w/out.msi -q \"UPDATE InstallExecuteSequence SET Sequence=4006 WHERE Action='SwgRollbackPurge'\" \
   && msibuild /w/out.msi -q \"UPDATE InstallExecuteSequence SET Sequence=6601 WHERE Action='RemoveExistingProducts'\" \
   && msibuild /w/out.msi -q \"UPDATE InstallExecuteSequence SET Sequence=4010 WHERE Action='SwgInstall'\" \
   && msibuild /w/out.msi -q \"UPDATE InstallExecuteSequence SET Sequence=4015 WHERE Action='SwgEnrollData'\" \
   && msibuild /w/out.msi -q \"UPDATE InstallExecuteSequence SET Sequence=4020 WHERE Action='SwgEnroll'\" \
   && msibuild /w/out.msi -q \"UPDATE CustomAction SET Type=8243 WHERE Action='SwgEnrollData'\" \
   && msibuild /w/out.msi -q \"UPDATE CustomAction SET Type=11269 WHERE Action='SwgEnroll'\" \
   && msibuild /w/out.msi -q \"UPDATE CustomAction SET Type=8243 WHERE Action='SwgPrecheckData'\" \
   && msibuild /w/out.msi -q \"UPDATE CustomAction SET Type=11269 WHERE Action='SwgPrecheck'\" \
   && msibuild /w/out.msi -q \"UPDATE CustomAction SET Type=3378 WHERE Action='SwgRollback'\" \
   && msibuild /w/out.msi -q \"UPDATE CustomAction SET Type=3378 WHERE Action='SwgRollbackPurge'\" \
   && msibuild /w/out.msi -q \"CREATE TABLE DrLocator (Signature_ CHAR(72) NOT NULL, Parent CHAR(72), Path CHAR(255), Depth SHORT PRIMARY KEY Signature_, Parent, Path)\" \
   && msibuild /w/out.msi -q \"INSERT INTO DrLocator (Signature_, Path, Depth) VALUES ('SwgPriorStateDir', '[CommonAppDataFolder]AI-SWG\\\\pilot', 0)\" \
   && msibuild /w/out.msi -q \"INSERT INTO AppSearch (Property, Signature_) VALUES ('SwgPriorState', 'SwgPriorStateDir')\" \
   && msibuild /w/out.msi -q \"UPDATE Property SET Value='WIX_DOWNGRADE_DETECTED;WIX_UPGRADE_DETECTED;ENROLLCODE;SERVER' WHERE Property='SecureCustomProperties'\" \
   && cd /tmp && msidump -t /w/out.msi >/dev/null \
   && grep -q '^SetPsPath.*1001' InstallExecuteSequence.idt && grep -q '^SetCmdPath.*1002' InstallExecuteSequence.idt \
   && grep -q '^SwgUninstall.*3490' InstallExecuteSequence.idt \
   && grep -qE '^SwgPrecheckData[[:space:]].*4002' InstallExecuteSequence.idt && grep -qE '^SwgPrecheck[[:space:]].*4003' InstallExecuteSequence.idt \
   && grep -q '^SwgRollback.*4005' InstallExecuteSequence.idt && grep -q '^SwgRollbackPurge.*4006' InstallExecuteSequence.idt \
   && grep -qE '^InstallFinalize[[:space:]]+6600' InstallExecuteSequence.idt \
   && grep -qE '^RemoveExistingProducts[[:space:]]+6601' InstallExecuteSequence.idt \
   && grep -q '^SwgEnrollData.*4015' InstallExecuteSequence.idt \
   && grep -qE '^SwgEnrollData[[:space:]]+8243[[:space:]]' CustomAction.idt \
   && grep -qE '^SwgEnroll[[:space:]]+11269[[:space:]]' CustomAction.idt \
   && grep -qE '^SwgPrecheckData[[:space:]]+8243[[:space:]]' CustomAction.idt \
   && grep -qE '^SwgPrecheck[[:space:]]+11269[[:space:]]' CustomAction.idt \
   && grep -qE '^SwgUninstall[[:space:]]+3122[[:space:]]' CustomAction.idt \
   && grep -qE '^SwgRollback[[:space:]]+3378[[:space:]]' CustomAction.idt \
   && grep -qE '^SwgRollbackPurge[[:space:]]+3378[[:space:]]' CustomAction.idt \
   && grep -qF 'SwgPriorStateDir' DrLocator.idt && grep -qF '[CommonAppDataFolder]AI-SWG\\pilot' DrLocator.idt \
   && grep -qE '^SwgPriorState[[:space:]]' AppSearch.idt && grep -qE '^SwgPriorAgent[[:space:]]' AppSearch.idt \
   && grep -q 'ENROLLCODE;SERVER' Property.idt"
# ^ wixl ignores Before/After/Sequence on custom actions, Secure= on properties and HideTarget; fix the
#   tables with msibuild SQL and fail the build if the result is not what Windows Installer needs.
#   P3 ENROL-CODE-PS-EVENTLOG: SwgEnroll 11269 = JScript in a Binary stream 5 + in-script 0x400 +
#   no-impersonate 0x800 + HideTarget 0x2000 (its CustomActionData, which holds the code, never reaches
#   a /l*v log); SwgEnrollData 8243 = set a property 51 + HideTarget. SwgUninstall 3122: its
#   result is checked (no 0x40 "ignore") and its target, which names the uninstall log, stays logged.
#   P2 M3-ROLLBACK-LEFTOVERS: SwgRollback / SwgRollbackPurge 3378 = exe named by a property 50 +
#   rollback 0x100 + in-script 0x400 + no-impersonate 0x800 (wixl writes 2098: no rollback, not in the
#   script). DrLocator + AppSearch SwgPriorState: wixl has no DirectorySearch; the search finds the
#   state folder that was there before the install (SwgRollback keeps it, SwgRollbackPurge removes it).
#   P2 B2-FAILED-MSI-REPLACES-AGENT-BINARIES: SwgPrecheckData 8243 / SwgPrecheck 11269 (the same types as
#   SwgEnrollData / SwgEnroll) at 4002 / 4003: after InstallFiles 4000 (Enroll-SWG-Agent.ps1 is staged in
#   INSTALLDIR), before SwgRollback 4005, SwgRollbackPurge 4006 and SwgInstall 4010, so a refused SERVER
#   fails the install before anything outside the MSI's own staged files changes and before any rollback
#   action is scheduled. Both are far below InstallFinalize 6600 / RemoveExistingProducts 6601: in an
#   upgrade the old product is still whole when the check runs, and a failure never reaches its removal.
#   RemoveExistingProducts 6601 (after InstallFinalize 6600): wixl 0.101 only orders it after
#   InstallValidate (a probe .wxs got 1401, the shipped builds 6601). Pinned, because the rollback
#   conditions rely on it: a failed upgrade never reaches the old product's removal, so the old product,
#   its Apps entry and its agent stay. The component GUIDs are the same in every build, so the old
#   product's removal after the new install leaves the shared files in place.
cp "${WORK}/out.msi" "${OUT}"

# Optional signing — no certificate purchase needed for managed fleets (docs/ops/windows-agent-mass-deploy.md):
# SWG_CODESIGN_PFX = a code-signing PFX from the appliance CA (AI-SWG Pilot CA) or from the customer's
# own enterprise CA (AD CS); the customer trusts that CA by GPO / Intune. A purchased / Azure Trusted
# Signing certificate is only needed for public downloads (SmartScreen on unmanaged PCs).
PFX="${SWG_CODESIGN_PFX:-}"
PASS_FILE="${SWG_CODESIGN_PASS_FILE:-}"
# Timestamp so the MSI signature stays valid after the signing leaf expires.
TS_URL="${SWG_CODESIGN_TIMESTAMP_URL-http://timestamp.digicert.com}"
if [[ -n "${PFX}" && -s "${PFX}" && -n "${PASS_FILE}" && -s "${PASS_FILE}" ]]; then
  docker run --rm -e "TS_URL=${TS_URL}" \
    -v "${ROOT}/dist:/work" -v "${PFX}:/sign.pfx:ro" -v "${PASS_FILE}:/sign.pass:ro" \
    debian:bookworm-slim bash -c '
      set -euo pipefail
      apt-get update -qq >/dev/null && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq osslsigncode >/dev/null 2>&1
      f="/work/'"$(basename "${OUT}")"'"
      TS_ARGS=()
      if [[ -n "${TS_URL:-}" ]]; then TS_ARGS=(-ts "${TS_URL}"); fi
      osslsigncode sign -pkcs12 /sign.pfx -pass "$(cat /sign.pass)" -n "Amastan Agent" -h sha256 \
        "${TS_ARGS[@]}" -in "$f" -out "$f.signed"
      mv "$f.signed" "$f"'
  echo "signed ${OUT} with $(basename "${PFX}")${TS_URL:+ (ts ${TS_URL})}"
else
  echo "NOTE: MSI unsigned (set SWG_CODESIGN_PFX + SWG_CODESIGN_PASS_FILE to sign)"
fi
echo "MSI: ${OUT} ($(du -h "${OUT}" | cut -f1))"
