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
   && msibuild /w/out.msi -q \"UPDATE InstallExecuteSequence SET Sequence=4010 WHERE Action='SwgInstall'\" \
   && msibuild /w/out.msi -q \"UPDATE InstallExecuteSequence SET Sequence=4015 WHERE Action='SwgEnrollData'\" \
   && msibuild /w/out.msi -q \"UPDATE InstallExecuteSequence SET Sequence=4020 WHERE Action='SwgEnroll'\" \
   && msibuild /w/out.msi -q \"UPDATE CustomAction SET Type=8243 WHERE Action='SwgEnrollData'\" \
   && msibuild /w/out.msi -q \"UPDATE CustomAction SET Type=11269 WHERE Action='SwgEnroll'\" \
   && msibuild /w/out.msi -q \"UPDATE Property SET Value='WIX_DOWNGRADE_DETECTED;WIX_UPGRADE_DETECTED;ENROLLCODE;SERVER' WHERE Property='SecureCustomProperties'\" \
   && cd /tmp && msidump -t /w/out.msi >/dev/null \
   && grep -q '^SetPsPath.*1001' InstallExecuteSequence.idt && grep -q '^SetCmdPath.*1002' InstallExecuteSequence.idt \
   && grep -q '^SwgUninstall.*3490' InstallExecuteSequence.idt \
   && grep -q '^SwgEnrollData.*4015' InstallExecuteSequence.idt \
   && grep -qE '^SwgEnrollData[[:space:]]+8243[[:space:]]' CustomAction.idt \
   && grep -qE '^SwgEnroll[[:space:]]+11269[[:space:]]' CustomAction.idt \
   && grep -qE '^SwgUninstall[[:space:]]+3122[[:space:]]' CustomAction.idt \
   && grep -q 'ENROLLCODE;SERVER' Property.idt"
# ^ wixl ignores Before/After/Sequence on custom actions, Secure= on properties and HideTarget; fix the
#   tables with msibuild SQL and fail the build if the result is not what Windows Installer needs.
#   P3 ENROL-CODE-PS-EVENTLOG: SwgEnroll 11269 = JScript in a Binary stream 5 + in-script 0x400 +
#   no-impersonate 0x800 + HideTarget 0x2000 (its CustomActionData, which holds the code, never reaches
#   a /l*v log); SwgEnrollData 8243 = set a property 51 + HideTarget. SwgUninstall 3122: its
#   result is checked (no 0x40 "ignore") and its target, which names the uninstall log, stays logged.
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
