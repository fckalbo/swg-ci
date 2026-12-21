#!/usr/bin/env bash
# Build tray + service + CLI and package for technician Windows install.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PKG="${ROOT}/dist/SWG-Agent-Windows"

# shellcheck source=scripts/pilot/lib-swg-agent-version.sh
source "${ROOT}/scripts/pilot/lib-swg-agent-version.sh"
resolve_swg_agent_version "${ROOT}"
VERSION_X="github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/diagnostics.Version=${SWG_AGENT_VERSION}"
export SWG_AGENT_VERSION VERSION_X

echo "==> Building Windows agent (version ${SWG_AGENT_VERSION})..."
if command -v go >/dev/null 2>&1; then
  if command -v x86_64-w64-mingw32-gcc >/dev/null 2>&1; then
    make -C "${ROOT}" build-swg-agent-windows SWG_AGENT_VERSION="${SWG_AGENT_VERSION}"
  else
    echo "WARN: mingw-w64 missing — building tray with CGO=0 -H windowsgui"
    (
      cd "${ROOT}/pilot-connector"
      # Shipped builds omit -tags lab so PILOT_INSECURE_SKIP_VERIFY is ignored (F-128).
      # Lab packages that need the switch: SWG_AGENT_LAB=1 go build -tags lab …
      LAB_TAGS=()
      if [[ "${SWG_AGENT_LAB:-}" == "1" ]]; then LAB_TAGS=(-tags lab); fi
      GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build "${LAB_TAGS[@]}" -ldflags="-H windowsgui -X ${VERSION_X}" -o "${ROOT}/bin/SWG-Agent.exe" ./cmd/swg-agent-tray
      GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build "${LAB_TAGS[@]}" -ldflags="-X ${VERSION_X}" -o "${ROOT}/bin/SWG-Agent-CLI.exe" ./cmd/swg-agent-cli
      GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build "${LAB_TAGS[@]}" -ldflags="-X ${VERSION_X}" -o "${ROOT}/bin/SWG-Agent-Service.exe" ./cmd/swg-agent
    )
    cp "${ROOT}/scripts/pilot/SWG-Agent.cmd" "${ROOT}/bin/SWG-Agent.cmd"
  fi
else
  echo "WARN: go not in PATH — using existing bin/SWG-Agent*.exe"
fi

for f in SWG-Agent.exe SWG-Agent-Service.exe SWG-Agent-CLI.exe; do
  if [[ ! -f "${ROOT}/bin/${f}" ]]; then
    echo "ERROR: missing ${ROOT}/bin/${f}" >&2
    exit 1
  fi
done

PFX="${SWG_CODESIGN_PFX:-${HOME}/lab-secrets/swg-codesign.pfx}"
if [[ -f "$PFX" ]]; then
  echo "==> Signing three PEs with Pilot-CA code-signing leaf (timestamp via sign-windows-pes.sh)"
  rc=0
  "${ROOT}/scripts/appliance/sign-windows-pes.sh" || rc=$?
  if [[ "$rc" -eq 2 ]]; then
    echo "WARN: refused Test-CA signing — keeping existing PEs (Authenticode Valid needs Pilot CA key)"
  elif [[ "$rc" -ne 0 ]]; then
    exit "$rc"
  fi
else
  echo "WARN: ${PFX} missing — package stays unsigned (public Authenticode is not this path)"
fi

echo "==> Packaging ${PKG}"
rm -rf "${PKG}"
mkdir -p "${PKG}"
cp "${ROOT}/bin/SWG-Agent.exe" \
   "${ROOT}/bin/SWG-Agent-Service.exe" \
   "${ROOT}/bin/SWG-Agent-CLI.exe" \
   "${ROOT}/bin/SWG-Agent.cmd" \
   "${ROOT}/certs/ca.crt" \
   "${ROOT}/scripts/pilot/SWG-Agent-Common.ps1" \
   "${ROOT}/scripts/pilot/Install-SWG-Agent.ps1" \
   "${ROOT}/scripts/pilot/Install-SWG-Agent.bat" \
   "${ROOT}/scripts/pilot/Enroll-SWG-Agent.ps1" \
   "${ROOT}/scripts/pilot/Enroll-SWG-Agent.bat" \
   "${ROOT}/scripts/pilot/Uninstall-SWG-Agent.ps1" \
   "${ROOT}/scripts/pilot/Uninstall-SWG-Agent.bat" \
   "${ROOT}/scripts/pilot/Setup-SWG-Agent.ps1" \
   "${ROOT}/scripts/pilot/Setup-SWG-Agent.bat" \
   "${ROOT}/scripts/pilot/Start-SWG-Tray.bat" \
   "${ROOT}/scripts/pilot/SWG-Agent-Windows-README.txt" \
   "${PKG}/"
cp "${ROOT}/scripts/pilot/SWG-Agent-Windows-README.txt" "${PKG}/README.txt"
# Tray launcher only — never copy the service binary onto SWG-Agent.exe
cp "${ROOT}/scripts/pilot/SWG-Agent.cmd" "${PKG}/SWG-Agent.cmd"
if [[ -f "${ROOT}/certs/codesign-leaf.crt" ]]; then
  cp "${ROOT}/certs/codesign-leaf.crt" "${PKG}/"
fi
# W6F-INSTALL-R4: the lab-only scripts set the lab proxy and never ship to customers; a lab build
# (SWG_AGENT_LAB=1, the same switch as -tags lab above) adds them. Fix-Firefox-Online-Install.ps1
# and Update-SWG-Agent-InPlace.ps1 are lab tools that were never packaged. The appliance download
# adds appliance.json (its data gateway) to this package; this script never writes one.
if [[ "${SWG_AGENT_LAB:-}" == "1" ]]; then
  cp "${ROOT}/scripts/pilot/Apply-SWG-Lab-Proxy.ps1" "${ROOT}/scripts/pilot/Fix-SWG-Lab-Now.bat" "${PKG}/"
fi
# F-117: package version file (installers copy into the install dir after success).
printf '%s\n' "${SWG_AGENT_VERSION}" >"${PKG}/SWG-Agent.version"

echo ""
echo "Package ready: ${PKG}"
ls -lh "${PKG}"
