#!/usr/bin/env bash
# Build tray + service + CLI and package for technician Windows install.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PKG="${ROOT}/dist/SWG-Agent-Windows"

echo "==> Building Windows agent..."
if command -v go >/dev/null 2>&1; then
  if command -v x86_64-w64-mingw32-gcc >/dev/null 2>&1; then
    make -C "${ROOT}" build-swg-agent-windows
  else
    echo "WARN: mingw-w64 missing — building tray with CGO=0 -H windowsgui"
    (
      cd "${ROOT}/pilot-connector"
      GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -ldflags="-H windowsgui" -o "${ROOT}/bin/SWG-Agent.exe" ./cmd/swg-agent-tray
      GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -o "${ROOT}/bin/SWG-Agent-CLI.exe" ./cmd/swg-agent-cli
      GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -o "${ROOT}/bin/SWG-Agent-Service.exe" ./cmd/swg-agent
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
   "${ROOT}/scripts/pilot/Apply-SWG-Lab-Proxy.ps1" \
   "${ROOT}/scripts/pilot/Fix-SWG-Lab-Now.bat" \
   "${ROOT}/scripts/pilot/Start-SWG-Tray.bat" \
   "${ROOT}/scripts/pilot/SWG-Agent-Windows-README.txt" \
   "${PKG}/"
cp "${ROOT}/scripts/pilot/SWG-Agent-Windows-README.txt" "${PKG}/README.txt"
# Tray launcher only — never copy the service binary onto SWG-Agent.exe
cp "${ROOT}/scripts/pilot/SWG-Agent.cmd" "${PKG}/SWG-Agent.cmd"
if [[ -f "${ROOT}/certs/codesign-leaf.crt" ]]; then
  cp "${ROOT}/certs/codesign-leaf.crt" "${PKG}/"
fi

echo ""
echo "Package ready: ${PKG}"
ls -lh "${PKG}"
