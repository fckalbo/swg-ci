#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PKG="${ROOT}/dist/SWG-Agent-Windows"
echo "==> ${PKG}"
ls -1 "${PKG}"
echo "==> required"
for f in SWG-Agent.exe SWG-Agent-Service.exe SWG-Agent-CLI.exe SWG-Agent-Common.ps1 \
         Install-SWG-Agent.ps1 Setup-SWG-Agent.bat Uninstall-SWG-Agent.ps1 ca.crt; do
  if [[ -f "${PKG}/${f}" ]]; then
    echo "OK  ${f} ($(wc -c < "${PKG}/${f}") bytes)"
  else
    echo "MISSING ${f}"
  fi
done
if grep -q 'Install-SWGWindowsService' "${PKG}/Install-SWG-Agent.ps1" 2>/dev/null; then
  echo "OK  installer registers SWGAgent"
else
  echo "MISSING service register in Install-SWG-Agent.ps1"
fi
