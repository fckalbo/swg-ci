#!/usr/bin/env bash
# Build agent package and copy to lab Samba share on swgProject.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
"${ROOT}/scripts/pilot/package-swg-agent-windows.sh"

APPLIANCE="${SWG_LAB_APPLIANCE:-swg@192.168.122.78}"
REMOTE="${SWG_LAB_SHARE_REMOTE:-~/swg-lab-share/SWG-Agent-Windows}"

echo "==> Publishing to ${APPLIANCE}:${REMOTE}"
ssh -o BatchMode=yes "${APPLIANCE}" "mkdir -p ~/swg-lab-share"
rsync -av --delete "${ROOT}/dist/SWG-Agent-Windows/" "${APPLIANCE}:${REMOTE}/"
ssh -o BatchMode=yes "${APPLIANCE}" "ls -lh ~/swg-lab-share/SWG-Agent-Windows/"

echo ""
echo "Done. On WinVM01/02 open: S:\\SWG-Agent-Windows"
echo "  1. Install-SWG-Agent.bat  (Run as administrator)"
echo "  2. Enroll-SWG-Agent.bat YOUR_CODE  (Run as administrator)"
