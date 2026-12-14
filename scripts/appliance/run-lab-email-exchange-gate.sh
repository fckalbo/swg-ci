#!/usr/bin/env bash
# Full lab gate: SWG email ingester + optional Exchange journal verification hints.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

chmod +x scripts/appliance/setup-lab-email-exchange-integration.sh
./scripts/appliance/setup-lab-email-exchange-integration.sh

echo ""
echo "==> Next: on Exchange server (exchangesrv), run as Administrateur:"
echo "    powershell -ExecutionPolicy Bypass -File scripts/pilot/setup-exchange-journal-to-swg.ps1"
echo ""
echo "run-lab-email-exchange-gate: Phase 2 complete on appliance"
