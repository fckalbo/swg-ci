#!/usr/bin/env bash
# ForceCommand-safe: server-side justify settle check + WIN11 tray checklist.
# Live tray IPC must be confirmed on WIN11-01; this script proves sidecar/API path.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

SIDECAR="${SIDECAR_CONTAINER:-swg-project-sidecar-a-1}"
CORR="lab-justify-$(date -u +%Y%m%dT%H%M%SZ)"
JUST="wave-ops-e2e-need-copy"

echo "==> JustifyBody import (compat)"
docker exec -i "$SIDECAR" python - <<'PY'
from app.pilot.dlp_routes import JustifyBody
b = JustifyBody(correlation_id="corr-live12345", justification="lab-exit-need")
assert b.correlation_id == "corr-live12345"
print("PASS JustifyBody")
PY

echo "==> settle endpoint_justify via pilot route (container-local ASGI)"
docker exec -i -e CORR="$CORR" -e JUST="$JUST" "$SIDECAR" python - <<'PY'
import asyncio
import os

from app.dlp import verdict as verdict_mod
from app import database

async def main():
    await database.init_mongo()
    corr = os.environ["CORR"]
    just = os.environ["JUST"]
    settle_corr = f"{corr}-justify-lab"
    await verdict_mod.settle_dlp_event(
        correlation_id=settle_corr,
        tenant_id="global",
        lic_id="lab",
        user_id="Administrateur",
        channel="endpoint",
        verdict="ALLOW",
        risk_action="justify",
        scan_path="endpoint_justify",
        justification=just,
        device_id="win11-lab",
    )
    doc = await database.dlp_events_collection.find_one({"correlation_id": settle_corr})
    if not doc:
        raise SystemExit("FAIL no endpoint_justify settle doc")
    assert doc.get("scan_path") == "endpoint_justify"
    assert doc.get("risk_action") == "justify"
    print("PASS settle", settle_corr, "scan_path=", doc.get("scan_path"))

asyncio.run(main())
PY

echo
echo "==> WIN11 tray checklist (manual on WIN11-01; do not break frozen baseline)"
cat <<'EOF'
1. Confirm tray running as interactive user (Administrateur); service SWGAgent LocalSystem.
2. Enroll remains data HTTP :8010; control plane HTTPS data :8443; proxy_mode=direct data :80.
3. Trigger a justify-required endpoint event (USB/clipboard per policy) so tray gets dlp.event.
4. Open tray loopback dashboard #justify; submit text; expect POST /pilot/dlp/justify on :8443.
5. Validation errors must NOT be bare 401 (avoids re-enroll thrash) — expect 4xx body, not token wipe.
6. Compliance UI: find scan_path=endpoint_justify row; Cases drawer → View in Grafana.
EOF

echo "verify-win11-dlp-justify-e2e: server-side PASS; tray steps above for live WIN11"
