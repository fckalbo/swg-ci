#!/usr/bin/env bash
# ForceCommand-safe: settle one detect-only tap_stream ledger row for lab UI proof.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"
CORR="tap-stream-lab-$(date -u +%Y%m%dT%H%M%SZ)"
# -i is required so the heredoc reaches container stdin (without it, python exits 0 on EOF).
docker exec -i -e CORR="$CORR" swg-project-sidecar-a-1 python - <<'PY'
import asyncio, os
from app.dlp.verdict import settle_dlp_event
from app import database

async def main():
    await database.init_mongo()
    corr = os.environ["CORR"]
    await settle_dlp_event(
        correlation_id=corr,
        tenant_id="global",
        lic_id="open-core",
        user_id="wave1-lab-exit",
        channel="web",
        verdict="BLOCK",
        triggered_rule="PCI_PAN_LUHN",
        risk_action="alert",
        filename_meta=None,
        dest_host="example.com",
        content_length=80,
        match_count=1,
        masked_samples=["4111********1111"],
        scan_duration_ms=1,
        scan_path="tap_stream",
        severity="high",
    )
    print("seeded", corr)

asyncio.run(main())
PY
echo "OK seeded correlation=$CORR"
