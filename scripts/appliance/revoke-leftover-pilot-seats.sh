#!/usr/bin/env bash
# Revoke leftover synthetic seats. Never touch WIN11-01 87f8e555-...
set -euo pipefail
# F-133: Authorization via 0600 header file (never on curl argv).
# shellcheck disable=SC1091
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../lib/amastan-bearer-hdr.sh"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"
SIDECAR="${SIDECAR_URL:-http://127.0.0.1:8010}"
JWT="$(python3 "$ROOT/scripts/identity/generate_jwt.py" \
  --sub lab-revoke --tenant_id global --roles admin --audience swg-admin-api \
  --private_key_path "$ROOT/config/jwt/private.pem" | tail -1)"
KEEP="87f8e555-30f4-42e4-b026-305ad4a68b55"
LIST="$(curl -sf -H @"$(amastan_bearer_hdr "${JWT}")" "${SIDECAR}/admin/endpoints?limit=500")"
python3 - "$LIST" "$KEEP" "$SIDECAR" "$JWT" <<'PY'
import json, sys, urllib.request
raw, keep, sidecar, jwt = sys.argv[1:5]
data = json.loads(raw)
items = data.get("items") or data if isinstance(data, list) else data.get("items") or []
revoke_prefixes = (
    "bb862e74",
    "080badf0",
    "f15816db",
)
for it in items:
    did = str(it.get("device_id") or "")
    host = str(it.get("hostname") or "")
    st = str(it.get("status") or "")
    if did == keep:
        print(f"keep WIN11 {did} host={host} status={st}")
        continue
    if st != "active":
        print(f"skip {did} host={host} status={st}")
        continue
    extra = did.startswith(revoke_prefixes) or host.startswith("wave-")
    if extra:
        req = urllib.request.Request(
            f"{sidecar}/admin/endpoints/{did}/revoke",
            method="POST",
            headers={"Authorization": f"Bearer {jwt}"},
        )
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                print(f"revoked {did} host={host} http={resp.status}")
        except Exception as e:
            print(f"FAIL revoke {did}: {e}")
            raise
    else:
        print(f"leave {did} host={host} status={st}")
PY
echo OK
