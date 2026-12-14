#!/usr/bin/env bash
# ForceCommand-safe: heartbeat IP map, probe JWT identity, recent traffic source fields.
set -euo pipefail
# F-133: Authorization via 0600 header file (never on curl argv).
# shellcheck disable=SC1091
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../lib/amastan-bearer-hdr.sh"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"
echo "FACT FAIL_OPEN=$(docker exec swg-project-sidecar-a-1 printenv FAIL_OPEN || true)"
SIDECAR="${SIDECAR_URL:-http://127.0.0.1:8010}"
JWT_KEY="${JWT_PRIVATE_KEY_PATH:-$ROOT/config/jwt/private.pem}"
if [[ "${1:-}" == "add-l2-block" ]]; then
  DOMAIN="${2:?usage: $0 add-l2-block qa-block-<ts>.test}"
  case "${DOMAIN}" in
    qa-block-*.test) ;;
    *) echo "FAIL: domain must match qa-block-*.test" >&2; exit 2 ;;
  esac
  ADMIN_JWT="$(python3 "${ROOT}/scripts/identity/generate_jwt.py" \
    --sub "source-id-l2" --tenant_id global --roles policy_editor,admin \
    --audience swg-admin-api --private_key_path "${JWT_KEY}" 2>/dev/null | tail -n1)"
  echo "==> POST /admin/blocklist/add (no wasm rebuild) domain=${DOMAIN}"
  curl -sS --max-time 15 -X POST "${SIDECAR}/admin/blocklist/add" \
    -H @"$(amastan_bearer_hdr "${ADMIN_JWT}")" \
    -H "Content-Type: application/json" \
    -d "{\"domain\":\"${DOMAIN}\"}"
  echo
  exit 0
fi
if [[ "${1:-}" == "probe-cls" ]]; then
  CLS_JWT="$(python3 "${ROOT}/scripts/identity/generate_jwt.py" \
    --sub "google-dz-cls" --tenant_id global --audience swg-classify \
    --private_key_path "${JWT_KEY}" 2>/dev/null | tail -n1)"
  echo "FACT probe_jwt_len=${#CLS_JWT}"
  curl -sS --max-time 15 -H @"$(amastan_bearer_hdr "${CLS_JWT}")" -H "Content-Type: application/json" \
    -d '{"url":"http://example.com/probe-source-identity","method":"GET"}' \
    "${SIDECAR}/classify" | python3 -c 'import sys,json; d=json.load(sys.stdin); print("FACT probe_verdict=%s reason=%s"%(d.get("verdict"), d.get("reason")))'
  sleep 1
fi
if [[ "${1:-}" == "traffic" || "${1:-}" == "probe-cls" || "${2:-}" == "traffic" ]]; then
  ADMIN_JWT="$(python3 "${ROOT}/scripts/identity/generate_jwt.py" \
    --sub "source-id-audit" --tenant_id global --roles auditor,admin \
    --audience swg-admin-api --private_key_path "${JWT_KEY}" 2>/dev/null | tail -n1)"
  curl -sS --max-time 15 -H @"$(amastan_bearer_hdr "${ADMIN_JWT}")" \
    "${SIDECAR}/api/dashboard/traffic-requests?hours=1&limit=20&exclude_noise=false" \
    | python3 -c '
import json,sys
d=json.load(sys.stdin)
print("FACT traffic_n=%s" % len(d.get("items") or []))
for it in (d.get("items") or [])[:12]:
    print("ROW dest=%s user=%s ip=%s host=%s os_user=%s label=%s verdict=%s" % (
        it.get("destination"), it.get("user_id"), it.get("client_ip"),
        it.get("source_hostname"), it.get("os_user"), it.get("source_label"),
        it.get("verdict") or it.get("action")))
'
  exit 0
fi
docker exec -i swg-project-sidecar-a-1 python - <<'PY'
import asyncio, json

async def main():
    from app.redis_client import create_async_redis_client
    from app import config
    import motor.motor_asyncio

    r = create_async_redis_client()
    key = "tenant:global:swg:source_by_ip:192.168.122.21"
    raw = await r.get(key)
    ttl = await r.ttl(key)
    print("FACT redis_key=" + key)
    print("FACT redis_ttl=" + str(ttl))
    print("FACT redis_val=" + (raw if raw else "<empty>"))
    await r.aclose()

    client = motor.motor_asyncio.AsyncIOMotorClient(config.MONGODB_URI, tz_aware=True)
    doc = await client["swg"]["pilot_endpoints"].find_one(
        {"status": "active"},
        sort=[("last_heartbeat", -1)],
    )
    if not doc:
        print("FACT endpoint=<none>")
    else:
        out = {
            "device_id": doc.get("device_id"),
            "hostname": doc.get("hostname"),
            "os_user": doc.get("os_user"),
            "last_ip": doc.get("last_ip"),
            "last_heartbeat": str(doc.get("last_heartbeat")),
        }
        print("FACT endpoint=" + json.dumps(out, default=str))
    client.close()

asyncio.run(main())
PY
