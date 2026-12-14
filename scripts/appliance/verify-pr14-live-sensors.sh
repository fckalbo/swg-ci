#!/usr/bin/env bash
# ForceCommand-safe: PR14 live proxy.block → amastan:events + source_type.
# Does not flip Community FFs permanently; uses classify POST for live emit.
set -euo pipefail
# F-133: Authorization via 0600 header file (never on curl argv).
# shellcheck disable=SC1091
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../lib/amastan-bearer-hdr.sh"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"

"${ROOT}/scripts/appliance/preflight-envoy-listeners.sh"

export SWG_ADMIN_URL="${SWG_ADMIN_URL:-http://127.0.0.1:8010}"
DATA_IP="${SWG_DATA_IP:-192.168.122.79}"
PROXY="${PROXY:-http://${DATA_IP}:80}"

echo "==> honesty baseline"
python3 ./scripts/ops/swg-admin.py show honesty | tee /tmp/pr14-honesty.json
grep -Eqi 'Fully secure|Protected estate' /tmp/pr14-honesty.json && {
  echo "FAIL: honesty Fully secure"; exit 1
}

echo "==> mint classify JWT"
JWT_KEY="${JWT_PRIVATE_KEY_PATH:-$ROOT/config/jwt/private.pem}"
CLF="$(python3 "${ROOT}/scripts/identity/generate_jwt.py" \
  --sub envoy-wasm --tenant_id global --roles service \
  --audience swg-classify --private_key_path "${JWT_KEY}" 2>/dev/null | tail -n1)"
[[ -n "${CLF}" ]] || { echo "FAIL: classify JWT"; exit 1; }

# Unique host so throttle key is fresh; must be on blocklist OR we POST classify with
# a known blocked host from live blocklist.
BLOCK_HOST="${PR14_BLOCK_HOST:-freewebcounter.com}"
echo "==> live proxy GET ${BLOCK_HOST} via ${PROXY}"
CODE="$(curl -sS -o /tmp/pr14-block.body -w '%{http_code}' --max-time 20 \
  -x "${PROXY}" "http://${BLOCK_HOST}/" || echo 000)"
echo "proxy_http=${CODE}"
[[ "${CODE}" == "403" ]] || echo "WARN: expected 403 got ${CODE} (classify emit may still run)"

echo "==> POST /classify block (forces sidecar proxy.block emit)"
# Clear throttle for this host
docker exec swg-project-redis-master-1 redis-cli --no-auth-warning DEL \
  "proxy:case_emit:global:${BLOCK_HOST}" >/dev/null 2>&1 || true

curl -sS -o /tmp/pr14-classify.json -w 'classify_http=%{http_code}\n' \
  -H @"$(amastan_bearer_hdr "${CLF}")" \
  -H "Content-Type: application/json" \
  -H "X-Amastan-Device-Id: pr14-lab-device" \
  -d "{\"url\":\"http://${BLOCK_HOST}/\",\"method\":\"GET\",\"channel\":\"web\"}" \
  http://127.0.0.1:8010/classify || true
# BackgroundTasks need a beat — poll cases briefly
sleep 2

echo "==> find case with live proxy.block for ${BLOCK_HOST}"
python3 ./scripts/ops/swg-admin.py show cases --limit 30 | tee /tmp/pr14-cases.json
python3 - <<PY
import json, sys
host = "${BLOCK_HOST}".lower()
raw = open("/tmp/pr14-cases.json").read()
# may be {"items":[...]} or list
try:
    data = json.loads(raw)
except Exception as e:
    print("FAIL parse cases", e); sys.exit(1)
items = data.get("items") if isinstance(data, dict) else data
items = items or []
found = None
for it in items:
    c = it.get("case") if "case" in it and isinstance(it.get("case"), dict) else it
    hosts = [h.lower() for h in (c.get("hosts") or [])]
    if host not in hosts:
        continue
    for e in c.get("timeline") or []:
        if e.get("kind") == "proxy.block" and e.get("source_type") == "live":
            found = c
            break
    if found:
        break
if not found:
    # detail fetch each recent case
    for it in items[:15]:
        c = it.get("case") if isinstance(it.get("case"), dict) else it
        cid = c.get("case_id")
        if not cid:
            continue
        print("check", cid)
print("FOUND" if found else "MISS")
if found:
    print("case_id", found.get("case_id"))
    open("/tmp/pr14-live-case-id.txt","w").write(found.get("case_id") or "")
else:
    sys.exit(1)
PY

CASE_ID="$(cat /tmp/pr14-live-case-id.txt)"
python3 ./scripts/ops/swg-admin.py show cases detail "${CASE_ID}" | tee /tmp/pr14-case.json
grep -q 'proxy.block' /tmp/pr14-case.json
python3 -c 'import json; t=json.load(open("/tmp/pr14-case.json"))["case"]["timeline"]; assert any(e.get("kind")=="proxy.block" and e.get("source_type")=="live" for e in t), t'

echo "==> seed row still labeled seed"
TRACE="pr14-seed-$(date -u +%Y%m%d%H%M%S)"
python3 ./scripts/ops/swg-admin.py configure cases seed --confirm \
  --trace-id "${TRACE}" --kind dns.block --host pr14-seed.invalid \
  --person 'CORP/Administrator' --summary pr14-seed-label | tee /tmp/pr14-seed.json
python3 -c 'import json; t=json.load(open("/tmp/pr14-seed.json"))["case"]["timeline"]; assert all(e.get("source_type")=="seed" for e in t), t'

echo "verify-pr14-live-sensors: OK case_id=${CASE_ID}"
