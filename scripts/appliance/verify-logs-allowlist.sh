#!/usr/bin/env bash
# ForceCommand-safe: Logs picker allowlist + query of a real Promtail label.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"
echo "FACT FAIL_OPEN=$(docker exec swg-project-sidecar-a-1 printenv FAIL_OPEN || true)"
SIDECAR="${SIDECAR_URL:-http://127.0.0.1:8010}"
JWT_KEY="${JWT_PRIVATE_KEY_PATH:-$ROOT/config/jwt/private.pem}"
JWT="$(python3 "${ROOT}/scripts/identity/generate_jwt.py" \
  --sub "logs-verify" --tenant_id global --roles auditor,admin \
  --audience swg-admin-api --private_key_path "${JWT_KEY}" 2>/dev/null | tail -n1)"
echo "FACT jwt_len=${#JWT}"

python3 - "$SIDECAR" "$JWT" <<'PY'
import json, sys, urllib.request

sidecar, token = sys.argv[1], sys.argv[2]
headers = {"Authorization": f"Bearer {token}"}

def get(path):
    req = urllib.request.Request(sidecar + path, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            body = resp.read().decode()
            return resp.status, body
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()

status, body = get("/api/logs/services")
assert status == 200, (status, body[:300])
names = json.loads(body).get("services") or []
print("FACT services_n=%s" % len(names))
for need in ("swg-sidecar-a", "swg-sidecar-c", "swg-sidecar-d", "swg-cert-rotator"):
    assert need in names, "missing " + need
    print("FACT has_%s=1" % need)
assert "sidecar" not in names
assert "all" not in names

for alias in ("sidecar", "all"):
    st, b = get("/api/logs/query?service=%s&minutes=15&limit=5" % alias)
    assert st == 400, (alias, st, b[:200])
    detail = json.loads(b).get("detail")
    assert detail == "Service is not in the allowlist", (alias, detail)
    print("FACT reject_%s=400" % alias)

st, b = get("/api/logs/query?service=swg-sidecar-a&minutes=60&limit=8")
assert st == 200, (st, b[:300])
payload = json.loads(b)
lines = payload.get("lines") or []
print("FACT sidecar_a_http=200 lines=%s" % len(lines))
assert lines, "expected Loki lines for swg-sidecar-a"
print("FACT sidecar_a_sample=%s" % (lines[0].get("line") or "")[:80])

st, b = get("/api/logs/query?service=swg-sidecar-c&minutes=60&limit=5")
assert st == 200, (st, b[:300])
print("FACT sidecar_c_http=200 lines=%s" % len(json.loads(b).get("lines") or []))

st, b = get("/api/logs/loki/stats")
assert st == 200, (st, b[:200])
stats = json.loads(b)
print("FACT loki_ready=%s" % stats.get("ready"))
assert stats.get("ready") is True
PY

echo "VERIFY_LOGS_ALLOWLIST_OK"
