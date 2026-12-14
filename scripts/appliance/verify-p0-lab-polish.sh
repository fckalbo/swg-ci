#!/usr/bin/env bash
# ForceCommand-safe: P0 lab polish (envoy preflight, person slash, seed label, no agent).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"

echo "==> P0.1 preflight-envoy-listeners"
"${ROOT}/scripts/appliance/preflight-envoy-listeners.sh"

echo "==> P0.2 person DOMAIN/user → DOMAIN\\user"
python3 - <<'PY'
# Inline (host venv may lack sidecar deps); must match store.normalize_person
def normalize_person(person):
    if person is None:
        return None
    p = str(person).strip()
    if not p:
        return None
    if "\\" not in p and "/" in p:
        left, _, right = p.partition("/")
        if left and right and "/" not in right:
            return f"{left}\\{right}"
    return p
assert normalize_person("CORP/Administrator") == r"CORP\Administrator"
assert normalize_person(r"CORP\Administrator") == r"CORP\Administrator"
assert normalize_person("alice") == "alice"
print("OK: normalize_person")
PY

export SWG_ADMIN_URL="${SWG_ADMIN_URL:-http://127.0.0.1:8010}"
TRACE="p0-$(date -u +%Y%m%d%H%M%S)"
python3 ./scripts/ops/swg-admin.py configure cases seed --confirm \
  --trace-id "${TRACE}" --kind lab.seed --host p0-person.test \
  --person 'CORP/Administrator' --device-id WIN11-01 --hostname WIN11-01 \
  --summary p0-person | tee /tmp/p0-seed.json
python3 - <<'PY'
import json
c = json.load(open("/tmp/p0-seed.json"))["case"]
assert c.get("person") == r"CORP\Administrator", c.get("person")
tl = c.get("timeline") or []
assert any(e.get("source_type") == "seed" for e in tl), tl
print("OK: seed person + source_type=seed")
PY

echo "==> P0.3 CLI heartbeat honesty note (docs only)"
cat <<'EOF'
NOTE: SWG-Agent-CLI heartbeat may print ERROR: not enrolled when run as interactive
user (token decrypt / ACL). Service pipe heartbeat (status heartbeat_source=pipe) is
the live control-plane signal — do not treat CLI HB alone as enroll failure.
EOF

echo "==> P0.4 buyer-demo seed note (FF-aware)"
python3 ./scripts/ops/swg-admin.py show honesty | tee /tmp/p0-honesty.json >/dev/null
if grep -q '"FF_FILE_SCAN_ENABLED": false\|"FF_FILE_SCAN_ENABLED":false' /tmp/p0-honesty.json; then
  echo "NOTE: seed rows present; live sensor detection not enabled"
fi

echo "verify-p0-lab-polish: OK"
