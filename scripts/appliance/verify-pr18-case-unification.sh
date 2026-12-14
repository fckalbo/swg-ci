#!/usr/bin/env bash
# ForceCommand-safe: PR18 One Story deepen — DLP workflow + RBI on case detail.
# Honesty: correlator projection + read-only links — not CRM / not EDR / not second case store.
# Uses docker exec -i + helper .py files (plain `docker exec python3 - <<` drops stdin).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"

export SWG_ADMIN_URL="${SWG_ADMIN_URL:-http://127.0.0.1:8010}"
TRACE="pr18-$(date -u +%Y%m%d%H%M%S)"
HOST="chatgpt.com"
BANNED='Fully secure|Protected estate|CRM on appliance|replaces EDR'
SIDECAR="${PR18_SIDECAR:-swg-project-sidecar-a-1}"

echo "==> unit hydrate import (${SIDECAR})"
docker cp "${ROOT}/scripts/appliance/pr18_check_hydrate.py" "${SIDECAR}:/tmp/pr18_check_hydrate.py"
docker exec -w /app -e PYTHONPATH=/app "${SIDECAR}" python3 /tmp/pr18_check_hydrate.py

echo "==> seed investigation case trace=${TRACE}"
python3 ./scripts/ops/swg-admin.py configure cases seed --confirm \
  --trace-id "${TRACE}" \
  --kind lab.seed \
  --host "${HOST}" \
  --person 'CORP/Administrator' \
  --device-id WIN11-01 \
  --hostname WIN11-01 \
  --summary "PR18 seed host ${HOST}" | tee /tmp/pr18-seed.json

CASE_ID="$(python3 -c 'import json; print(json.load(open("/tmp/pr18-seed.json"))["case"]["case_id"])')"
echo "FACT case_id=${CASE_ID} trace=${TRACE}"

echo "==> insert dlp_cases + dlp_events + rbi_sessions; emit into same trace"
docker cp "${ROOT}/scripts/appliance/pr18_seed_links.py" "${SIDECAR}:/tmp/pr18_seed_links.py"
docker exec -w /app -e PYTHONPATH=/app -e TRACE="${TRACE}" -e HOST="${HOST}" \
  "${SIDECAR}" python3 /tmp/pr18_seed_links.py

echo "==> show cases detail"
python3 ./scripts/ops/swg-admin.py show cases detail "${CASE_ID}" | tee /tmp/pr18-detail.json
grep -Eqi "${BANNED}" /tmp/pr18-detail.json && { echo "FAIL: banned honesty"; exit 1; }
python3 - <<'PY'
import json
d=json.load(open("/tmp/pr18-detail.json"))
c=d.get("case") or d
hon=(c.get("honesty") or "")
assert "CRM" in hon or "crm" in hon.lower(), hon
assert "v1-pr18" in str(c.get("assembly") or ""), c.get("assembly")
wf=c.get("dlp_workflow") or []
assert wf, f"expected dlp_workflow, got {wf}"
assert any((w.get("case_status")=="assigned") for w in wf), wf
tl=c.get("timeline") or []
kinds=[str(e.get("kind")) for e in tl]
assert any(k.startswith("dlp") for k in kinds), kinds
assert any(k=="proxy.rbi" for k in kinds) or (c.get("rbi_sessions") or []), (kinds, c.get("rbi_sessions"))
print("OK: detail has dlp_workflow + RBI")
PY

MGMT_IP="${SWG_MGMT_IP:-192.168.122.78}"
if [[ -f config/dynamic/appliance-lan-ip.env ]]; then
  set -a
  # shellcheck disable=SC1091
  source config/dynamic/appliance-lan-ip.env
  set +a
  MGMT_IP="${SWG_MGMT_IP:-$MGMT_IP}"
fi
code="$(curl -sS -o /dev/null -w '%{http_code}' --connect-timeout 3 "http://${MGMT_IP}:8080/cases/${CASE_ID}" || true)"
echo "FACT spa_cases_http=${code}"
[[ "${code}" == "200" || "${code}" == "304" ]] || echo "WARN: SPA code ${code} (auth may apply)"

echo "PASS verify-pr18-case-unification"
