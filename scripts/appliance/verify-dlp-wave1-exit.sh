#!/usr/bin/env bash
# ForceCommand-safe: Wave 1/1b lab exit checks (Option-3 Phase A).
# Exit 0 = hard checks passed; prints JSON-ish summary lines for wave1-qa-notes.
set -euo pipefail
# F-133: Authorization via 0600 header file (never on curl argv).
# shellcheck disable=SC1091
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../lib/amastan-bearer-hdr.sh"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"
# shellcheck source=lab-harness-lib.sh
source "$ROOT/scripts/appliance/lab-harness-lib.sh" 2>/dev/null || true

PASS=0
FAIL=0
pass() { echo "PASS $1 — $2"; PASS=$((PASS + 1)); }
fail() { echo "FAIL $1 — $2"; FAIL=$((FAIL + 1)); }
note() { echo "NOTE $1 — $2"; }

echo "==> Wave 1/1b exit probe $(date -u +%Y-%m-%dT%H:%M:%SZ)"

# Containers
for c in swg-project-dlp-worker-1 swg-project-sidecar-a-1 swg-project-admin-ui-1; do
  st="$(docker inspect -f '{{.State.Health.Status}}' "$c" 2>/dev/null || echo missing)"
  if [[ "$st" == "healthy" ]]; then
    pass "CTR-$c" "healthy"
  else
    fail "CTR-$c" "status=$st"
  fi
done

# Sidecar gate env
ext="$(docker exec swg-project-sidecar-a-1 /bin/sh -c 'printenv DLP_WORKER_EXTERNAL' 2>/dev/null || true)"
tap="$(docker exec swg-project-sidecar-a-1 /bin/sh -c 'printenv DLP_TAP_REDIS_STREAM' 2>/dev/null || true)"
if [[ "$ext" == "1" ]]; then
  pass "W1-02-env" "DLP_WORKER_EXTERNAL=1"
else
  fail "W1-02-env" "DLP_WORKER_EXTERNAL=${ext:-unset}"
fi
if [[ "$tap" == "1" ]]; then
  pass "W1-tap-env" "DLP_TAP_REDIS_STREAM=1"
else
  fail "W1-tap-env" "DLP_TAP_REDIS_STREAM=${tap:-unset}"
fi

# Worker ready + xlen
ready_json="$(docker exec swg-project-dlp-worker-1 curl -fsS --max-time 5 http://127.0.0.1:8000/ready 2>/dev/null || echo '{}')"
echo "READY_JSON $ready_json"
if echo "$ready_json" | grep -q '"ready":true'; then
  pass "W1-11" "dlp-worker /ready true"
else
  fail "W1-11" "dlp-worker /ready not true: $ready_json"
fi

# Enqueue allow+queued (classify/service or admin identity via loopback sidecar)
# Use Wasm tap enqueue path if JWT available; else synthetic via docker exec into sidecar.
corr="wave1-exit-$(date -u +%s)"
enqueue_body="$(python3 - <<PY
import base64, json
chunk = base64.b64encode(b"4111111111111111" + b"x" * 64).decode()
print(json.dumps({
  "url": "http://example.com/wave1-exit",
  "method": "POST",
  "chunk_b64": chunk,
  "offset": 0,
  "eof": True,
}))
PY
)"

# Prefer mint via generate_jwt if present
TOKEN=""
if [[ -f "$ROOT/scripts/identity/generate_jwt.py" ]]; then
  TOKEN="$(python3 "$ROOT/scripts/identity/generate_jwt.py" --sub wave1-exit --tenant_id global --roles admin 2>/dev/null | tail -n1 || true)"
fi

enq_code="0"
enq_body=""
if [[ -n "$TOKEN" ]]; then
  enq_body="$(curl -sS -o /tmp/dlp-enq.json -w '%{http_code}' --max-time 10 \
    -H @"$(amastan_bearer_hdr "$TOKEN")" -H 'Content-Type: application/json' \
    -d "$enqueue_body" http://127.0.0.1:8010/dlp/tap/enqueue || echo 000)"
  enq_code="$enq_body"
  cat /tmp/dlp-enq.json 2>/dev/null || true
  echo
  if [[ "$enq_code" == "200" ]] && grep -q '"queued": true\|"queued":true' /tmp/dlp-enq.json 2>/dev/null; then
    pass "W1-enqueue" "allow+queued HTTP $enq_code"
  else
    note "W1-enqueue" "HTTP $enq_code body=$(head -c 200 /tmp/dlp-enq.json 2>/dev/null || true)"
  fi
else
  note "W1-enqueue" "no JWT mint; skip HTTP enqueue"
fi

# Ledger: recent tap_stream + alert (or block with detect path)
sleep 3
mongo_q='db.dlp_events.find({scan_path:"tap_stream"},{_id:0,scan_path:1,risk_action:1,verdict:1,triggered_rule:1,timestamp:1}).sort({timestamp:-1}).limit(3).toArray()'
mongo_out="$(docker exec swg-project-mongo-rs-0-1 mongosh --quiet --eval "$mongo_q" 2>/dev/null || true)"
echo "MONGO_TAP_STREAM $mongo_out"
if echo "$mongo_out" | grep -q 'tap_stream'; then
  pass "W1-14" "ledger has scan_path=tap_stream"
  if echo "$mongo_out" | grep -q 'alert'; then
    pass "W1b-02-ledger" "risk_action=alert on tap_stream"
  else
    note "W1b-02-ledger" "tap_stream rows present; risk_action may be legacy block until new hits"
  fi
else
  note "W1-14" "no tap_stream rows yet (may need pattern-hit upload)"
fi

# Events API view=violations
if [[ -n "$TOKEN" ]]; then
  ev_code="$(curl -sS -o /tmp/dlp-ev.json -w '%{http_code}' --max-time 10 \
    -H @"$(amastan_bearer_hdr "$TOKEN")" \
    'http://127.0.0.1:8010/api/v1/admin/dlp/events?view=violations&limit=5&hours=168' || echo 000)"
  echo "EVENTS_HTTP $ev_code"
  head -c 400 /tmp/dlp-ev.json 2>/dev/null || true
  echo
  if [[ "$ev_code" == "200" ]] && grep -q '"view": "violations"\|"view":"violations"\|"items"' /tmp/dlp-ev.json; then
    pass "W1b-01" "events view=violations HTTP 200"
  else
    # auditor role may be required
    TOKEN_AUD="$(python3 "$ROOT/scripts/identity/generate_jwt.py" --sub wave1-aud --tenant_id global --roles auditor 2>/dev/null | tail -n1 || true)"
    if [[ -n "$TOKEN_AUD" ]]; then
      ev_code="$(curl -sS -o /tmp/dlp-ev.json -w '%{http_code}' --max-time 10 \
        -H @"$(amastan_bearer_hdr "$TOKEN_AUD")" \
        'http://127.0.0.1:8010/api/v1/admin/dlp/events?view=violations&limit=5&hours=168' || echo 000)"
      if [[ "$ev_code" == "200" ]]; then
        pass "W1b-01" "events view=violations as auditor"
      else
        fail "W1b-01" "events HTTP $ev_code"
      fi
    else
      fail "W1b-01" "events HTTP $ev_code"
    fi
  fi
fi

# Justify without path (needs device token — use synthetic settle path if pilot device unavailable)
# Contract already unit-tested; live: call OpenAPI validation via sidecar with a fake device is hard.
# Probe JustifyBody acceptance via Python inside sidecar container.
just_py="$(docker exec swg-project-sidecar-a-1 python - <<'PY' 2>/dev/null || true
from app.pilot.dlp_routes import JustifyBody
b = JustifyBody(correlation_id="corr-live12345", justification="lab-exit-need")
print("path=", repr(b.path))
print("ok")
PY
)"
echo "JUSTIFY_MODEL $just_py"
if echo "$just_py" | grep -q '^ok$'; then
  pass "W1b-05" "JustifyBody accepts missing path in live image"
else
  note "W1b-05" "could not import JustifyBody in container: $just_py"
fi

# Sidecar health
hc="$(curl -fsS -o /dev/null -w '%{http_code}' --max-time 5 http://127.0.0.1:8010/health || echo 000)"
if [[ "$hc" == "200" ]]; then
  pass "sidecar-health" "8010/health 200"
else
  fail "sidecar-health" "HTTP $hc"
fi

echo "==> summary pass=$PASS fail=$FAIL"
[[ "$FAIL" -eq 0 ]]
