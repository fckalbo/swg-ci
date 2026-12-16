#!/usr/bin/env bash
# W5-ACCESS-P1 Slice E — live proof checklist for Lite + Community (CTO host / appliance).
# Does not claim pass without running the named proofs. Reuses existing ZTNA prove scripts.
#
# Required cases (design §5 Slice E):
#  1 allowed user → 200 after OIDC
#  2 denied user → refused after OIDC
#  3 remove member → refused after sync/compile (+ session caveat + sync-held)
#  4 module off → not_available; :8445 not listening
#  5 Pomerium down → access_enforced false
#  6 domain ACL attempt → 422; never enforced if domains forced
#  7 zero grants → every IdP user refused (deny sentinel on pomerium/pomerium:v0.28.0)
#  8 compile failure → last_compile_ok=False → not enforced
#
# Usage (on appliance, after deploy + ensure-pomerium-secrets.sh):
#   ./scripts/appliance/prove-w5-access-p1-live.sh
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"
SIDECAR="${SWG_ADMIN_URL:-http://127.0.0.1:8010}"

echo "W5-ACCESS-P1 live proof packaging"
echo "1) Ensure secrets: ./scripts/appliance/ensure-pomerium-secrets.sh"
echo "2) Browser OIDC allow/deny: ./scripts/appliance/prove-ztna-browser-oidc.sh"
echo "3) One-app band: ./scripts/appliance/verify-road27-ff5-ztna-one-app.sh"
echo "4) Access e2e smoke (no domain ACL): ./scripts/appliance/smoke-access-control-e2e.sh"
echo
echo "API checks (run with admin token):"
cat <<EOF
# 6 domain ACL refused
curl -sS -o /tmp/w5-dom.json -w '%{http_code}' -X POST ${SIDECAR}/api/v1/ztna/apps \\
  -H "Authorization: Bearer \$TOKEN" -H 'Content-Type: application/json' \\
  -d '{"app_id":"deny-domain","from_url":"https://ztna-app.lab:8445/x","to_url":"http://ztna-demo-app:80","allowed_domains":["ai-swg.local"]}'
# expect 422 domain_acl_forbidden

# 5/8 access_enforced sensors
curl -sS ${SIDECAR}/api/v1/ztna/status -H "Authorization: Bearer \$TOKEN" | python3 -c \\
  'import json,sys; d=json.load(sys.stdin); print("status",d.get("status"),"access_enforced",d.get("access_enforced"),"reasons",d.get("access_reasons"),"revoke",d.get("revoke_bound_seconds"))'
# status=ok must NOT imply access_enforced true

# 7 zero-grants deny sentinel in rendered YAML
grep -n '__amastan_deny_all@invalid.invalid' data/pomerium/config.yaml || \\
  echo "FAIL: deny sentinel missing when grants empty"

# Measure Pomerium reload latency after compile (file mount; no SIGHUP in code):
# time between compile_status.pomerium_hash change and first denied/allowed probe.
EOF
echo
echo "This script only prints the checklist — run the named commands on the appliance."
echo "prove-w5-access-p1-live: checklist printed (no live claim)"
