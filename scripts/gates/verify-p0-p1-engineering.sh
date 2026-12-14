#!/usr/bin/env bash
# Repo-verifiable P0/P1 engineering checks (no live Docker stack required).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

PY="${ROOT}/.venv/bin/python"
if [[ ! -x "$PY" ]]; then
  echo "ERROR: .venv/bin/python not found; create venv and install sidecar dev deps." >&2
  exit 1
fi

section() { printf '\n==> %s\n' "$1"; }

section "Compose validate (HA + ha-redundant)"
docker compose -p swg-project -f docker-compose.yml -f compose/archive/docker-compose.ha-data.yml \
  --profile appliance --profile ha-redundant config --quiet
docker compose -p swg-project -f docker-compose.yml -f compose/archive/docker-compose.email.yml \
  -f compose/archive/docker-compose.ha-data.yml \
  --profile appliance --profile ha-redundant --profile email config --quiet
docker compose -p swg-project -f docker-compose.yml -f compose/archive/docker-compose.ha-data.yml \
  --profile appliance --profile ha-sp config --quiet

section "Compose validate (edge-ai overlay)"
docker compose -p swg-project -f docker-compose.yml -f compose/archive/docker-compose.ha-data.yml \
  -f compose/archive/docker-compose.ai.yml \
  --profile appliance --profile ha-redundant --profile edge-ai config --quiet

section "Compose validate (VMware staging overlay)"
./scripts/archive/eval-staging/validate-vmware-staging-compose.sh

section "P0 artifacts"
test -f scripts/ops/p0-pilot-gate.sh
test -f scripts/runtime/reload-envoy-listeners.sh
grep -q 'APPEAL_BASE_URL' .env.example
grep -q 'FAIL_OPEN' .env.example
grep -q 'SLACK_WEBHOOK_URL' .env.example
grep -q '/appeal' sidecar/app/templates/listeners.yaml.j2
grep -q 'generate_request_id' sidecar/app/templates/listeners.yaml.j2
grep -q 'opentelemetry' sidecar/app/templates/listeners.yaml.j2

section "P1 artifacts"
test -f sidecar/app/rbac.py
test -f .github/workflows/security-sast.yml
test -f sidecar/app/classifier_routes.py
test -f sidecar/app/classifier_ml.py
test -f sidecar/app/classifier_policy.py
test -f sidecar/app/edge_policy/snapshot_builder.py
test -f sidecar/app/workers/whitelist_feed.py
test -f sidecar/app/workers/domain_blocklist_feed.py
test -f scripts/runtime/bootstrap-policy-lists.sh
test -f scripts/ops/wasm-shadow-pilot-check.sh
test -f scripts/gates/phase1-completion-gate.sh
test -f config/pilot.production.env.example
grep -q 'WHITELIST_TRANCO_AUTO_REFRESH' .env.example
grep -q 'EDGE_POLICY_ENABLED' .env.example
grep -q 'METRICS_REQUIRE_AUTH=true' config/pilot.production.env.example
grep -q 'principal_has_required_role' sidecar/app/rbac.py
# Preferential prefix location (DNS re-resolve via $grafana_upstream) — not bare "location /grafana/".
grep -Eq 'location[[:space:]]+(\^~[[:space:]]+)?/grafana/' admin-ui/nginx.prod.conf
grep -q 'GRAFANA_ADMIN_PASSWORD' compose/archive/docker-compose.prod.yml

section "Stabilization regression (v1.0.1)"
LAZY_MILVUS_INIT=true "$PY" -m pytest \
  sidecar/tests/test_siem_circuit_spill.py \
  sidecar/tests/test_timezone_regression.py \
  sidecar/tests/test_bloom_regression.py \
  sidecar/tests/test_survival_slot1.py \
  sidecar/tests/test_export_buffer_streaming.py \
  sidecar/tests/test_pilot_enroll_timezone.py \
  sidecar/tests/test_network_provisioning_api.py \
  sidecar/tests/test_appliance_setup_gate.py \
  -q --no-cov -m "not integration and not milvus"

section "Host-agent network provisioning (unit)"
PYTHONPATH="${ROOT}/host-agent" "$PY" -m pytest host-agent/tests/ -q --no-cov

section "Sidecar tests (RBAC + classifier)"
LAZY_MILVUS_INIT=true "$PY" -m pytest \
  sidecar/tests/test_rbac_and_roles.py \
  sidecar/tests/test_admin_rbac.py \
  sidecar/tests/test_classifier_pure.py \
  sidecar/tests/test_classify_branches.py \
  sidecar/tests/test_classifier.py \
  -q --no-cov -m "not integration and not milvus"

section "Bandit (high severity only, CI parity)"
"$PY" -m bandit -r sidecar/app -lll -q

# PUBLIC CI COPY ONLY (fckalbo/swg-ci): docs/ is deliberately not published (internal audits,
# lab material). The two docs-only checks below run in the real repository (Kabdi-Kalboddine).
section "docsV2 HTML drift + docs-portal ledger sync"
echo "SKIPPED IN THE PUBLIC CI COPY: docs/ is not published; checked in the real repository"

section "P0/P1 engineering verification complete"
echo "Live stack: run 'make p0-gate' when HA services are healthy."
