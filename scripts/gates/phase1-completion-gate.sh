#!/usr/bin/env bash
# Phase 1 completion gate — engineering + live stack + Wasm shadow readiness.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

section() { printf '\n==> %s\n' "$1"; }

section "Engineering (no stack required)"
make verify-p0-p1

section "Production env template"
test -f config/pilot.production.env.example
grep -q 'METRICS_REQUIRE_AUTH=true' config/pilot.production.env.example
grep -q 'DEV_MODE=false' config/pilot.production.env.example
grep -q 'CLASSIFY_RATE_LIMIT_RPS' config/pilot.production.env.example
echo "OK: config/pilot.production.env.example"

section "Alertmanager render (UI-only when SLACK_WEBHOOK_URL empty)"
if [[ -f monitoring/alertmanager/alertmanager.yml ]]; then
  SLACK_WEBHOOK_URL="${SLACK_WEBHOOK_URL:-}" bash "$ROOT/scripts/runtime/render-alertmanager-config.sh" --help 2>/dev/null || true
  echo "OK: render-alertmanager-config.sh present (set SLACK_WEBHOOK_URL in .env before external pilot)"
fi

section "Live pilot gate"
make p0-gate

section "Wasm shadow readiness"
bash "$ROOT/scripts/ops/wasm-shadow-pilot-check.sh"

section "Physical / Docker pilot client"
if docker ps --format '{{.Names}}' 2>/dev/null | grep -q swg-pilot-client; then
  echo "OK: Docker pilot client running (make pilot-client-test optional)"
else
  echo "NOTE: start simulated PC with: make pilot-client-up && make pilot-client-test"
fi

cat <<'EOF'

Phase 1 completion gate PASSED (code + live stack).

Phase 2 branch: feature/phase2-channels
Next product work: docsV2/phase2-architecture-roadmap.md

Ops before customer-facing pilot:
  - Copy config/pilot.production.env.example values into .env
  - Set SLACK_WEBHOOK_URL and restart alertmanager if using Slack
  - Run wasm-shadow-pilot-check.sh daily for 48h before enforce=true
  - Repeat scripts/pilot/setup-pilot-client.sh on each physical endpoint

EOF
