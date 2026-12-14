#!/usr/bin/env bash
# Single entry point for the 45-minute pilot demo (Phase 1.2).
# Runs walkthrough → traffic generation → trace validation → appeal E2E smoke.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

SKIP_STACK_UP="${SKIP_STACK_UP:-0}"
SKIP_APPEAL_E2E="${SKIP_APPEAL_E2E:-0}"

section() {
  printf '\n════════════════════════════════════════════════════════════════\n'
  printf '  %s\n' "$1"
  printf '════════════════════════════════════════════════════════════════\n\n'
}

section "Phase A — Demo walkthrough (stack, block, appeal approve)"
if [[ "$SKIP_STACK_UP" == "1" ]]; then
  echo "(SKIP_STACK_UP=1: assuming HA stack already running)"
else
  bash "$ROOT/scripts/ops/demo-walkthrough.sh"
fi

section "Phase B — Pilot traffic (allow / block / RBI metrics for Grafana)"
bash "$ROOT/scripts/ops/demo_pilot_traffic.sh"

section "Phase C — Trace validation (HAProxy → Envoy → sidecar → Tempo)"
bash "$ROOT/scripts/ops/trace_validation.sh"

if [[ "$SKIP_APPEAL_E2E" != "1" ]]; then
  section "Phase D — Appeal E2E regression (gateway block page → /appeal → admin API)"
  bash "$ROOT/scripts/ops/test-appeal-e2e.sh"
fi

section "Pilot demo complete"
cat <<'EOF'
Next steps for presenters:
  • Grafana HA:     http://127.0.0.1:3001  (Executive Overview, AI-SWG Overview)
  • Admin UI:       http://127.0.0.1:5173  (Health, Appeals, Dashboard KPI embeds)
  • Tempo:          Explore → trace from trace_validation.sh output
  • Full checklist: docsV2/pilot-readiness-checklist.md
EOF
