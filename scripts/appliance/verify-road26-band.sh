#!/usr/bin/env bash
# ForceCommand-safe: master verify for road_26 once-band (A→B→C→D→E).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"
source "${ROOT}/scripts/appliance/lib-ff-exit-trap.sh"
ff_trap_capture FF_SHADOW_IT_POLISH FF_DLP_QUEUE FF_PROXY_COMPLIANCE_VISIBILITY

export SWG_ADMIN_URL="${SWG_ADMIN_URL:-http://127.0.0.1:8010}"
OUT_DIR="${R26_OUT_DIR:-${ROOT}/docs/audits/dlp-future-container-2026-10-27}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
ARTIFACT="${OUT_DIR}/measurements-road26-band-${STAMP}.md"
mkdir -p "${OUT_DIR}"

echo "==> /ready start"
curl -sf -o /dev/null "http://127.0.0.1:8010/ready"

echo "==> Envoy :80 preflight (informational)"
./scripts/appliance/preflight-envoy-listeners.sh || echo "WARN: envoy preflight non-zero (lab NOSRV possible)"

chmod +x scripts/appliance/verify-road26-ff*.sh scripts/appliance/check-ff-exit-traps.sh
./scripts/appliance/check-ff-exit-traps.sh

for step in \
  verify-road26-ff1-harden.sh \
  verify-road26-ff2-directory.sh \
  verify-road26-ff3-shadowit.sh \
  verify-road26-ff15-dlpqueue.sh \
  verify-road26-ff4-runbook.sh
do
  echo "==> ${step}"
  "./scripts/appliance/${step}"
done

echo "==> /ready end"
curl -sf -o /dev/null "http://127.0.0.1:8010/ready"

{
  echo "# road_26 once-band ${STAMP}"
  echo
  echo "- A ff_1+ff_14 harden PASS"
  echo "- B ff_2 directory team-rules PASS"
  echo "- C ff_3 shadow-IT action PASS"
  echo "- D ff_15 DLP queue deepen PASS"
  echo "- E ff_4 slim runbook PASS"
  echo "- PARTIAL: ff_13 signal-only (PR29); ff_16 PARTIAL-as-done (PR31); no enforcement / safe ChatGPT"
} > "${ARTIFACT}"

echo "PASS verify-road26-band artifact=${ARTIFACT}"
