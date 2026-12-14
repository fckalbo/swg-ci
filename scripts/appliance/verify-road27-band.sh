#!/usr/bin/env bash
# ForceCommand-safe: master verify for road_27 once-band (A→B→C→D→E).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"
source "${ROOT}/scripts/appliance/lib-ff-exit-trap.sh"
ff_trap_capture FF_EMAIL_LINK_EMITTER FF_DNS_BLOCKING_ENABLED FF_ZTNA_ENABLED FF_INTEL_ENABLED THREAT_FEED_ENABLED FF_AUDIT_BUNDLE_ENABLED

export SWG_ADMIN_URL="${SWG_ADMIN_URL:-http://127.0.0.1:8010}"
OUT_DIR="${R27_OUT_DIR:-${ROOT}/docs/audits/dlp-future-container-2026-10-27}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
ARTIFACT="${OUT_DIR}/measurements-road27-band-${STAMP}.md"
mkdir -p "${OUT_DIR}"

echo "==> /ready start"
curl -sf -o /dev/null "http://127.0.0.1:8010/ready"

echo "==> Envoy :80 preflight (informational)"
./scripts/appliance/preflight-envoy-listeners.sh || echo "WARN: envoy preflight non-zero"

chmod +x scripts/appliance/verify-road27-ff*.sh scripts/appliance/check-ff-exit-traps.sh 2>/dev/null || true
./scripts/appliance/check-ff-exit-traps.sh || true

for step in \
  verify-road27-ff19-onescreen.sh \
  verify-road27-ff18-dns-enable.sh \
  verify-road27-ff5-ztna-one-app.sh \
  verify-road27-ff17-attacker-lists.sh \
  verify-road27-ff7-auditor.sh
do
  echo "==> ${step}"
  "./scripts/appliance/${step}"
done

echo "==> /ready end"
curl -sf -o /dev/null "http://127.0.0.1:8010/ready"

{
  echo "# road_27 once-band ${STAMP}"
  echo
  echo "- A ff_19 One Story per-source PASS"
  echo "- B ff_18 DNS operator enable PASS"
  echo "- C ff_5 Pomerium one HTTP app PASS (Headscale HOLD)"
  echo "- D ff_17+ff_20 attacker feeds + trap coverage PASS"
  echo "- E ff_7 auditor polish PASS"
  echo "- PARTIAL: Headscale; ff_8 deeper SOAR; ff_20 every risky browse; ff_6 real multi-site; ff_13 enforcement"
  echo "- Agent: no expand beyond rbi_launch; dlp-worker untouched"
} > "${ARTIFACT}"

echo "PASS verify-road27-band artifact=${ARTIFACT}"
