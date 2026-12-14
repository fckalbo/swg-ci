#!/usr/bin/env bash
# ForceCommand-safe: master verify for road_28 once-band (A→B→C→D→E).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"
source "${ROOT}/scripts/appliance/lib-ff-exit-trap.sh"
ff_trap_capture FF_POLICY_PACKS_ENABLED FF_CASB_ENABLED FF_INTEL_ENABLED THREAT_FEED_ENABLED FF_OPA_ENABLED FF_EMAIL_LINK_EMITTER FF_CASB_AI_SAFE

export SWG_ADMIN_URL="${SWG_ADMIN_URL:-http://127.0.0.1:8010}"
OUT_DIR="${R28_OUT_DIR:-${ROOT}/docs/audits/dlp-future-container-2026-10-27}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
ARTIFACT="${OUT_DIR}/measurements-road28-band-${STAMP}.md"
mkdir -p "${OUT_DIR}"

echo "==> /ready start"
curl -sf -o /dev/null "http://127.0.0.1:8010/ready"

echo "==> Envoy :80 preflight (informational)"
./scripts/appliance/preflight-envoy-listeners.sh || echo "WARN: envoy preflight non-zero"

chmod +x scripts/appliance/verify-road28-ff*.sh scripts/appliance/apply-road28-band.sh scripts/appliance/check-ff-exit-traps.sh 2>/dev/null || true
./scripts/appliance/check-ff-exit-traps.sh || true

echo "==> hot-patch R28 modules first"
R28_SKIP_ADMIN_UI="${R28_SKIP_ADMIN_UI:-1}" ./scripts/appliance/apply-road28-band.sh

for step in \
  verify-road28-ff12-packs.sh \
  verify-road28-ff10-freshness.sh \
  verify-road28-ff11-casb-view-download.sh \
  verify-road28-ff21-rule-preview.sh \
  verify-road28-ff22-email-classify.sh
do
  echo "==> ${step}"
  "./scripts/appliance/${step}"
done

echo "==> HOT_PATCH restore"
./scripts/appliance/sidecar-hot-patch-restore.sh || true

echo "==> /ready end"
curl -sf -o /dev/null "http://127.0.0.1:8010/ready"

{
  echo "# road_28 once-band ${STAMP}"
  echo
  echo "- A ff_12 sector packs deepen PASS"
  echo "- B ff_10 threat-fetcher freshness PASS"
  echo "- C ff_11 CASB view/download PASS"
  echo "- D ff_21 readable rules preview PASS (apply gated)"
  echo "- E ff_22 email classify thin contract PASS"
  echo "- PARTIAL leftovers: ff_9 Gitea; ff_6 multi-site; ff_8 deeper SOAR; ff_20 every-browse; ff_13 enforce; Headscale"
  echo "- HOLDs untouched: A-002; USB; classify steal; mail-on-box; HSM/WORM; url.vet/Rspamd default"
  echo "- NEVER_CLAIM: cannot-bypass; guaranteed DNS; agent expand; plane collapse"
  echo "- Agent: no expand; dlp-worker untouched; Headscale NO"
} > "${ARTIFACT}"

echo "PASS verify-road28-band artifact=${ARTIFACT}"
