#!/usr/bin/env bash
# Named-user soak skeleton for sku-25 OSS (honesty bar in docs/ops/capacity-packs.md).
# Target: ≥15 min at ~10 concurrent browsers through the proxy.
# This stub documents the gate and can drive a lightweight load tool when present.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"

DURATION_MIN="${SKU25_SOAK_MINUTES:-15}"
CONCURRENT="${SKU25_SOAK_CONCURRENT:-10}"
PROXY_URL="${SKU25_PROXY_URL:-http://127.0.0.1:8080}"
TARGET_URL="${SKU25_TARGET_URL:-http://example.com/}"

echo "==> sku-25 soak (named-user honesty gate)"
echo "    duration=${DURATION_MIN}m concurrent≈${CONCURRENT} proxy=${PROXY_URL}"
echo "    Docs: docs/ops/capacity-packs.md"

if [[ ! -x "${ROOT}/scripts/ops/verify-oss-stack.sh" ]]; then
  echo "ERROR: verify-oss-stack.sh missing" >&2
  exit 1
fi
./scripts/ops/verify-oss-stack.sh || {
  echo "ERROR: OSS stack not healthy; refuse soak" >&2
  exit 1
}

LOAD_SCRIPT="${ROOT}/scripts/load-test/lab-load-test-timed.sh"
if [[ -x "${LOAD_SCRIPT}" ]]; then
  echo "==> Running timed load via lab-load-test-timed.sh"
  # Map soak params into the existing lab helper when it accepts them.
  DURATION_SECONDS=$((DURATION_MIN * 60)) \
  CONCURRENCY="${CONCURRENT}" \
  PROXY="${PROXY_URL}" \
  URL="${TARGET_URL}" \
    "${LOAD_SCRIPT}" || {
      echo "WARN: load helper exited non-zero — treat as soak not yet proven" >&2
      exit 1
    }
  echo "sku-25-soak: completed via load-test helper"
  exit 0
fi

echo "sku-25-soak: STUB — no load-test helper executable at ${LOAD_SCRIPT}"
echo "  Manually: point ${CONCURRENT} browsers at ${PROXY_URL} for ${DURATION_MIN} minutes."
echo "  Mark pack marketing-proven only after a green named-user soak."
exit 0
