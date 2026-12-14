#!/usr/bin/env bash
# ForceCommand-safe: BG-10 classify-steal measurement harness ONLY — DLP_ENGINE_CLASSIFY stays 0.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"
source "${ROOT}/scripts/appliance/lib-ff-exit-trap.sh"
ff_trap_capture DLP_ENGINE_CLASSIFY

OUT="${BG_MEAS_OUT:-/tmp/bg-classify-steal-measurement.txt}"
{
  echo "# BG-10 classify-steal measurement harness (informational)"
  echo "stamp=$(date -u +%Y%m%dT%H%M%SZ)"
  echo "DLP_ENGINE_CLASSIFY_env=${DLP_ENGINE_CLASSIFY:-unset}"
  echo "production_flip=NO"
  if grep -q 'DLP_ENGINE_CLASSIFY.*os.getenv' sidecar/app/config.py; then
    echo "source_hold_documented OK"
  fi
  if docker ps --format '{{.Names}}' | grep -qx swg-project-sidecar-a-1; then
    val="$(docker exec swg-project-sidecar-a-1 printenv DLP_ENGINE_CLASSIFY 2>/dev/null || echo unset)"
    echo "sidecar_a_DLP_ENGINE_CLASSIFY=${val}"
    if [[ "${val}" == "1" || "${val}" == "true" || "${val}" == "yes" ]]; then
      echo "FAIL: classify steal flipped on — band must keep DLP_ENGINE_CLASSIFY=0"
      exit 1
    fi
  fi
  echo "result=PASS_MEASUREMENT_ONLY"
} | tee "${OUT}"
echo "PASS verify-bg-classify-steal-measurement (classify stays 0)"
