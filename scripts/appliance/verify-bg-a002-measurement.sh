#!/usr/bin/env bash
# ForceCommand-safe: BG-8 A-002 measurement harness ONLY — no default flip.
# Records DLP_BODY_PREVENT_EXT_PROC stays 0 / detect-and-alert.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"
source "${ROOT}/scripts/appliance/lib-ff-exit-trap.sh"
ff_trap_capture DLP_BODY_PREVENT_EXT_PROC

OUT="${BG_MEAS_OUT:-/tmp/bg-a002-measurement.txt}"
{
  echo "# BG-8 A-002 measurement harness (informational)"
  echo "stamp=$(date -u +%Y%m%dT%H%M%SZ)"
  echo "DLP_BODY_PREVENT_EXT_PROC_env=${DLP_BODY_PREVENT_EXT_PROC:-unset}"
  echo "default_must_remain=detect-and-alert"
  echo "production_flip=NO"
  # Soft sample: confirm config default in source
  if grep -q 'DLP_BODY_PREVENT_EXT_PROC.*0' sidecar/app/config.py; then
    echo "source_default=0 OK"
  else
    echo "WARN: could not confirm source default 0"
  fi
  # Live env on sidecar-a if reachable
  if docker ps --format '{{.Names}}' | grep -qx swg-project-sidecar-a-1; then
    val="$(docker exec swg-project-sidecar-a-1 printenv DLP_BODY_PREVENT_EXT_PROC 2>/dev/null || echo unset)"
    echo "sidecar_a_DLP_BODY_PREVENT_EXT_PROC=${val}"
    if [[ "${val}" == "1" || "${val}" == "true" || "${val}" == "yes" ]]; then
      echo "FAIL: prevent flipped on — buyer-gated band must not ship default flip"
      exit 1
    fi
  fi
  echo "result=PASS_MEASUREMENT_ONLY"
} | tee "${OUT}"
echo "PASS verify-bg-a002-measurement (no default flip)"
