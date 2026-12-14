#!/usr/bin/env bash
# Probe Triton ready endpoints from inside the Triton container (ForceCommand-safe).
# Prints parseable lines; does not change sidecar env (SWG_ML_DISABLED / FAIL_OPEN).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"

TRITON="${TRITON_CONTAINER:-swg-project-triton-1}"
SIDECAR="${SIDECAR_CONTAINER:-swg-project-sidecar-a-1}"

section() { printf '\n======== %s ========\n' "$1"; }

curl_triton() {
  local path="$1"
  docker exec "${TRITON}" curl -sS --max-time 8 -o - -w '\nHTTP_CODE:%{http_code}' \
    "http://localhost:8000${path}" 2>&1 || true
}

probe_one() {
  local label="$1" path="$2"
  local body code excerpt
  body="$(curl_triton "${path}")"
  code="$(printf '%s\n' "${body}" | awk -F: '/^HTTP_CODE:/{print $2; exit}')"
  code="${code:-000}"
  excerpt="$(printf '%s\n' "${body}" | sed '/^HTTP_CODE:/d' | tr '\n' ' ' | cut -c1-240)"
  printf 'PROBE\t%s\t%s\thttp=%s\tbody=%s\n' "${label}" "${path}" "${code}" "${excerpt}"
}

section "container"
if docker ps --format '{{.Names}}' | grep -qx "${TRITON}"; then
  echo "PROBE	container	${TRITON}	running"
else
  echo "PROBE	container	${TRITON}	missing"
  echo "SKIP: ${TRITON} not running"
  exit 2
fi

section "sidecar ML env (record only)"
ML_DISABLED="$(docker exec "${SIDECAR}" printenv SWG_ML_DISABLED 2>/dev/null || true)"
FAIL_OPEN="$(docker exec "${SIDECAR}" printenv FAIL_OPEN 2>/dev/null || true)"
printf 'PROBE\tml_env\tSWG_ML_DISABLED=%s\tFAIL_OPEN=%s\n' "${ML_DISABLED:-<unset>}" "${FAIL_OPEN:-<unset>}"

section "triton ready"
probe_one "edge_ai" "/v2/models/edge_ai/ready"
probe_one "heavy_ai" "/v2/models/heavy_ai/ready"
probe_one "health" "/v2/health/ready"

section "done"
