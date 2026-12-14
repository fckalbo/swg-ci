#!/usr/bin/env bash
# ForceCommand-safe: M1 PR1 smoke — EICAR, clean cache, clamav stop → /ready + fail_open skipped.
set -euo pipefail
# F-133: Authorization via 0600 header file (never on curl argv).
# shellcheck disable=SC1091
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../lib/amastan-bearer-hdr.sh"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"

HA_COMPOSE=(
  docker compose -p swg-project
  -f docker-compose.yml
  -f docker-compose.no-gpu.local.yml
  -f docker-compose.stabilization.yml
  -f compose/archive/docker-compose.email.yml
  -f compose/archive/docker-compose.ha-data.yml
  -f docker-compose.lab-appliance.yml
  --profile appliance --profile ha --profile ha-redundant --profile email
)

echo "==> docker compose ps clamav"
"${HA_COMPOSE[@]}" ps clamav

echo "==> wait for clamav healthy (sig DB cold start)"
for i in $(seq 1 60); do
  st="$("${HA_COMPOSE[@]}" ps --format json clamav 2>/dev/null | head -1 || true)"
  if echo "$st" | grep -qi '"Health":"healthy"'; then
    echo "clamav healthy after ${i} checks"
    break
  fi
  # fallback: docker inspect
  cid="$("${HA_COMPOSE[@]}" ps -q clamav 2>/dev/null || true)"
  if [[ -n "${cid}" ]]; then
    h="$(docker inspect -f '{{.State.Health.Status}}' "${cid}" 2>/dev/null || echo unknown)"
    echo "  try ${i}: health=${h}"
    if [[ "${h}" == "healthy" ]]; then
      break
    fi
  else
    echo "  try ${i}: clamav container not found yet"
  fi
  if [[ "${i}" -eq 60 ]]; then
    echo "WARN: clamav not healthy after wait; continuing smoke" >&2
  fi
  sleep 10
done

READY="$(curl -sS -o /dev/null -w '%{http_code}' http://127.0.0.1:8010/ready || true)"
echo "==> GET /ready => ${READY}"
[[ "${READY}" == "200" ]] || { echo "FAIL: /ready not 200"; exit 1; }

# Mint classify JWT for Bearer auth (ForceCommand: prefer generate_jwt.py on appliance)
TOKEN="$(
  python3 "${ROOT}/scripts/identity/generate_jwt.py" \
    --sub envoy-wasm --tenant_id global --audience swg-classify \
    --private_key_path "${ROOT}/config/jwt/private.pem" 2>/dev/null || true
)"
if [[ -z "${TOKEN}" ]]; then
  TOKEN="$(docker exec swg-project-sidecar-a-1 python -c '
from app.jwt_tokens import issue_classify_service_token
print(issue_classify_service_token())
' 2>/dev/null || true)"
fi
[[ -n "${TOKEN}" ]] || { echo "FAIL: could not mint classify JWT"; exit 1; }

EICAR_PATH="$(mktemp)"
printf '%s' 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*' >"${EICAR_PATH}"
CLEAN_PATH="$(mktemp)"
printf '%s' 'amastan-clean-scan-bytes' >"${CLEAN_PATH}"
trap 'rm -f "${EICAR_PATH}" "${CLEAN_PATH}"' EXIT

echo "==> POST /scan/file EICAR"
EICAR_JSON="$(curl -sS -X POST http://127.0.0.1:8010/scan/file \
  -H @"$(amastan_bearer_hdr "${TOKEN}")" \
  -H 'Content-Type: application/octet-stream' \
  --data-binary @"${EICAR_PATH}")"
echo "${EICAR_JSON}"
echo "${EICAR_JSON}" | grep -q '"verdict":"infected"' || { echo "FAIL: EICAR not infected"; exit 1; }

echo "==> POST /scan/file clean (twice for cache)"
C1="$(curl -sS -X POST http://127.0.0.1:8010/scan/file \
  -H @"$(amastan_bearer_hdr "${TOKEN}")" \
  -H 'Content-Type: application/octet-stream' \
  --data-binary @"${CLEAN_PATH}")"
C2="$(curl -sS -X POST http://127.0.0.1:8010/scan/file \
  -H @"$(amastan_bearer_hdr "${TOKEN}")" \
  -H 'Content-Type: application/octet-stream' \
  --data-binary @"${CLEAN_PATH}")"
echo "first=${C1}"
echo "second=${C2}"
echo "${C1}" | grep -q '"verdict":"clean"' || { echo "FAIL: clean not clean"; exit 1; }
echo "${C2}" | grep -q '"cached":true' || { echo "FAIL: second clean not cached"; exit 1; }

echo "==> stop clamav; /ready must stay 200; scan fail_open skipped"
"${HA_COMPOSE[@]}" stop clamav
sleep 2
READY2="$(curl -sS -o /dev/null -w '%{http_code}' http://127.0.0.1:8010/ready || true)"
echo "GET /ready after stop => ${READY2}"
[[ "${READY2}" == "200" ]] || { echo "FAIL: /ready depended on clamav"; exit 1; }

# unique payload so cache miss
printf '%s' "fail-open-$(date +%s)" >"${CLEAN_PATH}"
DOWN_JSON="$(curl -sS -X POST http://127.0.0.1:8010/scan/file \
  -H @"$(amastan_bearer_hdr "${TOKEN}")" \
  -H 'Content-Type: application/octet-stream' \
  --data-binary @"${CLEAN_PATH}")"
echo "${DOWN_JSON}"
echo "${DOWN_JSON}" | grep -q '"verdict":"skipped"' || { echo "FAIL: expected skipped"; exit 1; }
echo "${DOWN_JSON}" | grep -q '"fail_open":true' || { echo "FAIL: expected fail_open"; exit 1; }
echo "${DOWN_JSON}" | grep -q 'clamav_unavailable' || { echo "FAIL: expected clamav_unavailable"; exit 1; }

echo "==> restart clamav"
"${HA_COMPOSE[@]}" start clamav || "${HA_COMPOSE[@]}" up -d clamav

echo "verify-scan-m1-pr1: OK"
