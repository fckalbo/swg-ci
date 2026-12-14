#!/usr/bin/env bash
# ForceCommand-safe orchestrator: G / PR15-PRE measure (scan p95 + WIN11 RBI evidence).
# Does not open PR15. Community compose default FF_FILE_SCAN_ENABLED stays false after.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"

export PR15_UTC="${PR15_UTC:-$(date -u +%Y%m%dT%H%M%SZ)}"
echo "FACT PR15_UTC=${PR15_UTC}"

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

# Skip recreate when already enabled (faster re-runs): PR15_PRE_ENABLE_FF=0
ENABLE_FF="${PR15_PRE_ENABLE_FF:-1}"
ALREADY="$(docker exec swg-project-sidecar-a-1 printenv FF_FILE_SCAN_ENABLED 2>/dev/null || true)"
if [[ "${ALREADY}" == "true" || "${ALREADY}" == "1" ]]; then
  echo "FACT FF already enabled — skip recreate (set PR15_PRE_ENABLE_FF=1 to force)"
  ENABLE_FF=0
fi
if [[ "${ENABLE_FF}" == "1" ]]; then
  echo "==> lab-enable FF_FILE_SCAN_ENABLED=true for measure window (SCAN_FAIL_MODE=detect_only)"
  # Merge project .env (secrets) + measure overrides for compose interpolation
  ENV_FILE="$(mktemp)"
  if [[ -f "${ROOT}/.env" ]]; then
    # drop prior FF/SCAN_FAIL lines then append overrides
    grep -Ev '^(FF_FILE_SCAN_ENABLED|SCAN_FAIL_MODE)=' "${ROOT}/.env" >"${ENV_FILE}" || true
  fi
  {
    echo "FF_FILE_SCAN_ENABLED=true"
    echo "SCAN_FAIL_MODE=detect_only"
  } >>"${ENV_FILE}"
  docker compose -p swg-project --env-file "${ENV_FILE}" \
    -f docker-compose.yml \
    -f docker-compose.no-gpu.local.yml \
    -f docker-compose.stabilization.yml \
    -f compose/archive/docker-compose.email.yml \
    -f compose/archive/docker-compose.ha-data.yml \
    -f docker-compose.lab-appliance.yml \
    --profile appliance --profile ha --profile ha-redundant --profile email \
    up -d --no-deps --force-recreate sidecar-a sidecar-b sidecar-c sidecar-d
  rm -f "${ENV_FILE}"
  echo "==> wait /ready"
  for i in $(seq 1 90); do
    code="$(curl -sS -o /dev/null -w '%{http_code}' --max-time 3 http://127.0.0.1:8010/ready || true)"
    [[ "${code}" == "200" ]] && { echo "ready after ${i}"; break; }
    sleep 2
  done
  FF_ENV="$(docker exec swg-project-sidecar-a-1 printenv FF_FILE_SCAN_ENABLED 2>/dev/null || true)"
  FF_CHK="$(docker exec swg-project-sidecar-a-1 python3 -c 'from app import config; print(int(bool(config.FF_FILE_SCAN_ENABLED)))' 2>/dev/null || echo 0)"
  echo "FACT FF_FILE_SCAN_ENABLED_env=${FF_ENV} config=${FF_CHK}"
  [[ "${FF_ENV}" == "true" || "${FF_ENV}" == "1" || "${FF_CHK}" == "1" ]] || {
    echo "FAIL: recreate did not enable FF_FILE_SCAN_ENABLED" >&2
    exit 1
  }
  "${HA_COMPOSE[@]}" up -d clamav || true
  for i in $(seq 1 30); do
    cid="$("${HA_COMPOSE[@]}" ps -q clamav 2>/dev/null || true)"
    [[ -n "${cid}" ]] || { sleep 2; continue; }
    h="$(docker inspect -f '{{.State.Health.Status}}' "${cid}" 2>/dev/null || echo unknown)"
    [[ "${h}" == "healthy" ]] && break
    sleep 5
  done
fi

echo "==> verify-scan-p95-baseline"
bash "${ROOT}/scripts/appliance/verify-scan-p95-baseline.sh"

echo "==> verify-win11-rbi-evidence"
bash "${ROOT}/scripts/appliance/verify-win11-rbi-evidence.sh"

# Point MD companion at RBI folder if scan MD exists
MD="$(ls -1t "${ROOT}/docs/audits/dlp-future-container-2026-10-27/measurements"/pr15-*.md 2>/dev/null | head -1 || true)"
if [[ -n "${MD}" ]]; then
  echo "" >>"${MD}"
  echo "## WIN11 RBI folder" >>"${MD}"
  echo "" >>"${MD}"
  echo "\`measurements/pr15-${PR15_UTC}/win11-rbi/\`" >>"${MD}"
fi

echo "PASS run-pr15-pre-measure"
echo "FACT PR15=HOLD (measure only; does not open ext_proc)"
