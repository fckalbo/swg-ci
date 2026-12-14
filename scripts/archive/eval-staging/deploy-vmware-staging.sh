#!/usr/bin/env bash
# Deploy AI-SWG VMware Workstation staging appliance (HA + Edge AI + staging overlay).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

export COMPOSE_INTERACTIVE_NO=1

COMPOSE=(docker compose -p swg-project-staging)
FILES=(-f docker-compose.yml -f docker-compose.ai.yml -f docker-compose.vmware-staging.yml)
PROFILES=(--profile ha --profile ha-sp)

ACTION="${1:-up}"

section() { printf '\n==> %s\n' "$1"; }

has_gpu() {
  command -v nvidia-smi >/dev/null 2>&1 && nvidia-smi >/dev/null 2>&1
}

apply_ram_tier() {
  # SWG_STAGING_RAM_GIB: 16 | 32 | 48 (default 48). Adjusts caps without breaking lab compose.
  local tier="${SWG_STAGING_RAM_GIB:-48}"
  case "$tier" in
    16)
      export SWG_AI_CLASSIFIER_MEM_LIMIT="${SWG_AI_CLASSIFIER_MEM_LIMIT:-4g}"
      export SWG_AI_CLASSIFIER_SHM_SIZE="${SWG_AI_CLASSIFIER_SHM_SIZE:-1g}"
      export SWG_AI_RUN_TMPFS_SIZE="${SWG_AI_RUN_TMPFS_SIZE:-384m}"
      export SWG_SIDECAR_MEM_LIMIT="${SWG_SIDECAR_MEM_LIMIT:-1536m}"
      export SWG_MONGO_MEM_LIMIT="${SWG_MONGO_MEM_LIMIT:-1536m}"
      export SWG_ENVOY_MEM_LIMIT="${SWG_ENVOY_MEM_LIMIT:-256m}"
      ;;
    32)
      export SWG_AI_CLASSIFIER_MEM_LIMIT="${SWG_AI_CLASSIFIER_MEM_LIMIT:-5g}"
      export SWG_AI_CLASSIFIER_SHM_SIZE="${SWG_AI_CLASSIFIER_SHM_SIZE:-1536m}"
      export SWG_AI_RUN_TMPFS_SIZE="${SWG_AI_RUN_TMPFS_SIZE:-512m}"
      export SWG_SIDECAR_MEM_LIMIT="${SWG_SIDECAR_MEM_LIMIT:-1792m}"
      export SWG_MONGO_MEM_LIMIT="${SWG_MONGO_MEM_LIMIT:-1792m}"
      ;;
    48|*)
      export SWG_AI_CLASSIFIER_MEM_LIMIT="${SWG_AI_CLASSIFIER_MEM_LIMIT:-6g}"
      export SWG_AI_CLASSIFIER_SHM_SIZE="${SWG_AI_CLASSIFIER_SHM_SIZE:-2g}"
      export SWG_AI_RUN_TMPFS_SIZE="${SWG_AI_RUN_TMPFS_SIZE:-768m}"
      export SWG_SIDECAR_MEM_LIMIT="${SWG_SIDECAR_MEM_LIMIT:-2048m}"
      export SWG_MONGO_MEM_LIMIT="${SWG_MONGO_MEM_LIMIT:-2048m}"
      ;;
  esac
  echo "RAM tier ${tier} GiB — AI mem=${SWG_AI_CLASSIFIER_MEM_LIMIT} shm=${SWG_AI_CLASSIFIER_SHM_SIZE}"
}

staging_images_ready() {
  docker image inspect swg-project-staging-sidecar-a:latest >/dev/null 2>&1 \
    && docker image inspect swg-project-staging-sidecar-b:latest >/dev/null 2>&1 \
    && docker image inspect swg-project-staging-triton:latest >/dev/null 2>&1
}

if [[ ! -f .env ]]; then
  echo "Copy .env.example to .env and configure secrets before staging deploy." >&2
  exit 1
fi

section "Staging .env bootstrap"
chmod +x ./scripts/archive/eval-staging/bootstrap-vmware-staging-env.sh
./scripts/archive/eval-staging/bootstrap-vmware-staging-env.sh
_RAM_TIER_OVERRIDE="${SWG_STAGING_RAM_GIB:-}"
_AI_CLASSIFIER_OVERRIDE="${SWG_AI_CLASSIFIER_ENABLED:-}"
set -a
# shellcheck disable=SC1091
source .env
set +a
[[ -n "$_RAM_TIER_OVERRIDE" ]] && export SWG_STAGING_RAM_GIB="$_RAM_TIER_OVERRIDE"
[[ -n "$_AI_CLASSIFIER_OVERRIDE" ]] && export SWG_AI_CLASSIFIER_ENABLED="$_AI_CLASSIFIER_OVERRIDE"

section "Structural validation"
./scripts/archive/eval-staging/validate-vmware-staging-compose.sh

section "Host provisioning check (optional)"
if [[ "${SKIP_PROVISION_CHECK:-0}" != "1" ]]; then
  if ! command -v docker >/dev/null 2>&1; then
    echo "ERROR: docker not installed — run: sudo ./scripts/archive/eval-staging/provision-appliance-host.sh" >&2
    exit 1
  fi
  if [[ ! -d /run/ai-swg ]]; then
    echo "WARN: /run/ai-swg missing — run provision-appliance-host.sh as root" >&2
  fi
fi

host_gpu_triton_url() {
  echo "${SWG_HOST_GPU_TRITON_URL:-http://172.16.92.1:8000}"
}

host_gpu_triton_reachable() {
  local url
  url="$(host_gpu_triton_url)"
  curl -sf --connect-timeout 3 "${url%/}/v2/health/ready" >/dev/null 2>&1
}

use_host_gpu() {
  [[ "${SWG_USE_HOST_GPU:-0}" == "1" ]] || host_gpu_triton_reachable
}

if has_gpu && [[ "${SWG_AI_CLASSIFIER_ENABLED:-0}" == "1" ]]; then
  PROFILES+=(--profile edge-ai)
  echo "GPU detected in guest — edge-ai profile enabled"
elif use_host_gpu; then
  export SWG_USE_HOST_GPU=1
  export SWG_HOST_GPU_TRITON_URL="$(host_gpu_triton_url)"
  export SWG_AI_CLASSIFIER_ENABLED=0
  FILES+=(-f docker-compose.vmware-host-gpu.yml)
  echo "Using host GPU Triton at ${SWG_HOST_GPU_TRITON_URL} (Workstation has no PCI passthrough)"
else
  FILES+=(-f docker-compose.vmware-no-gpu.yml)
  export SWG_AI_CLASSIFIER_ENABLED=0
  echo "No GPU — using docker-compose.vmware-no-gpu.yml (CPU Triton in guest)"
fi

apply_ram_tier

BUILD_ARGS=()
if [[ "${SWG_STAGING_FORCE_BUILD:-0}" == "1" ]]; then
  BUILD_ARGS=(--build)
elif staging_images_ready || [[ "${SWG_STAGING_NO_BUILD:-1}" == "1" ]]; then
  echo "Using pre-built/local images (--no-build). Set SWG_STAGING_FORCE_BUILD=1 to rebuild."
else
  BUILD_ARGS=(--build)
fi

section "Compose action: ${ACTION}"
case "$ACTION" in
  up)
    export SWG_APPLIANCE_MODE="${SWG_APPLIANCE_MODE:-1}"
    export SWG_AI_FAIL_OPEN="${SWG_AI_FAIL_OPEN:-1}"
    RECREATE_ARGS=()
    if [[ "${SWG_USE_HOST_GPU:-0}" == "1" ]]; then
      RECREATE_ARGS=(--force-recreate sidecar-a sidecar-b)
    fi
    "${COMPOSE[@]}" "${FILES[@]}" "${PROFILES[@]}" up -d "${BUILD_ARGS[@]}" --remove-orphans "${RECREATE_ARGS[@]}"
    if [[ "${SWG_USE_HOST_GPU:-0}" == "1" ]]; then
      "${COMPOSE[@]}" "${FILES[@]}" "${PROFILES[@]}" stop triton 2>/dev/null || true
      "${COMPOSE[@]}" "${FILES[@]}" "${PROFILES[@]}" rm -f triton 2>/dev/null || true
    fi
    ;;
  down)
    "${COMPOSE[@]}" "${FILES[@]}" "${PROFILES[@]}" down --remove-orphans
    ;;
  ps)
    "${COMPOSE[@]}" "${FILES[@]}" "${PROFILES[@]}" ps
    ;;
  config)
    "${COMPOSE[@]}" "${FILES[@]}" "${PROFILES[@]}" config
    ;;
  *)
    echo "Usage: $0 {up|down|ps|config}" >&2
    exit 2
    ;;
esac

section "Staging deploy complete"
if [[ "$ACTION" == "up" ]]; then
  echo "Sidecar:     http://127.0.0.1:8010/health"
  echo "Data plane:  http://127.0.0.1:80 via HAProxy"
  echo "Grafana:     http://127.0.0.1:3001"
  echo "Verify:      COMPOSE_PROJECT_NAME=swg-project-staging make p0-gate"
fi
