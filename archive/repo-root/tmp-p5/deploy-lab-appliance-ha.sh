#!/usr/bin/env bash
# Deploy HA proxy stack on KVM lab appliance.
# Test lane (optional): ./scripts/appliance/lab-test-stack.sh up → :28080 / :28000
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LAB="${LAB:-swg@192.168.122.78}"
REMOTE_DIR="${REMOTE_DIR:-/home/swg/swg-project}"
HA_COMPOSE='docker compose -p swg-project -f docker-compose.yml -f docker-compose.no-gpu.local.yml -f docker-compose.lab-appliance.yml -f docker-compose.lab-test.yml --profile ha --profile ha-sp --profile ha-redundant'

deploy_ha_on_appliance() {
  set -euo pipefail
  cd "${REMOTE_DIR}"
  chmod +x bin/pilot-connect; find scripts -name '*.sh' -exec chmod +x {} + 2>/dev/null || true

  echo "==> stop eval / staging / legacy duplicate test stacks"
  docker compose -p swg-project-eval -f docker-compose.yml -f docker-compose.eval.yml --profile single down --remove-orphans 2>/dev/null || true
  docker compose -p swg-project-staging down --remove-orphans 2>/dev/null || true
  docker compose -p swg-project-test down --remove-orphans 2>/dev/null || true

  echo "==> build + start HA stack"
  export SWG_ML_DISABLED=${SWG_ML_DISABLED:-1}
  # Let docker-compose read mem limits from .env (do not override with old defaults here).
  ${HA_COMPOSE} build sidecar-a sidecar-b
  ${HA_COMPOSE} up -d --force-recreate redis-master redis-replica redis-sentinel-1 redis-sentinel-2 redis-sentinel-3 2>/dev/null || true
  ${HA_COMPOSE} up -d --force-recreate

  sudo scripts/runtime/sync-host-agent-env.sh || scripts/runtime/sync-host-agent-env.sh || true

  ./scripts/appliance/lab-appliance-ensure-proxy.sh
}

if [[ "$(cd "$ROOT" && pwd)" == "$(cd "$REMOTE_DIR" 2>/dev/null && pwd)" ]]; then
  echo "==> deploy on local appliance (${REMOTE_DIR})"
  command -v go >/dev/null 2>&1 && (cd "${ROOT}/pilot-connector" && GOOS=linux GOARCH=amd64 go build -o "${ROOT}/bin/pilot-connect" .) || true
  make -C "${ROOT}" build-wasm-filter 2>/dev/null || true
  deploy_ha_on_appliance
  echo "deploy-lab-appliance-ha: done — dev :80 / :8010; test: ./scripts/appliance/lab-test-stack.sh up"
  exit 0
fi

export PATH="${HOME}/.local/go/bin:${PATH}"
command -v go >/dev/null 2>&1 && (cd "${ROOT}/pilot-connector" && GOOS=linux GOARCH=amd64 go build -o "${ROOT}/bin/pilot-connect" .) || true
make -C "${ROOT}" build-wasm-filter 2>/dev/null || true

rsync -az --delete \
  --exclude '.git' --exclude '.env' --exclude '.env.*' --exclude 'node_modules' \
  --exclude '.venv-test' --exclude 'sidecar-cache' --exclude '__pycache__' \
  --exclude 'config/dynamic/listeners.yaml' \
  "${ROOT}/" "${LAB}:${REMOTE_DIR}/"

ssh "${LAB}" "cd ${REMOTE_DIR} && find scripts -name '*.sh' -exec chmod +x {} + && REMOTE_DIR=${REMOTE_DIR} HA_COMPOSE='${HA_COMPOSE}' bash scripts/appliance/deploy-lab-appliance-ha.sh"

echo "deploy-lab-appliance-ha: done"
