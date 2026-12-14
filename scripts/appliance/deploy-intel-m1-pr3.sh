#!/usr/bin/env bash
# ForceCommand-safe: M1 PR3 intel/threat-fetcher (no Quay/minio pull).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"

./scripts/appliance/ensure-admin-dev-password-env.sh
if [[ -f config/dynamic/appliance-lan-ip.env ]]; then
  set -a
  # shellcheck disable=SC1091
  source config/dynamic/appliance-lan-ip.env
  set +a
fi

export FF_INTEL_ENABLED="${FF_INTEL_ENABLED:-true}"
mkdir -p data/intel/mirror data/blocky
[[ -f data/blocky/intel-ioc.txt ]] || printf '%s\n' '# intel IOC domains' >data/blocky/intel-ioc.txt
if [[ ! -f data/intel/mirror/urlhaus.txt ]]; then
  printf '%s\n' '# lab air-gap mirror sample' 'https://malware.pr3-lab.example/sample' \
    >data/intel/mirror/urlhaus.txt
fi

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

echo "==> build sidecars (intel module)"
"${HA_COMPOSE[@]}" build sidecar-a sidecar-b sidecar-c sidecar-d

echo "==> recreate sidecars + refresh blocky config mount"
"${HA_COMPOSE[@]}" up -d --no-deps --force-recreate sidecar-a sidecar-b sidecar-c sidecar-d
"${HA_COMPOSE[@]}" up -d --no-deps --force-recreate blocky || true

echo "==> print intel env"
docker exec swg-project-sidecar-a-1 printenv FF_INTEL_ENABLED INTEL_MIRROR_DIR INTEL_AIRGAP_MODE THREAT_FEED_ENABLED || true
echo "deploy-intel-m1-pr3: done"
