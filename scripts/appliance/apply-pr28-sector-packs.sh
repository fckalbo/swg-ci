#!/usr/bin/env bash
# ForceCommand-safe: PR28 sector packs (edu/bank/gov) onto live sidecars (+ admin-ui).
# No engine rewrite. No agent/dlp-worker. Does not flip SCAN_FAIL_MODE.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"

# ForceCommand: pass --enable-ff (env APPLY_PR28_ENABLE_FF also works on-box)
for arg in "$@"; do
  case "$arg" in
    --enable-ff) APPLY_PR28_ENABLE_FF=1 ;;
    --skip-admin-ui) PR28_SKIP_ADMIN_UI=1 ;;
  esac
done

SIDECARS=(sidecar-a sidecar-b sidecar-c sidecar-d)
copy_pr28_m3() {
  local c="$1"
  docker cp "${ROOT}/sidecar/app/m3/." "${c}:/app/app/m3/"
  docker cp "${ROOT}/sidecar/app/config.py" "${c}:/app/app/config.py"
  echo "copied m3+config -> $c"
}

echo "==> ensure sector YAML on host mount"
for f in edu.yaml bank.yaml gov.yaml lab-demo.yaml; do
  [[ -f "${ROOT}/config/policy-packs/${f}" ]] || { echo "MISSING config/policy-packs/${f}" >&2; exit 1; }
done

echo "==> docker cp PR28 m3 into sidecars"
for svc in "${SIDECARS[@]}"; do
  c="swg-project-${svc}-1"
  if ! docker ps --format '{{.Names}}' | grep -qx "$c"; then
    echo "skip missing $c"
    continue
  fi
  copy_pr28_m3 "$c"
done

if [[ "${APPLY_PR28_ENABLE_FF:-0}" == "1" ]]; then
  echo "==> recreate sidecars with FF_POLICY_PACKS_ENABLED + FF_CASB_ENABLED (lab)"
  export FF_POLICY_PACKS_ENABLED=true
  export FF_CASB_ENABLED=true
  # Preserve prior PR hot-patches (includes m3 after sidecar-recreate update)
  ./scripts/appliance/sidecar-recreate.sh
  # Re-copy full m3 tree (avoid partial file sets)
  for svc in "${SIDECARS[@]}"; do
    c="swg-project-${svc}-1"
    docker ps --format '{{.Names}}' | grep -qx "$c" || continue
    copy_pr28_m3 "$c"
  done
  for svc in "${SIDECARS[@]}"; do
    c="swg-project-${svc}-1"
    docker ps --format '{{.Names}}' | grep -qx "$c" && docker restart "$c" >/dev/null || true
  done
else
  echo "==> restart sidecars (flags unchanged — use --enable-ff for lab import)"
  for svc in "${SIDECARS[@]}"; do
    c="swg-project-${svc}-1"
    docker ps --format '{{.Names}}' | grep -qx "$c" && docker restart "$c" >/dev/null || true
  done
fi

echo "==> wait sidecar-a :8010"
for i in $(seq 1 60); do
  if curl -sf -o /dev/null "http://127.0.0.1:8010/ready"; then
    echo "sidecar-a ready (${i})"
    break
  fi
  sleep 1
done
curl -sf -o /dev/null "http://127.0.0.1:8010/ready" || { echo "FAIL: sidecar not ready"; exit 1; }

if [[ "${PR28_SKIP_ADMIN_UI:-0}" == "1" ]]; then
  echo "SKIP: admin-ui rebuild (PR28_SKIP_ADMIN_UI=1)"
else
  echo "==> rebuild admin-ui (/policy/packs)"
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
  if [[ -f admin-ui/Dockerfile.prod ]]; then
    docker build -f admin-ui/Dockerfile.prod -t swg-project-admin-ui admin-ui
    "${HA_COMPOSE[@]}" up -d --no-deps admin-ui
  else
    echo "WARN: admin-ui Dockerfile.prod missing — skip UI rebuild"
  fi
fi

echo "PASS apply-pr28-sector-packs"
