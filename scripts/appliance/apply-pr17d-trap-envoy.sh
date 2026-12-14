#!/usr/bin/env bash
# ForceCommand-safe: PR17d trap-page Envoy warn intercept (FF default false in compose).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"

HA_COMPOSE=(docker compose -p swg-project
  -f docker-compose.yml -f docker-compose.no-gpu.local.yml -f docker-compose.stabilization.yml
  -f compose/archive/docker-compose.email.yml -f compose/archive/docker-compose.ha-data.yml
  -f docker-compose.lab-appliance.yml
  --profile appliance --profile ha --profile ha-redundant --profile email)

SIDECARS=(sidecar-a sidecar-b sidecar-c sidecar-d)
# correlation/routes.py: drop M2 url.vet honesty stub so real phish routes win
# main.py: ensure phish routers are included after image recreate
FILES=(app/config.py app/main.py app/phish/service.py app/phish/routes.py app/correlation/routes.py)

echo "==> docker cp PR17d phish modules"
for svc in "${SIDECARS[@]}"; do
  c="swg-project-${svc}-1"
  docker ps --format '{{.Names}}' | grep -qx "$c" || continue
  docker exec "$c" mkdir -p /app/app/phish
  for rel in "${FILES[@]}"; do
    docker cp "${ROOT}/sidecar/${rel}" "${c}:/app/${rel}"
  done
  # Ensure package marker if image lacked phish/
  if [[ -f "${ROOT}/sidecar/app/phish/__init__.py" ]]; then
    docker cp "${ROOT}/sidecar/app/phish/__init__.py" "${c}:/app/app/phish/__init__.py"
  else
    docker exec "$c" sh -c 'echo "# phish package" > /app/app/phish/__init__.py'
  fi
done

ENABLE="${APPLY_PR17D_ENABLE_FF:-0}"
if [[ "${ENABLE}" == "1" ]]; then
  echo "==> recreate sidecars with FF_TRAP_WARN_INTERCEPT=true"
  export FF_TRAP_WARN_INTERCEPT=true
  "${HA_COMPOSE[@]}" up -d --no-deps --force-recreate sidecar-a sidecar-b sidecar-c sidecar-d
  sleep 2
  for svc in "${SIDECARS[@]}"; do
    c="swg-project-${svc}-1"
    docker ps --format '{{.Names}}' | grep -qx "$c" || continue
    docker exec "$c" mkdir -p /app/app/phish /app/app/correlation
    for rel in "${FILES[@]}"; do
      docker cp "${ROOT}/sidecar/${rel}" "${c}:/app/${rel}"
    done
    if [[ -f "${ROOT}/sidecar/app/phish/__init__.py" ]]; then
      docker cp "${ROOT}/sidecar/app/phish/__init__.py" "${c}:/app/app/phish/__init__.py"
    fi
    docker restart "$c" >/dev/null
  done
else
  for svc in "${SIDECARS[@]}"; do
    c="swg-project-${svc}-1"
    docker ps --format '{{.Names}}' | grep -qx "$c" && docker restart "$c" >/dev/null
  done
fi

for i in $(seq 1 60); do
  curl -sf -o /dev/null "http://127.0.0.1:8010/ready" && break
  sleep 1
done

echo "==> mint classify JWT for Envoy Lua → /classify/phish/interstitial"
TOKEN="$(python3 "${ROOT}/scripts/identity/generate_jwt.py" \
  --sub envoy-pr17d --tenant_id global --audience swg-classify \
  --private_key_path config/jwt/private.pem 2>/dev/null | tail -n1)"
[[ -n "${TOKEN}" && "${TOKEN}" != *error* ]] || { echo "FAIL: JWT mint"; exit 1; }

ENABLED_BOOL=false
[[ "${ENABLE}" == "1" ]] && ENABLED_BOOL=true

echo "==> patch Envoy YAML with PR17d Lua (enabled=${ENABLED_BOOL})"
python3 "${ROOT}/scripts/appliance/patch-envoy-pr17d-lua.py" \
  --lua-file "${ROOT}/config/envoy/lua/pr17d_trap_warn.lua" \
  --enabled "${ENABLED_BOOL}" \
  --bearer "${TOKEN}" \
  config/generated/envoy-a.yaml config/generated/envoy-b.yaml config/generated/envoy.yaml

if [[ -f config/dynamic/listeners.yaml ]]; then
  cp -a config/dynamic/listeners.yaml /tmp/listeners.pr17d.yaml
  python3 "${ROOT}/scripts/appliance/patch-envoy-pr17d-lua.py" \
    --lua-file "${ROOT}/config/envoy/lua/pr17d_trap_warn.lua" \
    --enabled "${ENABLED_BOOL}" \
    --bearer "${TOKEN}" \
    /tmp/listeners.pr17d.yaml
  docker run --rm -v /tmp/listeners.pr17d.yaml:/in.yaml:ro \
    -v "$(pwd)/config/dynamic:/out" alpine:3.20 \
    cp /in.yaml /out/listeners.yaml 2>/dev/null \
    || cp /tmp/listeners.pr17d.yaml config/dynamic/listeners.yaml || true
fi

echo "==> restart envoys to pick Lua"
for c in swg-project-envoy-a-1 swg-project-envoy-b-1; do
  docker ps --format '{{.Names}}' | grep -qx "$c" && docker restart "$c" >/dev/null || true
done
sleep 3
echo "PASS apply-pr17d-trap-envoy enabled=${ENABLED_BOOL}"
