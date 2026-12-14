#!/usr/bin/env bash
# ForceCommand-safe: hot-patch PR19b directory login-smoke + honesty onto sidecars (+ admin-ui).
# Does not touch agent / dlp-worker / Envoy. Does not replace SSO/MFA.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"

SIDECARS=(sidecar-a sidecar-b sidecar-c sidecar-d)
FILES=(
  app/admin_keycloak_ldap.py
  app/models/__init__.py
)

echo "==> docker cp PR19b identity modules"
for svc in "${SIDECARS[@]}"; do
  c="swg-project-${svc}-1"
  if ! docker ps --format '{{.Names}}' | grep -qx "$c"; then
    echo "skip missing $c"
    continue
  fi
  for rel in "${FILES[@]}"; do
    src="${ROOT}/sidecar/${rel}"
    [[ -f "$src" ]] || { echo "MISSING $src" >&2; exit 1; }
    docker cp "$src" "${c}:/app/${rel}"
  done
  echo "copied -> $c"
done

echo "==> restart sidecars"
for svc in "${SIDECARS[@]}"; do
  c="swg-project-${svc}-1"
  if docker ps --format '{{.Names}}' | grep -qx "$c"; then
    docker restart "$c" >/dev/null
  fi
done

echo "==> wait sidecar-a :8010"
for i in $(seq 1 40); do
  if curl -sf -o /dev/null "http://127.0.0.1:8010/ready" || curl -sf -o /dev/null "http://127.0.0.1:8010/healthz"; then
    echo "sidecar-a ready (${i})"
    break
  fi
  sleep 1
done

if [[ "${PR19B_SKIP_ADMIN_UI:-0}" == "1" ]]; then
  echo "SKIP: admin-ui rebuild (PR19B_SKIP_ADMIN_UI=1)"
else
  echo "==> rebuild admin-ui (Identity login smoke + tls honesty)"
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
    echo "WARN: admin-ui Dockerfile.prod missing"
  fi
fi

echo "PASS apply-pr19b-directory-login"
