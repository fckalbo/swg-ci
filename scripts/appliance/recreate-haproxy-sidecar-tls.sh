#!/usr/bin/env bash
# Recreate HAProxy only after the :8443 PEM exists. Does not touch Redis/Mongo/Minio.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"
if [[ -f .env ]]; then set -a; # shellcheck disable=SC1091
  source .env || true; set +a; fi
if [[ -f config/sku/active.env ]]; then set -a; # shellcheck disable=SC1091
  source config/sku/active.env || true; set +a; fi
if [[ -f config/dynamic/appliance-lan-ip.env ]]; then set -a; # shellcheck disable=SC1091
  source config/dynamic/appliance-lan-ip.env || true; set +a; fi
if [[ -z "${ADMIN_DEV_PASSWORD:-}" || -z "${ADMIN_PASSWORD_HASH:-}" ]]; then
  _sc_env="$(docker inspect swg-project-sidecar-a-1 --format '{{range .Config.Env}}{{println .}}{{end}}' 2>/dev/null || true)"
  if [[ -z "${ADMIN_DEV_PASSWORD:-}" ]]; then
    ADMIN_DEV_PASSWORD="$(printf '%s\n' "${_sc_env}" | sed -n 's/^ADMIN_DEV_PASSWORD=//p' | head -1 || true)"
    export ADMIN_DEV_PASSWORD
  fi
  if [[ -z "${ADMIN_PASSWORD_HASH:-}" ]]; then
    ADMIN_PASSWORD_HASH="$(printf '%s\n' "${_sc_env}" | sed -n 's/^ADMIN_PASSWORD_HASH=//p' | head -1 || true)"
    export ADMIN_PASSWORD_HASH
  fi
  unset _sc_env
fi
chmod +x scripts/appliance/ensure-sidecar-8443-cert.sh
./scripts/appliance/ensure-sidecar-8443-cert.sh
HA_COMPOSE=(docker compose -p swg-project
  -f docker-compose.yml
  -f docker-compose.no-gpu.local.yml
  -f docker-compose.lab-appliance.yml
  -f docker-compose.stabilization.yml
  -f compose/archive/docker-compose.email.yml
  -f compose/archive/docker-compose.ha-data.yml
  --profile appliance --profile ha --profile ha-redundant --profile email)
"${HA_COMPOSE[@]}" up -d --no-deps --force-recreate haproxy
echo "==> wait HTTP :8010 and HTTPS :8443"
ok8010=0
ok8443=0
for i in $(seq 1 30); do
  if curl -sf --max-time 3 http://127.0.0.1:8010/health >/dev/null; then
    ok8010=1
  fi
  if curl -sf --max-time 5 --cacert certs/ca.crt "https://${SWG_DATA_IP:-192.168.122.79}:8443/health" >/dev/null; then
    ok8443=1
  fi
  if [[ "${ok8010}" == "1" && "${ok8443}" == "1" ]]; then
    break
  fi
  sleep 2
done
if [[ "${ok8010}" != "1" ]]; then
  echo "FAIL: HTTP :8010/health after haproxy recreate" >&2
  exit 1
fi
if [[ "${ok8443}" != "1" ]]; then
  echo "WARN: :8443 not ready — restart envoy-a/b then retry"
  docker restart swg-project-envoy-a-1 swg-project-envoy-b-1 >/dev/null
  for i in $(seq 1 20); do
    if curl -sf --max-time 5 --cacert certs/ca.crt "https://${SWG_DATA_IP:-192.168.122.79}:8443/health" >/dev/null; then
      ok8443=1
      break
    fi
    sleep 2
  done
fi
[[ "${ok8443}" == "1" ]] || { echo "FAIL: HTTPS :8443/health" >&2; exit 1; }
if ! docker logs --tail 40 swg-project-haproxy-1 2>&1 | grep -q 'be_envoy_http/envoy_a is UP'; then
  echo "WARN: envoy backends not UP yet — restart envoy-a/b to rebind :80"
  docker restart swg-project-envoy-a-1 swg-project-envoy-b-1 >/dev/null
  for i in $(seq 1 20); do
    if docker logs --tail 40 swg-project-haproxy-1 2>&1 | grep -q 'be_envoy_http/envoy_a is UP'; then
      break
    fi
    sleep 1
  done
fi
echo "OK: haproxy :8443 TLS + HTTP :8010"
