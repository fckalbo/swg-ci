#!/usr/bin/env bash
# W2 dataplane health oracle — live evidence for Envoy /ready vs dashboard.
# ForceCommand-friendly (argv0 under scripts/appliance). Does not change stack.
set -euo pipefail

# F-133: Authorization via 0600 header file (never on curl argv).
# shellcheck disable=SC1091
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../lib/amastan-bearer-hdr.sh"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"

SIDECAR="${SIDECAR_CONTAINER:-swg-project-sidecar-a-1}"
ENVOY_A="${ENVOY_A_CONTAINER:-swg-project-envoy-a-1}"
ENVOY_B="${ENVOY_B_CONTAINER:-swg-project-envoy-b-1}"
HAPROXY="${HAPROXY_CONTAINER:-swg-project-haproxy-1}"

section() { printf '\n======== %s ========\n' "$1"; }

section "docker ps (dataplane)"
docker ps --filter name=swg-project-envoy --filter name=swg-project-haproxy --filter name=swg-project-sidecar-a --format '{{.Names}} {{.Status}} {{.Ports}}'

section "docker port envoy-a / envoy-b"
docker port "${ENVOY_A}" || true
docker port "${ENVOY_B}" || true

section "envoy-a admin YAML (live mount)"
docker exec "${ENVOY_A}" grep -A4 '^admin:' /etc/envoy/envoy.yaml || true

section "envoy-b admin YAML (live mount)"
docker exec "${ENVOY_B}" grep -A4 '^admin:' /etc/envoy/envoy.yaml || true

section "envoy-a listen sockets (ss/netstat/proc)"
docker exec "${ENVOY_A}" sh -c 'cat /proc/net/tcp; echo ---; cat /proc/net/tcp6' 2>/dev/null | head -n 80 || true

section "sidecar-a DASHBOARD_ENVOY / ENVOY_ADMIN env"
docker exec "${SIDECAR}" sh -c 'env | grep -E "DASHBOARD_ENVOY|ENVOY_ADMIN|DASHBOARD_HAPROXY" | sort' || true

section "sidecar-a DNS envoy-a / envoy-b"
docker exec "${SIDECAR}" getent hosts envoy-a envoy-b swg-envoy-a swg-envoy-b || true
docker exec "${SIDECAR}" sh -c 'python3 -c "import socket; print(\"envoy-a\", socket.getaddrinfo(\"envoy-a\", 9901)); print(\"envoy-b\", socket.getaddrinfo(\"envoy-b\", 9901))"' || true

section "networks (inspect Names + IPs)"
for c in "${SIDECAR}" "${ENVOY_A}" "${ENVOY_B}" "${HAPROXY}"; do
  echo "--- ${c} ---"
  docker inspect -f '{{.Name}} nets={{range $k,$v := .NetworkSettings.Networks}}{{$k}}={{$v.IPAddress}} {{end}}' "${c}" || true
done

section "envoy-a localhost /ready (docker healthcheck path)"
docker exec "${ENVOY_A}" bash -c 'exec 3<>/dev/tcp/127.0.0.1/9901 && printf "GET /ready HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n" >&3 && cat <&3' || echo "FAIL localhost /ready"

section "envoy-a 0.0.0.0 path via container IP from sidecar"
ENVOY_A_IP="$(docker inspect -f '{{index .NetworkSettings.Networks "swg-project_swg-network" "IPAddress"}}' "${ENVOY_A}")"
ENVOY_B_IP="$(docker inspect -f '{{index .NetworkSettings.Networks "swg-project_swg-network" "IPAddress"}}' "${ENVOY_B}")"
echo "envoy-a IP=${ENVOY_A_IP} envoy-b IP=${ENVOY_B_IP}"

section "sidecar-a curl envoy-a:9901/ready"
docker exec "${SIDECAR}" curl -sv --max-time 5 "http://envoy-a:9901/ready" || echo "FAIL sidecar->envoy-a hostname"
echo
section "sidecar-a curl envoy-b:9901/ready"
docker exec "${SIDECAR}" curl -sv --max-time 5 "http://envoy-b:9901/ready" || echo "FAIL sidecar->envoy-b hostname"
echo
if [[ -n "${ENVOY_A_IP}" ]]; then
  section "sidecar-a curl ${ENVOY_A_IP}:9901/ready"
  docker exec "${SIDECAR}" curl -sv --max-time 5 "http://${ENVOY_A_IP}:9901/ready" || echo "FAIL sidecar->envoy-a IP"
  echo
fi

section "GET /health (deps only, unauthenticated)"
curl -sS --max-time 8 -D - "http://127.0.0.1:8010/health" || echo "FAIL /health"

section "GET /api/dashboard/system-health (JWT auditor)"
TOKEN="$(python3 "${ROOT}/scripts/identity/generate_jwt.py" \
  --sub w2-health-oracle --tenant_id global --roles auditor,admin \
  --audience swg-admin-api \
  --private_key_path "${ROOT}/config/jwt/private.pem" 2>/dev/null | tail -n1 || true)"
if [[ -z "${TOKEN}" ]]; then
  echo "FAIL mint JWT"
else
  curl -sS --max-time 20 -D - \
    -H @"$(amastan_bearer_hdr "${TOKEN}")" \
    "http://127.0.0.1:8010/api/dashboard/system-health" || echo "FAIL system-health"
  echo
  section "GET /api/dashboard/health-details"
  curl -sS --max-time 20 -D - \
    -H @"$(amastan_bearer_hdr "${TOKEN}")" \
    "http://127.0.0.1:8010/api/dashboard/health-details" || echo "FAIL health-details"
fi

section "done"
