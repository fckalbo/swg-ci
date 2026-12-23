#!/usr/bin/env bash
# W7: guest-side HTTP evidence for dual-home reachability (ForceCommand-safe).
# Does not change the stack. Does not log in or change passwords.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"

MGMT="${SWG_MGMT_IP:-192.168.122.78}"
DATA="${SWG_DATA_IP:-192.168.122.79}"

section() { printf '\n======== %s ========\n' "$1"; }

probe() {
  local url="$1"
  local extra="${2:-}"
  local code loc
  # shellcheck disable=SC2086
  code="$(curl -skI --max-time 5 --connect-timeout 2 ${extra} -o /tmp/w7-hdr -w '%{http_code}' "${url}" 2>/dev/null || echo 000)"
  loc="$(grep -i '^location:' /tmp/w7-hdr 2>/dev/null | tr -d '\r' | head -1 || true)"
  printf 'HTTP\t%s\t%s\t%s\n' "${code}" "${url}" "${loc}"
}

section "docker published ports"
docker ps --format '{{.Names}}\t{{.Ports}}'

section "PortBindings JSON"
docker ps -q | while read -r id; do
  docker inspect -f '{{.Name}} {{json .HostConfig.PortBindings}}' "${id}"
done

section "guest loopback HTTP"
probe "http://127.0.0.1:8080/"
probe "http://127.0.0.1:3001/"
probe "http://127.0.0.1:3001/api/health"
probe "http://127.0.0.1:8090/"
probe "http://127.0.0.1:8090/realms/ai-swg"
probe "http://127.0.0.1:9090/-/healthy"
probe "http://127.0.0.1:9090/graph"
probe "http://127.0.0.1:9093/-/healthy"
probe "http://127.0.0.1:8010/health"
probe "http://127.0.0.1:9901/ready"
probe "http://127.0.0.1:3200/ready"
probe "http://127.0.0.1:9099/healthz"

section "guest MGMT ${MGMT} HTTP"
probe "http://${MGMT}:8080/"
probe "http://${MGMT}:8080/grafana/"
probe "http://${MGMT}:3001/"
probe "http://${MGMT}:3001/api/health"
probe "http://${MGMT}:8090/"
probe "http://${MGMT}:8090/realms/ai-swg"
# W9-2 (ruling R1): :9090 is closed on management (loopback only); expect "refused" here.
probe "http://${MGMT}:9090/-/healthy"
probe "http://${MGMT}:9093/-/healthy"
probe "http://${MGMT}:8010/health"

section "guest DATA ${DATA} HTTP"
probe "http://${DATA}:8080/"
probe "http://${DATA}:3001/"
probe "http://${DATA}:8090/"
probe "http://${DATA}:9090/-/healthy"
probe "http://${DATA}:8010/health"
probe "http://${DATA}:8010/pilot/status"
probe "http://${DATA}:80/"
probe "https://${DATA}:4443/"

section "sidecar /health GET body (loopback + DATA)"
curl -sS --max-time 5 -o - -w '\nHTTP_CODE:%{http_code}\n' "http://127.0.0.1:8010/health" || true
curl -sS --max-time 5 -o - -w '\nHTTP_CODE:%{http_code}\n' "http://${DATA}:8010/health" || true
