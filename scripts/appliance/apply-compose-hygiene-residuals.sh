#!/usr/bin/env bash
# P6 compose hygiene (FC-006/008/009/010) — ForceCommand-safe.
# Removes lab-origin orphan, restarts cert-rotator only, proves healthz.
# Does not full HA. Does not start dcgm-exporter or lab-origin.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"

ROTATOR="${CERT_ROTATOR_CONTAINER:-swg-project-cert-rotator-1}"
GRAFANA="${GRAFANA_CONTAINER:-swg-project-grafana_ha-1}"
ORIGIN="${LAB_ORIGIN_CONTAINER:-swg-project-lab-origin-1}"
HEALTHZ_URL="${CERT_ROTATOR_HEALTHZ:-http://127.0.0.1:9099/healthz}"

echo "==> FC-006 grafana Health (confirm live)"
docker inspect --format 'Name={{.Name}} Status={{.State.Status}} Health={{if .State.Health}}{{.State.Health.Status}} failing={{.State.Health.FailingStreak}}{{else}}NONE{{end}}' "${GRAFANA}"
docker inspect --format '{{json .State.Health}}' "${GRAFANA}" | head -c 2000
echo

echo "==> FC-008 remove exited lab-origin orphan (do not start)"
docker rm -f "${ORIGIN}" >/dev/null 2>&1 || true
if docker ps -a --filter "name=^${ORIGIN}$" --format '{{.Names}}' | grep -qx "${ORIGIN}"; then
  echo "ERROR: ${ORIGIN} still present" >&2
  docker ps -a --filter "name=${ORIGIN}"
  exit 1
fi
echo "OK: ${ORIGIN} gone"
docker ps -a --filter name=lab-origin --format '{{.Names}} {{.Status}}' || true

echo "==> FC-009 dcgm-exporter skip (do not start)"
if docker ps -a --filter name=dcgm --format '{{.Names}} {{.Status}}' | grep -q .; then
  echo "WARN: unexpected dcgm container present"
  docker ps -a --filter name=dcgm --format '{{.Names}} {{.Status}}'
else
  echo "OK: no dcgm-exporter container (gpu-metrics / no-gpu overlay)"
fi

echo "==> FC-010 restart cert-rotator (scripts bind-mount) and prove /healthz"
if ! docker ps --format '{{.Names}}' | grep -qx "${ROTATOR}"; then
  echo "ERROR: ${ROTATOR} not running" >&2
  exit 1
fi
docker restart "${ROTATOR}"
echo "OK: restarted ${ROTATOR}"

# Wait for published 127.0.0.1:9099 /healthz (compose publishes it).
ok=0
for _ in $(seq 1 30); do
  if curl -sf --max-time 3 "${HEALTHZ_URL}" >/dev/null 2>&1; then
    ok=1
    break
  fi
  sleep 1
done
if [[ "${ok}" -ne 1 ]]; then
  echo "WARN: guest curl ${HEALTHZ_URL} failed — try compose DNS"
  if docker exec swg-project-sidecar-a-1 python -c "import urllib.request; print(urllib.request.urlopen('http://cert-rotator:9099/healthz', timeout=3).read().decode())"; then
    echo "OK: healthz via sidecar compose network"
  else
    echo "ERROR: healthz unreachable from guest and compose network" >&2
    docker logs --tail 40 "${ROTATOR}" >&2 || true
    exit 1
  fi
else
  echo -n "healthz body="
  curl -sf --max-time 3 "${HEALTHZ_URL}"
  echo
  echo "OK: curl -sf ${HEALTHZ_URL}"
fi

echo "==> concurrent healthz vs metrics (BrokenPipe must not appear)"
since="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
for _ in $(seq 1 12); do
  curl -s --max-time 2 "${HEALTHZ_URL%healthz}metrics" >/dev/null 2>&1 &
  curl -sf --max-time 2 "${HEALTHZ_URL}" >/dev/null 2>&1 &
done
wait || true
sleep 1
if docker logs --since "${since}" "${ROTATOR}" 2>&1 | grep -E "BrokenPipeError|Broken pipe"; then
  echo "ERROR: BrokenPipe still in rotator logs after concurrent GET" >&2
  exit 1
fi
echo "OK: no BrokenPipeError in rotator logs after concurrent GET"

echo "==> rotator Health after restart"
docker inspect --format 'Name={{.Name}} Status={{.State.Status}} Health={{if .State.Health}}{{.State.Health.Status}}{{else}}NONE{{end}} Ports={{json .NetworkSettings.Ports}}' "${ROTATOR}"

echo "==> compose hygiene apply complete"
