#!/usr/bin/env bash
# S4 acceptance: the TLS control plane (HAProxy SWG_DATA_IP:8443) keeps answering when sidecar-a stops.
# DISRUPTIVE: stops sidecar-a for ~30 s (enroll on HTTP :8010 is down meanwhile; :8443 should not be).
# Run only with founder approval (break-glass). Always restarts sidecar-a, even on failure.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"
if [[ -z "${SWG_DATA_IP:-}" && -f config/dynamic/appliance-lan-ip.env ]]; then
  SWG_DATA_IP="$(sed -n 's/^SWG_DATA_IP=//p' config/dynamic/appliance-lan-ip.env | tail -1 | tr -d '"'"'"' \r')"
fi
: "${SWG_DATA_IP:?SWG_DATA_IP unknown}"
CP="https://${SWG_DATA_IP}:8443"
# TLS verification is skipped (-k): the lab Pilot CA chain fails OpenSSL verify (error 19, self-signed
# in chain). This check is about failover/reachability only; certificate trust is the agent's CA pin.
CURL=(curl -sk -o /dev/null -w '%{http_code}' --max-time 5)
A=swg-project-sidecar-a-1

code() { "${CURL[@]}" "$1" 2>/dev/null || echo 000; }

echo "before: ${CP}/health=$(code "${CP}/health")  ${CP}/docs=$(code "${CP}/docs") (want 200 / 404)"
trap 'docker start "${A}" >/dev/null 2>&1 || true' EXIT
docker stop -t 10 "${A}" >/dev/null
ok=0
for i in $(seq 1 12); do
  sleep 2
  c="$(code "${CP}/health")"
  echo "sidecar-a stopped, try ${i}: ${CP}/health=${c}"
  if [[ "${c}" == "200" ]]; then ok=1; break; fi
done
docs="$(code "${CP}/docs")"
docker start "${A}" >/dev/null
trap - EXIT
echo "backup restricted too: ${CP}/docs=${docs} (want 404)"
if [[ "${ok}" -eq 1 && "${docs}" == "404" ]]; then
  echo "PASS: :8443 control plane survived sidecar-a stop (served by sidecar-b, data-plane listener)"
else
  echo "FAIL: :8443 not served by the backup (health ok=${ok}, docs=${docs})"
  exit 1
fi
