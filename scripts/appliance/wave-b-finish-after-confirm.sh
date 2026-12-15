#!/usr/bin/env bash
# After CLI CA confirm: prove :8010/:8443, issue Pilot codesign leaf, sign PEs, package.
# Does not confirm again. Does not flip HTTP :8010.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"
export SWG_FORCE_CODESIGN_LEAF="${SWG_FORCE_CODESIGN_LEAF:-1}"
export FAIL_OPEN="${FAIL_OPEN:-false}"
DATA_IP="${SWG_DATA_IP:-192.168.122.79}"

echo "==> live CA after confirm"
openssl x509 -in certs/ca.crt -noout -subject -nameopt RFC2253
openssl x509 -in certs/ca.crt -noout -fingerprint -sha256
CN="$(openssl x509 -in certs/ca.crt -noout -subject -nameopt RFC2253 | sed -n 's/.*CN=\([^,]*\).*/\1/p')"
case "${CN}" in
  "AI-SWG Pilot CA"|"Amastan Appliance CA") ;;
  *) echo "FAIL: live CN=${CN}" >&2; exit 1 ;;
esac

echo "==> chmod sidecar-8443.pem if root-owned"
IMAGE="$(docker inspect -f '{{.Config.Image}}' swg-project-cert-rotator-1)"
docker run --rm -u 0 -v "${ROOT}/certs:/certs" --entrypoint chmod "$IMAGE" 644 /certs/sidecar-8443.pem || true

echo "==> prove HTTP :8010 and HTTPS :8443"
ok8010=0
ok8443=0
for i in $(seq 1 30); do
  if curl -sf --max-time 3 http://127.0.0.1:8010/health >/dev/null; then
    ok8010=1
  fi
  if curl -sf --max-time 5 --cacert certs/ca.crt "https://${DATA_IP}:8443/health" >/dev/null; then
    ok8443=1
  fi
  if [[ "${ok8010}" == "1" && "${ok8443}" == "1" ]]; then
    break
  fi
  sleep 2
done
if [[ "${ok8443}" != "1" ]]; then
  echo "WARN: restart envoy-a/b for :80/:8443 backends"
  docker restart swg-project-envoy-a-1 swg-project-envoy-b-1 >/dev/null || true
  for i in $(seq 1 20); do
    if curl -sf --max-time 5 --cacert certs/ca.crt "https://${DATA_IP}:8443/health" >/dev/null; then
      ok8443=1
      break
    fi
    sleep 2
  done
fi
[[ "${ok8010}" == "1" ]] || { echo "FAIL: HTTP :8010" >&2; exit 1; }
[[ "${ok8443}" == "1" ]] || { echo "FAIL: HTTPS :8443" >&2; curl -sv --max-time 5 --cacert certs/ca.crt "https://${DATA_IP}:8443/health" || true; exit 1; }
curl -sf --max-time 8 --cacert certs/ca.crt "https://${DATA_IP}:8443/health"
echo
echo "OK: HTTP :8010 + HTTPS :8443 with new Pilot CA"

echo "==> issue codesign leaf + sign three PEs + package"
chmod +x "${ROOT}/scripts/appliance/issue-lab-codesign-leaf.sh"
"${ROOT}/scripts/appliance/issue-lab-codesign-leaf.sh"
chmod +x "${ROOT}/scripts/appliance/sign-windows-pes.sh"
"${ROOT}/scripts/appliance/sign-windows-pes.sh"
chmod +x "${ROOT}/scripts/pilot/package-swg-agent-windows.sh"
"${ROOT}/scripts/pilot/package-swg-agent-windows.sh"
echo "OK: wave-b finish after confirm"
