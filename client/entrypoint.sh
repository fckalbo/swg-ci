#!/usr/bin/env bash
set -euo pipefail

if [[ -f "${SWG_CA:-/certs/ca.crt}" ]]; then
  install -m 0644 "${SWG_CA}" /usr/local/share/ca-certificates/ai-swg-pilot.crt
  update-ca-certificates >/dev/null 2>&1 || true
fi

case "${SWG_PROXY:-}" in
  http://*|https://*) export HTTP_PROXY="${SWG_PROXY}" HTTPS_PROXY="${SWG_PROXY}" ;;
  "") ;;
  *) export HTTP_PROXY="http://${SWG_PROXY}" HTTPS_PROXY="http://${SWG_PROXY}" ;;
esac
export http_proxy="${HTTP_PROXY:-}"
export https_proxy="${HTTPS_PROXY:-}"
export NO_PROXY="${NO_PROXY:-localhost,127.0.0.1,swg-haproxy,swg-envoy,swg-sidecar,swg-sidecar-a,swg-sidecar-b}"

/opt/swg-client/configure-firefox.sh 2>/dev/null || true

echo "AI-SWG pilot client ready."
echo "  Proxy:   ${HTTP_PROXY:-<none>}"
echo "  CA:      ${SWG_CA:-<none>}"
echo "  PAC:     file:///opt/swg-client/proxy.pac"
echo "  Tests:   pilot-client-test"
echo "  Desktop: ./scripts/pilot/pilot-client.sh desktop  →  http://127.0.0.1:6080/vnc.html"
echo "  Shell:   docker exec -it swg-pilot-client bash"

exec "$@"
