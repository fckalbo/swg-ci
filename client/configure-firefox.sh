#!/usr/bin/env bash
# Install pilot CA, render PAC for swg-network, configure Firefox ESR policies.
set -euo pipefail

PAC_TEMPLATE="${PAC_TEMPLATE:-/opt/swg-client/pilot-proxy-docker.pac.template}"
PAC_OUT="${PAC_OUT:-/opt/swg-client/proxy.pac}"
PROXY_URL="${SWG_PROXY:-http://swg-haproxy:80}"

proxy_host="${PROXY_URL#*://}"
proxy_host="${proxy_host%%/*}"
proxy_port="${proxy_host##*:}"
proxy_host="${proxy_host%%:*}"
if [[ "$proxy_port" == "$proxy_host" ]]; then
  proxy_port="80"
fi

mkdir -p /opt/swg-client/firefox-profile
sed \
  -e "s/__SWG_PROXY_HOST__/${proxy_host}/g" \
  -e "s/__SWG_PROXY_PORT__/${proxy_port}/g" \
  "$PAC_TEMPLATE" > "$PAC_OUT"
chmod 644 "$PAC_OUT"

if [[ -f "${SWG_CA:-/certs/ca.crt}" ]]; then
  install -m 0644 "${SWG_CA}" /usr/local/share/ca-certificates/ai-swg-pilot.crt
  update-ca-certificates >/dev/null 2>&1 || true
fi

echo "Firefox PAC → file://${PAC_OUT} (PROXY ${proxy_host}:${proxy_port})"
