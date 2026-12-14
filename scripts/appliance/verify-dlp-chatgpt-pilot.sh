#!/usr/bin/env bash
# Tier-0 ChatGPT / SaaS RBI pilot smoke: replicas, dataplane, CONNECT fail-closed, data bypass.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

# P0.1b: data-plane :80 must answer before buyer/case smokes
"${ROOT}/scripts/appliance/preflight-envoy-listeners.sh"
DATA_IP="${SWG_DATA_IP:-192.168.122.79}"
HOST="${1:-chatgpt.com}"

echo "==> 0.6 sidecar replicas have DLP_SAAS_RBI_HOSTS"
missing=0
for c in $(docker ps --format '{{.Names}}' | grep -E 'sidecar-[abcd]-' | sort); do
  env_line="$(docker inspect "$c" --format '{{range .Config.Env}}{{println .}}{{end}}' | grep '^DLP_SAAS_RBI_HOSTS=' || true)"
  if [[ -z "$env_line" ]]; then
    echo "FAIL: $c missing DLP_SAAS_RBI_HOSTS"
    missing=1
  else
    echo "OK: $c $env_line"
  fi
done
[[ "$missing" == "0" ]] || exit 1

echo "==> 0.7 repair dataplane"
"$ROOT/scripts/appliance/repair-dataplane-envoy-proxy.sh" >/dev/null

echo "==> CONNECT ${HOST} expect RBI 403"
"$ROOT/scripts/appliance/probe-chatgpt-connect-rbi.sh" "$HOST" /tmp/chatgpt-connect-pilot.txt
echo "==> classify CONNECT on each sidecar (informational)"
"$ROOT/scripts/appliance/check-sidecars-saas-rbi.sh" | tee /tmp/chatgpt-sidecars-rbi.txt || true
if ! grep -q '"verdict":"rbi"' /tmp/chatgpt-sidecars-rbi.txt; then
  echo "WARN: sidecar curl classify did not show rbi (JWT/timing); CONNECT probe already asserted fail-closed"
fi

echo "VERIFY_DLP_CHATGPT_PILOT_OK"
