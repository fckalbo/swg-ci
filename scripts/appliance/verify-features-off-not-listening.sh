#!/usr/bin/env bash
# S8 QA: a feature that is switched off has no running container and publishes no port.
# Read-only. Flags come from the exported env or the appliance .env (same rule as the deploy).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

flag_on() {
  local v="${!1:-}"
  [[ -z "${v}" && -f "${ROOT}/.env" ]] && v="$(sed -n "s/^${1}=//p" "${ROOT}/.env" | tail -1 | tr -d '"'"'"' \r')"
  [[ "${v,,}" =~ ^(1|true|yes)$ ]]
}

fails=0
for spec in "FF_ZTNA_ENABLED:pomerium ztna-demo-app" "FF_DNS_BLOCKING_ENABLED:blocky" \
            "FF_OPA_ENABLED:opa" "SWG_LAB_SINKS:alert-webhook-sink"; do
  IFS=: read -r flag svcs <<<"${spec}"
  if flag_on "${flag}"; then
    echo "on   ${flag} (${svcs}) — not checked"
    continue
  fi
  for svc in ${svcs}; do
    running="$(docker ps --filter "label=com.docker.compose.project=swg-project" \
      --filter "label=com.docker.compose.service=${svc}" --format '{{.Names}} {{.Ports}}')"
    if [[ -n "${running}" ]]; then
      echo "FAIL ${flag} is off but ${svc} runs: ${running}"
      fails=$((fails + 1))
    else
      echo "ok   ${flag} off → ${svc} not running"
    fi
  done
done
if [[ "${fails}" -gt 0 ]]; then
  echo "FAIL: ${fails} switched-off service(s) still running"
  exit 1
fi
echo "PASS: switched-off features are not running or listening"
