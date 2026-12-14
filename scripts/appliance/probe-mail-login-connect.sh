#!/usr/bin/env bash
# ForceCommand-safe: CONNECT + classify for mail login hosts the WIN11 user hit.
set -euo pipefail
# F-133: Authorization via 0600 header file (never on curl argv).
# shellcheck disable=SC1091
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../lib/amastan-bearer-hdr.sh"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"
PROXY="${PROXY:-http://192.168.122.79:80}"
SIDECAR="${SIDECAR_URL:-http://127.0.0.1:8010}"
CA="${ROOT}/certs/ca.crt"

echo "STAMP=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo "== envoy :80 bind"
for c in swg-project-envoy-a-1 swg-project-envoy-b-1; do
  if docker exec "$c" awk '$2 ~ /:0050$/ && $4 == "0A" {found=1} END{exit !found}' /proc/net/tcp 2>/dev/null; then
    echo "FACT ${c}_port80=bound"
  else
    echo "FACT ${c}_port80=NOT_BOUND"
  fi
done
curl -sS --max-time 5 -o /dev/null -w 'FACT envoy_a_ready=%{http_code}\n' http://127.0.0.1:9901/ready || echo 'FACT envoy_a_ready=000'

JWT="$(python3 "${ROOT}/scripts/identity/generate_jwt.py" \
  --sub mail-login-probe --tenant_id global --roles classify \
  --audience swg-classify --private_key_path "${ROOT}/config/jwt/private.pem" 2>/dev/null | tail -n1)"

probe_host() {
  local host="$1"
  echo "== host ${host}"
  if [[ -n "${JWT}" ]]; then
    curl -sS --max-time 15 -X POST "${SIDECAR}/classify" \
      -H @"$(amastan_bearer_hdr "${JWT}")" -H "Content-Type: application/json" \
      -d "{\"url\":\"https://${host}/\",\"method\":\"CONNECT\"}" \
      | python3 -c 'import json,sys; d=json.load(sys.stdin); print("FACT classify_CONNECT_%s verdict=%s reason=%s score=%s" % (sys.argv[1], d.get("verdict"), d.get("reason"), d.get("score")))' "${host}" || echo "FACT classify_CONNECT_${host}=fail"
    curl -sS --max-time 15 -X POST "${SIDECAR}/classify" \
      -H @"$(amastan_bearer_hdr "${JWT}")" -H "Content-Type: application/json" \
      -d "{\"url\":\"https://${host}/\",\"method\":\"GET\"}" \
      | python3 -c 'import json,sys; d=json.load(sys.stdin); print("FACT classify_GET_%s verdict=%s reason=%s score=%s" % (sys.argv[1], d.get("verdict"), d.get("reason"), d.get("score")))' "${host}" || echo "FACT classify_GET_${host}=fail"
  fi
  code="$(curl -sS -o /tmp/swg-mail-connect.body -D /tmp/swg-mail-connect.hdr -w '%{http_code}' \
    --connect-timeout 8 --max-time 20 -x "${PROXY}" -p \
    --cacert "${CA}" "https://${host}/" || echo 000)"
  echo "FACT connect_https_${host} http=${code}"
  head -20 /tmp/swg-mail-connect.hdr 2>/dev/null | tr -d '\r' | sed 's/^/HDR /'
}

probe_host accounts.google.com
probe_host accounts.google.dz
probe_host mail.google.com
probe_host gmail.com
probe_host login.microsoftonline.com
probe_host outlook.office.com
probe_host www.microsoft.com

echo "== last haproxy CONNECT-ish"
docker logs --tail 30 swg-project-haproxy-1 2>&1 | grep -E 'NOSRV|google|microsoft|443' | tail -20 || true
echo "MAIL_CONNECT_PROBE_DONE"
