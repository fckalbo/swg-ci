#!/usr/bin/env bash
# Admin UI HTTPS checks for LAB-QA-MANIFEST (run on appliance when ADMIN_UI_SCHEME=https).
set -u

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck disable=SC1091
source "${ROOT}/scripts/appliance/lib-runtime-env.sh"

SCHEME="$(amastan_admin_ui_scheme)"
if [[ "${SCHEME}" != "https" ]]; then
  echo "SKIP: ADMIN_UI_SCHEME=${SCHEME} (HTTPS checks not active)"
  exit 0
fi

MGMT_IP="$(amastan_read_public_env_key SWG_MGMT_IP)"
DATA_IP="$(amastan_read_public_env_key SWG_DATA_IP)"
FQDN="$(amastan_read_public_env_key SWG_ADMIN_FQDN)"
HOST="${FQDN:-${MGMT_IP}}"
failures=0

note_fail() {
  echo "FAIL: $*"
  failures=$((failures + 1))
}
note_pass() {
  echo "PASS: $*"
}
note_skip() {
  echo "SKIP: $*"
}

if [[ -z "${MGMT_IP}" ]]; then
  note_fail "SWG_MGMT_IP missing (read public env without sourcing secrets)"
fi
if [[ -z "${DATA_IP}" ]]; then
  note_fail "SWG_DATA_IP missing (read public env without sourcing secrets)"
fi
if [[ -z "${HOST}" ]]; then
  note_fail "no management host for HTTPS probes"
  exit 1
fi

CA_PEM="${ROOT}/certs/ca.crt"
HTTPS_URL="https://${HOST}:8443/"
HTTP_URL="http://${HOST}:8080/"

response_has_header() {
  local url="$1"
  local header="$2"
  local body
  body="$(curl -skI --max-time 10 "${url}" 2>/dev/null || true)"
  printf '%s' "${body}" | tr -d '\r' | grep -qi "${header}"
}

if [[ ! -f "${CA_PEM}" ]]; then
  note_fail "Pilot CA missing at ${CA_PEM}"
else
  if curl -sf --cacert "${CA_PEM}" --max-time 10 "${HTTPS_URL}" >/dev/null; then
    note_pass "HTTPS ${HTTPS_URL} 200 with trusted chain"
  else
    note_fail "HTTPS ${HTTPS_URL} not 200 with ca.crt"
  fi
fi

read -r redir_code redir_url < <(curl -s -o /dev/null -w '%{http_code} %{redirect_url}' "${HTTP_URL}" 2>/dev/null || echo "0 ")
if [[ "${redir_code}" == "308" ]] && { [[ -z "${redir_url}" ]] || [[ "${redir_url}" == https://*":8443"* ]]; }; then
  note_pass "HTTP ${HTTP_URL} -> 308 https"
else
  note_fail "HTTP redirect expected 308 to https (got: ${redir_code} ${redir_url})"
fi

tls_legacy_refused() {
  local flag="$1"
  local label="$2"
  local out
  out="$(echo | openssl s_client -connect "${HOST}:8443" "${flag}" 2>&1 </dev/null || true)"
  if printf '%s' "${out}" | grep -qi 'no protocols available'; then
    note_skip "${label} probe not supported by local openssl (${flag})"
    return
  fi
  if printf '%s' "${out}" | grep -q 'BEGIN CERTIFICATE'; then
    note_fail "${label} was accepted (should refuse)"
  else
    note_pass "${label} refused"
  fi
}

tls_legacy_refused -tls1 "TLS 1.0"
tls_legacy_refused -tls1_1 "TLS 1.1"

if curl -k -s --tlsv1.2 --max-time 5 "${HTTPS_URL}" >/dev/null 2>&1; then
  note_pass "TLS 1.2 OK"
else
  note_fail "TLS 1.2 handshake failed"
fi

for path in / /dashboard /index.html /config.json; do
  if response_has_header "${HTTPS_URL%/}${path}" "strict-transport-security"; then
    note_pass "HSTS on ${path}"
  else
    note_fail "HSTS missing on ${path}"
  fi
  if response_has_header "${HTTPS_URL%/}${path}" "content-security-policy"; then
    note_pass "CSP on ${path}"
  else
    note_fail "CSP missing on ${path}"
  fi
done

hsts_http="$(curl -sI --max-time 5 "${HTTP_URL}" 2>/dev/null | tr -d '\r' | grep -i '^Strict-Transport-Security:' || true)"
if [[ -n "${hsts_http}" ]]; then
  note_fail "HSTS must not appear on HTTP :8080 redirect listener"
else
  note_pass "HSTS absent on HTTP :8080"
fi

issuer_json="$(curl -sk --cacert "${CA_PEM}" --max-time 10 "https://${HOST}:8443/realms/ai-swg/.well-known/openid-configuration" 2>/dev/null || true)"
if echo "${issuer_json}" | grep -q "\"issuer\"[[:space:]]*:[[:space:]]*\"https://${HOST}:8443/realms/ai-swg\""; then
  note_pass "OIDC issuer https://${HOST}:8443/realms/ai-swg"
else
  note_fail "OIDC issuer mismatch"
fi

# F-061: /grafana/ is behind the Admin UI session. Without one, an API call is 401 and a browser
# navigation is a 302 to the sign-in page; Grafana itself must not answer.
grafana_api="$(curl -sk --cacert "${CA_PEM}" --max-time 10 -o /dev/null -w '%{http_code}' \
  -H 'Accept: application/json' "https://${HOST}:8443/grafana/api/search" 2>/dev/null || true)"
if [[ "${grafana_api}" == "401" ]]; then
  note_pass "/grafana/ API call without login -> 401"
else
  note_fail "/grafana/ API call without login got ${grafana_api:-no answer} (want 401)"
fi
grafana_nav="$(curl -sk --cacert "${CA_PEM}" --max-time 10 -o /dev/null -w '%{http_code} %{redirect_url}' \
  -H 'Accept: text/html' "https://${HOST}:8443/grafana/" 2>/dev/null || true)"
nav_code="${grafana_nav%% *}"
nav_to="${grafana_nav#* }"
if [[ "${nav_code}" == "302" && "${nav_to}" == "https://${HOST}:8443/login" ]]; then
  note_pass "/grafana/ browser navigation without login -> 302 to /login"
else
  note_fail "/grafana/ browser navigation without login got ${nav_code:-no answer} ${nav_to} (want 302 to /login)"
fi

if [[ -n "${DATA_IP}" ]]; then
  if curl -s --max-time 3 "http://${DATA_IP}:8080/" >/dev/null 2>&1; then
    note_fail "Admin UI must not listen on data ${DATA_IP}:8080"
  else
    note_pass "no Admin UI on data :8080"
  fi
  pilot_status_code="$(curl -sk --max-time 5 -o /tmp/swg-pilot-status.$$ -w '%{http_code}' "https://${DATA_IP}:8443/pilot/status" || echo 000)"
  pilot_body="$(cat /tmp/swg-pilot-status.$$ 2>/dev/null || true)"
  rm -f /tmp/swg-pilot-status.$$
  if [[ "${pilot_status_code}" == "401" ]] && echo "${pilot_body}" | grep -qiE 'unauthorized|detail'; then
    note_pass "data :8443 is sidecar control plane (/pilot/status -> 401)"
  else
    note_fail "data :8443 must stay agent TLS (got HTTP ${pilot_status_code})"
  fi
  if curl -sf --max-time 5 "http://${DATA_IP}:8010/health" >/dev/null; then
    note_pass "data :8010 HTTP unchanged"
  else
    note_fail "data :8010 health"
  fi
fi

days="$(curl -sf "http://127.0.0.1:9099/metrics" 2>/dev/null | awk '/^swg_admin_ui_cert_days_to_expiry /{print $2; exit}')"
if [[ -n "${days}" ]] && awk "BEGIN{exit !(${days} >= 21)}"; then
  note_pass "admin UI cert days-left ${days} (>=21)"
elif [[ -n "${days}" ]]; then
  note_fail "admin UI cert days-left ${days} (<21)"
else
  note_fail "swg_admin_ui_cert_days_to_expiry metric missing"
fi

exit $((failures > 0 ? 1 : 0))
