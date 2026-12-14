#!/usr/bin/env bash
# ForceCommand-safe: add or remove a unique qa-block-*.test domain + rebuild edge-policy.
# Usage: lab-user-path-qa-block.sh add|remove|status <domain>
set -euo pipefail
# F-133: Authorization via 0600 header file (never on curl argv).
# shellcheck disable=SC1091
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../lib/amastan-bearer-hdr.sh"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck disable=SC1091
source "${ROOT}/scripts/lib/amastan-secret-env.sh"
cd "${ROOT}"
ACTION="${1:?usage: $0 add|remove|status DOMAIN}"
DOMAIN="${2:?usage: $0 add|remove|status DOMAIN}"
SIDECAR="${SIDECAR_URL:-http://127.0.0.1:8010}"
JWT_KEY="${JWT_PRIVATE_KEY_PATH:-$ROOT/config/jwt/private.pem}"

case "${DOMAIN}" in
  qa-block-*.test) ;;
  *)
    echo "FAIL: domain must match qa-block-<ts>.test" >&2
    exit 2
    ;;
esac

ADMIN_JWT="$(python3 "${ROOT}/scripts/identity/generate_jwt.py" \
  --sub "lab-user-path-block" --tenant_id global --roles policy_editor,admin \
  --audience swg-admin-api --private_key_path "${JWT_KEY}" 2>/dev/null | tail -n1)"
[[ -n "${ADMIN_JWT}" ]] || { echo "FAIL: admin JWT mint failed" >&2; exit 1; }

if [[ "${ACTION}" == "add" ]]; then
  echo "==> POST /admin/blocklist/add domain=${DOMAIN}"
  ADD_BODY="$(curl -sS --max-time 15 -o - -w '\nHTTP_CODE:%{http_code}' -X POST "${SIDECAR}/admin/blocklist/add" \
    -H @"$(amastan_bearer_hdr "${ADMIN_JWT}")" \
    -H "Content-Type: application/json" \
    -d "{\"domain\":\"${DOMAIN}\"}" || true)"
  echo "${ADD_BODY}"
  echo "==> POST /admin/edge-policy/rebuild?sync=true"
  curl -sS --max-time 20 -X POST "${SIDECAR}/admin/edge-policy/rebuild?sync=true" \
    -H @"$(amastan_bearer_hdr "${ADMIN_JWT}")" || true
  echo
  REDIS_PASS="$(docker exec swg-project-sidecar-a-1 printenv REDIS_PASSWORD 2>/dev/null || true)"
  mem="0"
  for _ in $(seq 1 15); do
    mem="$(REDIS_PASS="${REDIS_PASS:-}" amastan_docker_redis_cli swg-project-redis-master-1 \
      SISMEMBER tenant:global:swg:blocklist "${DOMAIN}" 2>/dev/null | tail -1 | tr -d '\r' || true)"
    [[ "${mem}" == "1" ]] && break
    sleep 1
  done
  echo "FACT redis_sismember=${mem}"
  sleep 2
  PROXY="${PROXY:-http://192.168.122.79:80}"
  CODE="$(curl -sS -o /tmp/swg-qa-block.body -w '%{http_code}' --connect-timeout 5 --max-time 15 \
    -x "${PROXY}" -H "Host: ${DOMAIN}" "http://${DOMAIN}/" || echo 000)"
  SNIP="$(head -c 120 /tmp/swg-qa-block.body 2>/dev/null | tr '\n' ' ')"
  echo "FACT appliance_proxy_http=${CODE} snippet=${SNIP}"
  [[ "${CODE}" == "403" && "${mem}" == "1" ]] || { echo "FAIL: unique block not live" >&2; exit 1; }
  echo "QA_BLOCK_ADD_DONE domain=${DOMAIN}"
  exit 0
fi

if [[ "${ACTION}" == "remove" ]]; then
  echo "==> POST /admin/blocklist/remove domain=${DOMAIN}"
  curl -sS --max-time 15 -X POST "${SIDECAR}/admin/blocklist/remove" \
    -H @"$(amastan_bearer_hdr "${ADMIN_JWT}")" \
    -H "Content-Type: application/json" \
    -d "{\"domain\":\"${DOMAIN}\"}" || true
  echo
  curl -sS --max-time 15 -X POST "${SIDECAR}/admin/edge-policy/rebuild?sync=true" \
    -H @"$(amastan_bearer_hdr "${ADMIN_JWT}")" >/dev/null || true
  BL_BODY="$(curl -sS --max-time 15 -H @"$(amastan_bearer_hdr "${ADMIN_JWT}")" \
    "${SIDECAR}/admin/blocklist?page=1&page_size=50&q=${DOMAIN}" || true)"
  echo "FACT leftover_list=$(printf '%s' "${BL_BODY}" | tr '\n' ' ' | cut -c1-300)"
  REDIS_PASS="$(docker exec swg-project-sidecar-a-1 printenv REDIS_PASSWORD 2>/dev/null || true)"
  MEM="$(REDIS_PASS="${REDIS_PASS:-}" amastan_docker_redis_cli swg-project-redis-master-1 \
    SISMEMBER tenant:global:swg:blocklist "${DOMAIN}" 2>/dev/null | tail -1 | tr -d '\r' || true)"
  echo "FACT leftover_redis_sismember=${MEM}"
  echo "QA_BLOCK_REMOVE_DONE domain=${DOMAIN}"
  exit 0
fi

if [[ "${ACTION}" == "status" ]]; then
  BL_BODY="$(curl -sS --max-time 15 -H @"$(amastan_bearer_hdr "${ADMIN_JWT}")" \
    "${SIDECAR}/admin/blocklist?page=1&page_size=50&q=${DOMAIN}" || true)"
  echo "FACT list=$(printf '%s' "${BL_BODY}" | tr '\n' ' ' | cut -c1-300)"
  REDIS_PASS="$(docker exec swg-project-sidecar-a-1 printenv REDIS_PASSWORD 2>/dev/null || true)"
  MEM="$(REDIS_PASS="${REDIS_PASS:-}" amastan_docker_redis_cli swg-project-redis-master-1 \
    SISMEMBER tenant:global:swg:blocklist "${DOMAIN}" 2>/dev/null | tail -1 | tr -d '\r' || true)"
  echo "FACT redis_sismember=${MEM}"
  exit 0
fi

echo "FAIL: unknown action ${ACTION}" >&2
exit 2
