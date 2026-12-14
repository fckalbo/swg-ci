#!/usr/bin/env bash
# ForceCommand-safe: M1 PR2 smoke — Blocky up, block/unblock, dig NXDOMAIN, /ready independent.
set -euo pipefail
# F-133: Authorization via 0600 header file (never on curl argv).
# shellcheck disable=SC1091
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../lib/amastan-bearer-hdr.sh"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"

if [[ -f config/dynamic/appliance-lan-ip.env ]]; then
  set -a
  # shellcheck disable=SC1091
  source config/dynamic/appliance-lan-ip.env
  set +a
fi
DATA_IP="${SWG_DATA_IP:-192.168.122.79}"

HA_COMPOSE=(
  docker compose -p swg-project
  -f docker-compose.yml
  -f docker-compose.no-gpu.local.yml
  -f docker-compose.stabilization.yml
  -f compose/archive/docker-compose.email.yml
  -f compose/archive/docker-compose.ha-data.yml
  -f docker-compose.lab-appliance.yml
  --profile appliance --profile ha --profile ha-redundant --profile email
)

echo "==> docker compose ps blocky"
"${HA_COMPOSE[@]}" ps blocky

echo "==> wait blocky healthy"
for i in $(seq 1 30); do
  cid="$("${HA_COMPOSE[@]}" ps -q blocky 2>/dev/null || true)"
  h="unknown"
  if [[ -n "${cid}" ]]; then
    h="$(docker inspect -f '{{.State.Health.Status}}' "${cid}" 2>/dev/null || echo unknown)"
  fi
  echo "  try ${i}: health=${h}"
  [[ "${h}" == "healthy" ]] && break
  [[ "${i}" -eq 30 ]] && echo "WARN: blocky not healthy; continuing" >&2
  sleep 2
done

READY="$(curl -sS -o /dev/null -w '%{http_code}' http://127.0.0.1:8010/ready || true)"
echo "==> GET /ready => ${READY}"
[[ "${READY}" == "200" ]] || { echo "FAIL: /ready not 200"; exit 1; }

TOKEN="$(
  python3 "${ROOT}/scripts/identity/generate_jwt.py" \
    --sub admin --tenant_id global --roles admin,auditor \
    --audience swg-admin-api \
    --private_key_path "${ROOT}/config/jwt/private.pem" 2>/dev/null || true
)"
[[ -n "${TOKEN}" ]] || { echo "FAIL: could not mint admin JWT"; exit 1; }

DOMAIN="pr2-block-$(date +%s).example"

echo "==> POST /dns/block ${DOMAIN}"
ADD="$(curl -sS -X POST http://127.0.0.1:8010/dns/block \
  -H @"$(amastan_bearer_hdr "${TOKEN}")" \
  -H 'Content-Type: application/json' \
  -d "{\"domain\":\"${DOMAIN}\",\"list\":\"amastan\"}")"
echo "${ADD}"
echo "${ADD}" | grep -q '"ok":true' || { echo "FAIL: block add"; exit 1; }

echo "==> query blocked domain (dig @${DATA_IP} or Blocky /api/query)"
BLOCKED_OK=0
if command -v dig >/dev/null 2>&1; then
  DIG_OUT="$(dig +time=3 +tries=2 @"${DATA_IP}" "${DOMAIN}" A +noall +comments 2>&1 || true)"
  echo "${DIG_OUT}"
  if echo "${DIG_OUT}" | grep -qi 'NXDOMAIN'; then
    BLOCKED_OK=1
  fi
fi
if [[ "${BLOCKED_OK}" -ne 1 ]]; then
  Q="$(curl -sS -X POST http://127.0.0.1:4000/api/query \
    -H 'Content-Type: application/json' \
    -d "{\"query\":\"${DOMAIN}\",\"type\":\"A\"}" || true)"
  echo "blocky query: ${Q}"
  # Blocky marks blocked responses with Reason / ResponseType BLOCKED or rcode NXDOMAIN
  if echo "${Q}" | grep -qiE 'NXDOMAIN|BLOCKED|blocked'; then
    BLOCKED_OK=1
  fi
fi
[[ "${BLOCKED_OK}" -eq 1 ]] || { echo "FAIL: expected NXDOMAIN/BLOCKED for ${DOMAIN}"; exit 1; }

echo "==> DELETE /dns/block ${DOMAIN}"
DEL="$(curl -sS -X DELETE "http://127.0.0.1:8010/dns/block?domain=${DOMAIN}&list=amastan" \
  -H @"$(amastan_bearer_hdr "${TOKEN}")")"
echo "${DEL}"
echo "${DEL}" | grep -q '"ok":true' || { echo "FAIL: block delete"; exit 1; }

echo "==> stop blocky; /ready must stay 200"
"${HA_COMPOSE[@]}" stop blocky
sleep 2
READY2="$(curl -sS -o /dev/null -w '%{http_code}' http://127.0.0.1:8010/ready || true)"
echo "GET /ready after stop => ${READY2}"
[[ "${READY2}" == "200" ]] || { echo "FAIL: /ready depended on blocky"; exit 1; }

echo "==> start blocky"
"${HA_COMPOSE[@]}" start blocky || "${HA_COMPOSE[@]}" up -d blocky

echo "verify-dns-m1-pr2: OK"
