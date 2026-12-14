#!/usr/bin/env bash
# Ensure pilot CA + Envoy server leaf exist under certs/ (lab bootstrap).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

CERTS_DIR="${SWG_CERTS_DIR:-${ROOT}/certs}"
PRIMARY_DNS="${SWG_TLS_PRIMARY:-swg.local}"
EXTRA_SAN="${SWG_TLS_EXTRA_SAN:-}"

# Match deploy-lab-appliance-ha.sh so compose validation succeeds on appliance.
COMPOSE_BASE=(docker compose -p swg-project \
  -f docker-compose.yml \
  -f docker-compose.no-gpu.local.yml \
  -f docker-compose.lab-appliance.yml \
  -f compose/archive/docker-compose.ha-data.yml \
  --profile appliance --profile ha --profile ha-sp --profile ha-redundant)

section() { printf '\n==> %s\n' "$1"; }

section "Bootstrap TLS material (${CERTS_DIR})"
SAN_ARGS=()
if [[ -n "${EXTRA_SAN}" ]]; then
  IFS=',' read -ra _sans <<<"${EXTRA_SAN}"
  for s in "${_sans[@]}"; do
    [[ -n "${s}" ]] && SAN_ARGS+=(--san "${s}")
  done
fi

OUT="$(
  python3 "${ROOT}/scripts/runtime/bootstrap_appliance_tls.py" \
    --certs-dir "${CERTS_DIR}" \
    --primary "${PRIMARY_DNS}" \
    --valid-days "${SWG_TLS_VALID_DAYS:-730}" \
    --force-server \
    "${SAN_ARGS[@]}"
)"
echo "${OUT}"
CHANGED="$(echo "${OUT}" | awk -F= '/^CHANGED=/ {print $2; exit}')"
[[ -z "${CHANGED}" ]] && CHANGED=0

recreate_cert_rotator() {
  section "Rebuild cert-rotator (fix CMD path / image drift)"
  "${COMPOSE_BASE[@]}" build cert-rotator
  "${COMPOSE_BASE[@]}" up -d --force-recreate cert-rotator
  sleep 5
}

restart_envoy_tls() {
  section "Restart proxy front-end (pick up server.crt/key)"
  "${COMPOSE_BASE[@]}" restart haproxy envoy-a envoy-b 2>/dev/null || true
  sleep 10
}

if [[ "${CHANGED}" == "1" ]]; then
  recreate_cert_rotator
  restart_envoy_tls
elif ! echo | openssl s_client -connect 127.0.0.1:443 -servername swg.local \
  -CAfile "${CERTS_DIR}/ca.crt" 2>/dev/null | openssl x509 -noout -subject >/dev/null 2>&1; then
  restart_envoy_tls
elif docker ps --format '{{.Names}} {{.Status}}' 2>/dev/null | grep -q 'cert-rotator.*Restarting'; then
  recreate_cert_rotator
fi

if docker ps --format '{{.Names}}' 2>/dev/null | grep -q '^swg-project-cert-rotator-1$'; then
  if ! docker logs swg-project-cert-rotator-1 --tail 3 2>&1 | grep -qv "can't open file '/scripts/cert_rotation_daemon.py'"; then
    recreate_cert_rotator
  fi
fi

section "TLS files"
chmod 640 "${CERTS_DIR}/server.key" "${CERTS_DIR}/ca.key" 2>/dev/null || true
# Envoy/nginx often need to read the key across bind mounts (uid 101 or root).
if command -v setfacl >/dev/null 2>&1; then
  setfacl -m u:101:r "${CERTS_DIR}/server.key" "${CERTS_DIR}/ca.key" 2>/dev/null || true
fi
ls -la "${CERTS_DIR}/"{ca.crt,ca.key,server.crt,server.key} 2>/dev/null || {
  echo "FAIL: expected TLS files missing under ${CERTS_DIR}" >&2
  exit 1
}

echo "ensure-appliance-tls-certs: done"

# W4-A01: refuse missing leaf
if [[ ! -f "${ROOT}/certs/server.crt" ]]; then
  echo "FATAL: certs/server.crt missing after ensure" >&2
  exit 1
fi

