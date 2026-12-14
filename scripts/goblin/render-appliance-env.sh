#!/usr/bin/env bash
# Render /etc/goblin/appliance.env and sidecar-readable secrets.
# Production: deploy-lab-appliance-ha.sh when rbi is on.
# Tests/CI: --fixture --out <tmpdir> (never writes key material into the repo tree).
set -euo pipefail

if [[ -n "${AMASTAN_RENDER_DEPTH:-}" ]]; then
  echo "ERROR: recursive render (AMASTAN_RENDER_DEPTH set)" >&2
  exit 3
fi
export AMASTAN_RENDER_DEPTH=1

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
FIXTURE=0
OUT_DIR=""

usage() {
  cat <<'EOF'
Usage: render-appliance-env.sh [--fixture] [--out <dir>]

  --fixture   Use RFC 5737 doc IPs by default (192.0.2.10 data, 192.0.2.11 mgmt).
  --out DIR   Write hop TLS/TURN secrets and appliance.env under DIR (required for --fixture in CI).

Production writes secrets to config/goblin/ (sidecar mount) and appliance.env to /etc/goblin/ or config/goblin/.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --fixture) FIXTURE=1; shift ;;
    --out) OUT_DIR="${2:?}"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown arg: $1" >&2; usage; exit 2 ;;
  esac
done

if (( FIXTURE )) && [[ -z "${OUT_DIR}" ]]; then
  echo "ERROR: --fixture requires --out <dir> (do not write secrets into the repo)" >&2
  exit 1
fi

if (( FIXTURE )); then
  export SWG_DATA_IP="${SWG_DATA_IP:-192.0.2.10}"
  export SWG_MGMT_IP="${SWG_MGMT_IP:-192.0.2.11}"
else
  # The SSO switch, read the way every other reader does (lib-sso-enabled.sh: the caller's
  # environment, else the last SWG_SSO_ENABLED line of the stack .env), before the .env is
  # sourced below. It picks the gateway reserve: Keycloak and its database are counted
  # unless the switch says off.
  # shellcheck source=scripts/appliance/lib-sso-enabled.sh
  source "${ROOT}/scripts/appliance/lib-sso-enabled.sh"
  amastan_sso_enabled_resolve "${ROOT}/.env"
  GATEWAY_RESERVE_SSO="$(amastan_sso_enabled_reserve_state)"
  # shellcheck disable=SC1091
  [[ -f "${ROOT}/config/dynamic/appliance-lan-ip.env" ]] && source "${ROOT}/config/dynamic/appliance-lan-ip.env"
  [[ -f "${ROOT}/.env" ]] && set -a && source "${ROOT}/.env" && set +a
fi

SWG_DATA_IP="${SWG_DATA_IP:-}"
SWG_MGMT_IP="${SWG_MGMT_IP:-}"
if [[ -z "${SWG_DATA_IP}" ]]; then
  echo "ERROR: SWG_DATA_IP required" >&2
  exit 1
fi
if [[ "${SWG_DATA_IP}" == "0.0.0.0" ]] || [[ -n "${SWG_MGMT_IP}" && "${SWG_DATA_IP}" == "${SWG_MGMT_IP}" ]]; then
  echo "ERROR: GOBLIN_BIND_IP must be data plane only (not 0.0.0.0 or management)" >&2
  exit 1
fi

if [[ -n "${OUT_DIR}" ]]; then
  GOB_DIR="${OUT_DIR}"
  FW_HOST_DIR="${OUT_DIR}/fw"
  OUT_ENV="${OUT_DIR}/appliance.env"
elif (( FIXTURE )); then
  echo "ERROR: internal: FIXTURE without OUT_DIR" >&2
  exit 1
else
  GOB_DIR="${ROOT}/config/goblin"
  FW_HOST_DIR="${ROOT}/run/goblin-fw"
  OUT_ENV="/etc/goblin/appliance.env"
  if [[ "$(id -u)" -eq 0 ]]; then
    mkdir -p /etc/goblin
    chmod 0711 /etc/goblin
  elif ! { [[ -d /etc/goblin ]] && [[ -w /etc/goblin ]]; } 2>/dev/null; then
    echo "WARN: cannot write /etc/goblin — using ${GOB_DIR}/appliance.env" >&2
    OUT_ENV="${GOB_DIR}/appliance.env"
  fi
fi

mkdir -p "${GOB_DIR}" "${FW_HOST_DIR}"
chmod 0700 "${GOB_DIR}" 2>/dev/null || true
chmod 0755 "${FW_HOST_DIR}" 2>/dev/null || true

gen_secret() {
  openssl rand -hex 24
}

gen_owner_key() {
  openssl rand -hex 32
}

HOP_TOKEN_FILE="${GOB_DIR}/hop-token"
HOP_CA_FILE="${GOB_DIR}/hop-ca.crt"
TLS_CRT="${GOB_DIR}/tls.crt"
TLS_KEY="${GOB_DIR}/tls.key"
TURN_SECRET_FILE="${GOB_DIR}/turn.secret"

goblin_tls_want_san_lines() {
  echo "DNS:goblin-control"
  echo "DNS:localhost"
  echo "IP:127.0.0.1"
  echo "IP:${SWG_DATA_IP}"
  local h seen="" _s
  for h in "${SWG_ADMIN_FQDN:-}" "${ADMIN_UI_PUBLIC_HOST:-}"; do
    h="$(echo "${h}" | tr -d '[:space:]')"
    if [[ -n "${h}" && "${h}" != "0.0.0.0" ]]; then
      _s=",${seen},"
      if [[ "${_s}" != *",DNS:${h},"* ]]; then
        echo "DNS:${h}"
        seen="${seen},DNS:${h}"
      fi
    fi
  done
}

goblin_tls_cert_san_lines() {
  [[ -s "${TLS_CRT}" ]] || return 1
  openssl x509 -in "${TLS_CRT}" -noout -ext subjectAltName 2>/dev/null \
    | tail -n 1 \
    | sed 's/^[[:space:]]*//' \
    | tr ',' '\n' \
    | sed 's/^[[:space:]]*//;s/[[:space:]]*$//;s/^IP Address:/IP:/' \
    | grep -v '^$'
}

goblin_tls_san_ext() {
  goblin_tls_want_san_lines | paste -sd, -
}

goblin_tls_cert_matches_san() {
  [[ -s "${TLS_CRT}" ]] || return 1
  local want got
  want="$(goblin_tls_want_san_lines | LC_ALL=C sort)"
  got="$(goblin_tls_cert_san_lines | LC_ALL=C sort)" || return 1
  [[ "${want}" == "${got}" ]]
}

goblin_render_tls_cert() {
  openssl req -x509 -newkey rsa:2048 -nodes \
    -keyout "${TLS_KEY}" -out "${TLS_CRT}" -days 825 \
    -subj "/CN=goblin-hop" \
    -addext "subjectAltName=$(goblin_tls_san_ext)" 2>/dev/null
}

if [[ ! -s "${HOP_TOKEN_FILE}" ]]; then
  gen_secret >"${HOP_TOKEN_FILE}"
fi
chmod 0600 "${HOP_TOKEN_FILE}"

if [[ ! -s "${TLS_KEY}" || ! -s "${TLS_CRT}" ]] || ! goblin_tls_cert_matches_san; then
  goblin_render_tls_cert
fi
chmod 0640 "${TLS_KEY}"
chmod 0644 "${TLS_CRT}"
cp -f "${TLS_CRT}" "${HOP_CA_FILE}"
chmod 0644 "${HOP_CA_FILE}"

if [[ ! -s "${TURN_SECRET_FILE}" ]]; then
  gen_secret >"${TURN_SECRET_FILE}"
fi
chmod 0640 "${TURN_SECRET_FILE}"

# goblin-control and goblin-turn-render run as uid 10001; goblin-proxy (Caddy) and
# goblin-turn read through supplementary group 10001 (goblin.compose.yml). As root
# the files are root:root 0640, which none of them can read: hand the group over.
GOBLIN_SECRET_GID="${GOBLIN_CONTROL_UID:-10001}"
if [[ "$(id -u)" -eq 0 ]]; then
  chgrp "${GOBLIN_SECRET_GID}" "${TLS_KEY}" "${TURN_SECRET_FILE}"
fi

DOCKER_GID="$(stat -c '%g' /var/run/docker.sock 2>/dev/null || echo 0)"
if [[ "${DOCKER_GID}" -le 0 ]]; then
  DOCKER_GID="${GOBLIN_DOCKER_GID:-1000}"
fi

LICENCE_CAP=""
PACK_ID="${SWG_PACK:-lite}"
if [[ -f "${ROOT}/config/sku/active.env" ]]; then
  # shellcheck disable=SC1091
  source "${ROOT}/config/sku/active.env"
fi
PACK_ID="${SWG_PACK:-${PACK_ID}}"
if [[ -n "${RBI_MAX_SESSIONS:-}" ]]; then
  LICENCE_CAP="${RBI_MAX_SESSIONS}"
elif [[ -n "${GOBLIN_LICENCE_MAX_SESSIONS:-}" ]]; then
  LICENCE_CAP="${GOBLIN_LICENCE_MAX_SESSIONS}"
elif [[ -n "${SWG_MAX_USERS:-}" ]]; then
  LICENCE_CAP="${SWG_MAX_USERS}"
fi

MEM_TOTAL_MIB=""
if [[ -r /proc/meminfo ]]; then
  MEM_TOTAL_MIB="$(awk '/^MemTotal:/ {print int($2/1024)}' /proc/meminfo)"
fi

export GOBLIN_TLS_CERT_HOST="${TLS_CRT}"
export GOBLIN_TLS_KEY_HOST="${TLS_KEY}"
export GOBLIN_TURN_SECRET_FILE_HOST="${TURN_SECRET_FILE}"
export GOBLIN_FIREWALL_HOST_DIR_HOST="${FW_HOST_DIR}"
export GOBLIN_SESSION_IP_RANGE="${GOBLIN_SESSION_IP_RANGE:-172.30.0.128/25}"
export ROOT
if (( FIXTURE )); then
  # Placeholder only — never docker compose from --fixture (see gateway_reserve_gen.py).
  GATEWAY_RESERVE_MIB="${GOBLIN_FIXTURE_GATEWAY_RESERVE_MIB:-4096}"
else
  if [[ -n "${GOBLIN_FIXTURE_GATEWAY_RESERVE_MIB:-}" ]]; then
    GATEWAY_RESERVE_MIB="${GOBLIN_FIXTURE_GATEWAY_RESERVE_MIB}"
  else
  GATEWAY_RESERVE_MIB="$(python3 - "${PACK_ID}" "${GATEWAY_RESERVE_SSO:-on}" <<'PY'
import sys

sys.path.insert(0, __import__("os").environ["ROOT"] + "/scripts/goblin")
from pack_memory_budget import load_gateway_reserve_mib

# Only an explicit "off" gets the smaller reserve.
print(load_gateway_reserve_mib(sys.argv[1], sso_enabled=sys.argv[2] != "off"))
PY
)"
  fi
fi

MAX_SESSIONS="$(python3 - "${MEM_TOTAL_MIB}" "${LICENCE_CAP}" "${GATEWAY_RESERVE_MIB}" <<'PY'
import os
import sys

sys.path.insert(0, os.path.join(os.environ["ROOT"], "scripts", "goblin"))
from max_sessions import render_appliance_max_sessions

mem_s, lic_s, gw_s = sys.argv[1], sys.argv[2], sys.argv[3]
mem = int(mem_s) if mem_s.strip() else None
lic = int(lic_s) if lic_s.strip() else None
gw = int(gw_s) if gw_s.strip() else None
print(
    render_appliance_max_sessions(
        licence_cap=lic,
        mem_total_mib=mem,
        gateway_reserve_mib=gw,
    )
)
PY
)"
if [[ "${MAX_SESSIONS}" -lt 1 ]]; then
  echo "WARN: RAM budget allows 0 Goblin seats (MAX_SESSIONS=${MAX_SESSIONS}); RBI must stay disabled until memory is increased" >&2
fi

INSTANCE_ID="${GOBLIN_INSTANCE_ID:-goblin-appliance-01}"
HOP_TOKEN="$(tr -d '\n' <"${HOP_TOKEN_FILE}")"
TURN_SECRET="$(tr -d '\n' <"${TURN_SECRET_FILE}")"

OPERATOR_TOKEN=""
OWNER_KEY=""
if [[ -f "${OUT_ENV}" ]]; then
  OPERATOR_TOKEN="$(sed -n 's/^GOBLIN_OPERATOR_TOKEN=//p' "${OUT_ENV}" | tail -1)"
  OWNER_KEY="$(sed -n 's/^GOBLIN_OWNER_KEY=//p' "${OUT_ENV}" | tail -1)"
fi
[[ -n "${OPERATOR_TOKEN}" ]] || OPERATOR_TOKEN="$(gen_secret)"
[[ -n "${OWNER_KEY}" ]] || OWNER_KEY="$(gen_owner_key)"

# shellcheck disable=SC2016
cat >"${OUT_ENV}" <<EOF
SWG_DATA_IP=${SWG_DATA_IP}
SWG_MGMT_IP=${SWG_MGMT_IP:-}
GOBLIN_BIND_IP=${SWG_DATA_IP}
GOBLIN_PUBLIC_IP=${SWG_DATA_IP}
GOBLIN_PUBLIC_PORT=4443
GOBLIN_MGMT_IP=${SWG_MGMT_IP:-}
GOBLIN_APPLIANCE=1
GOBLIN_INSTANCE_ID=${INSTANCE_ID}
GOBLIN_PROXY_ENABLED=true
GOBLIN_OPERATOR_TOKEN=${OPERATOR_TOKEN}
GOBLIN_HOP_TOKEN=${HOP_TOKEN}
GOBLIN_OWNER_KEY=${OWNER_KEY}
GOBLIN_MAX_SESSIONS=${MAX_SESSIONS}
GOBLIN_GATEWAY_RESERVE_MIB=${GATEWAY_RESERVE_MIB}
GOBLIN_RAM_RESERVE_MIB=1024
GOBLIN_DOCKER_GID=${DOCKER_GID}
GOBLIN_HTTP_PORT=8443
GOBLIN_PROXY_UID=10003
GOBLIN_PROXY_GID=10003
GOBLIN_SESSION_NETWORK=goblin-sessions
GOBLIN_SESSION_BRIDGE=goblin-sess0
GOBLIN_SESSION_SUBNET=172.30.0.0/24
GOBLIN_SESSION_IP_RANGE=172.30.0.128/25
GOBLIN_PROXY_IP=172.30.0.2
GOBLIN_HOP_NETWORK=goblin-hop
GOBLIN_HOP_SUBNET=172.31.1.0/28
GOBLIN_HOP_CONTROL_IP=172.31.1.2
GOBLIN_HOP_PROXY_IP=172.31.1.3
GOBLIN_CONTROL_SESSIONS_IP=172.30.0.3
GOBLIN_INTERNAL_BLOCK_SUBNETS=10.0.0.0/8,172.16.0.0/12
GOBLIN_APPLIANCE_HOST_IPS=${SWG_MGMT_IP:-127.0.0.1}
GOBLIN_TLS_CERT_HOST=${TLS_CRT}
GOBLIN_TLS_KEY_HOST=${TLS_KEY}
GOBLIN_TURN_SECRET_FILE_HOST=${TURN_SECRET_FILE}
GOBLIN_FIREWALL_HOST_DIR_HOST=${FW_HOST_DIR}
GOBLIN_FIREWALL_HOST_DIR=${FW_HOST_DIR}
GOBLIN_TLS_CERT=/run/secrets/tls.crt
GOBLIN_TLS_KEY=/run/secrets/tls.key
GOBLIN_TLS_CA=/run/secrets/tls.crt
GOBLIN_TURN_SECRET_FILE=/run/secrets/turn.secret
GOBLIN_TURN_SECRET=${TURN_SECRET}
GOBLIN_TURN_URL=turn:${SWG_DATA_IP}:3478
GOBLIN_TURN_PORT=3478
GOBLIN_TURN_RELAY_PORT_MIN=49160
GOBLIN_TURN_RELAY_PORT_MAX=49200
GOBLIN_ENABLE_TOR=false
GOBLIN_ENV_FILE=${OUT_ENV}
EOF

# Goblin parses this key as an integer: an empty value makes the control plane
# and the host firewall fail to load settings. Write it only when there is a cap.
if [[ -n "${LICENCE_CAP:-}" ]]; then
  printf 'GOBLIN_LICENCE_MAX_SESSIONS=%s\n' "${LICENCE_CAP}" >>"${OUT_ENV}"
fi

chmod 0600 "${OUT_ENV}" 2>/dev/null || chmod 0640 "${OUT_ENV}"

export GOBLIN_ENV_FILE="${OUT_ENV}"
export GOBLIN_FIREWALL_HOST_DIR_HOST="${FW_HOST_DIR}"
export GOBLIN_TLS_CERT_HOST="${TLS_CRT}"
export GOBLIN_TLS_KEY_HOST="${TLS_KEY}"
export GOBLIN_TURN_SECRET_FILE_HOST="${TURN_SECRET_FILE}"

echo "OK: rendered goblin appliance env -> ${OUT_ENV} (GOBLIN_MAX_SESSIONS=${MAX_SESSIONS})"