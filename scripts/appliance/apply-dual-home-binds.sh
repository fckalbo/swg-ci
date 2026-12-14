#!/usr/bin/env bash
# W6: bind HAProxy to DATA IP and Admin UI / Grafana to MGMT IP.
# Recreates only haproxy, grafana_ha, admin-ui. Does not tear sidecars/envoy.
# Optional: pin sshd ListenAddress to MGMT + loopback (never lock out .78).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"

DROP_DATA_SSH=0
SKIP_SSHD=0
PIN_SSHD_ONLY=0
for arg in "$@"; do
  case "$arg" in
    --drop-data-ssh) DROP_DATA_SSH=1 ;;
    --pin-sshd) PIN_SSHD_ONLY=1 ;;
    --skip-sshd) SKIP_SSHD=1 ;;
    -h|--help)
      echo "Usage: $0 [--drop-data-ssh] [--pin-sshd] [--skip-sshd]"
      exit 0
      ;;
  esac
done

DEFAULT_MGMT_IP="192.168.122.78"
DEFAULT_DATA_IP="192.168.122.79"
SSHD_DROPIN="/etc/ssh/sshd_config.d/60-swg-listen.conf"
SOCKET_DROPIN_DIR="/etc/systemd/system/ssh.socket.d"
SOCKET_DROPIN="${SOCKET_DROPIN_DIR}/override.conf"

HA_COMPOSE=(docker compose -p swg-project
  -f docker-compose.yml
  -f docker-compose.no-gpu.local.yml
  -f docker-compose.stabilization.yml
  -f compose/archive/docker-compose.email.yml
  -f compose/archive/docker-compose.ha-data.yml
  -f docker-compose.lab-appliance.yml
  --profile appliance --profile ha --profile ha-redundant --profile email)

# Do not source appliance .env here: passwords with $/# empty required compose vars.
if [[ -f "${ROOT}/config/dynamic/appliance-lan-ip.env" ]]; then
  set -a
  # shellcheck disable=SC1091
  source "${ROOT}/config/dynamic/appliance-lan-ip.env" || true
  set +a
fi

SWG_MGMT_IP="${SWG_MGMT_IP:-${DEFAULT_MGMT_IP}}"
SWG_DATA_IP="${SWG_DATA_IP:-${DEFAULT_DATA_IP}}"
ADMIN_UI_BIND="${SWG_MGMT_IP}"
export SWG_MGMT_IP SWG_DATA_IP ADMIN_UI_BIND
# Grafana overlay publishes no HostPort (operator path /grafana/). Keep Prometheus/Tempo on loopback.
if [[ "${OBSERVABILITY_BIND:-}" == "0.0.0.0" || "${OBSERVABILITY_BIND:-}" == "*" ]]; then
  OBSERVABILITY_BIND="127.0.0.1"
fi
export OBSERVABILITY_BIND="${OBSERVABILITY_BIND:-127.0.0.1}"

sidecar_env() {
  local key="$1"
  docker inspect swg-project-sidecar-a-1 --format '{{range .Config.Env}}{{println .}}{{end}}' 2>/dev/null \
    | sed -n "s/^${key}=//p" | head -1 || true
}
grafana_env() {
  local key="$1"
  docker inspect swg-project-grafana_ha-1 --format '{{range .Config.Env}}{{println .}}{{end}}' 2>/dev/null \
    | sed -n "s/^${key}=//p" | head -1 || true
}
# compose config interpolates the whole project; keep required secrets from live containers
# if the shell does not already have them (do not source .env — passwords break set -a).
if [[ -z "${ADMIN_DEV_PASSWORD:-}" ]]; then
  ADMIN_DEV_PASSWORD="$(sidecar_env ADMIN_DEV_PASSWORD)"
fi
if [[ -z "${ADMIN_PASSWORD_HASH:-}" ]]; then
  ADMIN_PASSWORD_HASH="$(sidecar_env ADMIN_PASSWORD_HASH)"
fi
if [[ -z "${GF_SECURITY_ADMIN_PASSWORD:-}" ]]; then
  GF_SECURITY_ADMIN_PASSWORD="$(grafana_env GF_SECURITY_ADMIN_PASSWORD)"
fi
[[ -n "${ADMIN_DEV_PASSWORD:-}" ]] && export ADMIN_DEV_PASSWORD
[[ -n "${ADMIN_PASSWORD_HASH:-}" ]] && export ADMIN_PASSWORD_HASH
[[ -n "${GF_SECURITY_ADMIN_PASSWORD:-}" ]] && export GF_SECURITY_ADMIN_PASSWORD
if [[ -z "${ADMIN_DEV_PASSWORD:-}" ]]; then
  echo "ERROR: ADMIN_DEV_PASSWORD empty (sidecar inspect failed)" >&2
  exit 1
fi
echo "preflight: ADMIN_DEV_PASSWORD=set ADMIN_PASSWORD_HASH=${ADMIN_PASSWORD_HASH:+set} GF_SECURITY_ADMIN_PASSWORD=${GF_SECURITY_ADMIN_PASSWORD:+set}"
if [[ -f "${ROOT}/.env" ]]; then
  echo "preflight: .env keys $(grep -E '^(ADMIN_DEV_PASSWORD|ADMIN_PASSWORD_HASH|ADMIN_UI_BIND|SWG_MGMT_IP|SWG_DATA_IP)=' "${ROOT}/.env" | sed 's/=.*/=present/' | tr '\n' ' ')"
  echo "preflight: .env lines=$(wc -l < "${ROOT}/.env")"
fi

echo "SWG_MGMT_IP=${SWG_MGMT_IP} SWG_DATA_IP=${SWG_DATA_IP} ADMIN_UI_BIND=${ADMIN_UI_BIND} OBSERVABILITY_BIND=${OBSERVABILITY_BIND}"

upsert_env() {
  python3 - "$1" "$2" "$3" <<'PY'
from pathlib import Path
import re
import sys

path = Path(sys.argv[1])
key = sys.argv[2]
value = sys.argv[3]
text = path.read_text(encoding="utf-8") if path.exists() else ""
pat = re.compile(rf"^{re.escape(key)}=")
found = False
out = []
for line in text.splitlines(True):
    if pat.match(line):
        out.append(f"{key}={value}\n")
        found = True
    else:
        out.append(line)
if not found:
    if out and not str(out[-1]).endswith("\n"):
        out.append("\n")
    out.append(f"{key}={value}\n")
path.write_text("".join(out), encoding="utf-8")
print(f"OK: {path} {key}={value}")
PY
}

run_root() {
  if [[ "${EUID:-0}" -eq 0 ]]; then
    "$@"
    return
  fi
  if sudo -n true 2>/dev/null; then
    sudo -n "$@"
    return
  fi
  local pass="${OPERATOR_PASSWORD:-${ADMIN_DEV_PASSWORD:-}}"
  if [[ -z "${pass}" ]]; then
    ADMIN_DEV_PASSWORD="$(docker inspect swg-project-sidecar-a-1 --format '{{range .Config.Env}}{{println .}}{{end}}' 2>/dev/null \
      | sed -n 's/^ADMIN_DEV_PASSWORD=//p' | head -1 || true)"
    pass="${OPERATOR_PASSWORD:-${ADMIN_DEV_PASSWORD:-}}"
  fi
  if [[ -z "${pass}" ]]; then
    echo "ERROR: need root or OPERATOR_PASSWORD for sshd pin" >&2
    return 1
  fi
  printf '%s\n' "${pass}" | sudo -S -p '' "$@"
}

sshd_listen_lines() {
  grep -hE '^[[:space:]]*ListenAddress[[:space:]]' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null || true
}

tcp_bound() {
  local ip="$1" port="$2"
  ss -ltn 2>/dev/null | awk -v ip="$ip" -v port="$port" '
    $4 == ip":"port { found=1 }
    END { exit found ? 0 : 1 }
  '
}

print_port_bindings() {
  local name="$1"
  echo "==> ${name} PortBindings"
  docker inspect "${name}" --format '{{json .HostConfig.PortBindings}}' 2>/dev/null || echo "(missing ${name})"
  docker inspect "${name}" --format '{{json .NetworkSettings.Ports}}' 2>/dev/null || true
}

restore_sshd_wildcard() {
  run_root rm -f "${SSHD_DROPIN}" || true
  run_root rm -f "${SOCKET_DROPIN}" || true
  run_root systemctl daemon-reload || true
  if systemctl is-active --quiet ssh.socket 2>/dev/null; then
    run_root systemctl restart ssh.socket || true
  else
    run_root systemctl reload ssh || run_root service ssh reload || true
  fi
}

pin_sshd() {
  local mgmt="$1" data="$2" keep_data="${3:-0}"
  echo "==> pin SSH listen (mgmt=${mgmt} keep_data=${keep_data})"
  if ! ip -4 -o addr show 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | grep -Fxq "${mgmt}"; then
    echo "ERROR: ${mgmt} is not on this guest — refuse sshd pin" >&2
    return 1
  fi
  echo "-- ListenAddress before --"
  sshd_listen_lines || echo "(none)"
  echo "-- systemd --"
  systemctl is-active ssh.service 2>/dev/null || true
  systemctl is-active ssh.socket 2>/dev/null || true

  local tmp sock
  tmp="$(mktemp)"
  sock="$(mktemp)"
  if [[ "${keep_data}" == "1" ]]; then
    cat >"${tmp}" <<EOF
# Dual-home SSH: management + data + loopback (transitional).
ListenAddress ${mgmt}
ListenAddress ${data}
ListenAddress 127.0.0.1
EOF
    cat >"${sock}" <<EOF
# Dual-home: ssh.socket owns :22 so sshd ListenAddress is ignored unless we pin ListenStream.
[Socket]
ListenStream=
ListenStream=${mgmt}:22
ListenStream=${data}:22
ListenStream=127.0.0.1:22
EOF
  else
    cat >"${tmp}" <<EOF
# Dual-home SSH: management IP + loopback only. Installed by apply-dual-home-binds.sh
ListenAddress ${mgmt}
ListenAddress 127.0.0.1
EOF
    cat >"${sock}" <<EOF
# Dual-home: management + loopback only.
[Socket]
ListenStream=
ListenStream=${mgmt}:22
ListenStream=127.0.0.1:22
EOF
  fi
  run_root install -m 644 "${tmp}" "${SSHD_DROPIN}" || { rm -f "${tmp}" "${sock}"; return 1; }
  rm -f "${tmp}"
  echo "OK: wrote ${SSHD_DROPIN}"
  if ! run_root sshd -t; then
    echo "ERROR: sshd -t failed — restoring wildcard listen" >&2
    restore_sshd_wildcard
    rm -f "${sock}"
    return 1
  fi

  if systemctl list-unit-files ssh.socket 2>/dev/null | grep -q ssh.socket; then
    echo "==> ssh.socket present — pin ListenStream (ListenAddress ignored under socket activation)"
    run_root mkdir -p "${SOCKET_DROPIN_DIR}" || { rm -f "${sock}"; restore_sshd_wildcard; return 1; }
    run_root install -m 644 "${sock}" "${SOCKET_DROPIN}" || { rm -f "${sock}"; restore_sshd_wildcard; return 1; }
    rm -f "${sock}"
    echo "OK: wrote ${SOCKET_DROPIN}"
    run_root systemctl daemon-reload || { restore_sshd_wildcard; return 1; }
    # Restart socket only — do not restart ssh.service (would kill this session).
    if ! run_root systemctl restart ssh.socket; then
      echo "ERROR: systemctl restart ssh.socket failed — restoring wildcard" >&2
      restore_sshd_wildcard
      return 1
    fi
  else
    rm -f "${sock}"
    run_root systemctl reload ssh || run_root service ssh reload || run_root systemctl reload sshd
  fi
  sleep 1
  echo "-- ListenAddress after --"
  sshd_listen_lines || true
  echo "-- ${SOCKET_DROPIN} --"
  cat "${SOCKET_DROPIN}" 2>/dev/null || echo "(no socket drop-in)"
  echo "-- ss :22 --"
  ss -ltn | awk '$4 ~ /:22$/ {print}' || true
  if ! tcp_bound "${mgmt}" 22; then
    echo "ERROR: ${mgmt}:22 not bound — restoring 0.0.0.0" >&2
    restore_sshd_wildcard
    return 1
  fi
  if ! tcp_bound "127.0.0.1" 22; then
    echo "WARN: 127.0.0.1:22 not bound after pin" >&2
  fi
  if [[ "${keep_data}" != "1" ]] && tcp_bound "${data}" 22; then
    echo "WARN: ${data}:22 still listening after pin" >&2
    return 1
  fi
  if tcp_bound "0.0.0.0" 22; then
    echo "ERROR: 0.0.0.0:22 still listening after pin — restoring wildcard" >&2
    restore_sshd_wildcard
    return 1
  fi
  echo "OK: SSH listening on ${mgmt}:22 and 127.0.0.1:22"
}

if [[ "${DROP_DATA_SSH}" -eq 1 ]]; then
  pin_sshd "${SWG_MGMT_IP}" "${SWG_DATA_IP}" 0
  exit 0
fi
if [[ "${PIN_SSHD_ONLY}" -eq 1 ]]; then
  pin_sshd "${SWG_MGMT_IP}" "${SWG_DATA_IP}" 1
  exit 0
fi

echo "==> upsert appliance .env bind keys (no other secrets touched)"
if [[ -f "${ROOT}/.env" ]]; then
  upsert_env "${ROOT}/.env" ADMIN_UI_BIND "${SWG_MGMT_IP}"
  upsert_env "${ROOT}/.env" SWG_MGMT_IP "${SWG_MGMT_IP}"
  upsert_env "${ROOT}/.env" SWG_DATA_IP "${SWG_DATA_IP}"
  if grep -qE '^OBSERVABILITY_BIND=0\.0\.0\.0' "${ROOT}/.env" 2>/dev/null; then
    upsert_env "${ROOT}/.env" OBSERVABILITY_BIND "127.0.0.1"
  fi
else
  echo "WARN: ${ROOT}/.env missing — compose interpolation uses exports only"
fi
mkdir -p "${ROOT}/config/dynamic"
if [[ -f "${ROOT}/config/dynamic/appliance-lan-ip.env" ]]; then
  upsert_env "${ROOT}/config/dynamic/appliance-lan-ip.env" ADMIN_UI_BIND "${SWG_MGMT_IP}"
  upsert_env "${ROOT}/config/dynamic/appliance-lan-ip.env" SWG_MGMT_IP "${SWG_MGMT_IP}"
  upsert_env "${ROOT}/config/dynamic/appliance-lan-ip.env" SWG_DATA_IP "${SWG_DATA_IP}"
fi

echo "==> docker ps (before recreate)"
docker ps --filter name=swg-project-haproxy --filter name=swg-project-admin-ui --filter name=swg-project-grafana_ha --format '{{.Names}}\t{{.Ports}}\t{{.Status}}'

echo "==> compose config ports (must be DATA :80/:443, MGMT :8080; grafana_ha no HostPort :3001)"
cfg_json="$(mktemp)"
if ! "${HA_COMPOSE[@]}" config --format json >"${cfg_json}" 2>/tmp/compose-config.err; then
  echo "WARN: compose config --format json failed; showing yaml ports" >&2
  cat /tmp/compose-config.err >&2 || true
  "${HA_COMPOSE[@]}" config | awk '
    $1=="haproxy:"||$1=="admin-ui:"||$1=="grafana_ha:" {s=$1}
    s!="" && /published:|host_ip:|target:/ {print s, $0}
  '
  rm -f "${cfg_json}"
  echo "ERROR: refuse recreate without json port map" >&2
  exit 1
fi
python3 - "${cfg_json}" <<'PY'
import json, sys
from pathlib import Path
doc = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
svcs = doc.get("services") or {}
for name in ("haproxy", "admin-ui", "grafana_ha"):
    ports = (svcs.get(name) or {}).get("ports") or []
    print(f"{name}: {json.dumps(ports)}")
    for p in ports:
        hip = p.get("host_ip") or ""
        pub = str(p.get("published") or "")
        if name == "haproxy" and pub in ("80", "443"):
            if hip in ("", "0.0.0.0", "*", "::"):
                raise SystemExit(f"ERROR: haproxy still publishes {pub} on {hip or '0.0.0.0'}")
        if name == "admin-ui" and pub == "8080":
            if hip in ("", "0.0.0.0", "*", "::"):
                raise SystemExit(f"ERROR: {name} still publishes {pub} on {hip or '0.0.0.0'}")
        if name == "grafana_ha" and pub == "3001":
            raise SystemExit("ERROR: leftover grafana_ha HostPort :3001 (operator path is /grafana/)")
        print(f"  host_ip={hip or '-'} published={pub} target={p.get('target')}")
print("OK: compose config has no 0.0.0.0 for haproxy/admin-ui; grafana_ha has no :3001")
PY
rm -f "${cfg_json}"

adopt_compose_name() {
  local name="$1"
  local svc="$2"
  if ! docker inspect "$name" >/dev/null 2>&1; then
    return 0
  fi
  local proj label_svc
  proj="$(docker inspect "$name" --format '{{index .Config.Labels "com.docker.compose.project"}}' 2>/dev/null || true)"
  label_svc="$(docker inspect "$name" --format '{{index .Config.Labels "com.docker.compose.service"}}' 2>/dev/null || true)"
  if [[ "$proj" != "swg-project" || "$label_svc" != "$svc" ]]; then
    echo "==> ${name} not compose service ${svc} (project=${proj:-none} service=${label_svc:-none}) — rm for adopt"
    docker rm -f "$name" >/dev/null
  fi
}

echo "==> recreate haproxy (DATA :80/:443) — brief dataplane blip"
"${HA_COMPOSE[@]}" up -d --no-deps --force-recreate haproxy
echo "==> recreate grafana_ha (no HostPort; /grafana/ via admin-ui)"
adopt_compose_name swg-project-grafana_ha-1 grafana_ha
"${HA_COMPOSE[@]}" up -d --no-deps --force-recreate grafana_ha
echo "==> recreate admin-ui (MGMT :8080)"
adopt_compose_name swg-project-admin-ui-1 admin-ui
"${HA_COMPOSE[@]}" up -d --no-deps --force-recreate admin-ui

echo "==> wait for published ports"
deadline=$((SECONDS + 90))
while true; do
  hp="$(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' swg-project-haproxy-1 2>/dev/null || echo missing)"
  ad="$(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' swg-project-admin-ui-1 2>/dev/null || echo missing)"
  echo "  haproxy=${hp} admin-ui=${ad}"
  if [[ "${hp}" == "healthy" || "${hp}" == "running" ]]; then
    if curl -sf --max-time 3 "http://${SWG_MGMT_IP}:8080/" >/dev/null 2>&1; then
      break
    fi
  fi
  if (( SECONDS >= deadline )); then
    echo "WARN: health wait timed out" >&2
    break
  fi
  sleep 3
done

echo "==> docker ps (after)"
docker ps --filter name=swg-project-haproxy --filter name=swg-project-admin-ui --filter name=swg-project-grafana_ha --format '{{.Names}}\t{{.Ports}}\t{{.Status}}'
print_port_bindings swg-project-haproxy-1
print_port_bindings swg-project-admin-ui-1
print_port_bindings swg-project-grafana_ha-1

if [[ "${SKIP_SSHD}" -eq 1 ]]; then
  echo "SKIP: sshd pin (--skip-sshd)"
  exit 0
fi

# Keep DATA :22 until hypervisor confirms ssh mgmt. Transitional ListenAddress.
if pin_sshd "${SWG_MGMT_IP}" "${SWG_DATA_IP}" 1; then
  echo "OK: sshd stage1 (mgmt+data+loopback). Hypervisor: ssh swg@${SWG_MGMT_IP} docker ps"
  echo "Then: ./scripts/appliance/apply-dual-home-binds.sh --drop-data-ssh"
else
  echo "RESIDUAL: sshd left on 0.0.0.0 (ListenAddress pin failed)" >&2
fi
