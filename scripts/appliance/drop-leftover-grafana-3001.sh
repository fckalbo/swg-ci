#!/usr/bin/env bash
# Drop leftover Grafana HostPort :3001. Recreate grafana_ha only.
# Operator path stays Admin UI /grafana/ → swg-grafana:3000. No HA/Redis/Mongo/Minio.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"

DEFAULT_MGMT_IP="192.168.122.78"
DEFAULT_DATA_IP="192.168.122.79"

HA_COMPOSE=(docker compose -p swg-project
  -f docker-compose.yml
  -f docker-compose.no-gpu.local.yml
  -f docker-compose.stabilization.yml
  -f compose/archive/docker-compose.email.yml
  -f compose/archive/docker-compose.ha-data.yml
  -f docker-compose.lab-appliance.yml
  --profile appliance --profile ha --profile ha-redundant --profile email)

if [[ -f "${ROOT}/config/dynamic/appliance-lan-ip.env" ]]; then
  set -a
  # shellcheck disable=SC1091
  source "${ROOT}/config/dynamic/appliance-lan-ip.env" || true
  set +a
fi

SWG_MGMT_IP="${SWG_MGMT_IP:-${DEFAULT_MGMT_IP}}"
SWG_DATA_IP="${SWG_DATA_IP:-${DEFAULT_DATA_IP}}"
export SWG_MGMT_IP SWG_DATA_IP
if [[ "${OBSERVABILITY_BIND:-}" == "0.0.0.0" || "${OBSERVABILITY_BIND:-}" == "*" ]]; then
  OBSERVABILITY_BIND="127.0.0.1"
fi
export OBSERVABILITY_BIND="${OBSERVABILITY_BIND:-127.0.0.1}"

container_env() {
  local name="$1" key="$2"
  docker inspect "$name" --format '{{range .Config.Env}}{{println .}}{{end}}' 2>/dev/null \
    | sed -n "s/^${key}=//p" | head -1 || true
}

if [[ -z "${ADMIN_DEV_PASSWORD:-}" ]]; then
  ADMIN_DEV_PASSWORD="$(container_env swg-project-sidecar-a-1 ADMIN_DEV_PASSWORD)"
fi
if [[ -z "${ADMIN_PASSWORD_HASH:-}" ]]; then
  ADMIN_PASSWORD_HASH="$(container_env swg-project-sidecar-a-1 ADMIN_PASSWORD_HASH)"
fi
if [[ -z "${GF_SECURITY_ADMIN_PASSWORD:-}" ]]; then
  GF_SECURITY_ADMIN_PASSWORD="$(container_env swg-project-grafana_ha-1 GF_SECURITY_ADMIN_PASSWORD)"
fi
[[ -n "${ADMIN_DEV_PASSWORD:-}" ]] && export ADMIN_DEV_PASSWORD
[[ -n "${ADMIN_PASSWORD_HASH:-}" ]] && export ADMIN_PASSWORD_HASH
[[ -n "${GF_SECURITY_ADMIN_PASSWORD:-}" ]] && export GF_SECURITY_ADMIN_PASSWORD

echo "==> docker ps (before; refuse if HA core missing)"
docker ps --format '{{.Names}}\t{{.Status}}\t{{.Ports}}' \
  | grep -E 'haproxy|sidecar-a|admin-ui|grafana_ha|redis-master|mongo|minio' || true

need_up=(swg-project-haproxy-1 swg-project-sidecar-a-1 swg-project-admin-ui-1 swg-project-grafana_ha-1)
for c in "${need_up[@]}"; do
  st="$(docker inspect -f '{{.State.Status}}' "$c" 2>/dev/null || echo missing)"
  if [[ "$st" != "running" ]]; then
    echo "ERROR: ${c} is ${st} — refuse Grafana-only recreate while stack is unhealthy" >&2
    exit 1
  fi
done
echo "OK: HA core running; will recreate grafana_ha only"

echo "==> compose config grafana_ha ports (must have no published 3001)"
cfg_json="$(mktemp)"
if ! "${HA_COMPOSE[@]}" config --format json >"${cfg_json}" 2>/tmp/drop-grafana-3001.compose.err; then
  cat /tmp/drop-grafana-3001.compose.err >&2 || true
  rm -f "${cfg_json}"
  echo "ERROR: compose config failed" >&2
  exit 1
fi
python3 - "${cfg_json}" <<'PY'
import json, sys
from pathlib import Path
doc = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
ports = ((doc.get("services") or {}).get("grafana_ha") or {}).get("ports") or []
print("grafana_ha ports:", json.dumps(ports))
for p in ports:
    pub = str(p.get("published") or "")
    if pub == "3001":
        raise SystemExit("ERROR: compose still publishes grafana_ha :3001")
print("OK: grafana_ha has no HostPort :3001")
PY
rm -f "${cfg_json}"

echo "==> recreate grafana_ha only (no --force-recreate of HA / Redis / Mongo / Minio)"
"${HA_COMPOSE[@]}" up -d --no-deps --force-recreate grafana_ha

echo "==> wait grafana_ha healthy"
deadline=$((SECONDS + 90))
while true; do
  st="$(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' \
    swg-project-grafana_ha-1 2>/dev/null || echo missing)"
  echo "  grafana_ha=${st}"
  if [[ "${st}" == "healthy" ]]; then
    break
  fi
  if (( SECONDS >= deadline )); then
    echo "ERROR: grafana_ha health wait timed out (${st})" >&2
    docker ps --filter name=grafana_ha --format '{{.Names}} {{.Status}} {{.Ports}}'
    exit 1
  fi
  sleep 3
done

echo "==> docker ps grafana_ha (after)"
docker ps --filter name=grafana_ha --format '{{.Names}}\t{{.Status}}\t{{.Ports}}'

echo "==> proof: :3001 refused (mgmt / data / loopback)"
fail=0
prove_refused() {
  local url="$1"
  echo "--- curl -sS -o /dev/null -w '%{http_code}' --max-time 3 ${url}"
  set +e
  out="$(curl -sS -o /dev/null -w '%{http_code}' --max-time 3 "${url}" 2>&1)"
  rc=$?
  set -e
  echo "exit=${rc} output=${out}"
  if [[ "${rc}" -eq 0 ]]; then
    echo "FAIL: ${url} connected (wanted refused)" >&2
    fail=1
  elif [[ "${out}" == *"Connection refused"* || "${out}" == *"Failed to connect"* || "${rc}" -eq 7 ]]; then
    echo "OK: ${url} refused"
  else
    echo "FAIL: ${url} unexpected (exit=${rc} output=${out})" >&2
    fail=1
  fi
}

prove_refused "http://${SWG_MGMT_IP}:3001/"
prove_refused "http://${SWG_DATA_IP}:3001/"
prove_refused "http://127.0.0.1:3001/"

echo "==> proof: /grafana/ 200 (follow redirects)"
gf_url="http://${SWG_MGMT_IP}:8080/grafana/"
echo "--- curl -sS -o /dev/null -w '%{http_code} %{url_effective}' -L --max-time 15 ${gf_url}"
set +e
gf_out="$(curl -sS -o /dev/null -w '%{http_code} %{url_effective}' -L --max-time 15 "${gf_url}" 2>&1)"
gf_rc=$?
set -e
echo "exit=${gf_rc} output=${gf_out}"
gf_code="${gf_out%% *}"
if [[ "${gf_rc}" -ne 0 || "${gf_code}" != "200" ]]; then
  echo "FAIL: ${gf_url} did not return 200 (exit=${gf_rc} output=${gf_out})" >&2
  fail=1
else
  echo "OK: ${gf_url} → 200"
fi

if [[ "${fail}" -ne 0 ]]; then
  echo "ERROR: Grafana :3001 leftover proofs failed" >&2
  exit 1
fi
echo "OK: leftover :3001 gone; operator /grafana/ is 200"
