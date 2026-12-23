#!/usr/bin/env bash
# W7: publish Keycloak/Prometheus/Alertmanager to MGMT and sidecar-a :8010 to DATA.
# Recreates only keycloak, prometheus_ha, alertmanager, sidecar-a (--no-deps, no rebuild).
# Does not LAN-publish Envoy admin / Redis / Mongo / Triton / cert-rotator.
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
# Tempo / node-exporter stay loopback. Do not raise OBSERVABILITY_BIND to a LAN IP.
if [[ "${OBSERVABILITY_BIND:-}" == "0.0.0.0" || "${OBSERVABILITY_BIND:-}" == "*" ]]; then
  OBSERVABILITY_BIND="127.0.0.1"
fi
export OBSERVABILITY_BIND="${OBSERVABILITY_BIND:-127.0.0.1}"

container_env() {
  local name="$1" key="$2"
  docker inspect "${name}" --format '{{range .Config.Env}}{{println .}}{{end}}' 2>/dev/null \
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
if [[ -z "${KEYCLOAK_ADMIN_USER:-}" ]]; then
  KEYCLOAK_ADMIN_USER="$(container_env swg-project-keycloak-1 KEYCLOAK_ADMIN)"
  KEYCLOAK_ADMIN_USER="${KEYCLOAK_ADMIN_USER:-$(container_env swg-project-keycloak-1 KC_BOOTSTRAP_ADMIN_USERNAME)}"
fi
if [[ -z "${KEYCLOAK_ADMIN_PASSWORD:-}" ]]; then
  KEYCLOAK_ADMIN_PASSWORD="$(container_env swg-project-keycloak-1 KEYCLOAK_ADMIN_PASSWORD)"
  KEYCLOAK_ADMIN_PASSWORD="${KEYCLOAK_ADMIN_PASSWORD:-$(container_env swg-project-keycloak-1 KC_BOOTSTRAP_ADMIN_PASSWORD)}"
fi
[[ -n "${ADMIN_DEV_PASSWORD:-}" ]] && export ADMIN_DEV_PASSWORD
[[ -n "${ADMIN_PASSWORD_HASH:-}" ]] && export ADMIN_PASSWORD_HASH
[[ -n "${GF_SECURITY_ADMIN_PASSWORD:-}" ]] && export GF_SECURITY_ADMIN_PASSWORD
[[ -n "${KEYCLOAK_ADMIN_USER:-}" ]] && export KEYCLOAK_ADMIN_USER
[[ -n "${KEYCLOAK_ADMIN_PASSWORD:-}" ]] && export KEYCLOAK_ADMIN_PASSWORD
if [[ -z "${ADMIN_DEV_PASSWORD:-}" ]]; then
  echo "ERROR: ADMIN_DEV_PASSWORD empty (sidecar inspect failed)" >&2
  exit 1
fi
if [[ -z "${KEYCLOAK_ADMIN_PASSWORD:-}" ]]; then
  echo "ERROR: KEYCLOAK_ADMIN_PASSWORD empty (keycloak inspect failed)" >&2
  exit 1
fi

echo "SWG_MGMT_IP=${SWG_MGMT_IP} SWG_DATA_IP=${SWG_DATA_IP} OBSERVABILITY_BIND=${OBSERVABILITY_BIND}"
echo "preflight: ADMIN_DEV_PASSWORD=set KEYCLOAK_ADMIN_PASSWORD=set"

print_port_bindings() {
  local name="$1"
  echo "==> ${name} PortBindings"
  docker inspect "${name}" --format '{{json .HostConfig.PortBindings}}' 2>/dev/null || echo "(missing ${name})"
}

echo "==> docker ps (before)"
docker ps --filter name=swg-project-keycloak --filter name=swg-project-prometheus_ha --filter name=swg-project-alertmanager --filter name=swg-project-sidecar-a --format '{{.Names}}\t{{.Ports}}\t{{.Status}}'

echo "==> compose config ports (must be MGMT :8090/:9093, DATA :8010, Prometheus :9090 loopback only; never 0.0.0.0)"
cfg_json="$(mktemp)"
if ! "${HA_COMPOSE[@]}" config --format json >"${cfg_json}" 2>/tmp/compose-config-w7.err; then
  echo "ERROR: compose config --format json failed" >&2
  cat /tmp/compose-config-w7.err >&2 || true
  rm -f "${cfg_json}"
  exit 1
fi
python3 - "${cfg_json}" "${SWG_MGMT_IP}" "${SWG_DATA_IP}" <<'PY'
import json, sys
from pathlib import Path

doc = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
mgmt, data = sys.argv[2], sys.argv[3]
svcs = doc.get("services") or {}
want = {
    "keycloak": {"8090": {mgmt, "127.0.0.1"}},
    # W9-2 (ruling R1): Prometheus is closed on management, open on loopback.
    "prometheus_ha": {"9090": {"127.0.0.1"}},
    "alertmanager": {"9093": {mgmt, "127.0.0.1"}},
    "sidecar-a": {"8010": {data, "127.0.0.1"}},
}
forbidden = {"", "0.0.0.0", "*", "::", "[::]"}
for name, ports_want in want.items():
    ports = (svcs.get(name) or {}).get("ports") or []
    print(f"{name}: {json.dumps(ports)}")
    got = {}
    for p in ports:
        hip = str(p.get("host_ip") or "")
        pub = str(p.get("published") or "")
        if hip in forbidden:
            raise SystemExit(f"ERROR: {name} still publishes {pub} on {hip or '0.0.0.0'}")
        if name in ("keycloak", "prometheus_ha", "alertmanager") and hip == data:
            raise SystemExit(f"ERROR: {name} published on DATA {data}")
        if name == "prometheus_ha" and hip != "127.0.0.1":
            raise SystemExit(f"ERROR: prometheus_ha published on {hip} (loopback only, W9-2)")
        if name == "sidecar-a" and hip == mgmt:
            raise SystemExit(f"ERROR: sidecar-a published on MGMT {mgmt}")
        got.setdefault(pub, set()).add(hip)
        print(f"  host_ip={hip or '-'} published={pub} target={p.get('target')}")
    for pub, hips in ports_want.items():
        have = got.get(pub) or set()
        if not (have & hips):
            raise SystemExit(f"ERROR: {name} :{pub} missing expected host_ip in {sorted(hips)} (got {sorted(have)})")
print("OK: compose config dual-home reachability binds")
PY
rm -f "${cfg_json}"

recreate() {
  local svc="$1"
  echo "==> recreate ${svc} (--no-deps --no-build)"
  "${HA_COMPOSE[@]}" up -d --no-deps --no-build --force-recreate "${svc}"
}

recreate keycloak
echo "==> restore ai-swg realm (start-dev has no volume; recreate wipes H2)"
"${HA_COMPOSE[@]}" up --no-deps --no-build keycloak-init
recreate prometheus_ha
recreate alertmanager
recreate sidecar-a

echo "==> wait for published ports"
deadline=$((SECONDS + 180))
ok_keycloak=0
ok_prom=0
ok_am=0
ok_side=0
while true; do
  kc="$(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' swg-project-keycloak-1 2>/dev/null || echo missing)"
  pr="$(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' swg-project-prometheus_ha-1 2>/dev/null || echo missing)"
  am="$(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' swg-project-alertmanager-1 2>/dev/null || echo missing)"
  sa="$(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' swg-project-sidecar-a-1 2>/dev/null || echo missing)"
  echo "  keycloak=${kc} prometheus=${pr} alertmanager=${am} sidecar-a=${sa}"
  curl -sf --max-time 3 "http://${SWG_MGMT_IP}:8090/realms/ai-swg" >/dev/null 2>&1 && ok_keycloak=1 || true
  curl -sf --max-time 3 "http://127.0.0.1:9090/-/healthy" >/dev/null 2>&1 && ok_prom=1 || true
  curl -sf --max-time 3 "http://${SWG_MGMT_IP}:9093/-/healthy" >/dev/null 2>&1 && ok_am=1 || true
  curl -sf --max-time 3 "http://${SWG_DATA_IP}:8010/health" >/dev/null 2>&1 && ok_side=1 || true
  if [[ "${ok_keycloak}" -eq 1 && "${ok_prom}" -eq 1 && "${ok_am}" -eq 1 && "${ok_side}" -eq 1 ]]; then
    echo "OK: MGMT Keycloak/Alertmanager, loopback Prometheus and DATA sidecar :8010 answered"
    break
  fi
  if (( SECONDS >= deadline )); then
    echo "WARN: health wait timed out (kc=${ok_keycloak} prom=${ok_prom} am=${ok_am} sidecar=${ok_side})" >&2
    break
  fi
  sleep 5
done

echo "==> docker ps (after)"
docker ps --filter name=swg-project-keycloak --filter name=swg-project-prometheus_ha --filter name=swg-project-alertmanager --filter name=swg-project-sidecar-a --format '{{.Names}}\t{{.Ports}}\t{{.Status}}'
print_port_bindings swg-project-keycloak-1
print_port_bindings swg-project-prometheus_ha-1
print_port_bindings swg-project-alertmanager-1
print_port_bindings swg-project-sidecar-a-1

echo "==> refuse LAN on loopback-only internals"
python3 - "${SWG_MGMT_IP}" "${SWG_DATA_IP}" <<'PY'
import json, subprocess, sys
mgmt, data = sys.argv[1], sys.argv[2]
must_loopback = {
    "swg-project-envoy-a-1": "9901",
    "swg-project-cert-rotator-1": "9099",
    "swg-project-tempo-1": "3200",
}
out = subprocess.check_output(["docker", "ps", "-q"], text=True)
for cid in out.split():
    name, bindings = subprocess.check_output(
        ["docker", "inspect", "-f", "{{.Name}} {{json .HostConfig.PortBindings}}", cid],
        text=True,
    ).strip().split(" ", 1)
    name = name.lstrip("/")
    ports = json.loads(bindings) or {}
    for spec, binds in ports.items():
        for b in binds or []:
            hip = b.get("HostIp") or ""
            hp = b.get("HostPort") or ""
            if hip in ("0.0.0.0", "*", "::", "") and hp in ("8090", "9090", "9093", "8010", "8080", "3001", "80", "443", "4443"):
                raise SystemExit(f"ERROR: {name} {spec} still on 0.0.0.0:{hp}")
            if name in must_loopback and hp == must_loopback[name] and hip not in ("127.0.0.1", "::1"):
                raise SystemExit(f"ERROR: {name} leaked {hp} onto {hip}")
print("OK: Envoy admin / Tempo / cert-rotator still loopback; no 0.0.0.0 on dual-home roles")
PY

echo "apply-dual-home-reachability: done"
