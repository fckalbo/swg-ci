#!/usr/bin/env bash
# N2: probe Windows enroll/control-plane/PAC/package/trust without a fake device.
# Run on appliance (ForceCommand-safe). No HA deploy, no FAIL_OPEN change, no /classify loop.
set -euo pipefail

# F-133: Authorization via 0600 header file (never on curl argv).
# shellcheck disable=SC1091
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../lib/amastan-bearer-hdr.sh"
# shellcheck disable=SC1091
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../lib/amastan-secret-env.sh"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"

DATA="${SWG_DATA_IP:-192.168.122.79}"
MGMT="${SWG_MGMT_IP:-192.168.122.78}"
SIDECAR="${SIDECAR_URL:-http://127.0.0.1:8010}"
REDIS="${SWG_REDIS_CONTAINER:-swg-project-redis-master-1}"
PKG="${ROOT}/dist/SWG-Agent-Windows"
PIN="${PIN_DESIRED_STATE_GATEWAY:-1}"

section() { printf '\n======== %s ========\n' "$1"; }

mint_jwt() {
  python3 scripts/identity/generate_jwt.py \
    --sub n2-windows-enroll --tenant_id global --roles admin,superadmin \
    --audience swg-admin-api --private_key_path config/jwt/private.pem 2>/dev/null | tail -1
}

http_json() {
  local method="$1" path="$2" token="${3:-}"
  local hdr=()
  [[ -n "${token}" ]] && hdr=(-H @"$(amastan_bearer_hdr "${token}")")
  curl -sS -o /tmp/n2-body.txt -w '%{http_code}' --connect-timeout 5 --max-time 12 \
    -X "${method}" "${hdr[@]}" "${SIDECAR}${path}" || echo "000"
}

section "control plane + PAC"
printf 'FACT health .79:8010 '
curl -sS -o /tmp/n2-h79.txt -w 'http=%{http_code}\n' --connect-timeout 5 --max-time 8 \
  "http://${DATA}:8010/health" || true
cat /tmp/n2-h79.txt; echo
printf 'FACT pilot/status no-token .79:8010 '
curl -sS -o /tmp/n2-ps.txt -w 'http=%{http_code}\n' --connect-timeout 5 --max-time 8 \
  "http://${DATA}:8010/pilot/status" || true
cat /tmp/n2-ps.txt; echo
printf 'FACT health .78:8010 '
curl -sS -o /dev/null -w 'http=%{http_code} err=%{errormsg}\n' --connect-timeout 3 --max-time 5 \
  "http://${MGMT}:8010/health" || true
printf 'FACT health .79:8011 '
curl -sS -o /dev/null -w 'http=%{http_code} err=%{errormsg}\n' --connect-timeout 3 --max-time 5 \
  "http://${DATA}:8011/health" || true
printf 'FACT PAC .79:80 example.com '
curl -sS -o /dev/null -w 'http=%{http_code}\n' --connect-timeout 8 --max-time 12 \
  -x "http://${DATA}:80" http://example.com/ || true
printf 'FACT PAC .78:80 example.com '
curl -sS -o /dev/null -w 'http=%{http_code} err=%{errormsg}\n' --connect-timeout 3 --max-time 5 \
  -x "http://${MGMT}:80" http://example.com/ || true

section "FAIL_OPEN (read-only)"
FO="$(docker exec swg-project-sidecar-a-1 printenv FAIL_OPEN 2>/dev/null || echo '<unset>')"
echo "FACT sidecar-a FAIL_OPEN=${FO} (not modified)"

section "WinVM presence"
for ip in 192.168.122.21 192.168.122.20; do
  if timeout 2 bash -c "echo >/dev/tcp/${ip}/5985" 2>/dev/null; then
    echo "FACT WinRM ${ip}:5985 open"
  else
    echo "FACT WinRM ${ip}:5985 closed"
  fi
done
echo "FACT libvirt: probe from hypervisor (this script does not run virsh)"

section "admin JWT + package + endpoints + trust"
TOKEN="$(mint_jwt)"
if [[ -z "${TOKEN}" || "${TOKEN}" != eyJ* ]]; then
  echo "FAIL: could not mint admin JWT"
  exit 1
fi

code="$(http_json GET /admin/endpoints/windows-agent "${TOKEN}")"
echo "FACT windows-agent http=${code}"
python3 - <<'PY'
import json
p=json.load(open("/tmp/n2-body.txt"))
print("FACT windows-agent available=%s bytes=%s missing_msg=%s" % (
    p.get("available"), p.get("bytes"), (p.get("message") or "")[:200]))
names=[f.get("name") for f in (p.get("files") or [])]
print("FACT windows-agent files=%s" % ",".join(names[:40]))
PY

code="$(http_json GET /admin/endpoints/agent-packages "${TOKEN}")"
echo "FACT agent-packages http=${code}"
python3 - <<'PY'
import json
p=json.load(open("/tmp/n2-body.txt"))
wins=(p.get("windows") or p.get("packages") or p)
if isinstance(p, dict):
    print("FACT agent-packages keys=%s" % ",".join(sorted(p.keys())[:20]))
    w=p.get("windows") or {}
    if isinstance(w, dict):
        print("FACT agent-packages.windows available=%s" % w.get("available"))
PY

code="$(http_json GET /admin/endpoints "${TOKEN}")"
echo "FACT endpoints http=${code}"
python3 - <<'PY'
import json
p=json.load(open("/tmp/n2-body.txt"))
items=p.get("items") or []
print("FACT endpoints count=%s" % len(items))
for i in items[:10]:
    print("FACT endpoint id=%s host=%s ca_ok=%s ca_trust=%s last_hb=%s" % (
        i.get("device_id") or i.get("id"),
        i.get("hostname"),
        i.get("ca_ok"),
        i.get("ca_trust"),
        i.get("last_heartbeat"),
    ))
PY

code="$(http_json GET /admin/certificates/status "${TOKEN}")"
echo "FACT certificates/status http=${code}"
python3 - <<'PY'
import json
p=json.load(open("/tmp/n2-body.txt"))
ca=(p.get("ca") or {})
print("FACT ca present=%s fp=%s" % (ca.get("present"), (ca.get("fingerprint_sha256") or "")[:80]))
PY

dl_code="$(curl -sS -o /dev/null -D /tmp/n2-zip.hdr -w '%{http_code}' --connect-timeout 5 --max-time 20 \
  -H @"$(amastan_bearer_hdr "${TOKEN}")" --range 0-64 \
  "${SIDECAR}/admin/endpoints/windows-agent/download" || echo 000)"
echo "FACT windows-agent/download range0-64 http=${dl_code}"
grep -iE '^(HTTP/|content-type:|content-disposition:)' /tmp/n2-zip.hdr 2>/dev/null | tr -d '\r' | sed 's/^/FACT download /' || true

code="$(http_json GET /admin/network/client-gateway "${TOKEN}")"
echo "FACT client-gateway http=${code}"
python3 - <<'PY'
import json
p=json.load(open("/tmp/n2-body.txt"))
print("FACT PAC gateway_host=%s http_port=%s https_port=%s suggested=%s" % (
    p.get("gateway_host"), p.get("http_port"), p.get("https_port"), p.get("suggested_gateway_host")))
PY

section "host package"
if [[ -d "${PKG}" ]]; then
  echo "FACT package dir ${PKG}"
  ls -1 "${PKG}" | head -40
  if [[ -f "${PKG}/ca.crt" ]]; then
    echo "FACT packaged ca.crt present"
    openssl x509 -in "${PKG}/ca.crt" -noout -subject -dates 2>/dev/null | sed 's/^/FACT ca.crt /' || true
    PKG_FP="$(openssl x509 -in "${PKG}/ca.crt" -noout -fingerprint -sha256 2>/dev/null | awk -F= '{print $2}')"
    LIVE_FP=""
    if [[ -f "${ROOT}/certs/ca.crt" ]]; then
      LIVE_FP="$(openssl x509 -in "${ROOT}/certs/ca.crt" -noout -fingerprint -sha256 2>/dev/null | awk -F= '{print $2}')"
      openssl x509 -in "${ROOT}/certs/ca.crt" -noout -subject 2>/dev/null | sed 's/^/FACT live certs\/ca.crt /' || true
    fi
    echo "FACT packaged_ca_fp=${PKG_FP}"
    echo "FACT live_ca_fp=${LIVE_FP}"
    if [[ -n "${PKG_FP}" && "${PKG_FP}" == "${LIVE_FP}" ]]; then
      echo "FACT ca_package_matches_live=yes"
    else
      echo "FACT ca_package_matches_live=no"
    fi
  else
    echo "FACT packaged ca.crt MISSING"
  fi
  if [[ -f "${PKG}/README.txt" ]] && grep -E '192\.168\.122\.78:(80|8080)' "${PKG}/README.txt" >/dev/null; then
    echo "FACT package README still has stale .78:80/:8080"
  else
    echo "FACT package README no stale .78:80/:8080 (or no README)"
  fi
else
  echo "FACT package dir missing ${PKG}"
fi

section "desired-state Redis keys"
REDIS_PASS="$(docker exec swg-project-sidecar-a-1 printenv REDIS_PASSWORD 2>/dev/null || true)"
export REDIS_PASS
PROFILE="$(amastan_docker_redis_cli "${REDIS}" GET swg:client_gateway_profile 2>/dev/null || true)"
GLOBAL="$(amastan_docker_redis_cli "${REDIS}" GET swg:client_gateway:global 2>/dev/null || true)"
echo "FACT redis profile=${PROFILE:-<empty>}"
echo "FACT redis global=${GLOBAL:-<empty>}"

if [[ "${PIN}" == "1" && -n "${PROFILE}" && "${PROFILE}" != "(nil)" ]]; then
  host="$(python3 -c "import json,sys; print(json.loads(sys.argv[1]).get('gateway_host',''))" "${PROFILE}" 2>/dev/null || true)"
  port="$(python3 -c "import json,sys; print(json.loads(sys.argv[1]).get('http_port',''))" "${PROFILE}" 2>/dev/null || true)"
  if [[ "${host}" == "${DATA}" && "${port}" == "80" ]]; then
    if [[ "${GLOBAL}" != "${PROFILE}" ]]; then
      printf '%s' "${PROFILE}" | amastan_docker_redis_cli -i "${REDIS}" -x SET swg:client_gateway:global >/dev/null
      echo "FACT pinned swg:client_gateway:global from profile (${host}:${port})"
    else
      echo "FACT redis global already matches profile ${host}:${port}"
    fi
  else
    echo "FACT skip pin: profile host/port ${host}:${port} is not ${DATA}:80"
  fi
fi

section "done"
echo "FACT enrolled=no (WinVM missing unless endpoints count>0)"
echo "OK: probe-windows-enroll-e2e finished"
