#!/usr/bin/env bash
# CLI confirm of staged Amastan Appliance CA, remint :8443, copy appliance pair to lab-secrets, codesign, package.
# Does not flip HTTP :8010. Does not re-enroll. Public Authenticode C4/P1 stays open.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"
SECRETS="${SWG_LAB_SECRETS:-${HOME}/lab-secrets}"
export SWG_FORCE_SIDECAR_8443_CERT="${SWG_FORCE_SIDECAR_8443_CERT:-1}"
export SWG_FORCE_CODESIGN_LEAF="${SWG_FORCE_CODESIGN_LEAF:-1}"
export FAIL_OPEN="${FAIL_OPEN:-false}"

echo "==> status before confirm"
curl -sf --max-time 8 http://127.0.0.1:9099/v1/certs/status -o /tmp/wave-b-status-preconfirm.json
python3 - <<'PY'
import json
s=json.load(open("/tmp/wave-b-status-preconfirm.json", encoding="utf-8"))
ca=s.get("ca") or {}
rot=s.get("ca_rotation") or {}
print("live_cn", ca.get("subject_cn"))
print("live_fp", ca.get("fingerprint_sha256"))
print("staged_cn", rot.get("subject_cn"))
print("staged_fp", rot.get("fingerprint_sha256"))
print("rotation", rot.get("status"))
assert rot.get("status")=="pending_confirm", rot
assert rot.get("subject_cn")=="Amastan Appliance CA", rot
open("/tmp/wave-b-live-fp-preconfirm","w").write(ca.get("fingerprint_sha256") or "")
open("/tmp/wave-b-staged-fp","w").write(rot.get("fingerprint_sha256") or "")
PY

echo "==> CLI confirm (not GUI)"
"${ROOT}/scripts/ops/swg-admin.py" configure certs ca-confirm --confirm | tee /tmp/wave-b-confirm.json
python3 - <<'PY'
import json
d=json.load(open("/tmp/wave-b-confirm.json", encoding="utf-8"))
want=open("/tmp/wave-b-staged-fp", encoding="utf-8").read().strip()
print("confirm", {k:d.get(k) for k in ("status","ca_activated","leaf_rotated","fingerprint_sha256","message")})
assert d.get("status") in ("activated","ok") or d.get("ca_activated") is True, d
assert d.get("fingerprint_sha256")==want, (d.get("fingerprint_sha256"), want)
PY

echo "==> copy new live appliance CA pair to lab-secrets (600)"
mkdir -p "${SECRETS}"
chmod 700 "${SECRETS}" || true
IMAGE="$(docker inspect -f '{{.Config.Image}}' swg-project-cert-rotator-1)"
docker run --rm -u 0 \
  -v "${ROOT}/certs:/certs:ro" \
  -v "${SECRETS}:/secrets" \
  --entrypoint bash "$IMAGE" -lc '
    set -euo pipefail
    cp /certs/ca.crt /secrets/pilot-ca.crt
    cp /certs/ca.key /secrets/pilot-ca.key
    chmod 644 /secrets/pilot-ca.crt
    chmod 600 /secrets/pilot-ca.key
  '
openssl x509 -in "${SECRETS}/pilot-ca.crt" -noout -subject -nameopt RFC2253
openssl x509 -in "${SECRETS}/pilot-ca.crt" -noout -fingerprint -sha256
CN="$(openssl x509 -in "${SECRETS}/pilot-ca.crt" -noout -subject -nameopt RFC2253 | sed -n 's/.*CN=\([^,]*\).*/\1/p')"
[[ "${CN}" == "Amastan Appliance CA" ]] || { echo "FAIL: lab-secrets appliance CN=${CN}" >&2; exit 1; }

echo "==> remint sidecar :8443 from new live CA"
chmod +x "${ROOT}/scripts/appliance/ensure-sidecar-8443-cert.sh"
"${ROOT}/scripts/appliance/ensure-sidecar-8443-cert.sh"
chmod +x "${ROOT}/scripts/appliance/recreate-haproxy-sidecar-tls.sh"
"${ROOT}/scripts/appliance/recreate-haproxy-sidecar-tls.sh"
curl -sf --max-time 8 http://127.0.0.1:8010/health >/dev/null
curl -sf --max-time 8 --cacert "${ROOT}/certs/ca.crt" "https://192.168.122.79:8443/health"
echo
echo "OK: HTTP :8010 + HTTPS :8443 with new CA"

echo "==> issue codesign leaf + sign three PEs + package"
chmod +x "${ROOT}/scripts/appliance/issue-lab-codesign-leaf.sh"
"${ROOT}/scripts/appliance/issue-lab-codesign-leaf.sh"
chmod +x "${ROOT}/scripts/appliance/sign-windows-pes.sh"
"${ROOT}/scripts/appliance/sign-windows-pes.sh"
chmod +x "${ROOT}/scripts/pilot/package-swg-agent-windows.sh"
"${ROOT}/scripts/pilot/package-swg-agent-windows.sh"
echo "OK: wave-b confirm + remint + codesign + package"
