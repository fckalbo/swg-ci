#!/usr/bin/env bash
# Stage a new Amastan Appliance CA (4096). Does not Confirm. Writes staged PEM for WIN11 addstore.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"
OUT="${STAGED_PILOT_PEM:-/tmp/staged-pilot-ca.crt}"

echo "==> live CA before stage"
curl -sf --max-time 8 http://127.0.0.1:9099/v1/certs/status -o /tmp/wave-b-status-before.json
python3 - <<'PY'
import json
s=json.load(open("/tmp/wave-b-status-before.json", encoding="utf-8"))
ca=s.get("ca") or {}
rot=s.get("ca_rotation") or {}
print("live_cn", ca.get("subject_cn"))
print("live_fp", ca.get("fingerprint_sha256"))
print("rotation", rot.get("status"))
open("/tmp/wave-b-live-fp-before","w").write(ca.get("fingerprint_sha256") or "")
if rot.get("status")=="pending_confirm":
    raise SystemExit("FAIL: CA already pending_confirm; abort first")
PY

echo "==> stage Amastan Appliance CA 4096 (not confirm)"
"${ROOT}/scripts/ops/swg-admin.py" configure certs ca-start \
  --common-name "Amastan Appliance CA" \
  --organization "Amastan" \
  --country US \
  --key-size 4096 \
  --validity-years 10 \
  | tee /tmp/wave-b-stage.json

python3 - <<'PY'
import json
d=json.load(open("/tmp/wave-b-stage.json", encoding="utf-8"))
assert d.get("status")=="pending_confirm", d
assert d.get("subject_cn")=="Amastan Appliance CA", d
assert int((d.get("params") or {}).get("key_size") or 0)==4096, d
print("staged_fp", d.get("fingerprint_sha256"))
print("staged_cn", d.get("subject_cn"))
PY

docker exec swg-project-cert-rotator-1 cat /certs/.ca-rotate/ca.crt.new > "${OUT}"
chmod 644 "${OUT}" || true
openssl x509 -in "${OUT}" -noout -subject -nameopt RFC2253
openssl x509 -in "${OUT}" -noout -fingerprint -sha256
echo "OK: staged PEM ${OUT} (push to WIN11 Root before confirm)"
