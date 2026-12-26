#!/usr/bin/env bash
# Acceptance: operator CA/leaf fields via sidecar → cert-rotator.
set -euo pipefail
# F-133: Authorization via 0600 header file (never on curl argv).
# shellcheck disable=SC1091
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../lib/amastan-bearer-hdr.sh"

ROOT=/home/swg/swg-project
cd "${ROOT}"

ADMIN_TOKEN="$(python3 scripts/identity/generate_jwt.py --sub cert-ops --tenant_id global --roles admin 2>/dev/null | tail -n1)"
AUDITOR_TOKEN="$(python3 scripts/identity/generate_jwt.py --sub cert-ops-aud --tenant_id global --roles auditor 2>/dev/null | tail -n1)"
# W10 A9 (B-124): CA rotation (start/confirm/abort) is superadmin only.
SUPER_TOKEN="$(python3 scripts/identity/generate_jwt.py --sub cert-ops-super --tenant_id global --roles superadmin 2>/dev/null | tail -n1)"
AUTH_HDR="$(amastan_bearer_hdr "${ADMIN_TOKEN}")"
SUPER_HDR="$(amastan_bearer_hdr "${SUPER_TOKEN}")"
BASE=http://127.0.0.1:8010

echo "==> non-destructive smoke + unit tests (fail closed)"
chmod +x scripts/appliance/verify-cert-operator-smoke.sh
./scripts/appliance/verify-cert-operator-smoke.sh

echo "==> auditor cannot stage CA (expect 403)"
code=$(curl -s -o /tmp/cert-deny.json -w '%{http_code}' -X POST "${BASE}/admin/certificates/ca/rotate/start" \
  -H @"$(amastan_bearer_hdr "${AUDITOR_TOKEN}")" -H 'Content-Type: application/json' \
  -d '{"common_name":"Should Deny CA"}')
echo "auditor stage HTTP ${code}"
[[ "${code}" == "403" ]] || { cat /tmp/cert-deny.json; exit 1; }

echo "==> admin cannot stage CA (expect 403; invalid body, so a broken gate stages nothing)"
code=$(curl -s -o /tmp/cert-deny-admin.json -w '%{http_code}' -X POST "${BASE}/admin/certificates/ca/rotate/start" \
  -H @"$AUTH_HDR" -H 'Content-Type: application/json' \
  -d '{"common_name":""}')
echo "admin stage HTTP ${code}"
[[ "${code}" == "403" ]] || { cat /tmp/cert-deny-admin.json; exit 1; }

echo "==> empty CN rejected"
code=$(curl -s -o /tmp/cert-bad.json -w '%{http_code}' -X POST "${BASE}/admin/certificates/ca/rotate/start" \
  -H @"$SUPER_HDR" -H 'Content-Type: application/json' \
  -d '{"common_name":""}')
echo "empty CN HTTP ${code} (expect 422)"
[[ "${code}" == "422" || "${code}" == "400" ]] || { cat /tmp/cert-bad.json; exit 1; }

echo "==> bad country rejected"
code=$(curl -s -o /tmp/cert-bad2.json -w '%{http_code}' -X POST "${BASE}/admin/certificates/ca/rotate/start" \
  -H @"$SUPER_HDR" -H 'Content-Type: application/json' \
  -d '{"common_name":"Lab CA","country":"USA"}')
echo "bad country HTTP ${code} (expect 422)"
[[ "${code}" == "422" || "${code}" == "400" ]] || { cat /tmp/cert-bad2.json; exit 1; }

echo "==> stage CA with custom CN"
STAGE_CN="Operator Field CA $(date +%H%M%S)"
curl -sf -X POST "${BASE}/admin/certificates/ca/rotate/start" \
  -H @"$SUPER_HDR" -H 'Content-Type: application/json' \
  -d "{\"common_name\":\"${STAGE_CN}\",\"organization\":\"Acme Lab\",\"country\":\"US\",\"validity_years\":5,\"key_size\":2048}" \
  | tee /tmp/cert-stage.json
python3 - <<'PY'
import json
d=json.load(open("/tmp/cert-stage.json"))
assert d.get("status")=="pending_confirm", d
assert d.get("fingerprint_sha256") and ":" in d["fingerprint_sha256"], d
assert "Operator Field CA" in (d.get("subject_cn") or d.get("subject") or ""), d
print("staged fp", d["fingerprint_sha256"][:24], "...")
PY

echo "==> status shows pending"
curl -sf "${BASE}/admin/certificates/status" -H @"$AUTH_HDR" | python3 -c '
import json,sys
s=json.load(sys.stdin)
r=s.get("ca_rotation") or {}
assert r.get("status")=="pending_confirm", r
print("pending ok", r.get("subject_cn") or r.get("subject"))
'

echo "==> download staged CA PEM"
curl -sf "${BASE}/admin/certificates/ca/staged.pem" -H @"$AUTH_HDR" -o /tmp/staged-ca.crt
grep -q "BEGIN CERTIFICATE" /tmp/staged-ca.crt

ACTIVE_BEFORE=$(curl -sf "${BASE}/admin/certificates/status" -H @"$AUTH_HDR" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("ca",{}).get("fingerprint_sha256",""))')

echo "==> abort staged CA (never confirm on live; fingerprint must stay)"
curl -sf -X POST "${BASE}/admin/certificates/ca/rotate/abort" \
  -H @"$SUPER_HDR" -H 'Content-Type: application/json' \
  -d '{}' | tee /tmp/cert-abort.json
python3 - <<'PY'
import json
d=json.load(open("/tmp/cert-abort.json"))
assert d.get("status")=="idle" or d.get("aborted") is True, d
print("aborted", d.get("status"), "backup_present", d.get("backup_present"))
PY

sleep 1
ACTIVE_AFTER=$(curl -sf "${BASE}/admin/certificates/status" -H @"$AUTH_HDR" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("ca",{}).get("fingerprint_sha256",""))')
echo "CA before=${ACTIVE_BEFORE}"
echo "CA after =${ACTIVE_AFTER}"
[[ -n "${ACTIVE_AFTER}" && "${ACTIVE_BEFORE}" == "${ACTIVE_AFTER}" ]] || { echo "FAIL: live CA fingerprint changed after abort"; exit 1; }

echo "==> leaf rotate with custom DNS SAN"
curl -sf -X POST "${BASE}/admin/certificates/leaf/rotate" \
  -H @"$AUTH_HDR" -H 'Content-Type: application/json' \
  -d '{"common_name":"swg.local","dns_sans":["swg.local","gateway.operator.lab","localhost"],"ip_sans":["127.0.0.1"],"validity_days":30}' \
  | tee /tmp/cert-leaf.json
sleep 2

# Locate server.crt (host mount or container)
CRT=""
for p in certs/server.crt /certs/server.crt; do
  [[ -f "$p" ]] && CRT="$p" && break
done
if [[ -z "${CRT}" ]]; then
  docker exec swg-project-cert-rotator-1 cat /certs/server.crt > /tmp/server.crt
  CRT=/tmp/server.crt
fi
openssl x509 -in "${CRT}" -noout -text | tee /tmp/leaf-text.txt | grep -E 'DNS:gateway.operator.lab|DNS:swg.local' >/dev/null
echo "SAN check OK"
grep -q 'DNS:gateway.operator.lab' /tmp/leaf-text.txt

echo "==> empty leaf rotate body still works"
curl -sf -X POST "${BASE}/admin/certificates/leaf/rotate" \
  -H @"$AUTH_HDR" -H 'Content-Type: application/json' \
  -d '{}' | tee /tmp/cert-leaf-empty.json

echo "ALL_ACCEPTANCE_OK"
