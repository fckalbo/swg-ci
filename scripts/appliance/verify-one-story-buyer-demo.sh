#!/usr/bin/env bash
# ForceCommand-safe: buyer One Story demo gate (PR11–PR13).
# Path: ready → honesty sensors → one case (person+PC+site+file) → export → SPA.
# Optional live sensor probes when FFs are on. No Windows agent change.
set -euo pipefail
# F-133: Authorization via 0600 header file (never on curl argv).
# shellcheck disable=SC1091
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../lib/amastan-bearer-hdr.sh"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"

# P0.1b: data-plane :80 must answer before buyer/case smokes
"${ROOT}/scripts/appliance/preflight-envoy-listeners.sh"

export SWG_ADMIN_URL="${SWG_ADMIN_URL:-http://127.0.0.1:8010}"
MGMT_IP="${SWG_MGMT_IP:-192.168.122.78}"
DATA_IP="${SWG_DATA_IP:-192.168.122.79}"
if [[ -f config/dynamic/appliance-lan-ip.env ]]; then
  # shellcheck disable=SC1091
  set -a; source config/dynamic/appliance-lan-ip.env; set +a
  MGMT_IP="${SWG_MGMT_IP:-$MGMT_IP}"
  DATA_IP="${SWG_DATA_IP:-$DATA_IP}"
fi

echo "==> 1) /ready"
READY="$(curl -sS -o /dev/null -w '%{http_code}' http://127.0.0.1:8010/ready || true)"
echo "/ready => ${READY}"
[[ "${READY}" == "200" ]] || { echo "FAIL: /ready"; exit 1; }

echo "==> 2) honesty / Readiness Doctor"
python3 ./scripts/ops/swg-admin.py show honesty | tee /tmp/demo-honesty.json
grep -q 'doctor_v1\|"sensors"' /tmp/demo-honesty.json
grep -Eqi 'Fully secure|Protected estate' /tmp/demo-honesty.json && {
  echo "FAIL: honesty claims Fully secure / Protected estate"
  exit 1
}

echo "==> 3) One Story case assembly (DNS + AV + pilot) — SEED rows"
# P0.4: buyer copy — these are correlator seeds when FFs off (not live sensor detection)
if grep -q '"FF_FILE_SCAN_ENABLED": false\|"FF_FILE_SCAN_ENABLED":false' /tmp/demo-honesty.json \
  || grep -q '"FF_DNS_BLOCKING_ENABLED": false\|"FF_DNS_BLOCKING_ENABLED":false' /tmp/demo-honesty.json; then
  echo "NOTE: seed rows present; live sensor detection not enabled (FF_FILE_SCAN / FF_DNS_BLOCKING false)"
fi
TRACE="demo-$(date -u +%Y%m%d%H%M%S)"
# Prefer DOMAIN/user over DOMAIN\user (ForceCommand bash -c eats backslashes)
python3 ./scripts/ops/swg-admin.py configure cases seed --confirm \
  --trace-id "${TRACE}" --kind dns.block --host evil-demo.invalid \
  --person 'CORP/Administrator' --device-id WIN11-01 --hostname WIN11-WORKSTATION \
  --site lab-single --summary 'demo dns' >/tmp/demo-dns.json

python3 ./scripts/ops/swg-admin.py configure cases seed --confirm \
  --trace-id "${TRACE}" --kind scan.infected --host evil-demo.invalid \
  --person 'CORP/Administrator' --device-id WIN11-01 \
  --sha256 e3b0c44298fc1c149afbf4c8996fb924027066cc \
  --signature Eicar-Test-Signature --verdict infected \
  --summary 'demo eicar' >/tmp/demo-av.json

python3 ./scripts/ops/swg-admin.py configure cases seed --confirm \
  --trace-id "${TRACE}" --kind pilot.heartbeat \
  --person 'CORP/Administrator' --device-id WIN11-01 --hostname WIN11-WORKSTATION \
  --site lab-single --summary 'demo pilot' | tee /tmp/demo-pilot.json

CASE_ID="$(python3 -c 'import json; print(json.load(open("/tmp/demo-pilot.json"))["case"]["case_id"])')"
echo "case_id=${CASE_ID} trace_id=${TRACE}"

python3 ./scripts/ops/swg-admin.py show cases detail "${CASE_ID}" | tee /tmp/demo-case.json
grep -q 'CORP\\\\Administrator\|CORP\\Administrator' /tmp/demo-case.json \
  || python3 -c 'import json; c=json.load(open("/tmp/demo-case.json"))["case"]; assert "CORP" in (c.get("person") or "") and "Administrator" in (c.get("person") or ""), c.get("person")'
grep -q 'WIN11-01' /tmp/demo-case.json
grep -q 'evil-demo.invalid\|Eicar\|lab-single\|timeline_by_source' /tmp/demo-case.json
grep -q '"source_type": "seed"\|"source_type":"seed"' /tmp/demo-case.json \
  || python3 -c 'import json; t=json.load(open("/tmp/demo-case.json"))["case"]["timeline"]; assert any(e.get("source_type")=="seed" for e in t), t'

echo "==> 4) case evidence export"
OUT_ZIP="/tmp/demo-case-${CASE_ID}.zip"
rm -f "${OUT_ZIP}"
python3 ./scripts/ops/swg-admin.py configure cases export "${CASE_ID}" --confirm --output "${OUT_ZIP}" | tee /tmp/demo-export.json
grep -q '"saved_to"' /tmp/demo-export.json
python3 - "${OUT_ZIP}" <<'PY'
import json
import re
import sys
import zipfile

# W10 A37/A10: the export is the case ZIP itself (format 2, check value), no longer JSON details.
with zipfile.ZipFile(sys.argv[1]) as zf:
    names = set(zf.namelist())
    assert {"manifest.json", "README.txt", "summary.json"} <= names, names
    manifest = json.loads(zf.read("manifest.json"))
    readme = zf.read("README.txt").decode("utf-8")
    summary_text = zf.read("summary.json").decode("utf-8")
assert manifest.get("format_version") == 2, manifest
assert manifest.get("check_alg") == "sha256", manifest
line = "Check value: the SHA-256 of this file. It is not a signature; signing with the appliance key is on the roadmap."
assert line in readme, readme
assert json.loads(summary_text).get("honesty"), "summary.json has no honesty line"
if re.search(r"Fully secure|Protected estate|SIEM replacement", summary_text, re.I):
    raise SystemExit("FAIL: export honesty banned claim in summary.json")
print("case ZIP: format_version 2, check-value line, no banned claim")
PY

echo "==> 5) Admin SPA surfaces"
for path in "/honesty" "/cases" "/cases/${CASE_ID}"; do
  code="$(curl -sS -o /dev/null -w '%{http_code}' --connect-timeout 3 "http://${MGMT_IP}:8080${path}" || true)"
  echo "GET ${path} => ${code}"
  [[ "${code}" == "200" || "${code}" == "304" ]] || { echo "FAIL: SPA ${path}"; exit 1; }
done

echo "==> 6) optional live sensor probes (best-effort)"
# ClamAV EICAR via sidecar /scan/file when enabled
if grep -q '"FF_FILE_SCAN_ENABLED": true\|"ff_file_scan\|"FF_FILE_SCAN_ENABLED":true' /tmp/demo-honesty.json \
  || python3 ./scripts/ops/swg-admin.py show scan status 2>/dev/null | tee /tmp/demo-scan-status.json | grep -qi 'true\|detect'; then
  if command -v python3 >/dev/null; then
    EICAR='X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*'
    # Mint admin JWT for scan if generate_jwt exists
    if [[ -f scripts/identity/generate_jwt.py && -f config/jwt/private.pem ]]; then
      TOK="$(python3 scripts/identity/generate_jwt.py \
        --sub admin --tenant_id global --roles admin,auditor \
        --audience swg-admin-api \
        --private_key_path config/jwt/private.pem 2>/dev/null | tr -d '\r' || true)"
      if [[ -n "${TOK}" ]]; then
        CODE="$(printf '%s' "${EICAR}" | curl -sS -o /tmp/demo-scan.json -w '%{http_code}' \
          -H @"$(amastan_bearer_hdr "${TOK}")" \
          -H 'Content-Type: application/octet-stream' \
          --data-binary @- \
          http://127.0.0.1:8010/scan/file || true)"
        echo "POST /scan/file => ${CODE}"
        if [[ "${CODE}" == "200" ]]; then
          grep -qi 'infected\|eicar\|signature' /tmp/demo-scan.json && echo "scan: infected OK" || echo "scan: body $(head -c 200 /tmp/demo-scan.json)"
        else
          echo "WARN: /scan/file ${CODE} (FF/auth may block — not a demo hard fail)"
        fi
      fi
    fi
  fi
else
  echo "scan probe skipped (status unavailable or FF off)"
fi

# Endpoint registry: WIN11 live row if enrolled
if python3 ./scripts/ops/swg-admin.py show endpoints --status live --limit 20 2>/dev/null | tee /tmp/demo-endpoints.json | grep -qi 'WIN11\|win11'; then
  echo "endpoints: WIN11 live row present"
else
  echo "WARN: no WIN11 live endpoint in registry (enroll separately if needed)"
fi

echo "==> 7) data-plane reachability (HAProxy)"
HCODE="$(curl -sS -o /dev/null -w '%{http_code}' --connect-timeout 3 -x "http://${DATA_IP}:80" http://example.com/ 2>/dev/null || true)"
echo "proxy example.com via ${DATA_IP}:80 => ${HCODE}"
# Any HTTP response (or 000 with connect) is informational; 200/301/302/403/503 all prove path

echo ""
echo "verify-one-story-buyer-demo: OK"
echo "  case_id=${CASE_ID}"
echo "  Admin: http://${MGMT_IP}:8080/cases/${CASE_ID}"
echo "  Honesty: http://${MGMT_IP}:8080/honesty"
