#!/usr/bin/env bash
# ForceCommand-safe: PR13 single-case evidence ZIP smoke.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"

READY="$(curl -sS -o /dev/null -w '%{http_code}' http://127.0.0.1:8010/ready || true)"
echo "==> /ready => ${READY}"
[[ "${READY}" == "200" ]] || { echo "FAIL: /ready"; exit 1; }

export SWG_ADMIN_URL="${SWG_ADMIN_URL:-http://127.0.0.1:8010}"

echo "==> seed case for export"
python3 ./scripts/ops/swg-admin.py configure cases seed --confirm \
  --kind scan.infected \
  --person alice \
  --device-id WIN11-01 \
  --sha256 e3b0c44298fc1c149afbf4c8996fb924027066cc \
  --signature Eicar-Test-Signature \
  --verdict infected \
  --summary 'pr13 export seed' | tee /tmp/pr13-seed.json

CASE_ID="$(python3 - <<'PY'
import json
print(json.load(open("/tmp/pr13-seed.json"))["case"]["case_id"])
PY
)"
echo "case_id=${CASE_ID}"

echo "==> export without --confirm must fail"
if python3 ./scripts/ops/swg-admin.py configure cases export "${CASE_ID}" >/tmp/pr13-noconfirm.err 2>&1; then
  echo "FAIL: export without --confirm should fail"
  exit 1
fi
grep -qi 'confirm' /tmp/pr13-noconfirm.err

echo "==> export with --confirm (saves the case ZIP)"
OUT_ZIP="/tmp/pr13-case-${CASE_ID}.zip"
rm -f "${OUT_ZIP}"
python3 ./scripts/ops/swg-admin.py configure cases export "${CASE_ID}" --confirm --output "${OUT_ZIP}" | tee /tmp/pr13-export.json
grep -q '"saved_to"' /tmp/pr13-export.json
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
    raise SystemExit("FAIL: banned Fully secure / Protected estate / SIEM replacement claim in summary.json")
print("case ZIP: format_version 2, check-value line, no banned claim")
PY

echo "verify-case-export: OK"
