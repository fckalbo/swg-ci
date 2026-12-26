#!/usr/bin/env bash
# ForceCommand-safe: F Auditor file polish — preview + create + honesty gates.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"

export SWG_ADMIN_URL="${SWG_ADMIN_URL:-http://127.0.0.1:8010}"
BANNED='replaces SIEM|replaces auditor|HSM-signed auditor|WORM retention claimed|Fully secure|Protected estate'
NEED='Check value: the SHA-256 of this file|not HSM'

echo "==> show audit-bundle status"
python3 ./scripts/ops/swg-admin.py show audit-bundle status | tee /tmp/f-ab-status.json
python3 - <<'PY'
import json,re
d=json.load(open("/tmp/f-ab-status.json"))
assert d.get("ff_audit_bundle_enabled") is True, d
hon=str(d.get("honesty") or "")
assert "Check value: the SHA-256 of this file" in hon and "not a signature" in hon, hon
assert re.search(r"not HSM", hon, re.I), hon
assert "HSM" in (d.get("signer_honesty") or "") or "HSM" in hon
banned=re.compile(r"replaces SIEM|replaces auditor|Fully secure", re.I)
assert not banned.search(hon), hon
assert not banned.search(str(d.get("signer_honesty") or ""))
print("OK: status honesty")
PY

echo "==> show audit-bundle preview"
python3 ./scripts/ops/swg-admin.py show audit-bundle preview | tee /tmp/f-ab-preview.json
python3 - <<'PY'
import json
d=json.load(open("/tmp/f-ab-preview.json"))
p=d.get("preview") or d
assert p.get("assembly")=="v1-auditor-f", p.get("assembly")
assert "counts" in p and "visits" in p and "policy_sizes" in p, list(p)
assert "policy_backups" in p and "policy_diffs" in p
hon=str(p.get("honesty") or "")
assert "not HSM" in hon or "HSM" in hon.lower()
assert "CRM" not in hon
print("OK: preview has policy/visits/cases")
print("FACT visits", p.get("visits"))
print("FACT counts", p.get("counts"))
print("FACT policy_sizes", p.get("policy_sizes"))
print("FACT backups", len(p.get("policy_backups") or []), "diffs", len(p.get("policy_diffs") or []))
PY

echo "==> configure audit-bundle create"
python3 ./scripts/ops/swg-admin.py configure audit-bundle create --confirm | tee /tmp/f-ab-create.json
python3 - <<'PY'
import json,re
d=json.load(open("/tmp/f-ab-create.json"))
b=d.get("bundle") or d
assert b.get("sha256"), b
assert b.get("check_alg")=="sha256", b
assert b.get("check_value")==b.get("sha256"), b
assert b.get("format_version")==2, b
assert not any(k.startswith("signature") for k in b), b
assert b.get("assembly")=="v1-auditor-f", b
hon=str(b.get("honesty") or "")
assert "Check value: the SHA-256 of this file" in hon and "not a signature" in hon, hon
assert re.search(r"not HSM", hon, re.I), hon
assert "visits" in b and "counts" in b
assert "policy_sizes" in b
banned=re.compile(r"replaces SIEM|replaces auditor|Fully secure|Protected estate", re.I)
blob=json.dumps(b)
assert not banned.search(blob), blob
print("OK: create bundle", b.get("filename"), "visits", b.get("visits"), "policy_backups_count", b.get("policy_backups_count"))
PY

grep -Eqi "${BANNED}" /tmp/f-ab-status.json /tmp/f-ab-preview.json /tmp/f-ab-create.json \
  && { echo "FAIL: banned honesty phrase"; exit 1; } || true
# Positive need
grep -Eqi "${NEED}" /tmp/f-ab-status.json /tmp/f-ab-create.json || { echo "FAIL: missing check value / not HSM"; exit 1; }

MGMT_IP="${SWG_MGMT_IP:-192.168.122.78}"
if [[ -f config/dynamic/appliance-lan-ip.env ]]; then
  set -a
  # shellcheck disable=SC1091
  source config/dynamic/appliance-lan-ip.env
  set +a
  MGMT_IP="${SWG_MGMT_IP:-$MGMT_IP}"
fi
code="$(curl -sS -o /dev/null -w '%{http_code}' --connect-timeout 3 "http://${MGMT_IP}:8080/audit/bundle" || true)"
echo "FACT spa_audit_bundle_http=${code}"
[[ "${code}" == "200" || "${code}" == "304" ]] || echo "WARN: SPA code ${code}"

echo "PASS verify-auditor-file-polish"
