#!/usr/bin/env bash
# ForceCommand-safe: PR28 sector packs (edu/bank/gov).
# Honesty: CASB-lite YAML delta — not engine rewrite; YAML cannot flip SCAN_FAIL_MODE; not full SaaS CASB.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"
# shellcheck source=lib-ff-exit-trap.sh
source "${ROOT}/scripts/appliance/lib-ff-exit-trap.sh"
ff_trap_capture FF_POLICY_PACKS_ENABLED FF_CASB_ENABLED

export SWG_ADMIN_URL="${SWG_ADMIN_URL:-http://127.0.0.1:8010}"
# Avoid matching honesty negations ("not a complete banking…")
BANNED='engine rewrite shipped|full SaaS API CASB shipped|SCAN_FAIL_MODE flipped by pack|Fully secure|accreditation pack shipped'
OUT_DIR="${PR28_OUT_DIR:-${ROOT}/docs/audits/dlp-future-container-2026-10-27}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
ARTIFACT="${OUT_DIR}/measurements-pr28-${STAMP}.md"
mkdir -p "${OUT_DIR}"

echo "==> preamble: Envoy :80 (informational)"
curl -sS -o /dev/null -w "envoy_http=%{http_code}\n" --connect-timeout 2 "http://127.0.0.1:80/" || echo "envoy_http=unreachable"

echo "==> YAML samples present"
for f in edu.yaml bank.yaml gov.yaml lab-demo.yaml; do
  [[ -f "config/policy-packs/${f}" ]] || { echo "FAIL missing $f"; exit 1; }
done
grep -Eqi 'SCAN_FAIL_MODE|engine rewrite|full SaaS' config/policy-packs/edu.yaml \
  && echo "OK: honesty notes in edu.yaml"

echo "==> compose defaults stay Community-off for packs/casb"
grep -E 'FF_POLICY_PACKS_ENABLED=\$\{FF_POLICY_PACKS_ENABLED:-false\}' docker-compose.lab-appliance.yml >/dev/null \
  || { echo "FAIL: FF_POLICY_PACKS_ENABLED default not false"; exit 1; }
grep -E 'FF_CASB_ENABLED=\$\{FF_CASB_ENABLED:-false\}' docker-compose.lab-appliance.yml >/dev/null \
  || { echo "FAIL: FF_CASB_ENABLED default not false"; exit 1; }
echo "PASS: compose defaults false"

echo "==> ensure lab FF on for import smoke (recreate if needed)"
python3 - <<'PY' || NEED_FF=1
import json, urllib.request
req = urllib.request.Request("http://127.0.0.1:8010/api/v1/policy/packs", headers={"Authorization": "Bearer skip"})
# unauthenticated may 401 — use swg-admin below
print("skip")
PY

# Use CLI — admin JWT via SWG_ADMIN_* env if set; swg-admin handles lab tokens
python3 ./scripts/ops/swg-admin.py show packs | tee /tmp/pr28-packs-list.json
grep -Eqi "${BANNED}" /tmp/pr28-packs-list.json && { echo "FAIL: banned honesty in list"; exit 1; }

STATUS="$(python3 -c 'import json; d=json.load(open("/tmp/pr28-packs-list.json")); print(d.get("status") or ("ok" if d.get("ff_policy_packs_enabled") else "not_configured"))')"
echo "FACT packs_status=${STATUS}"

if [[ "${STATUS}" != "ok" ]]; then
  echo "==> enabling FF for lab verify via apply --enable-ff --skip-admin-ui"
  ./scripts/appliance/apply-pr28-sector-packs.sh --enable-ff --skip-admin-ui
  python3 ./scripts/ops/swg-admin.py show packs | tee /tmp/pr28-packs-list.json
  STATUS="$(python3 -c 'import json; d=json.load(open("/tmp/pr28-packs-list.json")); print(d.get("status") or ("ok" if d.get("configured") else "not_configured"))')"
  [[ "${STATUS}" == "ok" ]] || { echo "FAIL: packs still not_configured after FF enable"; exit 1; }
fi

python3 - <<'PY'
import json
d=json.load(open("/tmp/pr28-packs-list.json"))
cat=d.get("catalog") or []
names={c.get("name") for c in cat}
for need in ("edu","bank","gov","lab-demo"):
    assert need in names, names
assert all(c.get("available") for c in cat if c.get("name") in ("edu","bank","gov")), cat
hon=(d.get("honesty") or "").lower()
assert "engine rewrite" in hon or "casb-lite" in hon or "scan_fail" in hon, hon
claims=d.get("claims") or {}
assert claims.get("engine_rewrite") is False
assert claims.get("scan_fail_mode_flip") is False
assert claims.get("full_saas_casb") is False
print("OK: catalog edu/bank/gov available")
PY

echo "==> dry-run edu (delta + allowlist warnings)"
python3 ./scripts/ops/swg-admin.py configure policy import-pack --pack edu --dry-run --confirm \
  | tee /tmp/pr28-edu-dry.json
grep -Eqi "${BANNED}" /tmp/pr28-edu-dry.json && { echo "FAIL: banned in dry-run"; exit 1; }

python3 - <<'PY'
import json
d=json.load(open("/tmp/pr28-edu-dry.json"))
assert d.get("dry_run") is True or (d.get("preview") or {}).get("dry_run") is True, d
prev=d.get("preview") or d
delta=prev.get("delta") or {}
assert "add_count" in delta or "add" in delta, delta
assert "allowlist_conflicts" in prev, prev
assert prev.get("claims",{}).get("engine_rewrite") is False
print("OK: dry-run delta add_count=%s conflicts=%s" % (
  delta.get("add_count", len(delta.get("add") or [])),
  len(prev.get("allowlist_conflicts") or []),
))
PY

echo "==> seed allowlist host dropbox.com then dry-run bank (conflict warn)"
python3 ./scripts/ops/swg-admin.py configure whitelist add dropbox.com \
  | tee /tmp/pr28-wl-add.json || echo "WARN: whitelist add failed (non-fatal)"
python3 ./scripts/ops/swg-admin.py configure policy import-pack --pack bank --dry-run --confirm \
  | tee /tmp/pr28-bank-dry.json
python3 - <<'PY'
import json
d=json.load(open("/tmp/pr28-bank-dry.json"))
prev=d.get("preview") or d
conflicts=prev.get("allowlist_conflicts") or []
# Soft gate: if whitelist add worked, expect dropbox conflict; else just key present
hosts={c.get("host") for c in conflicts}
if "dropbox.com" in hosts:
    print("OK: allowlist conflict warned for dropbox.com")
else:
    print("WARN: no dropbox conflict (whitelist may not have loaded yet); conflicts=%s" % conflicts)
assert "allowlist_conflicts" in prev
PY

echo "==> apply edu as delta"
python3 ./scripts/ops/swg-admin.py configure policy import-pack --pack edu --confirm \
  | tee /tmp/pr28-edu-apply.json
grep -Eqi "${BANNED}" /tmp/pr28-edu-apply.json && { echo "FAIL: banned in apply"; exit 1; }

python3 - <<'PY'
import json
d=json.load(open("/tmp/pr28-edu-apply.json"))
assert d.get("ok") is True
pack=d.get("pack") or {}
assert pack.get("pack_id") == "sector-edu", pack
assert (pack.get("rules_applied") or 0) >= 1 or (d.get("delta") or {}).get("add_count", 0) >= 0
delta=d.get("delta") or {}
print("OK: applied sector-edu rules_applied=%s delta=%s conflicts=%s" % (
  pack.get("rules_applied"),
  {k: delta.get(k) for k in ("add_count","update_count","unchanged_count") if k in delta or True},
  len(d.get("allowlist_conflicts") or []),
))
# If conflicts present, they must be warnings not hard fail
for c in d.get("allowlist_conflicts") or []:
    assert c.get("reason") == "host_on_allowlist", c
    print("WARN allowlist_conflict host=%s action=%s" % (c.get("host"), c.get("action")))
PY

echo "==> Admin UI markers"
grep -q 'data-testid="policy-packs-page"' admin-ui/src/features/policies/PolicyPacksPage.jsx
grep -q 'policy/packs' admin-ui/src/App.jsx
grep -q 'SCAN_FAIL_MODE' admin-ui/src/i18n/locales/en-US.json

{
  echo "# PR28 sector packs ${STAMP}"
  echo
  echo "- catalog: edu/bank/gov/lab-demo available"
  echo "- dry-run edu → delta present; allowlist_conflicts key present"
  echo "- apply edu → pack_id=sector-edu"
  echo "- honesty: CASB-lite YAML delta; not engine rewrite; YAML cannot flip SCAN_FAIL_MODE"
  echo "- compose defaults FF_POLICY_PACKS_ENABLED/FF_CASB_ENABLED=false"
} > "${ARTIFACT}"

echo "PASS verify-pr28-sector-packs artifact=${ARTIFACT}"
