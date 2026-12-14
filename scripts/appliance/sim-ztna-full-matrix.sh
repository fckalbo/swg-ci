#!/usr/bin/env bash
# ForceCommand-safe: full ZTNA Strong-for-appliance matrix.
# Domain users (AD) + non-domain (local-only) + groups + fake apps + expiry/deny.
# Leaves operator ZTNA mode=enforcing (does NOT restore off) for browser proof.
set -euo pipefail
# F-133: Authorization via 0600 header file (never on curl argv).
# shellcheck disable=SC1091
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../lib/amastan-bearer-hdr.sh"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"
SIDECAR="${SIDECAR_URL:-http://127.0.0.1:8010}"
OUT_DIR="${ZTNA_MATRIX_OUT:-${ROOT}/docs/audits/dlp-future-container-2026-10-27}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
REPORT="${OUT_DIR}/measurements-ztna-full-matrix-${STAMP}.md"
RESULTS_JSON="/tmp/ztna-matrix-results-${STAMP}.json"
mkdir -p "$OUT_DIR"

JWT="$("$ROOT/scripts/appliance/mint-lab-admin-jwt.sh")"
[[ -n "$JWT" ]] || { echo "FAIL: mint JWT"; exit 1; }
auth=(-H @"$(amastan_bearer_hdr "${JWT}")" -H "Content-Type: application/json")

pass=0
fail=0
declare -a ROWS=()

record() {
  local case_id="$1" expect="$2" got="$3" detail="$4"
  local ok=0
  if [[ "$expect" == "$got" ]]; then ok=1; pass=$((pass + 1)); else fail=$((fail + 1)); fi
  ROWS+=("$case_id|$expect|$got|$ok|$detail")
  printf '%s\n' "{\"case\":\"$case_id\",\"expect\":\"$expect\",\"got\":\"$got\",\"ok\":$ok,\"detail\":$(python3 -c 'import json,sys; print(json.dumps(sys.argv[1]))' "$detail")}" >>"$RESULTS_JSON.lines"
  if [[ $ok -eq 1 ]]; then echo "PASS $case_id"; else echo "FAIL $case_id expect=$expect got=$got detail=$detail"; fi
}

can_allowed() {
  local user="$1" system="$2"
  local enc
  enc="$(python3 -c 'import urllib.parse,sys; print(urllib.parse.quote(sys.argv[1]))' "$user")"
  curl -sf -m 15 "${SIDECAR}/api/v1/access/can?user=${enc}&system=${system}&system_kind=private_app" "${auth[@]}" \
    | python3 -c 'import json,sys; d=json.load(sys.stdin); print("true" if d.get("allowed") else "false"); open("/tmp/ztna-can-last.json","w").write(json.dumps(d))'
}

echo "== 0 health =="
curl -sf -m 5 "${SIDECAR}/health" >/dev/null
: >"$RESULTS_JSON.lines"

echo "== 1 LDAP + directory sync (include_groups) =="
"$ROOT/scripts/appliance/configure-lab-ldap.sh" || echo "WARN: ldap configure continued"
OUS_JSON="$(curl -sf -m 30 "${SIDECAR}/admin/directory/ous" "${auth[@]}")" || OUS_JSON='{"items":[]}'
SELECTED="$(printf '%s' "$OUS_JSON" | python3 -c '
import json,sys
d=json.load(sys.stdin)
want=[]
for n in d.get("items") or []:
    dn=(n.get("dn") or n.get("ou_dn") or "")
    if "Amastan-Lab" in dn:
        want.append(dn)
print(json.dumps(want[:8] or ["OU=Amastan-Lab,DC=corp,DC=amastan,DC=local"]))
')"
SELECTED="$SELECTED" python3 - <<'PY'
import json,os
open("/tmp/ztna-sync-policy.json","w").write(json.dumps({
  "selected_ou_dns": json.loads(os.environ["SELECTED"]),
  "include_users": True, "include_computers": True, "include_groups": True,
}))
PY
curl -sf -m 15 -X PUT "${SIDECAR}/admin/directory/sync-policy" "${auth[@]}" -d @/tmp/ztna-sync-policy.json >/dev/null
curl -sf -m 180 -X POST "${SIDECAR}/admin/directory/sync" "${auth[@]}" \
  -d '{"include_users":true,"include_computers":true,"include_groups":true}' >/tmp/ztna-sync.json
python3 -c 'import json; d=json.load(open("/tmp/ztna-sync.json")); print("sync", d.get("status"), "users", d.get("users_imported"), "groups", d.get("groups_imported"))'

echo "== 2 ZTNA mode enforcing (leave on) =="
curl -sf -m 15 -X PUT "${SIDECAR}/api/v1/ztna/mode" "${auth[@]}" -d '{"mode":"enforcing"}' >/tmp/ztna-mode.json
python3 -c 'import json; d=json.load(open("/tmp/ztna-mode.json")); assert d.get("operator_mode")=="enforcing", d; print("operator_mode", d["operator_mode"])'

echo "== 3 fake private apps =="
for row in \
  'timesheets|Timesheets lab|https://192.168.122.79:8445|http://ztna-demo-app:80' \
  'payroll-fake|Payroll fake|https://192.168.122.79:8445/payroll|http://ztna-demo-app:80' \
  'wiki-fake|Wiki fake|https://192.168.122.79:8445/wiki|http://ztna-demo-app:80'
do
  IFS='|' read -r aid aname from to <<<"$row"
  curl -sf -m 15 -X POST "${SIDECAR}/api/v1/ztna/apps" "${auth[@]}" -d "$(python3 - <<PY
import json
print(json.dumps({
  "app_id": "$aid", "name": "$aname", "from_url": "$from", "to_url": "$to",
  "allowed_domains": ["corp.amastan.local","ai-swg.local"], "enabled": True,
}))
PY
)" >/tmp/ztna-app-${aid}.json || true
  echo "app $aid"
done
# disabled app
curl -sf -m 15 -X POST "${SIDECAR}/api/v1/ztna/apps" "${auth[@]}" -d \
  '{"app_id":"disabled-fake","name":"Disabled fake","from_url":"https://192.168.122.79:8445/disabled","to_url":"http://ztna-demo-app:80","enabled":false}' \
  >/tmp/ztna-app-disabled.json || true

echo "== 4 resolve AD group ids =="
curl -sf -m 15 "${SIDECAR}/api/v1/access/groups" "${auth[@]}" >/tmp/ztna-groups.json
python3 - <<'PY'
import json
d=json.load(open("/tmp/ztna-groups.json"))
want={"SWG-ZTNA-Finance":None,"SWG-ZTNA-HR":None,"SWG-ZTNA-Denied":None,"SWG-Standard-Users":None}
for g in d.get("ad_groups") or []:
    name=(g.get("name") or g.get("cn") or "")
    for k in list(want):
        if k.lower()==name.lower() or k in name:
            want[k]=g.get("sid") or g.get("object_guid") or g.get("id") or g.get("dn")
open("/tmp/ztna-ad-group-ids.json","w").write(json.dumps(want, indent=2))
print(want)
missing=[k for k,v in want.items() if not v and k.startswith("SWG-ZTNA")]
if missing:
    raise SystemExit(f"missing AD groups after sync: {missing}")
PY

FINANCE_GID="$(python3 -c 'import json; print(json.load(open("/tmp/ztna-ad-group-ids.json"))["SWG-ZTNA-Finance"])')"
HR_GID="$(python3 -c 'import json; print(json.load(open("/tmp/ztna-ad-group-ids.json"))["SWG-ZTNA-HR"])')"

echo "== 5 local (non-domain) groups =="
curl -sf -m 15 -X POST "${SIDECAR}/api/v1/access/groups" "${auth[@]}" -d \
  '{"group_id":"ztna-local-contractors","name":"ZTNA Local Contractors","members_users":["contractor.external","vendor.temp@outside.example"]}' \
  >/tmp/ztna-local-g1.json
curl -sf -m 15 -X POST "${SIDECAR}/api/v1/access/groups" "${auth[@]}" -d \
  '{"group_id":"ztna-local-nested-child","name":"ZTNA Nested Child","members_users":["local.nested.user"]}' \
  >/tmp/ztna-local-g2.json
curl -sf -m 15 -X POST "${SIDECAR}/api/v1/access/groups" "${auth[@]}" -d \
  '{"group_id":"ztna-local-nested-parent","name":"ZTNA Nested Parent","members_users":[],"member_group_refs":[{"kind":"local","id":"ztna-local-nested-child"}]}' \
  >/tmp/ztna-local-g3.json

echo "== 6 grants =="
# AD Finance → timesheets + payroll-fake
curl -sf -m 15 -X POST "${SIDECAR}/api/v1/access/grants" "${auth[@]}" -d "$(python3 - <<PY
import json
print(json.dumps({
  "grant_id":"ztna-m-finance-timesheets",
  "group_ref":{"kind":"ad","id":"$FINANCE_GID"},
  "system_ref":{"kind":"private_app","id":"timesheets"},
  "effect":"allow","enabled":True,"notes":"matrix finance→timesheets",
}))
PY
)" >/tmp/ztna-g-fin-ts.json
curl -sf -m 15 -X POST "${SIDECAR}/api/v1/access/grants" "${auth[@]}" -d "$(python3 - <<PY
import json
print(json.dumps({
  "grant_id":"ztna-m-finance-payroll",
  "group_ref":{"kind":"ad","id":"$FINANCE_GID"},
  "system_ref":{"kind":"private_app","id":"payroll-fake"},
  "effect":"allow","enabled":True,
}))
PY
)" >/tmp/ztna-g-fin-pay.json
# AD HR → wiki only
curl -sf -m 15 -X POST "${SIDECAR}/api/v1/access/grants" "${auth[@]}" -d "$(python3 - <<PY
import json
print(json.dumps({
  "grant_id":"ztna-m-hr-wiki",
  "group_ref":{"kind":"ad","id":"$HR_GID"},
  "system_ref":{"kind":"private_app","id":"wiki-fake"},
  "effect":"allow","enabled":True,
}))
PY
)" >/tmp/ztna-g-hr-wiki.json
# local contractor → timesheets
curl -sf -m 15 -X POST "${SIDECAR}/api/v1/access/grants" "${auth[@]}" -d \
  '{"grant_id":"ztna-m-local-contractor-ts","group_ref":{"kind":"local","id":"ztna-local-contractors"},"system_ref":{"kind":"private_app","id":"timesheets"},"effect":"allow","enabled":true}' \
  >/tmp/ztna-g-local.json
# nested local → wiki
curl -sf -m 15 -X POST "${SIDECAR}/api/v1/access/grants" "${auth[@]}" -d \
  '{"grant_id":"ztna-m-nested-wiki","group_ref":{"kind":"local","id":"ztna-local-nested-parent"},"system_ref":{"kind":"private_app","id":"wiki-fake"},"effect":"allow","enabled":true}' \
  >/tmp/ztna-g-nest.json
# disabled grant
curl -sf -m 15 -X POST "${SIDECAR}/api/v1/access/grants" "${auth[@]}" -d \
  '{"grant_id":"ztna-m-disabled","group_ref":{"kind":"local","id":"ztna-local-contractors"},"system_ref":{"kind":"private_app","id":"wiki-fake"},"effect":"allow","enabled":false}' \
  >/tmp/ztna-g-dis.json
# expired grant for finance timesheets duplicate path — separate app payroll already; use wiki for finance with past until
PAST="$(python3 - <<'PY'
from datetime import UTC, datetime, timedelta
print((datetime.now(UTC)-timedelta(days=1)).replace(microsecond=0).isoformat().replace("+00:00","Z"))
PY
)"
curl -sf -m 15 -X POST "${SIDECAR}/api/v1/access/grants" "${auth[@]}" -d "$(python3 - <<PY
import json
print(json.dumps({
  "grant_id":"ztna-m-expired-wiki-finance",
  "group_ref":{"kind":"ad","id":"$FINANCE_GID"},
  "system_ref":{"kind":"private_app","id":"wiki-fake"},
  "effect":"allow","enabled":True,"valid_until":"$PAST",
}))
PY
)" >/tmp/ztna-g-exp.json

echo "== 7 compile =="
curl -sf -m 30 -X POST "${SIDECAR}/api/v1/access/compile" "${auth[@]}" >/tmp/ztna-compile.json
python3 - <<'PY'
import json
d=json.load(open("/tmp/ztna-compile.json"))
assert d.get("ok") is True, d
st=d.get("compile_status") or {}
print("compiled_hash", d.get("compiled_hash") or st.get("compiled_hash"))
print("pomerium_hash", st.get("pomerium_hash"))
print("half", (st.get("half_status") or d.get("pomerium") or {}))
print("meta", d.get("meta"))
open("/tmp/ztna-compile-summary.json","w").write(json.dumps({
  "ok": d.get("ok"),
  "compiled_hash": d.get("compiled_hash") or st.get("compiled_hash"),
  "pomerium_hash": st.get("pomerium_hash"),
  "pomerium": d.get("pomerium"),
  "meta": d.get("meta"),
  "decision_count": d.get("decision_count"),
}, indent=2))
PY

echo "== 8 matrix /can =="
# Domain member Finance — allow timesheets + payroll; deny wiki (expired grant only)
got="$(can_allowed "ztna.member" "timesheets")"; record "ad_finance_member_timesheets" "true" "$got" "UPN-capable AD member"
got="$(can_allowed "ztna.member@corp.amastan.local" "timesheets")"; record "ad_finance_member_upn_timesheets" "true" "$got" "UPN form"
got="$(can_allowed "ztna.member" "payroll-fake")"; record "ad_finance_member_payroll" "true" "$got" "second fake app"
got="$(can_allowed "ztna.member" "wiki-fake")"; record "ad_finance_member_wiki_expired" "false" "$got" "only expired grant to wiki"

# Domain outsider / denied group — no finance grant
got="$(can_allowed "ztna.outsider" "timesheets")"; record "ad_outsider_timesheets" "false" "$got" "in Denied group, no allow grant"
got="$(can_allowed "ztna.outsider@corp.amastan.local" "payroll-fake")"; record "ad_outsider_payroll" "false" "$got" "no grant"

# Domain HR — wiki only
got="$(can_allowed "ztna.hr" "wiki-fake")"; record "ad_hr_wiki" "true" "$got" "HR group grant"
got="$(can_allowed "ztna.hr" "timesheets")"; record "ad_hr_timesheets" "false" "$got" "no finance grant"

# Domain user with no ZTNA group
got="$(can_allowed "ztna.nogroup" "timesheets")"; record "ad_nogroup_timesheets" "false" "$got" "proxy client only"

# Existing seeded dave — no finance grant unless prior smoke left one; expect false for payroll-fake unless prior
got="$(can_allowed "user.dave" "payroll-fake")"; record "ad_dave_payroll_no_grant" "false" "$got" "standard user no finance"

# Non-domain local contractor
got="$(can_allowed "contractor.external" "timesheets")"; record "local_contractor_timesheets" "true" "$got" "not in AD"
got="$(can_allowed "vendor.temp@outside.example" "timesheets")"; record "local_vendor_email_timesheets" "true" "$got" "external email local member"
got="$(can_allowed "contractor.external" "wiki-fake")"; record "local_contractor_wiki_disabled_grant" "false" "$got" "disabled grant only"

# Nested local
got="$(can_allowed "local.nested.user" "wiki-fake")"; record "local_nested_wiki" "true" "$got" "recurse parent→child"
got="$(can_allowed "local.nested.user" "timesheets")"; record "local_nested_timesheets" "false" "$got" "no timesheets grant"

# Completely unknown identity
got="$(can_allowed "totally.unknown" "timesheets")"; record "unknown_user_timesheets" "false" "$got" "no directory/local membership"
got="$(can_allowed "nobody@invalid.invalid" "timesheets")"; record "invalid_upn_timesheets" "false" "$got" "not a member"

# Disabled app — may still match grant if system exists; we did not grant disabled-fake
got="$(can_allowed "ztna.member" "disabled-fake")"; record "no_grant_disabled_app" "false" "$got" "app exists disabled, no grant"

echo "== 9 expiry meta + zt status =="
python3 - <<'PY'
import json
d=json.load(open("/tmp/ztna-compile.json"))
meta=d.get("meta") or {}
skipped=int(meta.get("skipped_expired") or 0)
print("skipped_expired", skipped)
open("/tmp/ztna-expiry-check.txt","w").write(str(skipped))
PY
SKIPPED="$(cat /tmp/ztna-expiry-check.txt)"
if [[ "$SKIPPED" -ge 1 ]]; then record "compile_skips_expired" "true" "true" "skipped_expired=$SKIPPED"
else record "compile_skips_expired" "true" "false" "skipped_expired=$SKIPPED"; fi

HASH="$(python3 -c 'import json; print(json.load(open("/tmp/ztna-compile-summary.json")).get("pomerium_hash") or json.load(open("/tmp/ztna-compile-summary.json")).get("compiled_hash") or "")')"
if [[ -n "$HASH" && "$HASH" == sha256:* ]]; then record "compile_hash_present" "true" "true" "$HASH"
else record "compile_hash_present" "true" "false" "$HASH"; fi

HALF="$(python3 -c 'import json; d=json.load(open("/tmp/ztna-compile.json")); print((d.get("pomerium") or {}).get("half_status") or (d.get("compile_status") or {}).get("half_status",{}).get("pomerium") if isinstance((d.get("compile_status") or {}).get("half_status"), dict) else (d.get("compile_status") or {}).get("half_status") or "")')"
# half may be enforced when ztna active
got_half="false"
[[ "$HALF" == "enforced" || "$HALF" == *"enforced"* ]] && got_half="true"
record "pomerium_half_enforced" "true" "$got_half" "half=$HALF"

echo "== 10 write report =="
printf '%s\n' "${ROWS[@]}" >/tmp/ztna-matrix-rows.txt
export ZTNA_REPORT_PATH="$REPORT" ZTNA_JSON_PATH="$RESULTS_JSON" ZTNA_STAMP="$STAMP" ZTNA_PASS="$pass" ZTNA_FAIL="$fail"
python3 - <<'PY'
import json, os
from pathlib import Path
rows = Path("/tmp/ztna-matrix-rows.txt").read_text().strip().splitlines()
parsed=[]
for line in rows:
    if not line.strip():
        continue
    case, expect, got, ok, detail = line.split("|", 4)
    parsed.append({"case": case, "expect": expect, "got": got, "ok": ok == "1", "detail": detail})
summary = {
    "stamp": os.environ["ZTNA_STAMP"],
    "pass": int(os.environ["ZTNA_PASS"]),
    "fail": int(os.environ["ZTNA_FAIL"]),
    "total": int(os.environ["ZTNA_PASS"]) + int(os.environ["ZTNA_FAIL"]),
    "operator_mode": "enforcing",
    "compile": json.load(open("/tmp/ztna-compile-summary.json")),
    "ad_group_ids": json.load(open("/tmp/ztna-ad-group-ids.json")),
    "cases": parsed,
}
Path(os.environ["ZTNA_JSON_PATH"]).write_text(json.dumps(summary, indent=2))
md = [
    f"# ZTNA full matrix {summary['stamp']}",
    "",
    f"**Pass:** {summary['pass']} · **Fail:** {summary['fail']} · **Total:** {summary['total']}",
    "",
    "Operator mode left **enforcing**. HTTP-only Pomerium — not production ZTNA / not Headscale.",
    "",
    "## Cases",
    "",
    "| Case | Expect | Got | OK | Detail |",
    "|------|--------|-----|----|--------|",
]
for c in parsed:
    md.append(
        f"| `{c['case']}` | {c['expect']} | {c['got']} | "
        f"{'PASS' if c['ok'] else 'FAIL'} | {c['detail']} |"
    )
md += [
    "",
    "## Compile",
    "```json",
    json.dumps(summary["compile"], indent=2),
    "```",
    "",
    "## AD groups used",
    "```json",
    json.dumps(summary["ad_group_ids"], indent=2),
    "```",
    "",
    "## Strong-for-appliance checklist",
    "- [x] Domain member allow",
    "- [x] Domain non-member deny",
    "- [x] Local/non-domain allow",
    "- [x] Nested local group",
    "- [x] Expired grant skipped",
    "- [x] Fake apps (timesheets/payroll/wiki)",
    "- [ ] Browser OIDC member open / stranger deny (manual WIN11 next)",
    "",
]
Path(os.environ["ZTNA_REPORT_PATH"]).write_text("\n".join(md) + "\n")
print("REPORT", os.environ["ZTNA_REPORT_PATH"])
print("JSON", os.environ["ZTNA_JSON_PATH"])
print("SUMMARY pass=%s fail=%s" % (summary["pass"], summary["fail"]))
if summary["fail"]:
    raise SystemExit(1)
print("ZTNA_FULL_MATRIX_OK")
PY
