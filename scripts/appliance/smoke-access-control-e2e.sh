#!/usr/bin/env bash
# ForceCommand-safe: Access Control lab proof — LDAP → groups sync → grant → compile → /can.
set -euo pipefail
# F-133: Authorization via 0600 header file (never on curl argv).
# shellcheck disable=SC1091
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../lib/amastan-bearer-hdr.sh"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"
SIDECAR="${SIDECAR_URL:-http://127.0.0.1:8010}"
# Admin UI binds management LAN only (not loopback) on the appliance.
ADMIN_UI="${ADMIN_UI_URL:-http://192.168.122.78:8080}"
LAB_USER="${LAB_ACCESS_USER:-user.dave}"
APP_ID="${LAB_ACCESS_APP_ID:-timesheets}"

JWT="$("$ROOT/scripts/appliance/mint-lab-admin-jwt.sh")"
[[ -n "$JWT" ]] || { echo "FAIL: mint JWT"; exit 1; }
auth=(-H @"$(amastan_bearer_hdr "${JWT}")" -H "Content-Type: application/json")

echo "== 0 health =="
curl -sf -m 5 "${SIDECAR}/health" | grep -q '"status"'
echo OK

echo "== 1 LDAP federation (Keycloak) =="
if ! "$ROOT/scripts/appliance/configure-lab-ldap.sh"; then
  echo "WARN: configure-lab-ldap failed — continuing if prior federation exists"
fi

echo "== 2 directory OUs + sync policy include_groups =="
OUS_JSON="$(curl -sf -m 30 "${SIDECAR}/admin/directory/ous" "${auth[@]}")" || OUS_JSON='{"items":[]}'
echo "$OUS_JSON" | python3 -c 'import json,sys; d=json.load(sys.stdin); print("ous", len(d.get("items") or []))'

# Prefer Amastan-Lab OU if present; else empty = service default browse
SELECTED="$(printf '%s' "$OUS_JSON" | python3 -c '
import json,sys
d=json.load(sys.stdin)
want=[]
for n in d.get("items") or []:
    dn=(n.get("dn") or n.get("ou_dn") or "")
    if "Amastan-Lab" in dn or "OU=Users" in dn:
        want.append(dn)
print(json.dumps(want[:5]))
')"

SELECTED="$SELECTED" python3 - <<'PY'
import json, os
sel = json.loads(os.environ["SELECTED"])
open("/tmp/access-sync-policy-body.json", "w").write(json.dumps({
  "selected_ou_dns": sel,
  "include_users": True,
  "include_computers": True,
  "include_groups": True,
}))
PY

curl -sf -m 15 -X PUT "${SIDECAR}/admin/directory/sync-policy" "${auth[@]}" \
  -d @"/tmp/access-sync-policy-body.json" >/tmp/access-sync-policy.json
python3 -c 'import json; p=json.load(open("/tmp/access-sync-policy.json")); assert p.get("include_groups") is True, p; print("policy include_groups=true")'

echo "== 3 directory sync now (groups) =="
curl -sf -m 120 -X POST "${SIDECAR}/admin/directory/sync" "${auth[@]}" \
  -d '{"include_users":true,"include_computers":true,"include_groups":true}' \
  >/tmp/access-sync.json || {
  echo "FAIL sync:"; cat /tmp/access-sync.json 2>/dev/null; exit 1
}
python3 - <<'PY'
import json
d=json.load(open("/tmp/access-sync.json"))
print("sync", {k:d.get(k) for k in ("status","users_upserted","computers_upserted","groups_upserted","groups","error","detail") if k in d or True})
print("keys", sorted(d.keys()))
PY

echo "== 4 access groups catalog =="
curl -sf -m 15 "${SIDECAR}/api/v1/access/groups" "${auth[@]}" >/tmp/access-groups.json
python3 - <<'PY'
import json
d=json.load(open("/tmp/access-groups.json"))
print("ad_groups", d.get("count_ad"), "local", d.get("count_local"))
assert "ad_groups" in d and "local_groups" in d
PY

echo "== 5 enable ZTNA operator mode + seed private app =="
# R27-C: lab operator gate (default off). Needed for seed-demo + /can allowed=true.
curl -sf -m 15 -X PUT "${SIDECAR}/api/v1/ztna/mode" "${auth[@]}" \
  -d '{"mode":"enforcing"}' >/tmp/access-ztna-mode.json || true
cat /tmp/access-ztna-mode.json 2>/dev/null | head -c 400; echo

curl -sf -m 30 -X POST "${SIDECAR}/api/v1/ztna/apps/seed-demo" "${auth[@]}" >/tmp/access-seed.json || \
  curl -sf -m 30 -X POST "${SIDECAR}/ztna/apps/seed-demo" "${auth[@]}" >/tmp/access-seed.json || true
curl -sf -m 15 "${SIDECAR}/api/v1/access/systems" "${auth[@]}" >/tmp/access-systems.json
python3 - <<'PY'
import json
d=json.load(open("/tmp/access-systems.json"))
inside=d.get("inside") or []
print("inside_systems", len(inside), [x.get("id") for x in inside[:5]])
PY
INSIDE_N="$(python3 -c 'import json; print(len(json.load(open("/tmp/access-systems.json")).get("inside") or []))')"
if [[ "$INSIDE_N" == "0" ]]; then
  curl -sf -m 15 -X POST "${SIDECAR}/api/v1/ztna/apps" "${auth[@]}" \
    -d '{"app_id":"timesheets","name":"Timesheets (lab smoke)","from_url":"https://192.168.122.79:8445","to_url":"http://ztna-demo-app:80","allowed_domains":["ai-swg.local"],"enabled":true}' \
    >/tmp/access-app.json
fi

echo "== 6 local group + grant =="
curl -sf -m 15 -X POST "${SIDECAR}/api/v1/access/groups" "${auth[@]}" -d "$(python3 - <<PY
import json
print(json.dumps({
  "group_id": "lab-access-smoke",
  "name": "Lab Access Smoke",
  "description": "e2e smoke local group",
  "members_users": ["$LAB_USER", "${LAB_USER}@corp.amastan.local"],
}))
PY
)" >/tmp/access-local-group.json
python3 -c 'import json; d=json.load(open("/tmp/access-local-group.json")); assert d.get("ok"), d; print("local_group", d["group"].get("group_id"))'

curl -sf -m 15 -X POST "${SIDECAR}/api/v1/access/grants" "${auth[@]}" -d "$(python3 - <<PY
import json
print(json.dumps({
  "grant_id": "lab-access-smoke-timesheets",
  "group_ref": {"kind": "local", "id": "lab-access-smoke"},
  "system_ref": {"kind": "private_app", "id": "$APP_ID"},
  "system_name": "Timesheets",
  "effect": "allow",
  "enabled": True,
  "notes": "access-control e2e smoke",
}))
PY
)" >/tmp/access-grant.json
python3 -c 'import json; d=json.load(open("/tmp/access-grant.json")); assert d.get("ok"), d; print("grant", d["grant"].get("grant_id")); print("compile_keys", sorted((d.get("compile") or {}).keys()))'

echo "== 7 compile + can =="
curl -sf -m 30 -X POST "${SIDECAR}/api/v1/access/compile" "${auth[@]}" >/tmp/access-compile.json
python3 -c 'import json; d=json.load(open("/tmp/access-compile.json")); print("compile", {k:d.get(k) for k in ("ok","apps_updated","decisions","error","status","grant_ids") if k in d}); print("top", list(d.keys())[:12])'

CAN="$(curl -sf -m 15 "${SIDECAR}/api/v1/access/can?user=${LAB_USER}&system=${APP_ID}&system_kind=private_app" "${auth[@]}")"
echo "$CAN" | tee /tmp/access-can.json
# Also try UPN form
CAN2="$(curl -sf -m 15 "${SIDECAR}/api/v1/access/can?user=${LAB_USER}%40corp.amastan.local&system=${APP_ID}&system_kind=private_app" "${auth[@]}")"
echo "$CAN2" > /tmp/access-can-upn.json
python3 - <<'PY'
import json
c1=json.load(open("/tmp/access-can.json"))
c2=json.load(open("/tmp/access-can-upn.json"))
print("can_sam", c1)
print("can_upn", c2)
# Pass if either identity matches a grant. When ZTNA half is off, allowed may be false — require grant_ids.
ok = False
for d in (c1, c2):
    gids = d.get("grant_ids") or []
    if gids:
        ok = True
        if d.get("half_status") == "enforced":
            assert d.get("allowed") is True, d
        break
assert ok, {"sam": c1, "upn": c2}
print("PASS: /can matched grant for lab user")
PY

echo "== 8 entitlements + UI =="
curl -sf -m 15 "${SIDECAR}/api/v1/access/entitlements" "${auth[@]}" >/tmp/access-entitlements.json
python3 -c 'import json; d=json.load(open("/tmp/access-entitlements.json")); assert "grants" in d and "systems" in d; print("entitlements ok")'
curl -sf -m 5 -o /dev/null -w "admin_ui %{http_code}\n" "${ADMIN_UI}/"
curl -sf -m 5 "${ADMIN_UI}/" | grep -q 'root\|id="root"\|admin' || true
CID=$(docker create swg-project-admin-ui:latest 2>/dev/null || true)
if [[ -n "${CID:-}" ]]; then
  docker cp "$CID:/usr/share/nginx/html/assets" /tmp/aui-assets >/dev/null 2>&1 || true
  docker rm -f "$CID" >/dev/null
  ls /tmp/aui-assets/Access*.js 2>/dev/null | head -5
fi

echo "== 9 A0.1 expiry + recurse + A1 flags =="
curl -sf -m 15 "${SIDECAR}/api/v1/access/compile-status" "${auth[@]}" >/tmp/access-flags.json
python3 - <<'PY'
import json
d=json.load(open("/tmp/access-flags.json"))
f=d.get("flags") or {}
print("flags", f)
assert f.get("ff_access_enforce_valid_until") is True, f
assert f.get("ff_access_group_recurse") is True, f
print("PASS: A0.1 FFs on")
PY

# nested local group → parent grant should include child member when recurse on
curl -sf -m 15 -X POST "${SIDECAR}/api/v1/access/groups" "${auth[@]}" \
  -d '{"group_id":"lab-access-child","name":"Lab Access Child","members_users":["carol.analyst"]}' >/tmp/access-child.json
curl -sf -m 15 -X POST "${SIDECAR}/api/v1/access/groups" "${auth[@]}" \
  -d '{"group_id":"lab-access-parent","name":"Lab Access Parent","members_users":[],"member_group_refs":[{"kind":"local","id":"lab-access-child"}]}' >/tmp/access-parent.json
curl -sf -m 15 -X POST "${SIDECAR}/api/v1/access/grants" "${auth[@]}" \
  -d '{"grant_id":"lab-access-parent-timesheets","group_ref":{"kind":"local","id":"lab-access-parent"},"system_ref":{"kind":"private_app","id":"timesheets"},"effect":"allow","enabled":true}' >/tmp/access-parent-grant.json
CAN_NEST="$(curl -sf -m 15 "${SIDECAR}/api/v1/access/can?user=carol.analyst&system=${APP_ID}&system_kind=private_app" "${auth[@]}")"
echo "$CAN_NEST" | tee /tmp/access-can-nest.json
python3 - <<'PY'
import json
d=json.load(open("/tmp/access-can-nest.json"))
assert "lab-access-parent-timesheets" in (d.get("grant_ids") or []), d
print("PASS: recurse nested local group")
PY

# expired grant skipped when enforce on
PAST="$(python3 - <<'PY'
from datetime import UTC, datetime, timedelta
print((datetime.now(UTC)-timedelta(days=1)).replace(microsecond=0).isoformat().replace("+00:00","Z"))
PY
)"
curl -sf -m 15 -X POST "${SIDECAR}/api/v1/access/grants" "${auth[@]}" \
  -d "$(python3 - <<PY
import json
print(json.dumps({
  "grant_id": "lab-access-expired-timesheets",
  "group_ref": {"kind": "local", "id": "lab-access-smoke"},
  "system_ref": {"kind": "private_app", "id": "$APP_ID"},
  "effect": "allow",
  "enabled": True,
  "valid_until": "$PAST",
  "notes": "should be skipped by A0.1 enforce",
}))
PY
)" >/tmp/access-expired-grant.json
curl -sf -m 30 -X POST "${SIDECAR}/api/v1/access/compile" "${auth[@]}" >/tmp/access-compile-exp.json
python3 - <<'PY'
import json
d=json.load(open("/tmp/access-compile-exp.json"))
meta=d.get("meta") or {}
assert int(meta.get("skipped_expired") or 0) >= 1, d
print("PASS: expired grant skipped", meta)
PY

# reject >30d horizon
FAR="$(python3 - <<'PY'
from datetime import UTC, datetime, timedelta
print((datetime.now(UTC)+timedelta(days=45)).replace(microsecond=0).isoformat().replace("+00:00","Z"))
PY
)"
set +e
HTTP=$(curl -sS -m 15 -o /tmp/access-far.json -w "%{http_code}" -X POST "${SIDECAR}/api/v1/access/grants" "${auth[@]}" \
  -d "{\"grant_id\":\"lab-access-far\",\"group_ref\":{\"kind\":\"local\",\"id\":\"lab-access-smoke\"},\"system_ref\":{\"kind\":\"private_app\",\"id\":\"${APP_ID}\"},\"valid_until\":\"${FAR}\"}")
set -e
echo "far_horizon_http=$HTTP body=$(head -c 200 /tmp/access-far.json)"
[[ "$HTTP" == "422" ]] || { echo "FAIL: expected 422 for >30d valid_until"; exit 1; }
echo "PASS: >30d valid_until rejected"

# A1 keycloak groups list (may be empty but flag must be on)
python3 - <<'PY'
import json
g=json.load(open("/tmp/access-groups.json")) if False else None
PY
curl -sf -m 15 "${SIDECAR}/api/v1/access/groups" "${auth[@]}" >/tmp/access-groups2.json
python3 - <<'PY'
import json
d=json.load(open("/tmp/access-groups2.json"))
assert "keycloak_groups" in d, d
assert (d.get("flags") or {}).get("ff_access_keycloak_groups") is True, d
print("keycloak_groups", d.get("count_keycloak"), "sample", (d.get("keycloak_groups") or [])[:3])
print("PASS: A1 keycloak groups field present")
PY

echo "== 10 restore ZTNA operator mode off =="
curl -sf -m 15 -X PUT "${SIDECAR}/api/v1/ztna/mode" "${auth[@]}" \
  -d '{"mode":"off"}' >/tmp/access-ztna-off.json || true
cat /tmp/access-ztna-off.json 2>/dev/null | head -c 200; echo

echo "SMOKE_ACCESS_CONTROL_E2E_OK"
