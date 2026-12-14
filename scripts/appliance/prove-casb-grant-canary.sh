#!/usr/bin/env bash
# ForceCommand-safe: CASB grant + canary → half_status=enforced (Strong* Access Outside).
# Leaves FF_CASB_* on for lab demo (not Community-off restore).
set -euo pipefail
# F-133: Authorization via 0600 header file (never on curl argv).
# shellcheck disable=SC1091
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../lib/amastan-bearer-hdr.sh"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"
OUT_DIR="${CASB_CANARY_OUT:-${ROOT}/docs/audits/dlp-future-container-2026-10-27}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
ARTIFACT="${OUT_DIR}/casb-grant-canary-${STAMP}"
REPORT="${OUT_DIR}/measurements-casb-grant-canary-${STAMP}.md"
mkdir -p "$ARTIFACT"
SIDECAR="${SIDECAR_URL:-http://127.0.0.1:8010}"
# Must NOT be a CASB_AI_SAFE_HOST — AI-safe path bypasses grant gating when AI FF is off.
RULE_ID="${CASB_PROOF_RULE_ID:-workday-finance-view}"
HOST="${CASB_PROOF_HOST:-workday.com}"
MEMBER="${CASB_PROOF_MEMBER:-ztna.member@corp.amastan.local}"
GROUP_ID="${CASB_PROOF_GROUP:-casb-canary-finance}"
GRANT_ID="${CASB_PROOF_GRANT:-casb-m-finance-workday}"

JWT="$("$ROOT/scripts/appliance/mint-lab-admin-jwt.sh")"
printf '%s' "$JWT" >/tmp/casb-canary-jwt.txt
auth=(-H @"$(amastan_bearer_hdr "${JWT}")" -H "Content-Type: application/json")

echo "== 0 enable CASB FF + enforce mode =="
export FF_CASB_ENABLED=true
export FF_CASB_ACCESS_ENFORCE=true
export CASB_ACCESS_MODE=enforce
export FF_CORRELATOR_ENABLED="${FF_CORRELATOR_ENABLED:-true}"
NEED_RECREATE=1
if curl -sf -m 10 "${SIDECAR}/api/v1/security/casb/status" "${auth[@]}" >"$ARTIFACT/status-probe.json" 2>/dev/null; then
  if python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); sys.exit(0 if d.get("ff_casb_enabled") and d.get("ff_casb_access_enforce") and str(d.get("casb_access_mode","")).lower()=="enforce" else 1)' "$ARTIFACT/status-probe.json"; then
    NEED_RECREATE=0
    echo "flags already live — skip sidecar-recreate"
  fi
fi
if [[ "$NEED_RECREATE" == "1" ]]; then
  ./scripts/appliance/sidecar-recreate.sh
  curl -sf -m 15 "${SIDECAR}/ready" >/dev/null
fi

echo "== 1 status before grant =="
curl -sf -m 15 "${SIDECAR}/api/v1/security/casb/status" "${auth[@]}" | tee "$ARTIFACT/status-before.json"
python3 - <<PY
import json
d=json.load(open("$ARTIFACT/status-before.json"))
assert d.get("ff_casb_enabled") is True, d
assert d.get("ff_casb_access_enforce") is True, d
assert str(d.get("casb_access_mode") or "").lower() == "enforce", d
print("flags ok; half=", d.get("half_status"), "canary=", d.get("access_canary"))
PY
# Drop stale AI-host gated allowlist so canary picks the non-AI rule
curl -sf -m 15 -X POST "${SIDECAR}/api/v1/access/grants" "${auth[@]}" -d \
  '{"grant_id":"casb-m-finance-chatgpt","group_ref":{"kind":"local","id":"casb-canary-finance"},"system_ref":{"kind":"casb_app","id":"chatgpt-finance-view"},"effect":"allow","enabled":false}' \
  >/dev/null || true

echo "== 2 upsert grant-gated CASB app-rule =="
curl -sf -m 15 -X PUT "${SIDECAR}/api/v1/policy/casb/app-rule" "${auth[@]}" \
  -d "{\"host\":\"${HOST}\",\"action\":\"allow_view\",\"rule_id\":\"${RULE_ID}\"}" \
  | tee "$ARTIFACT/rule.json"

echo "== 3 local group + grant → casb_app:${RULE_ID} =="
curl -sf -m 15 -X POST "${SIDECAR}/api/v1/access/groups" "${auth[@]}" -d \
  "{\"group_id\":\"${GROUP_ID}\",\"name\":\"CASB canary Finance\",\"members_users\":[\"${MEMBER}\",\"ztna.member\"]}" \
  >/tmp/casb-group.json || true
curl -sf -m 15 -X POST "${SIDECAR}/api/v1/access/grants" "${auth[@]}" -d \
  "{\"grant_id\":\"${GRANT_ID}\",\"group_ref\":{\"kind\":\"local\",\"id\":\"${GROUP_ID}\"},\"system_ref\":{\"kind\":\"casb_app\",\"id\":\"${RULE_ID}\"},\"effect\":\"allow\",\"enabled\":true}" \
  | tee "$ARTIFACT/grant.json"

echo "== 4 compile (stamp access_allow_users) =="
curl -sf -m 60 -X POST "${SIDECAR}/api/v1/access/compile" "${auth[@]}" -d '{}' \
  | tee "$ARTIFACT/compile.json"
python3 - <<PY
import json
d=json.load(open("$ARTIFACT/compile.json"))
print("casb half after compile", (d.get("casb") or {}).get("half_status"))
print("would_casb", d.get("would_casb_apps") or d.get("casb"))
PY

echo "== 5 decide in vs out =="
curl -sf -m 15 -X POST "${SIDECAR}/api/v1/policy/casb" "${auth[@]}" \
  -d "{\"host\":\"${HOST}\",\"path\":\"/\",\"method\":\"GET\",\"user\":\"${MEMBER}\"}" \
  | tee "$ARTIFACT/decide-in.json"
curl -sf -m 15 -X POST "${SIDECAR}/api/v1/policy/casb" "${auth[@]}" \
  -d "{\"host\":\"${HOST}\",\"path\":\"/\",\"method\":\"GET\",\"user\":\"__amastan_canary_out__@invalid.example\"}" \
  | tee "$ARTIFACT/decide-out.json"

echo "== 6 status + canary =="
curl -sf -m 15 "${SIDECAR}/api/v1/security/casb/status" "${auth[@]}" | tee "$ARTIFACT/status-after.json"
curl -sf -m 15 "${SIDECAR}/api/v1/access/status" "${auth[@]}" 2>/dev/null | tee "$ARTIFACT/access-status.json" || true

export ARTIFACT REPORT STAMP MEMBER HOST RULE_ID
python3 - <<'PY'
import json, os
from pathlib import Path
art=Path(os.environ["ARTIFACT"]); report=Path(os.environ["REPORT"]); stamp=os.environ["STAMP"]
st=json.loads((art/"status-after.json").read_text())
din=json.loads((art/"decide-in.json").read_text())
dout=json.loads((art/"decide-out.json").read_text())
canary=st.get("access_canary") or {}
half=st.get("half_status")
rows=[]
def rec(i, expect, got, detail):
    rows.append((i, expect, got, detail, expect==got))
rec("half_status_enforced", "enforced", half, "async_half_casb after canary")
rec("canary_passed", "true", "true" if canary.get("passed") else "false", str(canary.get("reason")))
rec("decide_in_not_denied", "true", "true" if not din.get("grant_denied") else "false", din.get("action"))
rec("decide_out_denied_or_differs", "true",
    "true" if (dout.get("grant_denied") or (din.get("action")!=dout.get("action"))) else "false",
    f"in={din.get('action')} out={dout.get('action')} denied={dout.get('grant_denied')}")
pass_n=sum(1 for r in rows if r[4]); fail_n=len(rows)-pass_n
lines=[
  f"# CASB grant + canary proof {stamp}", "",
  f"**Pass:** {pass_n} · **Fail:** {fail_n}", "",
  f"Rule `{os.environ['RULE_ID']}` host `{os.environ['HOST']}` member `{os.environ['MEMBER']}`.",
  "FF_CASB_ENABLED + FF_CASB_ACCESS_ENFORCE + CASB_ACCESS_MODE=enforce.", "",
  "## Cases",
  "| Case | Expect | Got | Detail |",
  "|------|--------|-----|--------|",
]
for r in rows:
  ok="PASS" if r[4] else "FAIL"
  lines.append(f"| `{r[0]}` | {r[1]} | {r[2]} | {ok}: {r[3]} |")
lines += ["", "## Canary", "```json", json.dumps(canary, indent=2)[:2000], "```", "",
  f"## Artifacts\n`{art}`", "",
  "## Strong-for-appliance",
  f"- [{'x' if fail_n==0 else ' '}] CASB Outside canary-backed enforced", ""]
report.write_text("\n".join(lines), encoding="utf-8")
(art/"rows.tsv").write_text("\n".join(f"{a}|{b}|{c}|{d}" for a,b,c,d,_ in rows)+"\n")
print("REPORT", report)
print("PASS", pass_n, "FAIL", fail_n)
for r in rows:
  print(("PASS" if r[4] else "FAIL"), r[0], r[1], "→", r[2])
raise SystemExit(0 if fail_n==0 else 1)
PY
