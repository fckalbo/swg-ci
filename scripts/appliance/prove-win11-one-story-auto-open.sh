#!/usr/bin/env bash
# ForceCommand-safe: WIN11 enrolled principal → proxy.block → One Story auto_opened.
# Uses live endpoint registry os_user/hostname/device_id when present; else lab fallbacks.
set -euo pipefail
# F-133: Authorization via 0600 header file (never on curl argv).
# shellcheck disable=SC1091
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../lib/amastan-bearer-hdr.sh"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"
OUT_DIR="${ONE_STORY_OUT:-${ROOT}/docs/audits/dlp-future-container-2026-10-27}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
ARTIFACT="${OUT_DIR}/win11-one-story-${STAMP}"
REPORT="${OUT_DIR}/measurements-win11-one-story-auto-open-${STAMP}.md"
mkdir -p "$ARTIFACT"
SIDECAR="${SIDECAR_URL:-http://127.0.0.1:8010}"
BLOCK_HOST="${WIN11_BLOCK_HOST:-freewebcounter.com}"
JWT_KEY="${JWT_PRIVATE_KEY_PATH:-$ROOT/config/jwt/private.pem}"

echo "== 0 ensure correlator =="
export FF_CORRELATOR_ENABLED="${FF_CORRELATOR_ENABLED:-true}"
# Soft: if correlator already on, skip recreate
JWT="$("$ROOT/scripts/appliance/mint-lab-admin-jwt.sh")"
printf '%s' "$JWT" >/tmp/win11-os-jwt.txt
auth=(-H @"$(amastan_bearer_hdr "${JWT}")" -H "Content-Type: application/json")

echo "== 1 resolve WIN11 endpoint principal =="
curl -sf -m 20 "${SIDECAR}/admin/endpoints?limit=50" "${auth[@]}" | tee "$ARTIFACT/endpoints.json" >/dev/null
export ARTIFACT BLOCK_HOST
python3 - <<'PY'
import json, os, re
from pathlib import Path
art = Path(os.environ["ARTIFACT"])
data = json.loads((art / "endpoints.json").read_text())
items = data.get("items") or data.get("endpoints") or data if isinstance(data, list) else data.get("items") or []
if isinstance(data, dict) and not items:
    items = data.get("live") or data.get("rows") or []
pick = None
for it in items:
    hn = str(it.get("hostname") or "").upper()
    os_name = str(it.get("os") or (it.get("telemetry") or {}).get("os") or "").lower()
    if "WIN11" in hn or "windows" in os_name or "win" in os_name:
        if str(it.get("status") or "").lower() in ("active", "live", "enrolled", ""):
            pick = it
            if "WIN11" in hn:
                break
if not pick and items:
    # any enrolled with os_user
    for it in items:
        if it.get("os_user") or it.get("device_id"):
            pick = it
            break
person = None
device_id = None
hostname = None
if pick:
    person = (pick.get("os_user") or "").strip() or None
    device_id = str(pick.get("device_id") or "").strip() or None
    hostname = (pick.get("hostname") or "").strip() or None
# Lab fallbacks when WIN11 offline
if not person:
    person = os.environ.get("WIN11_PERSON") or "CORP\\Administrateur"
if not device_id:
    device_id = os.environ.get("WIN11_DEVICE_ID") or "win11-lab-proof-device"
if not hostname:
    hostname = os.environ.get("WIN11_HOSTNAME") or "WIN11-01"
# Prefer UPN-ish for auto-open when os_user is DOMAIN\user — also keep raw
meta = {
    "person": person,
    "device_id": device_id,
    "hostname": hostname,
    "from_registry": bool(pick),
    "endpoint": {k: pick.get(k) for k in ("device_id","hostname","os_user","status","last_seen") if pick} if pick else None,
}
(art / "win11-principal.json").write_text(json.dumps(meta, indent=2))
print(json.dumps(meta, indent=2))
PY

PERSON="$(python3 -c 'import json; print(json.load(open("'"$ARTIFACT"'/win11-principal.json"))["person"])')"
DEVICE_ID="$(python3 -c 'import json; print(json.load(open("'"$ARTIFACT"'/win11-principal.json"))["device_id"])')"
HOSTNAME="$(python3 -c 'import json; print(json.load(open("'"$ARTIFACT"'/win11-principal.json"))["hostname"])')"
# JWT sub must not be envoy-wasm — use a stable principal form
# Convert DOMAIN\user → DOMAIN/user for argv safety, then back in payload
PERSON_SUB="$(python3 -c 'import json; p=json.load(open("'"$ARTIFACT"'/win11-principal.json"))["person"]; print(p.replace("\\\\","/").replace("\\","/"))')"

echo "== 2 mint classify JWT sub=${PERSON_SUB} =="
CLF="$(python3 "${ROOT}/scripts/identity/generate_jwt.py" \
  --sub "${PERSON_SUB}" --tenant_id global --roles service \
  --audience swg-classify --private_key_path "${JWT_KEY}" 2>/dev/null | tail -n1)"
[[ -n "${CLF}" ]] || { echo "FAIL: classify JWT"; exit 1; }

echo "== 3 clear throttle + POST /classify block =="
docker exec swg-project-redis-master-1 redis-cli --no-auth-warning DEL \
  "proxy:case_emit:global:${BLOCK_HOST}" >/dev/null 2>&1 || true

curl -sS -o "$ARTIFACT/classify.json" -w 'classify_http=%{http_code}\n' \
  -H @"$(amastan_bearer_hdr "${CLF}")" \
  -H "Content-Type: application/json" \
  -H "X-Amastan-Device-Id: ${DEVICE_ID}" \
  -d "{\"url\":\"http://${BLOCK_HOST}/\",\"method\":\"GET\",\"channel\":\"web\"}" \
  "${SIDECAR}/classify" || true
cat "$ARTIFACT/classify.json"; echo

# Wait for correlator poll
FOUND=0
for i in 1 2 3 4 5 6 7 8 9 10; do
  sleep 1
  curl -sf -m 15 "${SIDECAR}/api/v1/cases?limit=40" "${auth[@]}" >"$ARTIFACT/cases-poll.json" || true
  if python3 - <<PY
import json, sys
from pathlib import Path
art=Path("$ARTIFACT")
d=json.loads((art/"cases-poll.json").read_text())
items=d.get("items") or []
want_host="${BLOCK_HOST}".lower()
meta=json.load(open(art/"win11-principal.json"))
person_raw=meta["person"]
device_id=meta["device_id"]
found=None
for it in items:
    c=it.get("case") if isinstance(it.get("case"), dict) else it
    hosts=[h.lower() for h in (c.get("hosts") or [])]
    tl=c.get("timeline") or []
    has_block=any(e.get("kind")=="proxy.block" for e in tl)
    if not has_block or not c.get("auto_opened"):
        continue
    if want_host in hosts or (c.get("device_id") or "") == device_id or (c.get("person") or "") == person_raw:
        found=c
        break
if found:
    (art/"found-case.json").write_text(json.dumps(found, indent=2, default=str))
    print("FOUND", found.get("case_id"), "auto_opened", found.get("auto_opened"), "person", found.get("person_principal") or found.get("person"))
    sys.exit(0)
print("wait", i, "cases", len(items))
sys.exit(1)
PY
  then
    FOUND=1
    break
  fi
done
[[ "$FOUND" == "1" ]] || echo "WARN: case not found after poll"

echo "== 4 assert auto_opened =="
export ARTIFACT REPORT STAMP BLOCK_HOST PERSON DEVICE_ID HOSTNAME
python3 - <<'PY'
import json, os, sys
from pathlib import Path
art=Path(os.environ["ARTIFACT"]); report=Path(os.environ["REPORT"]); stamp=os.environ["STAMP"]
found_path=art/"found-case.json"
rows=[]
def rec(i, expect, got, detail):
    rows.append((i, expect, got, detail, expect==got))
if not found_path.is_file():
    # fallback: seed path honesty — still report fail for live classify
    rec("live_proxy_block_case", "found", "missing", "classify emit / correlator")
    rec("auto_opened", "true", "false", "no case")
else:
    c=json.loads(found_path.read_text())
    rec("live_proxy_block_case", "found", "found", c.get("case_id") or "")
    rec("auto_opened", "true", "true" if c.get("auto_opened") else "false", c.get("auto_open_reason") or "")
    prin=c.get("person_principal") or c.get("person") or ""
    rec("person_present", "true", "true" if prin else "false", prin)
    hosts=[h.lower() for h in (c.get("hosts") or [])]
    rec("host_matched", "true", "true" if os.environ["BLOCK_HOST"].lower() in hosts else "false", ",".join(hosts[:5]))
pass_n=sum(1 for r in rows if r[4]); fail_n=len(rows)-pass_n
meta=json.loads((art/"win11-principal.json").read_text())
lines=[
  f"# WIN11 → One Story auto-open {stamp}", "",
  f"**Pass:** {pass_n} · **Fail:** {fail_n}", "",
  f"Principal `{meta.get('person')}` device `{meta.get('device_id')}` host `{meta.get('hostname')}` "
  f"(registry={'yes' if meta.get('from_registry') else 'fallback'}).",
  f"Block host `{os.environ['BLOCK_HOST']}` via POST /classify (not envoy-wasm sub).", "",
  "## Cases",
  "| Case | Expect | Got | Detail |",
  "|------|--------|-----|--------|",
]
for r in rows:
  ok="PASS" if r[4] else "FAIL"
  lines.append(f"| `{r[0]}` | {r[1]} | {r[2]} | {ok}: {r[3]} |")
lines += ["", f"## Artifacts\n`{art}`", "",
  "## Strong-for-appliance",
  f"- [{'x' if fail_n==0 else ' '}] WIN11 principal auto-opens One Story on proxy.block", "",
  "Honesty: classify JWT carries the enrolled Windows principal because Envoy Wasm "
  "service sub is filtered out of person — proves auto-open wiring, not that every "
  "browser hop already stamps UPN (ff_2 everyday login still Partial).", ""]
report.write_text("\n".join(lines), encoding="utf-8")
print("REPORT", report)
print("PASS", pass_n, "FAIL", fail_n)
for r in rows:
  print(("PASS" if r[4] else "FAIL"), r[0])
raise SystemExit(0 if fail_n==0 else 1)
PY
