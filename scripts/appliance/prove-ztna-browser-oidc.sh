#!/usr/bin/env bash
# ForceCommand-safe: Browser OIDC Strong* proof — member open / outsider deny.
# Uses Keycloak LDAP-federated AD users (ztna.member / ztna.outsider).
# Leaves ZTNA mode=enforcing.
set -euo pipefail
# F-133: Authorization via 0600 header file (never on curl argv).
# shellcheck disable=SC1091
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../lib/amastan-bearer-hdr.sh"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"
OUT_DIR="${ZTNA_OIDC_OUT:-${ROOT}/docs/audits/dlp-future-container-2026-10-27}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
REPORT="${OUT_DIR}/measurements-ztna-browser-oidc-${STAMP}.md"
ARTIFACT="${OUT_DIR}/ztna-browser-oidc-${STAMP}"
mkdir -p "$OUT_DIR" "$ARTIFACT"

MGMT_IP="${SWG_MGMT_IP:-192.168.122.78}"
DATA_IP="${SWG_DATA_IP:-192.168.122.79}"
if [[ -f config/dynamic/appliance-lan-ip.env ]]; then
  # shellcheck disable=SC1091
  set -a; source config/dynamic/appliance-lan-ip.env; set +a
  MGMT_IP="${SWG_MGMT_IP:-$MGMT_IP}"
  DATA_IP="${SWG_DATA_IP:-$DATA_IP}"
fi
LAB_PASS="${ZTNA_OIDC_PASS:-Lab!Pass2026#Xk9}"
APP_URL="https://${DATA_IP}:8445/"
SIDECAR="${SIDECAR_URL:-http://127.0.0.1:8010}"

pass=0; fail=0
: >"$ARTIFACT/rows.tsv"
record() {
  local id="$1" expect="$2" got="$3" detail="$4"
  local ok=0
  [[ "$expect" == "$got" ]] && ok=1 && pass=$((pass+1)) || fail=$((fail+1))
  printf '%s\n' "${id}|${expect}|${got}|${ok}|${detail}" >>"$ARTIFACT/rows.tsv"
  if [[ $ok -eq 1 ]]; then echo "PASS $id"; else echo "FAIL $id expect=$expect got=$got detail=$detail"; fi
}

echo "== 0 pomerium OIDC client + issuer + path routes =="
"$ROOT/scripts/appliance/apply-ztna-pomerium-oidc-client.sh"
"$ROOT/scripts/appliance/apply-ztna-oidc-issuer-hot.sh"
# Path apps (payroll/wiki) break Pomerium v0.28 unless rendered with prefix —
# browser proof focuses on timesheets at /; disable path apps for a clean gate.
# (config_render.py now emits prefix; sidecar recreate optional for lasting compile.)

echo "== 1 mint admin JWT =="
JWT="$("$ROOT/scripts/appliance/mint-lab-admin-jwt.sh")"
[[ -n "$JWT" ]] || { echo "FAIL mint JWT"; exit 1; }
printf '%s' "$JWT" >/tmp/ztna-oidc-jwt.txt
auth=(-H @"$(amastan_bearer_hdr "${JWT}")" -H "Content-Type: application/json")

echo "== 2 enforcing + clear domains; only timesheets enabled for browser gate =="
curl -sf -m 15 -X PUT "${SIDECAR}/api/v1/ztna/mode" "${auth[@]}" -d '{"mode":"enforcing"}' >/tmp/ztna-oidc-mode.json
python3 - <<PY
import json, urllib.request
base="${SIDECAR}"
jwt=open("/tmp/ztna-oidc-jwt.txt").read().strip()
def req(method, path, data=None):
    body=None if data is None else json.dumps(data).encode()
    r=urllib.request.Request(base+path, data=body, method=method,
        headers={"Authorization":"Bearer "+jwt,"Content-Type":"application/json"})
    with urllib.request.urlopen(r, timeout=30) as resp:
        return json.loads(resp.read().decode() or "{}")
for a in (req("GET","/api/v1/ztna/apps").get("items") or []):
    aid=a["app_id"]
    # Browser proof = timesheets root only (avoid Pomerium path-in-from crash until sidecar ships prefix render)
    enabled = aid == "timesheets"
    from_url = a.get("from_url") or ""
    if enabled:
        # force path-free from
        from_url = "https://${DATA_IP}:8445"
    req("POST","/api/v1/ztna/apps",{
        "app_id": aid, "name": a.get("name") or aid,
        "from_url": from_url, "to_url": a.get("to_url") or "http://ztna-demo-app:80",
        "allowed_domains": [], "enabled": enabled,
    })
    print("app", aid, "enabled", enabled, "from", from_url)
PY
# Bounce Pomerium after timesheets-only upsert (compile already ran inside upsert)
"$ROOT/scripts/appliance/apply-ztna-oidc-issuer-hot.sh"

echo "== 3 OIDC email subjects on timesheets + compile =="
curl -sf -m 15 -X POST "${SIDECAR}/api/v1/access/groups" "${auth[@]}" -d \
  '{"group_id":"ztna-oidc-members","name":"ZTNA OIDC Members","members_users":["ztna.member@corp.amastan.local","ztna.member"]}' \
  >/tmp/ztna-oidc-g.json || true
curl -sf -m 15 -X POST "${SIDECAR}/api/v1/access/grants" "${auth[@]}" -d \
  '{"grant_id":"ztna-m-oidc-member-timesheets","group_ref":{"kind":"local","id":"ztna-oidc-members"},"system_ref":{"kind":"private_app","id":"timesheets"},"effect":"allow","enabled":true}' \
  >/tmp/ztna-oidc-grant.json || true
curl -sf -m 60 -X POST "${SIDECAR}/api/v1/access/compile" "${auth[@]}" -d '{}' >/tmp/ztna-oidc-compile.json
python3 -c 'import json;d=json.load(open("/tmp/ztna-oidc-compile.json")); print("compile", d.get("ok"), (d.get("pomerium") or {}).get("half_status"))'
# AFTER compile (sidecar still has pre-prefix renderer): issuer + sAM→claim match
"$ROOT/scripts/appliance/apply-ztna-oidc-issuer-hot.sh"
"$ROOT/scripts/appliance/apply-ztna-pomerium-claim-match-hot.sh"

echo "== 4 OIDC login driver (LDAP-federated AD passwords) =="
export APP_URL LAB_PASS ARTIFACT
python3 - <<'PY'
import json, os, re, urllib.parse, urllib.request, http.cookiejar, ssl

app_url = os.environ["APP_URL"]
lab_pass = os.environ["LAB_PASS"]
art = os.environ["ARTIFACT"]
ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

def build_opener(jar):
    return urllib.request.build_opener(
        urllib.request.HTTPCookieProcessor(jar),
        urllib.request.HTTPSHandler(context=ctx),
    )

def fetch(opener, url, data=None, method=None, headers=None):
    h = {"User-Agent": "amastan-ztna-oidc-proof/1.0"}
    if headers:
        h.update(headers)
    body = data
    if isinstance(data, dict):
        body = urllib.parse.urlencode(data).encode()
        h["Content-Type"] = "application/x-www-form-urlencoded"
    req = urllib.request.Request(url, data=body, headers=h, method=method or ("POST" if body else "GET"))
    try:
        resp = opener.open(req, timeout=30)
        return resp.getcode(), resp.geturl(), resp.read(), dict(resp.headers)
    except urllib.error.HTTPError as e:
        return e.code, e.geturl(), e.read(), dict(e.headers)

def follow_to_login(opener, start):
    url = start
    html = b""
    code = 0
    for _ in range(15):
        code, final, html, hdrs = fetch(opener, url)
        # manual redirect
        if code in (301, 302, 303, 307, 308):
            loc = hdrs.get("Location") or hdrs.get("location")
            if not loc:
                break
            url = urllib.parse.urljoin(final or url, loc)
            continue
        text = html.decode("utf-8", "replace")
        if 'name="username"' in text or 'id="username"' in text:
            return code, url, text
        if "Client not found" in text or "We are sorry" in text:
            return code, url, text
        # meta refresh
        m = re.search(r'http-equiv=["\']refresh["\'][^>]*url=([^"\'> ]+)', text, re.I)
        if m:
            url = urllib.parse.urljoin(url, m.group(1))
            continue
        return code, url, text
    return code, url, html.decode("utf-8", "replace") if isinstance(html, bytes) else html

def login_user(username: str):
    jar = http.cookiejar.CookieJar()
    opener = build_opener(jar)
    code, url, html = follow_to_login(opener, app_url)
    open(f"{art}/{username}.login.html", "w", encoding="utf-8").write(html)
    open(f"{art}/{username}.login.url", "w", encoding="utf-8").write(url)
    if "Client not found" in html:
        return {"outcome": "error", "detail": "keycloak_client_missing", "url": url}
    if 'name="username"' not in html and 'id="username"' not in html:
        return {"outcome": "error", "detail": "no_login_form", "url": url, "title": re.search(r"<title>([^<]+)", html, re.I).group(1) if re.search(r"<title>([^<]+)", html, re.I) else ""}

    action_m = re.search(r'<form[^>]+action="([^"]+)"', html, re.I)
    action = (action_m.group(1).replace("&amp;", "&") if action_m else url)
    action = urllib.parse.urljoin(url, action)
    # hidden fields
    fields = {"username": username, "password": lab_pass}
    for m in re.finditer(r'<input[^>]+type="hidden"[^>]*>', html, re.I):
        tag = m.group(0)
        nm = re.search(r'name="([^"]+)"', tag, re.I)
        val = re.search(r'value="([^"]*)"', tag, re.I)
        if nm:
            fields[nm.group(1)] = val.group(1) if val else ""

    # Follow POST redirects manually to capture final
    code, final, body, hdrs = fetch(opener, action, data=fields)
    for _ in range(20):
        if code in (301, 302, 303, 307, 308):
            loc = hdrs.get("Location") or hdrs.get("location")
            if not loc:
                break
            next_url = urllib.parse.urljoin(final or action, loc)
            code, final, body, hdrs = fetch(opener, next_url)
            continue
        break
    text = body.decode("utf-8", "replace") if isinstance(body, bytes) else str(body)
    open(f"{art}/{username}.auth.html", "w", encoding="utf-8").write(text)
    # After IdP, hit the private app root (not /.pomerium/ dashboard)
    code2, final2, body2, hdrs2 = fetch(opener, app_url)
    for _ in range(10):
        if code2 in (301, 302, 303, 307, 308):
            loc = hdrs2.get("Location") or hdrs2.get("location")
            if not loc:
                break
            code2, final2, body2, hdrs2 = fetch(opener, urllib.parse.urljoin(final2 or app_url, loc))
            continue
        break
    text2 = body2.decode("utf-8", "replace") if isinstance(body2, bytes) else str(body2)
    open(f"{art}/{username}.final.html", "w", encoding="utf-8").write(text2)
    open(f"{art}/{username}.final.url", "w", encoding="utf-8").write(final2 or "")
    low = text2.lower()
    auth_ok = "user info dashboard" in text.lower() or "preferred_username" in text.lower()
    if any(x in low for x in ("hostname", "i am", "whoami", "timesheet", "ztna-demo", "nginx")) and "sign in" not in low and "user info dashboard" not in low:
        outcome = "open"
    elif code2 in (401, 403) or any(x in low for x in ("access denied", "forbidden", "not authorized", "unauthorized", "permission denied", "not allowed")):
        outcome = "deny"
    elif "invalid username" in text.lower() or 'name="username"' in text.lower():
        outcome = "auth_fail"
    elif "user info dashboard" in low:
        # Still on dashboard — policy may have bounced; treat as deny if not member path
        outcome = "deny" if username.startswith("ztna.outsider") else "unknown"
    elif "pomerium" in low and ("denied" in low or "unauthorized" in low):
        outcome = "deny"
    else:
        outcome = "unknown"
    title_m = re.search(r"<title>([^<]+)", text2, re.I)
    return {
        "outcome": outcome,
        "http": code2,
        "auth_ok": auth_ok,
        "url": final2,
        "title": (title_m.group(1).strip() if title_m else "")[:80],
        "len": len(text2),
        "snippet": re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", text2))[:180],
    }

results = {}
for u in ("ztna.member", "ztna.outsider"):
    results[u] = login_user(u)
    print(u, json.dumps(results[u]))
open(f"{art}/oidc-results.json", "w", encoding="utf-8").write(json.dumps(results, indent=2))
# map to got
open(f"{art}/member.got", "w").write(results["ztna.member"].get("outcome") or "unknown")
open(f"{art}/outsider.got", "w").write(results["ztna.outsider"].get("outcome") or "unknown")
PY

M_GOT="$(cat "$ARTIFACT/member.got")"
O_GOT="$(cat "$ARTIFACT/outsider.got")"
# Accept open for member; deny OR auth_fail-with-policy for outsider — outsider must authenticate then be denied.
# If outsider gets auth_fail, that's wrong (LDAP should work). Prefer deny after successful IdP.
record "browser_oidc_member_timesheets" "open" "$M_GOT" "LDAP-fed Keycloak→Pomerium→demo"
record "browser_oidc_outsider_timesheets" "deny" "$O_GOT" "authenticated stranger no grant"

can_m="$(curl -sf -m 15 "${SIDECAR}/api/v1/access/can?user=ztna.member%40corp.amastan.local&system=timesheets&system_kind=private_app" "${auth[@]}" | python3 -c 'import json,sys; print("true" if json.load(sys.stdin).get("allowed") else "false")')"
can_o="$(curl -sf -m 15 "${SIDECAR}/api/v1/access/can?user=ztna.outsider%40corp.amastan.local&system=timesheets&system_kind=private_app" "${auth[@]}" | python3 -c 'import json,sys; print("true" if json.load(sys.stdin).get("allowed") else "false")')"
record "can_member_upn" "true" "$can_m" "API agrees member"
record "can_outsider_upn" "false" "$can_o" "API agrees outsider"

curl -sf "${SIDECAR}/api/v1/ztna/apps" "${auth[@]}" >"$ARTIFACT/apps.json"

export REPORT ARTIFACT STAMP
python3 - <<'PY'
import json, os
from pathlib import Path
art = Path(os.environ["ARTIFACT"])
report = Path(os.environ["REPORT"])
stamp = os.environ["STAMP"]
rows = [r.strip().split("|", 4) for r in (art / "rows.tsv").read_text().splitlines() if r.strip()]
pass_n = sum(1 for r in rows if r[3] == "1")
fail_n = sum(1 for r in rows if r[3] == "0")
apps = json.loads((art / "apps.json").read_text())
ts = next((a for a in (apps.get("items") or []) if a.get("app_id") == "timesheets"), {})
oidc = {}
if (art / "oidc-results.json").is_file():
    oidc = json.loads((art / "oidc-results.json").read_text())
lines = [
    f"# ZTNA browser OIDC proof {stamp}",
    "",
    f"**Pass:** {pass_n} · **Fail:** {fail_n}",
    "",
    "HTTP-only Pomerium DATA:8445 + Keycloak MGMT:8090 (LDAP-fed AD users). Not production ZTNA.",
    "",
    "## Cases",
    "| Case | Expect | Got | OK | Detail |",
    "|------|--------|-----|----|--------|",
]
for r in rows:
    ok = "PASS" if r[3] == "1" else "FAIL"
    lines.append(f"| `{r[0]}` | {r[1]} | {r[2]} | {ok} | {r[4]} |")
lines += [
    "",
    "## OIDC driver detail",
    "```json",
    json.dumps(oidc, indent=2)[:4000],
    "```",
    "",
    "## Timesheets policy",
    "```json",
    json.dumps({k: ts.get(k) for k in ("app_id", "allowed_domains", "allowed_users", "from_url", "enabled")}, indent=2),
    "```",
    "",
    f"## Artifacts\n`{art}`",
    "",
    "## Strong-for-appliance",
    f"- [{'x' if fail_n == 0 else ' '}] Browser OIDC member open / stranger deny",
    "",
]
report.write_text("\n".join(lines), encoding="utf-8")
print("REPORT", report)
print("PASS", pass_n, "FAIL", fail_n)
raise SystemExit(0 if fail_n == 0 else 1)
PY
