#!/usr/bin/env bash
# ForceCommand-safe: after hostname-split, prove member→whoami open / outsider→deny.
# Authenticate: ztna-auth.lab:8445 · App: ztna-app.lab:8445 (same DATA IP; Host selects service).
set -euo pipefail
# F-133: Authorization via 0600 header file (never on curl argv).
# shellcheck disable=SC1091
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../lib/amastan-bearer-hdr.sh"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"
OUT_DIR="${ZTNA_OIDC_OUT:-${ROOT}/docs/audits/dlp-future-container-2026-10-27}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
ARTIFACT="${OUT_DIR}/ztna-app-proxy-${STAMP}"
REPORT="${OUT_DIR}/measurements-ztna-app-proxy-oidc-${STAMP}.md"
mkdir -p "$ARTIFACT"
DATA_IP="${SWG_DATA_IP:-192.168.122.79}"
AUTH_HOST="ztna-auth.lab"
APP_HOST="ztna-app.lab"
APP_URL="https://${APP_HOST}:8445/"
LAB_PASS="${ZTNA_OIDC_PASS:-Lab!Pass2026#Xk9}"
SIDECAR="${SIDECAR_URL:-http://127.0.0.1:8010}"
export DATA_IP AUTH_HOST APP_HOST APP_URL

echo "== 0 hostname-split apply =="
"$ROOT/scripts/appliance/apply-ztna-hostname-split-hot.sh"

echo "== 1 ensure timesheets-only + empty domains + compile + hostname split =="
JWT="$("$ROOT/scripts/appliance/mint-lab-admin-jwt.sh")"
printf '%s' "$JWT" >/tmp/ztna-proxy-jwt.txt
auth=(-H @"$(amastan_bearer_hdr "${JWT}")" -H "Content-Type: application/json")
curl -sf -m 15 -X PUT "${SIDECAR}/api/v1/ztna/mode" "${auth[@]}" -d '{"mode":"enforcing"}' >/dev/null
python3 - <<PY
import json, urllib.request
base="${SIDECAR}"; jwt=open("/tmp/ztna-proxy-jwt.txt").read().strip()
app_from="https://${APP_HOST}:8445"
def req(method, path, data=None):
    body=None if data is None else json.dumps(data).encode()
    r=urllib.request.Request(base+path, data=body, method=method,
        headers={"Authorization":"Bearer "+jwt,"Content-Type":"application/json"})
    with urllib.request.urlopen(r, timeout=30) as resp:
        return json.loads(resp.read().decode() or "{}")
for a in (req("GET","/api/v1/ztna/apps").get("items") or []):
    aid=a["app_id"]; enabled = aid=="timesheets"
    from_url = app_from if enabled else (a.get("from_url") or f"{app_from}/{aid}")
    req("POST","/api/v1/ztna/apps",{
        "app_id": aid, "name": a.get("name") or aid,
        "from_url": from_url, "to_url": a.get("to_url") or "http://ztna-demo-app:80",
        "allowed_domains": [], "enabled": enabled,
    })
    print("app", aid, "enabled", enabled, "from", from_url)
PY
curl -sf -m 15 -X POST "${SIDECAR}/api/v1/access/groups" "${auth[@]}" -d \
  '{"group_id":"ztna-oidc-members","name":"ZTNA OIDC Members","members_users":["ztna.member@corp.amastan.local","ztna.member"]}' >/dev/null || true
curl -sf -m 15 -X POST "${SIDECAR}/api/v1/access/grants" "${auth[@]}" -d \
  '{"grant_id":"ztna-m-oidc-member-timesheets","group_ref":{"kind":"local","id":"ztna-oidc-members"},"system_ref":{"kind":"private_app","id":"timesheets"},"effect":"allow","enabled":true}' >/dev/null || true
curl -sf -m 60 -X POST "${SIDECAR}/api/v1/access/compile" "${auth[@]}" -d '{}' >/tmp/ztna-proxy-compile.json
# compile overwrote YAML — re-apply hostname split + claims
"$ROOT/scripts/appliance/apply-ztna-hostname-split-hot.sh"

echo "== 2 OIDC app proxy login (Host→IP resolve) =="
export APP_URL LAB_PASS ARTIFACT DATA_IP AUTH_HOST APP_HOST
python3 - <<'PY'
import http.cookiejar, ssl, urllib.parse, urllib.request, re, os, json, http.client, socket

app = os.environ["APP_URL"]
lab_pass = os.environ["LAB_PASS"]
art = os.environ["ARTIFACT"]
data_ip = os.environ["DATA_IP"]
auth_host = os.environ["AUTH_HOST"]
app_host = os.environ["APP_HOST"]
# Map lab hostnames → DATA IP (no /etc/hosts needed)
RESOLVE = {auth_host: data_ip, app_host: data_ip}

ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE

class NoRedir(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None

class ResolvedHTTPSConnection(http.client.HTTPSConnection):
    def connect(self):
        host = self.host
        ip = RESOLVE.get(host, host)
        sock = socket.create_connection((ip, self.port), self.timeout)
        if self._tunnel_host:
            self.sock = sock
            self._tunnel()
        self.sock = ctx.wrap_socket(sock, server_hostname=host)

class ResolvedHTTPSHandler(urllib.request.HTTPSHandler):
    def https_open(self, req):
        return self.do_open(ResolvedHTTPSConnection, req)

def opener(jar):
    return urllib.request.build_opener(
        urllib.request.HTTPCookieProcessor(jar),
        ResolvedHTTPSHandler(context=ctx),
        NoRedir,
    )

def fetch(op, url, data=None):
    h = {"User-Agent": "ztna-app-proxy-proof/1.0"}
    body = None
    if data is not None:
        body = urllib.parse.urlencode(data).encode()
        h["Content-Type"] = "application/x-www-form-urlencoded"
    req = urllib.request.Request(url, data=body, headers=h)
    try:
        r = op.open(req, timeout=30)
        return r.getcode(), r.geturl(), r.read(), dict(r.headers)
    except urllib.error.HTTPError as e:
        return e.code, getattr(e, "url", url) or url, e.read(), dict(e.headers)

def follow(op, start, data=None, limit=25):
    url = start
    body = b""; code = 0; hdrs = {}
    hops = []
    for i in range(limit):
        code, final, body, hdrs = fetch(op, url, data=data)
        data = None
        loc = hdrs.get("Location") or hdrs.get("location")
        hops.append({"i": i, "code": code, "url": url[:160], "loc": (loc or "")[:160]})
        if code in (301, 302, 303, 307, 308) and loc:
            url = urllib.parse.urljoin(url, loc)
            continue
        return code, url, body, hdrs, hops
    return code, url, body, hdrs, hops

def classify(text: str, code: int, url: str) -> str:
    low = text.lower()
    if any(x in low for x in ("hostname", "i am", "whoami", "name:", "remoteaddr")) and "user info" not in low and "sign in" not in low:
        return "open"
    if code in (401, 403) or any(x in low for x in ("access denied", "forbidden", "unauthorized", "not allowed", "permission denied")):
        return "deny"
    if "user info dashboard" in low:
        return "dashboard"
    if 'name="username"' in low or "sign in to" in low:
        return "login"
    if code == 400 or "bad request" in low:
        return "error"
    return "unknown"

results = {}
for user in ("ztna.member", "ztna.outsider"):
    jar = http.cookiejar.CookieJar()
    op = opener(jar)
    code, url, body, hdrs, hops = follow(op, app)
    html = body.decode("utf-8", "replace")
    if 'name="username"' in html:
        action = re.search(r'<form[^>]+action="([^"]+)"', html, re.I).group(1).replace("&amp;", "&")
        action = urllib.parse.urljoin(url, action)
        fields = {"username": user, "password": lab_pass}
        for m in re.finditer(r'<input[^>]+type="hidden"[^>]*>', html, re.I):
            tag = m.group(0)
            nm = re.search(r'name="([^"]+)"', tag, re.I)
            val = re.search(r'value="([^"]*)"', tag, re.I)
            if nm:
                fields[nm.group(1)] = val.group(1) if val else ""
        code, url, body, hdrs, hops2 = follow(op, action, data=fields)
        hops.extend(hops2)
        html = body.decode("utf-8", "replace")
    outcome = classify(html, code, url)
    if outcome in ("dashboard", "login", "unknown", "error"):
        code2, url2, body2, hdrs2, hops3 = follow(op, app)
        hops.extend(hops3)
        html2 = body2.decode("utf-8", "replace")
        outcome2 = classify(html2, code2, url2)
        if outcome2 in ("open", "deny"):
            code, url, html, outcome = code2, url2, html2, outcome2
        else:
            html = html2
            code, url, outcome = code2, url2, outcome2
    open(f"{art}/{user}.final.html", "w", encoding="utf-8").write(html)
    open(f"{art}/{user}.final.url", "w", encoding="utf-8").write(url)
    open(f"{art}/{user}.hops.json", "w", encoding="utf-8").write(json.dumps(hops, indent=2))
    cookies = [(c.name, c.domain, c.path) for c in jar]
    results[user] = {
        "outcome": outcome,
        "http": code,
        "url": url,
        "title": ((re.search(r"<title>([^<]+)", html, re.I) or type("x", (), {"group": lambda *a: ""})()).group(1) or "")[:80],
        "cookies": cookies,
        "snippet": re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", html))[:220],
        "has_session_cookie": any(c.name == "_amastan_ztna" for c in jar),
    }
    print(user, json.dumps(results[user], indent=2)[:500])

open(f"{art}/results.json", "w", encoding="utf-8").write(json.dumps(results, indent=2))
open(f"{art}/member.got", "w").write(results["ztna.member"]["outcome"])
open(f"{art}/outsider.got", "w").write(results["ztna.outsider"]["outcome"])
PY

M="$(cat "$ARTIFACT/member.got")"
O="$(cat "$ARTIFACT/outsider.got")"
pass=0; fail=0
record() {
  local id="$1" expect="$2" got="$3" detail="$4"
  if [[ "$expect" == "$got" ]]; then echo "PASS $id"; pass=$((pass+1)); else echo "FAIL $id expect=$expect got=$got ($detail)"; fail=$((fail+1)); fi
  echo "$id|$expect|$got|$detail" >>"$ARTIFACT/rows.tsv"
}
: >"$ARTIFACT/rows.tsv"
record "app_proxy_member_open" "open" "$M" "whoami after OIDC"
record "app_proxy_outsider_deny" "deny" "$O" "authenticated stranger"

can_m="$(curl -sf -m 15 "${SIDECAR}/api/v1/access/can?user=ztna.member&system=timesheets&system_kind=private_app" "${auth[@]}" | python3 -c 'import json,sys; print("true" if json.load(sys.stdin).get("allowed") else "false")')"
can_o="$(curl -sf -m 15 "${SIDECAR}/api/v1/access/can?user=ztna.outsider&system=timesheets&system_kind=private_app" "${auth[@]}" | python3 -c 'import json,sys; print("true" if json.load(sys.stdin).get("allowed") else "false")')"
record "can_member" "true" "$can_m" "API"
record "can_outsider" "false" "$can_o" "API"

export REPORT ARTIFACT STAMP pass fail AUTH_HOST APP_HOST
python3 - <<'PY'
import json, os
from pathlib import Path
art=Path(os.environ["ARTIFACT"]); report=Path(os.environ["REPORT"]); stamp=os.environ["STAMP"]
rows=[r.strip().split("|",3) for r in (art/"rows.tsv").read_text().splitlines() if r.strip()]
res=json.loads((art/"results.json").read_text())
pass_n=sum(1 for r in rows if r[1]==r[2]); fail_n=len(rows)-pass_n
auth_h=os.environ["AUTH_HOST"]; app_h=os.environ["APP_HOST"]
lines=[
  f"# ZTNA app-proxy OIDC proof {stamp}", "",
  f"**Pass:** {pass_n} · **Fail:** {fail_n}", "",
  f"Authenticate `{auth_h}:8445` · App `{app_h}:8445` (hostname split) · Keycloak LDAP-fed AD users.", "",
  "## Cases",
  "| Case | Expect | Got | Detail |",
  "|------|--------|-----|--------|",
]
for r in rows:
  ok="PASS" if r[1]==r[2] else "FAIL"
  lines.append(f"| `{r[0]}` | {r[1]} | {r[2]} | {ok}: {r[3]} |")
lines += ["", "## Driver detail", "```json", json.dumps(res, indent=2)[:5000], "```", "",
  f"## Artifacts\n`{art}`", "",
  "## Strong-for-appliance",
  f"- [{'x' if fail_n==0 else ' '}] Browser OIDC app member open / stranger deny", ""]
report.write_text("\n".join(lines), encoding="utf-8")
print("REPORT", report)
print("PASS", pass_n, "FAIL", fail_n)
raise SystemExit(0 if fail_n==0 else 1)
PY
