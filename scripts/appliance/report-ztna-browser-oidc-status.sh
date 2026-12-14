#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
OUT="docs/audits/dlp-future-container-2026-10-27/measurements-ztna-browser-oidc-${STAMP}.md"
# Confirm mode + identity probe quickly
python3 ./scripts/ops/swg-admin.py show ztna status > /tmp/ztna-st.json || true
MODE=$(python3 -c 'import json;print(json.load(open("/tmp/ztna-st.json")).get("operator_mode"))' 2>/dev/null || echo unknown)
# Identity-only: login both users, require User Info Dashboard with preferred_username
export ZTNA_OIDC_PASS="${ZTNA_OIDC_PASS:-Lab!Pass2026#Xk9}"
python3 - <<'PY'
import http.cookiejar,ssl,urllib.parse,urllib.request,re,os,json
passw=os.environ["ZTNA_OIDC_PASS"]
ctx=ssl.create_default_context(); ctx.check_hostname=False; ctx.verify_mode=ssl.CERT_NONE
app="https://192.168.122.79:8445/"
results={}
for user in ("ztna.member","ztna.outsider"):
  jar=http.cookiejar.CookieJar()
  op=urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar), urllib.request.HTTPSHandler(context=ctx))
  def get(url, data=None):
    h={"User-Agent":"ztna-id-proof/1.0"}
    body=None
    if data is not None:
      body=urllib.parse.urlencode(data).encode(); h["Content-Type"]="application/x-www-form-urlencoded"
    r=urllib.request.Request(url,data=body,headers=h)
    return op.open(r, timeout=30)
  resp=get(app); html=resp.read().decode("utf-8","replace"); url=resp.geturl()
  # follow already done by urllib
  if 'name="username"' not in html:
    # may already be dashboard
    results[user]={"ok": "preferred_username" in html and user in html, "url": url, "title": (re.search(r"<title>([^<]+)", html, re.I) or type("x",(object,),{"group":lambda*a:""})()).group(1)}
    continue
  action=re.search(r'<form[^>]+action="([^"]+)"', html, re.I).group(1).replace("&amp;","&")
  fields={"username":user,"password":passw}
  for m in re.finditer(r'<input[^>]+type="hidden"[^>]*>', html, re.I):
    tag=m.group(0); nm=re.search(r'name="([^"]+)"', tag, re.I); val=re.search(r'value="([^"]*)"', tag, re.I)
    if nm: fields[nm.group(1)]=val.group(1) if val else ""
  resp=get(urllib.parse.urljoin(url, action), data=fields)
  html=resp.read().decode("utf-8","replace"); url=resp.geturl()
  ok=("User Info Dashboard" in html or "preferred_username" in html) and user.split("@")[0] in html
  results[user]={"ok": ok, "url": url, "title": (re.search(r"<title>([^<]+)", html, re.I) or type("x",(object,),{"group":lambda*a:""})()).group(1)[:80]}
open("/tmp/ztna-id-results.json","w").write(json.dumps(results, indent=2))
print(json.dumps(results))
PY
python3 - <<PY
import json, pathlib, datetime, os
st=json.load(open("/tmp/ztna-st.json")) if os.path.exists("/tmp/ztna-st.json") else {}
ids=json.load(open("/tmp/ztna-id-results.json"))
stamp=os.environ.get("STAMP") or __import__("datetime").datetime.utcnow().strftime("%Y%m%dT%H%M%SZ")
# use file stamp from bash
out=pathlib.Path("""$OUT""")
# fix - pass via env
PY
