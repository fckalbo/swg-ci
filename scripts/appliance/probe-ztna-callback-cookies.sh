#!/usr/bin/env bash
# ForceCommand-safe: trace Set-Cookie through auth-split OIDC until loop or whoami.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"
USER="${1:-ztna.member}"
PASS="${ZTNA_OIDC_PASS:-Lab!Pass2026#Xk9}"
export USER PASS
python3 - <<'PY'
import http.cookiejar, ssl, urllib.parse, urllib.request, re, os
user=os.environ["USER"]; password=os.environ["PASS"]
app="https://192.168.122.79:8445/"
ctx=ssl.create_default_context(); ctx.check_hostname=False; ctx.verify_mode=ssl.CERT_NONE
jar=http.cookiejar.CookieJar()
class NR(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*a,**k): return None
op=urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar), urllib.request.HTTPSHandler(context=ctx), NR)

def one(url, data=None):
    h={"User-Agent":"cb-probe/1.0"}
    body=None
    if data is not None:
        body=urllib.parse.urlencode(data).encode(); h["Content-Type"]="application/x-www-form-urlencoded"
    req=urllib.request.Request(url, data=body, headers=h)
    try:
        r=op.open(req, timeout=30)
        return r.status, dict(r.headers), r.read(), r.geturl()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read(), url

url=app; data=None
seen=set()
for i in range(20):
    code, hdrs, body, final = one(url, data=data)
    data=None
    loc=hdrs.get("Location") or hdrs.get("location")
    # collect all set-cookie variants
    sc = []
    for k,v in hdrs.items():
        if k.lower()=="set-cookie":
            sc.append(v[:200])
    print(f"\n=== HOP{i} code={code} ===")
    print("REQ", url[:180])
    print("LOC", (loc or "")[:220])
    for s in sc:
        print("SET-COOKIE", s)
    print("JAR", [(c.name, c.path) for c in jar])
    html=body.decode("utf-8","replace") if body else ""
    if 'name="username"' in html:
        action=re.search(r'<form[^>]+action="([^"]+)"', html, re.I).group(1).replace("&amp;","&")
        action=urllib.parse.urljoin(url, action)
        fields={"username":user,"password":password}
        for m in re.finditer(r'<input[^>]+type="hidden"[^>]*>', html, re.I):
            tag=m.group(0); nm=re.search(r'name="([^"]+)"', tag, re.I); val=re.search(r'value="([^"]*)"', tag, re.I)
            if nm: fields[nm.group(1)]=val.group(1) if val else ""
        print("POST LOGIN")
        url=action; data=fields; continue
    if code not in (301,302,303,307,308) or not loc:
        print("STOP title", (re.search(r"<title>([^<]+)", html, re.I) or type("x",(object,),{"group":lambda*a:""})()).group(1)[:60])
        print("SNIP", re.sub(r"\s+"," ", re.sub(r"<[^>]+>"," ", html))[:250])
        break
    nxt=urllib.parse.urljoin(url, loc)
    key=(code, url[:80], loc[:80])
    if key in seen:
        print("LOOP DETECTED")
        break
    seen.add(key)
    url=nxt
print("\nFINAL COOKIES", [(c.name, c.value[:40]+"...", c.domain, c.path, c.secure) for c in jar])
PY
