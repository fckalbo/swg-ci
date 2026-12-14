#!/usr/bin/env bash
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
signin="https://192.168.122.79:8445/.pomerium/sign_in?pomerium_redirect_uri=" + urllib.parse.quote(app, safe="")
ctx=ssl.create_default_context(); ctx.check_hostname=False; ctx.verify_mode=ssl.CERT_NONE
jar=http.cookiejar.CookieJar()
class NoRedir(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k): return None
opener=urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar), urllib.request.HTTPSHandler(context=ctx), NoRedir)

def req(url, data=None):
    headers={"User-Agent":"probe-ztna/1.0"}
    body=None
    if data is not None:
        body=urllib.parse.urlencode(data).encode(); headers["Content-Type"]="application/x-www-form-urlencoded"
    r=urllib.request.Request(url, data=body, headers=headers)
    try:
        resp=opener.open(r, timeout=30)
        return resp.getcode(), resp.geturl(), resp.read(), dict(resp.headers)
    except urllib.error.HTTPError as e:
        return e.code, getattr(e,"url",url) or url, e.read(), dict(e.headers)

def follow(start, data=None, limit=20):
    url=start; body=b""; code=0; hdrs={}
    for i in range(limit):
        code, final, body, hdrs = req(url, data=data); data=None
        loc=hdrs.get("Location") or hdrs.get("location")
        print(f"HOP{i} {code} {(url[:100])} -> {(loc or '')[:110]}")
        if code in (301,302,303,307,308) and loc:
            url=urllib.parse.urljoin(url, loc); continue
        return code, url, body, hdrs
    return code, url, body, hdrs

print("START", signin)
code,url,body,hdrs=follow(signin)
html=body.decode("utf-8","replace")
assert 'name="username"' in html, html[:500]
action=re.search(r'<form[^>]+action="([^"]+)"', html, re.I).group(1).replace("&amp;","&")
action=urllib.parse.urljoin(url, action)
fields={"username":user,"password":password}
for m in re.finditer(r'<input[^>]+type="hidden"[^>]*>', html, re.I):
    tag=m.group(0); nm=re.search(r'name="([^"]+)"', tag, re.I); val=re.search(r'value="([^"]*)"', tag, re.I)
    if nm: fields[nm.group(1)] = val.group(1) if val else ""
code,url,body,hdrs=follow(action, data=fields)
text=body.decode("utf-8","replace")
print("LAND", code, url)
print("TITLE", (re.search(r"<title>([^<]+)", text, re.I) or type("x",(object,),{"group":lambda*a:""})()).group(1)[:80])
snip=re.sub(r"\s+"," ", re.sub(r"<[^>]+>"," ", text))[:350]
print("SNIP", snip)
low=text.lower()
if any(x in low for x in ("hostname","i am","whoami","name:")) and "user info" not in low:
    outcome="open"
elif any(x in low for x in ("access denied","forbidden","unauthorized","403")) or code in (401,403):
    outcome="deny"
elif "user info dashboard" in low:
    outcome="dashboard"
else:
    outcome="unknown"
print("OUTCOME", user, outcome)
# second GET /
code2,url2,body2,_=follow(app, limit=8)
text2=body2.decode("utf-8","replace")
print("APP_AGAIN", code2, url2, (re.search(r"<title>([^<]+)", text2, re.I) or type("x",(object,),{"group":lambda*a:""})()).group(1)[:60])
print("APP_SNIP", re.sub(r"\s+"," ", re.sub(r"<[^>]+>"," ", text2))[:250])
PY
