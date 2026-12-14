#!/usr/bin/env bash
# ForceCommand-safe: trace OIDC hops under hostname-split (auth vs app Host).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"; cd "$ROOT"
USER="${1:-ztna.member}"; PASS="${ZTNA_OIDC_PASS:-Lab!Pass2026#Xk9}"
DATA_IP="${SWG_DATA_IP:-192.168.122.79}"
AUTH_HOST="ztna-auth.lab"
APP_HOST="ztna-app.lab"
export USER PASS DATA_IP AUTH_HOST APP_HOST
python3 - <<'PY'
import http.cookiejar, ssl, urllib.parse, urllib.request, re, os, http.client, socket
user=os.environ["USER"]; password=os.environ["PASS"]
data_ip=os.environ["DATA_IP"]; auth_host=os.environ["AUTH_HOST"]; app_host=os.environ["APP_HOST"]
app=f"https://{app_host}:8445/"
RESOLVE={auth_host: data_ip, app_host: data_ip}
ctx=ssl.create_default_context(); ctx.check_hostname=False; ctx.verify_mode=ssl.CERT_NONE
jar=http.cookiejar.CookieJar()
class NR(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*a,**k): return None
class ResolvedHTTPSConnection(http.client.HTTPSConnection):
    def connect(self):
        host=self.host; ip=RESOLVE.get(host, host)
        sock=socket.create_connection((ip, self.port), self.timeout)
        self.sock=ctx.wrap_socket(sock, server_hostname=host)
class ResolvedHTTPSHandler(urllib.request.HTTPSHandler):
    def https_open(self, req):
        return self.do_open(ResolvedHTTPSConnection, req)
op=urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar), ResolvedHTTPSHandler(context=ctx), NR)

def one(url, data=None):
    h={"User-Agent":"cb-full/1.0"}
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
for i in range(14):
    code, hdrs, body, final = one(url, data=data); data=None
    loc=hdrs.get("Location") or hdrs.get("location") or ""
    print(f"HOP{i} code={code} host={urllib.parse.urlparse(url).hostname} loc_host={urllib.parse.urlparse(loc).hostname if loc else ''} req_len={len(url)}")
    interesting = "callback" in loc or "callback" in url or "sign_in" in url or "pomerium_session" in loc
    if interesting:
        print("FULL_LOC", loc[:300])
        target = loc or url
        qs=urllib.parse.parse_qs(urllib.parse.urlparse(target).query)
        print("QS_KEYS", sorted(qs.keys()))
        for k in ("pomerium_signature","pomerium_session_encrypted","pomerium_redirect_uri"):
            if k in qs: print(k, "len", len(qs[k][0]), "prefix", qs[k][0][:40])
    sc=[v for k,v in hdrs.items() if k.lower()=="set-cookie"]
    for s in sc:
        name=s.split("=",1)[0]
        print("SET-COOKIE-NAME", name, "has_session", name=="_amastan_ztna")
    html=body.decode("utf-8","replace") if body else ""
    if 'name="username"' in html:
        action=re.search(r'<form[^>]+action="([^"]+)"', html, re.I).group(1).replace("&amp;","&")
        fields={"username":user,"password":password}
        for m in re.finditer(r'<input[^>]+type="hidden"[^>]*>', html, re.I):
            tag=m.group(0); nm=re.search(r'name="([^"]+)"', tag, re.I); val=re.search(r'value="([^"]*)"', tag, re.I)
            if nm: fields[nm.group(1)]=val.group(1) if val else ""
        url=urllib.parse.urljoin(url, action); data=fields; continue
    if code not in (301,302,303,307,308) or not loc:
        print("BODY_SNIP", re.sub(r"\s+"," ", re.sub(r"<[^>]+>"," ", html))[:180])
        break
    url=urllib.parse.urljoin(url, loc)
print("jar", [(c.name, c.domain) for c in jar])
PY
echo '== logs =='
docker logs --tail 80 "$(docker ps --format '{{.Names}}' | grep pomerium | head -1)" 2>&1 | grep -iE 'callback|session|error|deny|user=|allow-why|authorize' | tail -40
