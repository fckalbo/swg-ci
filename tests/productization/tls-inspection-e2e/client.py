"""E2E client: PROXY v1 + CONNECT through Envoy, then TLS that must be the bump's.

Then the block page's appeal as a browser does it (argv[3]: the appliance's data address in this
harness): the form's action and fields are read from the page, and the form is posted to that
action through the proxy.
"""
import json
import socket
import ssl
import sys
import time
import urllib.parse
import urllib.request
from html.parser import HTMLParser

HOST, PORT = sys.argv[1], int(sys.argv[2])
DATA_ADDR = sys.argv[3]
CLIENT_IP = "10.9.8.7"


def connect():
    for _ in range(40):
        try:
            return socket.create_connection((HOST, PORT), timeout=20)
        except OSError:
            time.sleep(0.5)
    return socket.create_connection((HOST, PORT), timeout=20)


def tunnel(target):
    s = connect()
    s.sendall(f"PROXY TCP4 {CLIENT_IP} 10.0.3.15 40000 80\r\n".encode())
    s.sendall(f"CONNECT {target}:443 HTTP/1.1\r\nHost: {target}:443\r\n\r\n".encode())
    head = b""
    while b"\r\n\r\n" not in head:
        chunk = s.recv(1)
        if not chunk:
            raise SystemExit(f"CONNECT {target}: connection closed after {head!r}")
        head += chunk
    status = head.split(b"\r\n", 1)[0]
    assert b" 200" in status, f"CONNECT {target}: {status!r}"
    ctx = ssl.create_default_context(cafile="/bump-ca.crt")
    return ctx.wrap_socket(s, server_hostname=target)


def get(t, host, path):
    t.sendall(f"GET {path} HTTP/1.1\r\nHost: {host}\r\nX-Amastan-Client-IP: 6.6.6.6\r\nConnection: close\r\n\r\n".encode())
    data = b""
    while True:
        c = t.recv(65536)
        if not c:
            break
        data += c
    head, _, body = data.partition(b"\r\n\r\n")
    return head.split(b"\r\n", 1)[0].decode(), body.decode("utf-8", "replace")


def via_proxy(method, url, headers=(), body=b""):
    """One plain-HTTP request through the proxy, as a browser sends it: absolute URL, Host from the URL."""
    s = connect()
    s.sendall(f"PROXY TCP4 {CLIENT_IP} 10.0.3.15 40000 80\r\n".encode())
    head = [f"{method} {url} HTTP/1.1", f"Host: {urllib.parse.urlsplit(url).netloc}", "Connection: close"]
    head += [f"{k}: {v}" for k, v in headers]
    if body:
        head.append(f"Content-Length: {len(body)}")
    s.sendall(("\r\n".join(head) + "\r\n\r\n").encode() + body)
    data = b""
    while True:
        c = s.recv(65536)
        if not c:
            break
        data += c
    s.close()
    top, _, answer = data.partition(b"\r\n\r\n")
    return top.split(b"\r\n", 1)[0].decode(), answer.decode("utf-8", "replace")


class Form(HTMLParser):
    """The first form of a page: its action, its method and its hidden fields."""

    def __init__(self):
        super().__init__()
        self.action, self.method, self.fields, self._done = None, "", {}, False

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "form" and self.action is None:
            self.action, self.method = a.get("action", ""), (a.get("method") or "get").lower()
        elif tag == "input" and self.action is not None and not self._done and a.get("type") == "hidden":
            self.fields[a.get("name", "")] = a.get("value", "")

    def handle_endtag(self, tag):
        if tag == "form":
            self._done = True


def seen():
    return json.load(urllib.request.urlopen("http://sidecar-a:8000/seen", timeout=10))


# Everything must be listening before the first CONNECT (a missing sidecar is a 503).
for _ in range(60):
    try:
        urllib.request.urlopen("http://sidecar-a:8000/ready", timeout=2).read()
        socket.create_connection(("site.test", 443), timeout=2).close()
        break
    except OSError:
        time.sleep(0.5)
else:
    raise SystemExit("fake sidecar or site never came up")

# Envoy resolves tls-bump every 2 s; give the first tunnel a few tries.
for attempt in range(15):
    try:
        t = tunnel("site.test")
        break
    except AssertionError:
        if attempt == 14:
            raise
        time.sleep(1)
issuer = dict(x[0] for x in t.getpeercert()["issuer"])["commonName"]
assert issuer == "e2e-appliance-ca", f"site.test certificate issued by {issuer}, not the appliance CA"
status, body = get(t, "site.test", "/hello")
assert " 200" in status and "hello from site" in body, (status, body[:200])
print("ok: inspected GET https://site.test/hello -> 200 via bump certificate")

status, body = get(tunnel("site.test"), "site.test", "/headers")
hdrs = {k.lower(): v for k, v in json.loads(body).items()}
leaked = [h for h in hdrs if h.startswith("x-amastan") or h in ("x-forwarded-for", "x-forwarded-proto")]
assert not leaked, f"headers reached the site: {leaked}"
print("ok: no x-amastan-* or x-forwarded-* headers reach the site")

status, body = get(tunnel("blocked.test"), "blocked.test", "/")
assert " 403" in status and "E2E BLOCKED" in body, (status, body[:200])
print("ok: blocked HTTPS site shows the block page inside the tunnel")

# The appeal, as a browser does it. The form comes from the block page just fetched through the proxy.
form = Form()
form.feed(body)
assert form.method == "post" and form.action, f"no POST form on the block page: {body[:300]}"
action = urllib.parse.urlsplit(form.action)
assert (action.scheme, action.hostname, action.path) == ("http", DATA_ADDR, "/appeal"), \
    f"the block page posts appeals to {form.action!r}, not the appliance's data address {DATA_ADDR}"
assert set(form.fields) == {"url", "appeal_token", "csrf_token"} and form.fields["url"].startswith("https://blocked.test/"), form.fields
# An http:// action: the browser hands it to its proxy (never a loopback address, which it keeps to itself).
payload = urllib.parse.urlencode({**form.fields, "reason": "e2e: needed for work"}).encode()
browser = [("Origin", "https://blocked.test"), ("Content-Type", "application/x-www-form-urlencoded"),
           ("X-Amastan-Client-IP", "6.6.6.6")]
status, answer = via_proxy("POST", form.action, browser, payload)
assert " 200" in status and "E2E APPEAL RECEIVED" in answer, f"the appeal did not reach the sidecar's appeal route: {status} {answer[:200]}"
got = [s for s in seen() if s["method"] == "APPEAL"]
assert len(got) == 1 and got[0]["accepted"] and got[0]["url"] == form.fields["url"], got
assert got[0]["host"].split(":")[0] == DATA_ADDR and got[0]["origin"] == "https://blocked.test", got
assert got[0]["reason"] == "e2e: needed for work" and not got[0]["amastan_headers"], got
# The filter passed it without asking for a verdict (the appeal exemption), for that host and path only.
assert not [s for s in seen() if s["method"] == "POST" and "/appeal" in s["url"]], \
    f"the appeal POST was classified, not exempted: {[s for s in seen() if '/appeal' in s['url']]}"
print(f"ok: the block page's form (action {form.action}) posted through the proxy reaches the sidecar's appeal route, token accepted")

# The same form posted to the blocked site's own /appeal (what an empty appeal address gives): the
# filter asks for a verdict like any request to that site, and the appeal never arrives.
page = Form()
page.feed(get(tunnel("blocked.test"), "blocked.test", "/")[1])
status, answer = via_proxy("POST", "http://blocked.test/appeal", browser, urllib.parse.urlencode(page.fields).encode())
assert " 403" in status and "E2E BLOCKED" in answer, (status, answer[:200])
assert len([s for s in seen() if s["method"] == "APPEAL"]) == 1, "an appeal posted to the blocked site reached the sidecar"
print("ok: an appeal posted to the blocked site's own /appeal is answered with the block page again")

# GET of the appeal address: not exempted (only the form's POST is). It is classified like any URL and,
# allowed here, reaches the sidecar's GET /appeal, which only says to use the form.
status, answer = via_proxy("GET", f"http://{DATA_ADDR}/appeal")
classified = [s for s in seen() if s["method"] == "GET" and s["url"].startswith(f"http://{DATA_ADDR}/appeal")]
assert classified, f"GET /appeal on the data address was not classified: {status}"
assert " 200" in status and "Use the block page form" in answer, (status, answer[:200])
print("ok: GET of the appeal address is classified (no exemption) and, when allowed, answered by the sidecar's GET /appeal")

# Nothing else on the appliance's data address is reachable through the proxy.
status, answer = via_proxy("GET", f"http://{DATA_ADDR}/")
assert " 403" in status, f"GET http://{DATA_ADDR}/ through the proxy: {status} {answer[:200]}"
status, answer = via_proxy("POST", f"http://{DATA_ADDR}/admin/appeals", browser, payload)
assert " 403" in status, f"POST http://{DATA_ADDR}/admin/appeals through the proxy: {status} {answer[:200]}"
print("ok: other requests to the appliance's data address through the proxy are refused (403)")

seen = json.load(urllib.request.urlopen("http://sidecar-a:8000/seen", timeout=10))
inner = [s for s in seen if s["method"] == "GET" and s["url"].startswith("https://site.test/hello")]
assert inner, f"inner request not classified with its https URL: {seen}"
assert inner[0]["client_ip"] == CLIENT_IP, f"client IP {inner[0]['client_ip']!r}, want {CLIENT_IP} (not the spoofed header)"
print("ok: inner request classified as https://site.test/hello for client", CLIENT_IP)

status, body = get(tunnel("site.test"), "site.test", "/bad.exe")
assert " 403" in status and "download blocked" in body, (status, body[:200])
print("ok: infected HTTPS download replaced by the block answer (block mode)")
status, body = get(tunnel("site.test"), "site.test", "/good.exe")
assert " 200" in status and "MZ clean" in body, (status, body[:120])
seen = json.load(urllib.request.urlopen("http://sidecar-a:8000/seen", timeout=10))
assert sum(1 for s in seen if s["method"] == "SCAN") >= 2, "downloads were not sent to /scan/file"
print("ok: clean HTTPS download passes after a scan")

# DLP (detect and alert): a chunked text upload inside an inspected tunnel reaches the
# stream tap. Envoy's HTTP/1 codec drops "Transfer-Encoding: chunked" before the Wasm
# filter sees the headers (rc18: chunked uploads were never tapped).
t = tunnel("site.test")
payload = b"Customer export\nVisa 4111 1111 1111 1111\n" + b"x" * 2000
t.sendall(b"POST /upload HTTP/1.1\r\nHost: site.test\r\nContent-Type: text/plain\r\n"
          b"Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
          + f"{len(payload):x}\r\n".encode() + payload + b"\r\n0\r\n\r\n")
data = b""
while True:
    c = t.recv(65536)
    if not c:
        break
    data += c
assert b" 200" in data.split(b"\r\n", 1)[0], data[:200]
for _ in range(20):
    seen = json.load(urllib.request.urlopen("http://sidecar-a:8000/seen", timeout=10))
    taps = [s for s in seen if s["method"] == "TAP" and s["url"].startswith("https://site.test/upload")]
    if taps:
        break
    time.sleep(0.5)
assert taps, f"chunked HTTPS upload was not tapped for DLP: {[s for s in seen if s['method'] in ('POST', 'TAP')]}"
assert taps[0]["path"].startswith("/dlp/tap/enqueue"), taps[0]["path"]
assert "4111 1111 1111 1111" in taps[0]["chunk"], taps[0]["chunk"][:80]
print("ok: chunked HTTPS upload tapped for DLP on the alert-only stream path")
