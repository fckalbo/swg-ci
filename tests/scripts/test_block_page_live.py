"""W2-PF4 (F-015 on a real box), live: every view of a blocked site gets a block page in the browser's
language, a fresh appeal token each time, and the filter's short text only when the sidecar cannot answer.

What the Wave 2 proof saw through the proxy: the first view of a feed-blocked site got the sidecar's page,
every later view (and every view of a site blocked by hand, once its block was cached) a 163-byte English
fragment from the filter. Here, through the real rendered envoy-standard on amastan/envoy:dev with the
committed Wasm filter (config/my_wasm_filter.wasm), as shipped (enforce on, TLS inspection off) plus one
Envoy with enforce off (the filter's own block list answers):

- the same blocked host asked with fr, ar, en, fr: four 403 pages, each in its language, four tokens;
- a cached block keeps its reason (the sidecar's ``decided_by``) and the filter's record id is the reference;
- two PCs, French and Arabic, alternating on one cached-blocked host: each gets its own language and token;
- static paths and a WebSocket upgrade on a cached-blocked host: 403 with the page, the origin sees nothing;
- the sidecar cannot build the page, then is down: the filter's own page, valid HTML in the browser's
  language, no form and no appeal promise; fail closed (503) for a host it knows nothing about;
- part D: how long a block and an unblock take to reach a host whose allow is cached (the filter's
  bundle refresh), measured.

The fake sidecar answers /classify and /block-page with a marker page built in the language the real
``sidecar/app/block_page_i18n/accept_language.py`` picks from what the filter sent; the real page builder
is tested in sidecar/tests (test_block_page_real_box.py, test_block_page_browser_live.py). All on a private
network in 10.213.0.0/16 created and removed here; the stub answers DNS for its .test names. No public host.
"""

from __future__ import annotations

import base64
import importlib.util
import json
import os
import re
import shutil
import subprocess
import tempfile
import time
import unittest
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ENVOY_IMAGE = "amastan/envoy:dev"
PY_IMAGE = "python:3.12-alpine@sha256:c5ba3deef00c7758561a0f03c26f44f10589263d40e732b8748e0d1f38f6dd89"
NET = "10.213.86"
SITE_IP, ON_IP, OFF_IP = f"{NET}.20", f"{NET}.30", f"{NET}.31"
PC_FR, PC_AR = f"{NET}.101", f"{NET}.102"
TEXTS = json.loads((ROOT / "sidecar/tests/fixtures/edge_block_texts.json").read_text(encoding="utf-8"))
V_START, V_FLIP, V_UNFLIP = 21, 22, 23


def _load(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(module)
    return module


def _docker_ready(*images: str) -> bool:
    if not shutil.which("docker"):
        return False
    try:
        return all(subprocess.run(["docker", "image", "inspect", i], capture_output=True, timeout=30).returncode == 0
                   for i in images)
    except (OSError, subprocess.TimeoutExpired):
        return False


def live_only(ready: bool, why: str):
    """Skip without docker/images, except in a gate run (AMASTAN_REQUIRE_LIVE=1), where it fails."""
    if ready:
        return lambda cls: cls
    if os.environ.get("AMASTAN_REQUIRE_LIVE") == "1":
        def fail(cls):
            def setUpClass(c):
                raise AssertionError(f"AMASTAN_REQUIRE_LIVE=1 but this live proof cannot run: {why}")
            cls.setUpClass = classmethod(setUpClass)
            return cls
        return fail
    return unittest.skip(why)


def _bundle(version: int, block: list[str]) -> dict:
    """An L1 snapshot with an empty swg-suffix-v1 table and these hosts on the exact block list."""
    suffix = b"SWGSUF1\0" + (1).to_bytes(2, "little") + bytes(4) + bytes(4) + bytes(14)
    return {"version": version, "suffix_b64": base64.b64encode(suffix).decode(), "block_exact": block}


BUNDLES = {"start": _bundle(V_START, ["feed.test"]), "flip": _bundle(V_FLIP, ["feed.test", "flip.test"]),
           "unflip": _bundle(V_UNFLIP, ["feed.test"])}

# The stub origin: DNS for its names, HTTP on 80 recording every request, control on 9000.
SITE = r'''
import json, os, socket, struct, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
SELF = os.environ["SELF_IP"]
NAMES = {"site.test", "feed.test", "hand.test", "flip.test", "new.test"}
SEEN, LOCK = [], threading.Lock()
def answer(q):
    i, labels = 12, []
    while q[i]:
        labels.append(q[i + 1:i + 1 + q[i]].decode()); i += 1 + q[i]
    qtype = struct.unpack("!H", q[i + 1:i + 3])[0]
    name = ".".join(labels).lower()
    addrs = [SELF] if name in NAMES and qtype == 1 else []
    out = struct.pack("!HHHHHH", struct.unpack("!H", q[:2])[0], 0x8180 | (0 if name in NAMES else 3), 1, len(addrs), 0, 0)
    out += q[12:i + 5]
    for a in addrs:
        out += b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 5, 4) + socket.inet_aton(a)
    return out
def dns():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind((SELF, 53))
    while True:
        q, peer = s.recvfrom(512); s.sendto(answer(q), peer)
class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def do_GET(self):
        with LOCK:
            SEEN.append({"host": (self.headers.get("host") or "").lower(), "path": self.path})
        body = b"hello from site"
        self.send_response(200); self.send_header("content-length", str(len(body)))
        self.send_header("connection", "close"); self.end_headers(); self.wfile.write(body)
    def log_message(self, *a): pass
class Control(BaseHTTPRequestHandler):
    def do_GET(self):
        with LOCK:
            body = json.dumps(SEEN).encode()
        self.send_response(200); self.send_header("content-length", str(len(body))); self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a): pass
threading.Thread(target=dns, daemon=True).start()
threading.Thread(target=ThreadingHTTPServer(("127.0.0.1", 9000), Control).serve_forever, daemon=True).start()
ThreadingHTTPServer((SELF, 80), H).serve_forever()
'''

# The fake sidecar. feed.test is on the block list (decided_by block_list), hand.test blocked by hand
# (override), flip.test only after /__ctl/flip. Pages are markers in the language the real picker chooses.
SIDECAR = r'''
import importlib.util, json, os, threading, uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit
spec = importlib.util.spec_from_file_location("accept_language", "/accept_language.py")
al = importlib.util.module_from_spec(spec); spec.loader.exec_module(al)
BUNDLES = json.loads(os.environ["E2E_BUNDLES"])
DIRS = {"en-US": ("en", "ltr"), "ar-SA": ("ar", "rtl"), "fr-FR": ("fr", "ltr"), "de-DE": ("de", "ltr"),
        "es-ES": ("es", "ltr"), "pt-BR": ("pt-BR", "ltr"), "ja-JP": ("ja", "ltr"), "zh-Hans": ("zh-Hans", "ltr")}
S = {"bundle": "start", "page_fails": False}
SEEN, LOCK = {"classify": [], "block_page": []}, threading.Lock()
def blocked(host):
    if host == "feed.test":
        return "block_list"
    if host == "hand.test":
        return "override"
    if host == "flip.test" and S["bundle"] == "flip":
        return "block_list"
    return None
def page(source, accept_language, reason, ref):
    loc = al.pick_locale(accept_language or "")
    lang, d = DIRS[loc]
    token = uuid.uuid4().hex
    return token, ('<!DOCTYPE html><html lang="%s" dir="%s"><head><meta charset="utf-8"/><title>E2E %s</title></head>'
                   '<body><h1 id="src">%s</h1><p id="reason">%s</p><code id="ref">%s</code><form method="post" '
                   'action="/appeal"><input type="hidden" name="appeal_token" value="%s"/></form></body></html>'
                   % (lang, d, loc, source, reason, ref, token))
class H(BaseHTTPRequestHandler):
    def _send(self, obj, code=200):
        body = json.dumps(obj).encode()
        self.send_response(code); self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(body))); self.end_headers(); self.wfile.write(body)
    def do_GET(self):
        if self.path == "/seen":
            with LOCK:
                return self._send(SEEN)
        if self.path.startswith("/__ctl/"):
            what = self.path.rsplit("/", 1)[1]
            if what in BUNDLES:
                S["bundle"] = what
            elif what in ("page_fails", "page_works"):
                S["page_fails"] = what == "page_fails"
            return self._send(S)
        if self.path.startswith("/edge-policy/bundle"):
            inner = BUNDLES[S["bundle"]]
            return self._send({"version": inner["version"], "bundle": inner, "http_ports": [80, 443],
                               "connect_ports": [443]})
        self._send({"ok": True})
    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("content-length") or 0))
        try:
            req = json.loads(raw or b"{}")
        except ValueError:
            req = {}
        url = str(req.get("url", ""))
        host = (urlsplit(url).hostname or "").lower()
        if self.path == "/block-page":
            with LOCK:
                SEEN["block_page"].append({k: req.get(k, "") for k in
                                           ("url", "method", "client_ip", "accept_language", "decided_by", "record_id")}
                                          | {"jwt": bool(req.get("jwt_token"))})
            if S["page_fails"]:
                return self._send({"detail": "page builder failed"}, 503)
            token, html = page("edge", req.get("accept_language"), req.get("decided_by"), req.get("record_id"))
            return self._send({"block_html": html, "decided_by": req.get("decided_by"), "request_id": req.get("record_id")})
        if not self.path.startswith("/classify"):
            return self._send({"ok": True})
        with LOCK:
            SEEN["classify"].append({"url": url, "method": req.get("method"), "accept_language": req.get("accept_language", ""),
                                     "client_ip": req.get("client_ip", "")})
        reason = blocked(host)
        if reason and req.get("method") != "CONNECT":
            _, html = page("classify", req.get("accept_language"), reason, uuid.uuid4().hex)
            return self._send({"verdict": "block", "score": 1.0, "decided_by": reason, "block_html": html})
        return self._send({"verdict": "allow", "score": 0.1})
    def log_message(self, *a): pass
ThreadingHTTPServer(("0.0.0.0", 8000), H).serve_forever()
'''

# argv: phase. Every probe opens a fresh connection with HAProxy's PROXY v1 line (the PC's address).
CLIENT = r'''
import json, socket, sys, time, urllib.request
PHASE = sys.argv[1]
ON, OFF = sys.argv[2], sys.argv[3]
WS = {"Connection": "Upgrade", "Upgrade": "websocket", "Sec-WebSocket-Version": "13",
      "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ=="}
def get(envoy, url, src, lang=None, headers=None, method="GET"):
    host = url.split("/")[2]
    h = {"Host": host, **({"Accept-Language": lang} if lang else {}), **(headers or {})}
    if method == "POST":
        h["Content-Length"] = "0"
    t0 = time.perf_counter()
    s = socket.create_connection((envoy, 80), timeout=30)
    s.sendall(f"PROXY TCP4 {src} {envoy} 40000 80\r\n".encode()
              + (f"{method} {url} HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in h.items()) + "\r\n").encode())
    raw = b""
    s.settimeout(30)
    try:
        while True:
            c = s.recv(65536)
            if not c:
                break
            raw += c
            head, sep, rest = raw.partition(b"\r\n\r\n")
            if sep:
                cl = [l for l in head.split(b"\r\n") if l.lower().startswith(b"content-length:")]
                if cl and len(rest) >= int(cl[0].split(b":")[1]):
                    break
    except OSError:
        pass
    s.close()
    head, _, body = raw.partition(b"\r\n\r\n")
    status = int(head.split(b" ")[1]) if head.startswith(b"HTTP/") else 0
    return {"status": status, "head": head.decode(errors="replace").lower(), "body": body.decode("utf-8", "replace"),
            "ms": round((time.perf_counter() - t0) * 1000, 1)}
def ctl(what):
    urllib.request.urlopen(f"http://sidecar-a:8000/__ctl/{what}", timeout=10).read()
out = {}
if PHASE == "views":
    out["feed"] = [get(ON, "http://feed.test/account/login?x=1", sys.argv[4], lang)
                   for lang in ("fr-FR,fr;q=0.9,en;q=0.8", "ar", "en-GB,en;q=0.9", "fr")]
    out["hand"] = [get(ON, "http://hand.test/", sys.argv[4], lang) for lang in ("fr", "ar", "en")]
    out["two"] = [get(ON, "http://feed.test/inbox", src, lang)
                  for src, lang in ((sys.argv[4], "fr"), (sys.argv[5], "ar"), (sys.argv[4], "fr"), (sys.argv[5], "ar"))]
    out["static"] = get(ON, "http://feed.test/app.js", sys.argv[5], "ar")
    out["ws"] = get(ON, "http://feed.test/ws", sys.argv[4], "fr", WS)
    # Round 2: a modern browser's image request to a cached-blocked host gets the local page, no sidecar call;
    # its navigation gets the full page.
    out["subresource"] = get(ON, "http://feed.test/ad.png", sys.argv[4], "fr",
                             {"Sec-Fetch-Mode": "no-cors", "Sec-Fetch-Dest": "image"})
    out["navigate"] = get(ON, "http://feed.test/nav", sys.argv[4], "fr",
                          {"Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document"})
    out["off"] = [get(OFF, "http://feed.test/", sys.argv[5], lang) for lang in ("ar", "fr")]
    ctl("page_fails")
    out["page_fails"] = get(ON, "http://feed.test/x", sys.argv[5], "ar")
    ctl("page_works")
elif PHASE == "timing":
    # Part D: an allow is cached for flip.test, then the block list changes (a new bundle), then back.
    t0 = time.monotonic()
    warm = get(ON, "http://flip.test/", sys.argv[4], "en")
    while warm["status"] != 200 and time.monotonic() - t0 < 60:   # the restarted sidecar is reachable again
        time.sleep(1)
        warm = get(ON, "http://flip.test/", sys.argv[4], "en")
    def until(status, budget):
        t0, first, streak = time.monotonic(), None, 0
        while time.monotonic() - t0 < budget:
            r = get(ON, "http://flip.test/", sys.argv[4], "en")
            if r["status"] == status:
                first = first if first is not None else round(time.monotonic() - t0, 1)
                streak += 1
                if streak >= 6:
                    return {"first": first, "stable": round(time.monotonic() - t0, 1)}
            else:
                streak = 0
            time.sleep(0.5)
        return {"first": first, "stable": None}
    ctl("flip")
    out["block"] = until(403, 150)
    ctl("unflip")
    out["unblock"] = until(200, 150)
    out["warm"] = warm["status"]
else:  # down: the sidecar is stopped
    out["cached"] = get(ON, "http://feed.test/again", sys.argv[5], "ar")
    out["cached_ws"] = get(ON, "http://feed.test/ws", sys.argv[4], "fr", WS)
    out["cached_hand"] = get(ON, "http://hand.test/", sys.argv[4], "en")
    out["l1_post"] = get(ON, "http://feed.test/form", sys.argv[5], "ar", method="POST")   # no cached POST: L1, then classify fails
    out["unknown"] = get(ON, "http://new.test/", sys.argv[4], "fr-FR,fr;q=0.9")
print(json.dumps(out))
'''


@live_only(_docker_ready(ENVOY_IMAGE, PY_IMAGE), "docker or a local image (amastan/envoy:dev, python) is missing")
class BlockPageLiveTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.id = uuid.uuid4().hex[:8]
        cls.net = f"w2pf4-{cls.id}"
        cls.tmp = Path(tempfile.mkdtemp(prefix="w2pf4-", dir=os.environ.get("TMPDIR")))
        try:
            cls._prepare()
            cls._start()
        except BaseException:
            cls.tearDownClass()
            raise

    @classmethod
    def _run(cls, *args, timeout=120):
        return subprocess.run(["docker", *args], capture_output=True, text=True, timeout=timeout)

    @classmethod
    def _prepare(cls):
        t = cls.tmp
        renderer = _load(ROOT / "scripts/runtime/render-envoy-configs.py", "render_envoy_configs_w2pf4_live")
        guard = {"version": 1, "resolvers": [{"address": SITE_IP, "port": 53}], "resolver_source": "test",
                 "appliance_addresses": ["192.0.2.11", "192.0.2.10"]}
        tpl = (ROOT / "config/envoy-standard.yaml.tmpl").read_text(encoding="utf-8")
        for name, enforce in (("on", True), ("off", False)):
            cfg = {"enforce": enforce, "shadow": False, "tls_inspect": False, "classify_jwt": "e2e.e2e.e2e",
                   "verdict_cache_ttl_ms": 600000, "block_texts": TEXTS,
                   "policy_bundle": json.dumps(BUNDLES["start"])}
            (t / f"envoy-{name}.yaml").write_text(
                renderer.render_text(ROOT, tpl, cfg, guard_template=True, proxy_guard=guard), encoding="utf-8")
        (t / "dynamic").mkdir()
        (t / "dynamic/listeners.yaml").write_text("resources: []\n")
        (t / "site.py").write_text(SITE)
        (t / "sidecar.py").write_text(SIDECAR)
        (t / "client.py").write_text(CLIENT)
        shutil.copy(ROOT / "config/my_wasm_filter.wasm", t / "my_wasm_filter.wasm")
        shutil.copy(ROOT / "sidecar/app/block_page_i18n/accept_language.py", t / "accept_language.py")
        for dirpath, _d, files in os.walk(t):
            os.chmod(dirpath, 0o755)
            for f in files:
                os.chmod(Path(dirpath, f), 0o644)

    @classmethod
    def _client(cls, phase: str) -> dict:
        r = cls._run("run", "--rm", "--network", cls.net, "--pull", "never", "--memory", "256m",
                     "-v", f"{cls.tmp}/client.py:/client.py:ro", PY_IMAGE, "python", "/client.py", phase,
                     ON_IP, OFF_IP, PC_FR, PC_AR, timeout=600)
        if r.returncode or not r.stdout.strip():
            raise AssertionError(f"client {phase} failed: {r.stdout[-1500:]} {r.stderr[-1500:]}")
        return json.loads(r.stdout.strip().splitlines()[-1])

    @classmethod
    def _exec_json(cls, container: str, url: str):
        r = cls._run("exec", container, "python3", "-c",
                     f"import urllib.request;print(urllib.request.urlopen('{url}').read().decode())")
        return json.loads(r.stdout)

    @classmethod
    def _start(cls):
        t, run = cls.tmp, cls._run
        r = run("network", "create", "--subnet", f"{NET}.0/24", cls.net)
        if r.returncode:
            raise AssertionError(f"cannot create {NET}.0/24: {r.stderr.strip()}")
        m = ["--pull", "never", "--memory", "512m"]
        starts = [
            ["--name", f"{cls.net}-site", "--network", cls.net, "--ip", SITE_IP, *m, "-e", f"SELF_IP={SITE_IP}",
             "-v", f"{t}/site.py:/site.py:ro", PY_IMAGE, "python", "-u", "/site.py"],
            ["--name", f"{cls.net}-sidecar", "--network", cls.net, "--network-alias", "sidecar-a", *m,
             "-e", f"E2E_BUNDLES={json.dumps(BUNDLES)}", "-v", f"{t}/sidecar.py:/app.py:ro",
             "-v", f"{t}/accept_language.py:/accept_language.py:ro", PY_IMAGE, "python3", "/app.py"],
        ]
        for name, ip in (("on", ON_IP), ("off", OFF_IP)):
            starts.append(["--name", f"{cls.net}-envoy-{name}", "--network", cls.net, "--ip", ip, *m,
                           "-v", f"{t}/envoy-{name}.yaml:/etc/envoy/envoy.yaml:ro",
                           "-v", f"{t}/dynamic:/etc/envoy/dynamic:ro",
                           "-v", f"{t}/my_wasm_filter.wasm:/etc/envoy/my_wasm_filter.wasm:ro",
                           "--entrypoint", "envoy", ENVOY_IMAGE, "-c", "/etc/envoy/envoy.yaml", "--disable-hot-restart",
                           "--concurrency", "2"])
        for args in starts:
            r = run("run", "-d", *args)
            if r.returncode:
                raise AssertionError(f"container did not start: {r.stderr.strip()}")
        for name in ("on", "off"):
            deadline = time.time() + 40
            while "all dependencies initialized. starting workers" not in run("logs", f"{cls.net}-envoy-{name}").stderr:
                if time.time() > deadline:
                    raise AssertionError(f"envoy-{name} did not start: {run('logs', f'{cls.net}-envoy-{name}').stderr[-2500:]}")
                time.sleep(1)
        time.sleep(4)   # sidecar_cluster resolves (STRICT_DNS), the stubs listen, the first bundle fetch
        cls.views = cls._client("views")
        cls.sidecar = cls._exec_json(f"{cls.net}-sidecar", "http://127.0.0.1:8000/seen")
        run("kill", f"{cls.net}-sidecar")
        time.sleep(2)
        cls.down = cls._client("down")
        r = run("start", f"{cls.net}-sidecar")
        if r.returncode:
            raise AssertionError(f"the sidecar did not restart: {r.stderr.strip()}")
        time.sleep(6)   # STRICT_DNS re-resolves sidecar-a
        cls.timing = cls._client("timing")
        cls.site = cls._exec_json(f"{cls.net}-site", "http://127.0.0.1:9000/")
        cls.envoy_log = run("logs", f"{cls.net}-envoy-on").stderr
        summary = {k: [(x["status"], len(x["body"]), _root(x["body"])) for x in (v if isinstance(v, list) else [v])]
                   for k, v in {**cls.views, **cls.down}.items()}
        print("\nW2-PF4 live views:", json.dumps(summary, ensure_ascii=False, indent=1))
        print("W2-PF4 /block-page calls:", json.dumps(cls.sidecar["block_page"], indent=1))
        print("W2-PF4 classify calls (blocked hosts):", json.dumps(
            [c for c in cls.sidecar["classify"] if c["url"].split("/")[2] in ("feed.test", "hand.test")], indent=1))
        print("W2-PF4 part D (s after the change):", json.dumps(cls.timing))

    @classmethod
    def tearDownClass(cls):
        for c in ("site", "sidecar", "envoy-on", "envoy-off"):
            subprocess.run(["docker", "rm", "-f", f"{cls.net}-{c}"], capture_output=True, timeout=60)
        subprocess.run(["docker", "network", "rm", cls.net], capture_output=True, timeout=60)
        shutil.rmtree(cls.tmp, ignore_errors=True)

    # ---- helpers

    def _page(self, r: dict, lang: str, direction: str, source: str) -> str:
        """A 403 with the sidecar's page (marker SOURCE) in LANG, not shared, not cached by the browser."""
        self.assertEqual(r["status"], 403, r)
        self.assertNotIn("x-envoy-upstream-service-time", r["head"], f"the origin answered: {r}")
        self.assertRegex(r["body"], rf'^<!DOCTYPE html><html lang="{lang}" dir="{direction}">', r["body"][:200])
        self.assertIn(f'<h1 id="src">{source}</h1>', r["body"])
        self.assertIn("cache-control: no-store", r["head"])
        self.assertIn("content-security-policy: frame-ancestors 'none'", r["head"])
        return re.search(r'name="appeal_token" value="([0-9a-f]{32})"', r["body"]).group(1)

    def _local(self, r: dict, status: int, locale: str, key: str) -> None:
        """The filter's own page: valid HTML in the browser's language, no form, no appeal."""
        t = next(x for x in TEXTS if x["locale"] == locale)
        self.assertEqual(r["status"], status, r)
        self.assertTrue(r["body"].startswith(f'<!DOCTYPE html><html lang="{t["lang"]}" dir="{t["dir"]}">'), r["body"][:200])
        self.assertTrue(r["body"].endswith("</body></html>"), r["body"][-80:])
        self.assertIn(t[key].replace("'", "&#x27;"), r["body"])
        for bad in ("<form", "href", "/appeal", "<script"):
            self.assertNotIn(bad, r["body"].lower())
        self.assertNotIn("Blocked by AI Security Gateway", r["body"])

    def _calls(self, host: str) -> list[dict]:
        return [c for c in self.sidecar["block_page"] if c["url"].split("/")[2] == host]

    # ---- every view, every language

    def test_the_same_blocked_host_in_fr_ar_en_fr_gets_four_pages_in_four_views(self):
        feed = self.views["feed"]
        tokens = [self._page(feed[0], "fr", "ltr", "classify"),   # first view: the classify answer
                  self._page(feed[1], "ar", "rtl", "edge"),       # cached block: the page of this request
                  self._page(feed[2], "en", "ltr", "edge"),
                  self._page(feed[3], "fr", "ltr", "edge")]
        self.assertEqual(len(set(tokens)), 4, "a fresh token on every view")
        first = [c for c in self.sidecar["classify"] if c["url"] == "http://feed.test/account/login?x=1"]
        self.assertEqual(first[0]["accept_language"], "fr-FR,fr;q=0.9,en;q=0.8", "the browser's language reached classify")
        calls = [c for c in self._calls("feed.test") if c["url"] == "http://feed.test/account/login?x=1"]
        self.assertEqual([c["accept_language"] for c in calls], ["ar", "en-GB,en;q=0.9", "fr"])
        for c in calls:
            self.assertEqual((c["decided_by"], c["client_ip"], c["method"], c["jwt"]), ("block_list", PC_FR, "GET", True), c)
            self.assertRegex(c["record_id"], r"^[0-9a-f]{32}$")
        self.assertEqual(len({c["record_id"] for c in calls}), 3, "each view its own reference")
        for r, c in zip(feed[1:], calls):
            self.assertIn(f'<code id="ref">{c["record_id"]}</code>', r["body"])

    def test_a_site_blocked_by_hand_keeps_its_reason_on_cached_views(self):
        hand = self.views["hand"]
        self._page(hand[0], "fr", "ltr", "classify")
        self._page(hand[1], "ar", "rtl", "edge")
        self._page(hand[2], "en", "ltr", "edge")
        self.assertEqual([c["decided_by"] for c in self._calls("hand.test")], ["override", "override"])

    def test_two_pcs_two_languages_never_share_a_page(self):
        two = self.views["two"]
        tokens = [self._page(r, lang, d, "edge") for r, (lang, d) in
                  zip(two, (("fr", "ltr"), ("ar", "rtl"), ("fr", "ltr"), ("ar", "rtl")))]
        self.assertEqual(len(set(tokens)), 4)
        calls = [c for c in self._calls("feed.test") if c["url"] == "http://feed.test/inbox"]
        self.assertEqual([(c["client_ip"], c["accept_language"]) for c in calls],
                         [(PC_FR, "fr"), (PC_AR, "ar"), (PC_FR, "fr"), (PC_AR, "ar")])
        self.assertEqual(len({c["record_id"] for c in calls}), 4)

    def test_static_paths_and_websockets_on_a_cached_block_get_the_page_and_never_the_site(self):
        self._page(self.views["static"], "ar", "rtl", "edge")
        self._page(self.views["ws"], "fr", "ltr", "edge")
        self._local(self.down["cached_ws"], 403, "fr-FR", "blocked")
        for host in ("feed.test", "hand.test"):
            self.assertEqual([s for s in self.site if s["host"] == host], [], f"{host} reached the origin")

    def test_the_filters_own_block_list_with_enforce_off_gets_the_page(self):
        off = self.views["off"]
        self._page(off[0], "ar", "rtl", "edge")
        self._page(off[1], "fr", "ltr", "edge")
        calls = [c for c in self._calls("feed.test") if c["url"] == "http://feed.test/"]
        self.assertEqual([(c["decided_by"], c["accept_language"]) for c in calls], [("block_list", "ar"), ("block_list", "fr")])

    def test_a_subresource_gets_the_local_page_and_a_navigation_the_full_page(self):
        self._local(self.views["subresource"], 403, "fr-FR", "blocked")
        # F-122 (#194): the filter's own page carries the full policy, not only frame-ancestors; a page
        # with no form allows no form action. Founder 2026-12-14 "Yes, update both".
        self.assertIn(
            "content-security-policy: default-src 'none'; style-src 'none'; script-src 'none'; "
            "form-action 'none'; base-uri 'none'; frame-ancestors 'none'; sandbox allow-forms",
            self.views["subresource"]["head"],
        )
        self.assertEqual([c for c in self.sidecar["block_page"] if c["url"].endswith("/ad.png")], [],
                         "an image never costs a page")
        self._page(self.views["navigate"], "fr", "ltr", "edge")

    # ---- without the sidecar

    def test_when_the_sidecar_cannot_build_the_page_the_filter_answers_in_the_browsers_language(self):
        self._local(self.views["page_fails"], 403, "ar-SA", "blocked")

    def test_with_the_sidecar_down_blocks_hold_and_the_answer_is_still_a_page_in_the_browsers_language(self):
        self._local(self.down["cached"], 403, "ar-SA", "blocked")
        self._local(self.down["cached_hand"], 403, "en-US", "blocked")
        self._local(self.down["l1_post"], 403, "ar-SA", "blocked")
        self._local(self.down["unknown"], 503, "fr-FR", "unavailable")
        self.assertIn("retry-after: 5", self.down["unknown"]["head"])
        self.assertEqual([s for s in self.site if s["host"] == "new.test"], [], "fail closed")

    # ---- part D: measured, reported (bound: the filter's 60 s bundle refresh)

    def test_part_d_block_and_unblock_reach_a_cached_host_within_one_bundle_refresh(self):
        self.assertEqual(self.timing["warm"], 200)
        for what in ("block", "unblock"):
            got = self.timing[what]
            self.assertIsNotNone(got["first"], f"{what} never took effect: {got}")
            self.assertIsNotNone(got["stable"], f"{what} never held on every worker: {got}")
            self.assertLessEqual(got["stable"], 66.0, f"{what}: {got}")


def _root(body: str) -> str:
    m = re.match(r"<!DOCTYPE html><html[^>]*>", body)
    return m.group(0) if m else body[:60]


if __name__ == "__main__":
    unittest.main()
