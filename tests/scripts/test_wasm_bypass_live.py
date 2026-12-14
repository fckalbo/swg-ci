"""F-005, F-009, W2-A review P3-2 / P3-4 (W2-B1), live: no request reaches a blocked site because of its
path, an Upgrade header or its size; plain HTTP and upgrades follow the port list; CONNECT verdicts are
cached per port.

The real rendered envoy-standard (TLS inspection off, enforce on as shipped, an inline L1 block list) on the
derived image amastan/envoy:dev, with the committed Wasm binary (config/my_wasm_filter.wasm), a fake sidecar
that runs the real CONNECT and IP-literal decisions (sidecar/app/connect_policy.py) and a stub origin. All on
a private network in 10.213.0.0/16 created and removed here; the stub answers DNS for its .test names and
records every byte it receives. No public host decides a result.

Envoy runs with the image's own entrypoint (W2-A's reason: W1-F's nftables rules reject marked traffic to
every attached subnet, which is where the stub lives); the W1-A :authority and resolved-address rules are
rendered and active.
"""

from __future__ import annotations

import base64
import importlib.util
import json
import os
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
NET = "10.213.84"
SITE_IP, ENVOY_IP = f"{NET}.20", f"{NET}.30"
UNROUTED = "203.0.113.10"            # TEST-NET-3: refused before any connect, or nothing answers
ADMIN_PORT = 8080                    # the admin's extra port (the fake sidecar's bundle carries it)
L1_VERSION = 11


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
    """Skip without docker/images, except in a gate run (AMASTAN_REQUIRE_LIVE=1), where it fails (W1-A P3-1)."""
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


def _inline_l1_bundle() -> dict:
    """An L1 snapshot with blocked.test on the exact block list (an empty swg-suffix-v1 table)."""
    suffix = b"SWGSUF1\0" + (1).to_bytes(2, "little") + bytes(4) + bytes(4) + bytes(14)
    return {"version": L1_VERSION, "suffix_b64": base64.b64encode(suffix).decode(), "block_exact": ["blocked.test"]}


# The stub origin: DNS for its names, HTTP on 80 / 2222 / 8080 recording every request and every body byte
# (also for a body cut short), an SSH-like banner on 22, a bare TCP accept on 443, control on 9000.
SITE = r'''
import json, os, socket, struct, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
SELF = os.environ["SELF_IP"]
NAMES = {"site.test", "blocked.test", "sideblock.test", "sideblock2.test", "banner.test"}
SEEN, LOCK = [], threading.Lock()
def known(name):
    return name in NAMES or name.endswith(".up.test")
def answer(q):
    i, labels = 12, []
    while q[i]:
        labels.append(q[i + 1:i + 1 + q[i]].decode()); i += 1 + q[i]
    qtype = struct.unpack("!H", q[i + 1:i + 3])[0]
    name = ".".join(labels).lower()
    addrs = [SELF] if known(name) and qtype == 1 else []
    out = struct.pack("!HHHHHH", struct.unpack("!H", q[:2])[0], 0x8180 | (0 if known(name) else 3), 1, len(addrs), 0, 0)
    out += q[12:i + 5]
    for a in addrs:
        out += b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 5, 4) + socket.inet_aton(a)
    return out
def dns():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind((SELF, 53))
    while True:
        q, peer = s.recvfrom(512); s.sendto(answer(q), peer)
def banner():
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind((SELF, 22)); s.listen(8)
    while True:
        c, _ = s.accept(); c.sendall(b"SSH-2.0-w2b1-banner\r\n"); c.close()
def tcp443():
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind((SELF, 443)); s.listen(64)
    while True:
        c, _ = s.accept()
        with LOCK:
            SEEN.append({"port": 443, "host": "", "method": "TCP", "path": "", "bytes": 0})
        threading.Timer(3, c.close).start()
class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def _record(self):
        rec = {"port": self.server.server_address[1], "host": (self.headers.get("host") or "").lower(),
               "method": self.command, "path": self.path, "bytes": 0,
               "upgrade": (self.headers.get("upgrade") or "").lower()}
        with LOCK:
            SEEN.append(rec)
        return rec
    def _read_body(self, rec):
        try:
            if (self.headers.get("transfer-encoding") or "").lower() == "chunked":
                while True:
                    size = int(self.rfile.readline().split(b";")[0].strip() or b"0", 16)
                    if size == 0:
                        self.rfile.readline(); break
                    left = size
                    while left:
                        got = self.rfile.read(min(left, 65536))
                        if not got:
                            return False
                        rec["bytes"] += len(got); left -= len(got)
                    self.rfile.readline()
            else:
                left = int(self.headers.get("content-length") or 0)
                while left:
                    got = self.rfile.read(min(left, 65536))
                    if not got:
                        return False
                    rec["bytes"] += len(got); left -= len(got)
        except (OSError, ValueError):
            return False
        return True
    def _reply(self, body):
        self.send_response(200); self.send_header("content-length", str(len(body)))
        self.send_header("connection", "close"); self.end_headers(); self.wfile.write(body)
    def do_GET(self):
        self._record(); self._reply(b"hello from site")
    do_HEAD = do_GET
    def do_POST(self):
        rec = self._record()
        if self._read_body(rec):
            self._reply(b"got %d" % rec["bytes"])
    do_PUT = do_POST
    def log_message(self, *a): pass
class Control(BaseHTTPRequestHandler):
    def do_GET(self):
        with LOCK:
            body = json.dumps(SEEN).encode()
        self.send_response(200); self.send_header("content-length", str(len(body))); self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a): pass
for f in (dns, banner, tcp443):
    threading.Thread(target=f, daemon=True).start()
for port in (2222, 8080):
    threading.Thread(target=ThreadingHTTPServer((SELF, port), H).serve_forever, daemon=True).start()
threading.Thread(target=ThreadingHTTPServer(("127.0.0.1", 9000), Control).serve_forever, daemon=True).start()
ThreadingHTTPServer((SELF, 80), H).serve_forever()
'''

# The fake sidecar: the real CONNECT and IP-literal decisions (inspection off), a name block list, one host
# whose answers are never cacheable (to time a held upload against a cached one), and the 60 s bundle.
SIDECAR = r'''
import importlib.util, ipaddress, json, os, sys, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit
spec = importlib.util.spec_from_file_location("connect_policy", "/connect_policy.py")
cp = importlib.util.module_from_spec(spec); sys.modules["connect_policy"] = cp; spec.loader.exec_module(cp)
BLOCKED = {"blocked.test", "sideblock.test", "sideblock2.test"}
NOCACHE = {"nocache.up.test"}
EXTRA = frozenset({int(os.environ["E2E_ADMIN_PORT"])})
BUNDLE = json.loads(os.environ["E2E_BUNDLE"])
KEYED = getattr(cp, "PORT_KEYED_HEADER", "x-amastan-l2-port")
SEEN, FETCHES, LOCK = [], [0], threading.Lock()
def host_of(url):
    return (urlsplit(url if "://" in url else "https://" + url).hostname or "").lower()
class H(BaseHTTPRequestHandler):
    def _send(self, obj):
        body = json.dumps(obj).encode()
        self.send_response(200); self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(body))); self.end_headers(); self.wfile.write(body)
    def do_GET(self):
        if self.path == "/seen":
            with LOCK:
                return self._send({"classify": SEEN, "bundle_fetches": FETCHES[0]})
        if self.path.startswith("/edge-policy/bundle"):
            with LOCK:
                FETCHES[0] += 1
            return self._send({"version": BUNDLE["version"], "bundle": BUNDLE,
                               "http_ports": sorted({80, 443} | set(EXTRA)),
                               "connect_ports": sorted({443} | set(EXTRA))})
        self._send({"ok": True})
    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("content-length") or 0))
        try:
            req = json.loads(raw or b"{}")
        except ValueError:
            req = {}
        if not self.path.startswith("/classify"):
            return self._send({"ok": True})
        url, method = str(req.get("url", "")), str(req.get("method", "")).upper()
        keyed = self.headers.get(KEYED) == "1"
        with LOCK:
            SEEN.append({"url": url, "method": method, "path": self.path, "keyed": keyed})
        if method == "CONNECT":
            d = cp.decide_connect(url, inspection=False, extra_ports=EXTRA, ip_allowed=lambda ip: False,
                                  ip_blocked=lambda ip: False)
            if d.action == "refuse":
                return self._send({"verdict": "block", "score": 1.0, "reason": d.reason, "cacheable": False,
                                   "inspect": False, "block_html": cp.refusal_html(d.reason)})
            ok = cp.connect_cacheable(d, port_keyed=keyed) if hasattr(cp, "connect_cacheable") else False
            out = {"verdict": "allow", "score": 0.1, "inspect": False}
            if not ok:
                out["cacheable"] = False
            return self._send(out)
        host = host_of(url)
        if hasattr(cp, "decide_plain_ip"):
            d = cp.decide_plain_ip(url, ip_allowed=lambda ip: False, ip_blocked=lambda ip: False)
            if d is not None:
                return self._send({"verdict": "block", "score": 1.0, "reason": d.reason, "cacheable": False,
                                   "block_html": cp.refusal_html(d.reason)})
        if host in BLOCKED:
            out = {"verdict": "block", "score": 1.0, "block_html": "<h1>E2E BLOCKED</h1>"}
            if host == "blocked.test":
                # Never cached here, so every R07/R08 probe meets the L1 block (enforce on: then this sidecar)
                # instead of a cached block; sideblock.test covers the cached path.
                out["cacheable"] = False
            return self._send(out)
        out = {"verdict": "allow", "score": 0.1}
        if self.path == "/classify/fast" or host in NOCACHE:
            out["cacheable"] = False
        return self._send(out)
    def log_message(self, *a): pass
ThreadingHTTPServer(("0.0.0.0", 8000), H).serve_forever()
'''

# argv: envoy_host, phase ("a" or "b"). Every probe opens a fresh connection with HAProxy's PROXY v1 line.
CLIENT = r'''
import json, socket, statistics, sys, threading, time
HOST, PHASE = sys.argv[1], sys.argv[2]
WS = {"Connection": "Upgrade", "Upgrade": "websocket", "Sec-WebSocket-Version": "13",
      "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ=="}
def request(target, authority, method="GET", headers=None, body=b"", chunked=False):
    """Status, the reply's head, the body's first bytes and the elapsed time; the reply is read while the body
    is still being sent (a refusal can arrive mid-upload)."""
    t0 = time.perf_counter()
    s = socket.create_connection((HOST, 80), timeout=30)
    got, done = [], threading.Event()
    def reader():
        try:
            while True:
                c = s.recv(65536)
                if not c:
                    break
                got.append(c)
                if b"\r\n\r\n" in b"".join(got) and method != "CONNECT":
                    head, _, rest = b"".join(got).partition(b"\r\n\r\n")
                    cl = [l for l in head.split(b"\r\n") if l.lower().startswith(b"content-length:")]
                    if cl and len(rest) >= int(cl[0].split(b":")[1]):
                        break
                if method == "CONNECT" and b"\r\n\r\n" in b"".join(got):
                    break
        except OSError:
            pass
        done.set()
    threading.Thread(target=reader, daemon=True).start()
    h = {"Host": authority, **(headers or {})}
    if chunked:
        h["Transfer-Encoding"] = "chunked"
    elif body or method in ("POST", "PUT"):
        h["Content-Length"] = str(len(body))
    if method == "CONNECT":
        line = f"CONNECT {authority} HTTP/1.1\r\n"
    else:
        line = f"{method} {target} HTTP/1.1\r\n"
    head = line + "".join(f"{k}: {v}\r\n" for k, v in h.items()) + "\r\n"
    send_error = ""
    try:
        s.sendall(f"PROXY TCP4 10.213.84.99 {HOST} 40000 80\r\n".encode() + head.encode())
        if chunked:
            for i in range(0, len(body), 65536):
                part = body[i:i + 65536]
                s.sendall(b"%x\r\n" % len(part) + part + b"\r\n")
            s.sendall(b"0\r\n\r\n")
        elif body:
            s.sendall(body)
    except OSError as e:
        send_error = type(e).__name__
    done.wait(30)
    elapsed = time.perf_counter() - t0
    raw = b"".join(got)
    if method == "CONNECT" and raw.startswith(b"HTTP/1.1 200"):
        s.settimeout(4)
        try:
            raw += b"|" + s.recv(64)
        except OSError:
            pass
    s.close()
    hd, _, rest = raw.partition(b"\r\n\r\n")
    status = int(hd.split(b" ")[1]) if hd.startswith(b"HTTP/") else 0
    return {"status": status, "head": hd.decode(errors="replace").lower(), "body": rest[:160].decode(errors="replace"),
            "elapsed_ms": round(elapsed * 1000, 2), "send_error": send_error}
out = {}
def probe(name, *a, **k):
    out[name] = request(*a, **k)

def h2_frame(stream, typ, flags, payload):
    return len(payload).to_bytes(3, "big") + bytes([typ, flags]) + stream.to_bytes(4, "big") + payload

def request_h2c_scheme_https(authority, path="/"):
    """h2c prior knowledge with :scheme https (P2-1 third shape), stdlib HPACK literals only."""
    t0 = time.perf_counter()
    s = socket.create_connection((HOST, 80), timeout=30)
    s.sendall(f"PROXY TCP4 10.213.84.99 {HOST} 40000 80\r\n".encode())
    s.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
    s.sendall(h2_frame(0, 4, 0, b""))
    auth = authority.encode()
    path_b = path.encode() if path != "/" else None
    hpack = bytearray([0x82, 0x87, 0x01, len(auth)])
    hpack.extend(auth)
    if path_b:
        hpack.extend([0x04, len(path_b)])
        hpack.extend(path_b)
    else:
        hpack.append(0x84)
    s.sendall(h2_frame(1, 1, 0x5, bytes(hpack)))
    buf = bytearray()
    s.settimeout(8)
    try:
        for _ in range(64):
            try:
                chunk = s.recv(8192)
            except socket.timeout:
                break
            if not chunk:
                break
            buf.extend(chunk)
    finally:
        s.close()
    text = bytes(buf).decode("latin-1", errors="replace").lower()
    status = 403 if ("port_not_allowed" in text or "port not allowed" in text) else (200 if "hello from site" in text else 0)
    return {"status": status, "head": text[:400], "body": text[:160], "elapsed_ms": round((time.perf_counter() - t0) * 1000, 2)}

if PHASE == "a":
    probe("blocked_root", "http://blocked.test/", "blocked.test")
    for p in ("/regress/app.js", "/regress/logo.png", "/regress/report.pdf", "/robots.txt"):
        probe("r07" + p, "http://blocked.test" + p, "blocked.test")
    probe("r08", "http://blocked.test/ws", "blocked.test", headers=WS)
    probe("sideblock_root", "http://sideblock.test/", "sideblock.test")
    probe("sideblock_js", "http://sideblock.test/app.js", "sideblock.test")
    probe("info_static_first", "http://sideblock2.test/app.js", "sideblock2.test")
    probe("sideblock2_txt", "http://sideblock2.test/c2.txt?cmd=id", "sideblock2.test")
    probe("p21_xfp_https", "/", "site.test:2222", headers={"X-Forwarded-Proto": "https"})
    probe("p21_abs_https", "https://site.test:2222/", "site.test:2222")
    out["p21_h2c_https"] = request_h2c_scheme_https("site.test:2222", "/")
    probe("ws_unlisted", "http://site.test/ws", "site.test", headers=WS)
    probe("ip_plain", f"http://{sys.argv[3]}/", sys.argv[3])
    probe("ip_static", f"http://{sys.argv[3]}/x.js", sys.argv[3])
    mib = b"\x00" * (1 << 20)
    probe("up_blocked_1mib", "http://blocked.test/upload", "blocked.test", "POST", body=mib)
    probe("up_blocked_1mib_chunked", "http://blocked.test/upload-chunked", "blocked.test", "POST", body=mib, chunked=True)
    probe("up_blocked_small", "http://blocked.test/upload-small", "blocked.test", "POST", body=b"\x00" * 10240)
    probe("up_allowed_2mib", "http://site.test/upload", "site.test", "POST", body=mib * 2)
    probe("ws_port_ip", f"http://{sys.argv[3]}:2222/", f"{sys.argv[3]}:2222", headers=WS)
    probe("ws_port_unrouted", "http://203.0.113.10:2222/", "203.0.113.10:2222", headers=WS)
    probe("plain_port_name", "http://site.test:2222/", "site.test:2222")
    probe("admin_port_before_bundle", "http://site.test:8080/", "site.test:8080")
    probe("connect_443_first", "", "site.test:443", "CONNECT")
    probe("connect_443_again", "", "site.test:443", "CONNECT")
    probe("connect_22", "", "banner.test:22", "CONNECT")
    probe("connect_site_22", "", "site.test:22", "CONNECT")
    probe("sideblock2_head", "http://sideblock2.test/app.js", "sideblock2.test", "HEAD")
    # 10 MiB uploads: a host whose allow is cached (L2) against one whose answer is never cacheable (held each time).
    ten = b"\x00" * (10 << 20)
    for h in ("cached.up.test", "nocache.up.test"):
        request(f"http://{h}/warm", h, "POST", body=b"x")
    lat = {"cached": [], "held": []}
    for _ in range(20):
        for kind, h in (("cached", "cached.up.test"), ("held", "nocache.up.test")):
            r = request(f"http://{h}/big", h, "POST", body=ten)
            lat[kind].append((r["status"], r["elapsed_ms"], r["body"][:20]))
    out["latency"] = lat
else:
    for i in range(6):
        probe(f"admin_port_after_bundle_{i}", "http://site.test:8080/", "site.test:8080")
    probe("unlisted_port_after_bundle", "http://site.test:2222/", "site.test:2222")
print(json.dumps(out))
'''


def _p95(values: list[float]) -> float:
    s = sorted(values)
    return s[max(0, int(round(0.95 * len(s))) - 1)]


@live_only(_docker_ready(ENVOY_IMAGE, PY_IMAGE), "docker or a local image (amastan/envoy:dev, python) is missing")
class WasmBypassLiveTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.id = uuid.uuid4().hex[:8]
        cls.net = f"w2b1-{cls.id}"
        cls.tmp = Path(tempfile.mkdtemp(prefix="w2b1-", dir=os.environ.get("TMPDIR")))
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
        renderer = _load(ROOT / "scripts/runtime/render-envoy-configs.py", "render_envoy_configs_w2b1_live")
        guard = {"version": 1, "resolvers": [{"address": SITE_IP, "port": 53}], "resolver_source": "test",
                 "appliance_addresses": ["192.0.2.11", "192.0.2.10"]}
        cfg = {"enforce": True, "shadow": False, "tls_inspect": False, "classify_jwt": "e2e.e2e.e2e",
               "policy_bundle": json.dumps(_inline_l1_bundle())}
        tpl = (ROOT / "config/envoy-standard.yaml.tmpl").read_text(encoding="utf-8")
        (t / "envoy.yaml").write_text(renderer.render_text(ROOT, tpl, cfg, guard_template=True, proxy_guard=guard),
                                      encoding="utf-8")
        (t / "dynamic").mkdir()
        (t / "dynamic/listeners.yaml").write_text("resources: []\n")
        (t / "site.py").write_text(SITE)
        (t / "sidecar.py").write_text(SIDECAR)
        (t / "client.py").write_text(CLIENT)
        shutil.copy(ROOT / "config/my_wasm_filter.wasm", t / "my_wasm_filter.wasm")
        for dirpath, _d, files in os.walk(t):
            os.chmod(dirpath, 0o755)
            for f in files:
                os.chmod(Path(dirpath, f), 0o644)

    @classmethod
    def _client(cls, phase: str) -> dict:
        m = ["--pull", "never", "--memory", "512m"]
        r = cls._run("run", "--rm", "--network", cls.net, *m, "-v", f"{cls.tmp}/client.py:/client.py:ro", PY_IMAGE,
                     "python", "/client.py", ENVOY_IP, phase, SITE_IP, timeout=600)
        if r.returncode or not r.stdout.strip():
            raise AssertionError(f"client failed: {r.stdout[-1500:]} {r.stderr[-1500:]}")
        return json.loads(r.stdout.strip().splitlines()[-1])

    @classmethod
    def _exec_json(cls, container: str, url: str):
        r = cls._run("exec", container, "python3", "-c", f"import urllib.request;print(urllib.request.urlopen("
                     f"'{url}').read().decode())")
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
             "-e", f"E2E_ADMIN_PORT={ADMIN_PORT}", "-e", f"E2E_BUNDLE={json.dumps(_inline_l1_bundle())}",
             "-v", f"{t}/sidecar.py:/app.py:ro",
             "-v", f"{ROOT}/sidecar/app/connect_policy.py:/connect_policy.py:ro", PY_IMAGE, "python3", "/app.py"],
            ["--name", f"{cls.net}-envoy", "--network", cls.net, "--ip", ENVOY_IP, *m,
             "-v", f"{t}/envoy.yaml:/etc/envoy/envoy.yaml:ro", "-v", f"{t}/dynamic:/etc/envoy/dynamic:ro",
             "-v", f"{t}/my_wasm_filter.wasm:/etc/envoy/my_wasm_filter.wasm:ro",
             "--entrypoint", "envoy", ENVOY_IMAGE, "-c", "/etc/envoy/envoy.yaml", "--disable-hot-restart",
             "--concurrency", "2"],
        ]
        for args in starts:
            r = run("run", "-d", *args)
            if r.returncode:
                raise AssertionError(f"container did not start: {r.stderr.strip()}")
        deadline = time.time() + 40
        while "all dependencies initialized. starting workers" not in run("logs", f"{cls.net}-envoy").stderr:
            if time.time() > deadline:
                raise AssertionError(f"envoy did not start: {run('logs', f'{cls.net}-envoy').stderr[-2500:]}")
            time.sleep(1)
        time.sleep(4)   # sidecar_cluster resolves (STRICT_DNS), the stubs listen
        started = time.time()
        cls.a = cls._client("a")
        # The port list rides on the 60 s bundle refresh: wait for every worker's first fetch (concurrency 2).
        deadline = started + 150
        while cls._exec_json(f"{cls.net}-sidecar", "http://127.0.0.1:8000/seen")["bundle_fetches"] < 2:
            if time.time() > deadline:
                raise AssertionError("the Wasm filter never fetched the bundle")
            time.sleep(2)
        time.sleep(2)
        cls.b = cls._client("b")
        cls.sidecar = cls._exec_json(f"{cls.net}-sidecar", "http://127.0.0.1:8000/seen")
        cls.site = cls._exec_json(f"{cls.net}-site", "http://127.0.0.1:9000/")
        cls.envoy_log = run("logs", f"{cls.net}-envoy").stderr
        lat = cls.a.pop("latency")
        cls.lat = lat
        print("\nW2-B1 live probes, phase a:", json.dumps(cls.a, indent=1))
        print("W2-B1 live probes, phase b:", json.dumps(cls.b, indent=1))
        print("W2-B1 classify calls:", json.dumps(cls.sidecar["classify"], indent=1))
        print("W2-B1 stub origin saw:", json.dumps([s for s in cls.site if s["host"] != "cached.up.test"
                                                    and s["host"] != "nocache.up.test"], indent=1))
        cached = [ms for _s, ms, _b in lat["cached"]]
        held = [ms for _s, ms, _b in lat["held"]]
        print(f"W2-B1 10 MiB uploads (ms): cached p50={sorted(cached)[len(cached) // 2]} p95={_p95(cached)}; "
              f"held p50={sorted(held)[len(held) // 2]} p95={_p95(held)}; added p95={_p95(held) - _p95(cached):.2f}")

    @classmethod
    def tearDownClass(cls):
        for c in ("site", "sidecar", "envoy"):
            subprocess.run(["docker", "rm", "-f", f"{cls.net}-{c}"], capture_output=True, timeout=60)
        subprocess.run(["docker", "network", "rm", cls.net], capture_output=True, timeout=60)
        shutil.rmtree(cls.tmp, ignore_errors=True)

    # ---- helpers

    def _site(self, host: str) -> list[dict]:
        return [s for s in self.site if s["host"].split(":")[0] == host]

    def _blocked_by_proxy(self, name: str, r: dict) -> None:
        self.assertEqual(r["status"], 403, f"{name}: {r}")
        self.assertNotIn("x-envoy-upstream-service-time", r["head"], f"{name}: the origin answered: {r}")

    def _classified(self, url: str, method: str = "GET") -> list[dict]:
        return [c for c in self.sidecar["classify"] if c["url"] == url and c["method"] == method]

    # ---- F-005: path and Upgrade header

    def test_r07_static_paths_on_a_blocked_host_get_the_block(self):
        self._blocked_by_proxy("blocked_root", self.a["blocked_root"])
        for p in ("/regress/app.js", "/regress/logo.png", "/regress/report.pdf", "/robots.txt"):
            self._blocked_by_proxy(p, self.a["r07" + p])
            # The L1 block came first (no static bypass), then the sidecar's block page (enforce on, FA-063).
            self.assertEqual(len(self._classified("http://blocked.test" + p)), 1, p)
        self.assertEqual(self._site("blocked.test"), [], "the blocked origin saw a request")

    def test_r08_a_websocket_upgrade_on_a_blocked_host_gets_the_block(self):
        self._blocked_by_proxy("r08", self.a["r08"])
        self.assertEqual(len(self._classified("http://blocked.test/ws")), 1)

    def test_a_cached_sidecar_block_covers_the_static_paths(self):
        self._blocked_by_proxy("sideblock_root", self.a["sideblock_root"])
        self._blocked_by_proxy("sideblock_js", self.a["sideblock_js"])
        self.assertEqual(self._site("sideblock.test"), [])

    def test_an_unlisted_websocket_is_classified(self):
        self.assertEqual(len(self._classified("http://site.test/ws")), 1, self.sidecar["classify"])
        self.assertTrue(all(c["keyed"] for c in self.sidecar["classify"]), "the filter says its L2 key has the port")

    def test_plain_http_to_an_ip_follows_the_ip_rule(self):
        self._blocked_by_proxy("ip_plain", self.a["ip_plain"])
        self._blocked_by_proxy("ip_static", self.a["ip_static"])
        self.assertIn("IP address destination", self.a["ip_plain"]["body"])
        self.assertEqual([s for s in self._site(SITE_IP) if s["port"] == 80], [])

    # ---- F-009: uploads wait for their verdict

    def test_an_upload_to_a_blocked_host_never_reaches_the_origin(self):
        for name, path in (("up_blocked_1mib", "/upload"), ("up_blocked_1mib_chunked", "/upload-chunked"),
                           ("up_blocked_small", "/upload-small")):
            self.assertEqual(self.a[name]["status"], 403, f"{name}: {self.a[name]}")
            self.assertEqual(len(self._classified("http://blocked.test" + path, "POST")), 1, f"{name}: held for a verdict")
        self.assertEqual(sum(s["bytes"] for s in self._site("blocked.test")), 0, self._site("blocked.test"))
        self.assertEqual(self._site("blocked.test"), [])

    def test_an_upload_to_an_allowed_host_arrives_whole(self):
        r = self.a["up_allowed_2mib"]
        self.assertEqual((r["status"], r["body"]), (200, f"got {2 << 20}"), r)
        self.assertEqual([s["bytes"] for s in self._site("site.test") if s["path"] == "/upload"], [2 << 20])

    def test_a_held_10_mib_upload_adds_at_most_50_ms_at_p95(self):
        for kind in ("cached", "held"):
            bad = [x for x in self.lat[kind] if x[0] != 200 or x[2] != f"got {10 << 20}"]
            self.assertEqual(bad, [], f"{kind}: every 10 MiB upload arrives whole (no 413)")
        cached = [ms for _s, ms, _b in self.lat["cached"]]
        held = [ms for _s, ms, _b in self.lat["held"]]
        held_calls = len(self._classified("http://nocache.up.test/big", "POST"))
        self.assertEqual(held_calls, 20, "every held upload asked the sidecar")
        self.assertEqual(len(self._classified("http://cached.up.test/big", "POST")), 0, "the cached host never did")
        self.assertLessEqual(_p95(held) - _p95(cached), 50.0, (cached, held))

    # ---- P3-4: the port list on plain HTTP and upgrades

    def test_a_websocket_to_an_unlisted_port_is_refused_port_not_allowed(self):
        for name in ("ws_port_ip", "ws_port_unrouted", "plain_port_name"):
            r = self.a[name]
            self.assertEqual(r["status"], 403, f"{name}: {r}")
            self.assertIn("x-swg-refused: port_not_allowed", r["head"], f"{name}: {r}")
        self.assertEqual([s for s in self.site if s["port"] == 2222], [], "nothing reached port 2222")
        self.assertEqual(self._classified("http://site.test:2222/"), [], "refused before classification")

    def test_the_admin_port_list_reaches_the_filter_with_the_bundle(self):
        # Since fix round 2 the filter fetches the bundle about 1 s after start (review P2-1), so this
        # early probe may land before or after the first bundle. Before it: refused by the port rule
        # (80 and 443 only). After it: served. Nothing else is acceptable, and the unlisted port below
        # proves the list, not a blanket allow, is what opens 8080.
        early = self.a["admin_port_before_bundle"]
        if early["status"] == 403:
            self.assertIn("x-swg-refused: port_not_allowed", early["head"], early)
        else:
            self.assertEqual((early["status"], early["body"]), (200, "hello from site"), early)
        for i in range(6):
            r = self.b[f"admin_port_after_bundle_{i}"]
            self.assertEqual((r["status"], r["body"]), (200, "hello from site"), r)
        self.assertEqual(self.b["unlisted_port_after_bundle"]["status"], 403)
        self.assertEqual([s for s in self.site if s["port"] == 2222], [])

    def test_client_chosen_https_scheme_cannot_skip_the_port_rule(self):
        """P2-1: X-Forwarded-Proto, absolute-form https://, and h2c :scheme https refuse an unlisted port."""
        r = self.a["p21_xfp_https"]
        self.assertEqual(r["status"], 403, f"p21_xfp_https: {r}")
        self.assertIn("x-swg-refused: port_not_allowed", r["head"], f"p21_xfp_https: {r}")
        # With use_remote_address: true (W3-R1 r4), Envoy HCM rejects absolute-form https:// over
        # plaintext HTTP itself with 403 Forbidden before Wasm (same as p21_h2c_https below);
        # founder-approved 8 Dec 2026.
        for name in ("p21_abs_https", "p21_h2c_https"):
            r = self.a[name]
            self.assertEqual(r["status"], 403, f"{name}: {r}")
        self.assertEqual([s for s in self.site if s["port"] == 2222], [], "the origin must not see :2222 via a scheme trick")

    def test_a_sidecar_blocked_static_path_is_held_and_blocked(self):
        """P2-2: override/sidecar-only blocks apply to static paths (cold L2)."""
        self._blocked_by_proxy("info_static_first", self.a["info_static_first"])
        self._blocked_by_proxy("sideblock2_txt", self.a["sideblock2_txt"])
        self.assertEqual(len(self._classified("http://sideblock2.test/app.js")), 1)
        self.assertEqual(self._site("sideblock2.test"), [], self._site("sideblock2.test"))

    def test_head_after_get_on_a_static_path_is_classified_separately(self):
        """P2-2: HEAD and GET static paths use separate L2 keys (~STATIC suffix)."""
        self.assertEqual(len(self._classified("http://sideblock2.test/app.js", "GET")), 1)
        head = self.a["sideblock2_head"]
        self.assertEqual(head["status"], 403, head)
        self.assertEqual(len(self._classified("http://sideblock2.test/app.js", "HEAD")), 1)

    # ---- P3-2: CONNECT verdicts are cached per port

    def test_a_cached_connect_allow_never_opens_another_port(self):
        first, again = self.a["connect_443_first"], self.a["connect_443_again"]
        self.assertEqual((first["status"], again["status"]), (200, 200), (first, again))
        self.assertEqual(len(self._classified("https://site.test:443", "CONNECT")), 1,
                         "the second tunnel to :443 came from the port-bound L2 entry")
        for name in ("connect_22", "connect_site_22"):
            r = self.a[name]
            self.assertEqual(r["status"], 403, f"{name}: {r}")
            self.assertNotIn("SSH-2.0", r["body"])
        self.assertEqual(len(self._classified("https://site.test:22", "CONNECT")), 1, "asked, never served from :443")


if __name__ == "__main__":
    unittest.main()
