"""W2-B2 live: one POST /audit/edge-decisions record per local Wasm decision.

Proves three local decisions under enforce-on (as shipped): L1 allow, L2 cache hit, and a
port_refused refusal. (An L1 block with enforce on is classified for the appeal page — FA-063 —
so that row is written by the sidecar, not this emitter.) Needs the rebuilt Wasm binary (CTO
rebuilds config/my_wasm_filter.wasm), amastan/envoy:dev, Docker, and 10.213.0.0/16. No public DNS.

Gate: AMASTAN_REQUIRE_LIVE=1 fails when Docker or the image is missing.
"""

from __future__ import annotations

import base64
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
NET = "10.213.85"
SITE_IP, ENVOY_IP = f"{NET}.20", f"{NET}.30"
L1_VERSION = 21


def _load(path: Path, name: str):
    import importlib.util
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(module)
    return module


def _docker_ready(*images: str) -> bool:
    if not shutil.which("docker"):
        return False
    try:
        return all(
            subprocess.run(["docker", "image", "inspect", i], capture_output=True, timeout=30).returncode == 0
            for i in images
        )
    except (OSError, subprocess.TimeoutExpired):
        return False


def live_only(ready: bool, why: str):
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
    suffix = b"SWGSUF1\0" + (1).to_bytes(2, "little") + bytes(4) + bytes(4) + bytes(14)
    return {
        "version": L1_VERSION,
        "suffix_b64": base64.b64encode(suffix).decode(),
        "block_exact": ["blocked.test"],
        "allow_exact": ["allowed.test"],
    }


SITE = r'''
import json, os, socket, struct, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
SELF = os.environ["SELF_IP"]
NAMES = {"allowed.test", "blocked.test", "sideblock.test", "site.test"}
SEEN, LOCK = [], threading.Lock()
def known(name):
    return name in NAMES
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
class H(BaseHTTPRequestHandler):
    def do_GET(self):
        with LOCK:
            SEEN.append({"host": (self.headers.get("host") or "").lower(), "path": self.path})
        body = b"hello from site"
        self.send_response(200); self.send_header("content-length", str(len(body))); self.end_headers(); self.wfile.write(body)
    def log_message(self, *a): pass
class Control(BaseHTTPRequestHandler):
    def do_GET(self):
        with LOCK:
            body = json.dumps(SEEN).encode()
        self.send_response(200); self.send_header("content-length", str(len(body))); self.end_headers(); self.wfile.write(body)
    def log_message(self, *a): pass
threading.Thread(target=dns, daemon=True).start()
threading.Thread(target=ThreadingHTTPServer(("127.0.0.1", 9000), Control).serve_forever, daemon=True).start()
ThreadingHTTPServer((SELF, 80), H).serve_forever()
'''

SIDECAR = r'''
import json, os, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit
BUNDLE = json.loads(os.environ["E2E_BUNDLE"])
EDGE, CLASSIFY, FETCHES, LOCK = [], [], [0], threading.Lock()
def host_of(url):
    return (urlsplit(url if "://" in url else "https://" + url).hostname or "").lower()
class H(BaseHTTPRequestHandler):
    def _send(self, obj, code=200):
        body = json.dumps(obj).encode()
        self.send_response(code); self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(body))); self.end_headers(); self.wfile.write(body)
    def do_GET(self):
        if self.path == "/seen":
            with LOCK:
                return self._send({"edge": list(EDGE), "classify": list(CLASSIFY), "bundle_fetches": FETCHES[0]})
        if self.path.startswith("/edge-policy/bundle"):
            with LOCK:
                FETCHES[0] += 1
            return self._send({"version": BUNDLE["version"], "bundle": BUNDLE,
                               "http_ports": [80, 443], "connect_ports": [443]})
        self._send({"ok": True})
    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("content-length") or 0))
        try:
            req = json.loads(raw or b"{}")
        except ValueError:
            req = {}
        if self.path == "/audit/edge-decisions":
            with LOCK:
                EDGE.extend(req.get("records") or [])
            return self._send({"ok": True})
        if self.path.startswith("/classify"):
            url = str(req.get("url", ""))
            with LOCK:
                CLASSIFY.append({"url": url, "method": str(req.get("method", "")).upper(), "path": self.path})
            host = host_of(url)
            if host in {"blocked.test", "sideblock.test"}:
                return self._send({"verdict": "block", "score": 1.0, "cacheable": host == "sideblock.test",
                                   "block_html": "<h1>E2E BLOCKED</h1>"})
            return self._send({"verdict": "allow", "score": 0.1, "cacheable": True})
        self._send({"ok": True})
    def log_message(self, *a): pass
ThreadingHTTPServer(("0.0.0.0", 8000), H).serve_forever()
'''

CLIENT = r'''
import json, socket, sys, time
HOST = sys.argv[1]
def get(authority, path="/", headers=None):
    s = socket.create_connection((HOST, 80), timeout=20)
    extra = "".join(f"{k}: {v}\r\n" for k, v in (headers or {}).items())
    s.sendall(
        f"PROXY TCP4 10.213.85.99 {HOST} 40000 80\r\n"
        f"GET {path} HTTP/1.1\r\nHost: {authority}\r\n{extra}Connection: close\r\n\r\n".encode()
    )
    data = b""
    while True:
        c = s.recv(65536)
        if not c:
            break
        data += c
    s.close()
    head, _, body = data.partition(b"\r\n\r\n")
    status = int(head.split(b" ")[1]) if head.startswith(b"HTTP/") else 0
    return {"status": status, "head": head.decode(errors="replace").lower(),
            "body": body[:80].decode(errors="replace")}
# L2 warm then hit; L1 allow; unlisted port refusal (local, before classify).
out = {
    "l2_warm": get("sideblock.test", "/"),
    "l2_hit": get("sideblock.test", "/again"),
    "l1_allow": get("allowed.test", "/home"),
    "port_refused": get("site.test:2222", "/"),
}
time.sleep(2.5)  # ≤ 2 s batch flush
print(json.dumps(out))
'''


@live_only(_docker_ready(ENVOY_IMAGE, PY_IMAGE), "docker or a local image (amastan/envoy:dev, python) is missing")
class EdgeDecisionsLiveTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.id = uuid.uuid4().hex[:8]
        cls.net = f"w2b2-{cls.id}"
        cls.tmp = Path(tempfile.mkdtemp(prefix="w2b2-", dir=os.environ.get("TMPDIR")))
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
        renderer = _load(ROOT / "scripts/runtime/render-envoy-configs.py", "render_envoy_configs_w2b2_live")
        guard = {
            "version": 1,
            "resolvers": [{"address": SITE_IP, "port": 53}],
            "resolver_source": "test",
            "appliance_addresses": ["192.0.2.11", "192.0.2.10"],
        }
        cfg = {
            "enforce": True,
            "shadow": False,
            "tls_inspect": False,
            "classify_jwt": "e2e.e2e.e2e",
            "policy_bundle": json.dumps(_inline_l1_bundle()),
        }
        tpl = (ROOT / "config/envoy-standard.yaml.tmpl").read_text(encoding="utf-8")
        (t / "envoy.yaml").write_text(
            renderer.render_text(ROOT, tpl, cfg, guard_template=True, proxy_guard=guard),
            encoding="utf-8",
        )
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
    def _exec_json(cls, container: str, url: str):
        r = cls._run(
            "exec",
            container,
            "python3",
            "-c",
            f"import urllib.request;print(urllib.request.urlopen('{url}').read().decode())",
        )
        return json.loads(r.stdout)

    @classmethod
    def _start(cls):
        t, run = cls.tmp, cls._run
        r = run("network", "create", "--subnet", f"{NET}.0/24", cls.net)
        if r.returncode:
            raise AssertionError(f"cannot create {NET}.0/24: {r.stderr.strip()}")
        m = ["--pull", "never", "--memory", "512m"]
        starts = [
            [
                "--name", f"{cls.net}-site", "--network", cls.net, "--ip", SITE_IP, *m,
                "-e", f"SELF_IP={SITE_IP}", "-v", f"{t}/site.py:/site.py:ro",
                PY_IMAGE, "python", "-u", "/site.py",
            ],
            [
                "--name", f"{cls.net}-sidecar", "--network", cls.net, "--network-alias", "sidecar-a", *m,
                "-e", f"E2E_BUNDLE={json.dumps(_inline_l1_bundle())}",
                "-v", f"{t}/sidecar.py:/app.py:ro", PY_IMAGE, "python3", "/app.py",
            ],
            [
                "--name", f"{cls.net}-envoy", "--network", cls.net, "--ip", ENVOY_IP, *m,
                "-v", f"{t}/envoy.yaml:/etc/envoy/envoy.yaml:ro",
                "-v", f"{t}/dynamic:/etc/envoy/dynamic:ro",
                "-v", f"{t}/my_wasm_filter.wasm:/etc/envoy/my_wasm_filter.wasm:ro",
                "--entrypoint", "envoy", ENVOY_IMAGE, "-c", "/etc/envoy/envoy.yaml",
                "--disable-hot-restart", "--concurrency", "2",
            ],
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
        time.sleep(4)
        # Wait for the policy bundle so L1 lists are loaded in every worker.
        deadline = time.time() + 90
        while cls._exec_json(f"{cls.net}-sidecar", "http://127.0.0.1:8000/seen")["bundle_fetches"] < 2:
            if time.time() > deadline:
                raise AssertionError("the Wasm filter never fetched the bundle")
            time.sleep(1)
        time.sleep(1)
        r = run(
            "run", "--rm", "--network", cls.net, *m,
            "-v", f"{t}/client.py:/client.py:ro", PY_IMAGE, "python", "/client.py", ENVOY_IP,
            timeout=120,
        )
        if r.returncode or not r.stdout.strip():
            raise AssertionError(f"client failed: {r.stdout[-1500:]} {r.stderr[-1500:]}")
        cls.probes = json.loads(r.stdout.strip().splitlines()[-1])
        # Give the ≤2 s batcher time to flush after the client already slept 2.5 s.
        time.sleep(1)
        cls.sidecar = cls._exec_json(f"{cls.net}-sidecar", "http://127.0.0.1:8000/seen")
        print("\nW2-B2 probes:", json.dumps(cls.probes, indent=1))
        print("W2-B2 edge records:", json.dumps(cls.sidecar["edge"], indent=1))
        print("W2-B2 classify:", json.dumps(cls.sidecar["classify"], indent=1))

    @classmethod
    def tearDownClass(cls):
        for c in ("site", "sidecar", "envoy"):
            subprocess.run(["docker", "rm", "-f", f"{cls.net}-{c}"], capture_output=True, timeout=60)
        subprocess.run(["docker", "network", "rm", cls.net], capture_output=True, timeout=60)
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_one_record_each_for_l1_allow_l2_hit_and_port_refused(self):
        edge = self.sidecar["edge"]
        by = {}
        for rec in edge:
            self.assertNotIn("path", rec)
            self.assertEqual(len(rec.get("path_hash") or ""), 64, rec)
            by.setdefault(rec["decided_by"], []).append(rec)
        self.assertGreaterEqual(len(by.get("allow_list", [])), 1, edge)
        self.assertGreaterEqual(len(by.get("l2_cache", [])), 1, edge)
        self.assertGreaterEqual(len(by.get("port_refused", [])), 1, edge)
        # Warm classify for sideblock; the second GET must be L2 only.
        sideblock_classify = [c for c in self.sidecar["classify"] if "sideblock.test" in c["url"]]
        self.assertEqual(len(sideblock_classify), 1, sideblock_classify)
        self.assertEqual(self.probes["l1_allow"]["status"], 200, self.probes["l1_allow"])
        self.assertEqual(self.probes["l2_hit"]["status"], 403, self.probes["l2_hit"])
        self.assertEqual(self.probes["port_refused"]["status"], 403, self.probes["port_refused"])
        self.assertIn("x-swg-refused: port_not_allowed", self.probes["port_refused"]["head"])


if __name__ == "__main__":
    unittest.main()
