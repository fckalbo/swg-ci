"""W2-PF8, live: R26 (one Activity row per request, finding 14), D4 (the row shows the request, finding 18)
and R28 (an unblock reaches users within seconds, finding 15), through the real filter.

Real rendered envoy-standard on amastan/envoy:dev with the committed Wasm filter (config/my_wasm_filter.wasm),
enforce on and the verdict cache at Lite's 60 s; a fake sidecar on a private network in 10.213.87.0/24 that
decides at once (as the real one does after a list change) and publishes a new snapshot version
REBUILD_S after each change (the 2 s debounce plus the build); a stub origin answering DNS for its .test names.

- R26: R26's own pattern (3 rounds of: a block-listed host, an allow-listed host, 4 unlisted hosts, one
  CONNECT; 1.5 s between rounds). The edge-decision batches the filter flushes are then fed to the real
  sidecar writer (sidecar/app/classifier_routes.audit_edge_decisions and log_request, in this process,
  Redis frozen inside one 1 s window as a flush is): one row per record, no dup_count above 1.
- D4: every plain-HTTP record says scheme http; the row reads http://host (no path: W2-B2 sends only its hash).
- R28: three block/unblock cycles as R28 runs them (block, wait blocked, three reads, remove, poll every
  second), while four clients keep the proxy busy: each unblock within REBUILD_S + one refresh + 3 s.
"""

from __future__ import annotations

import asyncio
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
from unittest.mock import AsyncMock, MagicMock

ROOT = Path(__file__).resolve().parents[2]
ENVOY_IMAGE = "amastan/envoy:dev"
PY_IMAGE = "python:3.12-alpine@sha256:c5ba3deef00c7758561a0f03c26f44f10589263d40e732b8748e0d1f38f6dd89"
NET = "10.213.87"
SITE_IP, ENVOY_IP = f"{NET}.20", f"{NET}.30"
PC = f"{NET}.101"
DEBOUNCE_S, BUILD_S = 2, 10   # the sidecar's rebuild debounce, and a slow build (the box under the full regression run)
REBUILD_S = DEBOUNCE_S + BUILD_S
REFRESH_S = 5           # the filter's bundle refresh after W2-PF8
# A change during a rebuild waits for it, then for its own debounce and build (the builder's rerun), then the filter's
# refresh: at most two rebuilds and one refresh after the removal (W2-PF12).
UNBLOCK_BOUND_S = 2 * REBUILD_S + REFRESH_S + 3
START_VERSION = 31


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


def _suffix_b64() -> str:
    return base64.b64encode(b"SWGSUF1\0" + (1).to_bytes(2, "little") + bytes(4) + bytes(4) + bytes(14)).decode()


SITE = r'''
import os, socket, struct, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
SELF = os.environ["SELF_IP"]
def known(name):
    return name.endswith(".test")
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
def tcp443():
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind((SELF, 443)); s.listen(64)
    while True:
        c, _ = s.accept(); threading.Timer(2, c.close).start()
class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def do_GET(self):
        body = b"hello from site"
        self.send_response(200); self.send_header("content-length", str(len(body)))
        self.send_header("connection", "close"); self.end_headers(); self.wfile.write(body)
    def log_message(self, *a): pass
threading.Thread(target=dns, daemon=True).start()
threading.Thread(target=tcp443, daemon=True).start()
ThreadingHTTPServer((SELF, 80), H).serve_forever()
'''

# Decides at once (as the real sidecar does after a list change). Rebuilds the snapshot as the real builder does
# (W2-PF12): each change bumps the policy generation and schedules a rebuild after DEBOUNCE_S; a change while one is
# pending runs it once more; the build reads the generation, then the lists, takes BUILD_S, and publishes a new
# version only when sidecar/app/edge_policy/version_rule.py says so (mounted when the tree has it; without it, the
# rule before W2-PF12: only when the content changed). Answers a filter that already has the current version
# without the snapshot body; records what the filter sends.
SIDECAR = r'''
import importlib.util, json, os, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit
DEBOUNCE_S, BUILD_S = float(os.environ["DEBOUNCE_S"]), float(os.environ["BUILD_S"])
SUFFIX = os.environ["SUFFIX_B64"]
if os.path.exists("/version_rule.py"):
    _spec = importlib.util.spec_from_file_location("version_rule", "/version_rule.py")
    _vr = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(_vr)
    publish_new_version = _vr.publish_new_version
else:
    def publish_new_version(previous, content_hash, generation):
        return not previous.get("ready") or previous.get("content_hash") != content_hash
L = threading.Lock()
S = {"blocked": set(), "version": int(os.environ["START_VERSION"]), "snap_blocked": [], "fetches": 0, "have": 0, "bodies": 0,
     "gen": 0, "prev": {"ready": True, "content_hash": "[]", "policy_generation": 0}, "pending": False, "rerun": False,
     "builds": []}
SEEN = {"edge": [], "tunnel": [], "classify": 0}
def build():
    with L:
        gen = S["gen"]
        content = sorted(S["blocked"])
    time.sleep(BUILD_S)
    content_hash = json.dumps(content)
    with L:
        same = S["prev"].get("content_hash") == content_hash
        moved = S["prev"].get("policy_generation") != gen
        new = publish_new_version(S["prev"], content_hash, gen)
        if new:
            S["version"] += 1
            S["snap_blocked"] = content
            S["prev"] = {"ready": True, "content_hash": content_hash, "policy_generation": gen}
        S["builds"].append({"gen": gen, "same_content": same, "generation_moved": moved, "published": new,
                            "version": S["version"]})
        again, S["rerun"] = S["rerun"], False
        S["pending"] = again
    if again:
        threading.Timer(DEBOUNCE_S, build).start()
def changed():
    with L:
        S["gen"] += 1
        if S["pending"]:
            S["rerun"] = True
            return
        S["pending"] = True
    threading.Timer(DEBOUNCE_S, build).start()
class H(BaseHTTPRequestHandler):
    def _send(self, obj, code=200):
        b = json.dumps(obj).encode()
        self.send_response(code); self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(b))); self.end_headers(); self.wfile.write(b)
    def do_GET(self):
        if self.path == "/seen":
            with L:
                return self._send({**SEEN, "fetches": S["fetches"], "have": S["have"], "bodies": S["bodies"],
                                   "builds": S["builds"]})
        if self.path.startswith("/__ctl/"):
            _, _, what, host = self.path.split("/", 3)
            with L:
                (S["blocked"].add if what == "block" else S["blocked"].discard)(host)
            changed()
            return self._send({"ok": True})
        if self.path.startswith("/edge-policy/bundle"):
            have = self.headers.get("x-amastan-have-version")
            with L:
                S["fetches"] += 1
                S["have"] += 1 if have else 0
                v = S["version"]
                inner = {"version": v, "suffix_b64": SUFFIX, "block_exact": S["snap_blocked"]}
                same = have == str(v)
                S["bodies"] += 0 if same else 1
            return self._send({"version": v, "bundle": None if same else inner, "http_ports": [80, 443],
                               "connect_ports": [443]})
        self._send({"ok": True})
    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("content-length") or 0))
        try:
            req = json.loads(raw or b"{}")
        except ValueError:
            req = {}
        if self.path == "/audit/edge-decisions":
            with L:
                SEEN["edge"].append(req.get("records") or [])
            return self._send({"ok": True})
        if self.path == "/audit/tunnel":
            with L:
                SEEN["tunnel"].append(req)
            return self._send({"ok": True})
        if self.path == "/block-page":
            return self._send({"block_html": "<!DOCTYPE html><html lang=\"en\"><title>blocked</title></html>"})
        if not self.path.startswith("/classify"):
            return self._send({"ok": True})
        url = str(req.get("url", ""))
        host = (urlsplit(url).hostname or "").lower()
        with L:
            SEEN["classify"] += 1
            blocked = host in S["blocked"]
        if req.get("method") == "CONNECT":
            return self._send({"verdict": "allow", "score": 0.1, "inspect": False})
        if blocked:
            return self._send({"verdict": "block", "score": 1.0, "decided_by": "block_list",
                               "block_html": "<!DOCTYPE html><html lang=\"en\"><title>blocked</title></html>"})
        return self._send({"verdict": "allow", "score": 0.1,
                           "decided_by": "allow_list" if host.startswith("n-alw-") else "default_allow"})
    def log_message(self, *a): pass
ThreadingHTTPServer(("0.0.0.0", 8000), H).serve_forever()
'''

CLIENT = r'''
import json, socket, sys, threading, time, urllib.request
PHASE, ENVOY, PC, TOKEN = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
def get(url, src=PC):
    host = url.split("/")[2]
    s = socket.create_connection((ENVOY, 80), timeout=30)
    s.sendall(f"PROXY TCP4 {src} {ENVOY} 40000 80\r\n".encode()
              + f"GET {url} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
    raw = b""
    s.settimeout(30)
    try:
        while True:
            c = s.recv(65536)
            if not c:
                break
            raw += c
    except OSError:
        pass
    s.close()
    head = raw.split(b"\r\n", 1)[0]
    return int(head.split(b" ")[1]) if head.startswith(b"HTTP/") else 0
def connect(target, src=PC):
    s = socket.create_connection((ENVOY, 80), timeout=30)
    s.sendall(f"PROXY TCP4 {src} {ENVOY} 40000 80\r\nCONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode())
    raw = b""
    s.settimeout(10)
    try:
        while b"\r\n\r\n" not in raw:
            c = s.recv(1024)
            if not c:
                break
            raw += c
    except OSError:
        pass
    s.close()
    return int(raw.split(b" ")[1]) if raw.startswith(b"HTTP/") else 0
def ctl(what, host):
    urllib.request.urlopen(f"http://sidecar-a:8000/__ctl/{what}/{host}", timeout=10).read()
out = {}
if PHASE == "r26":
    blk, alw = f"n-blk-{TOKEN}.test", f"n-alw-{TOKEN}.test"
    plain = [f"n-p{i}-{TOKEN}.test" for i in range(4)]
    tunnels = [f"n-t{i}-{TOKEN}.test" for i in range(3)]
    ctl("block", blk)
    time.sleep(1.2)
    sent = []
    for n in range(3):
        for h in [blk, alw] + plain:
            sent.append((h, n, get(f"http://{h}/r{n}")))
        sent.append((tunnels[n], n, connect(f"{tunnels[n]}:443")))
        time.sleep(1.5)
    time.sleep(5)          # the last batch is flushed (at most 2 s) and the tunnel audits land
    out["sent"] = sent
else:  # r28, three cycles while four clients keep the proxy busy
    stop = threading.Event()
    load = [0]
    def busy(i):
        while not stop.is_set():
            get(f"http://load{i}-{TOKEN}.test/x")
            load[0] += 1
    threads = [threading.Thread(target=busy, args=(i,), daemon=True) for i in range(4)]
    for t in threads:
        t.start()
    cycles = []
    for c in range(3):
        host = f"unblock{c}-{TOKEN}.test"
        url = f"http://{host}/"
        ctl("block", host)
        t = time.monotonic()
        while get(url) != 403:
            if time.monotonic() - t > 60:
                break
            time.sleep(0.5)
        for _ in range(3):
            get(url)
        ctl("unblock", host)
        t0 = time.monotonic()
        waited = None
        while time.monotonic() - t0 < 150:
            if get(url) == 200:
                waited = round(time.monotonic() - t0, 1)
                break
            time.sleep(1)
        cycles.append(waited)
    stop.set()
    out["cycles"], out["load_requests"] = cycles, load[0]
print(json.dumps(out))
'''


def _replay(batches: list[list[dict]]) -> list[dict]:
    """Feed the filter's batches to the real sidecar writer; the Activity rows it writes."""
    from fastapi import BackgroundTasks

    from sidecar.app import classifier_io, classifier_routes, database
    from sidecar.app.auth import Identity, set_identity_context
    from sidecar.tests.coalesce_fakes import ClockRedis

    docs: list[dict] = []

    class Mongo:
        async def find_one_and_update(self, query, update, sort=None):
            for d in reversed(docs):
                if all(d.get(k) == v for k, v in query.items()):
                    d.update(update.get("$set") or {})
                    return d
            return None

        update_one = find_one_and_update

    async def direct(doc):
        docs.append(doc)

    saved = (database.mongo_collection, database.redis_client, classifier_io._enqueue_mongo_doc,
             classifier_io.ensure_mongo_log_flusher, classifier_routes.bind_classify_source)
    database.mongo_collection, database.redis_client = Mongo(), ClockRedis()
    classifier_io._enqueue_mongo_doc, classifier_io.ensure_mongo_log_flusher = direct, (lambda: None)
    classifier_routes.bind_classify_source = AsyncMock(return_value=("(no user)", MagicMock()))
    wasm = Identity(user_id="envoy-wasm", tenant_id="global", claims={}, roles=["classifier"])

    async def run():
        set_identity_context("global", "envoy-wasm")
        for records in batches:
            req = MagicMock()
            req.headers = {}
            req.json = AsyncMock(return_value={"jwt_token": "x", "records": records})
            tasks = BackgroundTasks()
            await classifier_routes.audit_edge_decisions(req, tasks, wasm)
            for task in list(tasks.tasks):
                await task()

    try:
        asyncio.run(run())
    finally:
        (database.mongo_collection, database.redis_client, classifier_io._enqueue_mongo_doc,
         classifier_io.ensure_mongo_log_flusher, classifier_routes.bind_classify_source) = saved
    return docs


@live_only(_docker_ready(ENVOY_IMAGE, PY_IMAGE), "docker or a local image (amastan/envoy:dev, python) is missing")
class ActivityUnblockLiveTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.id = uuid.uuid4().hex[:6]
        cls.net = f"w2pf8-{cls.id}"
        cls.tmp = Path(tempfile.mkdtemp(prefix="w2pf8-", dir=os.environ.get("TMPDIR")))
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
        renderer = _load(ROOT / "scripts/runtime/render-envoy-configs.py", "render_envoy_configs_w2pf8_live")
        guard = {"version": 1, "resolvers": [{"address": SITE_IP, "port": 53}], "resolver_source": "test",
                 "appliance_addresses": ["192.0.2.11", "192.0.2.10"]}
        bundle = {"version": START_VERSION, "suffix_b64": _suffix_b64(), "block_exact": []}
        cfg = {"enforce": True, "shadow": False, "tls_inspect": False, "classify_jwt": "e2e.e2e.e2e",
               "verdict_cache_ttl_ms": 60000, "policy_bundle": json.dumps(bundle)}
        tpl = (ROOT / "config/envoy-standard.yaml.tmpl").read_text(encoding="utf-8")
        (t / "envoy.yaml").write_text(renderer.render_text(ROOT, tpl, cfg, guard_template=True, proxy_guard=guard),
                                      encoding="utf-8")
        (t / "dynamic").mkdir()
        (t / "dynamic/listeners.yaml").write_text("resources: []\n")
        (t / "site.py").write_text(SITE)
        (t / "sidecar.py").write_text(SIDECAR)
        (t / "client.py").write_text(CLIENT)
        shutil.copy(ROOT / "config/my_wasm_filter.wasm", t / "my_wasm_filter.wasm")
        rule = ROOT / "sidecar/app/edge_policy/version_rule.py"
        if rule.exists():
            shutil.copy(rule, t / "version_rule.py")
        for dirpath, _d, files in os.walk(t):
            os.chmod(dirpath, 0o755)
            for f in files:
                os.chmod(Path(dirpath, f), 0o644)

    @classmethod
    def _client(cls, phase: str) -> dict:
        r = cls._run("run", "--rm", "--network", cls.net, "--pull", "never", "--memory", "256m",
                     "-v", f"{cls.tmp}/client.py:/client.py:ro", PY_IMAGE, "python", "/client.py", phase,
                     ENVOY_IP, PC, cls.id, timeout=900)
        if r.returncode or not r.stdout.strip():
            raise AssertionError(f"client {phase} failed: {r.stdout[-1500:]} {r.stderr[-1500:]}")
        return json.loads(r.stdout.strip().splitlines()[-1])

    @classmethod
    def _seen(cls) -> dict:
        r = cls._run("exec", f"{cls.net}-sidecar", "python3", "-c",
                     "import urllib.request;print(urllib.request.urlopen('http://127.0.0.1:8000/seen').read().decode())")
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
             "-e", f"DEBOUNCE_S={DEBOUNCE_S}", "-e", f"BUILD_S={BUILD_S}", "-e", f"SUFFIX_B64={_suffix_b64()}",
             "-e", f"START_VERSION={START_VERSION}", "-v", f"{t}/sidecar.py:/app.py:ro",
             *(["-v", f"{t}/version_rule.py:/version_rule.py:ro"] if (t / "version_rule.py").exists() else []),
             PY_IMAGE, "python3", "/app.py"],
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
        time.sleep(4)
        cls.r26 = cls._client("r26")
        cls.seen26 = cls._seen()
        cls.r28 = cls._client("r28")
        cls.seen28 = cls._seen()
        cls.records = [rec for batch in cls.seen26["edge"] for rec in batch]
        cls.rows = _replay(cls.seen26["edge"])
        print("\nW2-PF8 R26 sent:", json.dumps(cls.r26["sent"]))
        print("W2-PF8 edge batches (host, record_id):",
              json.dumps([[(r["host"], r["record_id"][-6:], r.get("scheme")) for r in b] for b in cls.seen26["edge"]]))
        print("W2-PF8 rows:", json.dumps([(d["url"], d["verdict"], d["dup_count"]) for d in cls.rows]))
        print("W2-PF8 R28 unblock seconds:", cls.r28["cycles"], "load requests:", cls.r28["load_requests"],
              "bundle fetches:", cls.seen28["fetches"], "with have-version:", cls.seen28["have"],
              "with a snapshot body:", cls.seen28["bodies"])
        print("W2-PF12 snapshot builds:", json.dumps(cls.seen28["builds"]))

    @classmethod
    def tearDownClass(cls):
        for c in ("site", "sidecar", "envoy"):
            subprocess.run(["docker", "rm", "-f", f"{cls.net}-{c}"], capture_output=True, timeout=60)
        subprocess.run(["docker", "network", "rm", cls.net], capture_output=True, timeout=60)
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def _plain_hosts(self) -> list[str]:
        return [f"n-blk-{self.id}.test", f"n-alw-{self.id}.test"] + [f"n-p{i}-{self.id}.test" for i in range(4)]

    # ---- R26

    def test_r26_the_filter_sends_one_record_per_locally_decided_request(self):
        for h in self._plain_hosts():
            mine = [r for r in self.records if r["host"] == h]
            self.assertEqual(len(mine), 2, f"{h}: rounds 1 and 2 come from the filter's cache: {mine}")
        ids = [r["record_id"] for r in self.records]
        self.assertEqual(len(ids), len(set(ids)), "every record its own id")
        tunnels = [x for x in self.seen26["tunnel"]]
        self.assertEqual(len({x.get("record_id") for x in tunnels}), 3, tunnels)

    def test_r26_the_sidecar_writes_one_row_per_record(self):
        for h in self._plain_hosts():
            mine = [d for d in self.rows if f"//{h}" in d["url"]]
            self.assertEqual(len(mine), 2, f"{h}: {[(d['url'], d['dup_count']) for d in mine]}")
            self.assertEqual([d["dup_count"] for d in mine], [1, 1])
        self.assertEqual(len(self.rows), len(self.records))

    def test_w2pf10_a_cached_record_says_why_its_verdict_was_cached(self):
        """W2-PF10 (finding 21): rounds 1 and 2 come from the cache; each record names the first answer's reason."""
        want = {"n-blk": "block_list", "n-alw": "allow_list", "n-p": "default_allow"}
        for r in self.records:
            if r["method"] == "CONNECT":
                continue
            self.assertEqual(r["decided_by"], "l2_cache", r)
            kind = next(k for k in want if r["host"].startswith(k))
            self.assertEqual(r.get("cached_from"), want[kind], r)

    # ---- D4

    def test_d4_plain_http_records_and_rows_say_http_and_no_port_80(self):
        # A CONNECT can also leave an edge record (when its tunnel audit was not acknowledged first): https.
        for r in self.records:
            self.assertEqual(r.get("scheme"), "https" if r["method"] == "CONNECT" else "http", r)
        plain = set(self._plain_hosts())
        for d in self.rows:
            host = d["url"].split("//", 1)[1].split(":")[0].split("/")[0]
            want = "http://" if host in plain else "https://"
            self.assertTrue(d["url"].startswith(want), d["url"])
            self.assertNotIn(":80", d["url"])
            self.assertNotIn(":443", d["url"])

    # ---- R28

    def test_r28_an_unblock_reaches_users_within_one_refresh_after_the_rebuild_under_load(self):
        cycles = self.r28["cycles"]
        self.assertEqual(len(cycles), 3)
        for waited in cycles:
            self.assertIsNotNone(waited, f"never unblocked: {cycles}")
            self.assertLessEqual(waited, UNBLOCK_BOUND_S, f"{cycles} (bound {UNBLOCK_BOUND_S} s)")
        self.assertGreater(self.r28["load_requests"], 200, "the proxy was busy")

    def test_r28_alone_a_block_removed_before_the_rebuild_still_ends_within_seconds(self):
        """W2-PF12 (item 25): R28 removes the block about 3 s after adding it, inside the add's debounce and build.
        The build then reads the original lists: same content. A new version must still be published (the policy
        generation moved), or the block the sidecar answered meanwhile stays cached for the filter's 60 s TTL."""
        undone = [b for b in self.seen28["builds"] if b["same_content"] and b["generation_moved"]]
        self.assertTrue(undone, "at least one rebuild saw the lists back where they were after a change")
        self.assertTrue(all(b["published"] for b in undone), self.seen28["builds"])

    def test_r28_unchanged_answers_carry_no_snapshot_body(self):
        self.assertGreater(self.seen28["have"], 0, "the filter says which version it has")
        self.assertLess(self.seen28["bodies"], self.seen28["fetches"] / 2, self.seen28)


if __name__ == "__main__":
    unittest.main()
