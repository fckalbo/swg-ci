"""F-106, live: a site removed from the block list must not stay blocked because the edge-policy version came back.

From W2-A2's reproduction (tests/scripts/test_unblock_aba_live.py, untracked in wt/w2-a2), adapted (W2-B1 fix
round 2): the versions and bundles the fake sidecar serves are now the ones the **real** snapshot builder
(sidecar/app/edge_policy/snapshot_builder.build_edge_policy_snapshot) produces for "unblocked", "blocked" and
"unblocked again", so the test fails while the builder reuses a version and passes once every change gets a new one.

The Wasm filter's L2 verdict cache key is (host, method, JA3, snapshot version). If a block is cached under the
starting version before the filter's 60 s refresh picks up the "blocked" one, and the removal brings the starting
version back, that block is served again until its 10-minute TTL (the unlucky timing, scenario a).

Real rendered envoy-standard on amastan/envoy:dev with the committed Wasm filter, a fake sidecar serving /classify
and /edge-policy/bundle, a stub site; private network 10.213.83.0/24 created and removed here; nothing public.
Each scenario runs on a fresh Envoy: block, GET, unblock, GET, wait for one bundle refresh, GET.
  a. block cached before the filter's refresh (the unlucky timing, the VM case): cleared at the next refresh;
  b. block cached after the refresh (the lucky timing): cleared at the next refresh;
  c. the counter restored far ahead between the block and the removal: the version jumps, still cleared.
"""

from __future__ import annotations

import asyncio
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
SUB = "10.213.83"
SITE_IP, SIDECAR_IP, ENVOY_IP = f"{SUB}.20", f"{SUB}.21", f"{SUB}.30"

SITE = r'''
import os, socket, struct, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
SELF = os.environ["SELF_IP"]
def dns():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind((SELF, 53))
    while True:
        q, peer = s.recvfrom(512); i, labels = 12, []
        while q[i]:
            labels.append(q[i + 1:i + 1 + q[i]].decode()); i += 1 + q[i]
        name, qtype = ".".join(labels).lower(), struct.unpack("!H", q[i + 1:i + 3])[0]
        ok = name == "example.test"
        out = struct.pack("!HHHHHH", struct.unpack("!H", q[:2])[0], 0x8180 | (0 if ok else 3), 1, 1 if ok and qtype == 1 else 0, 0, 0) + q[12:i + 5]
        if ok and qtype == 1:
            out += b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 5, 4) + socket.inet_aton(SELF)
        s.sendto(out, peer)
class H(BaseHTTPRequestHandler):
    def do_GET(self):
        b = b"SITE"; self.send_response(200); self.send_header("content-length", "4"); self.end_headers(); self.wfile.write(b)
    def log_message(self, *a): pass
threading.Thread(target=dns, daemon=True).start()
ThreadingHTTPServer((SELF, 80), H).serve_forever()
'''

# Serves the real builder's bundles in order: /bundles.json = [unblocked, blocked, unblocked again]; each /__ctl
# (block, unblock) moves to the next one. /classify blocks example.test while it is on the block list.
SIDECAR = r'''
import json, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
BUNDLES = json.load(open("/bundles.json"))
S = {"i": 0, "blocked": False, "fetches": [], "classify": 0}
L = threading.Lock()
class H(BaseHTTPRequestHandler):
    def _send(self, code, obj):
        b = json.dumps(obj).encode(); self.send_response(code); self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(b))); self.end_headers(); self.wfile.write(b)
    def do_GET(self):
        if self.path.startswith("/edge-policy/bundle"):
            with L:
                inner = BUNDLES[S["i"]]; S["fetches"].append(inner["version"])
            return self._send(200, {"version": inner["version"], "content_hash": f"h{S['i']}", "bundle": inner})
        if self.path == "/__seen":
            with L:
                return self._send(200, {k: S[k] for k in ("fetches", "classify", "i", "blocked")})
        self._send(200, {"ok": True})
    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("content-length") or 0))
        if self.path == "/__ctl":
            with L:
                S["blocked"] = bool(json.loads(raw)["blocked"]); S["i"] += 1
            return self._send(200, {"ok": True})
        if self.path.startswith("/classify"):
            with L:
                S["classify"] += 1; blocked = S["blocked"]
            if blocked:
                return self._send(200, {"verdict": "block", "score": 1.0, "reason": "blocklisted", "block_html": "<h1>BLOCKED</h1>"})
            return self._send(200, {"verdict": "allow", "score": 0.1})
        self._send(200, {"ok": True})
    def log_message(self, *a): pass
ThreadingHTTPServer(("0.0.0.0", 8000), H).serve_forever()
'''

CLIENT = r'''
import socket, sys, json, urllib.request
cmd = sys.argv[1]
if cmd == "get":
    s = socket.create_connection((sys.argv[2], 80), timeout=10)
    s.sendall(b"PROXY TCP4 10.213.83.99 " + sys.argv[2].encode() + b" 40000 80\r\n")
    s.sendall(b"GET http://example.test/ HTTP/1.1\r\nHost: example.test\r\nConnection: close\r\n\r\n")
    d = b""
    while True:
        c = s.recv(4096)
        if not c: break
        d += c
    print(int(d.split(b" ")[1]) if d.startswith(b"HTTP/") else 0)
else:
    url = f"http://{sys.argv[2]}:8000/" + ("__ctl" if cmd == "ctl" else "__seen")
    data = json.dumps({"blocked": sys.argv[3] == "1"}).encode() if cmd == "ctl" else None
    print(urllib.request.urlopen(urllib.request.Request(url, data=data, method="POST" if data else "GET"), timeout=10).read().decode())
'''


def _load(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(module)
    return module


def _ready() -> bool:
    try:
        return bool(shutil.which("docker")) and all(
            subprocess.run(["docker", "image", "inspect", i], capture_output=True, timeout=30).returncode == 0
            for i in (ENVOY_IMAGE, PY_IMAGE))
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


def run(*a, timeout=120):
    return subprocess.run(["docker", *a], capture_output=True, text=True, timeout=timeout)


class _ListsRedis:
    """Just what build_edge_policy_snapshot reads and writes: the lists, the build lock, the licence GET, and the
    version counter (nothing calls INCR before fix round 2)."""

    def __init__(self, block: set[str]):
        self.block, self.kv = block, {}

    async def scard(self, key):
        return 1 if "whitelist" in key else len(self.block)

    async def sscan(self, key, cursor=0, count=1000):
        return 0, (["good.test"] if "whitelist" in key else sorted(self.block))

    async def set(self, key, value, ex=None, nx=False):
        if nx and key in self.kv:
            return False
        self.kv[key] = str(value)
        return True

    async def get(self, key):
        return self.kv.get(key)

    async def delete(self, *keys):
        for k in keys:
            self.kv.pop(k, None)

    async def incr(self, key):
        self.kv[key] = str(int(self.kv.get(key, "0")) + 1)
        return int(self.kv[key])

    async def hgetall(self, key):  # swg:overrides (PR 175): this harness sets no override
        return {}

    async def smembers(self, key):  # category index (W2-PF28 N23: Lite builds read it): this harness sets none
        return set()

    async def eval(self, script, numkeys, *args):  # Redis EVAL stand-in: the build lock's compare-and-delete
        if self.kv.get(args[0]) == args[numkeys]:
            self.kv.pop(args[0], None)
            return 1
        return 0


class _RulesCollection:
    """A Mongo collection stand-in for ``identity_rules`` and ``identity_rules_rev``: the builder's scoped-set
    provider reads both (W11 M6, ``identity/rules.py`` ``read_rules`` / ``read_rules_rev``). This harness stores no
    person or group rule and no rule counter, as on a box before its first rule write: no row, and rev 0."""

    def __init__(self, docs: list[dict] | None = None):
        self.docs = list(docs or [])

    def _match(self, flt: dict) -> list[dict]:
        return [dict(d) for d in self.docs if all(d.get(k) == v for k, v in flt.items())]

    async def find_one(self, flt):
        found = self._match(flt)
        return found[0] if found else None

    def find(self, flt):
        rows = self._match(flt)

        class _Cursor:
            async def to_list(self, length=None):
                return rows if length is None else rows[:length]

        return _Cursor()


def real_bundles(*, restore_counter_ahead: bool = False) -> list[dict]:
    """The inner Wasm bundles the real snapshot builder publishes for: unblocked, example.test blocked, unblocked."""
    from sidecar.app import config, database
    from sidecar.app.edge_policy import snapshot_builder as sb

    saved = {k: getattr(config, k) for k in ("EDGE_POLICY_ENABLED", "EDGE_POLICY_DIR", "EDGE_POLICY_EXACT_MAX",
                                             "EDGE_POLICY_SNAPSHOT_MAX_DOMAINS", "EDGE_POLICY_BLOOM_BITS",
                                             "EDGE_POLICY_BLOOM_HASHES")}
    saved_redis = database.redis_client
    saved_rules = (database.identity_rules_collection, database.identity_rules_rev_collection)
    policy_dir = Path(tempfile.mkdtemp(prefix="w2b1-aba-policy-", dir=os.environ.get("TMPDIR")))
    redis = _ListsRedis(set())
    try:
        for k, v in (("EDGE_POLICY_ENABLED", True), ("EDGE_POLICY_DIR", str(policy_dir)), ("EDGE_POLICY_EXACT_MAX", 10),
                     ("EDGE_POLICY_SNAPSHOT_MAX_DOMAINS", 100), ("EDGE_POLICY_BLOOM_BITS", 4096),
                     ("EDGE_POLICY_BLOOM_HASHES", 5)):
            setattr(config, k, v)
        database.redis_client = redis
        # W11 M6: the scoped-set provider reads the person and group rules; none here, so the bundle is unscoped.
        database.identity_rules_collection = _RulesCollection()
        database.identity_rules_rev_collection = _RulesCollection()
        bundles = []
        for step in ("unblocked", "blocked", "unblocked again"):
            redis.block = {"example.test"} if step == "blocked" else set()
            if step == "unblocked again" and restore_counter_ahead:
                key = "swg:edge_policy:version:global"
                redis.kv[key] = str(int(redis.kv.get(key, "0")) + 1_000_000)
            out = asyncio.run(sb.build_edge_policy_snapshot("global"))
            assert not out.get("skipped"), out
            outer = json.loads((policy_dir / "wasm_plugin_config.json").read_text(encoding="utf-8"))
            bundles.append(json.loads(outer["policy_bundle"]))
        return bundles
    finally:
        for k, v in saved.items():
            setattr(config, k, v)
        database.redis_client = saved_redis
        database.identity_rules_collection, database.identity_rules_rev_collection = saved_rules
        shutil.rmtree(policy_dir, ignore_errors=True)


@live_only(_ready(), "docker or a local image (amastan/envoy:dev, python) is missing")
class UnblockAbaLiveTests(unittest.TestCase):
    def _scenario(self, bundles: list[dict], cache_after_refresh: bool) -> dict:
        tag = uuid.uuid4().hex[:6]
        net = f"w2b1-aba-{tag}"
        tmp = Path(tempfile.mkdtemp(prefix="w2b1-aba-", dir=os.environ.get("TMPDIR")))
        try:
            renderer = _load(ROOT / "scripts/runtime/render-envoy-configs.py", f"r_{tag}")
            guard = {"version": 1, "resolvers": [{"address": SITE_IP, "port": 53}], "resolver_source": "test",
                     "appliance_addresses": ["192.0.2.11", "192.0.2.10"]}
            cfg = {"enforce": True, "shadow": False, "tls_inspect": False, "classify_jwt": "e2e.e2e.e2e",
                   "policy_bundle": json.dumps(bundles[0])}
            tpl = (ROOT / "config/envoy-standard.yaml.tmpl").read_text(encoding="utf-8")
            (tmp / "envoy.yaml").write_text(renderer.render_text(ROOT, tpl, cfg, guard_template=True, proxy_guard=guard))
            (tmp / "dynamic").mkdir()
            (tmp / "dynamic/listeners.yaml").write_text("resources: []\n")
            for n, body in (("site.py", SITE), ("sidecar.py", SIDECAR), ("client.py", CLIENT)):
                (tmp / n).write_text(body)
            (tmp / "bundles.json").write_text(json.dumps(bundles))
            shutil.copy(ROOT / "config/my_wasm_filter.wasm", tmp / "my_wasm_filter.wasm")
            for d, _x, files in os.walk(tmp):
                os.chmod(d, 0o755)
                for f in files:
                    os.chmod(Path(d, f), 0o644)
            self.assertEqual(run("network", "create", "--internal", "--subnet", f"{SUB}.0/24", net).returncode, 0)
            m = ["--pull", "never", "--memory", "512m"]
            for args in (
                ["--name", f"{net}-site", "--network", net, "--ip", SITE_IP, *m, "-e", f"SELF_IP={SITE_IP}",
                 "-v", f"{tmp}/site.py:/s.py:ro", PY_IMAGE, "python", "-u", "/s.py"],
                ["--name", f"{net}-sidecar", "--network", net, "--ip", SIDECAR_IP, "--network-alias", "sidecar-a", *m,
                 "-v", f"{tmp}/sidecar.py:/s.py:ro", "-v", f"{tmp}/bundles.json:/bundles.json:ro",
                 PY_IMAGE, "python", "-u", "/s.py"],
                ["--name", f"{net}-envoy", "--network", net, "--ip", ENVOY_IP, *m,
                 "-v", f"{tmp}/envoy.yaml:/etc/envoy/envoy.yaml:ro", "-v", f"{tmp}/dynamic:/etc/envoy/dynamic:ro",
                 "-v", f"{tmp}/my_wasm_filter.wasm:/etc/envoy/my_wasm_filter.wasm:ro",
                 "--entrypoint", "envoy", ENVOY_IMAGE, "-c", "/etc/envoy/envoy.yaml", "--disable-hot-restart"],
            ):
                r = run("run", "-d", *args)
                self.assertEqual(r.returncode, 0, r.stderr)
            t0 = time.time()
            while "all dependencies initialized. starting workers" not in run("logs", f"{net}-envoy").stderr:
                self.assertLess(time.time() - t0, 40)
                time.sleep(1)
            time.sleep(3)
            cl = ["run", "--rm", "--network", net, *m, "-v", f"{tmp}/client.py:/c.py:ro", PY_IMAGE, "python", "/c.py"]

            def get():
                return int(run(*cl, "get", ENVOY_IP).stdout.strip() or 0)

            def ctl(blocked):
                run(*cl, "ctl", SIDECAR_IP, "1" if blocked else "0")

            def seen():
                return json.loads(run(*cl, "seen", SIDECAR_IP).stdout)

            def wait_fetch_after(n):
                t = time.time()
                while len(seen()["fetches"]) <= n:
                    self.assertLess(time.time() - t, 100, "no bundle refresh")
                    time.sleep(2)
                time.sleep(2)

            out = {"versions": [b["version"] for b in bundles], "cache_after_refresh": cache_after_refresh}
            ctl(True)
            if cache_after_refresh:
                wait_fetch_after(len(seen()["fetches"]))       # the filter picks up the "blocked" version first
            out["blocked_get"] = get()
            out["classify_after_block"] = seen()["classify"]
            ctl(False)
            out["right_after_removal"] = get()
            n = len(seen()["fetches"])
            wait_fetch_after(n)                                 # one bundle refresh after the removal
            out["after_one_refresh"] = get()
            s = seen()
            out["classify_total"] = s["classify"]
            out["bundle_versions_fetched"] = s["fetches"]
            logs = run("logs", f"{net}-envoy").stderr
            out["l2_hits"] = logs.count("L2 shared cache hit host=example.test")
            out["bundle_refreshed_lines"] = [ln.split("]")[-1].strip() for ln in logs.splitlines()
                                             if "policy bundle refreshed" in ln]
            print(f"\nscenario cache_after_refresh={cache_after_refresh}:", json.dumps(out, indent=1))
            return out
        finally:
            for c in ("site", "sidecar", "envoy"):
                run("rm", "-f", f"{net}-{c}")
            run("network", "rm", net)
            shutil.rmtree(tmp, ignore_errors=True)

    def test_a_unlucky_timing_the_unblocked_site_is_served_after_one_refresh(self):
        """F-106 as QA saw it: the block was cached under the starting version, before the filter's refresh."""
        bundles = real_bundles()
        v0, v1, v2 = (b["version"] for b in bundles)
        r = self._scenario(bundles, False)
        self.assertEqual(r["blocked_get"], 403, r)
        # W2-PF8: the filter refreshes every 5 s, so the unblock may already be served by the first GET after
        # the removal (each probe here is a container start); before it the block was always still cached.
        self.assertIn(r["right_after_removal"], (403, 200), r)
        self.assertEqual(r["after_one_refresh"], 200, f"versions {(v0, v1, v2)}: {r}")
        self.assertGreater(r["classify_total"], r["classify_after_block"], "the sidecar (now allow) was asked again")

    def test_b_lucky_timing_the_unblocked_site_is_served_after_one_refresh(self):
        r = self._scenario(real_bundles(), True)
        self.assertEqual(r["blocked_get"], 403, r)
        self.assertEqual(r["after_one_refresh"], 200, r)

    def test_c_a_counter_restored_far_ahead_still_clears_at_the_next_refresh(self):
        """A version that jumps up (a Redis restore, another box's counter) is just another new version."""
        bundles = real_bundles(restore_counter_ahead=True)
        v0, v1, v2 = (b["version"] for b in bundles)
        r = self._scenario(bundles, False)
        self.assertEqual(r["blocked_get"], 403, r)
        self.assertEqual(r["after_one_refresh"], 200, f"versions {(v0, v1, v2)}: {r}")
        self.assertGreater(v2, v1 + 999_999, (v0, v1, v2))


class UnblockAbaBundlesTests(unittest.TestCase):
    """W11-ABA-HARNESS-IDENTITY-RULES: the three bundles the live proof serves, built by the real snapshot builder
    with no docker. The live class above skips wherever its images are missing (CI among them), so a build this
    harness cannot make must fail here, on every run, not only in a live gate run."""

    def test_the_real_builder_publishes_unblocked_blocked_unblocked(self):
        bundles = real_bundles()
        versions = [b["version"] for b in bundles]
        self.assertEqual(len(bundles), 3, versions)
        self.assertLess(versions[0], versions[1], versions)
        self.assertLess(versions[1], versions[2], versions)

    def test_a_counter_restored_far_ahead_is_still_built(self):
        v0, v1, v2 = (b["version"] for b in real_bundles(restore_counter_ahead=True))
        self.assertGreater(v2, v1 + 999_999, (v0, v1, v2))


if __name__ == "__main__":
    unittest.main()
