"""F-084 (W2-A), live: no raw tunnel through the proxy.

The real rendered envoy-standard (inspection on), on the derived image amastan/envoy:dev, with the TLS
bump built from this tree (amastan/tls-bump:e2e, never the stale :dev tag) and a fake sidecar that runs
the real CONNECT decision (sidecar/app/connect_policy.py). Everything is local, on private networks in
10.213.0.0/16 created and removed here: a stub site answers DNS for its .test names, serves an SSH-like
banner on 22 and TLS (a certificate from a throwaway "public" CA Envoy trusts) on 443 and 8443. No public
host decides a result.

Envoy runs with the image's own entrypoint, not compose's amastan-envoy-entrypoint.sh: its W1-F nftables
rules reject marked traffic to every attached subnet, which here is where the stub site lives. The rendered
inspected listener only trusts the bump's compose subnet 172.31.2.0/29; the test renders it, then points that
one prefix at its own bump network (10.213.82.0/29), and changes nothing else.
"""

from __future__ import annotations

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
BUMP_IMAGE = "amastan/tls-bump:e2e"  # built here from Dockerfile.tls-bump (F-144; never :dev)
PY_IMAGE = "python:3.12-alpine@sha256:c5ba3deef00c7758561a0f03c26f44f10589263d40e732b8748e0d1f38f6dd89"
FRONT, BUMPNET = "10.213.81", "10.213.82"
SITE_IP, ENVOY_IP = f"{FRONT}.20", f"{FRONT}.30"
NOT_ALLOWED_IP, BLOCKED_IP = f"{FRONT}.21", f"{FRONT}.22"     # nothing listens there: refused before any connect
BANNER = b"SSH-2.0-w2a-banner"
REQUIRE = os.environ.get("AMASTAN_REQUIRE_LIVE") == "1"


def _load(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(module)
    return module


def _docker_ready(*images: str) -> bool:
    if not shutil.which("docker") or not shutil.which("openssl"):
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
    if REQUIRE:
        def fail(cls):
            def setUpClass(c):
                raise AssertionError(f"AMASTAN_REQUIRE_LIVE=1 but this live proof cannot run: {why}")
            cls.setUpClass = classmethod(setUpClass)
            return cls
        return fail
    return unittest.skip(why)


SITE = r'''
import os, socket, ssl, struct, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
SELF = os.environ["SELF_IP"]
NAMES = {"site.test", "blocked.test", "banner.test"}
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
def banner():
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind((SELF, 22)); s.listen(8)
    while True:
        c, _ = s.accept(); c.sendall(b"SSH-2.0-w2a-banner\r\n"); c.close()
class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def do_GET(self):
        b = b"hello from site"
        self.send_response(200); self.send_header("content-length", str(len(b))); self.end_headers(); self.wfile.write(b)
    def log_message(self, *a): pass
def tls(port):
    srv = ThreadingHTTPServer((SELF, port), H)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain("/site.crt", "/site.key")
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    srv.serve_forever()
for f in (dns, banner):
    threading.Thread(target=f, daemon=True).start()
threading.Thread(target=tls, args=(8443,), daemon=True).start()
tls(443)
'''

# argv: envoy_host then probes "CONNECT|<target>|<sni or ->|<inner path or ->". PROXY v1 first (HAProxy's).
CLIENT = r'''
import json, socket, ssl, sys
host = sys.argv[1]
out = {}
for probe in sys.argv[2:]:
    _, target, sni, path = probe.split("|")
    r = {"connect": 0, "raw": "", "tls": "", "issuer": "", "inner": 0, "body": ""}
    try:
        s = socket.create_connection((host, 80), timeout=10)
        s.sendall(f"PROXY TCP4 10.213.81.99 {host} 40000 80\r\n".encode())
        s.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode())
        head = b""
        while b"\r\n\r\n" not in head:
            c = s.recv(1)
            if not c:
                break
            head += c
        r["connect"] = int(head.split(b" ")[1]) if head.startswith(b"HTTP/") else 0
        if r["connect"] == 200 and sni == "raw":
            s.settimeout(4)
            try:
                r["raw"] = s.recv(64).decode(errors="replace").strip()
            except OSError as e:
                r["raw"] = f"<{type(e).__name__}>"
        elif r["connect"] == 200:
            ctx = ssl.create_default_context(cafile="/bump-ca.crt")
            if sni == "-":
                ctx.check_hostname = False
            try:
                t = ctx.wrap_socket(s, server_hostname=None if sni == "-" else sni)
                r["tls"] = "ok"
                r["issuer"] = dict(x[0] for x in t.getpeercert()["issuer"]).get("commonName", "")
                if path != "-":
                    h = sni + (":" + target.rsplit(":", 1)[1] if not target.endswith(":443") else "")
                    t.sendall(f"GET {path} HTTP/1.1\r\nHost: {h}\r\nConnection: close\r\n\r\n".encode())
                    data = b""
                    while True:
                        c = t.recv(65536)
                        if not c:
                            break
                        data += c
                    hd, _, body = data.partition(b"\r\n\r\n")
                    r["inner"] = int(hd.split(b" ")[1]) if hd.startswith(b"HTTP/") else 0
                    r["body"] = body[:60].decode(errors="replace")
            except (OSError, ssl.SSLError) as e:
                r["tls"] = f"failed: {type(e).__name__}"
    except OSError as e:
        r["raw"] = f"<{type(e).__name__}>"
    out[probe] = r
print(json.dumps(out))
'''

PROBES = {
    "ip_port_22": f"CONNECT|{SITE_IP}:22|raw|-",
    "name_port_22": "CONNECT|banner.test:22|raw|-",
    "extra_port": "CONNECT|site.test:8443|site.test|/",
    "ip_not_allowed": f"CONNECT|{NOT_ALLOWED_IP}:443|site.test|/",
    "ip_allowed_sni_ok": f"CONNECT|{SITE_IP}:443|site.test|/",
    "ip_allowed_sni_blocked": f"CONNECT|{SITE_IP}:443|blocked.test|/",
    "ip_allowed_no_sni": f"CONNECT|{SITE_IP}:443|-|-",
    "ip_blocked": f"CONNECT|{BLOCKED_IP}:443|site.test|/",
    "name_blocked": "CONNECT|blocked.test:443|blocked.test|/",
    "name_ok": "CONNECT|site.test:443|site.test|/",
}


@live_only(_docker_ready(ENVOY_IMAGE, PY_IMAGE), "docker, openssl or a local image (amastan/envoy:dev, python) is missing")
class NoRawTunnelLiveTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.id = uuid.uuid4().hex[:8]
        cls.net, cls.bnet = f"w2a-front-{cls.id}", f"w2a-bump-{cls.id}"
        cls.tmp = Path(tempfile.mkdtemp(prefix="w2a-", dir=os.environ.get("TMPDIR")))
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
        # F-144: build the bump from this tree under its own tag (as the e2e harnesses do).
        b = cls._run("build", "-q", "--pull=false", "-f", str(ROOT / "Dockerfile.tls-bump"),
                     "-t", BUMP_IMAGE, str(ROOT), timeout=900)
        if b.returncode:
            why = f"cannot build {BUMP_IMAGE} from this tree: {(b.stderr or '').strip()[-400:]}"
            if REQUIRE:
                raise AssertionError(f"AMASTAN_REQUIRE_LIVE=1 but this live proof cannot run: {why}")
            raise unittest.SkipTest(why)

        def ssl_(*a):
            subprocess.run(["openssl", *a], check=True, capture_output=True, timeout=60, cwd=t)
        ssl_("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "pub.key", "-out", "pub.crt", "-days", "1",
             "-subj", "/CN=w2a-public-ca")
        ssl_("req", "-newkey", "rsa:2048", "-nodes", "-keyout", "site.key", "-out", "site.csr", "-subj", "/CN=site.test")
        (t / "site.ext").write_text("subjectAltName=DNS:site.test,DNS:blocked.test\n")
        ssl_("x509", "-req", "-in", "site.csr", "-CA", "pub.crt", "-CAkey", "pub.key", "-CAcreateserial",
             "-out", "site.crt", "-days", "1", "-extfile", "site.ext")
        (t / "bump").mkdir()
        ssl_("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "bump/ca.key", "-out", "bump/ca.crt",
             "-days", "1", "-subj", "/CN=w2a-appliance-ca", "-addext", "basicConstraints=critical,CA:TRUE",
             "-addext", "keyUsage=critical,keyCertSign,cRLSign")
        renderer = _load(ROOT / "scripts/runtime/render-envoy-configs.py", "render_envoy_configs_w2a_live")
        guard = {"version": 1, "resolvers": [{"address": SITE_IP, "port": 53}], "resolver_source": "test",
                 "appliance_addresses": ["192.0.2.11", "192.0.2.10"]}
        cfg = {"enforce": True, "shadow": False, "tls_inspect": True, "classify_jwt": "e2e.e2e.e2e"}
        tpl = (ROOT / "config/envoy-standard.yaml.tmpl").read_text(encoding="utf-8")
        out = renderer.render_text(ROOT, tpl, cfg, guard_template=True, proxy_guard=guard)
        trusted = 'direct_remote_ip: { address_prefix: "172.31.2.0", prefix_len: 29 }'
        assert out.count(trusted) == 1, "the inspected listener's bump-only source rule moved"
        (t / "envoy.yaml").write_text(out.replace(trusted, f'direct_remote_ip: {{ address_prefix: "{BUMPNET}.0", '
                                                         'prefix_len: 29 }'), encoding="utf-8")
        (t / "dynamic").mkdir()
        (t / "dynamic/listeners.yaml").write_text("resources: []\n")
        (t / "site.py").write_text(SITE)
        (t / "client.py").write_text(CLIENT)
        shutil.copy(ROOT / "config/my_wasm_filter.wasm", t / "my_wasm_filter.wasm")
        for dirpath, _d, files in os.walk(t):
            os.chmod(dirpath, 0o755)
            for f in files:
                os.chmod(Path(dirpath, f), 0o644)

    @classmethod
    def _start(cls):
        t, run = cls.tmp, cls._run
        for net, sub, extra in ((cls.net, f"{FRONT}.0/24", []), (cls.bnet, f"{BUMPNET}.0/29", ["--internal"])):
            r = run("network", "create", *extra, "--subnet", sub, net)
            if r.returncode:
                raise AssertionError(f"cannot create {sub}: {r.stderr.strip()}")
        m = ["--pull", "never", "--memory", "512m"]
        starts = [
            ["--name", f"{cls.net}-site", "--network", cls.net, "--ip", SITE_IP, *m, "-e", f"SELF_IP={SITE_IP}",
             "-v", f"{t}/site.py:/site.py:ro", "-v", f"{t}/site.crt:/site.crt:ro", "-v", f"{t}/site.key:/site.key:ro",
             PY_IMAGE, "python", "-u", "/site.py"],
            ["--name", f"{cls.net}-sidecar", "--network", cls.net, "--network-alias", "sidecar-a", *m,
             "-e", "E2E_INSPECTION=1", "-e", "E2E_EXTRA_PORTS=8443", "-e", f"E2E_ALLOWED_IPS={SITE_IP},{BLOCKED_IP}",
             "-e", f"E2E_BLOCKED=blocked.test,{BLOCKED_IP}",
             "-v", f"{ROOT}/tests/scripts/fake_sidecar_connect.py:/app.py:ro",
             "-v", f"{ROOT}/sidecar/app/connect_policy.py:/connect_policy.py:ro", PY_IMAGE, "python3", "/app.py"],
            ["--name", f"{cls.net}-bump", "--network", cls.bnet, "--network-alias", "tls-bump", "--user", "10003:10003",
             "--read-only", "--cap-drop", "ALL", *m, "-e", "BUMP_UPSTREAM=http://envoy-a:10001",
             "-v", f"{t}/bump:/certs:ro", BUMP_IMAGE],
            ["--name", f"{cls.net}-envoy", "--network", cls.net, "--ip", ENVOY_IP, "--network-alias", "envoy-a", *m,
             "-v", f"{t}/envoy.yaml:/etc/envoy/envoy.yaml:ro", "-v", f"{t}/dynamic:/etc/envoy/dynamic:ro",
             "-v", f"{t}/my_wasm_filter.wasm:/etc/envoy/my_wasm_filter.wasm:ro",
             "-v", f"{t}/pub.crt:/etc/ssl/certs/ca-certificates.crt:ro",
             "--entrypoint", "envoy", ENVOY_IMAGE, "-c", "/etc/envoy/envoy.yaml", "--disable-hot-restart"],
        ]
        for args in starts:
            r = run("run", "-d", *args)
            if r.returncode:
                raise AssertionError(f"container did not start: {r.stderr.strip()}")
        r = run("network", "connect", "--alias", "envoy-a", cls.bnet, f"{cls.net}-envoy")
        if r.returncode:
            raise AssertionError(f"cannot attach Envoy to the bump network: {r.stderr.strip()}")
        deadline = time.time() + 40
        # Ready means the workers run: Envoy logs "starting main dispatch loop" several seconds before
        # its listeners accept (the Wasm VM compiles in between), and a probe in that gap is refused.
        while "all dependencies initialized. starting workers" not in run("logs", f"{cls.net}-envoy").stderr:
            if time.time() > deadline:
                raise AssertionError(f"envoy did not start: {run('logs', f'{cls.net}-envoy').stderr[-2500:]}")
            time.sleep(1)
        time.sleep(4)   # tls_bump_cluster and sidecar_cluster resolve (STRICT_DNS), the fake sidecar listens
        # The admin's extra port reaches the filter with its first bundle (about 1 s after start, per worker).
        deadline = time.time() + 30
        while True:
            seen = run("exec", f"{cls.net}-sidecar", "python3", "-c",
                       "import urllib.request,sys;sys.stdout.write(urllib.request.urlopen('http://127.0.0.1:8000/seen',timeout=5).read().decode())")
            try:
                if json.loads(seen.stdout or "{}").get("bundle_fetches", 0) >= 1:
                    break
            except ValueError:
                pass
            if time.time() > deadline:
                raise AssertionError(f"the Wasm filter never fetched the bundle: {seen.stdout[-300:]} {seen.stderr[-300:]}")
            time.sleep(1)
        time.sleep(3)   # every worker fetches its own copy within the same second
        r = run("run", "--rm", "--network", cls.net, *m, "-v", f"{t}/client.py:/client.py:ro",
                "-v", f"{t}/bump/ca.crt:/bump-ca.crt:ro", PY_IMAGE, "python", "/client.py", ENVOY_IP,
                *PROBES.values(), timeout=300)
        if r.returncode or not r.stdout.strip():
            raise AssertionError(f"client failed: {r.stdout[-1500:]} {r.stderr[-1500:]}")
        by_probe = json.loads(r.stdout.strip().splitlines()[-1])
        cls.r = {k: by_probe[v] for k, v in PROBES.items()}
        seen = run("exec", f"{cls.net}-sidecar", "python3", "-c",
                   "import urllib.request;print(urllib.request.urlopen('http://127.0.0.1:8000/seen').read().decode())")
        cls.seen = json.loads(seen.stdout)
        cls.envoy_log = run("logs", f"{cls.net}-envoy").stderr
        print("\nW2-A live probes:", json.dumps(cls.r, indent=1))
        print("W2-A Activity rows the sidecar wrote:", json.dumps(cls.seen["activity"], indent=1))
        print("W2-A tunnel audits the Wasm filter sent:", json.dumps(cls.seen["audits"], indent=1))

    @classmethod
    def tearDownClass(cls):
        for c in ("site", "sidecar", "bump", "envoy"):
            subprocess.run(["docker", "rm", "-f", f"{cls.net}-{c}"], capture_output=True, timeout=60)
        for n in (cls.net, cls.bnet):
            subprocess.run(["docker", "network", "rm", n], capture_output=True, timeout=60)
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def _audit(self, target: str) -> list[tuple[str, str]]:
        """The Activity rows the sidecar wrote for this CONNECT target (classify time, see connect_policy)."""
        return [(a["verdict"], a["reason"]) for a in self.seen["activity"] if a["url"].endswith(target)]

    def test_ip_on_port_22_is_refused_without_a_banner(self):
        r = self.r["ip_port_22"]
        self.assertEqual(r["connect"], 403, r)
        self.assertNotIn("SSH-2.0", r["raw"])
        self.assertIn(("block", "port not allowed"), self._audit(f"{SITE_IP}:22"))

    def test_name_on_port_22_is_refused_port_not_allowed(self):
        r = self.r["name_port_22"]
        self.assertEqual(r["connect"], 403, r)
        self.assertNotIn("SSH-2.0", r["raw"])
        self.assertIn(("block", "port not allowed"), self._audit("banner.test:22"))

    def test_an_allowed_extra_port_works_through_inspection(self):
        r = self.r["extra_port"]
        self.assertEqual((r["connect"], r["tls"], r["issuer"], r["inner"]), (200, "ok", "w2a-appliance-ca", 200), r)
        self.assertIn("hello from site", r["body"])

    def test_an_ip_not_on_the_allow_list_is_refused(self):
        r = self.r["ip_not_allowed"]
        self.assertEqual(r["connect"], 403, r)
        self.assertIn(("block", "IP address destination"), self._audit(f"{NOT_ALLOWED_IP}:443"))

    def test_an_allow_listed_ip_is_inspected_by_its_sni(self):
        ok, blocked, none = self.r["ip_allowed_sni_ok"], self.r["ip_allowed_sni_blocked"], self.r["ip_allowed_no_sni"]
        self.assertEqual((ok["connect"], ok["tls"], ok["issuer"], ok["inner"]), (200, "ok", "w2a-appliance-ca", 200), ok)
        self.assertIn(("allow", "inspected (allow-listed IP)"), self._audit(f"{SITE_IP}:443"))
        self.assertEqual((blocked["connect"], blocked["issuer"], blocked["inner"]), (200, "w2a-appliance-ca", 403), blocked)
        self.assertIn("E2E BLOCKED", blocked["body"])
        # No SNI: the bump cannot mint a certificate; the handshake fails (fail closed, CTO ruling 3).
        self.assertEqual(none["connect"], 200, none)
        self.assertTrue(none["tls"].startswith("failed"), none)

    def test_an_ip_on_the_block_list_is_refused_and_a_blocked_name_after_inspection(self):
        ip, name = self.r["ip_blocked"], self.r["name_blocked"]
        self.assertEqual(ip["connect"], 403, ip)
        self.assertIn(("block", "blocked IP address"), self._audit(f"{BLOCKED_IP}:443"))
        self.assertEqual((name["connect"], name["issuer"], name["inner"]), (200, "w2a-appliance-ca", 403), name)

    def test_an_ordinary_name_is_inspected(self):
        r = self.r["name_ok"]
        self.assertEqual((r["connect"], r["issuer"], r["inner"]), (200, "w2a-appliance-ca", 200), r)

    def test_no_connect_ever_reached_the_plain_tunnel_route_raw(self):
        """Every CONNECT in this run was inspected or refused: nothing left on the plain route with a banner."""
        for k, r in self.r.items():
            self.assertNotIn("SSH-2.0", r["raw"], k)
            if r["connect"] == 200 and r["issuer"]:
                self.assertEqual(r["issuer"], "w2a-appliance-ca", k)


if __name__ == "__main__":
    unittest.main()
