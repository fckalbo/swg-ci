"""W2-PF5, live: HTTPS inspection to several sites that share addresses (a CDN).

Wave 2 proof box: https://example.com and https://example.net answered 503 through the proxy ("TLS_error ...
CERTIFICATE_VERIFY_FAILED", ssl.fail_verify_san counting up) while example.org on the same CDN answered 200,
and the same addresses gave the right certificate to openssl on the box.

What this reproduces, with local stubs only: a stub "CDN" on two addresses of a private network serves each
name its own certificate by SNI (a default certificate for an unknown name) and, like a CDN, resumes a TLS
session whatever name the client asks for next (one session-ticket key for every site on the address). The
real rendered envoy-standard (inspection on) on amastan/envoy:dev, the real TLS bump built from this tree and
a fake sidecar (allow + inspect) carry a client's requests to four names on those two addresses, one after
the other. Every name with the right certificate must answer 200 on whichever address comes first; a name the
stub serves with another site's certificate, or with the default one, must still be refused.

Everything is on private networks in 10.213.0.0/16 created and removed here. No public host decides a result.
Envoy runs with the image's own binary (not compose's entrypoint): the W1-F nftables rules reject marked
traffic to every attached subnet, which here is where the stub lives. The inspected listener trusts only the
bump's compose subnet; the test points that one prefix at its own bump network and changes nothing else.
"""

from __future__ import annotations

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
BUMP_IMAGE = "amastan/tls-bump:e2e"      # built here from this tree, as tests/productization/tls-inspection-e2e does
PY_IMAGE = "python:3.12-alpine@sha256:c5ba3deef00c7758561a0f03c26f44f10589263d40e732b8748e0d1f38f6dd89"
FRONT, BUMPNET = "10.213.86", "10.213.87"
ADDR_A, ADDR_B, ENVOY_IP = f"{FRONT}.20", f"{FRONT}.21", f"{FRONT}.30"
REQUIRE = os.environ.get("AMASTAN_REQUIRE_LIVE") == "1"
HTTPS_CLUSTER = "dynamic_forward_proxy_https_cluster"

# name -> (certificate the stub serves for that SNI, A records in the order the stub DNS gives them)
SITES = {
    "alpha.test": ("alpha.test", [ADDR_A, ADDR_B]),
    "beta.test": ("beta.test", [ADDR_A, ADDR_B]),
    "gamma.test": ("gamma.test", [ADDR_A, ADDR_B]),
    "delta.test": ("delta.test", [ADDR_B, ADDR_A]),        # the other address first
    "wrongcert.test": ("alpha.test", [ADDR_A, ADDR_B]),    # served with another site's certificate
    "nocert.test": ("default.cdn.test", [ADDR_A, ADDR_B]),  # unknown to the CDN: its default certificate
}
GOOD = ("alpha.test", "beta.test", "gamma.test", "delta.test")
# One request per entry, in this order, each in its own tunnel. The first name leaves its TLS session behind.
ORDER = ["alpha.test", "beta.test", "beta.test", "gamma.test", "delta.test", "alpha.test",
         "wrongcert.test", "nocert.test", "beta.test", "delta.test"]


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


# The stub CDN: DNS for its names (two A records each), TLS on both addresses with one context (so one
# session-ticket key) and a certificate chosen by SNI. Each request and each failed handshake is one JSON
# line on stdout.
SITE = r'''
import json, os, socket, ssl, struct, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
SITES = json.loads(os.environ["SITES"])
ADDRS = os.environ["ADDRS"].split(",")
def answer(q):
    i, labels = 12, []
    while q[i]:
        labels.append(q[i + 1:i + 1 + q[i]].decode()); i += 1 + q[i]
    qtype = struct.unpack("!H", q[i + 1:i + 3])[0]
    name = ".".join(labels).lower()
    addrs = SITES[name][1] if name in SITES and qtype == 1 else []
    out = struct.pack("!HHHHHH", struct.unpack("!H", q[:2])[0], 0x8180 | (0 if name in SITES else 3), 1, len(addrs), 0, 0)
    out += q[12:i + 5]
    for a in addrs:
        out += b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 5, 4) + socket.inet_aton(a)
    return out
def dns():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind((ADDRS[0], 53))
    while True:
        q, peer = s.recvfrom(512); s.sendto(answer(q), peer)
def context(cert):
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); c.load_cert_chain(f"/certs/{cert}.crt", f"/certs/{cert}.key")
    return c
DEFAULT = context("default.cdn.test")
BY_NAME = {name: context(cert) for name, (cert, _a) in SITES.items()}
def pick(sslobj, name, _ctx):
    sslobj.context = BY_NAME.get(name, DEFAULT)
DEFAULT.sni_callback = pick
def say(**kw):
    print(json.dumps(kw), flush=True)
def client_hello(sock):
    """(server name, session-ticket bytes offered) read off the wire, before OpenSSL sees the ClientHello."""
    raw = b""
    for _ in range(50):
        raw = sock.recv(16384, socket.MSG_PEEK)
        if len(raw) >= 5 and len(raw) >= 5 + int.from_bytes(raw[3:5], "big"):
            break
        time.sleep(0.02)
    try:
        p = 5 + 4 + 2 + 32
        p += 1 + raw[p]
        p += 2 + int.from_bytes(raw[p:p + 2], "big")
        p += 1 + raw[p]
        end = p + 2 + int.from_bytes(raw[p:p + 2], "big"); p += 2
        name, ticket = None, 0
        while p + 4 <= min(end, len(raw)):
            kind, n = int.from_bytes(raw[p:p + 2], "big"), int.from_bytes(raw[p + 2:p + 4], "big")
            body = raw[p + 4:p + 4 + n]; p += 4 + n
            if kind == 0 and n >= 5:
                name = body[5:5 + int.from_bytes(body[3:5], "big")].decode()
            if kind == 35:
                ticket = n
        return name, ticket
    except (IndexError, UnicodeDecodeError):
        return None, -1
class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def setup(self):
        self.addr = self.request.getsockname()[0]
        self.asked, self.ticket = client_hello(self.request)
        try:
            self.request = DEFAULT.wrap_socket(self.request, server_side=True)
        except OSError as e:
            say(event="handshake_failed", addr=self.addr, asked=self.asked, ticket_offered=self.ticket, error=str(e)[:90])
            raise
        super().setup()
    def do_GET(self):
        host = (self.headers.get("host") or "").lower()
        say(event="request", addr=self.addr, host=host, asked=self.asked, ticket_offered=self.ticket,
            resumed=bool(self.request.session_reused), tls=self.request.version())
        b = f"site={host} addr={self.addr}".encode()
        self.send_response(200); self.send_header("content-length", str(len(b))); self.end_headers(); self.wfile.write(b)
    def log_message(self, *a): pass
class Server(ThreadingHTTPServer):
    daemon_threads = True
    def handle_error(self, request, client_address): pass
threading.Thread(target=dns, daemon=True).start()
servers = [Server((a, 443), H) for a in ADDRS]
for s in servers[1:]:
    threading.Thread(target=s.serve_forever, daemon=True).start()
say(event="listening", addrs=ADDRS)
servers[0].serve_forever()
'''

# argv: envoy_host, then the names. PROXY v1 first (HAProxy's), CONNECT, TLS that must be the bump's, one GET.
# The first name is retried until it answers (Envoy resolves tls-bump and the sidecar after its start).
CLIENT = r'''
import json, socket, ssl, sys, time
host = sys.argv[1]
def once(name):
    r = {"name": name, "connect": 0, "issuer": "", "inner": 0, "body": "", "tail": ""}
    try:
        s = socket.create_connection((host, 80), timeout=20)
        s.sendall(f"PROXY TCP4 10.213.86.99 {host} 40000 80\r\n".encode())
        s.sendall(f"CONNECT {name}:443 HTTP/1.1\r\nHost: {name}:443\r\n\r\n".encode())
        head = b""
        while b"\r\n\r\n" not in head:
            c = s.recv(1)
            if not c:
                break
            head += c
        r["connect"] = int(head.split(b" ")[1]) if head.startswith(b"HTTP/") else 0
        if r["connect"] != 200:
            return r
        t = ssl.create_default_context(cafile="/bump-ca.crt").wrap_socket(s, server_hostname=name)
        r["issuer"] = dict(x[0] for x in t.getpeercert()["issuer"]).get("commonName", "")
        t.sendall(f"GET / HTTP/1.1\r\nHost: {name}\r\nConnection: close\r\n\r\n".encode())
        data = b""
        while True:
            c = t.recv(65536)
            if not c:
                break
            data += c
        hd, _, body = data.partition(b"\r\n\r\n")
        r["inner"] = int(hd.split(b" ")[1]) if hd.startswith(b"HTTP/") else 0
        r["body"] = body[:240].decode(errors="replace")
        r["tail"] = body[-400:].decode(errors="replace")  # the page's reference line (response flags) is last
    except (OSError, ssl.SSLError) as e:
        r["body"] = f"<{type(e).__name__}: {e}>"
    return r
names = sys.argv[2:]
deadline = time.time() + 60
while True:
    first = once(names[0])
    if first["inner"] == 200 or time.time() > deadline:
        break
    time.sleep(1)
print(json.dumps([first] + [once(n) for n in names[1:]]))
'''

ADMIN_GET = ('my $s = IO::Socket::UNIX->new(Peer => "/tmp/envoy-admin.sock") or die "connect: $!";'
             'print $s "GET %s HTTP/1.1\\r\\nHost: x\\r\\nConnection: close\\r\\n\\r\\n"; print while <$s>;')


@live_only(_docker_ready(ENVOY_IMAGE, PY_IMAGE), "docker, openssl or a local image (amastan/envoy:dev, python) is missing")
class SharedAddressesLiveTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.id = uuid.uuid4().hex[:8]
        cls.net, cls.bnet = f"pf5-front-{cls.id}", f"pf5-bump-{cls.id}"
        cls.tmp = Path(tempfile.mkdtemp(prefix="pf5-", dir=os.environ.get("TMPDIR")))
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
        # The bump under test is this tree's (a cache hit when its sources did not change).
        b = cls._run("build", "-q", "--pull=false", "-f", str(ROOT / "Dockerfile.tls-bump"), "-t", BUMP_IMAGE, str(ROOT),
                     timeout=900)
        if b.returncode:
            why = f"cannot build {BUMP_IMAGE} from this tree: {b.stderr.strip()[-400:]}"
            if REQUIRE:
                raise AssertionError(f"AMASTAN_REQUIRE_LIVE=1 but this live proof cannot run: {why}")
            raise unittest.SkipTest(why)

        def ssl_(*a):
            subprocess.run(["openssl", *a], check=True, capture_output=True, timeout=60, cwd=t)
        ssl_("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "pub.key", "-out", "pub.crt", "-days", "1",
             "-subj", "/CN=pf5-public-ca")
        (t / "certs").mkdir()
        for name in sorted({cert for cert, _a in SITES.values()}):
            ssl_("req", "-newkey", "rsa:2048", "-nodes", "-keyout", f"certs/{name}.key", "-out", f"{name}.csr",
                 "-subj", f"/CN={name}")
            (t / f"{name}.ext").write_text(f"subjectAltName=DNS:{name},DNS:*.{name}\n")
            ssl_("x509", "-req", "-in", f"{name}.csr", "-CA", "pub.crt", "-CAkey", "pub.key", "-CAcreateserial",
                 "-out", f"certs/{name}.crt", "-days", "1", "-extfile", f"{name}.ext")
        (t / "bump").mkdir()
        ssl_("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "bump/ca.key", "-out", "bump/ca.crt",
             "-days", "1", "-subj", "/CN=pf5-appliance-ca", "-addext", "basicConstraints=critical,CA:TRUE",
             "-addext", "keyUsage=critical,keyCertSign,cRLSign")
        # The product's TLS inputs for Envoy's own :443 listener (W2-K2): throwaway copies, as compose mounts them.
        (t / "envoy-certs").mkdir()
        shutil.copy(t / "certs/alpha.test.crt", t / "envoy-certs/server.crt")
        shutil.copy(t / "certs/alpha.test.key", t / "envoy-certs/server.key")
        shutil.copy(t / "pub.crt", t / "envoy-certs/ca.crt")
        renderer = _load(ROOT / "scripts/runtime/render-envoy-configs.py", "render_envoy_configs_pf5_live")
        guard = {"version": 1, "resolvers": [{"address": ADDR_A, "port": 53}], "resolver_source": "test",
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
        # Fixed addresses sit below --ip-range, so a container without one never takes the stub's second address.
        for net, args in ((cls.net, ["--subnet", f"{FRONT}.0/24", "--ip-range", f"{FRONT}.128/25"]),
                          (cls.bnet, ["--internal", "--subnet", f"{BUMPNET}.0/29"])):
            r = run("network", "create", *args, net)
            if r.returncode:
                raise AssertionError(f"cannot create the test network {net}: {r.stderr.strip()}")
        m = ["--pull", "never", "--memory", "512m"]
        starts = [
            # NET_ADMIN only to give the stub its second address on the private network.
            ["--name", f"{cls.net}-site", "--network", cls.net, "--ip", ADDR_A, "--cap-add", "NET_ADMIN", *m,
             "-e", f"ADDRS={ADDR_A},{ADDR_B}", "-e", f"SITES={json.dumps(SITES)}",
             "-v", f"{t}/site.py:/site.py:ro", "-v", f"{t}/certs:/certs:ro", PY_IMAGE,
             "sh", "-c", f"ip addr add {ADDR_B}/24 dev eth0 && exec python -u /site.py"],
            ["--name", f"{cls.net}-sidecar", "--network", cls.net, "--network-alias", "sidecar-a", *m,
             "-v", f"{ROOT}/tests/productization/tls-inspection-e2e/fake_sidecar.py:/app.py:ro", PY_IMAGE,
             "python3", "/app.py"],
            ["--name", f"{cls.net}-bump", "--network", cls.bnet, "--network-alias", "tls-bump", "--user", "10003:10003",
             "--read-only", "--cap-drop", "ALL", *m, "-e", "BUMP_UPSTREAM=http://envoy-a:10001",
             "-v", f"{t}/bump:/certs:ro", BUMP_IMAGE],
            ["--name", f"{cls.net}-envoy", "--network", cls.net, "--ip", ENVOY_IP, "--network-alias", "envoy-a", *m,
             "-v", f"{t}/envoy.yaml:/etc/envoy/envoy.yaml:ro", "-v", f"{t}/dynamic:/etc/envoy/dynamic:ro",
             "-v", f"{t}/my_wasm_filter.wasm:/etc/envoy/my_wasm_filter.wasm:ro",
             "-v", f"{t}/envoy-certs:/etc/envoy/certs:ro",
             "-v", f"{ROOT}/config/envoy-sds-leaf.yaml:/etc/envoy/sds/leaf.yaml:ro",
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
        deadline = time.time() + 60
        while "all dependencies initialized. starting workers" not in run("logs", f"{cls.net}-envoy").stderr:
            if time.time() > deadline:
                raise AssertionError(f"envoy did not start: {run('logs', f'{cls.net}-envoy').stderr[-2500:]}")
            time.sleep(1)
        deadline = time.time() + 30
        while '"listening"' not in run("logs", f"{cls.net}-site").stdout:
            if time.time() > deadline:
                raise AssertionError(f"the stub site did not start: {run('logs', f'{cls.net}-site').stderr[-1500:]}")
            time.sleep(1)
        time.sleep(4)   # tls_bump_cluster and sidecar_cluster resolve (STRICT_DNS), the fake sidecar listens
        r = run("run", "--rm", "--network", cls.net, *m, "-v", f"{t}/client.py:/client.py:ro",
                "-v", f"{t}/bump/ca.crt:/bump-ca.crt:ro", PY_IMAGE, "python", "/client.py", ENVOY_IP, *ORDER, timeout=300)
        if r.returncode or not r.stdout.strip():
            raise AssertionError(f"client failed: {r.stdout[-1500:]} {r.stderr[-1500:]}")
        cls.r = json.loads(r.stdout.strip().splitlines()[-1])
        cls.site = [json.loads(line) for line in run("logs", f"{cls.net}-site").stdout.splitlines()
                    if line.startswith("{")]
        cls.stats = cls._admin(f"/stats?filter=cluster.{HTTPS_CLUSTER}.(ssl|upstream_cx_total|upstream_cx_connect_fail)")
        cls.hosts = [line for line in cls._admin("/clusters").splitlines() if line.startswith(f"{HTTPS_CLUSTER}::1")]
        print("\nW2-PF5 requests through the proxy, in order:")
        for i, x in enumerate(cls.r, 1):
            print(f"  {i:2}. https://{x['name']}/ -> connect={x['connect']} inner={x['inner']} {x['body'][:150]!r}")
        print("W2-PF5 what the stub CDN saw:")
        for x in cls.site:
            if x.get("event") != "listening":
                print("  ", json.dumps(x))
        print("W2-PF5 Envoy, https forward cluster:")
        for line in cls.stats.splitlines():
            if re.search(r"ssl\.(fail_verify|handshake|session_reused|connection_error)|upstream_cx_(total|connect_fail):", line):
                print("  ", line)
        for line in cls.hosts:
            if re.search(r"::(cx_total|cx_connect_fail|rq_success|rq_error|hostname)::", line):
                print("  ", line)

    @classmethod
    def _admin(cls, path: str) -> str:
        r = cls._run("exec", f"{cls.net}-envoy", "perl", "-MIO::Socket::UNIX", "-e", ADMIN_GET % path)
        if "HTTP/1.1 200" not in r.stdout[:200]:
            raise AssertionError(f"Envoy admin {path}: {r.stdout[:300]} {r.stderr[:300]}")
        return r.stdout.partition("\n\n")[2]     # text mode: the CRLF of the HTTP head arrive as LF

    @classmethod
    def tearDownClass(cls):
        for c in ("site", "sidecar", "bump", "envoy"):
            subprocess.run(["docker", "rm", "-f", f"{cls.net}-{c}"], capture_output=True, timeout=60)
        for n in (cls.net, cls.bnet):
            subprocess.run(["docker", "network", "rm", n], capture_output=True, timeout=60)
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def _stat(self, name: str) -> int:
        m = re.search(rf"^cluster\.{HTTPS_CLUSTER}\.{re.escape(name)}: (\d+)$", self.stats, re.M)
        self.assertIsNotNone(m, f"no {name} in Envoy's stats: {self.stats[:600]}")
        return int(m.group(1))

    def _host_stat(self, name: str, stat: str) -> int:
        """A per-upstream-host figure from /clusters, for the host entry whose hostname is name:443.

        /clusters keys each line by address, and the names here share addresses (several entries are all
        10.213.86.20:443, one per hostname), so the lines are grouped into one block per host: a block starts
        at the host's first line, cx_active."""
        blocks: list[dict[str, str]] = []
        for line in self.hosts:
            parts = line.split("::")
            if len(parts) < 4:
                continue
            if parts[2] == "cx_active" or not blocks:
                blocks.append({})
            blocks[-1][parts[2]] = parts[3]
        mine = [b for b in blocks if b.get("hostname") == f"{name}:443"]
        self.assertEqual(len(mine), 1, f"no single upstream host entry for {name}: {self.hosts}")
        self.assertIn(stat, mine[0], (name, stat, mine[0]))
        return int(mine[0][stat])

    def test_every_request_was_inspected(self):
        for x in self.r:
            self.assertEqual((x["connect"], x["issuer"]), (200, "pf5-appliance-ca"), x)

    def test_every_name_with_its_own_certificate_answers_on_the_shared_addresses(self):
        """The defect: after one site, the next sites on the same addresses answered 503 (CERTIFICATE_VERIFY_FAILED)."""
        bad = [(i, x["name"], x["inner"], x["body"][:160]) for i, x in enumerate(self.r, 1)
               if x["name"] in GOOD and (x["inner"] != 200 or f"site={x['name']} " not in x["body"])]
        self.assertEqual(bad, [], "sites with the right certificate were refused or answered by another site")

    def test_no_upstream_connection_to_a_good_site_fails(self):
        for name in GOOD:
            self.assertEqual(self._host_stat(name, "cx_connect_fail"), 0, name)
            self.assertGreaterEqual(self._host_stat(name, "rq_success"), 1, name)

    def test_the_right_certificate_is_accepted_on_each_address(self):
        """alpha/beta/gamma come first on one address, delta on the other: both addresses served verified requests."""
        served = {x["host"]: x["addr"] for x in self.site if x.get("event") == "request"}
        self.assertEqual({served.get(n) for n in ("alpha.test", "beta.test", "gamma.test")}, {ADDR_A}, served)
        self.assertEqual(served.get("delta.test"), ADDR_B, served)

    def test_another_sites_certificate_is_refused(self):
        for name in ("wrongcert.test", "nocert.test"):
            for x in (x for x in self.r if x["name"] == name):
                self.assertEqual(x["inner"], 503, x)
                # RULING (CTO) W9-SEC1 R1: since W6F LABA-05 the local_reply mapper answers a failed
                # upstream connect (CERTIFICATE_VERIFY_FAILED is UF) with the cannot-reach page; its
                # reference line carries the response flag.
                self.assertIn("<title>This website cannot be reached right now</title>", x["body"], x)
                self.assertRegex(x["tail"], r": UF</small>", x)
            self.assertEqual(self._host_stat(name, "rq_success"), 0, name)
            self.assertGreaterEqual(self._host_stat(name, "cx_connect_fail"), 1, name)
        reached = [x for x in self.site if x.get("event") == "request" and x["host"] in ("wrongcert.test", "nocert.test")]
        self.assertEqual(reached, [], "a request reached a site that presented the wrong certificate")

    def test_the_wrong_certificate_is_refused_on_both_addresses(self):
        """Envoy turned each mis-served name down on each of its two addresses, and turned down nothing else."""
        refused = sorted((x["asked"], x["addr"]) for x in self.site if x.get("event") == "handshake_failed")
        self.assertEqual(refused, sorted((n, a) for n in ("wrongcert.test", "nocert.test") for a in (ADDR_A, ADDR_B)))

    def test_name_check_failures_are_only_the_wrong_certificates(self):
        """Envoy's SAN failures: the two mis-served names, once per address, and nothing else."""
        self.assertEqual(self._stat("ssl.fail_verify_san"), 4)
        self.assertEqual(self._stat("ssl.fail_verify_no_cert"), 0)
        self.assertEqual(self._stat("ssl.fail_verify_error"), 0)

    def test_no_session_of_one_site_is_offered_to_another(self):
        """The cause: one TLS session store for every site of the forward cluster. Envoy offered the session of
        the last site to the next name; a server that holds one ticket key for all its sites resumes it, and the
        first site's certificate then fails the name check."""
        # No session is kept at all today. If sessions are ever kept per name, compare the names here instead.
        offered = [(x.get("asked"), x["addr"], x["ticket_offered"]) for x in self.site
                   if x.get("event") in ("request", "handshake_failed") and x["ticket_offered"] != 0]
        self.assertEqual(offered, [], "Envoy offered an earlier TLS session to these names (name, address, ticket bytes)")


if __name__ == "__main__":
    unittest.main()
