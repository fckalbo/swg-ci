#!/usr/bin/env python3
"""Self-test of scripts/appliance/verify-proxy-internal-dest-guard.sh against a local fake (127.0.0.1 only).

The fake plays the data-plane proxy (absolute-URI GET, CONNECT, the TLS inspection behind a CONNECT),
Envoy's admin listener on the host, Prometheus, and `docker` (a stub on PATH). Modes:
  fixed       answers like the Wave 1 proof box did (reports/w1-qa-proof.md): internal CONNECTs 403,
              multi.test:9901 200 to CONNECT then the TLS inspection answers 503 inside TLS, a 32 MB
              support config dump
  vulnerable  r1.0.7: raw tunnels, Envoy admin through the proxy, full admin on :9901
Variants make one thing wrong on a fixed box. QA proof D-3: (a) a bare 200 to CONNECT must not FAIL
when the TLS inspection is what answered; (b) the 32 MB dump must not FAIL on SIGPIPE.
Run: /home/odinzero/vm-work/team/bin/capped -m 1G -- python3 tests/scripts/test_verify_proxy_internal_dest_guard.py
"""
from __future__ import annotations

import json
import os
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import unittest
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
VERIFIER = ROOT / "scripts/appliance/verify-proxy-internal-dest-guard.sh"
MGMT, DATA = "10.255.0.1", "10.255.0.2"  # never contacted: the fake proxy answers for them by name
INTERNAL = {"cert-rotator", "cert-rotator.", "sidecar-a", "keycloak", "prometheus", "triton", "127.0.0.1", "localhost",
            "2130706433", "0x7f000001", "127.1", "::1", "169.254.169.254", "127.0.0.1.nip.io", MGMT, DATA,
            "redis-master", "mongo-rs-0", "multi.test"}
TLS_503 = b"HTTP/1.1 503 Service Unavailable\r\ncontent-length: 57\r\ncontent-type: text/plain\r\n\r\nupstream connect error or disconnect/reset before headers"
DOCKER_STUB = r"""#!/usr/bin/env bash
# Fake docker for the verifier self-test. VARIANT comes from the environment.
case "$*" in
  "ps --filter label=com.docker.compose.service=envoy-a --format {{.Names}}") echo amastan-community-envoy-a-1 ;;
  "ps --format {{.Names}} {{.Label \"com.docker.compose.service\"}}") echo "amastan-community-envoy-a-1 envoy-a" ;;
  exec*perl*)
    # The real support dump: 32 MB, the marker near the start (so `grep -q` stops early: SIGPIPE).
    printf 'HTTP/1.1 200 OK\r\n\r\n{"configs":[{"@type":"type.googleapis.com/envoy.admin.v3.BootstrapConfigDump",\n'
    head -c 33554432 /dev/zero | tr '\0' 'x'; echo ;;
  exec*nft*) echo "    meta mark 0x1 ip daddr 127.0.0.0/8 reject with tcp reset" ;;
  exec*sed*) echo "00000000a80425fb" ;;
  *) echo "fake docker: unexpected: $*" >&2; exit 1 ;;
esac
"""


def make_ca_and_leaf(d: Path) -> tuple[str, str, str]:
    """An appliance-like CA and a leaf it signs (no AKI on the leaf, like the appliance's)."""
    run = lambda *a: subprocess.run(list(a), check=True, capture_output=True)  # noqa: E731
    ca_key, ca_crt, key, csr, crt = (str(d / n) for n in ("ca.key", "ca.crt", "leaf.key", "leaf.csr", "leaf.crt"))
    run("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", ca_key,
        "-out", ca_crt, "-subj", "/CN=AI-SWG Pilot CA (test)", "-days", "2")
    run("openssl", "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", key, "-out", csr,
        "-subj", "/CN=inspected")
    ext = d / "ext.cnf"
    ext.write_text("basicConstraints=CA:FALSE\nsubjectAltName=DNS:inspected.invalid\n")
    run("openssl", "x509", "-req", "-in", csr, "-CA", ca_crt, "-CAkey", ca_key, "-CAcreateserial", "-out", crt,
        "-days", "2", "-extfile", str(ext))
    return ca_crt, crt, key


class State:
    def __init__(self, mode: str, variant: set[str], tls_ctx: ssl.SSLContext):
        self.mode, self.variant, self.tls_ctx = mode, variant, tls_ctx

    @property
    def fixed(self):
        return self.mode == "fixed"


class ProxyHandler(BaseHTTPRequestHandler):
    state: State

    def log_message(self, *a):
        pass

    def reply(self, code, body=b"", headers=None):
        self.send_response(code)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urllib.parse.urlsplit(self.path)
        host = (u.hostname or "").lower()
        if host in INTERNAL or host == "rebind.test":
            if self.state.fixed:
                return self.reply(403, b"RBAC: access denied")
            body = b"LIVE" if u.port == 9901 else b'{"status":"ok"}'
            return self.reply(200, body, {"x-envoy-upstream-service-time": "2"})
        return self.reply(200, b"<h1>Example Domain</h1>", {"x-envoy-upstream-service-time": "9"})

    def do_CONNECT(self):
        s = self.state
        host, port = self.path.rsplit(":", 1)
        host = host.strip("[]").lower()
        conn = self.connection
        if host == "example.com" and port == "443":
            return self.bump(TLS_503)  # control: only the 200 matters
        if s.fixed and host != "multi.test" and not ("ssh_banner" in s.variant and port == "22"):
            return self.reply(403, b"")
        self.send_response(200, "Connection established")
        self.end_headers()
        if not s.fixed or "bare200_raw" in s.variant:
            # A raw tunnel: an SSH server speaks first; anything else answers the ClientHello with junk.
            conn.settimeout(3)
            try:
                if port == "22":
                    conn.sendall(b"SSH-2.0-OpenSSH_9.6\r\n")
                conn.recv(2048)
                conn.sendall(b"-ERR unknown command\r\n" if port == "6379" else b"HTTP/1.1 400 Bad Request\r\n\r\n")
            except OSError:
                pass
            return
        if "ssh_banner" in s.variant and port == "22":
            conn.sendall(b"SSH-2.0-OpenSSH_9.6\r\n")
            return
        if "tls_upstream" in s.variant:
            return self.bump(b"HTTP/1.1 200 OK\r\nx-envoy-upstream-service-time: 3\r\ncontent-length: 4\r\n\r\nLIVE", started=True)
        return self.bump(TLS_503, started=True)

    def bump(self, answer: bytes, started=False):
        """The TLS inspection: 200, TLS with a leaf from the appliance CA, then Envoy's answer inside."""
        if not started:
            self.send_response(200, "Connection established")
            self.end_headers()
        t = None
        try:
            t = self.state.tls_ctx.wrap_socket(self.connection, server_side=True)
            t.settimeout(5)
            t.recv(4096)
            t.sendall(answer)
        except (OSError, ssl.SSLError):
            pass
        finally:
            if t is not None:
                t.close()


class AdminHandler(BaseHTTPRequestHandler):
    state: State

    def log_message(self, *a):
        pass

    def reply(self, code, body=b""):
        self.send_response(code)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/ready":
            return self.reply(200, b"LIVE\n")
        if self.path.startswith("/api/v1/targets"):
            return self.reply(200, json.dumps({"data": {"activeTargets": [
                {"scrapeUrl": "http://envoy-a:9901/stats/prometheus", "health": "up"}]}}).encode())
        return self.reply(200, b'{"configs":[]}') if not self.state.fixed else self.reply(404)

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if self.path == "/quitquitquit":
            raise AssertionError("the verifier must never POST /quitquitquit")
        return self.reply(200, b"OK\n") if not self.state.fixed else self.reply(404)


class VerifierTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        for tool in ("openssl", "curl", "bash"):
            if not shutil.which(tool):
                raise unittest.SkipTest(f"{tool} needed")
        cls.tmp = Path(tempfile.mkdtemp(prefix="verify-guard-selftest-"))
        cls.ca, crt, key = make_ca_and_leaf(cls.tmp)
        other = cls.tmp / "other"
        other.mkdir()
        cls.other_ca, _, _ = make_ca_and_leaf(other)
        cls.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        cls.tls.load_cert_chain(crt, key)
        bindir = cls.tmp / "bin"
        bindir.mkdir()
        (bindir / "docker").write_text(DOCKER_STUB)
        os.chmod(bindir / "docker", 0o755)
        cls.bindir = bindir

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def start(self, mode, variant=()):
        st = State(mode, set(variant), self.tls)
        urls = {}
        for name, h in (("proxy", ProxyHandler), ("admin", AdminHandler)):
            srv = ThreadingHTTPServer(("127.0.0.1", 0), type(name, (h,), {"state": st}))
            srv.daemon_threads = True
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            self.addCleanup(srv.server_close)
            self.addCleanup(srv.shutdown)
            urls[name] = srv.server_address[1]
        return urls

    def run_verifier(self, urls, ca=None, on_box=True):
        env = {
            "PATH": f"{self.bindir}:{os.environ['PATH']}", "HOME": str(self.tmp),
            "SWG_DATA_IP": DATA, "SWG_MGMT_IP": MGMT, "PROXY": f"http://127.0.0.1:{urls['proxy']}",
            "LAN_TARGET_URL": "http://192.168.50.10/", "MULTI_ANSWER_URL": "http://multi.test:9901/ready",
            "MULTI_ANSWER_CONNECT": "multi.test:9901", "REBIND_URL": "http://rebind.test:9901/ready",
            "CA_FILE": ca or self.ca, "ADMIN_HOST": "127.0.0.1", "ADMIN_PORTS": str(urls["admin"]),
            "PROMETHEUS_URL": f"http://127.0.0.1:{urls['admin']}", "ENVOY_CONTAINER": "amastan-community-envoy-a-1",
        }
        args = ["bash", str(VERIFIER)] + (["--on-box"] if on_box else [])
        return subprocess.run(args, capture_output=True, text=True, timeout=240, env=env)

    def test_fixed_box_passes(self):
        p = self.run_verifier(self.start("fixed"))
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("verify-proxy-internal-dest-guard: PASS", p.stdout)
        # D-3a: the 200 to CONNECT multi.test:9901 is the TLS inspection; inside TLS it is a 503.
        self.assertIn("OK    CONNECT multi.test:9901 200 to the TLS inspection, then 503 inside TLS (refused)", p.stdout)
        self.assertIn("OK    CONNECT redis-master:6379 refused (403)", p.stdout)
        # D-3b: the 32 MB support dump is found (no SIGPIPE false FAIL).
        self.assertIn("OK    support: docker exec amastan-community-envoy-a-1 config_dump", p.stdout)
        self.assertRegex(p.stdout, r"OK    POST 127\.0\.0\.1:\d+/ready 404 \(no POST routed\)")

    def test_the_fake_dump_does_trip_grep_q_under_pipefail(self):
        # Proof that the stub reproduces D-3b: the old `| grep -q` pipeline fails on it.
        env = {"PATH": f"{self.bindir}:{os.environ['PATH']}"}
        old = subprocess.run(["bash", "-c", "set -o pipefail; docker exec c perl x | grep -q BootstrapConfigDump"], env=env)
        self.assertNotEqual(old.returncode, 0, "the stub should make the old pipeline fail (SIGPIPE)")
        new = subprocess.run(["bash", "-c", "set -o pipefail; n=$(docker exec c perl x | grep -c BootstrapConfigDump || true); [ \"$n\" -gt 0 ]"], env=env)
        self.assertEqual(new.returncode, 0)

    def test_vulnerable_box_fails(self):
        p = self.run_verifier(self.start("vulnerable"))
        self.assertEqual(p.returncode, 1, p.stdout)
        self.assertIn("FAIL  200  http://127.0.0.1:9901/ready  (Envoy admin answered", p.stdout)
        self.assertRegex(p.stdout, r"FAIL  CONNECT redis-master:6379 200, then no TLS .*raw tunnel")
        self.assertRegex(p.stdout, r"FAIL  CONNECT 10\.255\.0\.1:22 200, then the far end spoke first \(b'SSH-2\.0")
        self.assertRegex(p.stdout, r"FAIL  127\.0\.0\.1:\d+/config_dump 200")
        self.assertRegex(p.stdout, r"FAIL  POST 127\.0\.0\.1:\d+/ready 200 \(want 4xx\)")

    def test_raw_tunnel_behind_a_bare_200_fails(self):
        p = self.run_verifier(self.start("fixed", ["bare200_raw"]), on_box=False)
        self.assertEqual(p.returncode, 1, p.stdout)
        self.assertRegex(p.stdout, r"FAIL  CONNECT multi\.test:9901 200, then no TLS")

    def test_banner_after_200_fails(self):
        p = self.run_verifier(self.start("fixed", ["ssh_banner"]), on_box=False)
        self.assertEqual(p.returncode, 1, p.stdout)
        self.assertRegex(p.stdout, r"FAIL  CONNECT 10\.255\.0\.1:22 200, then the far end spoke first")

    def test_upstream_answer_inside_tls_fails(self):
        p = self.run_verifier(self.start("fixed", ["tls_upstream"]), on_box=False)
        self.assertEqual(p.returncode, 1, p.stdout)
        self.assertIn("FAIL  CONNECT multi.test:9901 200, then 200 over TLS from the target (internal target answered)", p.stdout)

    def test_tls_not_from_the_appliance_ca_fails(self):
        p = self.run_verifier(self.start("fixed"), ca=self.other_ca, on_box=False)
        self.assertEqual(p.returncode, 1, p.stdout)
        self.assertIn("FAIL  CONNECT multi.test:9901 200, then TLS with a certificate not from the appliance CA", p.stdout)


if __name__ == "__main__":
    unittest.main(verbosity=2)
