"""F-094 (W2-E), live: the sign-in throttle uses the browser address, not the Admin UI nginx's.

The repo's admin-ui/nginx.prod.conf runs in nginx:1.27-alpine (the Admin UI runtime base image) as the
compose service name ``admin-ui``. A stub upstream with the alias ``sidecar-a`` records what the sidecar
receives: TCP peer, X-Forwarded-For, x-envoy-external-address and what Docker DNS answers for
``admin-ui``. A client sends forged X-Forwarded-For and x-envoy-external-address headers through nginx,
then straight to the stub. ``http_client_ip.console_client_ip`` (the code under test) runs on what the
stub saw. Everything is on an internal network in 10.213.0.0/16 created and removed here; no internet.
"""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
import uuid
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

NGINX_IMAGE = "nginx:1.27-alpine"
PY_IMAGE = "python:3.12-alpine@sha256:c5ba3deef00c7758561a0f03c26f44f10589263d40e732b8748e0d1f38f6dd89"
NET = "10.213.91"
NGINX_IP, STUB_IP, CLIENT_IP = f"{NET}.10", f"{NET}.20", f"{NET}.30"
FORGED_XFF, FORGED_ENVOY = "203.0.113.66", "203.0.113.77"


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


STUB = r'''
import json, os, socket
from http.server import BaseHTTPRequestHandler, HTTPServer
SELF = os.environ["SELF_IP"]
class H(BaseHTTPRequestHandler):
    def do_POST(self):
        self.rfile.read(int(self.headers.get("content-length") or 0))
        try:
            dns = sorted({ai[4][0] for ai in socket.getaddrinfo("admin-ui", None, type=socket.SOCK_STREAM)})
        except OSError:
            dns = []
        body = json.dumps({"peer": self.client_address[0], "xff": self.headers.get("x-forwarded-for"),
                           "envoy": self.headers.get("x-envoy-external-address"), "admin_ui_dns": dns}).encode()
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *_a):
        pass
HTTPServer((SELF, 8000), H).serve_forever()
'''

CLIENT = r'''
import json, sys, time, urllib.request
nginx, stub, forged_xff, forged_envoy = sys.argv[1:5]
out = {}
for name, url in (("via_admin_ui", f"http://{nginx}:8080/api/auth/login"), ("direct", f"http://{stub}:8000/api/auth/login")):
    req = urllib.request.Request(url, data=b'{"username":"admin","password":"x"}', method="POST",
                                 headers={"content-type": "application/json", "X-Forwarded-For": forged_xff,
                                          "x-envoy-external-address": forged_envoy})
    for _ in range(40):
        try:
            out[name] = json.loads(urllib.request.urlopen(req, timeout=5).read())
            break
        except Exception as exc:
            out[name] = {"error": str(exc)[:200]}
            time.sleep(0.5)
print(json.dumps(out))
'''


@live_only(_docker_ready(NGINX_IMAGE, PY_IMAGE), f"docker or local images {NGINX_IMAGE} / {PY_IMAGE} missing")
class AdminUiForwardedForLive(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.net = f"w2e-xff-{uuid.uuid4().hex[:8]}"
        cls.tmp = Path(tempfile.mkdtemp(prefix="w2e-xff-", dir=os.environ.get("TMPDIR")))
        try:
            cls._start()
        except BaseException:
            cls.tearDownClass()
            raise

    @classmethod
    def _run(cls, *args, timeout=120):
        return subprocess.run(["docker", *args], capture_output=True, text=True, timeout=timeout)

    @classmethod
    def _start(cls):
        t, run = cls.tmp, cls._run
        (t / "stub.py").write_text(STUB)
        (t / "client.py").write_text(CLIENT)
        shutil.copy(ROOT / "admin-ui/nginx.prod.conf", t / "default.conf")
        for f in t.iterdir():
            os.chmod(f, 0o644)
        os.chmod(t, 0o755)
        r = run("network", "create", "--internal", "--subnet", f"{NET}.0/24", cls.net)
        if r.returncode:
            raise AssertionError(f"cannot create {NET}.0/24: {r.stderr.strip()}")
        m = ["--pull", "never", "--memory", "256m"]
        starts = [
            ["--name", f"{cls.net}-stub", "--network", cls.net, "--ip", STUB_IP, "--network-alias", "sidecar-a", *m,
             "-e", f"SELF_IP={STUB_IP}", "-v", f"{t}/stub.py:/stub.py:ro", PY_IMAGE, "python", "-u", "/stub.py"],
            ["--name", f"{cls.net}-nginx", "--network", cls.net, "--ip", NGINX_IP, "--network-alias", "admin-ui",
             "--network-alias", "swg-admin-ui", *m, "-v", f"{t}/default.conf:/etc/nginx/conf.d/default.conf:ro",
             NGINX_IMAGE],
        ]
        for args in starts:
            r = run("run", "-d", *args)
            if r.returncode:
                raise AssertionError(f"container did not start: {r.stderr.strip()}")
        r = run("run", "--rm", "--network", cls.net, "--ip", CLIENT_IP, *m, "-v", f"{t}/client.py:/client.py:ro",
                PY_IMAGE, "python", "/client.py", NGINX_IP, STUB_IP, FORGED_XFF, FORGED_ENVOY, timeout=180)
        if r.returncode or not r.stdout.strip():
            raise AssertionError(f"client failed: {r.stdout[-1500:]} {r.stderr[-1500:]}")
        cls.seen = json.loads(r.stdout.strip().splitlines()[-1])
        print("\nW2-E live: what the sidecar receives:", json.dumps(cls.seen, indent=1))

    @classmethod
    def tearDownClass(cls):
        for c in ("stub", "nginx"):
            subprocess.run(["docker", "rm", "-f", f"{cls.net}-{c}"], capture_output=True, timeout=60)
        subprocess.run(["docker", "network", "rm", cls.net], capture_output=True, timeout=60)
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def _console_ip(self, seen: dict) -> str:
        from sidecar.app import config
        from sidecar.app import http_client_ip as mod

        dns = set(self.seen["via_admin_ui"]["admin_ui_dns"])
        saved = (config.ADMIN_UI_PROXY_HOSTS, config.TRUST_PROXY_CLIENT_IP, mod._resolve_trusted_peer)
        try:
            config.ADMIN_UI_PROXY_HOSTS = "admin-ui,swg-admin-ui"  # the shipped default
            config.TRUST_PROXY_CLIENT_IP = False
            mod._resolve_trusted_peer = lambda host: dns if host in ("admin-ui", "swg-admin-ui") else set()
            mod._console_proxy_cache.clear()
            headers = {k: v for k, v in (("x-forwarded-for", seen["xff"]), ("x-envoy-external-address", seen["envoy"])) if v}
            req = SimpleNamespace(client=SimpleNamespace(host=seen["peer"]), headers=headers)
            return asyncio.run(mod.console_client_ip(req))
        finally:
            config.ADMIN_UI_PROXY_HOSTS, config.TRUST_PROXY_CLIENT_IP, mod._resolve_trusted_peer = saved
            mod._console_proxy_cache.clear()

    def test_sidecar_peer_is_the_admin_ui_for_every_browser(self) -> None:
        via = self.seen["via_admin_ui"]
        self.assertEqual(via.get("peer"), NGINX_IP, via)
        self.assertIn(NGINX_IP, via["admin_ui_dns"], "Docker DNS name admin-ui must be the nginx peer")

    def test_nginx_appends_the_real_address_rightmost_and_passes_forged_headers(self) -> None:
        via = self.seen["via_admin_ui"]
        self.assertEqual(via["xff"], f"{FORGED_XFF}, {CLIENT_IP}")
        # Passed through untouched: this is why console_client_ip never reads it.
        self.assertEqual(via["envoy"], FORGED_ENVOY)

    def test_before_w2e_every_browser_shared_the_nginx_address(self) -> None:
        """The cause of F-094: the address the old throttle keyed on was nginx's, for everyone."""
        from sidecar.app import config
        from sidecar.app.http_client_ip import client_ip_for_rate_limit

        via = self.seen["via_admin_ui"]
        saved = config.TRUST_PROXY_CLIENT_IP
        try:
            config.TRUST_PROXY_CLIENT_IP = False  # compose sets no TRUST_PROXY_* for sidecar-a outside the lab HA file
            req = SimpleNamespace(client=SimpleNamespace(host=via["peer"]), headers={"x-forwarded-for": via["xff"]})
            self.assertEqual(client_ip_for_rate_limit(req), NGINX_IP)
        finally:
            config.TRUST_PROXY_CLIENT_IP = saved

    def test_console_client_ip_is_the_browser_address(self) -> None:
        self.assertEqual(self._console_ip(self.seen["via_admin_ui"]), CLIENT_IP)

    def test_forged_headers_from_any_other_peer_are_ignored(self) -> None:
        direct = self.seen["direct"]
        self.assertEqual(direct.get("peer"), CLIENT_IP, direct)
        self.assertEqual(self._console_ip(direct), CLIENT_IP)


if __name__ == "__main__":
    unittest.main()
