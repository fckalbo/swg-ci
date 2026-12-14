"""W3-R1 live proofs (10.213.x): block-page RBI launch + appeal POST on :8443.

Skipped unless ``AMASTAN_W3_R1_LIVE=1``. With ``AMASTAN_REQUIRE_LIVE=1`` a missing Docker
or missing local image is a failure. Private ``10.213.x.0/24 --internal`` networks only;
local stubs; ``--pull never``; no public DNS. Pattern: ``tests/scripts/test_block_page_live.py``
and ``tests/scripts/test_proxy_internal_dest_guard.py`` (AppealTlsEgressNftLiveTests).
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
import uuid
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
ENVOY_IMAGE = "amastan/envoy:dev"
PY_IMAGE = "python:3.12-alpine@sha256:c5ba3deef00c7758561a0f03c26f44f10589263d40e732b8748e0d1f38f6dd89"
WASM = ROOT / "config/my_wasm_filter.wasm"
ENTRYPOINT = ROOT / "scripts/runtime/envoy-entrypoint.sh"
TEMPLATE = ROOT / "config/envoy-standard.yaml.tmpl"

_WANT = os.environ.get("AMASTAN_W3_R1_LIVE") == "1"
_REQUIRE = os.environ.get("AMASTAN_REQUIRE_LIVE") == "1"
_HAS_DOCKER = shutil.which("docker") is not None

pytestmark = pytest.mark.skipif(
    not _WANT and not _REQUIRE,
    reason="set AMASTAN_W3_R1_LIVE=1 (or AMASTAN_REQUIRE_LIVE=1) for 10.213.x live legs",
)


def _load(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(module)
    return module


def _docker_ready(*images: str) -> bool:
    if not _HAS_DOCKER:
        return False
    try:
        return all(
            subprocess.run(["docker", "image", "inspect", i], capture_output=True, timeout=30).returncode == 0
            for i in images
        )
    except (OSError, subprocess.TimeoutExpired):
        return False


def _run(*args: str, timeout: int = 120) -> subprocess.CompletedProcess:
    return subprocess.run(["docker", *args], capture_output=True, text=True, timeout=timeout)


def _require_live_ready(*images: str) -> None:
    why = []
    if not _HAS_DOCKER:
        why.append("docker is missing")
    if not WASM.is_file():
        why.append(f"missing {WASM}")
    if not shutil.which("openssl"):
        why.append("openssl is missing")
    if _HAS_DOCKER and not _docker_ready(*images):
        why.append(f"local images missing ({', '.join(images)}; --pull never)")
    if why:
        pytest.fail(
            "AMASTAN_REQUIRE_LIVE/W3_R1_LIVE set but this live proof cannot run: " + "; ".join(why)
        )


def _pick_subnet(prefix: str) -> tuple[str, str, int]:
    """Create an unused internal 10.213.x.0/24; return (net_name, subnet_cidr, third)."""
    last_err = ""
    for _ in range(16):
        third = int.from_bytes(os.urandom(2), "big") % 200 + 20
        name = f"{prefix}-{third}-{uuid.uuid4().hex[:6]}"
        sub = f"10.213.{third}.0/24"
        r = _run("network", "create", "--internal", "--subnet", sub, name)
        if r.returncode == 0:
            return name, sub, third
        last_err = (r.stderr or r.stdout or "").strip()
        _run("network", "rm", name)
    pytest.fail(f"could not allocate 10.213.x docker network: {last_err}")


def _chmod_tree(root: Path) -> None:
    for dirpath, _dirs, files in os.walk(root):
        os.chmod(dirpath, 0o755)
        for f in files:
            os.chmod(Path(dirpath, f), 0o644)


def _wait_envoy(name: str, *, timeout: float = 60) -> None:
    deadline = time.time() + timeout
    logs = ""
    while time.time() < deadline:
        logs = _run("logs", name).stdout + _run("logs", name).stderr
        if "starting main dispatch loop" in logs or "all dependencies initialized. starting workers" in logs:
            return
        if "ERROR: refusing to start Envoy" in logs:
            raise AssertionError(f"envoy refused to start: {logs[-3000:]}")
        time.sleep(1)
    raise AssertionError(f"envoy did not start: {logs[-3000:]}")


# Sidecar stub: records /appeal* and answers RBI + appeal; also /classify for non-bypass traffic.
SIDECAR_STUB = r'''
import json, os, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
SEEN, LOCK = [], threading.Lock()
LAUNCH = "a" * 32
class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def _send(self, code, body, ctype="application/json"):
        data = body if isinstance(body, bytes) else body.encode()
        self.send_response(code)
        self.send_header("content-type", ctype)
        self.send_header("content-length", str(len(data)))
        self.send_header("connection", "close")
        self.end_headers()
        self.wfile.write(data)
    def _record(self):
        raw = self.rfile.read(int(self.headers.get("content-length") or 0))
        with LOCK:
            SEEN.append({"method": self.command, "path": self.path,
                         "host": (self.headers.get("host") or "").lower(),
                         "body": raw[:200].decode("utf-8", "replace")})
        return raw
    def do_GET(self):
        if self.path == "/seen":
            with LOCK:
                return self._send(200, json.dumps(SEEN))
        self._record()
        if self.path.startswith("/appeal/rbi/launch/") and self.path.endswith("/status"):
            return self._send(200, json.dumps({"status": "ready", "launch_id": LAUNCH, "marker": "RBI-STATUS-OK"}))
        if self.path.startswith("/health"):
            return self._send(200, json.dumps({"ok": True}))
        return self._send(404, json.dumps({"detail": "not found"}))
    def do_POST(self):
        self._record()
        if self.path.split("?", 1)[0] == "/appeal/rbi/sessions":
            return self._send(200, json.dumps({
                "launch_id": LAUNCH, "status": "preparing", "marker": "RBI-SESSION-OK",
                "status_path": f"/appeal/rbi/launch/{LAUNCH}/status",
            }))
        if self.path.split("?", 1)[0] == "/appeal":
            return self._send(200, "<html><body id='appeal-ok'>APPEAL-POST-OK</body></html>", "text/html")
        if self.path.startswith("/classify"):
            return self._send(200, json.dumps({"verdict": "block", "score": 1.0, "decided_by": "block_list",
                                               "block_html": "<html>blocked</html>"}))
        if self.path.startswith("/admin"):
            return self._send(200, json.dumps({"marker": "ADMIN-SHOULD-NOT-BYPASS"}))
        return self._send(404, json.dumps({"detail": "not found"}))
    def log_message(self, *a):
        pass
ThreadingHTTPServer(("0.0.0.0", 8000), H).serve_forever()
'''

# Proxied HTTP client (PROXY v1) for :80 RBI path probes.
RBI_CLIENT = r'''
import json, socket, sys
ENVOY, BYPASS, SRC = sys.argv[1], sys.argv[2], sys.argv[3]
LAUNCH = "a" * 32
def req(method, url, body=b""):
    host = url.split("/")[2]
    path = "/" + url.split("/", 3)[3] if url.count("/") >= 3 else "/"
    # absolute-form for the forward proxy
    line = f"{method} {url} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n"
    if body or method == "POST":
        line += f"Content-Length: {len(body)}\r\nContent-Type: application/json\r\n"
    line += "\r\n"
    s = socket.create_connection((ENVOY, 80), timeout=20)
    s.sendall(f"PROXY TCP4 {SRC} {ENVOY} 40000 80\r\n".encode() + line.encode() + body)
    raw = b""
    s.settimeout(20)
    try:
        while True:
            c = s.recv(65536)
            if not c:
                break
            raw += c
    except OSError:
        pass
    s.close()
    head, _, rest = raw.partition(b"\r\n\r\n")
    code = int(head.split(b" ")[1]) if head.startswith(b"HTTP/") else 0
    return {"status": code, "body": rest[:400].decode("utf-8", "replace")}
out = {
    "rbi_sessions": req("POST", f"http://{BYPASS}/appeal/rbi/sessions", b'{"url":"http://blocked.test/"}'),
    "rbi_status": req("GET", f"http://{BYPASS}/appeal/rbi/launch/{LAUNCH}/status"),
    "admin_users": req("POST", f"http://{BYPASS}/admin/users", b"{}"),
}
print(json.dumps(out))
'''

# TLS sidecar on :8443 for CONNECT appeal proof.
APPEAL_TLS_STUB = r'''
import json, os, ssl, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
SELF, PORT = os.environ["SELF_IP"], int(os.environ["PORT"])
CERT, KEY = os.environ["CERT"], os.environ["KEY"]
SEEN, LOCK = [], threading.Lock()
class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("content-length") or 0))
        with LOCK:
            SEEN.append({"path": self.path, "host": self.headers.get("host")})
        if self.path.split("?", 1)[0] == "/appeal":
            body = b"<html><body>APPEAL-TLS-OK</body></html>"
            self.send_response(200)
        else:
            body = b'{"detail":"no"}'
            self.send_response(404)
        self.send_header("content-type", "text/html")
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def do_GET(self):
        if self.path == "/seen":
            body = json.dumps(SEEN).encode()
            self.send_response(200)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_response(200)
        self.send_header("content-length", "2")
        self.end_headers()
        self.wfile.write(b"ok")
    def log_message(self, *a):
        pass
httpd = ThreadingHTTPServer((SELF, PORT), H)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(CERT, KEY)
httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
httpd.serve_forever()
'''

APPEAL_TLS_CLIENT = r'''
import json, socket, ssl, sys
ENVOY, DATA, MGMT = sys.argv[1], sys.argv[2], sys.argv[3]
def connect(target):
    s = socket.create_connection((ENVOY, 80), timeout=15)
    # PROXY v1 (http_listener requires it)
    s.sendall(f"PROXY TCP4 10.213.1.99 {ENVOY} 40000 80\r\n".encode())
    s.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode())
    data = b""
    while b"\r\n\r\n" not in data:
        c = s.recv(4096)
        if not c:
            break
        data += c
    head, _, _ = data.partition(b"\r\n\r\n")
    code = int(head.split(b" ")[1]) if head.startswith(b"HTTP/") else 0
    return s, code, head.decode(errors="replace")
out = {}
# Allowed: CONNECT data:8443 then POST /appeal over TLS
s, code, head = connect(f"{DATA}:8443")
out["connect_data_8443"] = {"status": code, "head": head.split("\r\n")[0]}
if code == 200:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        tls = ctx.wrap_socket(s, server_hostname=DATA)
        body = b"url=http%3A%2F%2Fblocked.test%2F&reason=please"
        tls.sendall(
            b"POST /appeal HTTP/1.1\r\nHost: " + DATA.encode() + b"\r\n"
            b"Content-Type: application/x-www-form-urlencoded\r\n"
            b"Content-Length: " + str(len(body)).encode() + b"\r\nConnection: close\r\n\r\n" + body
        )
        raw = b""
        while True:
            c = tls.recv(65536)
            if not c:
                break
            raw += c
        h, _, rest = raw.partition(b"\r\n\r\n")
        out["post_appeal"] = {
            "status": int(h.split(b" ")[1]) if h.startswith(b"HTTP/") else 0,
            "body": rest[:200].decode("utf-8", "replace"),
        }
        tls.close()
    except Exception as e:
        out["post_appeal"] = {"status": 0, "body": repr(e)}
else:
    s.close()
    out["post_appeal"] = {"status": 0, "body": "no tunnel"}
for label, target in (("connect_data_8444", f"{DATA}:8444"), ("connect_mgmt_8443", f"{MGMT}:8443")):
    s2, code2, head2 = connect(target)
    s2.close()
    out[label] = {"status": code2, "head": head2.split("\r\n")[0]}
print(json.dumps(out))
'''


def test_live_block_page_rbi_button_reaches_sidecar() -> None:
    """POST /appeal/rbi/sessions + GET launch status through Envoy+Wasm reach the sidecar stub."""
    _require_live_ready(ENVOY_IMAGE, PY_IMAGE)
    renderer = _load(ROOT / "scripts/runtime/render-envoy-configs.py", "render_envoy_w3r1_rbi_live")

    net = tmp = None
    containers: list[str] = []
    try:
        net, _sub, third = _pick_subnet("w3r1-rbi")
        tmp = Path(tempfile.mkdtemp(prefix="w3r1-rbi-", dir=os.environ.get("TMPDIR")))
        bypass = "appeal.test"
        envoy_ip = f"10.213.{third}.20"
        sidecar_ip = f"10.213.{third}.40"
        client_ip = f"10.213.{third}.99"
        # Appliance addresses stay in the deny set; bypass host is a name so :authority allows RBI paths.
        mgmt, data = f"10.213.{third}.30", f"10.213.{third}.31"
        guard = {
            "version": 1,
            "resolvers": [{"address": "10.9.8.7", "port": 53}],
            "resolver_source": "test",
            "appliance_addresses": [mgmt, data],
            "appeal_tls_connect_address": data,
        }
        cfg = {
            "enforce": True,
            "shadow": False,
            "tls_inspect": False,
            "classify_jwt": "e2e.e2e.e2e",
            "appeal_bypass_host": bypass,
            "appeal_tls_connect_ip": data,
            "policy_bundle": json.dumps(
                {
                    "version": 1,
                    "suffix_b64": "U1dHU1VGMQABAAAAAAAAAAAAAA==",
                    "block_exact": ["blocked.test"],
                }
            ),
        }
        tpl = TEMPLATE.read_text(encoding="utf-8")
        (tmp / "envoy.yaml").write_text(
            renderer.render_text(ROOT, tpl, cfg, guard_template=True, proxy_guard=guard),
            encoding="utf-8",
        )
        (tmp / "dynamic").mkdir()
        (tmp / "dynamic/listeners.yaml").write_text("resources: []\n", encoding="utf-8")
        (tmp / "sidecar.py").write_text(SIDECAR_STUB, encoding="utf-8")
        (tmp / "client.py").write_text(RBI_CLIENT, encoding="utf-8")
        shutil.copy(WASM, tmp / "my_wasm_filter.wasm")
        _chmod_tree(tmp)

        common = ["--pull", "never", "--memory", "512m"]
        starts = [
            (
                "run", "-d", "--name", f"{net}-sidecar", "--network", net, "--ip", sidecar_ip,
                "--network-alias", "sidecar-a", *common,
                "-v", f"{tmp}/sidecar.py:/app.py:ro", PY_IMAGE, "python3", "/app.py",
            ),
            (
                "run", "-d", "--name", f"{net}-envoy", "--network", net, "--ip", envoy_ip, *common,
                "-e", "ENVOY_UID=0",
                "-v", f"{tmp}/envoy.yaml:/etc/envoy/envoy.yaml:ro",
                "-v", f"{tmp}/dynamic:/etc/envoy/dynamic:ro",
                "-v", f"{tmp}/my_wasm_filter.wasm:/etc/envoy/my_wasm_filter.wasm:ro",
                "--entrypoint", "envoy", ENVOY_IMAGE,
                "-c", "/etc/envoy/envoy.yaml", "--disable-hot-restart", "--concurrency", "2",
            ),
        ]
        for args in starts:
            r = _run(*args)
            if r.returncode:
                raise AssertionError(f"container did not start: {r.stderr}")
            containers.append(args[args.index("--name") + 1])
        _wait_envoy(f"{net}-envoy")
        time.sleep(3)  # STRICT_DNS sidecar-a

        r = _run(
            "run", "--rm", "--network", net, *common,
            "-v", f"{tmp}/client.py:/client.py:ro", PY_IMAGE,
            "python", "/client.py", envoy_ip, bypass, client_ip,
        )
        if r.returncode or not r.stdout.strip():
            raise AssertionError(f"client failed: {r.stdout[-1500:]} {r.stderr[-1500:]}")
        out = json.loads(r.stdout.strip().splitlines()[-1])
        seen = json.loads(
            _run(
                "exec", f"{net}-sidecar", "python3", "-c",
                "import urllib.request;print(urllib.request.urlopen('http://127.0.0.1:8000/seen').read().decode())",
            ).stdout
        )

        assert out["rbi_sessions"]["status"] == 200, out
        assert "RBI-SESSION-OK" in out["rbi_sessions"]["body"], out
        assert out["rbi_status"]["status"] == 200, out
        assert "RBI-STATUS-OK" in out["rbi_status"]["body"], out
        # Non-bypass path must not be the Wasm appeal bypass (stub must not see /admin as a bypass success).
        admin_paths = [s for s in seen if str(s.get("path", "")).startswith("/admin")]
        assert not admin_paths, f"/admin must not reach sidecar via appeal bypass: {seen}"
        assert out["admin_users"]["status"] != 200 or "ADMIN-SHOULD-NOT-BYPASS" not in out["admin_users"]["body"], out
        assert any(s.get("path", "").startswith("/appeal/rbi/sessions") for s in seen), seen
        assert any("/appeal/rbi/launch/" in str(s.get("path")) for s in seen), seen
    finally:
        for c in containers:
            subprocess.run(["docker", "rm", "-f", c], capture_output=True, timeout=60)
        if net:
            subprocess.run(["docker", "network", "rm", net], capture_output=True, timeout=60)
        if tmp:
            shutil.rmtree(tmp, ignore_errors=True)


def test_live_appeal_post_reaches_sidecar_on_8443() -> None:
    """CONNECT <data>:8443 through entrypoint+nft+Wasm tunnels to throwaway TLS; POST /appeal → 200."""
    _require_live_ready(ENVOY_IMAGE, PY_IMAGE)
    if not ENTRYPOINT.is_file():
        pytest.fail(f"missing entrypoint {ENTRYPOINT}")
    renderer = _load(ROOT / "scripts/runtime/render-envoy-configs.py", "render_envoy_w3r1_appeal_tls_live")
    guard_mod = _load(ROOT / "sidecar/app/proxy_dest_guard.py", "proxy_dest_guard_w3r1_appeal_tls_live")

    net = tmp = None
    containers: list[str] = []
    try:
        net, _sub, third = _pick_subnet("w3r1-ap8443")
        tmp = Path(tempfile.mkdtemp(prefix="w3r1-ap8443-", dir=os.environ.get("TMPDIR")))
        envoy_ip = f"10.213.{third}.20"
        mgmt, data, other = f"10.213.{third}.30", f"10.213.{third}.31", f"10.213.{third}.32"
        dns_ip = f"10.213.{third}.10"
        guard = {
            "version": 1,
            "resolvers": [{"address": dns_ip, "port": 53}],
            "resolver_source": "test",
            "appliance_addresses": [mgmt, data, other],
            "appeal_tls_connect_address": data,
        }
        cfg = {
            "enforce": True,
            "shadow": False,
            "tls_inspect": False,
            "classify_jwt": "e2e.e2e.e2e",
            "appeal_bypass_host": data,
            "appeal_tls_connect_ip": data,
            "policy_bundle": json.dumps(
                {"version": 1, "suffix_b64": "U1dHU1VGMQABAAAAAAAAAAAAAA==", "block_exact": []}
            ),
        }
        tpl = TEMPLATE.read_text(encoding="utf-8")
        body = renderer.render_text(ROOT, tpl, cfg, guard_template=True, proxy_guard=guard)
        # Entrypoint F-001 (:118) only parses flow-style upstream_ip.
        body = re.sub(
            r"upstream_ip:\n\s+address_prefix:\s*([^\n]+)\n\s+prefix_len:\s*(\d+)",
            lambda m: (
                'upstream_ip: { address_prefix: "'
                + m.group(1).strip().strip("'\"")
                + '", prefix_len: '
                + m.group(2)
                + " }"
            ),
            body,
        )
        header = "\n".join(
            m
            for m in (
                guard_mod.egress_nft_ipv4_marker(guard),
                guard_mod.egress_nft_appeal_tls_marker(guard),
            )
            if m
        )
        envoy_dir = tmp / "envoy"
        envoy_dir.mkdir()
        (envoy_dir / "envoy.yaml").write_text(header + "\n" + body, encoding="utf-8")
        (envoy_dir / "dynamic").mkdir()
        (envoy_dir / "dynamic/listeners.yaml").write_text("resources: []\n", encoding="utf-8")
        (envoy_dir / "certs").mkdir()
        subprocess.run(
            [
                "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                "-subj", f"/CN={data}",
                "-keyout", str(envoy_dir / "certs/server.key"),
                "-out", str(envoy_dir / "certs/server.crt"),
            ],
            check=True, capture_output=True, timeout=60,
        )
        shutil.copy(envoy_dir / "certs/server.crt", envoy_dir / "certs/ca.crt")
        import sys as _sys

        _scripts = str(ROOT / "tests" / "scripts")
        if _scripts not in _sys.path:
            _sys.path.insert(0, _scripts)
        from envoy_sds_harness import install_product_sds_layout  # noqa: E402

        install_product_sds_layout(envoy_dir)
        shutil.copy(WASM, envoy_dir / "my_wasm_filter.wasm")
        # Throwaway TLS for the data :8443 stub (separate from Envoy leaf).
        stub_cert = tmp / "stub.crt"
        stub_key = tmp / "stub.key"
        subprocess.run(
            [
                "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                "-subj", f"/CN={data}",
                "-keyout", str(stub_key), "-out", str(stub_cert),
            ],
            check=True, capture_output=True, timeout=60,
        )
        (tmp / "stub.py").write_text(APPEAL_TLS_STUB, encoding="utf-8")
        (tmp / "client.py").write_text(APPEAL_TLS_CLIENT, encoding="utf-8")
        # Minimal DNS so STRICT_DNS for sidecar-a is not required for CONNECT (no sidecar_cluster hop).
        (tmp / "dns.py").write_text(
            "import os,socket,struct\n"
            "s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.bind((os.environ['SELF_IP'],53))\n"
            "while True:\n q,p=s.recvfrom(512)\n"
            " s.sendto(q[:2]+b'\\x81\\x83'+q[4:6]+b'\\x00\\x00\\x00\\x00\\x00\\x00'+q[12:],p)\n",
            encoding="utf-8",
        )
        _chmod_tree(tmp)

        common = ["--pull", "never", "--memory", "512m"]
        starts = [
            (
                "run", "-d", "--name", f"{net}-dns", "--network", net, "--ip", dns_ip, *common,
                "-e", f"SELF_IP={dns_ip}", "-v", f"{tmp}/dns.py:/dns.py:ro",
                PY_IMAGE, "python", "-u", "/dns.py",
            ),
            (
                "run", "-d", "--name", f"{net}-data", "--network", net, "--ip", data, *common,
                "-e", f"SELF_IP={data}", "-e", "PORT=8443",
                "-e", "CERT=/certs/stub.crt", "-e", "KEY=/certs/stub.key",
                "-v", f"{tmp}/stub.py:/stub.py:ro",
                "-v", f"{stub_cert}:/certs/stub.crt:ro", "-v", f"{stub_key}:/certs/stub.key:ro",
                PY_IMAGE, "python", "-u", "/stub.py",
            ),
            (
                "run", "-d", "--name", f"{net}-envoy", "--network", net, "--ip", envoy_ip, *common,
                "--cap-add", "NET_ADMIN",
                "-e", f"AMASTAN_E2E_UNGUARDED_SUBNETS=10.213.{third}.0/24",
                "-e", f"SWG_DATA_IP={data}",
                "-v", f"{envoy_dir}:/etc/envoy:ro",
                "-v", f"{ENTRYPOINT}:/usr/local/bin/amastan-envoy-entrypoint.sh:ro",
                "--entrypoint", "/bin/bash", ENVOY_IMAGE,
                "/usr/local/bin/amastan-envoy-entrypoint.sh",
                "envoy", "-c", "/etc/envoy/envoy.yaml", "--disable-hot-restart",
            ),
        ]
        for args in starts:
            r = _run(*args)
            if r.returncode:
                raise AssertionError(f"container did not start: {r.stderr}")
            containers.append(args[args.index("--name") + 1])
        _wait_envoy(f"{net}-envoy")
        time.sleep(2)

        r = _run(
            "run", "--rm", "--network", net, *common,
            "-v", f"{tmp}/client.py:/client.py:ro", PY_IMAGE,
            "python", "/client.py", envoy_ip, data, mgmt,
        )
        if r.returncode or not r.stdout.strip():
            logs = _run("logs", f"{net}-envoy").stdout + _run("logs", f"{net}-envoy").stderr
            raise AssertionError(f"client failed: {r.stdout[-1500:]} {r.stderr[-1500:]}\nenvoy:\n{logs[-2000:]}")
        out = json.loads(r.stdout.strip().splitlines()[-1])
        assert out["connect_data_8443"]["status"] == 200, out
        assert out["post_appeal"]["status"] == 200, out
        assert "APPEAL-TLS-OK" in out["post_appeal"]["body"], out
        assert out["connect_data_8444"]["status"] == 403, out
        assert out["connect_mgmt_8443"]["status"] == 403, out
    finally:
        for c in containers:
            subprocess.run(["docker", "rm", "-f", c], capture_output=True, timeout=60)
        if net:
            subprocess.run(["docker", "network", "rm", net], capture_output=True, timeout=60)
        if tmp:
            shutil.rmtree(tmp, ignore_errors=True)
