"""W6F LABA-05 (P1) live proof: a real Envoy (the pinned image), the shipped forward-proxy settings,
and an origin whose line is cut. Reproduces Lab A S38 offline, without the product stack.

What runs (one internal Docker network 10.213.x.0/24, three containers, no published port):
* ``origin``: a keep-alive HTTP/1.1 server (Python stdlib) on :8080 and :8081;
* ``envoy``: the pinned Envoy with a bootstrap built from the *rendered* envoy-standard.yaml: its
  http_listener settings (stream_idle_timeout, local_reply_config when present), the forward route's
  timeout, the dynamic forward proxy filter and cluster as rendered (connect_timeout, upstream socket
  options with the egress mark). The Wasm, Lua and guard filters are left out: none of them is on the
  failure path (the Wasm L1 allow continues at once, see Lab A S38 long-wait-onbox-logs.txt);
* ``client``: Python stdlib, one request per run through the proxy.

The line cut is a blackhole route in the origin's network namespace (``ip route add blackhole
<envoy>/32``): from Envoy's side SYNs and data get no answer at all, as when the appliance's default
route was blackholed in S38.

Cases:
1. pooled connection, line cut: Envoy kept an upstream connection alive from the previous request.
   Before the fix the request written on it waits until stream_idle_timeout (300 s): no answer
   within the bound here. After: the plain-words page within seconds.
2. fresh connection, line cut: connect timeout. Before: Envoy's one-line text after 15 s. After: the
   plain-words page within the bound.
3. a policy-style local reply (403) passes unchanged; a working site answers 200.

Gated like W3-E: without Docker or the two pinned images the tests skip, unless
AMASTAN_REQUIRE_LIVE=1 (then they fail). Never pulls.
"""

from __future__ import annotations

import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import textwrap
import time
import unittest
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

ENVOY_IMAGE = (
    "envoyproxy/envoy:v1.30-latest@sha256:"
    "b5cc70f5fe5503858817e897ae1da5d873dc32cbc493790b4e330b8a42c4af9d"
)
PY_IMAGE = "python:3.12-alpine@sha256:c5ba3deef00c7758561a0f03c26f44f10589263d40e732b8748e0d1f38f6dd89"

# "Within seconds": the bound the employee may wait for the page. Before the fix case 1 waits
# for the 300 s stream idle timeout; the client gives up at CLIENT_MAX_S and records no answer.
PAGE_WITHIN_S = 25.0
CLIENT_MAX_S = 40.0
FRESH_PAGE_WITHIN_S = 12.0


def _load(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(module)
    return module


static = _load(ROOT / "tests/scripts/test_w6f_laba05_envoy_unreachable.py", "w6f_laba05_static")


def _require_live(why: str) -> None:
    if os.environ.get("AMASTAN_REQUIRE_LIVE") == "1":
        raise AssertionError(f"AMASTAN_REQUIRE_LIVE=1 but this live proof cannot run: {why}")


def _docker(*args: str, timeout: int = 120) -> subprocess.CompletedProcess:
    return subprocess.run(["docker", *args], capture_output=True, text=True, timeout=timeout)


def _have_image(image: str) -> bool:
    try:
        return _docker("image", "inspect", image, timeout=30).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def _pick_network() -> tuple[str, int]:
    last = ""
    for _ in range(16):
        third = int.from_bytes(os.urandom(2), "big") % 200 + 20
        name = f"w6f-laba05-{third}-{uuid.uuid4().hex[:6]}"
        r = _docker("network", "create", "--internal", "--subnet", f"10.213.{third}.0/24", name)
        if r.returncode == 0:
            return name, third
        last = (r.stderr or r.stdout).strip()
    raise AssertionError(f"could not create a 10.213.x.0/24 test network: {last}")


ORIGIN = textwrap.dedent(
    r"""
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        def do_GET(self):
            body = b"origin-ok"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        def log_message(self, *a): pass
    servers = [ThreadingHTTPServer(("0.0.0.0", p), H) for p in (8080, 8081)]
    for s in servers[1:]:
        threading.Thread(target=s.serve_forever, daemon=True).start()
    servers[0].serve_forever()
    """
)

CLIENT = textwrap.dedent(
    r"""
    import json, socket, sys, time
    proxy, url, max_s = sys.argv[1], sys.argv[2], float(sys.argv[3])
    host = url.split("/")[2]
    t0 = time.monotonic()
    out = {"status": None, "body": "", "seconds": None, "error": None}
    try:
        s = socket.create_connection((proxy, 80), timeout=5)
        s.settimeout(max_s)
        s.sendall(f"GET {url} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
        data = b""
        while True:
            chunk = s.recv(65536)
            if not chunk:
                break
            data += chunk
        head, _, body = data.partition(b"\r\n\r\n")
        line = head.split(b"\r\n", 1)[0].decode("latin-1")
        out["status"] = int(line.split()[1]) if line.startswith("HTTP/") else None
        out["body"] = body.decode("utf-8", "replace")[:4000]
    except socket.timeout:
        out["error"] = "no answer"
    except OSError as exc:
        out["error"] = f"{type(exc).__name__}: {exc}"
    out["seconds"] = round(time.monotonic() - t0, 2)
    print(json.dumps(out))
    """
)


def build_bootstrap(rendered_standard: str, *, origin_ip: str) -> str:
    """A minimal Envoy bootstrap carrying the rendered forward-proxy settings (see the module doc)."""
    import yaml

    doc = yaml.safe_load(rendered_standard)
    listener = next(x for x in doc["static_resources"]["listeners"] if x["name"] == "http_listener")
    hcm = next(f for f in listener["filter_chains"][0]["filters"] if f["name"] == static.HCM)["typed_config"]
    backend = next(v for v in hcm["route_config"]["virtual_hosts"] if v["name"] == "backend")
    fwd = next(r for r in backend["routes"] if r.get("match") == {"prefix": "/"})
    dfp_filter = next(f for f in hcm["http_filters"] if f["name"] == "envoy.filters.http.dynamic_forward_proxy")
    cluster = next(c for c in doc["static_resources"]["clusters"] if c["name"] == "dynamic_forward_proxy_cluster")
    # The fixture resolver (10.9.8.7) does not exist here; the origin is an IP literal (no lookup).
    # Both copies of the cache config must stay identical for Envoy: point both at the origin.
    for cache in (dfp_filter["typed_config"]["dns_cache_config"],
                  cluster["cluster_type"]["typed_config"]["dns_cache_config"]):
        cache["typed_dns_resolver_config"]["typed_config"]["resolvers"] = [
            {"socket_address": {"address": origin_ip, "port_value": 53}}
        ]
    new_hcm = {
        "@type": hcm["@type"],
        "stat_prefix": "ingress_http",
        "stream_idle_timeout": hcm.get("stream_idle_timeout"),
        "route_config": {
            "name": "local_route",
            "virtual_hosts": [{
                "name": "backend",
                "domains": ["*"],
                "routes": [
                    # Stands in for a policy page (a local reply with no upstream flag).
                    {"match": {"prefix": "/policy-block"},
                     "direct_response": {"status": 403, "body": {"inline_string": "Access blocked"}}},
                    {"match": {"prefix": "/"}, "route": fwd["route"]},
                ],
            }],
        },
        "http_filters": [
            dfp_filter,
            {"name": "envoy.filters.http.router",
             "typed_config": {"@type": "type.googleapis.com/envoy.extensions.filters.http.router.v3.Router"}},
        ],
    }
    if "local_reply_config" in hcm:
        new_hcm["local_reply_config"] = hcm["local_reply_config"]
    boot = {
        "static_resources": {
            "listeners": [{
                "name": "http_listener",
                # Inside the test container's own network namespace only (nothing is published).
                "address": {"socket_address": {"address": "0.0.0.0", "port_value": 80}},
                "filter_chains": [{"filters": [{"name": static.HCM, "typed_config": new_hcm}]}],
            }],
            "clusters": [cluster],
        },
        "admin": {"address": {"socket_address": {"address": "127.0.0.1", "port_value": 9901}}},
    }
    return yaml.safe_dump(boot, sort_keys=False, allow_unicode=True)


class LineCutLiveTests(unittest.TestCase):
    """One scenario, several checks: the containers start once (about a minute before the fix)."""

    @classmethod
    def setUpClass(cls):
        cls.skip_reason = None
        if shutil.which("docker") is None:
            cls.skip_reason = "docker not on PATH"
        else:
            for image in (ENVOY_IMAGE, PY_IMAGE):
                if not _have_image(image):
                    cls.skip_reason = f"image not present locally (never pulled): {image}"
        if cls.skip_reason:
            return
        cls.results = cls._run_scenario()
        # Evidence for the report: status and seconds per case (bodies cut short).
        summary = {k: {"status": v.get("status"), "seconds": v.get("seconds"), "error": v.get("error"),
                       "body": (v.get("body") or "")[:90]}
                   for k, v in cls.results.items() if isinstance(v, dict)}
        print("W6F LABA-05 live: " + json.dumps(summary, ensure_ascii=False), file=sys.stderr)

    def setUp(self):
        if self.skip_reason:
            _require_live(self.skip_reason)
            self.skipTest(self.skip_reason)

    @classmethod
    def _run_scenario(cls) -> dict:
        net, third = _pick_network()
        envoy_ip, origin_ip, client_ip = (f"10.213.{third}.{n}" for n in (10, 20, 30))
        names = [f"{net}-origin", f"{net}-envoy"]
        results: dict = {"net": net}
        try:
            with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as tmp:
                Path(tmp, "envoy.yaml").write_text(
                    build_bootstrap(static.render_all(include_lds=False)["envoy-standard"], origin_ip=origin_ip), encoding="utf-8"
                )
                Path(tmp, "origin.py").write_text(ORIGIN, encoding="utf-8")
                Path(tmp, "client.py").write_text(CLIENT, encoding="utf-8")
                os.chmod(tmp, 0o755)
                for f in Path(tmp).iterdir():
                    os.chmod(f, 0o644)
                # Reverse path filtering off in the origin (container default: loose, 2): with it on, the
                # blackhole below also stops the origin's ARP replies and Envoy gets a fast "host
                # unreachable" (113), which a cut WAN line never gives (the appliance's gateway still
                # answers ARP; the far end is silent).
                r = _docker("run", "-d", "--rm", "--pull", "never", "--name", names[0],
                            "--network", f"name={net},ip={origin_ip},driver-opt="
                            "com.docker.network.endpoint.sysctls=net.ipv4.conf.IFNAME.rp_filter=0",
                            "--sysctl", "net.ipv4.conf.all.rp_filter=0",
                            "--cap-add", "NET_ADMIN", "--memory", "128m",
                            "-v", f"{tmp}/origin.py:/origin.py:ro", PY_IMAGE, "python", "/origin.py")
                assert r.returncode == 0, r.stderr
                # One worker: both requests share one upstream connection pool (as on a worker thread).
                r = _docker("run", "-d", "--rm", "--pull", "never", "--name", names[1], "--network", net,
                            "--ip", envoy_ip, "--memory", "512m",
                            "-v", f"{tmp}/envoy.yaml:/etc/envoy/envoy.yaml:ro", "--entrypoint", "envoy",
                            ENVOY_IMAGE, "-c", "/etc/envoy/envoy.yaml", "--concurrency", "1",
                            "--disable-hot-restart", "-l", "warning")
                assert r.returncode == 0, r.stderr

                def ask(url: str, max_s: float) -> dict:
                    rr = _docker("run", "--rm", "--pull", "never", "--network", net, "--ip", client_ip,
                                 "--memory", "64m", "-v", f"{tmp}/client.py:/client.py:ro", PY_IMAGE,
                                 "python", "/client.py", envoy_ip, url, str(max_s), timeout=int(max_s) + 60)
                    try:
                        return json.loads(rr.stdout.strip().splitlines()[-1])
                    except (IndexError, json.JSONDecodeError):
                        return {"status": None, "error": f"client failed: {rr.stdout[-300:]} {rr.stderr[-300:]}"}

                warm = {}
                for _ in range(30):
                    warm = ask(f"http://{origin_ip}:8080/warm", 5)
                    if warm.get("status") == 200:
                        break
                    time.sleep(1)
                results["warm"] = warm
                results["policy"] = ask(f"http://{origin_ip}:8080/policy-block", 5)
                r = _docker("exec", names[0], "cat", "/proc/sys/net/ipv4/conf/all/rp_filter",
                            "/proc/sys/net/ipv4/conf/eth0/rp_filter")
                assert r.returncode == 0 and r.stdout.split() == ["0", "0"], (r.stdout, r.stderr)
                # The line goes down: nothing the origin sends back to Envoy leaves it any more.
                r = _docker("exec", names[0], "ip", "route", "add", "blackhole", f"{envoy_ip}/32")
                assert r.returncode == 0, r.stderr
                results["pooled"] = ask(f"http://{origin_ip}:8080/after-cut", CLIENT_MAX_S)
                results["fresh"] = ask(f"http://{origin_ip}:8081/fresh", CLIENT_MAX_S)
        finally:
            for n in names:
                _docker("rm", "-f", n)
            _docker("network", "rm", net)
        return results

    def test_control_site_answers_before_the_cut(self):
        self.assertEqual(self.results["warm"].get("status"), 200, self.results["warm"])
        self.assertIn("origin-ok", self.results["warm"].get("body", ""))

    def test_policy_style_local_reply_is_unchanged(self):
        r = self.results["policy"]
        self.assertEqual(r.get("status"), 403, r)
        self.assertEqual(r.get("body"), "Access blocked")

    def _assert_plain_words_page(self, r: dict, within: float, case: str) -> None:
        self.assertIsNotNone(
            r.get("status"),
            f"{case}: no answer at all within {r.get('seconds')} s (the endless spinner of Lab A S38): {r}",
        )
        self.assertEqual(r["status"], 503, r)
        self.assertLessEqual(r["seconds"], within, f"{case}: the page came after {r['seconds']} s: {r}")
        for key, words in static.PAGE_WORDS.items():
            self.assertIn(words, r["body"], f"{case}: no {key} words: {r['body'][:300]!r}")
        self.assertNotIn(static.ENVOY_RAW_TEXT, r["body"])

    def test_request_on_a_kept_alive_connection_gets_the_page_within_seconds(self):
        self._assert_plain_words_page(self.results["pooled"], PAGE_WITHIN_S, "pooled connection")

    def test_request_on_a_fresh_connection_gets_the_page_within_seconds(self):
        self._assert_plain_words_page(self.results["fresh"], FRESH_PAGE_WITHIN_S, "fresh connection")


if __name__ == "__main__":
    unittest.main()
