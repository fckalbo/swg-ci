"""F-001 item 3: Envoy admin listens on no TCP socket the proxy can reach.

The real admin is a Unix socket inside the container (mode 0600). A static listener
``envoy_admin_readonly`` on container port 9901 forwards only GET/HEAD on five exact paths
(``/ready``, ``/stats``, ``/stats/prometheus``, ``/clusters``, ``/listeners``) to that socket for
the healthchecks, the dashboard, the AI-guard doctor and Prometheus; anything else is 404 and no
POST is routed at all. Checked on every rendered template, then on the pinned Envoy: validate for
all four, and a live run of envoy-standard (offline, ``--network none``).
"""

from __future__ import annotations

import importlib.util
import os
import re
import shutil
import subprocess
import tempfile
import time
import unittest
import uuid
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
TEMPLATES = ("envoy.yaml", "envoy-a.yaml", "envoy-b.yaml", "envoy-standard.yaml")
ENVOY_IMAGE = "envoyproxy/envoy:v1.30-latest@sha256:b5cc70f5fe5503858817e897ae1da5d873dc32cbc493790b4e330b8a42c4af9d"
SOCKET = "/tmp/envoy-admin.sock"
READONLY_PATHS = ["/ready", "/stats", "/stats/prometheus", "/clusters", "/listeners"]


def _load(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(module)
    return module


renderer = _load(ROOT / "scripts/runtime/render-envoy-configs.py", "render_envoy_configs_admin")
guard_mod = _load(ROOT / "sidecar/app/proxy_dest_guard.py", "proxy_dest_guard_admin")
GUARD = {"version": 1, "resolvers": [{"address": "10.9.8.7", "port": 53}], "resolver_source": "test",
         "appliance_addresses": ["10.0.2.15", "10.0.3.15"]}


def _render(name: str) -> str:
    tpl = (ROOT / "config" / f"{name}.tmpl").read_text(encoding="utf-8")
    return renderer.render_text(ROOT, tpl, {"classify_jwt": "a.b.c"}, guard_template=name in renderer.AI_GUARD_TEMPLATES,
                                proxy_guard=GUARD)


def _ports(listener: dict) -> int | None:
    sa = listener.get("address", {}).get("socket_address")
    return sa.get("port_value") if sa else None


def _method_regex(route: dict) -> str | None:
    for h in route["match"].get("headers", []):
        if h["name"] == ":method":
            return h["string_match"]["safe_regex"]["regex"]
    return None


class AdminReadonlyTemplateTests(unittest.TestCase):
    def test_admin_is_a_unix_socket(self):
        for name in TEMPLATES:
            doc = yaml.safe_load(_render(name))
            self.assertEqual(doc["admin"]["address"], {"pipe": {"path": SOCKET, "mode": 0o600}}, name)
            self.assertNotIn("socket_address", str(doc["admin"]), name)

    def test_only_the_readonly_listener_is_on_9901(self):
        for name in TEMPLATES:
            doc = yaml.safe_load(_render(name))
            on_9901 = [x["name"] for x in doc["static_resources"]["listeners"] if _ports(x) == 9901]
            self.assertEqual(on_9901, ["envoy_admin_readonly"], name)
            lst = next(x for x in doc["static_resources"]["listeners"] if x["name"] == "envoy_admin_readonly")
            self.assertEqual(lst["address"]["socket_address"]["address"], "0.0.0.0", name)  # container only
            cluster = next(c for c in doc["static_resources"]["clusters"] if c["name"] == "envoy_admin_uds")
            eps = [e["endpoint"]["address"] for le in cluster["load_assignment"]["endpoints"] for e in le["lb_endpoints"]]
            self.assertEqual((cluster["type"], eps), ("STATIC", [{"pipe": {"path": SOCKET}}]), name)

    def test_routes_are_exactly_the_five_get_paths(self):
        for name in TEMPLATES:
            doc = yaml.safe_load(_render(name))
            lst = next(x for x in doc["static_resources"]["listeners"] if x["name"] == "envoy_admin_readonly")
            (chain,) = lst["filter_chains"]
            (f,) = chain["filters"]
            hcm = f["typed_config"]
            self.assertEqual([x["name"] for x in hcm["http_filters"]], ["envoy.filters.http.router"], name)
            (vh,) = hcm["route_config"]["virtual_hosts"]
            routed = [r for r in vh["routes"] if "route" in r]
            self.assertEqual([r["match"].get("path") for r in routed], READONLY_PATHS, name)
            for r in routed:
                self.assertEqual(set(r["match"]), {"path", "headers"}, f"{name}: exact path match only")
                self.assertEqual(r["route"]["cluster"], "envoy_admin_uds", name)
            self.assertEqual(vh["routes"][-1], {"match": {"prefix": "/"}, "direct_response": {"status": 404}}, name)
            self.assertEqual(len(vh["routes"]), len(READONLY_PATHS) + 1, name)

    def test_no_route_matches_post(self):
        for name in TEMPLATES:
            doc = yaml.safe_load(_render(name))
            lst = next(x for x in doc["static_resources"]["listeners"] if x["name"] == "envoy_admin_readonly")
            (vh,) = lst["filter_chains"][0]["filters"][0]["typed_config"]["route_config"]["virtual_hosts"]
            for r in vh["routes"]:
                if "route" not in r:
                    continue
                rx = _method_regex(r)
                self.assertIsNotNone(rx, f"{name}: {r['match']} has no method match")
                for m in ("GET", "HEAD"):
                    self.assertTrue(re.fullmatch(rx, m), f"{name}: {m} {r['match']['path']}")
                for m in ("POST", "PUT", "DELETE", "PATCH", "OPTIONS", "get", "GETX"):
                    self.assertFalse(re.search(rx, m), f"{name}: {m} must not be routed")

    def test_admin_block_never_mentions_loopback(self):
        """deploy-lab-appliance-ha.sh greps the 6 lines after 'admin:' for 127.0.0.1 and then rewrites
        the block to 0.0.0.0 (apply-dataplane-health-oracle.sh); the pipe admin must not trip it."""
        for name in TEMPLATES:
            out = _render(name)
            after = out[out.index("\nadmin:\n"):].splitlines()[1:8]
            self.assertFalse(any("127.0.0.1" in ln or "0.0.0.0" in ln for ln in after), (name, after))


def _docker_ready() -> bool:
    if not shutil.which("docker"):
        return False
    try:
        return subprocess.run(["docker", "image", "inspect", ENVOY_IMAGE], capture_output=True, timeout=30).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def _fixture_dir(text: str) -> str:
    tmp = tempfile.mkdtemp(prefix="w1a-admin-", dir=os.environ.get("TMPDIR"))
    Path(tmp, "envoy.yaml").write_text(text, encoding="utf-8")
    Path(tmp, "dynamic").mkdir()
    Path(tmp, "dynamic", "listeners.yaml").write_text("resources: []\n", encoding="utf-8")
    shutil.copy(ROOT / "config/my_wasm_filter.wasm", Path(tmp, "my_wasm_filter.wasm"))
    for p in (tmp, Path(tmp, "dynamic")):
        os.chmod(p, 0o755)
    for p in ("envoy.yaml", "dynamic/listeners.yaml", "my_wasm_filter.wasm"):
        os.chmod(Path(tmp, p), 0o644)
    return tmp


def live_only(ready: bool, why: str):
    """Skip when docker or the pinned image is missing, except in a gate run (AMASTAN_REQUIRE_LIVE=1):
    there a live proof that cannot run is a failure (review P3-1, RULES 5)."""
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


@live_only(_docker_ready(), "docker or the pinned Envoy image is not available locally")
class AdminReadonlyEnvoyTests(unittest.TestCase):
    def test_pinned_envoy_validates_every_rendered_template(self):
        for name in TEMPLATES:
            tmp = _fixture_dir(_render(name))
            try:
                proc = subprocess.run(
                    ["docker", "run", "--rm", "--network", "none", "--pull", "never", "--memory", "1g",
                     "-v", f"{tmp}:/etc/envoy:ro", ENVOY_IMAGE, "--mode", "validate", "-c", "/etc/envoy/envoy.yaml"],
                    capture_output=True, text=True, timeout=180,
                )
            finally:
                shutil.rmtree(tmp, ignore_errors=True)
            ok = [ln for ln in (proc.stdout + proc.stderr).splitlines() if ln.startswith("configuration ")]
            print(f"validate {name}: {ok[-1] if ok else proc.returncode}")
            self.assertEqual(proc.returncode, 0, f"{name}: {proc.stdout[-1500:]}{proc.stderr[-1500:]}")

    def test_live_standard_serves_readonly_paths_and_keeps_support_socket(self):
        tmp = _fixture_dir(_render("envoy-standard.yaml"))
        name = f"w1a-admin-{uuid.uuid4().hex[:8]}"
        try:
            r = subprocess.run(
                ["docker", "run", "-d", "--name", name, "--network", "none", "--pull", "never", "--memory", "1g",
                 "-v", f"{tmp}:/etc/envoy:ro", ENVOY_IMAGE, "-c", "/etc/envoy/envoy.yaml", "--disable-hot-restart"],
                capture_output=True, text=True, timeout=120,
            )
            self.assertEqual(r.returncode, 0, r.stderr)
            deadline = time.time() + 40
            while time.time() < deadline:
                logs = subprocess.run(["docker", "logs", name], capture_output=True, text=True, timeout=30).stderr
                if "starting main dispatch loop" in logs:
                    break
                time.sleep(1)
            else:
                self.fail(f"envoy did not start: {logs[-2000:]}")

            def tcp(method: str, path: str) -> str:
                # The compose healthcheck's own probe style: bash /dev/tcp, as root in the container.
                script = (f'exec 3<>/dev/tcp/127.0.0.1/9901 && printf "{method} {path} HTTP/1.1\\r\\nHost: localhost\\r\\n'
                          f'Content-Length: 0\\r\\nConnection: close\\r\\n\\r\\n" >&3 && cat <&3')
                return subprocess.run(["docker", "exec", name, "bash", "-c", script],
                                      capture_output=True, text=True, timeout=30).stdout

            def status(resp: str) -> str:
                return resp.split("\n", 1)[0].strip()  # text mode: \r\n arrives as \n

            out = {
                "GET /ready": tcp("GET", "/ready"),
                "HEAD /ready": tcp("HEAD", "/ready"),
                "GET /stats?format=json": tcp("GET", "/stats?format=json"),
                "GET /stats/prometheus": tcp("GET", "/stats/prometheus"),
                "GET /clusters?format=json": tcp("GET", "/clusters?format=json"),
                "GET /listeners": tcp("GET", "/listeners"),
                "GET /config_dump": tcp("GET", "/config_dump"),
                "GET /quitquitquit": tcp("GET", "/quitquitquit"),
                "POST /quitquitquit": tcp("POST", "/quitquitquit"),
                "POST /ready": tcp("POST", "/ready"),
                "POST /restart": tcp("POST", "/restart"),
                "POST /logging?level=trace": tcp("POST", "/logging?level=trace"),
            }
            print("\nadmin read-only probes:", {k: status(v) for k, v in out.items()})
            # Chunked through the listener; the compose healthcheck greps for LIVE the same way.
            self.assertIn(" 200 ", status(out["GET /ready"]) + " ")
            self.assertIn("\nLIVE\n", out["GET /ready"])
            for k in ("HEAD /ready", "GET /stats?format=json", "GET /stats/prometheus", "GET /clusters?format=json",
                      "GET /listeners"):
                self.assertIn(" 200 ", status(out[k]) + " ", k)
            self.assertIn('"stats"', out["GET /stats?format=json"])
            self.assertIn("envoy_server_live", out["GET /stats/prometheus"])
            for k in ("GET /config_dump", "GET /quitquitquit", "POST /quitquitquit", "POST /ready", "POST /restart",
                      "POST /logging?level=trace"):
                self.assertIn(" 404 ", status(out[k]) + " ", k)
            # Still running after the POST /quitquitquit attempt.
            self.assertIn("LIVE", tcp("GET", "/ready"))

            # Support path: the full admin over the Unix socket (no curl in the pinned image; perl is).
            support = subprocess.run(
                ["docker", "exec", name, "perl", "-MIO::Socket::UNIX", "-e",
                 'my $s = IO::Socket::UNIX->new(Peer => "/tmp/envoy-admin.sock") or die "connect: $!";'
                 'print $s "GET /config_dump HTTP/1.1\\r\\nHost: x\\r\\nConnection: close\\r\\n\\r\\n"; print while <$s>;'],
                capture_output=True, text=True, timeout=60,
            )
            self.assertIn("HTTP/1.1 200", support.stdout[:200], support.stderr)
            self.assertIn("type.googleapis.com/envoy.admin.v3.BootstrapConfigDump", support.stdout)
            ls = subprocess.run(["docker", "exec", name, "stat", "-c", "%A %U", SOCKET],
                                capture_output=True, text=True, timeout=30).stdout.strip()
            self.assertEqual(ls.split()[0], "srw-------", ls)
            have_curl = subprocess.run(["docker", "exec", name, "sh", "-c", "command -v curl"],
                                       capture_output=True, text=True, timeout=30).returncode == 0
            print(f"support socket {ls}; curl in the pinned image: {have_curl}")
        finally:
            subprocess.run(["docker", "rm", "-f", name], capture_output=True, timeout=60)
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
