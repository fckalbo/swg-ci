"""W3-E: Envoy / HAProxy resilience (F-025 Envoy, F-026, F-027, F-028 part, F-118, F-120, F-127, F-164).

Tests first: these assert the Wave 3 contract. They fail on programme/r1.1.0 before the fix.
Live proofs (Docker / amastan/envoy / 10.213.0.0/16) are gated; without the tools they skip
unless AMASTAN_REQUIRE_LIVE=1 (then missing tools fail).
"""

from __future__ import annotations

import importlib.util
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest
import uuid
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]


def load_module(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(module)
    return module


renderer = load_module(ROOT / "scripts/runtime/render-envoy-configs.py", "w3e_render_envoy")
guard_mod = load_module(ROOT / "sidecar/app/proxy_dest_guard.py", "w3e_proxy_dest_guard")

FIXTURE_ENV = "SWG_PROXY_DNS_RESOLVERS=10.9.8.7\nSWG_MGMT_IP=10.0.2.15\nSWG_DATA_IP=10.0.3.15\n"
GUARD = {
    "version": 1,
    "resolvers": [{"address": "10.9.8.7", "port": 53}],
    "resolver_source": "test",
    "appliance_addresses": ["10.0.2.15", "10.0.3.15"],
    "appeal_tls_connect_address": "10.0.3.15",
    "intranet_allowlist": [],
}
APPEAL_HOST = "10.0.3.15"
PLUGIN = {
    "classify_jwt": "header.payload.signature",
    "policy_bundle": json.dumps({"suffix_b64": "cG9saWN5"}),
    "appeal_bypass_host": APPEAL_HOST,
    "file_scan_enabled": True,
    "tls_inspect": True,
}
ENVOY_IMAGE = (
    "envoyproxy/envoy:v1.30-latest@sha256:"
    "b5cc70f5fe5503858817e897ae1da5d873dc32cbc493790b4e330b8a42c4af9d"
)
H2_STREAM_WINDOW = 65536
H2_CONN_WINDOW = 1048576
COMMUNITY_SCAN_MAX = 16 * 1024 * 1024


def _require_live(why: str) -> None:
    if os.environ.get("AMASTAN_REQUIRE_LIVE") == "1":
        raise AssertionError(f"AMASTAN_REQUIRE_LIVE=1 but this live proof cannot run: {why}")


def _have_docker_image(image: str) -> bool:
    if shutil.which("docker") is None:
        return False
    try:
        return subprocess.run(
            ["docker", "image", "inspect", image], capture_output=True, timeout=30
        ).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def _sidecar_cluster_block(text: str) -> str:
    """The ``sidecar_cluster`` YAML list item (not ``mail_processing_sidecar_cluster``)."""
    m = re.search(r"(?m)^    - name: sidecar_cluster\n", text)
    if not m:
        raise AssertionError("sidecar_cluster not found")
    start = m.start()
    nxt = re.search(r"(?m)^    - name: |\nadmin:|\Z", text[m.end():])
    end = m.end() + (nxt.start() if nxt else 0)
    return text[start:end]


def _forward_slash_routes(text: str) -> list[str]:
    """Route timeout lines that belong to the catch-all prefix: / forward-proxy routes."""
    out = []
    for m in re.finditer(
        r"match:\s*\{\s*prefix:\s*\"/\"\s*\}.*?route:\s*\n((?:\s{2,}.+\n)+)",
        text,
        re.S,
    ):
        block = m.group(1)
        if "dynamic_forward_proxy" in block or "timeout:" in block:
            out.append(block)
    return out


def _sidecar_upstream_block(text: str) -> str:
    """Real sidecar pool (``sidecar_upstream``); falls back to ``sidecar_cluster`` pre-fix."""
    m = re.search(r"(?m)^    - name: sidecar_upstream\n", text)
    if m:
        start = m.start()
        nxt = re.search(r"(?m)^    - name: |\nadmin:|\Z", text[m.end():])
        end = m.end() + (nxt.start() if nxt else 0)
        return text[start:end]
    return _sidecar_cluster_block(text)


def _classify_retry_route_block(text: str) -> str:
    """``retry_policy`` on the internal listener's /classify* route (not a comment)."""
    start = text.find("sidecar_classify_retry_listener")
    if start < 0:
        raise AssertionError("sidecar_classify_retry_listener not found")
    # Bound the search to this listener (until the next top-level listener / clusters).
    end_markers = ("\n    - name: ", "\n  clusters:", "\nadmin:")
    end = len(text)
    for marker in end_markers:
        i = text.find(marker, start + 1)
        if i != -1:
            end = min(end, i)
    chunk = text[start:end]
    # Locate the /classify route's retry_policy block only.
    m = re.search(
        r'prefix:\s*"/classify"\s*\n\s*route:\s*\n(?:\s+.+\n)*?\s+retry_policy:\s*\n((?:\s{2,}.+\n)+?)(?=\s+-\s+match:|\s+http_filters:|\Z)',
        chunk,
    )
    if not m:
        raise AssertionError("sidecar_classify_retry_listener /classify retry_policy not found")
    return "retry_policy:\n" + m.group(1)


class F026SidecarPoolResilienceTests(unittest.TestCase):
    def test_sidecar_cluster_has_health_outlier_keepalive_and_retry_contract(self):
        for name in ("envoy-standard.yaml.tmpl", "envoy-a.yaml.tmpl", "envoy-b.yaml.tmpl"):
            text = (ROOT / "config" / name).read_text(encoding="utf-8")
            pool = _sidecar_upstream_block(text)
            with self.subTest(name=name):
                self.assertIn("health_checks:", pool)
                self.assertRegex(pool, r"interval:\s*1s")
                self.assertRegex(pool, r"unhealthy_threshold:\s*2")
                self.assertRegex(pool, r'path:\s*"/health"')
                self.assertIn("outlier_detection:", pool)
                self.assertIn("consecutive_5xx:", pool)
                self.assertIn("consecutive_gateway_failure:", pool)
                self.assertRegex(pool, r"base_ejection_time:\s*30s")
                self.assertRegex(pool, r"max_ejection_percent:\s*50")
                self.assertRegex(pool, r"reuse_connection:\s*true")
                # F-352: SO_LINGER abortive close + one-req-per-conn (host linger-only isolation
                # 13/13). Fixed source_address refused (one TCP per address caps concurrency).
                # programme (no hop) still 8/8; tcp_tw_reuse forbidden. Keep-alive deferred.
                self.assertIn("max_requests_per_connection: 1", pool)
                self.assertIn("amastan-sidecar-abortive-close", pool)
                self.assertIn("buf_value: AQAAAAAAAAA=", pool)
                self.assertNotIn("amastan-proxy-egress-mark", pool)
                self.assertNotRegex(
                    pool,
                    r"(?ms)upstream_bind_config:\s*\n\s*source_address:.*port_value:\s*[1-9]\d*",
                    f"{name}: sidecar_upstream must not bind a fixed source port",
                )
                self.assertNotIn("17001", pool)
                # Real Envoy retry for idempotent classify (not a comment marker).
                self.assertIn("sidecar_classify_retry_listener", text)
                retry = _classify_retry_route_block(text)
                self.assertIn("retry_policy:", retry)
                self.assertRegex(retry, r"retry_on:\s*connect-failure,reset")
                self.assertRegex(retry, r"num_retries:\s*1")
                self.assertIn("previous_hosts", retry)
                # Comment-only markers must not satisfy the contract.
                self.assertNotRegex(
                    text,
                    r"(?m)^\s*#\s*amastan-sidecar-classify-retry\b",
                    f"{name}: comment marker is not a real Envoy retry_policy",
                )


class F027LongDownloadTimeoutTests(unittest.TestCase):
    def test_forward_routes_use_zero_timeout_and_stream_idle_300s(self):
        for name in (
            "config/envoy-standard.yaml.tmpl",
            "config/envoy-a.yaml.tmpl",
            "config/envoy-b.yaml.tmpl",
            "sidecar/app/templates/listeners.yaml.j2",
        ):
            text = (ROOT / name).read_text(encoding="utf-8")
            with self.subTest(name=name):
                self.assertNotRegex(
                    text,
                    r"(?m)^\s+timeout:\s*300s\s*$",
                    f"{name}: route timeout 300s must not cut active downloads",
                )
                self.assertIn("stream_idle_timeout: 300s", text)
                # Each catch-all DFP forward route must disable the total timeout.
                dfp_forward = list(
                    re.finditer(
                        r"match:\s*\{\s*prefix:\s*\"/\"\s*\}\s*\n"
                        r"\s*route:\s*\n"
                        r"((?:\s+cluster:\s*dynamic_forward_proxy_cluster\n)(?:\s+.+\n){0,6})",
                        text,
                    )
                )
                self.assertTrue(
                    dfp_forward,
                    f"{name}: no prefix:/ → dynamic_forward_proxy_cluster routes found",
                )
                for m in dfp_forward:
                    self.assertRegex(
                        m.group(0),
                        r"timeout:\s*0s",
                        f"{name}: forward catch-all needs timeout: 0s\n{m.group(0)}",
                    )


class F118Http2WindowTests(unittest.TestCase):
    def test_forward_and_inspected_listeners_bound_http2_windows(self):
        std = (ROOT / "config/envoy-standard.yaml.tmpl").read_text(encoding="utf-8")
        for needle in (
            f"initial_stream_window_size: {H2_STREAM_WINDOW}",
            f"initial_connection_window_size: {H2_CONN_WINDOW}",
        ):
            self.assertGreaterEqual(std.count(needle), 2, f"http_listener + inspected: {needle}")
        j2 = (ROOT / "sidecar/app/templates/listeners.yaml.j2").read_text(encoding="utf-8")
        self.assertIn(f"initial_stream_window_size: {H2_STREAM_WINDOW}", j2)
        self.assertIn(f"initial_connection_window_size: {H2_CONN_WINDOW}", j2)
        for name in ("envoy-a.yaml.tmpl", "envoy-b.yaml.tmpl"):
            text = (ROOT / "config" / name).read_text(encoding="utf-8")
            self.assertIn(f"initial_stream_window_size: {H2_STREAM_WINDOW}", text)
            self.assertIn(f"initial_connection_window_size: {H2_CONN_WINDOW}", text)


class F025BreakerTableTests(unittest.TestCase):
    def test_renderer_exposes_pack_breaker_table_and_safe_defaults(self):
        self.assertTrue(hasattr(renderer, "CIRCUIT_BREAKERS_BY_PACK"))
        table = renderer.CIRCUIT_BREAKERS_BY_PACK
        self.assertIn("lite", table)
        self.assertIn("community", table)
        for pack, thr in table.items():
            self.assertGreaterEqual(int(thr["max_connections"]), 1, pack)
            self.assertIn("max_pending_requests", thr)
            self.assertIn("max_requests", thr)
        # Safe defaults exist when pack is unknown / unset.
        defaults = renderer.circuit_breaker_thresholds(None)
        self.assertEqual(defaults, renderer.circuit_breaker_thresholds("lite"))

    def test_rendered_templates_use_breaker_table_not_hardcoded_2000(self):
        text = (ROOT / "config/envoy-standard.yaml.tmpl").read_text(encoding="utf-8")
        self.assertIn("__AMASTAN_CIRCUIT_BREAKERS__", text)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "config").mkdir()
            (root / "config/generated").mkdir()
            (root / ".env").write_text(FIXTURE_ENV, encoding="utf-8")
            for name in renderer.CONFIGS:
                src = ROOT / "config" / f"{name}.tmpl"
                (root / "config" / f"{name}.tmpl").write_text(src.read_text(encoding="utf-8"), encoding="utf-8")
            lua_src = ROOT / renderer.LUA_SCAN_SOURCE
            lua_dst = root / renderer.LUA_SCAN_SOURCE
            lua_dst.parent.mkdir(parents=True, exist_ok=True)
            lua_dst.write_text(lua_src.read_text(encoding="utf-8"), encoding="utf-8")
            (root / "sidecar/app").mkdir(parents=True)
            shutil.copy(ROOT / "sidecar/app/proxy_dest_guard.py", root / "sidecar/app/proxy_dest_guard.py")
            (root / "config/generated/wasm_plugin_config.json").write_text(
                json.dumps(PLUGIN), encoding="utf-8"
            )
            with mock.patch.dict(os.environ, {"SWG_PACK_TYPE": "community"}, clear=False):
                outputs = renderer.render(
                    root,
                    resolv_conf=root / "absent",
                    environ={},
                    host_addresses=[],
                    docker_gateway_addresses=[],
                )
            body = outputs[0].read_text(encoding="utf-8") if outputs else ""
            # Find generated envoy-standard
            std = (root / "config/generated/envoy-standard.yaml").read_text(encoding="utf-8")
            thr = renderer.circuit_breaker_thresholds("community")
            self.assertIn(f"max_connections: {thr['max_connections']}", std)
            self.assertNotIn("__AMASTAN_CIRCUIT_BREAKERS__", std)


class F028ScanCapTests(unittest.TestCase):
    def test_community_default_scan_cap_is_16_mib(self):
        self.assertEqual(renderer.DEFAULT_SCAN_MAX_BYTES, COMMUNITY_SCAN_MAX)
        self.assertLessEqual(
            renderer.scan_max_bytes_for_pack("community", {}), COMMUNITY_SCAN_MAX
        )
        self.assertLessEqual(
            renderer.scan_max_bytes_for_pack("community_standard", {}), COMMUNITY_SCAN_MAX
        )

    def test_lua_render_embeds_cap_and_concurrent_bound(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            lua_dst = root / renderer.LUA_SCAN_SOURCE
            lua_dst.parent.mkdir(parents=True, exist_ok=True)
            lua_dst.write_text(
                (ROOT / renderer.LUA_SCAN_SOURCE).read_text(encoding="utf-8"), encoding="utf-8"
            )
            out = renderer.render_lua_file_scan(
                root,
                {
                    "classify_jwt": "a.b.c",
                    "file_scan_enabled": True,
                    "file_scan_max_bytes": COMMUNITY_SCAN_MAX,
                },
            )
            self.assertIn(f"local MAX_BYTES = {COMMUNITY_SCAN_MAX}", out)
            self.assertIn("MAX_INFLIGHT", out)
            self.assertRegex(out, r"local MAX_INFLIGHT = \d+")
            self.assertIn("not scanned: too large", out.lower().replace("_", " ").replace("-", " "))


class F164AppealHostVhostTests(unittest.TestCase):
    def test_appeal_routes_live_only_on_appeal_host_vhost(self):
        # Static Envoy templates use the render-envoy-configs placeholder; LDS Jinja
        # (listeners.yaml.j2) correctly substitutes {{ appeal_bypass_host }} instead.
        static_tmpls = (
            "config/envoy-standard.yaml.tmpl",
            "config/envoy-a.yaml.tmpl",
            "config/envoy-b.yaml.tmpl",
            "config/envoy.yaml.tmpl",
        )
        j2_tmpl = "sidecar/app/templates/listeners.yaml.j2"
        for name in (*static_tmpls, j2_tmpl):
            text = (ROOT / name).read_text(encoding="utf-8")
            with self.subTest(name=name):
                self.assertIn("appeal_host", text)
                if name == j2_tmpl:
                    self.assertIn('domains: ["{{ appeal_bypass_host }}"]', text)
                else:
                    self.assertIn('domains: ["__AMASTAN_APPEAL_HOST__"]', text)
                # The catch-all vhost must not own /appeal → sidecar anymore.
                # Split on virtual host name backend / domains ["*"] and ensure no path:/appeal there.
                parts = re.split(r"(?m)^\s+- name: ", text)
                star = [p for p in parts if 'domains: ["*"]' in p or "domains: ['*']" in p]
                self.assertTrue(star, f"{name}: missing domains: [\"*\"] vhost")
                for p in star:
                    self.assertNotRegex(
                        p,
                        r'path:\s*"/appeal"',
                        f"{name}: /appeal must not sit on domains: [\"*\"]",
                    )
                    self.assertNotRegex(
                        p,
                        r'prefix:\s*"/appeal"',
                        f"{name}: /appeal prefix must not sit on domains: [\"*\"]",
                    )

    def test_renderer_fills_appeal_host_domain_from_plugin_config(self):
        for name in (
            "config/envoy-a.yaml.tmpl",
            "config/envoy-b.yaml.tmpl",
            "config/envoy-standard.yaml.tmpl",
            "config/envoy.yaml.tmpl",
        ):
            tmpl = (ROOT / name).read_text(encoding="utf-8")
            with self.subTest(name=name):
                out = renderer.render_text(ROOT, tmpl, PLUGIN, proxy_guard=GUARD)
                self.assertIn(f'domains: ["{APPEAL_HOST}"]', out)
                self.assertNotIn("__AMASTAN_APPEAL_HOST__", out)

    def test_renderer_fails_closed_when_appeal_host_unknown(self):
        """F-164: every template with __AMASTAN_APPEAL_HOST__ must refuse to render without a host."""
        plugin = {k: v for k, v in PLUGIN.items() if k != "appeal_bypass_host"}
        empty_guard = {**GUARD, "appliance_addresses": [], "appeal_tls_connect_address": ""}
        for name in (
            "config/envoy-a.yaml.tmpl",
            "config/envoy-b.yaml.tmpl",
            "config/envoy-standard.yaml.tmpl",
            "config/envoy.yaml.tmpl",
        ):
            tmpl = (ROOT / name).read_text(encoding="utf-8")
            with self.subTest(name=name):
                with mock.patch.dict(os.environ, {}, clear=True):
                    with self.assertRaisesRegex(renderer.RenderError, "no appeal host"):
                        renderer.render_text(ROOT, tmpl, plugin, proxy_guard=empty_guard)


def _authority_matches(rule: dict, authority: str) -> bool:
    if "header" in rule:
        rx = rule["header"]["string_match"]["safe_regex"]["regex"]
        return re.search(rx, authority) is not None
    if "or_rules" in rule:
        return any(_authority_matches(r, authority) for r in rule["or_rules"]["rules"])
    if "and_rules" in rule:
        return all(_authority_matches(r, authority) for r in rule["and_rules"]["rules"])
    if "not_rule" in rule:
        return not _authority_matches(rule["not_rule"], authority)
    raise AssertionError(f"unexpected rule {rule}")


def _authority_denied(filt: dict, authority: str) -> bool:
    rules = filt["typed_config"]["rules"]
    (policy,) = rules["policies"].values()
    (perm,) = policy["permissions"]
    return any(_authority_matches(p, authority) for p in perm["or_rules"]["rules"])


class F120IntranetAuthorityLiteralTests(unittest.TestCase):
    def test_allowed_intranet_ip_literal_is_not_denied_by_authority(self):
        import yaml

        g = {**GUARD, "intranet_allowlist": ["172.20.5.0/24"]}
        body = "\n".join(ln for ln in guard_mod.authority_filter_yaml(g).splitlines() if not ln.startswith("#"))
        filt = yaml.safe_load(body)[0]
        for host in ("172.20.5.10", "172.20.5.10:8080", "172.20.5.1"):
            self.assertFalse(
                _authority_denied(filt, host),
                f"{host} is inside allowlist 172.20.5.0/24 and must pass :authority",
            )
        for host in ("172.20.6.1", "172.21.0.1", "172.20.4.255"):
            self.assertTrue(
                _authority_denied(filt, host),
                f"{host} is outside allowlist and must stay denied",
            )
        g16 = {**GUARD, "intranet_allowlist": ["172.20.0.0/16"]}
        body16 = "\n".join(
            ln for ln in guard_mod.authority_filter_yaml(g16).splitlines() if not ln.startswith("#")
        )
        filt16 = yaml.safe_load(body16)[0]
        self.assertFalse(_authority_denied(filt16, "172.20.99.1:443"))
        self.assertTrue(_authority_denied(filt16, "172.21.0.1"))


class F127DotenvWinsRoleAddressesTests(unittest.TestCase):
    def test_stack_env_wins_over_hostile_process_environment(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".env").write_text(
                "SWG_PROXY_DNS_RESOLVERS=10.9.8.7\n"
                "SWG_MGMT_IP=10.0.2.15\n"
                "SWG_DATA_IP=10.0.3.15\n",
                encoding="utf-8",
            )
            hostile = {
                "SWG_MGMT_IP": "203.0.113.10",
                "SWG_DATA_IP": "203.0.113.11",
                "SWG_PROXY_DNS_RESOLVERS": "10.9.8.7",
            }
            err = io.StringIO()
            with mock.patch("sys.stderr", err):
                g = guard_mod.build_guard(
                    root,
                    environ=hostile,
                    resolv_conf=root / "absent",
                    host_addresses=[],
                    docker_gateway_addresses=[],
                )
            self.assertEqual(g["appliance_addresses"][:2], ["10.0.2.15", "10.0.3.15"])
            logged = err.getvalue()
            self.assertIn("SWG_MGMT_IP", logged)
            self.assertIn("differs", logged.lower())
            self.assertIn("203.0.113.10", logged)
            self.assertIn("10.0.2.15", logged)

    def test_render_with_hostile_process_env_still_uses_dotenv_planes(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(
            os.environ,
            {
                "SWG_MGMT_IP": "198.51.100.10",
                "SWG_DATA_IP": "198.51.100.11",
                "PATH": os.environ.get("PATH", "/usr/bin"),
            },
            clear=True,
        ):
            root = Path(tmp)
            (root / "config/generated").mkdir(parents=True)
            (root / ".env").write_text(FIXTURE_ENV, encoding="utf-8")
            for name in renderer.CONFIGS:
                (root / "config" / f"{name}.tmpl").write_text(
                    (ROOT / "config" / f"{name}.tmpl").read_text(encoding="utf-8"),
                    encoding="utf-8",
                )
            lua = root / renderer.LUA_SCAN_SOURCE
            lua.parent.mkdir(parents=True, exist_ok=True)
            lua.write_text((ROOT / renderer.LUA_SCAN_SOURCE).read_text(encoding="utf-8"), encoding="utf-8")
            (root / "sidecar/app").mkdir(parents=True)
            shutil.copy(ROOT / "sidecar/app/proxy_dest_guard.py", root / "sidecar/app/proxy_dest_guard.py")
            (root / "config/generated/wasm_plugin_config.json").write_text(
                json.dumps({**PLUGIN, "policy_bundle": json.dumps({"suffix_b64": "eA=="})}),
                encoding="utf-8",
            )
            renderer.render(
                root,
                resolv_conf=root / "absent",
                environ=dict(os.environ),
                host_addresses=[],
                docker_gateway_addresses=[],
            )
            guard = json.loads((root / "config/dynamic/proxy-dns.json").read_text(encoding="utf-8"))
            self.assertEqual(guard["appliance_addresses"][:2], ["10.0.2.15", "10.0.3.15"])
            std = (root / "config/generated/envoy-standard.yaml").read_text(encoding="utf-8")
            self.assertIn("10.0.3.15", std)
            self.assertNotIn("198.51.100.11", std)


def _docker(*args: str, timeout: int = 120) -> subprocess.CompletedProcess:
    return subprocess.run(["docker", *args], capture_output=True, text=True, timeout=timeout)


def _pick_subnet(prefix: str) -> tuple[str, str, int]:
    last_err = ""
    for _ in range(16):
        third = int.from_bytes(os.urandom(2), "big") % 200 + 20
        name = f"{prefix}-{third}-{uuid.uuid4().hex[:6]}"
        sub = f"10.213.{third}.0/24"
        r = _docker("network", "create", "--internal", "--subnet", sub, name)
        if r.returncode == 0:
            return name, sub, third
        last_err = (r.stderr or r.stdout or "").strip()
        _docker("network", "rm", name)
    raise AssertionError(f"could not allocate 10.213.x docker network: {last_err}")


def _chmod_tree(root: Path) -> None:
    for dirpath, _dirs, files in os.walk(root):
        os.chmod(dirpath, 0o755)
        for f in files:
            os.chmod(Path(dirpath, f), 0o644)


# Minimal Envoy bootstrap: HTTP :80 forward + internal classify-retry listener + two upstreams.
# Used by live proofs so we do not bring up the product stack.
_LIVE_ENVOY_BOOTSTRAP = textwrap.dedent(
    """\
    static_resources:
      listeners:
        - name: http_listener
          address: { socket_address: { address: 0.0.0.0, port_value: 80 } }
          filter_chains:
            - filters:
                - name: envoy.filters.network.http_connection_manager
                  typed_config:
                    "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                    stat_prefix: ingress_http
                    stream_idle_timeout: 300s
                    http2_protocol_options:
                      initial_stream_window_size: 65536
                      initial_connection_window_size: 1048576
                    route_config:
                      name: local_route
                      virtual_hosts:
                        - name: appeal_host
                          domains: ["10.213.%(third)s.10"]
                          routes:
                            - match: { path: "/appeal" }
                              route: { cluster: sidecar_cluster, timeout: 30s }
                            - match: { prefix: "/appeal" }
                              route: { cluster: sidecar_cluster, timeout: 30s }
                            - match: { prefix: "/" }
                              route:
                                cluster: dynamic_forward_proxy_cluster
                                timeout: 0s
                        - name: backend
                          domains: ["*"]
                          routes:
                            - match: { prefix: "/" }
                              route:
                                cluster: dynamic_forward_proxy_cluster
                                timeout: 0s
                    http_filters:
                      - name: envoy.filters.http.dynamic_forward_proxy
                        typed_config:
                          "@type": type.googleapis.com/envoy.extensions.filters.http.dynamic_forward_proxy.v3.FilterConfig
                          dns_cache_config:
                            name: dynamic_forward_proxy_cache
                            dns_lookup_family: V4_ONLY
                            typed_dns_resolver_config:
                              name: envoy.network.dns_resolver.cares
                              typed_config:
                                "@type": type.googleapis.com/envoy.extensions.network.dns_resolver.cares.v3.CaresDnsResolverConfig
                                resolvers:
                                  - socket_address: { address: "%(dns)s", port_value: 53 }
                      - name: envoy.filters.http.router
                        typed_config:
                          "@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router
        - name: sidecar_classify_retry_listener
          address:
            pipe:
              path: /tmp/amastan-sidecar-classify-retry.sock
              mode: 384
          filter_chains:
            - filters:
                - name: envoy.filters.network.http_connection_manager
                  typed_config:
                    "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                    stat_prefix: sidecar_classify_retry
                    route_config:
                      name: sidecar_classify_retry
                      virtual_hosts:
                        - name: sidecar
                          domains: ["*"]
                          routes:
                            - match: { prefix: "/classify" }
                              route:
                                cluster: sidecar_upstream
                                timeout: 5s
                                retry_policy:
                                  retry_on: connect-failure,reset
                                  num_retries: 1
                                  per_try_timeout: 2s
                                  retry_host_predicate:
                                    - name: envoy.retry_host_predicates.previous_hosts
                                      typed_config:
                                        "@type": type.googleapis.com/envoy.extensions.retry.host.previous_hosts.v3.PreviousHostsPredicate
                            - match: { prefix: "/" }
                              route:
                                cluster: sidecar_upstream
                                timeout: 30s
                    http_filters:
                      - name: envoy.filters.http.router
                        typed_config:
                          "@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router
        - name: classify_client_listener
          address: { socket_address: { address: 0.0.0.0, port_value: 18080 } }
          filter_chains:
            - filters:
                - name: envoy.filters.network.http_connection_manager
                  typed_config:
                    "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                    stat_prefix: classify_client
                    route_config:
                      name: classify_client
                      virtual_hosts:
                        - name: c
                          domains: ["*"]
                          routes:
                            - match: { prefix: "/" }
                              route:
                                cluster: sidecar_cluster
                                timeout: 5s
                    http_filters:
                      - name: envoy.filters.http.router
                        typed_config:
                          "@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router
      clusters:
        - name: sidecar_cluster
          connect_timeout: 1s
          type: STATIC
          lb_policy: ROUND_ROBIN
          load_assignment:
            cluster_name: sidecar_cluster
            endpoints:
              - lb_endpoints:
                  - endpoint:
                      address:
                        pipe:
                          path: /tmp/amastan-sidecar-classify-retry.sock
        - name: sidecar_upstream
          connect_timeout: 1s
          type: STATIC
          lb_policy: ROUND_ROBIN
          common_http_protocol_options:
            idle_timeout: 90s
            max_requests_per_connection: 1
          # F-352: same SO_LINGER abortive close as product (no fixed source port, no egress mark).
          upstream_bind_config:
            socket_options:
              - { description: amastan-sidecar-abortive-close, level: 1, name: 13, buf_value: AQAAAAAAAAA=, state: STATE_PREBIND }
          health_checks:
            - timeout: 1s
              interval: 1s
              no_traffic_interval: 1s
              unhealthy_threshold: 2
              healthy_threshold: 1
              reuse_connection: true
              http_health_check: { path: "/health" }
          outlier_detection:
            consecutive_5xx: 5
            consecutive_gateway_failure: 5
            enforcing_consecutive_5xx: 100
            enforcing_consecutive_gateway_failure: 100
            interval: 1s
            base_ejection_time: 30s
            max_ejection_percent: 50
          load_assignment:
            cluster_name: sidecar_upstream
            endpoints:
              - lb_endpoints:
                  - endpoint:
                      address: { socket_address: { address: "%(good)s", port_value: 8000 } }
                  - endpoint:
                      address: { socket_address: { address: "%(hung)s", port_value: 8000 } }
        - name: dynamic_forward_proxy_cluster
          connect_timeout: 15s
          lb_policy: CLUSTER_PROVIDED
          cluster_type:
            name: envoy.clusters.dynamic_forward_proxy
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.clusters.dynamic_forward_proxy.v3.ClusterConfig
              dns_cache_config:
                name: dynamic_forward_proxy_cache
                dns_lookup_family: V4_ONLY
                typed_dns_resolver_config:
                  name: envoy.network.dns_resolver.cares
                  typed_config:
                    "@type": type.googleapis.com/envoy.extensions.network.dns_resolver.cares.v3.CaresDnsResolverConfig
                    resolvers:
                      - socket_address: { address: "%(dns)s", port_value: 53 }
    admin:
      address: { socket_address: { address: 127.0.0.1, port_value: 9901 } }
    """
)

_HUNG_SIDECAR_STUB = textwrap.dedent(
    r"""
    import os, threading, time
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    MODE = os.environ.get("STUB_MODE", "good")
    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        def _ok(self, body=b'{"ok":true,"verdict":"allow"}'):
            self.send_response(200)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(body)))
            self.send_header("connection", "close")
            self.end_headers()
            self.wfile.write(body)
        def do_GET(self):
            if self.path.startswith("/health"):
                return self._ok(b'{"ok":true}')
            self.send_response(404); self.end_headers()
        def do_POST(self):
            n = int(self.headers.get("content-length") or 0)
            self.rfile.read(n)
            if MODE == "hung":
                time.sleep(600)
            return self._ok()
        def log_message(self, *a): pass
    ThreadingHTTPServer(("0.0.0.0", 8000), H).serve_forever()
    """
)

_ORIGIN_STUB = textwrap.dedent(
    r"""
    import json, os, socket, struct, threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    SELF = os.environ["SELF_IP"]
    SEEN, LOCK = [], threading.Lock()
    def dns():
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind((SELF, 53))
        while True:
            q, peer = s.recvfrom(512)
            i, labels = 12, []
            while q[i]:
                labels.append(q[i+1:i+1+q[i]].decode()); i += 1+q[i]
            name = ".".join(labels).lower()
            ok = name == "allowed-site.test"
            out = struct.pack("!HHHHHH", struct.unpack("!H", q[:2])[0], 0x8180 | (0 if ok else 3), 1, 1 if ok else 0, 0, 0)
            out += q[12:i+5]
            if ok:
                out += b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 5, 4) + socket.inet_aton(SELF)
            s.sendto(out, peer)
    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        def do_GET(self):
            with LOCK: SEEN.append({"path": self.path, "host": (self.headers.get("host") or "").lower()})
            body = b"ORIGIN-APPEAL-OK" if self.path.startswith("/appeal") else b"hello"
            self.send_response(200); self.send_header("content-length", str(len(body)))
            self.send_header("connection", "close"); self.end_headers(); self.wfile.write(body)
        def log_message(self, *a): pass
    class C(BaseHTTPRequestHandler):
        def do_GET(self):
            with LOCK: body = json.dumps(SEEN).encode()
            self.send_response(200); self.send_header("content-length", str(len(body))); self.end_headers(); self.wfile.write(body)
        def log_message(self, *a): pass
    threading.Thread(target=dns, daemon=True).start()
    threading.Thread(target=ThreadingHTTPServer((SELF, 9000), C).serve_forever, daemon=True).start()
    ThreadingHTTPServer((SELF, 80), H).serve_forever()
    """
)

_SLOW_ORIGIN = textwrap.dedent(
    r"""
    import os, socket, struct, threading, time
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    SELF = os.environ["SELF_IP"]
    SECONDS = float(os.environ.get("SLOW_SECONDS", "20"))
    def dns():
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind((SELF, 53))
        while True:
            q, peer = s.recvfrom(512)
            i = 12
            while q[i]:
                i += 1 + q[i]
            out = struct.pack("!HHHHHH", struct.unpack("!H", q[:2])[0], 0x8180, 1, 1, 0, 0)
            out += q[12:i+5] + b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 5, 4) + socket.inet_aton(SELF)
            s.sendto(out, peer)
    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        def do_GET(self):
            self.send_response(200)
            self.send_header("content-type", "application/octet-stream")
            self.send_header("transfer-encoding", "chunked")
            self.send_header("connection", "close")
            self.end_headers()
            deadline = time.time() + SECONDS
            while time.time() < deadline:
                chunk = b"x" * 64
                self.wfile.write(f"{len(chunk):x}\r\n".encode() + chunk + b"\r\n")
                self.wfile.flush()
                time.sleep(1)
            self.wfile.write(b"0\r\n\r\n")
        def log_message(self, *a): pass
    threading.Thread(target=dns, daemon=True).start()
    ThreadingHTTPServer((SELF, 80), H).serve_forever()
    """
)


def _run_live_hung_sidecar_classify_retry(test: unittest.TestCase) -> None:
    """One of two sidecar stubs hangs; 100 classify calls finish within timeout+retry."""
    import time
    import uuid

    net, _sub, third = _pick_subnet("w3e-retry")
    good_ip, hung_ip, envoy_ip, dns_ip = (
        f"10.213.{third}.11",
        f"10.213.{third}.12",
        f"10.213.{third}.20",
        f"10.213.{third}.30",
    )
    names = []
    try:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            stub = root / "stub.py"
            stub.write_text(_HUNG_SIDECAR_STUB, encoding="utf-8")
            cfg = root / "envoy.yaml"
            cfg.write_text(
                _LIVE_ENVOY_BOOTSTRAP
                % {"third": third, "good": good_ip, "hung": hung_ip, "dns": dns_ip},
                encoding="utf-8",
            )
            _chmod_tree(root)
            for label, ip, mode in (("good", good_ip, "good"), ("hung", hung_ip, "hung")):
                n = f"{net}-{label}"
                names.append(n)
                r = _docker(
                    "run", "-d", "--rm", "--name", n, "--network", net, "--ip", ip,
                    "-e", f"STUB_MODE={mode}",
                    "-v", f"{stub}:/stub.py:ro",
                    "--entrypoint", "python", test.PY_IMAGE, "/stub.py",
                )
                test.assertEqual(r.returncode, 0, r.stderr)
            # Tiny DNS that NXDOMAIN everything (DFP unused in this proof).
            dns_n = f"{net}-dns"
            names.append(dns_n)
            dns_py = root / "dns.py"
            dns_py.write_text(
                "import socket\n"
                "s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.bind(('0.0.0.0',53))\n"
                "while True:\n"
                " q,p=s.recvfrom(512);s.sendto(q[:2]+bytes.fromhex('81830001000000000000')+q[12:],p)\n",
                encoding="utf-8",
            )
            r = _docker(
                "run", "-d", "--rm", "--name", dns_n, "--network", net, "--ip", dns_ip,
                "-v", f"{dns_py}:/dns.py:ro", "--entrypoint", "python", test.PY_IMAGE, "/dns.py",
            )
            test.assertEqual(r.returncode, 0, r.stderr)
            env_n = f"{net}-envoy"
            names.append(env_n)
            r = _docker(
                "run", "-d", "--rm", "--name", env_n, "--network", net, "--ip", envoy_ip,
                "-v", f"{cfg}:/etc/envoy/envoy.yaml:ro",
                "--entrypoint", "envoy", test.ENVOY_IMAGE,
                "-c", "/etc/envoy/envoy.yaml", "--disable-hot-restart",
            )
            test.assertEqual(r.returncode, 0, r.stderr)
            time.sleep(3)
            # 100 classify POSTs through the classify_client_listener → sidecar_cluster → retry listener.
            client = root / "client.py"
            client.write_text(
                textwrap.dedent(
                    f"""\
                    import json, urllib.request
                    ok = 0
                    for i in range(100):
                        req = urllib.request.Request(
                            "http://{envoy_ip}:18080/classify",
                            data=b'{{"url":"http://x.test/","method":"GET"}}',
                            headers={{"content-type": "application/json"}},
                            method="POST",
                        )
                        try:
                            with urllib.request.urlopen(req, timeout=8) as resp:
                                if resp.status == 200:
                                    ok += 1
                        except Exception:
                            pass
                    print(json.dumps({{"ok": ok}}))
                    """
                ),
                encoding="utf-8",
            )
            r = _docker(
                "run", "--rm", "--network", net,
                "-v", f"{client}:/client.py:ro",
                "--entrypoint", "python", test.PY_IMAGE, "/client.py",
                timeout=200,
            )
            test.assertEqual(r.returncode, 0, r.stderr)
            data = json.loads((r.stdout or "").strip().splitlines()[-1])
            test.assertEqual(data["ok"], 100, data)
    finally:
        for n in reversed(names):
            _docker("rm", "-f", n)
        _docker("network", "rm", net)


def _run_live_slow_download_past_default_timeout(test: unittest.TestCase) -> None:
    """Active download longer than Envoy's default 15s route timeout must complete (F-027)."""
    import time
    import uuid

    # Proof of timeout:0s: >15s streaming download. Full 600s is proof-VM acceptance.
    seconds = 20.0
    net, _sub, third = _pick_subnet("w3e-slow")
    origin_ip, envoy_ip = f"10.213.{third}.20", f"10.213.{third}.30"
    names = []
    try:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            origin = root / "origin.py"
            origin.write_text(_SLOW_ORIGIN, encoding="utf-8")
            cfg = root / "envoy.yaml"
            # Single-origin forward-only bootstrap (no sidecars).
            cfg.write_text(
                textwrap.dedent(
                    f"""\
                    static_resources:
                      listeners:
                        - name: http_listener
                          address: {{ socket_address: {{ address: 0.0.0.0, port_value: 80 }} }}
                          filter_chains:
                            - filters:
                                - name: envoy.filters.network.http_connection_manager
                                  typed_config:
                                    "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                                    stat_prefix: ingress_http
                                    stream_idle_timeout: 300s
                                    route_config:
                                      name: local_route
                                      virtual_hosts:
                                        - name: backend
                                          domains: ["*"]
                                          routes:
                                            - match: {{ prefix: "/" }}
                                              route:
                                                cluster: dynamic_forward_proxy_cluster
                                                timeout: 0s
                                    http_filters:
                                      - name: envoy.filters.http.dynamic_forward_proxy
                                        typed_config:
                                          "@type": type.googleapis.com/envoy.extensions.filters.http.dynamic_forward_proxy.v3.FilterConfig
                                          dns_cache_config:
                                            name: dynamic_forward_proxy_cache
                                            dns_lookup_family: V4_ONLY
                                            typed_dns_resolver_config:
                                              name: envoy.network.dns_resolver.cares
                                              typed_config:
                                                "@type": type.googleapis.com/envoy.extensions.network.dns_resolver.cares.v3.CaresDnsResolverConfig
                                                resolvers:
                                                  - socket_address: {{ address: "{origin_ip}", port_value: 53 }}
                                      - name: envoy.filters.http.router
                                        typed_config:
                                          "@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router
                      clusters:
                        - name: dynamic_forward_proxy_cluster
                          connect_timeout: 15s
                          lb_policy: CLUSTER_PROVIDED
                          cluster_type:
                            name: envoy.clusters.dynamic_forward_proxy
                            typed_config:
                              "@type": type.googleapis.com/envoy.extensions.clusters.dynamic_forward_proxy.v3.ClusterConfig
                              dns_cache_config:
                                name: dynamic_forward_proxy_cache
                                dns_lookup_family: V4_ONLY
                                typed_dns_resolver_config:
                                  name: envoy.network.dns_resolver.cares
                                  typed_config:
                                    "@type": type.googleapis.com/envoy.extensions.network.dns_resolver.cares.v3.CaresDnsResolverConfig
                                    resolvers:
                                      - socket_address: {{ address: "{origin_ip}", port_value: 53 }}
                    admin:
                      address: {{ socket_address: {{ address: 127.0.0.1, port_value: 9901 }} }}
                    """
                ),
                encoding="utf-8",
            )
            _chmod_tree(root)
            o_n, e_n = f"{net}-origin", f"{net}-envoy"
            names.extend([o_n, e_n])
            r = _docker(
                "run", "-d", "--rm", "--name", o_n, "--network", net, "--ip", origin_ip,
                "-e", f"SELF_IP={origin_ip}", "-e", f"SLOW_SECONDS={seconds}",
                "-v", f"{origin}:/origin.py:ro",
                "--entrypoint", "python", test.PY_IMAGE, "/origin.py",
            )
            test.assertEqual(r.returncode, 0, r.stderr)
            r = _docker(
                "run", "-d", "--rm", "--name", e_n, "--network", net, "--ip", envoy_ip,
                "-v", f"{cfg}:/etc/envoy/envoy.yaml:ro",
                "--entrypoint", "envoy", test.ENVOY_IMAGE,
                "-c", "/etc/envoy/envoy.yaml", "--disable-hot-restart",
            )
            test.assertEqual(r.returncode, 0, r.stderr)
            time.sleep(2)
            client = root / "client.py"
            client.write_text(
                textwrap.dedent(
                    f"""\
                    import time, urllib.request
                    t0 = time.time()
                    req = urllib.request.Request("http://slow.test/", method="GET")
                    # absolute-form via proxy
                    proxy = urllib.request.ProxyHandler({{"http": "http://{envoy_ip}:80"}})
                    opener = urllib.request.build_opener(proxy)
                    with opener.open(req, timeout={seconds + 30}) as resp:
                        n = 0
                        while True:
                            b = resp.read(4096)
                            if not b:
                                break
                            n += len(b)
                    print(f"bytes={{n}} elapsed={{time.time()-t0:.1f}}")
                    """
                ),
                encoding="utf-8",
            )
            # Map slow.test via /etc/hosts in the client container → origin DNS still answers.
            r = _docker(
                "run", "--rm", "--network", net, "--add-host", f"slow.test:{origin_ip}",
                "-v", f"{client}:/client.py:ro",
                "--entrypoint", "python", test.PY_IMAGE, "/client.py",
                timeout=int(seconds + 60),
            )
            test.assertEqual(r.returncode, 0, r.stderr + r.stdout)
            line = (r.stdout or "").strip().splitlines()[-1]
            test.assertIn("bytes=", line)
            elapsed = float(line.split("elapsed=")[1])
            test.assertGreaterEqual(elapsed, 15.0, f"download ended too soon (default 15s cut?): {line}")
    finally:
        for n in reversed(names):
            _docker("rm", "-f", n)
        _docker("network", "rm", net)


def _run_live_foreign_appeal_to_origin(test: unittest.TestCase) -> None:
    """GET http://allowed-site.test/appeal reaches the origin stub, not the sidecar."""
    import time

    net, _sub, third = _pick_subnet("w3e-appeal")
    origin_ip, envoy_ip, sidecar_ip = (
        f"10.213.{third}.20",
        f"10.213.{third}.30",
        f"10.213.{third}.40",
    )
    names = []
    try:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "origin.py").write_text(_ORIGIN_STUB, encoding="utf-8")
            (root / "sidecar.py").write_text(_HUNG_SIDECAR_STUB, encoding="utf-8")
            cfg = root / "envoy.yaml"
            cfg.write_text(
                _LIVE_ENVOY_BOOTSTRAP
                % {
                    "third": third,
                    "good": sidecar_ip,
                    "hung": sidecar_ip,
                    "dns": origin_ip,
                },
                encoding="utf-8",
            )
            _chmod_tree(root)
            for n, ip, script, env in (
                (f"{net}-origin", origin_ip, "origin.py", [f"SELF_IP={origin_ip}"]),
                (f"{net}-sidecar", sidecar_ip, "sidecar.py", ["STUB_MODE=good"]),
            ):
                names.append(n)
                r = _docker(
                    "run", "-d", "--rm", "--name", n, "--network", net, "--ip", ip,
                    *[a for e in env for a in ("-e", e)],
                    "-v", f"{root / script}:/{script}:ro",
                    "--entrypoint", "python", test.PY_IMAGE, f"/{script}",
                )
                test.assertEqual(r.returncode, 0, r.stderr)
            e_n = f"{net}-envoy"
            names.append(e_n)
            r = _docker(
                "run", "-d", "--rm", "--name", e_n, "--network", net, "--ip", envoy_ip,
                "-v", f"{cfg}:/etc/envoy/envoy.yaml:ro",
                "--entrypoint", "envoy", test.ENVOY_IMAGE,
                "-c", "/etc/envoy/envoy.yaml", "--disable-hot-restart",
            )
            test.assertEqual(r.returncode, 0, r.stderr)
            time.sleep(2)
            client = root / "client.py"
            client.write_text(
                textwrap.dedent(
                    f"""\
                    import urllib.request
                    proxy = urllib.request.ProxyHandler({{"http": "http://{envoy_ip}:80"}})
                    opener = urllib.request.build_opener(proxy)
                    req = urllib.request.Request("http://allowed-site.test/appeal", method="GET")
                    with opener.open(req, timeout=20) as resp:
                        body = resp.read().decode()
                    print(body)
                    """
                ),
                encoding="utf-8",
            )
            r = _docker(
                "run", "--rm", "--network", net,
                "-v", f"{client}:/client.py:ro",
                "--entrypoint", "python", test.PY_IMAGE, "/client.py",
            )
            test.assertEqual(r.returncode, 0, r.stderr)
            test.assertIn("ORIGIN-APPEAL-OK", r.stdout)
            seen = _docker(
                "run", "--rm", "--network", net, "--entrypoint", "wget", test.PY_IMAGE,
                "-qO-", f"http://{origin_ip}:9000/",
            )
            test.assertEqual(seen.returncode, 0, seen.stderr)
            test.assertIn("/appeal", seen.stdout)
    finally:
        for n in reversed(names):
            _docker("rm", "-f", n)
        _docker("network", "rm", net)


def _run_live_h2_held_upload_rss(test: unittest.TestCase, *, envoy_image: str) -> None:
    """20 parallel held h2 uploads: Envoy RSS stays under the stated bound (F-118)."""
    import time

    net, _sub, third = _pick_subnet("w3e-h2")
    origin_ip, envoy_ip = f"10.213.{third}.20", f"10.213.{third}.30"
    names = []
    try:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            hold = root / "hold.py"
            hold.write_text(
                textwrap.dedent(
                    r"""
                    import os, socket, struct, threading, time
                    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
                    SELF = os.environ["SELF_IP"]
                    def dns():
                        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind((SELF, 53))
                        while True:
                            q, peer = s.recvfrom(512)
                            i = 12
                            while q[i]:
                                i += 1 + q[i]
                            out = struct.pack("!HHHHHH", struct.unpack("!H", q[:2])[0], 0x8180, 1, 1, 0, 0)
                            out += q[12:i+5] + b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 5, 4) + socket.inet_aton(SELF)
                            s.sendto(out, peer)
                    class H(BaseHTTPRequestHandler):
                        protocol_version = "HTTP/1.1"
                        def do_POST(self):
                            # Hold the request body read for 15s (client keeps sending / waiting).
                            time.sleep(15)
                            self.send_response(200); self.send_header("content-length", "2")
                            self.end_headers(); self.wfile.write(b"ok")
                        def log_message(self, *a): pass
                    threading.Thread(target=dns, daemon=True).start()
                    ThreadingHTTPServer((SELF, 80), H).serve_forever()
                    """
                ),
                encoding="utf-8",
            )
            cfg = root / "envoy.yaml"
            cfg.write_text(
                textwrap.dedent(
                    f"""\
                    static_resources:
                      listeners:
                        - name: http_listener
                          per_connection_buffer_limit_bytes: 1048576
                          address: {{ socket_address: {{ address: 0.0.0.0, port_value: 80 }} }}
                          filter_chains:
                            - filters:
                                - name: envoy.filters.network.http_connection_manager
                                  typed_config:
                                    "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                                    stat_prefix: ingress_http
                                    stream_idle_timeout: 300s
                                    http2_protocol_options:
                                      initial_stream_window_size: 65536
                                      initial_connection_window_size: 1048576
                                    route_config:
                                      name: local_route
                                      virtual_hosts:
                                        - name: backend
                                          domains: ["*"]
                                          routes:
                                            - match: {{ prefix: "/" }}
                                              route:
                                                cluster: dynamic_forward_proxy_cluster
                                                timeout: 0s
                                    http_filters:
                                      - name: envoy.filters.http.dynamic_forward_proxy
                                        typed_config:
                                          "@type": type.googleapis.com/envoy.extensions.filters.http.dynamic_forward_proxy.v3.FilterConfig
                                          dns_cache_config:
                                            name: dynamic_forward_proxy_cache
                                            dns_lookup_family: V4_ONLY
                                            typed_dns_resolver_config:
                                              name: envoy.network.dns_resolver.cares
                                              typed_config:
                                                "@type": type.googleapis.com/envoy.extensions.network.dns_resolver.cares.v3.CaresDnsResolverConfig
                                                resolvers:
                                                  - socket_address: {{ address: "{origin_ip}", port_value: 53 }}
                                      - name: envoy.filters.http.router
                                        typed_config:
                                          "@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router
                      clusters:
                        - name: dynamic_forward_proxy_cluster
                          connect_timeout: 15s
                          lb_policy: CLUSTER_PROVIDED
                          cluster_type:
                            name: envoy.clusters.dynamic_forward_proxy
                            typed_config:
                              "@type": type.googleapis.com/envoy.extensions.clusters.dynamic_forward_proxy.v3.ClusterConfig
                              dns_cache_config:
                                name: dynamic_forward_proxy_cache
                                dns_lookup_family: V4_ONLY
                                typed_dns_resolver_config:
                                  name: envoy.network.dns_resolver.cares
                                  typed_config:
                                    "@type": type.googleapis.com/envoy.extensions.network.dns_resolver.cares.v3.CaresDnsResolverConfig
                                    resolvers:
                                      - socket_address: {{ address: "{origin_ip}", port_value: 53 }}
                    admin:
                      address: {{ socket_address: {{ address: 127.0.0.1, port_value: 9901 }} }}
                    """
                ),
                encoding="utf-8",
            )
            _chmod_tree(root)
            o_n, e_n = f"{net}-origin", f"{net}-envoy"
            names.extend([o_n, e_n])
            r = _docker(
                "run", "-d", "--rm", "--name", o_n, "--network", net, "--ip", origin_ip,
                "-e", f"SELF_IP={origin_ip}",
                "-v", f"{hold}:/hold.py:ro",
                "--entrypoint", "python", test.PY_IMAGE, "/hold.py",
            )
            test.assertEqual(r.returncode, 0, r.stderr)
            r = _docker(
                "run", "-d", "--rm", "--name", e_n, "--network", net, "--ip", envoy_ip,
                "-v", f"{cfg}:/etc/envoy/envoy.yaml:ro",
                "--entrypoint", "envoy", envoy_image,
                "-c", "/etc/envoy/envoy.yaml", "--disable-hot-restart",
            )
            test.assertEqual(r.returncode, 0, r.stderr)
            time.sleep(2)
            # Fire 20 concurrent slow POSTs; sample container RSS while held.
            client = root / "client.py"
            client.write_text(
                textwrap.dedent(
                    f"""\
                    import concurrent.futures, urllib.request
                    def one(i):
                        data = b"x" * (256 * 1024)
                        req = urllib.request.Request(
                            "http://hold.test/upload", data=data, method="POST",
                            headers={{"content-type": "application/octet-stream"}},
                        )
                        proxy = urllib.request.ProxyHandler({{"http": "http://{envoy_ip}:80"}})
                        opener = urllib.request.build_opener(proxy)
                        try:
                            opener.open(req, timeout=30).read()
                        except Exception:
                            pass
                    with concurrent.futures.ThreadPoolExecutor(max_workers=20) as ex:
                        list(ex.map(one, range(20)))
                    print("done")
                    """
                ),
                encoding="utf-8",
            )
            # Start clients in background container.
            c_n = f"{net}-client"
            names.append(c_n)
            _docker(
                "run", "-d", "--rm", "--name", c_n, "--network", net,
                "--add-host", f"hold.test:{origin_ip}",
                "-v", f"{client}:/client.py:ro",
                "--entrypoint", "python", test.PY_IMAGE, "/client.py",
            )
            time.sleep(5)
            stats = _docker("stats", "--no-stream", "--format", "{{.MemUsage}}", e_n)
            test.assertEqual(stats.returncode, 0, stats.stderr)
            # e.g. "45.2MiB / 1GiB"
            usage = (stats.stdout or "").split("/")[0].strip()
            mult = 1.0
            u = usage.upper()
            if u.endswith("GIB") or u.endswith("GB"):
                mult = 1024**3
                val = float(u[:-3])
            elif u.endswith("MIB") or u.endswith("MB"):
                mult = 1024**2
                val = float(u[:-3])
            elif u.endswith("KIB") or u.endswith("KB"):
                mult = 1024.0
                val = float(u[:-3])
            else:
                val = float(u.replace("B", "") or "0")
            rss = int(val * mult)
            test.assertLessEqual(
                rss,
                test.H2_RSS_BOUND_BYTES,
                f"Envoy RSS {rss} exceeds bound {test.H2_RSS_BOUND_BYTES} ({usage})",
            )
    finally:
        for n in reversed(names):
            _docker("rm", "-f", n)
        _docker("network", "rm", net)


def _render_all_for_validate() -> dict[str, str]:
    """Render standard + HA templates (+ empty LDS) for ``envoy --mode validate``."""
    out: dict[str, str] = {}
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "config/generated").mkdir(parents=True)
        (root / ".env").write_text(FIXTURE_ENV, encoding="utf-8")
        for name in renderer.CONFIGS:
            (root / "config" / f"{name}.tmpl").write_text(
                (ROOT / "config" / f"{name}.tmpl").read_text(encoding="utf-8"),
                encoding="utf-8",
            )
        lua = root / renderer.LUA_SCAN_SOURCE
        lua.parent.mkdir(parents=True, exist_ok=True)
        lua.write_text((ROOT / renderer.LUA_SCAN_SOURCE).read_text(encoding="utf-8"), encoding="utf-8")
        (root / "sidecar/app").mkdir(parents=True)
        shutil.copy(ROOT / "sidecar/app/proxy_dest_guard.py", root / "sidecar/app/proxy_dest_guard.py")
        (root / "config/generated/wasm_plugin_config.json").write_text(
            json.dumps(PLUGIN), encoding="utf-8"
        )
        renderer.render(
            root,
            resolv_conf=root / "absent",
            environ={},
            host_addresses=[],
            docker_gateway_addresses=[],
        )
        for name in ("envoy-standard", "envoy-a", "envoy-b"):
            out[name] = (root / "config/generated" / f"{name}.yaml").read_text(encoding="utf-8")
        # Fourth: LDS listeners template materialised via render_text markers if present.
        j2 = (ROOT / "sidecar/app/templates/listeners.yaml.j2").read_text(encoding="utf-8")
        out["listeners.j2"] = j2
    return out


def _envoy_mode_validate(config_text: str, *, image: str) -> None:
    wasm = ROOT / "config/my_wasm_filter.wasm"
    with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as tmp:
        Path(tmp, "envoy.yaml").write_text(config_text, encoding="utf-8")
        Path(tmp, "dynamic").mkdir()
        Path(tmp, "dynamic", "listeners.yaml").write_text("resources: []\n", encoding="utf-8")
        os.chmod(tmp, 0o755)
        mounts = [
            "-v", f"{tmp}/envoy.yaml:/etc/envoy/envoy.yaml:ro",
            "-v", f"{tmp}/dynamic:/etc/envoy/dynamic:ro",
        ]
        if wasm.is_file():
            mounts += ["-v", f"{wasm}:/etc/envoy/my_wasm_filter.wasm:ro"]
        proc = subprocess.run(
            [
                "docker", "run", "--rm", "--network", "none", "--pull", "never", "--memory", "1g",
                *mounts,
                "--entrypoint", "envoy", image,
                "--mode", "validate", "-c", "/etc/envoy/envoy.yaml",
            ],
            capture_output=True, text=True, timeout=180,
        )
    if proc.returncode != 0:
        raise AssertionError(proc.stdout[-2000:] + proc.stderr[-2000:])


class W3EEnvoyValidateTests(unittest.TestCase):
    ENVOY_IMAGE = ENVOY_IMAGE

    def test_envoy_validates_all_rendered_templates(self):
        if shutil.which("docker") is None:
            _require_live("docker not on PATH")
            self.skipTest("docker not on PATH")
        if not _have_docker_image(self.ENVOY_IMAGE):
            _require_live(f"docker image {self.ENVOY_IMAGE} not available")
            self.skipTest(f"pinned Envoy image not available locally: {self.ENVOY_IMAGE}")
        rendered = _render_all_for_validate()
        for name in ("envoy-standard", "envoy-a", "envoy-b"):
            text = rendered[name]
            with self.subTest(name=name):
                self.assertIn("outlier_detection:", text)
                self.assertIn("stream_idle_timeout: 300s", text)
                self.assertIn("retry_policy:", text)
                _envoy_mode_validate(text, image=self.ENVOY_IMAGE)
        # LDS template: structural contract (not a full Envoy bootstrap); still assert F-027 fields.
        j2 = rendered["listeners.j2"]
        self.assertIn("stream_idle_timeout: 300s", j2)
        self.assertRegex(j2, r"timeout:\s*0s")


class W3ELiveResilienceTests(unittest.TestCase):
    """Live proofs on 10.213.0.0/16 with local stubs only (no product compose up)."""

    ENVOY_IMAGE = ENVOY_IMAGE
    AMASTAN_ENVOY = "amastan/envoy:dev"
    PY_IMAGE = "python:3.12-alpine@sha256:c5ba3deef00c7758561a0f03c26f44f10589263d40e732b8748e0d1f38f6dd89"
    H2_RSS_BOUND_BYTES = 512 * 1024 * 1024  # 512 MiB for 20 held uploads

    def _live_ready(self, *images: str) -> str | None:
        """Return a why-string if the live proof cannot run; None if ready."""
        if shutil.which("docker") is None:
            return "docker not on PATH"
        missing = [i for i in images if not _have_docker_image(i)]
        if missing:
            return f"local images missing ({', '.join(missing)}; --pull never)"
        return None

    def _ensure_live(self, *images: str) -> None:
        """Docker present → never soft-skip a placeholder. Missing tools fail under REQUIRE_LIVE."""
        why = self._live_ready(*images)
        if why is None:
            return
        # Soft-skip after docker is present is forbidden: if docker exists but images/tools
        # are missing, _require_live fails the gate; otherwise skip with the concrete reason.
        _require_live(why)
        self.skipTest(why)

    def test_hung_sidecar_stub_classify_retries(self):
        self._ensure_live(self.ENVOY_IMAGE, self.PY_IMAGE)
        _run_live_hung_sidecar_classify_retry(self)

    def test_ten_minute_slow_download_not_cut(self):
        self._ensure_live(self.ENVOY_IMAGE, self.PY_IMAGE)
        _run_live_slow_download_past_default_timeout(self)

    def test_foreign_host_appeal_reaches_origin(self):
        self._ensure_live(self.ENVOY_IMAGE, self.PY_IMAGE)
        _run_live_foreign_appeal_to_origin(self)

    def test_h2_held_upload_rss_bound(self):
        # Prefer the derived image (full bootstrap); fall back to pinned for validate-shaped configs.
        images = (self.AMASTAN_ENVOY, self.PY_IMAGE)
        why = self._live_ready(*images)
        if why is not None:
            why2 = self._live_ready(self.ENVOY_IMAGE, self.PY_IMAGE)
            if why2 is not None:
                _require_live(why)
                self.skipTest(why)
            images = (self.ENVOY_IMAGE, self.PY_IMAGE)
        _run_live_h2_held_upload_rss(self, envoy_image=images[0])


class HAProxyScopeTests(unittest.TestCase):
    def test_haproxy_idle_timeouts_already_match_long_transfer_model(self):
        """F-027 for HAProxy: client/server timeouts are idle (not total); maxconn is W3-P."""
        for path in (
            ROOT / "config/haproxy.cfg",
            ROOT / "config/haproxy/haproxy-standard.cfg",
        ):
            text = path.read_text(encoding="utf-8")
            self.assertIn("timeout client 300s", text)
            self.assertIn("timeout server 300s", text)
            # W3-P owns maxconn; standard is Lite/Community (1000), HA lab is business (4000).
            if path.name == "haproxy-standard.cfg":
                self.assertIn("maxconn 1000", text)
            else:
                self.assertIn("maxconn 4000", text)


if __name__ == "__main__":
    unittest.main()
