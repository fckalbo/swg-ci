import importlib.util
import json
import os
import re
import shutil
from pathlib import Path
import subprocess
import tempfile
import sys
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
RENDERER_PATH = ROOT / "scripts/runtime/render-envoy-configs.py"
SECRET_CHECK_PATH = ROOT / "scripts/security/check-tracked-config-secrets.py"


def load_module(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(module)
    return module


renderer = load_module(RENDERER_PATH, "render_envoy_configs")
secret_check = load_module(SECRET_CHECK_PATH, "check_tracked_config_secrets")
guard_mod = load_module(ROOT / "sidecar/app/proxy_dest_guard.py", "proxy_dest_guard_render")

# The stack .env every fixture root gets (F-001: resolvers and the plane addresses come from it).
FIXTURE_ENV = "SWG_PROXY_DNS_RESOLVERS=10.9.8.7\nSWG_MGMT_IP=10.0.2.15\nSWG_DATA_IP=10.0.3.15\n"
GUARD = {"version": 1, "resolvers": [{"address": "10.9.8.7", "port": 53}], "resolver_source": "test",
         "appliance_addresses": ["10.0.2.15", "10.0.3.15"]}
# A minimal template with every placeholder the renderer requires (Wasm config, proxy guard, admin,
# the egress mark of the dynamic forward proxy cluster).
FIXTURE_TEMPLATE = """static_resources:
  listeners:
    # __AMASTAN_ENVOY_ADMIN_READONLY__
    - name: l
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                http_filters:
                  # __AMASTAN_PROXY_DEST_GUARD__
                  - name: envoy.filters.http.wasm
                    configuration:
                      value: |
                        __AMASTAN_WASM_PLUGIN_CONFIG__
                  - name: envoy.filters.http.dynamic_forward_proxy
                    typed_config:
                      dns_cache_config:
                        resolvers: __AMASTAN_PROXY_DNS_RESOLVERS__
                  # __AMASTAN_PROXY_DEST_GUARD_RESOLVED__
  clusters:
    # __AMASTAN_ENVOY_ADMIN_READONLY_CLUSTER__
    - name: c
      # __AMASTAN_PROXY_EGRESS_MARK__
      cluster_type:
        name: envoy.clusters.dynamic_forward_proxy
"""


def make_fixture(root: Path) -> None:
    config = root / "config"
    generated = config / "generated"
    generated.mkdir(parents=True)
    (root / ".env").write_text(FIXTURE_ENV, encoding="utf-8")
    for name in renderer.CONFIGS:
        (config / f"{name}.tmpl").write_text(FIXTURE_TEMPLATE, encoding="utf-8")
    plugin_config = {
        "classify_jwt": "header.payload.signature",
        "policy_bundle": json.dumps({"suffix_b64": "cG9saWN5"}),
    }
    (generated / "wasm_plugin_config.json").write_text(
        json.dumps(plugin_config), encoding="utf-8"
    )


class RenderEnvoyConfigsTests(unittest.TestCase):
    def test_renders_all_templates_with_private_permissions(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            make_fixture(root)
            outputs = renderer.render(root, resolv_conf=root / "absent", host_addresses=[], docker_gateway_addresses=[])
            self.assertEqual(len(outputs), 4)
            for output in outputs:
                content = output.read_text(encoding="utf-8")
                self.assertIn('"classify_jwt":"header.payload.signature"', content)
                self.assertNotIn(renderer.PLACEHOLDER, content)
                self.assertEqual(output.stat().st_mode & 0o777, 0o600)
            self.assertEqual((root / "config/generated").stat().st_mode & 0o777, 0o700)

    def test_missing_generated_source_fails_clearly(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            for name in renderer.CONFIGS:
                template_dir = root / "config"
                template_dir.mkdir(exist_ok=True)
                (template_dir / f"{name}.tmpl").write_text(
                    "__AMASTAN_WASM_PLUGIN_CONFIG__", encoding="utf-8"
                )
            with self.assertRaisesRegex(renderer.RenderError, "generated Wasm config is missing"):
                renderer.render(root, resolv_conf=root / "absent", host_addresses=[], docker_gateway_addresses=[])

    def test_empty_policy_is_rejected(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            make_fixture(root)
            source = root / "config/generated/wasm_plugin_config.json"
            source.write_text(
                json.dumps(
                    {
                        "classify_jwt": "header.payload.signature",
                        "policy_bundle": "{}",
                    }
                ),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(renderer.RenderError, "policy_bundle is empty"):
                renderer.render(root, resolv_conf=root / "absent", host_addresses=[], docker_gateway_addresses=[])

    def test_template_placeholder_is_rejected(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            make_fixture(root)
            template = root / "config/envoy-b.yaml.tmpl"
            # A template without the Wasm config would start Envoy without policy.
            template.write_text(FIXTURE_TEMPLATE.replace("__AMASTAN_WASM_PLUGIN_CONFIG__", ""), encoding="utf-8")
            with self.assertRaisesRegex(renderer.RenderError, "must contain a Wasm config placeholder"):
                renderer.render(root, resolv_conf=root / "absent", host_addresses=[], docker_gateway_addresses=[])

    def test_rendered_sync_does_not_dirty_tracked_templates(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            (root / "config").mkdir()
            for name in renderer.CONFIGS:
                source = ROOT / "config" / f"{name}.tmpl"
                (root / "config" / f"{name}.tmpl").write_bytes(source.read_bytes())
            lua = root / renderer.LUA_SCAN_SOURCE
            lua.parent.mkdir(parents=True, exist_ok=True)
            lua.write_bytes((ROOT / renderer.LUA_SCAN_SOURCE).read_bytes())
            (root / ".gitignore").write_text("config/generated/\nconfig/dynamic/\n.env\n", encoding="utf-8")
            (root / ".env").write_text(FIXTURE_ENV, encoding="utf-8")
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            subprocess.run(
                ["git", "-C", str(root), "config", "user.email", "test@example.invalid"],
                check=True,
            )
            subprocess.run(
                ["git", "-C", str(root), "config", "user.name", "Envoy fixture test"],
                check=True,
            )
            subprocess.run(["git", "-C", str(root), "add", ".gitignore", "config"], check=True)
            subprocess.run(["git", "-C", str(root), "commit", "-qm", "fixture"], check=True)
            make_fixture_source(root)

            renderer.render(root, resolv_conf=root / "absent", host_addresses=[], docker_gateway_addresses=[])

            diff = subprocess.run(
                ["git", "-C", str(root), "diff", "--exit-code", "--", "config"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            self.assertEqual(diff.returncode, 0, diff.stderr.decode())
            self.assertEqual(
                subprocess.check_output(
                    ["git", "-C", str(root), "status", "--porcelain", "--untracked-files=no"]
                ),
                b"",
            )
            ignored = subprocess.run(
                ["git", "-C", str(root), "check-ignore", "config/generated/envoy-a.yaml"],
                stdout=subprocess.PIPE,
                check=False,
            )
            self.assertEqual(ignored.returncode, 0)

    def test_entrypoint_rejects_missing_and_unrendered_config(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            missing = Path(temp_dir) / "missing.yaml"
            for content, expected in (
                (None, "generated Envoy config is missing or empty"),
                ("__AMASTAN_WASM_PLUGIN_CONFIG__", "unrendered template"),
            ):
                config = missing
                if content is not None:
                    config.write_text(content, encoding="utf-8")
                result = subprocess.run(
                    ["bash", str(ROOT / "scripts/runtime/envoy-entrypoint.sh"), "--check-only", str(config)],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                self.assertEqual(result.returncode, 1)
                self.assertIn(expected, result.stderr)
                config.unlink(missing_ok=True)

    def test_rendered_proxy_guard_markers_are_the_first_lines(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            make_fixture(root)
            outputs = renderer.render(root, resolv_conf=root / "absent", host_addresses=[], docker_gateway_addresses=[])
            for output in outputs:
                lines = [ln for ln in output.read_text(encoding="utf-8").splitlines() if ln.strip()]
                self.assertGreaterEqual(len(lines), 1, output.name)
                amastan = [ln for ln in lines if ln.startswith("# amastan-")]
                # Markers are a contiguous prefix: intranet (optional), nft ipv4, appeal-tls (optional).
                self.assertEqual(lines[: len(amastan)], amastan, output.name)
                first = amastan[0]
                self.assertTrue(
                    first.startswith("# amastan-egress-nft-ipv4 v1 ")
                    or first.startswith("# amastan-intranet-allowlist v1 "),
                    f"{output.name}: first line is {first!r}",
                )
                nft_idx = next(
                    i for i, ln in enumerate(amastan) if ln.startswith("# amastan-egress-nft-ipv4 v1 ")
                )
                if first.startswith("# amastan-intranet-allowlist v1 "):
                    self.assertEqual(nft_idx, 1, output.name)
                else:
                    self.assertEqual(nft_idx, 0, output.name)
                appeal = [ln for ln in amastan if ln.startswith("# amastan-egress-nft-appeal-tls v1 ")]
                # Fixture sets SWG_DATA_IP, so the appeal marker must follow the nft ipv4 line.
                self.assertEqual(len(appeal), 1, output.name)
                self.assertEqual(amastan[nft_idx + 1], appeal[0], output.name)
                yaml_start = next(i for i, ln in enumerate(lines) if not ln.startswith("# amastan-"))
                self.assertNotEqual(lines[yaml_start][:5], "# am", lines[yaml_start])

    def test_render_keeps_discovered_host_slash_32_inside_intranet_hole(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            make_fixture(root)
            (root / "config" / "dynamic").mkdir(parents=True)
            (root / "config" / "dynamic" / "intranet-allowlist.json").write_text(
                json.dumps({"cidrs": ["172.20.5.0/24"]}), encoding="utf-8"
            )
            (root / ".env").write_text(
                "SWG_PROXY_DNS_RESOLVERS=10.9.8.7\n"
                "SWG_MGMT_IP=172.20.5.10\nSWG_DATA_IP=172.20.5.11\n",
                encoding="utf-8",
            )
            outputs = renderer.render(
                root,
                resolv_conf=root / "absent",
                environ={},  # this test's .env decides, not the machine's environment
                host_addresses=["172.20.5.10", "172.20.5.11", "172.20.5.12"],
                docker_gateway_addresses=[],
                docker_subnets=[],  # the machine's Docker networks must not decide the result
            )
            blob = "\n".join(o.read_text(encoding="utf-8") for o in outputs)
            self.assertIn("172.20.5.12/32", blob)
            nft_lines = [ln for ln in blob.splitlines() if ln.startswith("# amastan-egress-nft-ipv4 v1 ")]
            self.assertEqual(len(nft_lines), len(outputs))
            for line in nft_lines:
                self.assertIn("172.20.5.12/32", line)
            self.assertIn("appliance address 172.20.5.12", blob)
            self.assertIn('address_prefix: "172.20.5.12", prefix_len: 32', blob)

    def test_entrypoint_does_not_duplicate_envoy_command(self):
        r = run_entrypoint(GUARDED_CONFIG, ROUTES_172, args=["envoy", "-c", "{config}", "--disable-hot-restart"])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(
            [ln for ln in r.log if ln.startswith("envoy ")],
            [f"envoy --mode validate -c {r.config}", f"envoy -c {r.config} --disable-hot-restart"],
        )


class ProxyGuardRenderTests(unittest.TestCase):
    """F-001 A1/A4: resolvers and plane addresses for the forward-proxy guard."""

    def _real_root(self, root: Path, env: str = FIXTURE_ENV) -> None:
        (root / "config").mkdir()
        for name in renderer.CONFIGS:
            (root / "config" / f"{name}.tmpl").write_bytes((ROOT / "config" / f"{name}.tmpl").read_bytes())
        lua = root / renderer.LUA_SCAN_SOURCE
        lua.parent.mkdir(parents=True, exist_ok=True)
        lua.write_bytes((ROOT / renderer.LUA_SCAN_SOURCE).read_bytes())
        make_fixture_source(root)
        (root / ".env").write_text(env, encoding="utf-8")

    def test_render_fails_when_no_resolver_source_exists(self):
        with tempfile.TemporaryDirectory() as temp_dir, mock.patch.dict(os.environ, {}, clear=True):
            root = Path(temp_dir)
            self._real_root(root, env="SWG_MGMT_IP=10.0.2.15\nSWG_DATA_IP=10.0.3.15\n")
            with self.assertRaisesRegex(renderer.RenderError, "no public default"):
                renderer.render(root, resolv_conf=root / "absent", host_addresses=[], docker_gateway_addresses=[])
            self.assertFalse((root / "config/dynamic/proxy-dns.json").exists())
            # Review P2-2: only Envoy stops. Every config is a refusal the entrypoint rejects with the reason.
            for name in renderer.CONFIGS:
                text = (root / "config/generated" / name).read_text(encoding="utf-8")
                self.assertIn(renderer.REFUSED_PLACEHOLDER, text, name)
                self.assertIn("no public default", text, name)
                self.assertNotIn("listeners", text, name)

    def test_a_guard_error_replaces_a_good_render_and_drops_proxy_dns_json(self):
        with tempfile.TemporaryDirectory() as temp_dir, mock.patch.dict(os.environ, {}, clear=True):
            root = Path(temp_dir)
            self._real_root(root)
            renderer.render(root, resolv_conf=root / "absent", host_addresses=[], docker_gateway_addresses=[])
            self.assertTrue((root / "config/dynamic/proxy-dns.json").exists())
            (root / ".env").write_text(FIXTURE_ENV.replace("10.9.8.7", "127.0.0.11"), encoding="utf-8")
            r = subprocess.run([sys.executable, str(RENDERER_PATH), "--root", str(root)], capture_output=True, text=True,
                               env={"PATH": os.environ.get("PATH", "/usr/bin")})
            self.assertEqual(r.returncode, 3, r.stderr)
            self.assertFalse((root / "config/dynamic/proxy-dns.json").exists(), "the sidecar must not render from it")
            gen = root / "config/generated/envoy-standard.yaml"
            self.assertEqual(gen.stat().st_mode & 0o777, 0o600)
            result = subprocess.run(["bash", str(ROOT / "scripts/runtime/envoy-entrypoint.sh"), "--check-only", str(gen)],
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 1)
            self.assertIn("proxy guard refused", result.stderr)
            self.assertIn("127.0.0.11 is not allowed", result.stderr)

    def test_render_refuses_docker_dns_in_the_env(self):
        for env_value in ("127.0.0.11", "127.0.0.11:53", "10.9.8.7,127.0.0.11"):
            with tempfile.TemporaryDirectory() as temp_dir, mock.patch.dict(os.environ, {}, clear=True):
                root = Path(temp_dir)
                self._real_root(root, env=FIXTURE_ENV.replace("10.9.8.7", env_value))
                with self.assertRaisesRegex(renderer.RenderError, "127.0.0.11 is not allowed"):
                    renderer.render(root, resolv_conf=root / "absent", host_addresses=[], docker_gateway_addresses=[])
            with mock.patch.dict(os.environ, {"SWG_PROXY_DNS_RESOLVERS": env_value}, clear=True):
                with tempfile.TemporaryDirectory() as temp_dir:
                    root = Path(temp_dir)
                    self._real_root(root)
                    with self.assertRaisesRegex(renderer.RenderError, "127.0.0.11 is not allowed"):
                        renderer.render(root, resolv_conf=root / "absent", host_addresses=[], docker_gateway_addresses=[])

    def test_static_and_sidecar_dns_cache_configs_are_equal_per_cache_name(self):
        import yaml
        from jinja2 import Environment, FileSystemLoader, StrictUndefined

        with tempfile.TemporaryDirectory() as temp_dir, mock.patch.dict(os.environ, {}, clear=True):
            root = Path(temp_dir)
            self._real_root(root)
            renderer.render(root, resolv_conf=root / "absent", host_addresses=[], docker_gateway_addresses=[])
            guard = json.loads((root / "config/dynamic/proxy-dns.json").read_text(encoding="utf-8"))
            caches: dict[str, list[tuple[str, dict]]] = {}

            def walk(where, node):
                if isinstance(node, dict):
                    if "dns_cache_config" in node:
                        c = node["dns_cache_config"]
                        caches.setdefault(c["name"], []).append((where, c))
                    for v in node.values():
                        walk(where, v)
                elif isinstance(node, list):
                    for v in node:
                        walk(where, v)

            for name in renderer.CONFIGS:
                walk(name, yaml.safe_load((root / "config/generated" / name).read_text(encoding="utf-8")))
            env = Environment(loader=FileSystemLoader(str(ROOT / "sidecar/app/templates")), autoescape=False,
                              undefined=StrictUndefined)
            walk("listeners.yaml", yaml.safe_load(env.get_template("listeners.yaml.j2").render(
                edge_policy_wasm_config="{}", **guard_mod.listener_template_vars(guard))))
        self.assertEqual(sorted(caches), ["dynamic_forward_proxy_cache", "dynamic_forward_proxy_cache_https"])
        self.assertEqual(len(caches["dynamic_forward_proxy_cache"]), 4 * 2 + 1)  # 4 templates (filter+cluster) + j2
        for name, uses in caches.items():
            first_where, first = uses[0]
            for where, c in uses[1:]:
                self.assertEqual(c, first, f"{name}: {where} differs from {first_where}")
            resolvers = first["typed_dns_resolver_config"]["typed_config"]["resolvers"]
            self.assertEqual(resolvers, [{"socket_address": {"address": "10.9.8.7", "port_value": 53}}])
            self.assertEqual(first["dns_query_timeout"], "15s", name)

    def test_proxy_dns_json_is_written_and_checked(self):
        with tempfile.TemporaryDirectory() as temp_dir, mock.patch.dict(os.environ, {}, clear=True):
            root = Path(temp_dir)
            self._real_root(root)
            guard_kw = {
                "resolv_conf": root / "absent",
                "environ": {},
                "host_addresses": [],
                "docker_gateway_addresses": [],
            }
            renderer.render(root, **guard_kw)
            path = root / "config/dynamic/proxy-dns.json"
            written = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(written["resolvers"], [{"address": "10.9.8.7", "port": 53}])
            self.assertEqual(written["appliance_addresses"], ["10.0.2.15", "10.0.3.15"])
            self.assertEqual(written.get("intranet_allowlist"), [])
            self.assertEqual(path.stat().st_mode & 0o777, 0o644)

            ok, why = renderer.check_proxy_guard(root, **guard_kw)
            self.assertTrue(ok, why)

            (root / ".env").write_text(FIXTURE_ENV.replace("10.9.8.7", "10.9.8.9"), encoding="utf-8")
            ok, why = renderer.check_proxy_guard(root, **guard_kw)
            self.assertFalse(ok, why)
            self.assertIn("differs", why)
            path.unlink()
            ok, _ = renderer.check_proxy_guard(root, **guard_kw)
            self.assertFalse(ok)

    def test_proxy_guard_no_discover_env_is_ignored(self):
        """AMASTAN_PROXY_GUARD_NO_DISCOVER must not exist: stray env/.env must not weaken discovery."""
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._real_root(root)
            guard_kw = {
                "resolv_conf": root / "absent",
                "environ": {},
                "host_addresses": ["10.0.2.99"],
                "docker_gateway_addresses": [],
            }
            baseline = renderer.build_proxy_guard(root, **guard_kw)
            (root / ".env").write_text(
                FIXTURE_ENV + "AMASTAN_PROXY_GUARD_NO_DISCOVER=1\n",
                encoding="utf-8",
            )
            with mock.patch.dict(os.environ, {"AMASTAN_PROXY_GUARD_NO_DISCOVER": "1"}, clear=False):
                weakened = renderer.build_proxy_guard(root, **guard_kw)
            self.assertEqual(baseline, weakened)

    def test_entrypoint_refuses_unrendered_dns_and_docker_dns(self):
        for content, expected in (
            ("resolvers: __AMASTAN_PROXY_DNS_RESOLVERS__\n", "unrendered template"),
            ("# __AMASTAN_PROXY_DEST_GUARD__\n", "unrendered template"),
            ("      # __AMASTAN_PROXY_EGRESS_MARK__\n", "unrendered template"),
            # BE-03 round 3: the download-scan Lua placeholder and its settings placeholders.
            ("                          __AMASTAN_LUA_FILE_SCAN__\n", "unrendered template"),
            ("                          local FF_ENABLED = __PR15_ENABLED__\n", "unrendered template"),
            ('                          local BEARER = "__PR15_BEARER__"\n', "unrendered template"),
            ('resolvers: [{socket_address: {address: "127.0.0.11", port_value: 53}}]\n', "127.0.0.11"),
        ):
            with tempfile.TemporaryDirectory() as temp_dir:
                config = Path(temp_dir) / "envoy.yaml"
                config.write_text(content, encoding="utf-8")
                result = subprocess.run(
                    ["bash", str(ROOT / "scripts/runtime/envoy-entrypoint.sh"), "--check-only", str(config)],
                    capture_output=True, text=True,
                )
                self.assertEqual(result.returncode, 1, content)
                self.assertIn(expected, result.stderr, content)


# W1-F: a dynamic forward proxy cluster with the egress mark, exactly as the renderer writes it
# (proxy_dest_guard.egress_mark_yaml), and a static cluster without it.
MARK_OPTION = ("          - { description: amastan-proxy-egress-mark, level: 1, name: 36, int_value: 1177563185, "
               "state: STATE_PREBIND }\n")
# Review P1-1 (fix round 1): IP_BIND_ADDRESS_NO_PORT beside the mark, required by the same checks.
NO_PORT_OPTION = ("          - { description: amastan-proxy-egress-bind-no-port, level: 0, name: 24, int_value: 1, "
                  "state: STATE_PREBIND }\n")
DFP_CLUSTERS = ("""static_resources:
  clusters:
    - name: dynamic_forward_proxy_cluster
      lb_policy: CLUSTER_PROVIDED
      # amastan-proxy-egress-mark v1 mark=0x46303031
      upstream_bind_config:
        source_address: { address: 0.0.0.0, port_value: 0 }
        socket_options:
""" + MARK_OPTION + NO_PORT_OPTION + """      cluster_type:
        name: envoy.clusters.dynamic_forward_proxy
    - name: sidecar_cluster
      type: STRICT_DNS
""")
# ... and the resolved-address deny the entrypoint reads its prefixes from (as rendered).
GUARDED_CONFIG = DFP_CLUSTERS + """# amastan-proxy-dest-guard v1 sha256=0000000000000000
                      upstream_ip: { address_prefix: "127.0.0.0", prefix_len: 8 }
                      upstream_ip: { address_prefix: "172.16.0.0", prefix_len: 12 }
                      upstream_ip: { address_prefix: "10.0.2.15", prefix_len: 32 }
"""
# W3-R1 r8: appeal marker address must also appear in the resolved-address deny / internal4 set.
APPEAL_GUARDED_CONFIG = DFP_CLUSTERS + """# amastan-proxy-dest-guard v1 sha256=0000000000000000
                      upstream_ip: { address_prefix: "127.0.0.0", prefix_len: 8 }
                      upstream_ip: { address_prefix: "172.16.0.0", prefix_len: 12 }
                      upstream_ip: { address_prefix: "10.0.2.15", prefix_len: 32 }
                      upstream_ip: { address_prefix: "10.0.3.15", prefix_len: 32 }
"""
# `nft list chain inet amastan_egress output` as nft 1.0.2 (the derived image) prints the rules the
# entrypoint installs (measured in amastan/envoy:dev).
NFT_LISTING = """table inet amastan_egress {
\tchain output {
\t\ttype filter hook output priority filter; policy accept;
\t\tmeta mark != 0x46303031 accept
\t\tmeta nfproto ipv6 counter packets 0 bytes 0 drop
\t\tip daddr @internal4 meta l4proto 6 counter packets 0 bytes 0 reject with tcp reset
\t\tip daddr @internal4 counter packets 0 bytes 0 drop
\t}
}
"""
# W3-R1 r7/r9: same listing with the single appeal-TLS accept before the internal4 reject.
# Real nft list chain canonicalizes ``ip daddr <ip>/32`` to a bare ``ip daddr <ip>`` (r9 host catch).
NFT_LISTING_APPEAL_TLS = """table inet amastan_egress {
\tchain output {
\t\ttype filter hook output priority filter; policy accept;
\t\tmeta mark != 0x46303031 accept
\t\tmeta nfproto ipv6 counter packets 0 bytes 0 drop
\t\tip daddr 10.0.3.15 tcp dport 8443 accept
\t\tip daddr @internal4 meta l4proto 6 counter packets 0 bytes 0 reject with tcp reset
\t\tip daddr @internal4 counter packets 0 bytes 0 drop
\t}
}
"""
APPEAL_TLS_NFT_MARKER = "# amastan-egress-nft-appeal-tls v1 10.0.3.15 8443\n"
APPEAL_TLS_DATA_IP = "10.0.3.15"
_FAKES = {
    # Every fake appends one line to $FAKE_LOG: the order of what the entrypoint ran.
    "envoy": 'echo "envoy $*" >>"$FAKE_LOG"; echo "fake envoy $*"\n',
    "nft": """echo "nft $*" >>"$FAKE_LOG"
case "$1" in
  -f) cat >"$FAKE_RULES"; [ -z "${FAKE_NFT_INSTALL_FAIL:-}" ] || { echo "$FAKE_NFT_INSTALL_FAIL" >&2; exit 1; } ;;
  list)
    if [ "$2" = set ]; then   # what was installed (FAKE_NFT_SET_DROP: one element missing), as nft lists a set
      els=$(grep -o 'elements = {[^}]*}' "$FAKE_RULES" | sed "s#, ${FAKE_NFT_SET_DROP:-^}##; s#{ ${FAKE_NFT_SET_DROP:-^}, #{ #")
      printf 'table inet amastan_egress {\n\tset internal4 {\n\t\ttype ipv4_addr\n\t\tflags interval\n\t\t%s\n\t}\n}\n' "$els"
    else
      # Mirror real nft list chain: a bare IPv4 address IS /32; never print ip daddr <ip>/32.
      sed -E 's/(ip daddr [0-9]+(\\.[0-9]+){3})\\/32/\\1/g' "$FAKE_NFT_LISTING"
    fi ;;
esac
""",
    "setpriv": """[ -z "${FAKE_SETPRIV_FAIL:-}" ] || { echo "setpriv: $FAKE_SETPRIV_FAIL" >&2; exit 1; }
flags=""
while [ "$#" -gt 0 ] && [ "$1" != "--" ]; do flags="$flags $1"; shift; done
shift
if [ "$1" = perl ]; then for a; do last=$a; done; echo "setpriv$flags -- perl $last" >>"$FAKE_LOG"
else echo "setpriv$flags -- $*" >>"$FAKE_LOG"; fi
exec "$@"
""",
    # The probe (a perl script under setpriv): proven live in EgressGuardLiveTests; here only its verdict.
    "perl": """for a; do last=$a; done
echo "perl $last" >>"$FAKE_LOG"
echo "${FAKE_PROBE:-ok}"
[ "${FAKE_PROBE:-ok}" = ok ]
""",
    # `ip -4 -o addr show` (W6F-P4 r2): FAKE_IP_ADDR is its whole output, empty by default, so a test never
    # reads the host's addresses. iproute2 prints "2: eth0    inet 172.18.0.5/16 brd ... scope global eth0\\ ...".
    "ip": """echo "ip $*" >>"$FAKE_LOG"
[ -z "${FAKE_IP_ADDR:-}" ] || printf '%s\\n' "$FAKE_IP_ADDR"
""",
}


class EntrypointRun(subprocess.CompletedProcess):
    log: list[str]
    rules: str
    config: Path


def run_entrypoint(config_text: str, routes: str, extra_env: dict | None = None, *, args: list[str] | None = None,
                   without: tuple[str, ...] = (), listing: str = NFT_LISTING) -> EntrypointRun:
    """The real entrypoint with fake envoy/nft/setpriv/perl/ip first on PATH and no /usr/sbin (the host's nft)."""
    with tempfile.TemporaryDirectory() as temp_dir:
        root = Path(temp_dir)
        config = root / "envoy.yaml"
        config.write_text(config_text, encoding="utf-8")
        (root / "route").write_text(routes, encoding="utf-8")
        (root / "listing").write_text(listing, encoding="utf-8")
        # W2-K2: Envoy starts only with its SDS file and the three certificate files in place.
        tls = root / "tls"
        (tls / "certs").mkdir(parents=True)
        (tls / "leaf.yaml").write_text("resources: []\n", encoding="utf-8")
        for name in ("server.crt", "server.key", "ca.crt"):
            (tls / "certs" / name).write_text("test\n", encoding="utf-8")
        bin_dir = root / "bin"
        bin_dir.mkdir()
        for name, body in _FAKES.items():
            if name not in without:
                (bin_dir / name).write_text("#!/bin/sh\n" + body, encoding="utf-8")
                (bin_dir / name).chmod(0o755)
        path = f"{bin_dir}:/usr/bin:/bin"
        for tool in ("nft", "setpriv", "perl", "envoy", "ip"):
            found = shutil.which(tool, path=path)
            assert found is None or found.startswith(str(bin_dir)), f"a real {tool} is on the test PATH: {found}"
        # Strip SWG_DATA_IP so a host .env cannot trip the r8 stale-marker check; tests set it explicitly.
        env = {k: v for k, v in os.environ.items()
               if k not in ("AMASTAN_E2E_UNGUARDED_SUBNETS", ACCEPT, "PATH", "SWG_DATA_IP")}
        env.update({"PATH": path, "AMASTAN_ENVOY_ROUTE_FILE": str(root / "route"), "FAKE_LOG": str(root / "log"),
                    "AMASTAN_ENVOY_SDS_LEAF": str(tls / "leaf.yaml"), "AMASTAN_ENVOY_CERTS_DIR": str(tls / "certs"),
                    "FAKE_RULES": str(root / "rules"), "FAKE_NFT_LISTING": str(root / "listing"), **(extra_env or {})})
        argv = [a.replace("{config}", str(config)) for a in (args or ["envoy", "-c", "{config}"])]
        r = subprocess.run(["bash", str(ROOT / "scripts/runtime/envoy-entrypoint.sh"), *argv], env=env,
                           capture_output=True, text=True, timeout=60)
        r.__class__ = EntrypointRun
        log = root / "log"
        r.log = log.read_text(encoding="utf-8").splitlines() if log.exists() else []
        r.rules = (root / "rules").read_text(encoding="utf-8") if (root / "rules").exists() else ""
        r.config = config
        return r
# /proc/net/route of a container on swg-network 172.18.0.0/16 and tls-bump 172.31.2.0/29 (hex, little endian).
ROUTES_HEAD = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"
ROUTES_172 = (ROUTES_HEAD
              + "eth0\t00000000\t010012AC\t0003\t0\t0\t0\t00000000\t0\t0\t0\n"
              + "eth0\t000012AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n"
              + "eth1\t00021FAC\t00000000\t0001\t0\t0\t0\tF8FFFFFF\t0\t0\t0\n")
# The same container when Docker put swg-network on 192.168.16.0/20 (review P2-3).
ROUTES_192 = ROUTES_172.replace("000012AC\t00000000\t0001\t0\t0\t0\t0000FFFF", "0010A8C0\t00000000\t0001\t0\t0\t0\t00F0FFFF")
# W6R: ... and also attached to 10.5.0.0/16 (eth2): two networks outside the deny list.
ROUTES_192_AND_10 = ROUTES_192 + "eth2\t0000050A\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n"
# W6R: the docker ranges, plus a route to 192.168.16.0/20 through the gateway 172.18.0.1 (flags UG): not attached.
ROUTES_172_GW_192 = ROUTES_172 + "eth0\t0010A8C0\t010012AC\t0003\t0\t0\t0\t00F0FFFF\t0\t0\t0\n"
# W6R (founder ruling 2026-12-20, item 6): the operator setting that accepts an attached network outside the
# proxy guard's deny list (not the e2e knob, not the intranet allowlist).
ACCEPT = "AMASTAN_ENVOY_ACCEPT_ATTACHED_SUBNETS"
# W6R round 2: the values runtime-set and the entrypoint are both held to (Go: priv/w6r_envoy_accept_subnets_test.go).
ACCEPT_VALUES = json.loads((ROOT / "tests/scripts/fixtures/w6r_envoy_accept_values.json").read_text(encoding="utf-8"))


# W6R round 4 (finding W6R-ENVOY-REACH): the one sentence about support that customer text may carry.
SUPPORT_WINDOW = "open a support window on the appliance console (Support) so Amastan support can set it"


def assert_tells_how_to_accept(tc: unittest.TestCase, line: str, value: str | None) -> None:
    """W6R round 4 (customer text): on a release image the customer cannot set it, so: open a support window on
    the appliance console (Support) so Amastan support can set it (to the whole value, when the entrypoint knows
    it); new images keep Docker's networks inside 172.16.0.0/12. Then a lab or dev checkout: the stack .env, or
    the SSH gate's `runtime-set`. Never SSH for a release image, never `stack-restart` (the SSH gate refuses it)
    or the break-glass `restart-stack`, and no other mention of support."""
    v = "" if value is None else value
    end = "" if value is None else "'"
    release = "on a release image, " + SUPPORT_WINDOW
    to_value = f"{SUPPORT_WINDOW} to '{v}{end}"
    new_images = "new images keep Docker's networks inside 172.16.0.0/12, so a new install should not hit this"
    checkout = "in a lab or dev checkout"
    dotenv = "in the stack .env" if value is None else f"{ACCEPT}={value} in the stack .env"
    ssh_gate = f"the SSH gate's 'runtime-set {ACCEPT}={v}{end}"
    for want in (release, to_value, new_images, checkout, dotenv, "restart the stack", ssh_gate):
        tc.assertIn(want, line)
    order = [line.index(s) for s in (release, new_images, checkout, dotenv, ssh_gate)]
    tc.assertEqual(order, sorted(order), line)
    tc.assertNotIn("SSH", line[:line.index(checkout)], "never send a release-image customer to SSH")
    for never in ("stack-restart", "restart-stack", "/opt/amastan/.env", "as user amastan"):
        tc.assertNotIn(never, line)
    tc.assertNotRegex(line.replace(SUPPORT_WINDOW, "", 1), r"(?i)\bsupport\b",
                      "customer text mentions support only in the support-window sentence")


class EntrypointSubnetTests(unittest.TestCase):
    """Review P2-3: Envoy refuses to start on a network the proxy guard does not deny."""

    def _run(self, config_text: str, routes: str, extra_env: dict | None = None):
        return run_entrypoint(config_text, routes, extra_env)

    def test_allowlist_attached_overlap_warns_not_refuses(self):
        cfg = "# amastan-intranet-allowlist v1 172.31.2.0/29\n" + GUARDED_CONFIG
        r = self._run(cfg, ROUTES_172)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("WARNING", r.stderr)
        self.assertIn("172.31.2.0/29", r.stderr)
        self.assertIn("is not applied:", r.stderr)

    def test_allowlist_wider_than_attached_entire_hole_denied_in_nft(self):
        cfg = "# amastan-intranet-allowlist v1 172.31.0.0/16\n" + GUARDED_CONFIG
        r = self._run(cfg, ROUTES_172)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("172.31.0.0/16", r.stderr)
        self.assertIn("is not applied:", r.stderr)
        self.assertIn("172.31.0.0/16", r.rules)

    def test_docker_ranges_start(self):
        r = self._run(GUARDED_CONFIG, ROUTES_172)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("fake envoy -c", r.stdout)

    def test_an_uncovered_network_is_named_and_refused(self):
        """W6R (founder ruling 2026-12-20): an attached network outside the deny list refuses the start again
        (Wave 2 had made it warn and continue). One ERROR line in plain words: the subnet, why, the fix, and
        the setting that accepts it. Nothing is installed and Envoy never runs."""
        r = self._run(GUARDED_CONFIG, ROUTES_192)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        errors = [ln for ln in r.stderr.splitlines() if ln.startswith("ERROR")]
        self.assertEqual(len(errors), 1, r.stderr)
        for want in ("192.168.16.0/20 (eth0)", "outside the proxy guard's deny list", "172.16.0.0/12"):
            self.assertIn(want, errors[0])
        assert_tells_how_to_accept(self, errors[0], "192.168.16.0/20")
        self.assertNotIn("continuing", r.stderr)
        self.assertNotIn("fake envoy", r.stdout)
        self.assertFalse([ln for ln in r.log if ln.startswith(("envoy ", "nft "))], r.log)

    def test_a_config_without_resolved_deny_rules_is_refused(self):
        r = self._run(DFP_CLUSTERS, ROUTES_172)   # marked, so the P2-3 check is reached
        self.assertEqual(r.returncode, 1)
        self.assertIn("no resolved-address deny", r.stderr)

    def test_an_unreadable_route_table_is_refused(self):
        r = self._run(GUARDED_CONFIG, "")
        self.assertEqual(r.returncode, 1)
        self.assertIn("route", r.stderr)

    def test_the_e2e_exemption_names_exact_subnets_and_warns(self):
        r = self._run(GUARDED_CONFIG, ROUTES_192, {"AMASTAN_E2E_UNGUARDED_SUBNETS": "192.168.16.0/20"})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("WARNING", r.stderr)
        # W6R: a wrong value exempts nothing, and nothing else lets the uncovered attached subnet through.
        r = self._run(GUARDED_CONFIG, ROUTES_192, {"AMASTAN_E2E_UNGUARDED_SUBNETS": "192.168.0.0/16"})
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertNotIn("AMASTAN_E2E_UNGUARDED_SUBNETS names it", r.stderr)
        self.assertIn("192.168.16.0/20", r.stderr)
        self.assertNotIn("fake envoy", r.stdout)

    def test_product_files_never_set_the_test_knobs(self):
        out = subprocess.run(["git", "-C", str(ROOT), "grep", "-l", "-e", "AMASTAN_E2E_UNGUARDED_SUBNETS",
                              "-e", "AMASTAN_ENVOY_ROUTE_FILE"], capture_output=True, text=True).stdout.split()
        allowed = {"scripts/runtime/envoy-entrypoint.sh", "tests/scripts/test_envoy_config_rendering.py",
                   "tests/scripts/test_proxy_internal_dest_guard.py", "tests/productization/ai-guard-e2e/run.sh",
                   "tests/productization/tls-inspection-e2e/run.sh",
                   "sidecar/tests/test_w3_r1_rbi_appeal_live.py"}
        self.assertTrue(set(out) <= allowed, sorted(set(out) - allowed))

    def test_refusal_config_is_refused_with_its_reason(self):
        r = self._run(f"# {renderer.REFUSED_PLACEHOLDER}\n# reason: no IPv4 DNS server required here\n", ROUTES_172)
        self.assertEqual(r.returncode, 1)
        self.assertIn("proxy guard refused", r.stderr)
        self.assertIn("no IPv4 DNS server required here", r.stderr)


class EntrypointAcceptAttachedSubnetTests(unittest.TestCase):
    """W6R (founder ruling 2026-12-20, item 6): AMASTAN_ENVOY_ACCEPT_ATTACHED_SUBNETS, an operator setting, lets
    Envoy start on an attached network the proxy guard's deny list does not cover. Exact subnets only (comma-
    separated IPv4 CIDRs, each as Python's ipaddress.ip_network reads it strictly: no host bits, no leading
    zeros), attached routes only; a malformed entry refuses the start. An accepted subnet is still denied at
    connect time (nft internal4) and is named, with the setting, in a WARNING at every start."""

    def assert_refused(self, r: EntrypointRun, *expect: str):
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        errors = [ln for ln in r.stderr.splitlines() if ln.startswith("ERROR")]
        self.assertEqual(len(errors), 1, r.stderr)
        for e in expect:
            self.assertIn(e, errors[0])
        self.assertNotIn("fake envoy", r.stdout)
        self.assertFalse([ln for ln in r.log if ln.startswith("envoy ")], r.log)

    def accepted_warnings(self, r: EntrypointRun, subnet: str) -> list[str]:
        return [ln for ln in r.stderr.splitlines() if ln.startswith("WARNING") and subnet in ln and ACCEPT in ln]

    def test_the_exact_subnet_is_accepted_with_a_warning_naming_it_and_the_setting(self):
        for value in ("192.168.16.0/20", " 192.168.16.0/20 ", "10.9.0.0/16, 192.168.16.0/20"):
            with self.subTest(value=value):
                r = run_entrypoint(GUARDED_CONFIG, ROUTES_192, {ACCEPT: value})
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertIn("fake envoy -c", r.stdout)
                self.assertNotIn("ERROR", r.stderr)
                self.assertEqual(len(self.accepted_warnings(r, "192.168.16.0/20")), 1, r.stderr)

    def test_the_empty_default_accepts_nothing(self):
        for value in ("", "  "):
            with self.subTest(value=value):
                self.assert_refused(run_entrypoint(GUARDED_CONFIG, ROUTES_192, {ACCEPT: value}),
                                    "192.168.16.0/20", ACCEPT)
                r = run_entrypoint(GUARDED_CONFIG, ROUTES_172, {ACCEPT: value})
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertNotIn("WARNING", r.stderr)

    def test_a_covering_narrower_wider_or_other_subnet_is_not_accepted(self):
        for value in ("192.168.0.0/16", "192.168.0.0/19", "10.0.0.0/8", "192.168.16.0/21", "192.168.24.0/21",
                      "192.168.16.0/24", "192.168.32.0/20", "172.16.0.0/12"):
            with self.subTest(value=value):
                r = run_entrypoint(GUARDED_CONFIG, ROUTES_192, {ACCEPT: value})
                self.assert_refused(r, "192.168.16.0/20", ACCEPT)
                self.assertEqual(self.accepted_warnings(r, "192.168.16.0/20"), [], r.stderr)

    def test_accepting_one_network_does_not_accept_another(self):
        r = run_entrypoint(GUARDED_CONFIG, ROUTES_192_AND_10, {ACCEPT: "192.168.16.0/20"})
        self.assert_refused(r, "10.5.0.0/16 (eth2)")
        # W6R round 2: runtime-set replaces the value, so the refusal gives the whole list to set.
        assert_tells_how_to_accept(self, r.stderr, "192.168.16.0/20,10.5.0.0/16")
        r = run_entrypoint(GUARDED_CONFIG, ROUTES_192_AND_10, {ACCEPT: "192.168.16.0/20,10.5.0.0/16"})
        self.assertEqual(r.returncode, 0, r.stderr)
        for subnet in ("192.168.16.0/20", "10.5.0.0/16"):
            self.assertEqual(len(self.accepted_warnings(r, subnet)), 1, r.stderr)

    def test_a_malformed_entry_refuses_the_start_even_when_every_network_is_covered(self):
        bad = ("192.168.16.0", "192.168.16.0/", "/20", "192.168.16.0/33", "192.168.16.0/0", "0.0.0.0/0",
               "192.168.16.1/20", "192.168.016.0/20", "192.168.16.0/020", "256.168.16.0/20", "192.168.16/20",
               "192.168.16.0.0/20", "fd00::/64", "x", "-1.0.0.0/8", "192.168.16.0/20;10.0.0.0/8",
               "192.168.16.0/20 10.0.0.0/8", "192.168.16.0/20,,10.0.0.0/8", "192.168.16.0/20,", ",192.168.16.0/20",
               "192.168.16.0/20\n10.0.0.0/8")
        for value in bad:
            for label, routes in (("covered", ROUTES_172), ("uncovered", ROUTES_192)):
                with self.subTest(value=value, routes=label):
                    r = run_entrypoint(GUARDED_CONFIG, routes, {ACCEPT: value})
                    self.assert_refused(r, ACCEPT)
                    assert_tells_how_to_accept(self, r.stderr, None)
                    self.assertFalse([ln for ln in r.log if ln.startswith("nft ")], r.log)

    def test_the_value_table_shared_with_runtime_set(self):
        """W6R round 2: amastan-priv runtime-set is held to the same table
        (appliance-cli/internal/priv/w6r_envoy_accept_subnets_test.go). What runtime-set writes, the entrypoint
        takes; what the entrypoint refuses, runtime-set refuses; runtime-set is stricter only about blanks."""
        for group, refused in (("both_accept", False), ("go_refuses_entrypoint_accepts", False),
                               ("both_refuse", True), ("unicode_refuse", True)):
            values = ACCEPT_VALUES[group]
            self.assertTrue(values, group)
            for value in values:
                with self.subTest(group=group, value=value):
                    r = run_entrypoint(GUARDED_CONFIG, ROUTES_172, {ACCEPT: value})
                    if refused:
                        self.assert_refused(r, ACCEPT)
                    else:
                        self.assertEqual(r.returncode, 0, r.stderr)
                        self.assertIn("fake envoy -c", r.stdout)

    def test_the_list_is_bounded_as_runtime_set_bounds_it(self):
        """Round 5 (P3): at most max_subnets subnets and max_length characters (the shared table's bounds, the
        same numbers as runtime-set); the bound itself is accepted."""
        b = ACCEPT_VALUES["bounds"]
        self.assertEqual(len(b["too_many"].split(",")), b["max_subnets"] + 1)
        self.assertGreater(len(b["too_long"]), b["max_length"])
        for value, want in ((b["too_many"], f"at most {b['max_subnets']} subnets"),
                            (b["too_long"], f"at most {b['max_length']} characters")):
            for label, routes in (("covered", ROUTES_172), ("uncovered", ROUTES_192)):
                with self.subTest(want=want, routes=label):
                    r = run_entrypoint(GUARDED_CONFIG, routes, {ACCEPT: value})
                    self.assert_refused(r, ACCEPT, want)
                    assert_tells_how_to_accept(self, r.stderr, None)
                    self.assertFalse([ln for ln in r.log if ln.startswith("nft ")], r.log)
        longest = ",".join(f"255.255.255.{240 + i}/32" for i in range(b["max_subnets"]))
        self.assertLessEqual(len(longest), b["max_length"])
        self.assertEqual(run_entrypoint(GUARDED_CONFIG, ROUTES_172, {ACCEPT: longest}).returncode, 0)

    def test_metacharacters_and_unicode_are_refused_in_any_locale(self):
        """Round 5 (P4): the grammar is ASCII whatever the locale (a UTF-8 locale counts U+3000 as a blank, and in
        en_US.UTF-8 [0-9] also takes U+0660; where a locale is missing bash falls back to C, which still refuses)."""
        meta = [v for v in ACCEPT_VALUES["both_refuse"] if any(c in v for c in "$`|&;'\"\\#~*?{}<>\r")]
        self.assertGreaterEqual(len(meta), 12, meta)
        for value in [*meta, *ACCEPT_VALUES["unicode_refuse"]]:
            for loc in ("C", "C.UTF-8", "en_US.UTF-8"):
                for label, routes in (("covered", ROUTES_172), ("uncovered", ROUTES_192)):
                    with self.subTest(value=value, locale=loc, routes=label):
                        r = run_entrypoint(GUARDED_CONFIG, routes, {ACCEPT: value, "LC_ALL": loc})
                        self.assert_refused(r, ACCEPT)

    def test_a_route_through_a_gateway_is_never_accepted(self):
        self.assert_refused(run_entrypoint(GUARDED_CONFIG, ROUTES_172_GW_192), "192.168.16.0/20")
        r = run_entrypoint(GUARDED_CONFIG, ROUTES_172_GW_192, {ACCEPT: "192.168.16.0/20"})
        self.assert_refused(r, "192.168.16.0/20", f"{ACCEPT} accepts attached networks only")
        self.assertEqual(self.accepted_warnings(r, "192.168.16.0/20"), [], r.stderr)
        # The e2e knob is unchanged: harnesses only, never compose (test_product_files_never_set_the_test_knobs).

    def test_an_accepted_subnet_is_still_denied_at_connect_time(self):
        r = run_entrypoint(GUARDED_CONFIG, ROUTES_192, {ACCEPT: "192.168.16.0/20"})
        self.assertEqual(r.returncode, 0, r.stderr)
        elements = re.search(r"elements = \{ ([^}]*) \}", r.rules).group(1).split(", ")
        self.assertIn("192.168.16.0/20", elements)
        self.assertTrue({*FIVE, "10.0.2.15/32", "172.31.2.0/29"} <= set(elements), elements)
        self.assertIn("ip daddr @internal4 meta l4proto tcp counter reject with tcp reset", r.rules)
        self.assertIn("nft list set inet amastan_egress internal4", r.log)
        # ... and verified there: a set that lost it refuses the start.
        r = run_entrypoint(GUARDED_CONFIG, ROUTES_192, {ACCEPT: "192.168.16.0/20",
                                                        "FAKE_NFT_SET_DROP": "192.168.16.0/20"})
        self.assert_refused(r, "verify", "192.168.16.0/20")

    def test_the_setting_is_its_own_name(self):
        """Not the e2e knob, not the intranet allowlist (those open different things)."""
        text = (ROOT / "scripts/runtime/envoy-entrypoint.sh").read_text(encoding="utf-8")
        self.assertIn(f"${{{ACCEPT}:-}}", text)
        # An intranet allowlist marker naming the subnet accepts nothing here.
        r = run_entrypoint("# amastan-intranet-allowlist v1 192.168.16.0/20\n" + GUARDED_CONFIG, ROUTES_192)
        self.assert_refused(r, "192.168.16.0/20", ACCEPT)


def _bracket_ranges(regex: str) -> list[str]:
    """Bracket expressions of an ERE that hold a range (a-b), e.g. [0-9] or [1-9]; [012] and [-x] are not ranges."""
    out = []
    for m in re.finditer(r"\[\^?\]?[^\]]*\]", regex):
        body = m.group(0)[1:-1]
        body = body[1:] if body.startswith("^") else body
        if re.search(r"[^-]-[^-]", body.strip("-")):
            out.append(m.group(0))
    return out


class EntrypointExplicitDigitSetTests(unittest.TestCase):
    """W6F-P4 (W6R envoy review 2, P4): the entrypoint's bash regexes spell digits as explicit sets
    ([0123456789], [123456789], [012]), never as ranges. bash's =~ uses the C library's regex, where a range
    follows the locale's collation order: in en_US.UTF-8, [0-9] also takes U+0660 (ARABIC-INDIC DIGIT ZERO)."""

    def test_no_bash_regex_in_the_entrypoint_uses_a_range(self):
        text = (ROOT / "scripts/runtime/envoy-entrypoint.sh").read_text(encoding="utf-8")
        regexes = []
        for n, line in enumerate(text.splitlines(), 1):
            if line.lstrip().startswith("#"):
                continue
            regexes += [(n, m.group(1)) for m in re.finditer(r"\s=~\s+(\S+)", line) if not m.group(1).startswith("$")]
            # A regex kept in a variable ([[ $x =~ $accept_chars_re ]]): its assignment.
            regexes += [(n, m.group(1)) for m in re.finditer(r"\b\w+_re=\$?'([^']*)'", line)]
        # The scan is honest: it sees the CIDR grammar, the host addresses, the appeal address and the nft set.
        self.assertGreaterEqual(len(regexes), 7, regexes)
        offenders = [f"envoy-entrypoint.sh:{n}: {r}" for n, regex in regexes for r in _bracket_ranges(regex)]
        self.assertEqual(offenders, [])

    def test_the_range_check_itself(self):
        self.assertEqual(_bracket_ranges("^(0|[1-9][0-9]{0,2})/([12][0-9]|3[0-2])$"),
                         ["[1-9]", "[0-9]", "[0-9]", "[0-2]"])
        self.assertEqual(_bracket_ranges("^[0123456789./, \t]*$ [^ \t] [-x] [x-] [012] [[:digit:]]"), [])

    def test_a_non_ascii_digit_in_the_listed_set_is_refused_by_name_in_any_locale(self):
        """The case that shows it: an element nft lists back with U+0660 in it (here from an nft marker; the
        renderer never writes one). With [0-9] it passed the check in en_US.UTF-8 and bash arithmetic then
        failed on it, so Envoy stayed down with no refusal naming the element."""
        bad = "1\u0660.0.0.0/8"
        cfg = f"# amastan-egress-nft-ipv4 v1 {','.join(FIVE)},{bad}\n" + GUARDED_CONFIG
        for loc in ("C", "C.UTF-8", "en_US.UTF-8"):
            with self.subTest(locale=loc):
                r = run_entrypoint(cfg, ROUTES_172, {"LC_ALL": loc})
                self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
                errors = [ln for ln in r.stderr.splitlines() if ln.startswith("ERROR")]
                self.assertEqual(len(errors), 1, r.stderr)
                self.assertIn(f"unexpected element '{bad}' in the internal4 set", errors[0])
                self.assertNotIn("fake envoy", r.stdout)
                self.assertFalse([ln for ln in r.log if ln.startswith("envoy ")], r.log)


def _ip_addr_line(n: int, iface: str, family: str, cidr: str) -> str:
    """One line of `ip -4 -o addr show`, as iproute2 prints it."""
    return f"{n}: {iface}    {family} {cidr} scope global {iface}\\       valid_lft forever preferred_lft forever"


def _internal4(r: EntrypointRun) -> set[str]:
    return set(re.search(r"elements = \{ ([^}]*) \}", r.rules).group(1).split(", "))


class EntrypointHostAddressTests(unittest.TestCase):
    """W6F-P4 round 2: every IPv4 address of the Envoy container gets a /32 deny in internal4, even one with no
    connected route (an attached subnet covers the others). The loop reads the address field of
    `ip -4 -o addr show` (the 4th; the 3rd is the family, `inet`). Before, it read `inet` and added nothing."""

    LISTING = "\n".join([
        "1: lo    inet 127.0.0.1/8 scope host lo\\       valid_lft forever preferred_lft forever",
        _ip_addr_line(2, "eth0", "inet", "172.18.0.5/16"),
        _ip_addr_line(3, "eth9", "inet", "192.0.2.77/32"),   # no route in ROUTES_172: only the /32 denies it
    ])

    def test_each_host_address_is_denied_and_nothing_else_changes(self):
        before = run_entrypoint(GUARDED_CONFIG, ROUTES_172)
        self.assertEqual(before.returncode, 0, before.stderr)
        r = run_entrypoint(GUARDED_CONFIG, ROUTES_172, {"FAKE_IP_ADDR": self.LISTING})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("fake envoy -c", r.stdout)
        self.assertIn("ip -4 -o addr show", r.log)
        self.assertEqual(_internal4(r) - _internal4(before), {"127.0.0.1/32", "172.18.0.5/32", "192.0.2.77/32"})
        self.assertEqual(_internal4(before) - _internal4(r), set(), "the existing elements stay")
        # ... and it is verified like the rest: a set that lost it refuses the start.
        r = run_entrypoint(GUARDED_CONFIG, ROUTES_172, {"FAKE_IP_ADDR": self.LISTING,
                                                        "FAKE_NFT_SET_DROP": "192.0.2.77/32"})
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("192.0.2.77/32 is not in the internal4 set", r.stderr)
        self.assertNotIn("fake envoy", r.stdout)

    def test_a_malformed_line_is_skipped(self):
        bad = [
            "garbage",
            "",
            _ip_addr_line(4, "eth8", "inet6", "fe80::1/64"),
            _ip_addr_line(5, "eth7", "inet", "not-an-address"),
            _ip_addr_line(6, "eth6", "inet", "10.0.0.6"),          # no prefix length
            _ip_addr_line(7, "eth5", "link", "10.0.0.7/24"),        # not the inet family
            _ip_addr_line(8, "eth4", "inet", "10.0.0.8/24/7"),
            _ip_addr_line(9, "eth3", "inet", "1" + chr(0x660) + ".0.0.9/24"),   # U+0660, whatever the locale
            "10: eth2 inet",
        ]
        good = _ip_addr_line(11, "eth1", "inet", "198.51.100.11/24")
        before = run_entrypoint(GUARDED_CONFIG, ROUTES_172)
        for loc in ("C", "en_US.UTF-8"):
            with self.subTest(locale=loc):
                r = run_entrypoint(GUARDED_CONFIG, ROUTES_172, {"FAKE_IP_ADDR": "\n".join([*bad, good]), "LC_ALL": loc})
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertNotIn("ERROR", r.stderr)
                self.assertEqual(_internal4(r) - _internal4(before), {"198.51.100.11/32"})


FIVE = ("0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "224.0.0.0/3")
DROP = "setpriv --inh-caps=-net_admin --bounding-set=-net_admin --"


class EntrypointEgressGuardTests(unittest.TestCase):
    """W1-F (review Part 2 option 2): on every start the entrypoint installs the nftables egress rules in
    the container's netns, verifies them, proves a marked socket is refused, drops NET_ADMIN, then execs
    Envoy. Any failure: Envoy does not start, with one ERROR line."""

    def assert_refused(self, r: EntrypointRun, *expect: str):
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        errors = [ln for ln in r.stderr.splitlines() if ln.startswith("ERROR")]
        self.assertEqual(len(errors), 1, r.stderr)
        for e in expect:
            self.assertIn(e, errors[0])
        self.assertFalse([ln for ln in r.log if ln.startswith("envoy -c")], r.log)

    def test_installs_verifies_probes_then_execs_envoy_without_net_admin(self):
        r = run_entrypoint(GUARDED_CONFIG, ROUTES_172, args=["envoy", "-c", "{config}", "--disable-hot-restart"])
        self.assertEqual(r.returncode, 0, r.stderr)
        kinds = [ln.split(" ", 2)[0] + " " + ln.split(" ", 2)[1] for ln in r.log]
        first = {k: kinds.index(k) for k in ("nft -f", "nft list", "setpriv --inh-caps=-net_admin")}
        self.assertLess(first["nft -f"], first["nft list"])
        self.assertLess(first["nft list"], first["setpriv --inh-caps=-net_admin"])
        self.assertIn("nft list chain inet amastan_egress output", r.log)
        self.assertIn("nft list set inet amastan_egress internal4", r.log)
        self.assertEqual(r.log[-3:], [f"envoy --mode validate -c {r.config}",
                                      f"{DROP} envoy -c {r.config} --disable-hot-restart",
                                      f"envoy -c {r.config} --disable-hot-restart"])
        self.assertIn(f"{DROP} true", r.log)                # the drop itself works
        self.assertIn(f"{DROP} perl 0x46303031", r.log)     # the probe runs under the same drop as Envoy
        self.assertIn("perl 0x46303031", r.log)
        for want in ("type filter hook output priority 0; policy accept;", "meta mark != 0x46303031 accept",
                     "meta nfproto ipv6 counter drop", "ip daddr @internal4 meta l4proto tcp counter reject with tcp reset",
                     "ip daddr @internal4 counter drop"):
            self.assertIn(want, r.rules)
        self.assertNotIn("tcp dport 8443", r.rules)
        elements = re.search(r"elements = \{ ([^}]*) \}", r.rules).group(1).split(", ")
        # The five fixed ranges, the config's appliance /32, both attached subnets (not the default route).
        self.assertEqual(set(elements), {*FIVE, "10.0.2.15/32", "172.18.0.0/16", "172.31.2.0/29"})

    def test_installs_appeal_tls_accept_before_internal4_reject(self):
        """W3-R1 r7/r9: marker → one accept for data tcp dport 8443 (no /32; real nft list form)."""
        accept = "ip daddr 10.0.3.15 tcp dport 8443 accept"
        reject = "ip daddr @internal4 meta l4proto tcp counter reject with tcp reset"
        r = run_entrypoint(
            APPEAL_TLS_NFT_MARKER + APPEAL_GUARDED_CONFIG,
            ROUTES_172,
            {"SWG_DATA_IP": APPEAL_TLS_DATA_IP},
            listing=NFT_LISTING_APPEAL_TLS,
        )
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn(accept, r.rules)
        self.assertNotIn("ip daddr 10.0.3.15/32 tcp dport 8443 accept", r.rules)
        self.assertIn(reject, r.rules)
        self.assertLess(r.rules.index(accept), r.rules.index(reject))
        self.assertNotIn("ip daddr 10.0.2.15 tcp dport 8443 accept", r.rules)
        self.assertNotIn("ip daddr 10.0.2.15/32 tcp dport 8443 accept", r.rules)
        self.assertEqual(r.rules.count("tcp dport"), 1)

    def test_no_appeal_tls_accept_without_marker_fail_closed(self):
        r = run_entrypoint(GUARDED_CONFIG, ROUTES_172, listing=NFT_LISTING_APPEAL_TLS)
        self.assert_refused(r, "verify")
        r_ok = run_entrypoint(GUARDED_CONFIG, ROUTES_172)
        self.assertEqual(r_ok.returncode, 0, r_ok.stderr)
        self.assertNotIn("tcp dport", r_ok.rules)

    def test_malformed_appeal_tls_marker_refuses_to_start(self):
        """W3-R1 r8 P4: a present but invalid marker fails closed (never silently ignored)."""
        for bad in ("999.1.2.3", "01.2.3.4", "127.0.0.1", "0.0.0.0"):
            marker = f"# amastan-egress-nft-appeal-tls v1 {bad} 8443\n"
            with self.subTest(addr=bad):
                self.assert_refused(
                    run_entrypoint(marker + APPEAL_GUARDED_CONFIG, ROUTES_172),
                    "appeal",
                )
        wrong_port = "# amastan-egress-nft-appeal-tls v1 10.0.3.15 443\n"
        self.assert_refused(run_entrypoint(wrong_port + APPEAL_GUARDED_CONFIG, ROUTES_172), "appeal")
        extra = "# amastan-egress-nft-appeal-tls v1 10.0.3.15 8443 extra\n"
        self.assert_refused(run_entrypoint(extra + APPEAL_GUARDED_CONFIG, ROUTES_172), "appeal")

    def test_stale_swg_data_ip_vs_appeal_marker_refuses_to_start(self):
        """W3-R1 r8 P3: SWG_DATA_IP set (including empty) must match the marker address."""
        cfg = APPEAL_TLS_NFT_MARKER + APPEAL_GUARDED_CONFIG
        self.assert_refused(
            run_entrypoint(cfg, ROUTES_172, {"SWG_DATA_IP": "10.0.3.20"}, listing=NFT_LISTING_APPEAL_TLS),
            "SWG_DATA_IP",
            "re-render",
        )
        self.assert_refused(
            run_entrypoint(cfg, ROUTES_172, {"SWG_DATA_IP": ""}, listing=NFT_LISTING_APPEAL_TLS),
            "SWG_DATA_IP",
            "re-render",
        )

    def test_matching_swg_data_ip_installs_exact_appeal_accept(self):
        """W3-R1 r8/r9: matching SWG_DATA_IP installs exactly ip daddr <data> tcp dport 8443 accept."""
        accept = f"ip daddr {APPEAL_TLS_DATA_IP} tcp dport 8443 accept"
        r = run_entrypoint(
            APPEAL_TLS_NFT_MARKER + APPEAL_GUARDED_CONFIG,
            ROUTES_172,
            {"SWG_DATA_IP": APPEAL_TLS_DATA_IP},
            listing=NFT_LISTING_APPEAL_TLS,
        )
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn(accept, r.rules)
        self.assertNotIn(f"ip daddr {APPEAL_TLS_DATA_IP}/32 tcp dport 8443 accept", r.rules)
        self.assertEqual(r.rules.count("tcp dport 8443 accept"), 1)

    def test_fake_nft_list_strips_slash32_like_real_nft(self):
        """W3-R1 r9: fake nft mirrors real list-chain canonicalization so /32 drift cannot recur."""
        listing_with_slash32 = NFT_LISTING_APPEAL_TLS.replace(
            "ip daddr 10.0.3.15 tcp dport 8443 accept",
            "ip daddr 10.0.3.15/32 tcp dport 8443 accept",
        )
        # Product still installing /32 would verify against a listing that strips it → refuse.
        r = run_entrypoint(
            APPEAL_TLS_NFT_MARKER + APPEAL_GUARDED_CONFIG,
            ROUTES_172,
            {"SWG_DATA_IP": APPEAL_TLS_DATA_IP},
            listing=listing_with_slash32,
        )
        # After the r9 fix, rules_want has no /32 and matches the stripped listing → start OK.
        # Before the fix, rules_want kept /32 and this refused with "cannot verify the egress rules".
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("ip daddr 10.0.3.15 tcp dport 8443 accept", r.rules)

    def test_an_attached_subnet_exempt_from_the_p23_check_is_still_denied_at_connect_time(self):
        r = run_entrypoint(GUARDED_CONFIG, ROUTES_192, {"AMASTAN_E2E_UNGUARDED_SUBNETS": "192.168.16.0/20"})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("192.168.16.0/20", r.rules)

    def test_refuses_without_nft(self):
        self.assert_refused(run_entrypoint(GUARDED_CONFIG, ROUTES_172, without=("nft",)), "nft", "amastan/envoy")

    def test_refuses_when_the_rules_cannot_be_installed(self):
        r = run_entrypoint(GUARDED_CONFIG, ROUTES_172,
                           {"FAKE_NFT_INSTALL_FAIL": "Error: Could not process rule: Operation not permitted"})
        self.assert_refused(r, "NET_ADMIN", "Operation not permitted")

    def test_refuses_when_the_rules_do_not_verify(self):
        for broken in ("\t\tmeta nfproto ipv6 counter packets 0 bytes 0 drop\n",
                       "\t\tip daddr @internal4 meta l4proto 6 counter packets 0 bytes 0 reject with tcp reset\n",
                       "\t\tmeta mark != 0x46303031 accept\n"):
            self.assert_refused(run_entrypoint(GUARDED_CONFIG, ROUTES_172, listing=NFT_LISTING.replace(broken, "")),
                                "verify")
        for missing in ("0.0.0.0/8", "10.0.2.15/32"):
            self.assert_refused(run_entrypoint(GUARDED_CONFIG, ROUTES_172, {"FAKE_NFT_SET_DROP": missing}),
                                "verify", missing)
        # An attached subnet outside the fixed ranges (172.31.2.0/29 would be covered by 172.16.0.0/12).
        self.assert_refused(run_entrypoint(GUARDED_CONFIG, ROUTES_192, {"AMASTAN_E2E_UNGUARDED_SUBNETS": "192.168.16.0/20",
                                                                         "FAKE_NFT_SET_DROP": "192.168.16.0/20"}),
                            "verify", "192.168.16.0/20")

    def test_refuses_when_a_marked_socket_is_not_refused(self):
        r = run_entrypoint(GUARDED_CONFIG, ROUTES_172,
                           {"FAKE_PROBE": "a marked connection to 127.0.0.1:4242 was accepted"})
        self.assert_refused(r, "a marked connection to 127.0.0.1:4242 was accepted")

    def test_refuses_when_the_capability_drop_fails(self):
        self.assert_refused(run_entrypoint(GUARDED_CONFIG, ROUTES_172, {"FAKE_SETPRIV_FAIL": "Operation not permitted"}),
                            "NET_ADMIN")

    def test_refuses_a_dfp_cluster_without_the_mark_also_in_check_only(self):
        configs = {
            "unmarked": GUARDED_CONFIG.replace(MARK_OPTION, ""),
            "no IP_BIND_ADDRESS_NO_PORT": GUARDED_CONFIG.replace(NO_PORT_OPTION, ""),
            "no-port off": GUARDED_CONFIG.replace("name: 24, int_value: 1,", "name: 24, int_value: 0,"),
            "wrong mark": GUARDED_CONFIG.replace("int_value: 1177563185", "int_value: 7"),
            "no dfp cluster": GUARDED_CONFIG.replace("envoy.clusters.dynamic_forward_proxy", "envoy.clusters.static"),
            "a static cluster marked": GUARDED_CONFIG.replace(
                "      type: STRICT_DNS\n", "      type: STRICT_DNS\n      upstream_bind_config:\n"
                "        socket_options:\n" + MARK_OPTION),
        }
        for label, text in configs.items():
            with self.subTest(label):
                self.assert_refused(run_entrypoint(text, ROUTES_172), "egress mark")
                r = run_entrypoint(text, ROUTES_172, args=["--check-only", "{config}"])
                self.assert_refused(r, "egress mark")
                self.assertFalse([ln for ln in r.log if ln.startswith("envoy ")], r.log)
        self.assertEqual(run_entrypoint(GUARDED_CONFIG, ROUTES_172, args=["--check-only", "{config}"]).returncode, 0)


class TrackedConfigSecretCheckTests(unittest.TestCase):
    def run_check(self, config: bytes) -> list[str]:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            path = root / "config/example.json"
            path.parent.mkdir()
            path.write_bytes(config)
            subprocess.run(["git", "-C", str(root), "add", "config/example.json"], check=True)
            return secret_check.find_violations(root)

    def test_planted_fake_jwt_is_detected(self):
        fake_jwt = b'{"value":"eyJhbGciOiJub25lIn0.eyJzdWIiOiJmYWtlIn0.c2lnbmF0dXJl"}'
        self.assertEqual(self.run_check(fake_jwt), ["config/example.json"])

    def test_concrete_classify_value_is_detected(self):
        config = b'{"classify_jwt":"not-a-placeholder"}'
        self.assertEqual(self.run_check(config), ["config/example.json"])

    def test_planted_jwt_shape_is_detected(self):
        fake_jwt = b'{"value":"' + b"eyJ" + b"A" * 9 + b"." + b"B" * 9 + b"." + b"C" * 9 + b'"}'
        self.assertEqual(self.run_check(fake_jwt), ["config/example.json"])

    def test_concrete_policy_bundle_value_is_detected(self):
        config = b'{"policy_bundle":"opaque-policy-data"}'
        self.assertEqual(self.run_check(config), ["config/example.json"])

    def test_placeholder_is_allowed(self):
        config = b'{"classify_jwt":"__AMASTAN_CLASSIFY_JWT__"}'
        self.assertEqual(self.run_check(config), [])


def make_fixture_source(root: Path) -> None:
    config = root / "config/generated"
    config.mkdir(parents=True)
    plugin_config = {
        "classify_jwt": "header.payload.signature",
        "policy_bundle": json.dumps({"suffix_b64": "cG9saWN5"}),
    }
    (config / "wasm_plugin_config.json").write_text(
        json.dumps(plugin_config), encoding="utf-8"
    )


class TlsInspectionEnvoyTests(unittest.TestCase):
    """HTTPS inspection wiring in the appliance Envoy template (envoy-standard)."""

    TEMPLATE = ROOT / "config/envoy-standard.yaml.tmpl"
    ENVOY_IMAGE = (
        "envoyproxy/envoy:v1.30-latest@sha256:"
        "b5cc70f5fe5503858817e897ae1da5d873dc32cbc493790b4e330b8a42c4af9d"
    )

    def setUp(self):
        self.text = self.TEMPLATE.read_text(encoding="utf-8")

    def test_bump_route_precedes_plain_connect_route(self):
        bump = self.text.index("cluster: tls_bump_cluster")
        plain = self.text.index("cluster: dynamic_forward_proxy_cluster\n                            upgrade_configs:\n                              - upgrade_type: CONNECT")
        self.assertLess(bump, plain, "the x-amastan-bump CONNECT route must be matched first")
        self.assertIn("name: x-amastan-bump", self.text)

    def test_inspected_listener_is_locked_to_the_bump_network(self):
        listener = self.text[self.text.index("- name: inspected_listener"):]
        listener = listener[: listener.index("# Inline SMTP")]
        self.assertIn("envoy.filters.network.rbac", listener)
        self.assertIn('address_prefix: "172.31.2.0", prefix_len: 29', listener)
        compose = (ROOT / "compose/community/appliance-services.yml").read_text(encoding="utf-8")
        self.assertIn("subnet: 172.31.2.0/29", compose)
        for header in ("x-amastan-client-ip", "x-amastan-inspected", "x-forwarded-for"):
            self.assertIn(f"- {header}", listener, f"{header} must not reach the site")
        self.assertIn("scheme_to_overwrite: https", listener)
        self.assertIn("__AMASTAN_WASM_PLUGIN_CONFIG__", listener, "inspected requests need the policy filter")

    def test_dns_uses_the_appliance_resolver_only(self):
        """Docker's resolver forwards to the DNS servers set in Setup; a public fallback
        would leak lookups and break internal names."""
        self.assertNotIn("8.8.8.8", self.text)

    def test_dns_waits_for_the_resolver_retry(self):
        """Docker's DNS gives up after 4 s and the appliance resolver answers a lost
        packet on its retry ~5 s later; with Envoy's default 5 s timeout the first
        request to a site got a 503 "DNS resolution failure" (r1.0.6 image test)."""
        blocks = self.text.split("dns_cache_config:")[1:]
        self.assertEqual(len(blocks), 4, "two listeners and two clusters")
        seen = {}
        for block in blocks:
            block = block[: block.index("resolvers:")]
            name = re.search(r"name: (\S+)", block).group(1)
            timeout = re.search(r"dns_query_timeout: (\d+)s", block)
            self.assertIsNotNone(timeout, f"{name}: no dns_query_timeout (Envoy default is 5 s)")
            self.assertGreaterEqual(int(timeout.group(1)), 10, f"{name}: must outlast one resolver retry")
            settings = [ln.strip() for ln in block.splitlines() if ln.strip() and not ln.strip().startswith("#")]
            # Envoy rejects a cache name that is configured twice with different settings.
            self.assertEqual(seen.setdefault(name, settings), settings, f"{name}: filter and cluster differ")
        self.assertEqual(sorted(seen), ["dynamic_forward_proxy_cache", "dynamic_forward_proxy_cache_https"])

    def test_download_scan_lua_is_rendered_into_both_listeners(self):
        cfg = {"classify_jwt": "a.b.c", "file_scan_enabled": True, "file_scan_max_bytes": 1234}
        out = renderer.render_text(ROOT, self.text, cfg, proxy_guard=GUARD)
        self.assertNotIn("__AMASTAN_LUA_FILE_SCAN__", out)
        self.assertNotIn("__PR15_", out)
        self.assertEqual(out.count("local FF_ENABLED = true"), 2)
        self.assertIn('local BEARER = "a.b.c"', out)
        self.assertIn("local MAX_BYTES = 1234", out)
        off = renderer.render_text(ROOT, self.text, {"classify_jwt": "a.b.c"}, proxy_guard=GUARD)
        self.assertEqual(off.count("local FF_ENABLED = false"), 2)
        with self.assertRaises(renderer.RenderError):
            renderer.render_text(ROOT, self.text, {"classify_jwt": "not-a-jwt"}, proxy_guard=GUARD)

    def test_upstream_tls_is_verified(self):
        cluster = self.text[self.text.index("- name: dynamic_forward_proxy_https_cluster"):]
        cluster = cluster[: cluster.index("circuit_breakers")]
        self.assertIn("auto_san_validation: true", cluster)
        self.assertIn("auto_sni: true", cluster)
        self.assertIn("trusted_ca:", cluster)

    def test_upstream_tls_sessions_are_not_shared_between_sites(self):
        """W2-PF5: the forward cluster has one TLS context for every site, and Envoy keeps its sessions per
        context (one by default). The session of the last site was offered to the next one; a CDN resumes it,
        the resumed session carries the first site's certificate, and the name check then fails (503).
        Live proof: tests/scripts/test_https_shared_addresses_live.py."""
        cluster = self.text[self.text.index("- name: dynamic_forward_proxy_https_cluster"):]
        cluster = cluster[: cluster.index("circuit_breakers")]
        tls = cluster[cluster.index("UpstreamTlsContext"):]
        self.assertRegex(tls, r"(?m)^          max_session_keys: 0$")
        # Not fixed by checking less: the chain and the name are still verified, nothing is accepted untrusted.
        self.assertIn("auto_san_validation: true", cluster)
        self.assertIn("filename: /etc/ssl/certs/ca-certificates.crt", tls)
        for weaker in ("trust_chain_verification", "ACCEPT_UNTRUSTED", "match_typed_subject_alt_names",
                       "match_subject_alt_names"):
            self.assertNotIn(weaker, cluster)

    def test_envoy_validates_rendered_template(self):
        """Real Envoy 1.30 accepts the rendered template (skipped without docker/image)."""
        try:
            have = subprocess.run(
                ["docker", "image", "inspect", self.ENVOY_IMAGE], capture_output=True, timeout=30
            ).returncode == 0
        except (OSError, subprocess.TimeoutExpired):
            have = False
        if not have:
            self.skipTest("pinned Envoy image not available locally")
        with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as tmp:
            # The guard ON (Plan 5 Task 9): its filters, routes, drill twins, sink listener and clusters.
            cfg = {"enforce": True, "tls_inspect": True, "file_scan_enabled": True, "classify_jwt": "a.b.c",
                   "ai_guard": {**AiGuardEnvoyTests.ON, "drill_key": "0f" * 32}}
            rendered = renderer.render_text(ROOT, self.text, cfg, guard_template=True, proxy_guard=GUARD)
            self.assertIn("name: ai_drill_sink\n", rendered)
            Path(tmp, "envoy.yaml").write_text(rendered, encoding="utf-8")
            Path(tmp, "dynamic").mkdir()
            Path(tmp, "dynamic", "listeners.yaml").write_text("resources: []\n", encoding="utf-8")
            os.chmod(tmp, 0o755)
            proc = subprocess.run(
                [
                    "docker", "run", "--rm", "--network", "none",
                    "-v", f"{tmp}/envoy.yaml:/etc/envoy/envoy.yaml:ro",
                    "-v", f"{tmp}/dynamic:/etc/envoy/dynamic:ro",
                    "-v", f"{ROOT}/config/my_wasm_filter.wasm:/etc/envoy/my_wasm_filter.wasm:ro",
                    "--entrypoint", "envoy", self.ENVOY_IMAGE, "--mode", "validate", "-c", "/etc/envoy/envoy.yaml",
                ],
                capture_output=True, text=True, timeout=180,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout[-2000:] + proc.stderr[-2000:])


BASE_PLUGIN_CONFIG = {
    "enforce": True,
    "tls_inspect": True,
    "file_scan_enabled": True,
    "classify_jwt": "a.b.c",
}
ENVOY_IMAGE = (
    "envoyproxy/envoy:v1.30-latest@sha256:"
    "b5cc70f5fe5503858817e897ae1da5d873dc32cbc493790b4e330b8a42c4af9d"
)


def _render_named(name: str, plugin_config: dict | None = None, ai=None) -> str:
    cfg = {**(plugin_config or BASE_PLUGIN_CONFIG)}
    if ai is not None:
        cfg["ai_guard"] = ai
    template = (ROOT / "config" / f"{name}.tmpl").read_text(encoding="utf-8")
    return renderer.render_text(ROOT, template, cfg, proxy_guard=GUARD)


def _render_standard(plugin_config: dict) -> str:
    template = (ROOT / "config/envoy-standard.yaml.tmpl").read_text(encoding="utf-8")
    return renderer.render_text(ROOT, template, plugin_config, proxy_guard=GUARD)


def _listener_chunks(out: str, names) -> list[str]:
    """The text of each named static listener, up to the next listener or the clusters."""
    chunks = []
    for name in names:
        start = out.index(f"- name: {name}\n")
        ends = [out.find(m, start + 1) for m in ("\n    - name: ", "\n  clusters:")]
        end = min(e for e in ends if e != -1)
        chunks.append(out[start:end])
    return chunks


def _block(out: str, name: str) -> str:
    """The first list item that starts with ``- name: <name>``, up to its next sibling."""
    lines = out.splitlines()
    start = next(i for i, ln in enumerate(lines) if ln.strip() == f"- name: {name}")
    indent = len(lines[start]) - len(lines[start].lstrip())
    end = start + 1
    while end < len(lines) and (not lines[end].strip() or len(lines[end]) - len(lines[end].lstrip()) > indent):
        end += 1
    return "\n".join(lines[start:end])


def _envoy_validate(config_text: str) -> None:
    try:
        have = subprocess.run(
            ["docker", "image", "inspect", ENVOY_IMAGE], capture_output=True, timeout=30
        ).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        have = False
    if not have:
        raise unittest.SkipTest("pinned Envoy image not available locally")
    with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as tmp:
        Path(tmp, "envoy.yaml").write_text(config_text, encoding="utf-8")
        Path(tmp, "dynamic").mkdir()
        Path(tmp, "dynamic", "listeners.yaml").write_text("resources: []\n", encoding="utf-8")
        os.chmod(tmp, 0o755)
        proc = subprocess.run(
            [
                "docker", "run", "--rm", "--network", "none", "--memory", "1g",
                "-v", f"{tmp}/envoy.yaml:/etc/envoy/envoy.yaml:ro",
                "-v", f"{tmp}/dynamic:/etc/envoy/dynamic:ro",
                "-v", f"{ROOT}/config/my_wasm_filter.wasm:/etc/envoy/my_wasm_filter.wasm:ro",
                "--entrypoint", "envoy", ENVOY_IMAGE, "--mode", "validate", "-c", "/etc/envoy/envoy.yaml",
            ],
            capture_output=True, text=True, timeout=180,
        )
    if proc.returncode != 0:
        raise AssertionError(proc.stdout[-2000:] + proc.stderr[-2000:])


def _doc(out: str) -> dict:
    import yaml
    return yaml.safe_load(out)


def _listener(doc: dict, name: str) -> dict:
    return next(x for x in doc["static_resources"]["listeners"] if x["name"] == name)


def _hcm(doc: dict, name: str) -> dict:
    filters = _listener(doc, name)["filter_chains"][0]["filters"]
    return next(f for f in filters if f["name"] == "envoy.filters.network.http_connection_manager")["typed_config"]


def _vhost_routes(doc: dict, name: str) -> list:
    return _hcm(doc, name)["route_config"]["virtual_hosts"][0]["routes"]


DRILL_MATCH = {"name": "x-amastan-drill", "string_match": {"exact": "ok"}}
DRILL_KEY_HEX = "0f" * 32       # test value (the brief's vector key)


class AiGuardEnvoyTests(unittest.TestCase):
    TEMPLATE = ROOT / "config/envoy-standard.yaml.tmpl"
    ON = {"enabled": True, "workers": 2, "apps": [{"id": "chatgpt", "hosts": ["chatgpt.com"], "fail_mode": "open"}]}

    def render(self, ai):
        return _render_standard({**BASE_PLUGIN_CONFIG, **({"ai_guard": ai} if ai is not None else {})})

    def test_raw_template_is_valid_yaml(self):
        """The AI guard markers are YAML comments, so the raw template still parses."""
        import yaml
        doc = yaml.safe_load(self.TEMPLATE.read_text(encoding="utf-8"))
        self.assertIsInstance(doc, dict)

    def test_off_renders_no_guard_config(self):
        for ai in (None, {"enabled": False, "workers": 2, "apps": []}, {"enabled": True, "workers": 2, "apps": []}):
            out = self.render(ai)
            for word in ("filters.http.ext_proc", "ExternalProcessor", "amastan.ai_guard", "ai_guard_cluster", "/run/ai-guard", "__AMASTAN_AI_GUARD_"):
                self.assertNotIn(word, out)

    def test_on_puts_both_filters_between_wasm_and_lua_on_both_listeners(self):
        out = self.render(self.ON)
        self.assertEqual(out.count("name: amastan.ai_guard.open\n"), 2)
        self.assertEqual(out.count("name: amastan.ai_guard.closed\n"), 2)
        for chunk in _listener_chunks(out, ("http_listener", "inspected_listener")):
            order = [chunk.index(k) for k in (
                "- name: envoy.filters.http.wasm", "- name: amastan.ai_guard.open",
                "- name: amastan.ai_guard.closed", "- name: envoy.filters.http.lua",
                "- name: envoy.filters.http.router")]
            self.assertEqual(order, sorted(order))

    def test_on_fail_modes_and_timeout(self):
        out = self.render(self.ON)
        self.assertIn("failure_mode_allow: true", _block(out, "amastan.ai_guard.open"))
        self.assertIn("failure_mode_allow: false", _block(out, "amastan.ai_guard.closed"))
        self.assertEqual(out.count("message_timeout: 1s"), 4)

    def test_guard_routes_come_after_connect_and_before_catch_all(self):
        chunk = _listener_chunks(self.render(self.ON), ("http_listener",))[0]
        self.assertLess(chunk.index("cluster: tls_bump_cluster"), chunk.index("name: x-amastan-ai-fail"))
        self.assertLess(chunk.index("name: x-amastan-ai-app\n"), chunk.index("# 2. Standard match for regular HTTP requests"))

    def test_routes_are_split_by_size_in_the_ruled_order(self):
        for chunk in _listener_chunks(self.render(self.ON), ("http_listener", "inspected_listener")):
            routes = chunk.split("- match:\n")[1:]
            tagged = [r for r in routes if "amastan.ai_guard." in r and "typed_per_filter_config" in r
                      and "ExtProcPerRoute" in r and "disabled" not in r and "name: x-amastan-drill" not in r]
            self.assertEqual(len(tagged), 4)
            kinds = [
                (("closed" if "exact: closed" in r else "open"), "name: content-length" in r)
                for r in tagged
            ]
            self.assertEqual(kinds, [("closed", True), ("closed", False), ("open", True), ("open", False)])
            for r in tagged:
                if "name: content-length" in r:
                    self.assertIn("regex: ^[0-9]{1,6}$", r)
                    self.assertIn("request_body_mode: BUFFERED\n", r)
                    self.assertIn("response_header_mode: SKIP", r)
                else:
                    self.assertIn("overrides: {}", r)
        out = self.render(self.ON)
        self.assertNotIn("per_request_buffer_limit_bytes", out)

    def test_route_clusters_match_the_listener(self):
        http, insp = _listener_chunks(self.render(self.ON), ("http_listener", "inspected_listener"))
        # W3-E F-164: +1 catch-all on the appeal_host vhost (exemption host) in addition to domains:["*"].
        self.assertEqual(http.count("cluster: dynamic_forward_proxy_cluster"), 4 + 1 + 1 + 1)  # guard x4, CONNECT, * catch-all, appeal_host catch-all
        self.assertEqual(insp.count("cluster: dynamic_forward_proxy_https_cluster"), 4 + 1 + 1)  # guard x4, * catch-all, appeal_host catch-all

    def test_vhosts_disable_the_guard_by_default(self):
        out = self.render(self.ON)
        for chunk in _listener_chunks(out, ("http_listener", "inspected_listener")):
            vhost = chunk[chunk.index("virtual_hosts:"):chunk.index("routes:")]
            self.assertEqual(vhost.count("disabled: true"), 2)

    def test_cluster_has_health_check_and_one_socket_per_worker(self):
        out = self.render({**self.ON, "workers": 3})
        cluster = _block(out, "ai_guard_cluster")
        self.assertIn("no_traffic_interval: 2s", cluster)
        self.assertIn("grpc_health_check: {}", cluster)
        self.assertEqual([f"guard-{i}.sock" in out for i in range(4)], [True, True, True, False])

    def test_cluster_never_panic_routes_to_a_guard_that_is_not_serving(self):
        """Task 4b: with no healthy worker Envoy must not fall back to all of them (default panic threshold 50%):
        a NOT_SERVING (no policy) or down worker gets no request, and the route's failure mode applies."""
        cluster = next(c for c in _doc(self.render(self.ON))["static_resources"]["clusters"]
                       if c["name"] == "ai_guard_cluster")
        self.assertEqual(cluster["common_lb_config"], {"healthy_panic_threshold": {"value": 0}})

    def test_bad_worker_count(self):
        for w in (0, 9, "2; evil", True, 2.0, None):
            with self.assertRaises(renderer.RenderError):
                self.render({**self.ON, "workers": w})

    def test_tag_headers_are_removed_before_the_upstream(self):
        for chunk in _listener_chunks(self.render(None), ("http_listener", "inspected_listener")):
            for h in ("x-amastan-ai-app", "x-amastan-ai-fail", "x-amastan-client-ip"):
                self.assertIn(f"- {h}", chunk)
        http = _listener_chunks(self.render(None), ("http_listener",))[0]
        for h in ("x-amastan-inspected", "x-amastan-bump"):
            self.assertIn(f"- {h}", http)

    def test_other_templates_are_untouched(self):
        for name in ("envoy.yaml", "envoy-a.yaml", "envoy-b.yaml"):
            # The only difference allowed is the ai_guard key inside the Wasm plugin JSON.
            on = _render_named(name, ai=self.ON)
            fragment = ',"ai_guard":' + json.dumps(self.ON, separators=(",", ":"))
            self.assertIn(fragment, on)
            self.assertEqual(on.replace(fragment, ""), _render_named(name, ai=None))

    def test_other_templates_with_the_guard_off_render_unchanged(self):
        for name in ("envoy.yaml", "envoy-a.yaml", "envoy-b.yaml"):
            for off in ({"enabled": False, "workers": 2, "apps": []}, {"enabled": True, "workers": 2, "apps": []}):
                fragment = ',"ai_guard":' + json.dumps(off, separators=(",", ":"))
                rendered = _render_named(name, ai=off)
                self.assertIn(fragment, rendered)
                self.assertEqual(rendered.replace(fragment, ""), _render_named(name, ai=None))

    def test_enabled_guard_into_a_guard_template_without_its_placeholders_is_refused(self):
        """Defence in depth: the guard's template losing a placeholder must not drop the guard silently."""
        template = self.TEMPLATE.read_text(encoding="utf-8")
        cfg = {**BASE_PLUGIN_CONFIG, "ai_guard": self.ON}
        for placeholder in (*renderer.AI_PLACEHOLDERS, None):
            broken = template.replace(placeholder, "") if placeholder else "\n".join(
                ln for ln in template.splitlines() if "__AMASTAN_AI_GUARD_" not in ln)
            with self.assertRaises(renderer.RenderError, msg=placeholder):
                renderer.render_text(ROOT, broken, cfg, guard_template=True, proxy_guard=GUARD)
            off = {**BASE_PLUGIN_CONFIG, "ai_guard": {"enabled": False, "workers": 2, "apps": []}}
            renderer.render_text(ROOT, broken, off, guard_template=True, proxy_guard=GUARD)     # guard off: nothing to lose

    def test_render_refuses_an_enabled_guard_when_the_standard_template_lost_its_placeholders(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            make_fixture(root)                 # fixture templates carry no AI placeholders
            src = root / "config/generated/wasm_plugin_config.json"
            cfg = json.loads(src.read_text(encoding="utf-8"))
            src.write_text(json.dumps({**cfg, "ai_guard": self.ON}), encoding="utf-8")
            with self.assertRaises(renderer.RenderError) as err:
                renderer.render(root, resolv_conf=root / "absent", host_addresses=[], docker_gateway_addresses=[])
            self.assertIn("envoy-standard.yaml", str(err.exception))
            src.write_text(json.dumps({**cfg, "ai_guard": {**self.ON, "enabled": False}}), encoding="utf-8")
            self.assertEqual(len(renderer.render(root, resolv_conf=root / "absent", host_addresses=[], docker_gateway_addresses=[])), 4)

    def test_only_the_guard_template_carries_the_drill_key(self):
        """Row 35 (M3): the HA templates (envoy.yaml, envoy-a, envoy-b) never route to the drill sink: their
        rendered files do not carry ai_guard.drill_key; envoy-standard does."""
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            make_fixture(root)
            src = root / "config/generated/wasm_plugin_config.json"
            cfg = json.loads(src.read_text(encoding="utf-8"))
            src.write_text(json.dumps({**cfg, "ai_guard": {**self.ON, "enabled": False, "drill_key": DRILL_KEY_HEX}}),
                           encoding="utf-8")
            outputs = {p.name: p.read_text(encoding="utf-8") for p in renderer.render(root, resolv_conf=root / "absent", host_addresses=[], docker_gateway_addresses=[])}
            self.assertEqual(set(outputs), set(renderer.CONFIGS))
            for name, text in outputs.items():
                if name in renderer.AI_GUARD_TEMPLATES:
                    self.assertIn(DRILL_KEY_HEX, text, name)
                else:
                    self.assertNotIn(DRILL_KEY_HEX, text, name)
                    self.assertNotIn("drill_key", text, name)
                    self.assertIn('"ai_guard":{', text, name)          # the rest of the guard key stays

    def test_entrypoint_refuses_an_unrendered_guard_placeholder(self):
        with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as tmp:
            cfg = Path(tmp, "envoy.yaml")
            cfg.write_text("x: __AMASTAN_AI_GUARD_FILTERS__\n", encoding="utf-8")
            proc = subprocess.run(
                ["bash", str(ROOT / "scripts/runtime/envoy-entrypoint.sh"), "--check-only", str(cfg)],
                capture_output=True, text=True, timeout=30,
            )
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("AI guard placeholder", proc.stderr)

    # ---- Plan 5 Task 9: the leak drill (drill twin routes, loopback sink)

    def test_on_renders_a_drill_twin_before_each_guard_route(self):
        doc = _doc(self.render({**self.ON, "drill_key": DRILL_KEY_HEX}))
        for name, cluster in (("http_listener", "dynamic_forward_proxy_cluster"),
                              ("inspected_listener", "dynamic_forward_proxy_https_cluster")):
            routes = _vhost_routes(doc, name)
            guarded = [r for r in routes if any(k.startswith("amastan.ai_guard.") for k in r.get("typed_per_filter_config", {}))]
            self.assertEqual(len(guarded), 8, name)
            twins, guards = guarded[0::2], guarded[1::2]
            for twin, guard in zip(twins, guards):
                self.assertEqual(routes.index(twin) + 1, routes.index(guard), f"{name}: the twin sits just before its route")
                self.assertNotIn(DRILL_MATCH, guard["match"]["headers"])
                self.assertEqual(twin["match"], {**guard["match"], "headers": [*guard["match"]["headers"], DRILL_MATCH]})
                self.assertEqual(twin["typed_per_filter_config"], {**guard["typed_per_filter_config"], guard_mod.RESOLVED_FILTER: {
                    "@type": "type.googleapis.com/envoy.extensions.filters.http.rbac.v3.RBACPerRoute"}})
                self.assertEqual(twin["route"], {"cluster": "ai_drill_sink_cluster", "timeout": "5s"})
                self.assertEqual(guard["route"]["cluster"], cluster)
            kinds = [("closed" if any(h["name"] == "x-amastan-ai-fail" for h in g["match"]["headers"]) else "open",
                      any(h["name"] == "content-length" for h in g["match"]["headers"])) for g in guards]
            self.assertEqual(kinds, [("closed", True), ("closed", False), ("open", True), ("open", False)])
            to_sink = [r for r in routes if r.get("route", {}).get("cluster") == "ai_drill_sink_cluster"]
            self.assertEqual(to_sink, twins, f"{name}: only the twins reach the sink")
            self.assertTrue(all(DRILL_MATCH in r["match"]["headers"] for r in to_sink))

    def test_the_drill_sink_is_loopback_only(self):
        doc = _doc(self.render(self.ON))
        sink = _listener(doc, "ai_drill_sink")
        self.assertEqual(sink["address"], {"socket_address": {"address": "127.0.0.1", "port_value": 10099}})
        self.assertNotIn("listener_filters", sink)
        self.assertEqual(len(sink["filter_chains"]), 1)
        self.assertEqual([f["name"] for f in sink["filter_chains"][0]["filters"]],
                         ["envoy.filters.network.http_connection_manager"])
        hcm = _hcm(doc, "ai_drill_sink")
        self.assertEqual(hcm["stat_prefix"], "ai_drill_sink")
        vhosts = hcm["route_config"]["virtual_hosts"]
        self.assertEqual(len(vhosts), 1)
        self.assertEqual(vhosts[0]["routes"], [{"match": {"prefix": "/"}, "direct_response": {
            "status": 200, "body": {"inline_string": "amastan-drill-sink"}}}])
        self.assertEqual([f["name"] for f in hcm["http_filters"]], ["envoy.filters.http.router"])
        cluster = next(c for c in doc["static_resources"]["clusters"] if c["name"] == "ai_drill_sink_cluster")
        self.assertEqual(cluster["type"], "STATIC")
        eps = [e["endpoint"]["address"]["socket_address"] for le in cluster["load_assignment"]["endpoints"]
               for e in le["lb_endpoints"]]
        self.assertEqual(eps, [{"address": "127.0.0.1", "port_value": 10099}])
        # Nothing else listens on or sends to the sink port.
        other = [x for x in doc["static_resources"]["listeners"] if x["name"] != "ai_drill_sink"]
        self.assertNotIn("10099", json.dumps(other))

    def test_off_renders_no_drill_config(self):
        offs = (None, {"enabled": False, "workers": 2, "apps": []}, {"enabled": True, "workers": 2, "apps": []},
                {"enabled": False, "workers": 2, "apps": [], "drill_key": DRILL_KEY_HEX})
        for ai in offs:
            out = self.render(ai)
            for word in ("ai_drill_sink", "10099", "amastan-drill-sink", "name: x-amastan-drill", "__AMASTAN_AI_GUARD_LISTENERS__"):
                self.assertNotIn(word, out, ai)
            doc = _doc(out)
            # W3-E r2: sidecar_classify_retry_listener sits before smtp (F-026 classify retry hop).
            self.assertEqual([x["name"] for x in doc["static_resources"]["listeners"]],
                             ["envoy_admin_readonly", "http_listener", "inspected_listener",
                              "sidecar_classify_retry_listener", "smtp_inline_ingress"])
            for name in ("http_listener", "inspected_listener"):
                for r in _vhost_routes(doc, name):
                    self.assertNotIn(DRILL_MATCH, r["match"].get("headers", []), ai)

    def test_drill_headers_never_reach_the_site(self):
        for ai in (None, {"enabled": False, "workers": 2, "apps": []}, {**self.ON, "drill_key": DRILL_KEY_HEX}):
            doc = _doc(self.render(ai))
            for name in ("http_listener", "inspected_listener"):
                remove = _hcm(doc, name)["route_config"]["request_headers_to_remove"]
                for h in ("x-amastan-drill", "amastan-drill"):
                    self.assertIn(h, remove, f"{name} ({ai}): {h} must not reach the site")
        raw = self.TEMPLATE.read_text(encoding="utf-8")
        self.assertEqual(raw.count("request_headers_to_remove:"), 2)
        for h in ("x-amastan-drill", "amastan-drill"):
            self.assertEqual(raw.count(f"- {h}\n"), 2, h)

    def test_envoy_accepts_the_rendered_config(self):
        _envoy_validate(self.render(self.ON))

    def test_envoy_accepts_the_config_with_the_guard_off(self):
        _envoy_validate(self.render(None))


# W5F-REV (B10): the always-empty CRL that inspected leaves name in their CRL Distribution Point
# (docs/design/w5f-bump-revocation.md §3.5 item 1, §6.1). Test addresses only (RFC 5737).
CRL_DATA_IP = "192.0.2.79"
CRL_MGMT_IP = "198.51.100.78"
CRL_CLUSTER = "tls_bump_crl_cluster"
CRL_PLACEHOLDER = "__AMASTAN_INSPECTION_CRL_ROUTE__"
GUARD_DATA = {**GUARD, "appliance_addresses": [CRL_MGMT_IP, CRL_DATA_IP], "appeal_tls_connect_address": CRL_DATA_IP}
_EXT_PROC_OFF = {"@type": "type.googleapis.com/envoy.extensions.filters.http.ext_proc.v3.ExtProcPerRoute",
                 "disabled": True}
_RBAC_OFF = {"@type": "type.googleapis.com/envoy.extensions.filters.http.rbac.v3.RBACPerRoute"}


def _vhosts(doc: dict, listener: str) -> dict:
    return {v["name"]: v for v in _hcm(doc, listener)["route_config"]["virtual_hosts"]}


def _to_crl(routes: list) -> list:
    return [r for r in routes if r.get("route", {}).get("cluster") == CRL_CLUSTER]


class InspectionCrlRouteTests(unittest.TestCase):
    """GET/HEAD /amastan/pki/<key id>.crl on the data address, data :80 only, to the bump's health listener."""

    TEMPLATE = ROOT / "config/envoy-standard.yaml.tmpl"
    KEY = "0123456789abcdef"

    def render(self, ai=None, guard=GUARD_DATA, name="envoy-standard.yaml", template=None):
        cfg = {**BASE_PLUGIN_CONFIG, "appeal_bypass_host": CRL_DATA_IP}
        if ai is not None:
            cfg["ai_guard"] = ai
        text = template if template is not None else (ROOT / "config" / f"{name}.tmpl").read_text(encoding="utf-8")
        return renderer.render_text(ROOT, text, cfg, guard_template=name in renderer.AI_GUARD_TEMPLATES,
                                    proxy_guard=guard)

    def crl_route(self, out: str, vhost: str) -> dict:
        routes = _to_crl(_vhosts(_doc(out), "http_listener")[vhost]["routes"])
        self.assertEqual(len(routes), 1, f"{vhost}: one CRL route")
        return routes[0]

    def test_path_regex_is_the_shared_constant(self):
        self.assertEqual(renderer.INSPECTION_CRL_PATH_REGEX, r"^/amastan/pki/[0-9a-f]{16,}\.crl$")

    def test_route_in_both_http_listener_vhosts(self):
        out = self.render()
        backend, appeal = self.crl_route(out, "backend"), self.crl_route(out, "appeal_host")
        self.assertEqual(backend, appeal, "the same block in both vhosts")
        path_regex = {"regex": renderer.INSPECTION_CRL_PATH_REGEX}
        self.assertEqual(set(backend["match"]), {"safe_regex", "headers"})
        self.assertEqual(backend["match"]["safe_regex"], path_regex)
        self.assertEqual(backend["match"]["headers"], [
            {"name": ":authority", "string_match": {"safe_regex": {"regex": r"^192\.0\.2\.79(:80)?$"}}},
            {"name": ":method", "string_match": {"safe_regex": {"regex": "^(GET|HEAD)$"}}},
            {"name": ":path", "string_match": {"safe_regex": path_regex}},
        ])
        # 1 s, no retry_policy, no upgrade, a fixed cluster (never the forward proxy).
        self.assertEqual(backend["route"], {"cluster": CRL_CLUSTER, "timeout": "1s"})
        for name, vhost in _vhosts(_doc(out), "http_listener").items():
            self.assertNotIn("retry_policy", vhost, name)

    def test_cluster_is_the_bump_health_listener(self):
        clusters = [c for c in _doc(self.render())["static_resources"]["clusters"] if c["name"] == CRL_CLUSTER]
        self.assertEqual(len(clusters), 1)
        cluster = clusters[0]
        self.assertEqual(cluster["connect_timeout"], "1s")
        self.assertEqual(cluster["type"], "STRICT_DNS")
        eps = [e["endpoint"]["address"]["socket_address"] for le in cluster["load_assignment"]["endpoints"]
               for e in le["lb_endpoints"]]
        self.assertEqual(eps, [{"address": "tls-bump", "port_value": 8445}])
        # Plain HTTP (no PROXY header, no TLS), not a forward-proxy cluster, no egress mark.
        for key in ("transport_socket", "cluster_type", "upstream_bind_config"):
            self.assertNotIn(key, cluster)

    def test_guards_off_on_the_route_and_ai_guard_off_when_on(self):
        guards = {"amastan.proxy_dest_guard.authority": _RBAC_OFF, "amastan.proxy_dest_guard.resolved": _RBAC_OFF}
        for ai, expected in ((None, guards),
                             (AiGuardEnvoyTests.ON, {**guards, "amastan.ai_guard.open": _EXT_PROC_OFF,
                                                     "amastan.ai_guard.closed": _EXT_PROC_OFF})):
            out = self.render(ai=ai)
            filters = {f["name"] for f in _hcm(_doc(out), "http_listener")["http_filters"]}
            for vhost in ("backend", "appeal_host"):
                per_filter = self.crl_route(out, vhost)["typed_per_filter_config"]
                self.assertEqual(per_filter, expected, f"{vhost} ai={ai}")
                self.assertLessEqual(set(per_filter), filters, "only filters that exist on http_listener")
            # Wasm and the download scan stay on (F-160 strip; Lua skips application/pkix-crl).
            self.assertIn("envoy.filters.http.wasm", filters)
            self.assertIn("envoy.filters.http.lua", filters)

    def test_rendered_match_negatives(self):
        route = self.crl_route(self.render(), "backend")
        headers = {h["name"]: h["string_match"]["safe_regex"]["regex"] for h in route["match"]["headers"]}
        authority, method, path = headers[":authority"], headers[":method"], route["match"]["safe_regex"]["regex"]

        def ok(regex, value):        # Envoy safe_regex is an RE2 full match
            return re.fullmatch(regex, value) is not None

        for good in (CRL_DATA_IP, f"{CRL_DATA_IP}:80"):
            self.assertTrue(ok(authority, good), good)
        for bad in (f"{CRL_DATA_IP}.", f"{CRL_DATA_IP}.:80", f"{CRL_DATA_IP}:8080", f"{CRL_DATA_IP}:080",
                    f"{CRL_DATA_IP}:", f"{CRL_DATA_IP}:8", f"[::ffff:{CRL_DATA_IP}]", f"[::ffff:{CRL_DATA_IP}]:80",
                    "192.0.2.7", "192.0.2.790", "192x0x2x79", "192.0.2.80", CRL_MGMT_IP, f"{CRL_MGMT_IP}:80",
                    "example.com", ""):
            self.assertFalse(ok(authority, bad), bad)
        k = self.KEY
        for good in (f"/amastan/pki/{k}.crl", f"/amastan/pki/{'a' * 128}.crl", f"/amastan/pki/{'a' * 129}.crl",
                     f"/amastan/pki/{'0' * 16}.crl"):
            self.assertTrue(ok(path, good), good)
        for bad in (f"/amastan/pki/../{k}.crl", f"/amastan/pki/{k}/../{k}.crl", f"/amastan/pki/..{k}.crl",
                    f"/amastan/pki/%2e%2e/{k}.crl", f"/amastan/pki/{k}%2ecrl", f"/amastan/pki/{k.upper()}.crl",
                    f"/amastan/pki/{k}.CRL", f"/amastan/pki/{k}.crl/x", f"/amastan/pki/{k}.crl/",
                    f"/amastan/pki/{k}", f"/amastan/pki/{k}.", f"/amastan/pki/{'a' * 15}.crl",
                    f"//amastan/pki/{k}.crl", f"/x/amastan/pki/{k}.crl",
                    f"/amastan/pki/{k}.crl\n", "/amastan/pki/.crl", "/"):
            self.assertFalse(ok(path, bad), bad)
            self.assertFalse(ok(headers[":path"], bad), bad)
        for good in ("GET", "HEAD"):
            self.assertTrue(ok(method, good), good)
        for bad in ("POST", "PUT", "CONNECT", "DELETE", "OPTIONS", "PATCH", "get", "GETX", "XGET", ""):
            self.assertFalse(ok(method, bad), bad)
        dfp = {c["name"] for c in _doc(self.render())["static_resources"]["clusters"] if "cluster_type" in c}
        self.assertEqual(route["route"]["cluster"], CRL_CLUSTER)
        self.assertNotIn(CRL_CLUSTER, dfp)
        self.assertIn("dynamic_forward_proxy_cluster", dfp)

    def test_a_query_string_is_refused(self):
        """Envoy's path match drops the query; the :path header keeps it. The Wasm exception refuses any
        query, so the route must too (CTO addition to the brief)."""
        hex40 = "0123456789abcdef0123456789abcdef01234567"
        for vhost in ("backend", "appeal_host"):
            route = self.crl_route(self.render(), vhost)
            on_path = [h for h in route["match"]["headers"] if h["name"] == ":path"]
            self.assertEqual(len(on_path), 1, vhost)
            self.assertNotIn("invert_match", on_path[0])
            regex = on_path[0]["string_match"]["safe_regex"]["regex"]
            self.assertEqual(regex, renderer.INSPECTION_CRL_PATH_REGEX)
            self.assertIsNotNone(re.fullmatch(regex, f"/amastan/pki/{hex40}.crl"))
            for bad in (f"/amastan/pki/{hex40}.crl?x", f"/amastan/pki/{hex40}.crl?", f"/amastan/pki/{hex40}.crl#x",
                        f"/amastan/pki/{hex40}.crl?a=b&c"):
                self.assertIsNone(re.fullmatch(regex, bad), bad)

    def test_no_re2_program_size_override(self):
        """The shared regex fits Envoy's default RE2 program-size limit, so no deprecated per-regex google_re2 cap and
        no global re2.max_program_size runtime are rendered (a bounded {16,128} measured 376 > 100 on Envoy 1.30)."""
        out = self.render(ai=AiGuardEnvoyTests.ON)
        for word in ("google_re2", "max_program_size", "layered_runtime", "re2.max_program_size"):
            self.assertNotIn(word, out)

    def test_route_precedes_the_catch_alls_and_nothing_before_it_takes_a_get(self):
        doc = _doc(self.render(ai=AiGuardEnvoyTests.ON))
        for name, vhost in _vhosts(doc, "http_listener").items():
            routes = vhost["routes"]
            i = routes.index(_to_crl(routes)[0])
            for earlier in routes[:i]:
                m = earlier["match"]
                self.assertTrue("connect_matcher" in m or m.get("path") == "/appeal" or m.get("prefix") == "/appeal",
                                f"{name}: {m} sits before the CRL route")
            first_slash = next(j for j, r in enumerate(routes) if r["match"].get("prefix") == "/")
            self.assertLess(i, first_slash, name)

    def test_route_only_on_http_listener_of_the_bump_template(self):
        for ai in (None, AiGuardEnvoyTests.ON):
            doc = _doc(self.render(ai=ai))
            routes = [r for x in doc["static_resources"]["listeners"] if x["name"] != "http_listener"
                      for f in x["filter_chains"][0]["filters"] if f["name"].endswith("http_connection_manager")
                      for v in f["typed_config"].get("route_config", {}).get("virtual_hosts", []) for r in v["routes"]]
            self.assertEqual(_to_crl(routes), [], "no other listener routes to the bump's CRL")
            self.assertNotIn("/amastan/pki", json.dumps(_listener(doc, "inspected_listener")))
            self.assertNotIn(CRL_CLUSTER, json.dumps(_listener(doc, "inspected_listener")))
        for name in ("envoy.yaml", "envoy-a.yaml", "envoy-b.yaml"):
            out = self.render(name=name)
            for word in ("/amastan/pki", CRL_CLUSTER, CRL_PLACEHOLDER):
                self.assertNotIn(word, out, name)

    def test_no_data_address_renders_no_route(self):
        bad = ("", "0.0.0.0", "127.0.0.1", "192.0.2.79.", "192.0.2.079", "192.0.2.79/24", "::ffff:192.0.2.79",
               "192.0.2.79|.*", " ")
        guards = [GUARD] + [{**GUARD_DATA, "appeal_tls_connect_address": v} for v in bad]
        for guard in guards:
            out = self.render(guard=guard)
            self.assertNotIn(renderer.INSPECTION_CRL_PATH_REGEX, out, guard)     # (the template comment names the path)
            self.assertNotIn(CRL_PLACEHOLDER, out, guard)
            for vhost in _vhosts(_doc(out), "http_listener").values():
                self.assertEqual(_to_crl(vhost["routes"]), [], guard)

    def test_dfp_route_counts_unchanged(self):
        for ai in (None, AiGuardEnvoyTests.ON):
            on = _listener_chunks(self.render(ai=ai), ("http_listener", "inspected_listener"))
            off = _listener_chunks(self.render(ai=ai, guard=GUARD), ("http_listener", "inspected_listener"))
            for cluster, a, b in zip(("dynamic_forward_proxy_cluster", "dynamic_forward_proxy_https_cluster"), on, off):
                self.assertEqual(a.count(f"cluster: {cluster}"), b.count(f"cluster: {cluster}"), ai)
        http, insp = _listener_chunks(self.render(ai=AiGuardEnvoyTests.ON), ("http_listener", "inspected_listener"))
        self.assertEqual(http.count("cluster: dynamic_forward_proxy_cluster"), 4 + 1 + 1 + 1)
        self.assertEqual(insp.count("cluster: dynamic_forward_proxy_https_cluster"), 4 + 1 + 1)

    def test_a_placeholder_left_unreplaced_fails_the_render(self):
        template = self.TEMPLATE.read_text(encoding="utf-8")
        marker = f"# {CRL_PLACEHOLDER}"
        self.assertEqual([ln.strip() for ln in template.splitlines()].count(marker), 2, "one per http_listener vhost")
        broken = {
            "one lost": template.replace(marker, "#", 1),
            "both lost": template.replace(marker, "#"),
            "a third": template.replace(marker, f"{marker}\n                        {marker}", 1),
            "not alone": template.replace('domains: ["*"]', f'domains: ["*"]  {marker}', 1),
        }
        for why, text in broken.items():
            for guard in (GUARD_DATA, GUARD):
                with self.assertRaisesRegex(renderer.RenderError, CRL_PLACEHOLDER, msg=why):
                    self.render(guard=guard, template=text)
        # A template without the TLS bump must not carry it (the same template renders without the line).
        cfg = {"classify_jwt": "a.b.c"}
        renderer.render_text(ROOT, FIXTURE_TEMPLATE, cfg, proxy_guard=GUARD_DATA)
        no_bump = FIXTURE_TEMPLATE.replace("  clusters:\n", f"  clusters:\n    {marker}\n")
        with self.assertRaisesRegex(renderer.RenderError, CRL_PLACEHOLDER):
            renderer.render_text(ROOT, no_bump, cfg, proxy_guard=GUARD_DATA)

    def test_envoy_accepts_the_config_with_the_route(self):
        for ai in (None, {**AiGuardEnvoyTests.ON, "drill_key": DRILL_KEY_HEX}):
            out = self.render(ai=ai)
            self.crl_route(out, "backend")          # not vacuous: the route is there
            self.crl_route(out, "appeal_host")
            _envoy_validate(out)


class DownloadScanEveryTemplateTests(unittest.TestCase):
    """BE-03 (hunt P1): download scanning (fn_13) on every edition's Envoy, not envoy-standard only.

    The HA layout runs envoy-a / envoy-b (docker-compose.yml) and the single-node profile runs
    envoy.yaml; before this fix only envoy-standard carried the Lua hook, so HA showed
    "Scanner ready" and never scanned a download.
    """

    LUA = "envoy.filters.http.lua"
    WASM = "envoy.filters.http.wasm"
    DFP = "envoy.filters.http.dynamic_forward_proxy"

    def _forward_proxy_listeners(self, doc: dict) -> dict:
        """listener name -> http filter names, for every static listener that forward-proxies."""
        out = {}
        for listener in doc["static_resources"]["listeners"]:
            for chain in listener.get("filter_chains") or []:
                for f in chain.get("filters") or []:
                    if f.get("name") != "envoy.filters.network.http_connection_manager":
                        continue
                    names = [h["name"] for h in f["typed_config"].get("http_filters") or []]
                    if self.DFP in names:
                        out[listener["name"]] = names
        return out

    def test_every_template_carries_the_hook_alone_on_its_line(self):
        for name in renderer.CONFIGS:
            lines = [ln.strip() for ln in (ROOT / "config" / f"{name}.tmpl").read_text(encoding="utf-8").splitlines()]
            with self.subTest(template=name):
                self.assertIn(renderer.LUA_SCAN_PLACEHOLDER, lines, f"{name}: no download-scan hook")

    def test_hook_sits_after_wasm_and_right_before_the_forward_proxy(self):
        for name in renderer.CONFIGS:
            with self.subTest(template=name):
                out = _render_named(name)
                self.assertNotIn(renderer.LUA_SCAN_PLACEHOLDER, out)
                self.assertNotIn("__PR15_", out)
                listeners = self._forward_proxy_listeners(_doc(out))
                self.assertTrue(listeners, f"{name}: no forward-proxy listener found")
                for listener, names in listeners.items():
                    self.assertIn(self.LUA, names, f"{name}/{listener}: downloads are never scanned")
                    lua, dfp = names.index(self.LUA), names.index(self.DFP)
                    self.assertEqual(lua, dfp - 1, f"{name}/{listener}: Lua must sit right before the forward proxy")
                    self.assertLess(names.index(self.WASM), lua, f"{name}/{listener}: Lua must follow the Wasm filter")
                self.assertEqual(out.count("local FF_ENABLED = true"), len(listeners), name)

    def test_hook_follows_the_edition_flag(self):
        for name in renderer.CONFIGS:
            with self.subTest(template=name):
                off = _render_named(name, {**BASE_PLUGIN_CONFIG, "file_scan_enabled": False})
                n = len(self._forward_proxy_listeners(_doc(off)))
                self.assertTrue(n, name)
                self.assertEqual(off.count("local FF_ENABLED = false"), n, name)
                self.assertNotIn("local FF_ENABLED = true", off, name)

    def test_cluster_the_lua_calls_exists_in_every_template(self):
        lua_src = (ROOT / renderer.LUA_SCAN_SOURCE).read_text(encoding="utf-8")
        called = set(re.findall(r'httpCall\(\s*"([^"]+)"', lua_src))
        self.assertTrue(called, "Lua source moved? no httpCall cluster found")
        for name in renderer.CONFIGS:
            with self.subTest(template=name):
                clusters = {c["name"] for c in _doc(_render_named(name))["static_resources"]["clusters"]}
                self.assertFalse(called - clusters, f"{name}: Lua calls undefined cluster(s) {called - clusters}")

    def test_envoy_accepts_every_rendered_template(self):
        for name in renderer.CONFIGS:
            for enabled in (True, False):
                with self.subTest(template=name, file_scan_enabled=enabled):
                    _envoy_validate(_render_named(name, {**BASE_PLUGIN_CONFIG, "file_scan_enabled": enabled}))

    def test_ha_sidecars_default_to_the_registry_filescan_flag(self):
        """The Lua is armed only when the sidecar's FF_FILE_SCAN_ENABLED is on (wasm_bundle.py). The
        registry turns filescan on for HA with FF_FILE_SCAN_ENABLED=1, but resolve_modules.py exports
        flags_on only when the operator names modules, so the HA compose default is what HA runs."""
        import yaml

        registry = yaml.safe_load((ROOT / "config/modules/registry.yaml").read_text(encoding="utf-8"))["modules"]
        spec = registry["filescan"]
        self.assertIn(str(spec["default"]["ha"]).lower(), ("on", "true"))
        self.assertEqual(str(spec["flags_on"]["FF_FILE_SCAN_ENABLED"]), "1")
        text = (ROOT / "docker-compose.lab-appliance.yml").read_text(encoding="utf-8")
        defaults = re.findall(r"^\s*- FF_FILE_SCAN_ENABLED=\$\{FF_FILE_SCAN_ENABLED:-([^}]*)\}\s*$", text, re.M)
        self.assertEqual(len(defaults), 4, "sidecar-a..d each set FF_FILE_SCAN_ENABLED")
        for value in defaults:
            self.assertIn(value.strip().lower(), ("1", "true", "yes"),
                          "HA sidecars must default FF_FILE_SCAN_ENABLED on (registry filescan ha: on)")


if __name__ == "__main__":
    unittest.main()
