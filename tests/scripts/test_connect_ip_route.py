"""F-084 (W2-A): an IP-literal CONNECT the sidecar allowed (an allow-listed IP) reaches the TLS bump when
inspection is on, without a change to the Wasm filter (it only sets x-amastan-bump for DNS names).

The route sits right after the x-amastan-bump route of envoy-standard's :80 listener, matches a CONNECT
whose :authority is an IPv4 literal with a port, and is rendered only when the plugin config has
tls_inspect on. With inspection off (and in the HA and single templates, which have no bump: F-006) an
allowed IP is tunnelled and logged "not inspected".
"""

from __future__ import annotations

import importlib.util
import re
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
GUARD = {"version": 1, "resolvers": [{"address": "10.213.80.10", "port": 53}], "resolver_source": "test",
         "appliance_addresses": ["192.0.2.11", "192.0.2.10"]}


def _load(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(module)
    return module


renderer = _load(ROOT / "scripts/runtime/render-envoy-configs.py", "render_envoy_configs_ip_route")


def _routes(name: str, tls_inspect: bool) -> list:
    tpl = (ROOT / "config" / f"{name}.tmpl").read_text(encoding="utf-8")
    cfg = {"classify_jwt": "a.b.c", "tls_inspect": tls_inspect}
    doc = yaml.safe_load(renderer.render_text(ROOT, tpl, cfg, guard_template=name in renderer.AI_GUARD_TEMPLATES,
                                              proxy_guard=GUARD))
    lst = next(x for x in doc["static_resources"]["listeners"] if x["name"] == "http_listener")
    return lst["filter_chains"][0]["filters"][0]["typed_config"]["route_config"]["virtual_hosts"][0]["routes"]


def _ip_routes(routes: list) -> list:
    return [r for r in routes if "connect_matcher" in r["match"]
            and any(h["name"] == ":authority" for h in r["match"].get("headers", []))]


class IpConnectRouteTests(unittest.TestCase):
    def test_standard_with_inspection_routes_ip_connects_to_the_bump(self):
        routes = _routes("envoy-standard.yaml", True)
        (ip,) = _ip_routes(routes)
        self.assertEqual(ip["route"]["cluster"], "tls_bump_cluster")
        self.assertEqual(ip["route"]["upgrade_configs"], [{"upgrade_type": "CONNECT", "connect_config": {}}])
        # Right after the x-amastan-bump route, before the plain CONNECT route.
        bump_i = next(i for i, r in enumerate(routes)
                      if any(h["name"] == "x-amastan-bump" for h in r["match"].get("headers", [])))
        plain_i = next(i for i, r in enumerate(routes)
                       if r["match"] == {"connect_matcher": {}} and r["route"]["cluster"] == "dynamic_forward_proxy_cluster")
        self.assertEqual(routes.index(ip), bump_i + 1)
        self.assertLess(routes.index(ip), plain_i)
        # Not a forward-proxy cluster: the resolved-address deny opts out (W1-A), the :authority deny does not.
        self.assertEqual(set(ip.get("typed_per_filter_config", {})), {"amastan.proxy_dest_guard.resolved"})
        rx = next(h for h in ip["match"]["headers"] if h["name"] == ":authority")["string_match"]["safe_regex"]["regex"]
        for a in ("104.20.26.136:443", "10.213.80.20:8443"):
            self.assertTrue(re.fullmatch(rx, a), a)
        for a in ("example.com:443", "1.2.3.4", "[::1]:443", "1.2.3.4.nip.io:443"):
            self.assertFalse(re.fullmatch(rx, a), a)

    def test_without_inspection_there_is_no_ip_route(self):
        self.assertEqual(_ip_routes(_routes("envoy-standard.yaml", False)), [])

    def test_ha_and_single_templates_have_no_ip_route(self):
        for name in ("envoy.yaml", "envoy-a.yaml", "envoy-b.yaml"):
            for on in (True, False):
                self.assertEqual(_ip_routes(_routes(name, on)), [], (name, on))

    def test_placeholder_never_survives(self):
        for on in (True, False):
            tpl = (ROOT / "config/envoy-standard.yaml.tmpl").read_text(encoding="utf-8")
            out = renderer.render_text(ROOT, tpl, {"classify_jwt": "a.b.c", "tls_inspect": on}, guard_template=True,
                                       proxy_guard=GUARD)
            self.assertNotIn("__AMASTAN_CONNECT_IP_TO_BUMP__", out)

    def test_appeal_data_8443_connect_tunnels_not_bumped_when_inspect_on(self):
        """W3-R1 / pf15-B: CONNECT <SWG_DATA_IP>:8443 must not hit the F-084 IP→bump route.

        Wasm clears x-amastan-bump and logs a tunnel, but Envoy still matched the IP-literal
        CONNECT→tls_bump_cluster route (attempt16: TLS alert internal_error after CONNECT 200).

        pf18-B / R15 hairpin: that tunnel must NOT use DFP to the CONNECT authority (Envoy's
        docker netns cannot dial <data>:8443); it targets HAProxy's TLS listener by service name.
        """
        data = "10.0.3.15"
        guard = {**GUARD, "appeal_tls_connect_address": data, "appliance_addresses": ["10.0.2.15", data]}
        tpl = (ROOT / "config/envoy-standard.yaml.tmpl").read_text(encoding="utf-8")
        doc = yaml.safe_load(
            renderer.render_text(
                ROOT,
                tpl,
                {"classify_jwt": "a.b.c", "tls_inspect": True},
                guard_template=True,
                proxy_guard=guard,
            )
        )
        lst = next(x for x in doc["static_resources"]["listeners"] if x["name"] == "http_listener")
        routes = lst["filter_chains"][0]["filters"][0]["typed_config"]["route_config"]["virtual_hosts"][0][
            "routes"
        ]
        auth_connect = [
            r
            for r in routes
            if "connect_matcher" in r["match"]
            and any(h["name"] == ":authority" for h in r["match"].get("headers", []))
        ]
        self.assertGreaterEqual(len(auth_connect), 2, "appeal tunnel route + IP→bump route")
        appeal_r = auth_connect[0]
        bump_r = next(r for r in auth_connect if r["route"]["cluster"] == "tls_bump_cluster")
        self.assertEqual(appeal_r["route"]["cluster"], "appeal_tls_haproxy_cluster")
        self.assertNotEqual(
            appeal_r["route"]["cluster"],
            "dynamic_forward_proxy_cluster",
            "R15 hairpin: never DFP to the CONNECT authority",
        )
        self.assertEqual(
            set(appeal_r.get("typed_per_filter_config", {})),
            {"amastan.proxy_dest_guard.resolved"},
            "fixed cluster: resolved deny opts out (nothing for DFP to resolve)",
        )
        self.assertLess(routes.index(appeal_r), routes.index(bump_r))
        appeal_rx = next(h for h in appeal_r["match"]["headers"] if h["name"] == ":authority")[
            "string_match"
        ]["safe_regex"]["regex"]
        bump_rx = next(h for h in bump_r["match"]["headers"] if h["name"] == ":authority")[
            "string_match"
        ]["safe_regex"]["regex"]
        for a in (f"{data}:8443", f"{data}.:8443"):
            self.assertTrue(re.fullmatch(appeal_rx, a), a)
        # Other IPs (and the data IP on non-8443) still match only the bump route.
        self.assertTrue(re.fullmatch(bump_rx, "104.20.26.136:443"))
        self.assertTrue(re.fullmatch(bump_rx, f"{data}:443"))
        for a in (f"{data}:443", f"{data}:8444", "104.20.26.136:443", "10.0.2.15:8443"):
            self.assertFalse(re.fullmatch(appeal_rx, a), a)
        clusters = {c["name"]: c for c in doc["static_resources"]["clusters"]}
        self.assertIn("appeal_tls_haproxy_cluster", clusters)
        ep = clusters["appeal_tls_haproxy_cluster"]["load_assignment"]["endpoints"][0]["lb_endpoints"][0][
            "endpoint"
        ]["address"]["socket_address"]
        self.assertEqual(ep, {"address": "haproxy", "port_value": 8443})

    def test_appeal_haproxy_cluster_mirrored_on_ha_templates(self):
        """HA envoy-a/b must define the same fixed HAProxy :8443 cluster (docker service name)."""
        data = "10.0.3.15"
        guard = {**GUARD, "appeal_tls_connect_address": data, "appliance_addresses": ["10.0.2.15", data]}
        for name in ("envoy-a.yaml", "envoy-b.yaml"):
            tpl = (ROOT / "config" / f"{name}.tmpl").read_text(encoding="utf-8")
            doc = yaml.safe_load(
                renderer.render_text(
                    ROOT,
                    tpl,
                    {"classify_jwt": "a.b.c", "tls_inspect": False},
                    guard_template=False,
                    proxy_guard=guard,
                )
            )
            clusters = {c["name"]: c for c in doc["static_resources"]["clusters"]}
            self.assertIn("appeal_tls_haproxy_cluster", clusters, name)
            ep = clusters["appeal_tls_haproxy_cluster"]["load_assignment"]["endpoints"][0]["lb_endpoints"][0][
                "endpoint"
            ]["address"]["socket_address"]
            self.assertEqual(ep, {"address": "haproxy", "port_value": 8443}, name)
            # HA has no TLS bump / CONNECT_IP placeholder: no :authority CONNECT routes rendered.
            self.assertEqual(_ip_routes(_routes(name, False)), [], name)
            self.assertEqual(_ip_routes(_routes(name, True)), [], name)

    def test_inspection_off_renders_nothing_at_connect_ip_placeholder(self):
        """Inspection off: CONNECT_IP placeholder emits nothing (no appeal tunnel, no IP→bump)."""
        data = "10.0.3.15"
        guard = {**GUARD, "appeal_tls_connect_address": data, "appliance_addresses": ["10.0.2.15", data]}
        tpl = (ROOT / "config/envoy-standard.yaml.tmpl").read_text(encoding="utf-8")
        doc = yaml.safe_load(
            renderer.render_text(
                ROOT,
                tpl,
                {"classify_jwt": "a.b.c", "tls_inspect": False},
                guard_template=True,
                proxy_guard=guard,
            )
        )
        lst = next(x for x in doc["static_resources"]["listeners"] if x["name"] == "http_listener")
        routes = lst["filter_chains"][0]["filters"][0]["typed_config"]["route_config"]["virtual_hosts"][0][
            "routes"
        ]
        self.assertEqual(_ip_routes(routes), [])
        self.assertNotIn("__AMASTAN_CONNECT_IP_TO_BUMP__", yaml.dump(doc))


if __name__ == "__main__":
    unittest.main()


class SidecarListenersNoRawTunnelTests(unittest.TestCase):
    """Review P3-1: the sidecar-rendered :443 listener (dead until F-006) has no bump. Its CONNECTs must be
    refused, never routed to a dynamic forward proxy cluster, so the day F-006 brings it to life it cannot
    open a raw tunnel. Any CONNECT route to a DFP cluster in any listener the sidecar renders fails here."""

    def test_no_connect_route_to_a_forward_proxy_cluster(self):
        from jinja2 import Environment, FileSystemLoader, StrictUndefined

        guard_mod = _load(ROOT / "sidecar/app/proxy_dest_guard.py", "proxy_dest_guard_w2a_p31")
        env = Environment(loader=FileSystemLoader(str(ROOT / "sidecar/app/templates")), autoescape=False,
                          undefined=StrictUndefined)
        doc = yaml.safe_load(env.get_template("listeners.yaml.j2").render(
            edge_policy_wasm_config="{}", **guard_mod.listener_template_vars(GUARD)))
        dfp = {"dynamic_forward_proxy_cluster", "dynamic_forward_proxy_https_cluster"}
        connect_routes = []
        for lst in doc["resources"]:
            for chain in lst.get("filter_chains", []):
                for f in chain["filters"]:
                    if f["name"] != "envoy.filters.network.http_connection_manager":
                        continue
                    for vh in f["typed_config"]["route_config"]["virtual_hosts"]:
                        for r in vh["routes"]:
                            if "connect_matcher" in r["match"]:
                                connect_routes.append((lst["name"], r))
        self.assertTrue(connect_routes, "the :443 listener must still say what happens to a CONNECT")
        for name, r in connect_routes:
            self.assertNotIn(r.get("route", {}).get("cluster"), dfp, f"{name}: CONNECT routed to a forward proxy: {r}")
            self.assertEqual(r.get("direct_response", {}).get("status"), 403, f"{name}: CONNECT must be refused: {r}")
