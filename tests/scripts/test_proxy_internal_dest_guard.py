"""F-001: the forward proxy must never reach an appliance-internal destination.

Checked on the *real* tracked templates, rendered by the real renderer from a fixture ``.env``:

1. No forward-proxy DNS cache uses Docker's embedded DNS (``127.0.0.11``); resolvers come from
   ``SWG_PROXY_DNS_RESOLVERS`` or the host's upstream resolvers, never a public default.
2. The first HTTP filter of every forward-proxy HCM (static templates and the sidecar's
   ``listeners.yaml``) is an RBAC DENY on ``:authority``: single-label names, localhost,
   loopback, link-local, Docker 172.16/12, IPv6 literals, odd numeric forms and the appliance's
   own management and data addresses; normal sites and customer LAN hosts still pass.
3. An RBAC DENY on the resolved upstream address sits after the dynamic forward proxy filter
   (``save_upstream_address``) and before the router: a public name that resolves to an
   internal address is denied too. ``ResolvedAddressLiveTests`` proves it on the pinned Envoy.
4. Connect-time egress guard (W1-F, review Part 2 option 2): every dynamic forward proxy cluster
   marks its upstream sockets (SO_MARK) and the Envoy entrypoint rejects marked packets to internal
   destinations with nftables in the container's netns, so a later DNS answer that happy-eyeballs
   falls back to is checked too. ``EgressGuardLiveTests`` proves it on the derived image
   (``Dockerfile.envoy``) with the real entrypoint.

Python ``re`` stands in for RE2 here; Envoy ``--mode validate`` is the RE2 check.
Live proof on a box: scripts/appliance/verify-proxy-internal-dest-guard.sh.
"""

from __future__ import annotations

import copy
import importlib.util
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
import uuid
from pathlib import Path
from unittest import mock

import yaml
from jinja2 import Environment, FileSystemLoader, StrictUndefined

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests" / "scripts"))
from envoy_sds_harness import install_product_sds_layout  # noqa: E402

TEMPLATES = ("envoy.yaml", "envoy-a.yaml", "envoy-b.yaml", "envoy-standard.yaml")
MGMT, DATA = "10.0.2.15", "10.0.3.15"
FIXTURE_ENV = f"SWG_PROXY_DNS_RESOLVERS=10.9.8.7,10.9.8.8:5353\nSWG_MGMT_IP='{MGMT}'\nexport SWG_DATA_IP={DATA}\n"
ENVOY_IMAGE = "envoyproxy/envoy:v1.30-latest@sha256:b5cc70f5fe5503858817e897ae1da5d873dc32cbc493790b4e330b8a42c4af9d"
PY_IMAGE = "python:3.12-alpine@sha256:c5ba3deef00c7758561a0f03c26f44f10589263d40e732b8748e0d1f38f6dd89"
# The derived image (Dockerfile.envoy: the pinned Envoy plus nftables), built locally, never pulled:
#   docker build -f Dockerfile.envoy -t amastan/envoy:dev .
DERIVED_ENVOY_IMAGE = "amastan/envoy:dev"
EGRESS_MARK = 0x46303031   # "F001"; sidecar/app/proxy_dest_guard.py EGRESS_MARK, envoy-entrypoint.sh EGRESS_MARK
# Review P1-1 (fix round 1): bind-before-connect to 0.0.0.0:0 alone takes a local port before the destination
# is known, so the kernel cannot share ports across destinations; IP_BIND_ADDRESS_NO_PORT (IPPROTO_IP 24)
# defers the port choice to connect().
EGRESS_BIND = {"source_address": {"address": "0.0.0.0", "port_value": 0},
               "socket_options": [{"description": "amastan-proxy-egress-mark", "level": 1, "name": 36,
                                   "int_value": EGRESS_MARK, "state": "STATE_PREBIND"},
                                  {"description": "amastan-proxy-egress-bind-no-port", "level": 0, "name": 24,
                                   "int_value": 1, "state": "STATE_PREBIND"},
                                  # W6F LABA-05: TCP_USER_TIMEOUT (IPPROTO_TCP 18): a request written on a
                                  # kept-alive connection that went dead fails in 15 s, not after 300 s.
                                  {"description": "amastan-proxy-upstream-user-timeout", "level": 6, "name": 18,
                                   "int_value": 15000, "state": "STATE_PREBIND"}]}
# F-352 (founder 9 Dec): the only static-cluster bind allowed — sidecar_upstream, linger-only.
SIDECAR_UPSTREAM_ABORTIVE_BIND = {
    "socket_options": [
        {
            "description": "amastan-sidecar-abortive-close",
            "level": 1,
            "name": 13,
            "buf_value": "AQAAAAAAAAA=",
            "state": "STATE_PREBIND",
        }
    ]
}


def _load(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(module)
    return module


renderer = _load(ROOT / "scripts/runtime/render-envoy-configs.py", "render_envoy_configs_guard")
guard_mod = _load(ROOT / "sidecar/app/proxy_dest_guard.py", "proxy_dest_guard_t")

BLOCKED = [
    "cert-rotator:9099",
    "triton:8000",
    "sidecar-a:8000",
    "keycloak:8080",
    "prometheus:9090",
    "swg-project-cert-rotator-1:9099",
    "redis-master:6379",
    "mongo-rs-0:27017",
    "cert-rotator.:9099",
    "localhost:9901",
    "LOCALHOST",
    "foo.localhost:80",
    "127.0.0.1:9901",
    "127.1:9901",
    "2130706433:9901",
    "0x7f000001",
    "0177.0.0.1:9901",
    "0.0.0.0:80",
    "169.254.169.254",
    "172.18.0.5:9099",
    "172.31.255.255",
    "[::1]:9901",
    "[::ffff:127.0.0.1]:80",
    "224.0.0.1",
    "10.0.0.010",  # leading zero: non-canonical
]
# The appliance's own addresses (rendered from the fixture .env), with and without a port.
APPLIANCE_BLOCKED = [
    MGMT,
    f"{MGMT}:8080",
    f"{MGMT}:9090",
    f"{MGMT}:8443",
    f"{MGMT}:22",
    f"{MGMT}.",
    DATA,
    f"{DATA}:8010",
    f"{DATA}:80",
    f"{DATA}.:443",
]
ALLOWED = [
    "example.com",
    "example.com:443",
    "www.wikipedia.org",
    "123.com",
    "8.8.8.8",
    "1.1.1.1:443",
    "172.15.0.1",
    "172.32.0.1",
    "intranet.example.local",
    "xn--80ak6aa92e.com",
    "chatgpt.com",  # the AI leak drill's :authority is the vendor host
]
# Customer LAN hosts that are not the appliance stay reachable (Q1: only 172.16/12 is denied).
CUSTOMER_LAN_ALLOWED = [
    "10.0.0.10",
    "10.0.2.16",
    "10.0.2.150",
    "10.20.30.40:8080",
    "192.168.1.20:8080",
    "192.168.50.10",
]
RESOLVED_BLOCKED = ["127.0.0.1", "127.0.0.11", "0.0.0.0", "169.254.169.254", "172.18.0.5", "172.31.2.3",
                    "224.0.0.1", "255.255.255.255", MGMT, DATA]
RESOLVED_ALLOWED = ["8.8.8.8", "10.20.30.40", "10.0.2.16", "192.168.1.20", "172.32.0.1", "172.15.255.255"]


def _fixture_guard() -> dict:
    with tempfile.TemporaryDirectory() as tmp:
        Path(tmp, ".env").write_text(FIXTURE_ENV, encoding="utf-8")
        return guard_mod.build_guard(Path(tmp), environ={}, resolv_conf=Path(tmp, "absent"), host_addresses=[], docker_gateway_addresses=[])


def _render_real(root: Path, env: str = FIXTURE_ENV) -> None:
    (root / "config/generated").mkdir(parents=True)
    for name in TEMPLATES:
        (root / "config" / f"{name}.tmpl").write_bytes((ROOT / "config" / f"{name}.tmpl").read_bytes())
    lua = root / renderer.LUA_SCAN_SOURCE
    lua.parent.mkdir(parents=True, exist_ok=True)
    lua.write_bytes((ROOT / renderer.LUA_SCAN_SOURCE).read_bytes())
    (root / "config/generated/wasm_plugin_config.json").write_text(
        json.dumps({"classify_jwt": "a.b.c", "policy_bundle": json.dumps({"suffix_b64": "eA=="})}),
        encoding="utf-8",
    )
    (root / ".env").write_text(env, encoding="utf-8")
    renderer.render(
        root,
        resolv_conf=root / "no-systemd-resolved",
        host_addresses=[],
        docker_gateway_addresses=[],
        environ={},
    )


def _render_listeners(guard: dict) -> dict:
    env = Environment(loader=FileSystemLoader(str(ROOT / "sidecar/app/templates")), autoescape=False,
                      undefined=StrictUndefined)
    text = env.get_template("listeners.yaml.j2").render(
        edge_policy_wasm_config="{}", **guard_mod.listener_template_vars(guard)
    )
    return yaml.safe_load(text)


def _dfp_clusters(cfg_clusters) -> set[str]:
    return {c["name"] for c in cfg_clusters
            if c.get("cluster_type", {}).get("name") == "envoy.clusters.dynamic_forward_proxy"}


def _route_clusters(hcm: dict) -> set[str]:
    out = set()
    for vh in hcm["route_config"]["virtual_hosts"]:
        for r in vh["routes"]:
            if "route" in r and "cluster" in r["route"]:
                out.add(r["route"]["cluster"])
    return out


def _hcms(listener: dict):
    for chain in listener.get("filter_chains", []):
        for f in chain["filters"]:
            if f["name"] == "envoy.filters.network.http_connection_manager":
                yield f["typed_config"]


def _forward_proxy_hcms(doc: dict, dfp: set[str]):
    """(listener name, hcm) for every HCM whose routes reach a dynamic forward proxy cluster."""
    listeners = doc["static_resources"]["listeners"] if "static_resources" in doc else doc["resources"]
    for lst in listeners:
        for hcm in _hcms(lst):
            if _route_clusters(hcm) & dfp:
                yield lst["name"], hcm


def _rbac_policy(f: dict) -> dict:
    rules = f["typed_config"]["rules"]
    assert rules["action"] == "DENY", rules
    (policy,) = rules["policies"].values()
    assert policy["principals"] == [{"any": True}], policy
    return policy


def _matches(rule: dict, authority: str) -> bool:
    if "header" in rule:
        assert rule["header"]["name"] == ":authority"
        rx = rule["header"]["string_match"]["safe_regex"]["regex"]
        return re.search(rx, authority) is not None
    if "or_rules" in rule:
        return any(_matches(r, authority) for r in rule["or_rules"]["rules"])
    if "and_rules" in rule:
        return all(_matches(r, authority) for r in rule["and_rules"]["rules"])
    if "not_rule" in rule:
        return not _matches(rule["not_rule"], authority)
    raise AssertionError(f"unexpected rule {rule}")


def _denied(authority_filter: dict, authority: str) -> bool:
    return any(_matches(p, authority) for p in _rbac_policy(authority_filter)["permissions"])


def _upstream_ip_nets(rule: dict) -> list[ipaddress.IPv4Network]:
    """IPv4 prefixes named by a resolved-deny permission rule (plain matcher or and_rules)."""
    if "matcher" in rule:
        m = rule["matcher"]
        assert m["name"] == "envoy.rbac.matchers.upstream_ip_port", m
        ip = m["typed_config"].get("upstream_ip")
        if not ip:
            return []
        return [ipaddress.IPv4Network(f"{ip['address_prefix']}/{ip['prefix_len']}")]
    if "and_rules" in rule:
        nets: list[ipaddress.IPv4Network] = []
        for child in rule["and_rules"]["rules"]:
            nets.extend(_upstream_ip_nets(child))
        return nets
    if "not_rule" in rule:
        return _upstream_ip_nets(rule["not_rule"])
    raise AssertionError(f"unexpected resolved rule {rule}")


def _resolved_prefixes(resolved_filter: dict) -> list[ipaddress.IPv4Network]:
    (perm,) = _rbac_policy(resolved_filter)["permissions"]
    nets: list[ipaddress.IPv4Network] = []
    for rule in perm["or_rules"]["rules"]:
        nets.extend(_upstream_ip_nets(rule))
    return nets


def _resolved_appeal_tls_exception(resolved_filter: dict, addr: str, port: int = 8443) -> bool:
    """True when the resolved deny has exactly one DATA/32-except-:port and_rules hole for ``addr``."""
    (perm,) = _rbac_policy(resolved_filter)["permissions"]
    found = 0
    for rule in perm["or_rules"]["rules"]:
        if "and_rules" not in rule:
            continue
        children = rule["and_rules"]["rules"]
        if len(children) != 2:
            continue
        ip_m, not_m = children[0], children[1]
        if "matcher" not in ip_m or "not_rule" not in not_m:
            continue
        ip = ip_m["matcher"]["typed_config"].get("upstream_ip") or {}
        if ip.get("address_prefix") != addr or int(ip.get("prefix_len", -1)) != 32:
            continue
        port_m = not_m["not_rule"].get("matcher", {}).get("typed_config", {})
        pr = port_m.get("upstream_port_range") or {}
        if int(pr.get("start", -1)) == port and int(pr.get("end", -1)) == port and "upstream_ip" not in port_m:
            found += 1
    return found == 1


DFP_CLUSTERS = {"dynamic_forward_proxy_cluster", "dynamic_forward_proxy_https_cluster"}


class GuardChainAsserts(unittest.TestCase):
    def assert_guarded_hcm(self, where: str, hcm: dict, guard: dict, dfp_clusters: set[str] = DFP_CLUSTERS) -> tuple[dict, dict]:
        names = [f["name"] for f in hcm["http_filters"]]
        self.assertEqual(names[0], guard_mod.AUTHORITY_FILTER, f"{where}: first HTTP filter {names}")
        self.assertEqual(names[-1], "envoy.filters.http.router", where)
        dfp_i = names.index("envoy.filters.http.dynamic_forward_proxy")
        self.assertEqual(names[dfp_i + 1], guard_mod.RESOLVED_FILTER, f"{where}: resolved deny right after DFP")
        self.assertEqual(names.count(guard_mod.AUTHORITY_FILTER), 1, where)
        dfp = hcm["http_filters"][dfp_i]["typed_config"]
        self.assertIs(dfp.get("save_upstream_address"), True, f"{where}: DFP must save the upstream address")
        resolvers = dfp["dns_cache_config"]["typed_dns_resolver_config"]["typed_config"]["resolvers"]
        self.assertEqual(
            [(r["socket_address"]["address"], r["socket_address"]["port_value"]) for r in resolvers],
            [(r["address"], r["port"]) for r in guard["resolvers"]],
            where,
        )
        auth, resolved = hcm["http_filters"][0], hcm["http_filters"][dfp_i + 1]
        for host in BLOCKED + APPLIANCE_BLOCKED:
            self.assertTrue(_denied(auth, host), f"{where}: {host} must be denied")
        for host in ALLOWED + CUSTOMER_LAN_ALLOWED:
            self.assertFalse(_denied(auth, host), f"{where}: {host} must be allowed")
        nets = _resolved_prefixes(resolved)
        for ip in RESOLVED_BLOCKED:
            self.assertTrue(any(ipaddress.IPv4Address(ip) in n for n in nets), f"{where}: resolved {ip} must be denied")
        for ip in RESOLVED_ALLOWED:
            self.assertFalse(any(ipaddress.IPv4Address(ip) in n for n in nets), f"{where}: resolved {ip} must pass")
        # The :authority deny is off only on the exact POST target /appeal (static sidecar_cluster; review
        # P4-1: not a prefix) and on the bump's CRL route (W5F-REV, B10: GET/HEAD of one path shape on the data
        # address or <data>:80, to the fixed tls_bump_crl_cluster). The resolved deny is off exactly on the routes
        # to a cluster that is not a dynamic forward proxy (nothing resolved, so nothing to check; its matcher
        # would warn per request) and on in every route that reaches a DFP cluster.
        for vh in hcm["route_config"]["virtual_hosts"]:
            for r in vh["routes"]:
                per = r.get("typed_per_filter_config", {})
                cluster = r.get("route", {}).get("cluster")
                where_r = f"{where}: route {r['match']} -> {cluster}"
                if guard_mod.AUTHORITY_FILTER in per and cluster == renderer.INSPECTION_CRL_CLUSTER:
                    self.assert_crl_route_is_exact(where_r, r, guard)
                elif guard_mod.AUTHORITY_FILTER in per:
                    self.assertEqual((r["match"], cluster), ({"path": "/appeal"}, "sidecar_cluster"), where_r)
                    self.assertEqual(per[guard_mod.AUTHORITY_FILTER],
                                     {"@type": "type.googleapis.com/envoy.extensions.filters.http.rbac.v3.RBACPerRoute"})
                if cluster in dfp_clusters:
                    self.assertNotIn(guard_mod.RESOLVED_FILTER, per, f"{where_r}: a DFP route must keep the resolved deny")
                elif cluster is not None:
                    self.assertEqual(per.get(guard_mod.RESOLVED_FILTER),
                                     {"@type": "type.googleapis.com/envoy.extensions.filters.http.rbac.v3.RBACPerRoute"},
                                     f"{where_r}: a non-DFP route must opt out of the resolved deny (warning per request)")
        return auth, resolved

    def assert_crl_route_is_exact(self, where: str, r: dict, guard: dict) -> None:
        """The one other route with the :authority deny off: exactly the CRL GET/HEAD on the data address."""
        data = str(guard.get("appeal_tls_connect_address") or "")
        self.assertTrue(data, f"{where}: a CRL route needs the data address")
        self.assertNotIn(renderer.INSPECTION_CRL_CLUSTER, DFP_CLUSTERS, where)
        m = r["match"]
        self.assertEqual(set(m), {"safe_regex", "headers"}, where)
        self.assertEqual(m["safe_regex"], {"regex": renderer.INSPECTION_CRL_PATH_REGEX}, where)
        heads = {h["name"]: h for h in m["headers"]}
        self.assertEqual([h["name"] for h in m["headers"]], [":authority", ":method", ":path"], where)
        for h in m["headers"]:
            self.assertEqual(set(h), {"name", "string_match"}, f"{where}: no invert_match or other matcher")
        rx = {k: h["string_match"]["safe_regex"]["regex"] for k, h in heads.items()}
        self.assertEqual(rx[":method"], "^(GET|HEAD)$", where)
        self.assertEqual(rx[":path"], renderer.INSPECTION_CRL_PATH_REGEX, where)
        for ok in (data, f"{data}:80"):
            self.assertIsNotNone(re.fullmatch(rx[":authority"], ok), f"{where}: {ok}")
        for bad in (f"{data}.", f"{data}:8443", f"{data}:8010", f"{data}:080", f"{data}:", "127.0.0.1", "example.com"):
            self.assertIsNone(re.fullmatch(rx[":authority"], bad), f"{where}: {bad}")
        self.assertEqual(r["typed_per_filter_config"][guard_mod.AUTHORITY_FILTER],
                         {"@type": "type.googleapis.com/envoy.extensions.filters.http.rbac.v3.RBACPerRoute"}, where)
        self.assertEqual(r["route"].get("timeout"), "1s", where)
        self.assertNotIn("retry_policy", r["route"], where)


class ProxyDnsTests(unittest.TestCase):
    def test_parse_and_refusals(self):
        self.assertEqual(guard_mod.parse_resolvers(" 10.1.2.3 , 9.9.9.9:5353"), [("10.1.2.3", 53), ("9.9.9.9", 5353)])
        for bad in ("127.0.0.11", "127.0.0.1", "0.0.0.0", "0.1.2.3", "169.254.1.1", "224.0.0.251", "dns.google",
                    "1.1.1.1:0", "1.1.1.1:65536", "", " , "):
            with self.assertRaises(guard_mod.ProxyDestGuardError, msg=bad):
                guard_mod.parse_resolvers(bad)

    def test_sources_env_then_dotenv_then_systemd_resolved_then_fail(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".env").write_text(f"SWG_MGMT_IP={MGMT}\nSWG_DATA_IP={DATA}\n", encoding="utf-8")
            resolv = root / "resolv.conf"
            resolv.write_text("# systemd-resolved upstream\nnameserver 10.0.0.53\nnameserver fe80::1\n", encoding="utf-8")
            g = guard_mod.build_guard(root, environ={}, resolv_conf=resolv, host_addresses=[], docker_gateway_addresses=[])
            self.assertEqual(g["resolvers"], [{"address": "10.0.0.53", "port": 53}])
            self.assertEqual(g["appliance_addresses"], [MGMT, DATA])
            with open(root / ".env", "a", encoding="utf-8") as fh:
                fh.write("export SWG_PROXY_DNS_RESOLVERS='10.9.8.7'\n")
            self.assertEqual(guard_mod.build_guard(root, environ={}, resolv_conf=resolv, host_addresses=[], docker_gateway_addresses=[])["resolvers"],
                             [{"address": "10.9.8.7", "port": 53}])
            env = {"SWG_PROXY_DNS_RESOLVERS": "9.9.9.9", "SWG_MGMT_IP": "10.1.1.1", "SWG_DATA_IP": "10.1.1.2"}
            g = guard_mod.build_guard(root, environ=env, resolv_conf=resolv, host_addresses=[], docker_gateway_addresses=[])
            # Resolvers: process env still wins. Plane addresses (F-127 / W3-E): stack .env wins.
            self.assertEqual((g["resolvers"], g["appliance_addresses"]),
                             ([{"address": "9.9.9.9", "port": 53}], [MGMT, DATA]))
            (root / ".env").write_text(f"SWG_MGMT_IP={MGMT}\nSWG_DATA_IP={DATA}\n", encoding="utf-8")
            with self.assertRaisesRegex(guard_mod.ProxyDestGuardError, "no public default"):
                guard_mod.build_guard(root, environ={}, resolv_conf=root / "absent", host_addresses=[], docker_gateway_addresses=[])
            resolv.write_text("nameserver 127.0.0.53\n", encoding="utf-8")
            with self.assertRaisesRegex(guard_mod.ProxyDestGuardError, "not allowed"):
                guard_mod.build_guard(root, environ={}, resolv_conf=resolv, host_addresses=[], docker_gateway_addresses=[])

    def test_appliance_addresses_are_required(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            env = {"SWG_PROXY_DNS_RESOLVERS": "10.9.8.7", "SWG_MGMT_IP": MGMT}
            with self.assertRaisesRegex(guard_mod.ProxyDestGuardError, "SWG_DATA_IP is unknown"):
                guard_mod.build_guard(root, environ=env, resolv_conf=root / "absent", host_addresses=[], docker_gateway_addresses=[])
            for bad in ("0.0.0.0", "127.0.0.1", "mgmt.example"):
                with self.assertRaises(guard_mod.ProxyDestGuardError, msg=bad):
                    guard_mod.build_guard(root, environ={**env, "SWG_DATA_IP": bad}, resolv_conf=root / "absent", host_addresses=[], docker_gateway_addresses=[])
            # HA lab: the deploy-written lan-ip file is the last source.
            (root / "config/dynamic").mkdir(parents=True)
            (root / "config/dynamic/appliance-lan-ip.env").write_text(f'SWG_DATA_IP="{DATA}"\n', encoding="utf-8")
            g = guard_mod.build_guard(root, environ=env, resolv_conf=root / "absent", host_addresses=[], docker_gateway_addresses=[])
            self.assertEqual(g["appliance_addresses"], [MGMT, DATA])

    def test_guard_file_round_trip_and_refusals(self):
        guard = _fixture_guard()
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp, "proxy-dns.json")
            with self.assertRaisesRegex(guard_mod.ProxyDestGuardError, "missing"):
                guard_mod.load_guard_file(p)
            p.write_text(guard_mod.guard_json(guard), encoding="utf-8")
            self.assertEqual(guard_mod.load_guard_file(p), guard)
            for broken in ({**guard, "resolvers": [{"address": "127.0.0.11", "port": 53}]},
                           {**guard, "appliance_addresses": []}, {**guard, "version": 2}):
                p.write_text(json.dumps(broken), encoding="utf-8")
                with self.assertRaises(guard_mod.ProxyDestGuardError):
                    guard_mod.load_guard_file(p)


class GuardDigestAndSourcesTests(unittest.TestCase):
    """Review fix round 2: P2-1 (digest in the marker), P2-2 (IPv4 DNS required), P3-3 (all host addresses)."""

    def test_marker_carries_a_digest_of_resolvers_and_denied_addresses(self):
        g = _fixture_guard()
        d = guard_mod.guard_digest(g)
        self.assertRegex(d, r"^[0-9a-f]{16}$")
        self.assertEqual(guard_mod.marker(g), f"{guard_mod.GUARD_MARKER} sha256={d}")
        self.assertEqual(guard_mod.guard_digest({**g, "resolver_source": "elsewhere"}), d)   # label only
        other_dns = {**g, "resolvers": [{"address": "10.9.8.9", "port": 53}]}
        other_addr = {**g, "appliance_addresses": [MGMT, "10.0.3.16"]}
        self.assertNotEqual(guard_mod.guard_digest(other_dns), d)
        self.assertNotEqual(guard_mod.guard_digest(other_addr), d)
        for block in (guard_mod.authority_filter_yaml(g), guard_mod.resolved_filter_yaml(g)):
            self.assertIn(guard_mod.marker(g) + "\n", block)

    def test_rendered_static_and_sidecar_configs_carry_the_same_digest(self):
        g = _fixture_guard()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _render_real(root)
            on_disk = json.loads((root / "config/dynamic/proxy-dns.json").read_text(encoding="utf-8"))
            self.assertEqual(guard_mod.guard_digest(on_disk), guard_mod.guard_digest(g))
            for name in TEMPLATES:
                text = (root / "config/generated" / name).read_text(encoding="utf-8")
                stamps = set(re.findall(r"amastan-proxy-dest-guard v1 sha256=([0-9a-f]+)", text))
                self.assertEqual(stamps, {guard_mod.guard_digest(g)}, name)
            r = subprocess.run([sys.executable, str(ROOT / "scripts/runtime/render-envoy-configs.py"), "--root", str(root),
                                "--guard-digest"], capture_output=True, text=True)
            self.assertEqual((r.returncode, r.stdout.strip()), (0, guard_mod.guard_digest(g)), r.stderr)
        env = Environment(loader=FileSystemLoader(str(ROOT / "sidecar/app/templates")), autoescape=False,
                          undefined=StrictUndefined)
        j2 = env.get_template("listeners.yaml.j2").render(edge_policy_wasm_config="{}", **guard_mod.listener_template_vars(g))
        self.assertEqual(set(re.findall(r"amastan-proxy-dest-guard v1 sha256=([0-9a-f]+)", j2)), {guard_mod.guard_digest(g)})

    def test_digest_covers_the_rendered_deny_rules_not_only_their_inputs(self):
        """Review R2-1: a later release that changes a rule (a prefix, a regex) with the same inputs must
        change the stamp, so stack-prepare re-renders listeners.yaml (the static config re-renders anyway)."""
        g = _fixture_guard()
        d = guard_mod.guard_digest(g)
        for attr, value in (
            ("DENIED_PREFIXES", guard_mod.DENIED_PREFIXES + (("100.64.0.0", 10),)),
            ("AUTHORITY_RULES", guard_mod.AUTHORITY_RULES[:-1]),
            ("NUMERIC_HOST", guard_mod.NUMERIC_HOST + "x"),
            ("CANONICAL_IPV4", guard_mod.CANONICAL_IPV4 + "x"),
        ):
            with mock.patch.object(guard_mod, attr, value):
                self.assertNotEqual(guard_mod.guard_digest(g), d, attr)
        self.assertEqual(guard_mod.guard_digest(g), d)

    def test_digest_covers_the_egress_mark(self):
        """W1-F: the mark block is part of what the stamp covers (a mark change re-renders)."""
        g = _fixture_guard()
        d = guard_mod.guard_digest(g)
        with mock.patch.object(guard_mod, "EGRESS_MARK", EGRESS_MARK + 1):
            self.assertNotEqual(guard_mod.guard_digest(g), d)

    def test_ipv6_only_resolvers_say_ipv4_dns_is_required(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".env").write_text(f"SWG_MGMT_IP={MGMT}\nSWG_DATA_IP={DATA}\n", encoding="utf-8")
            resolv = root / "resolv.conf"
            resolv.write_text("nameserver 2001:db8::53\nnameserver fe80::1%eth0\n", encoding="utf-8")
            with self.assertRaisesRegex(guard_mod.ProxyDestGuardError, r"IPv4 DNS server required.*2001:db8::53"):
                guard_mod.build_guard(root, environ={}, resolv_conf=resolv, host_addresses=[], docker_gateway_addresses=[])
            with self.assertRaisesRegex(guard_mod.ProxyDestGuardError, "IPv4 DNS server required"):
                guard_mod.build_guard(root, environ={"SWG_PROXY_DNS_RESOLVERS": "2001:db8::53"}, resolv_conf=resolv,
                                      host_addresses=[], docker_gateway_addresses=[])

    def test_every_host_ipv4_address_is_denied(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".env").write_text(FIXTURE_ENV, encoding="utf-8")
            g = guard_mod.build_guard(root, environ={}, resolv_conf=root / "absent",
                                      host_addresses=["10.0.2.99", DATA, "127.0.0.1", "172.17.0.1", "192.168.50.7"],
                                      docker_gateway_addresses=[])
            # mgmt and data first; then the others sorted; loopback and Docker-range ones are already denied.
            self.assertEqual(g["appliance_addresses"], [MGMT, DATA, "10.0.2.99", "192.168.50.7"])
            auth = yaml.safe_load(guard_mod.authority_filter_yaml(g))[0]
            for host in ("10.0.2.99", "10.0.2.99:22", "192.168.50.7:8080"):
                self.assertTrue(_denied(auth, host), host)
            nets = _resolved_prefixes(yaml.safe_load(guard_mod.resolved_filter_yaml(g))[0])
            self.assertIn(ipaddress.IPv4Network("192.168.50.7/32"), nets)

    def test_host_addresses_are_discovered_with_ip(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake = Path(tmp, "ip")
            fake.write_text("#!/bin/sh\n[ \"$*\" = \"-4 -o addr show\" ] || exit 9\n"
                            "echo '1: lo    inet 127.0.0.1/8 scope host lo'\n"
                            "echo '2: ens3    inet 10.0.2.15/24 brd 10.0.2.255 scope global ens3'\n"
                            "echo '2: ens3    inet 10.0.2.77/24 scope global secondary ens3'\n"
                            "echo '3: docker0    inet 172.17.0.1/16 scope global docker0'\n", encoding="utf-8")
            fake.chmod(0o755)
            with mock.patch.dict(os.environ, {"PATH": f"{tmp}:{os.environ.get('PATH', '')}"}):
                self.assertEqual(guard_mod.discover_host_addresses(), ["10.0.2.15", "10.0.2.77", "127.0.0.1", "172.17.0.1"])
            fake.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
            with mock.patch.dict(os.environ, {"PATH": f"{tmp}:{os.environ.get('PATH', '')}"}):
                with self.assertRaisesRegex(guard_mod.ProxyDestGuardError, "host's IPv4 addresses"):
                    guard_mod.discover_host_addresses()


class RenderedGuardTests(GuardChainAsserts):
    def setUp(self):
        self._env = mock.patch.dict(os.environ, {}, clear=True)
        self._env.start()
        self.addCleanup(self._env.stop)

    def test_templates_never_use_docker_dns(self):
        for name in TEMPLATES:
            text = (ROOT / "config" / f"{name}.tmpl").read_text(encoding="utf-8")
            self.assertNotIn("127.0.0.11", text, name)
            self.assertNotIn("8.8.8.8", text, name)
            self.assertGreaterEqual(text.count(renderer.DNS_PLACEHOLDER), 2, name)
        j2 = (ROOT / "sidecar/app/templates/listeners.yaml.j2").read_text(encoding="utf-8")
        self.assertNotIn("127.0.0.11", j2)
        self.assertNotIn("8.8.8.8", j2)
        for name in TEMPLATES:
            self.assertNotIn(MGMT, (ROOT / "config" / f"{name}.tmpl").read_text(encoding="utf-8"))

    def test_every_forward_proxy_hcm_in_every_rendered_template_is_guarded(self):
        guard = _fixture_guard()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _render_real(root)
            seen = {}
            for name in TEMPLATES:
                text = (root / "config/generated" / name).read_text(encoding="utf-8")
                self.assertNotIn("127.0.0.11", text, name)
                self.assertIn(guard_mod.GUARD_MARKER, text, name)
                cfg = yaml.safe_load(text)
                dfp = _dfp_clusters(cfg["static_resources"]["clusters"])
                hcms = list(_forward_proxy_hcms(cfg, dfp))
                seen[name] = [n for n, _ in hcms]
                for lname, hcm in hcms:
                    self.assert_guarded_hcm(f"{name}:{lname}", hcm, guard)
            self.assertEqual(seen, {
                "envoy.yaml": ["http_listener"],
                "envoy-a.yaml": ["http_listener"],
                "envoy-b.yaml": ["http_listener"],
                "envoy-standard.yaml": ["http_listener", "inspected_listener"],
            })

    def test_sidecar_listeners_are_guarded(self):
        guard = _fixture_guard()
        doc = _render_listeners(guard)
        hcms = list(_forward_proxy_hcms(doc, {"dynamic_forward_proxy_cluster"}))
        self.assertEqual([n for n, _ in hcms], ["https_listener"])
        self.assert_guarded_hcm("listeners.yaml:https_listener", hcms[0][1], guard)
        self.assertNotIn("127.0.0.11", json.dumps(doc))

    def test_renderer_refuses_docker_dns_override(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with self.assertRaisesRegex(renderer.RenderError, "not allowed"):
                _render_real(root, env=FIXTURE_ENV.replace("10.9.8.7,10.9.8.8:5353", "127.0.0.11"))

    def test_renderer_refuses_a_template_that_lost_a_guard_marker(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _render_real(root)
            for marker in ("# " + renderer.GUARD_AUTHORITY_PLACEHOLDER, "# " + renderer.GUARD_RESOLVED_PLACEHOLDER,
                           renderer.DNS_PLACEHOLDER):
                tpl = root / "config/envoy-a.yaml.tmpl"
                original = tpl.read_text(encoding="utf-8")
                tpl.write_text(original.replace(marker, "", 1), encoding="utf-8")
                with self.assertRaises(renderer.RenderError, msg=marker):
                    renderer.render(root, resolv_conf=root / "absent", host_addresses=[], docker_gateway_addresses=[])
                tpl.write_text(original, encoding="utf-8")

    def test_drill_sink_and_appeal_routes_are_unaffected(self):
        """The AI leak drill routes to a static loopback sink and /appeal to sidecar_cluster: neither is a
        DFP cluster, so the resolved-address deny never applies; the drill's :authority is the vendor host."""
        guard = _fixture_guard()
        on = {"enabled": True, "workers": 2, "drill_key": "0f" * 32,
              "apps": [{"id": "chatgpt", "hosts": ["chatgpt.com"], "fail_mode": "open"}]}
        tpl = (ROOT / "config/envoy-standard.yaml.tmpl").read_text(encoding="utf-8")
        out = renderer.render_text(ROOT, tpl, {"classify_jwt": "a.b.c", "ai_guard": on},
                                   guard_template=True, proxy_guard=guard)
        cfg = yaml.safe_load(out)
        clusters = {c["name"]: c for c in cfg["static_resources"]["clusters"]}
        self.assertEqual(clusters["ai_drill_sink_cluster"]["type"], "STATIC")
        self.assertNotIn("ai_drill_sink_cluster", _dfp_clusters(clusters.values()))
        self.assertNotIn("sidecar_cluster", _dfp_clusters(clusters.values()))
        sink = next(x for x in cfg["static_resources"]["listeners"] if x["name"] == "ai_drill_sink")
        self.assertEqual(sink["address"]["socket_address"], {"address": "127.0.0.1", "port_value": 10099})
        for lname, hcm in _forward_proxy_hcms(cfg, _dfp_clusters(clusters.values())):
            auth, _ = self.assert_guarded_hcm(f"standard+ai:{lname}", hcm, guard)
            self.assertFalse(_denied(auth, "chatgpt.com"), lname)


class AppealTlsDestGuardExceptionTests(unittest.TestCase):
    """W3-R1 r6: one RBAC hole for CONNECT to the data plane TLS listener (:8443); nothing broader."""

    APPEAL_PORT = 8443

    def test_build_guard_records_the_data_address_for_the_appeal_tls_exception(self):
        g = _fixture_guard()
        self.assertEqual(g.get("appeal_tls_connect_address"), DATA)
        self.assertEqual(g["appliance_addresses"][:2], [MGMT, DATA])

    def test_authority_allows_only_data_8443_among_appliance_literals(self):
        extra = "10.0.2.99"
        g = {**_fixture_guard(), "appliance_addresses": [MGMT, DATA, extra]}
        auth = yaml.safe_load(guard_mod.authority_filter_yaml(g))[0]
        self.assertFalse(_denied(auth, f"{DATA}:{self.APPEAL_PORT}"), f"{DATA}:{self.APPEAL_PORT} must pass")
        for host in (
            DATA,
            f"{DATA}:8010",
            f"{DATA}:80",
            f"{DATA}:443",
            f"{DATA}:8444",
            f"{DATA}:22",
            f"{DATA}.:443",
            MGMT,
            f"{MGMT}:{self.APPEAL_PORT}",
            f"{MGMT}:22",
            f"{extra}:{self.APPEAL_PORT}",
            f"{extra}:22",
        ):
            self.assertTrue(_denied(auth, host), f"{host} must stay denied")

    def test_resolved_deny_carves_only_data_32_except_8443(self):
        g = _fixture_guard()
        resolved = yaml.safe_load(guard_mod.resolved_filter_yaml(g))[0]
        self.assertTrue(_resolved_appeal_tls_exception(resolved, DATA, self.APPEAL_PORT))
        nets = _resolved_prefixes(resolved)
        self.assertIn(ipaddress.IPv4Network(f"{DATA}/32"), nets)
        self.assertIn(ipaddress.IPv4Network(f"{MGMT}/32"), nets)
        text = guard_mod.resolved_filter_yaml(g)
        self.assertEqual(text.count(f"except appeal TLS :{self.APPEAL_PORT}"), 1)
        self.assertEqual(text.count("and_rules:"), 1)
        self.assertIn(f'address_prefix: "{DATA}", prefix_len: 32', text)
        self.assertIn(f"start: {self.APPEAL_PORT}, end: {self.APPEAL_PORT}", text)
        # Only the data /32 exception block — stop before the next plain matcher.
        and_block = text.split("and_rules:", 1)[1].split("\n                - matcher:", 1)[0]
        self.assertNotIn(MGMT, and_block)
        self.assertIn("prefix_len: 32", and_block)
        self.assertNotIn("prefix_len: 24", and_block)
        self.assertNotIn("prefix_len: 16", and_block)
        self.assertNotIn("prefix_len: 8", and_block)
        self.assertNotIn("prefix_len: 0", and_block)

    def test_exception_absent_when_data_address_unknown_fail_closed(self):
        g = _fixture_guard()
        closed = {k: v for k, v in g.items() if k != "appeal_tls_connect_address"}
        auth = yaml.safe_load(guard_mod.authority_filter_yaml(closed))[0]
        self.assertTrue(_denied(auth, f"{DATA}:{self.APPEAL_PORT}"))
        resolved = yaml.safe_load(guard_mod.resolved_filter_yaml(closed))[0]
        self.assertFalse(_resolved_appeal_tls_exception(resolved, DATA, self.APPEAL_PORT))
        for rule in _rbac_policy(resolved)["permissions"][0]["or_rules"]["rules"]:
            self.assertNotIn("and_rules", rule)

    def test_rendered_templates_carry_the_single_exception(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _render_real(root)
            auth_needle = DATA.replace(".", r"\.") + rf"\.?:{self.APPEAL_PORT}"
            for name in TEMPLATES:
                text = (root / "config/generated" / name).read_text(encoding="utf-8")
                cfg = yaml.safe_load(text)
                hcms = list(_forward_proxy_hcms(cfg, _dfp_clusters(cfg["static_resources"]["clusters"])))
                # One authority comment + one resolved comment per forward-proxy HCM.
                self.assertEqual(text.count(f"except appeal TLS :{self.APPEAL_PORT}"), 2 * len(hcms), name)
                self.assertIn(auth_needle, text)
                for lname, hcm in hcms:
                    auth = hcm["http_filters"][0]
                    self.assertFalse(_denied(auth, f"{DATA}:{self.APPEAL_PORT}"), f"{name}:{lname}")
                    self.assertTrue(_denied(auth, f"{MGMT}:{self.APPEAL_PORT}"), f"{name}:{lname}")
                    self.assertTrue(_denied(auth, f"{DATA}:8444"), f"{name}:{lname}")


class AppealTlsEgressNftExceptionTests(unittest.TestCase):
    """W3-R1 r7/r9: one nftables accept for TCP to data:8443 before the data /32 reject; nothing broader.

    The accept uses a bare IPv4 address (no ``/32``): real ``nft list chain`` canonicalizes
    ``ip daddr <ip>/32`` to ``ip daddr <ip>``, and the entrypoint verifies against that form.
    """

    APPEAL_PORT = 8443
    ACCEPT = f"ip daddr {DATA} tcp dport {APPEAL_PORT} accept"
    REJECT = "ip daddr @internal4 meta l4proto 6 counter reject with tcp reset"

    def test_output_rules_accept_data_8443_before_internal4_reject(self):
        g = _fixture_guard()
        rules = guard_mod.egress_nft_output_rules(g)
        lines = rules.splitlines()
        self.assertIn(self.ACCEPT, lines)
        self.assertNotIn(f"ip daddr {DATA}/32 tcp dport {self.APPEAL_PORT} accept", rules)
        self.assertIn(self.REJECT, lines)
        self.assertLess(lines.index(self.ACCEPT), lines.index(self.REJECT))
        # Exactly one accept, matched on both address and port — nothing broader.
        accepts = [ln for ln in lines if ln.endswith(" accept") and "daddr" in ln]
        self.assertEqual(accepts, [self.ACCEPT])
        self.assertNotIn(f"ip daddr {MGMT} tcp dport {self.APPEAL_PORT} accept", rules)
        self.assertNotIn(f"ip daddr {MGMT}/32 tcp dport {self.APPEAL_PORT} accept", rules)
        self.assertNotIn(f"tcp dport {self.APPEAL_PORT} accept", rules.replace(self.ACCEPT, ""))
        self.assertNotIn("ip daddr @internal4 tcp dport", rules)
        self.assertIn(f"{DATA}/32", guard_mod.egress_nft_ipv4_marker(g))

    def test_appeal_tls_marker_names_only_data_and_8443(self):
        g = _fixture_guard()
        marker = guard_mod.egress_nft_appeal_tls_marker(g)
        self.assertEqual(marker, f"{guard_mod.EGRESS_NFT_APPEAL_TLS_MARKER} {DATA} {self.APPEAL_PORT}")
        self.assertNotIn(MGMT, marker)

    def test_no_exception_when_data_address_unknown_fail_closed(self):
        g = _fixture_guard()
        closed = {k: v for k, v in g.items() if k != "appeal_tls_connect_address"}
        self.assertEqual(guard_mod.egress_nft_appeal_tls_marker(closed), "")
        rules = guard_mod.egress_nft_output_rules(closed)
        self.assertNotIn("tcp dport", rules)
        self.assertNotIn(self.ACCEPT, rules)
        self.assertIn(self.REJECT, rules)

    def test_rendered_templates_carry_the_nft_appeal_marker(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _render_real(root)
            want = f"{guard_mod.EGRESS_NFT_APPEAL_TLS_MARKER} {DATA} {self.APPEAL_PORT}"
            for name in TEMPLATES:
                text = (root / "config/generated" / name).read_text(encoding="utf-8")
                lines = [ln for ln in text.splitlines() if ln.startswith("# amastan-egress-nft-")]
                self.assertIn(want, lines, name)
                self.assertEqual(sum(1 for ln in lines if ln.startswith(guard_mod.EGRESS_NFT_APPEAL_TLS_MARKER)), 1, name)
                ipv4 = next(ln for ln in lines if ln.startswith(guard_mod.EGRESS_NFT_IPV4_MARKER))
                self.assertIn(f"{DATA}/32", ipv4)
                self.assertNotIn("8443", ipv4)


MARK_LINE = re.compile(r"^[ \t]*- \{ description: amastan-proxy-egress-mark, [^\n]*\}[ \t]*$", re.M)
NO_PORT_LINE = re.compile(r"^[ \t]*- \{ description: amastan-proxy-egress-bind-no-port, [^\n]*\}[ \t]*$", re.M)


def _cluster_text(text: str, name: str) -> tuple[int, int]:
    """(start, end) offsets of the cluster item ``name`` in a rendered config (block style)."""
    m = re.search(rf"^( *)- name: {name}\n", text, re.M)
    assert m, name
    end = re.compile(rf"^ {{0,{len(m.group(1))}}}\S", re.M).search(text, m.end())
    return m.start(), end.start() if end else len(text)


class EgressMarkTests(unittest.TestCase):
    """W1-F (review Part 2 option 2): every dynamic forward proxy cluster carries the SO_MARK socket option
    on its upstream sockets, pre-bind; static clusters never do. The renderer refuses a config that lacks it."""

    def setUp(self):
        self._env = mock.patch.dict(os.environ, {}, clear=True)
        self._env.start()
        self.addCleanup(self._env.stop)

    def _assert_marked(self, where: str, cfg: dict) -> int:
        dfp = 0
        for c in cfg["static_resources"]["clusters"]:
            if c.get("cluster_type", {}).get("name") == "envoy.clusters.dynamic_forward_proxy":
                dfp += 1
                self.assertEqual(c.get("upstream_bind_config"), EGRESS_BIND, f"{where}: {c['name']}")
            else:
                # F-001 / F-352 (founder 9 Dec): a static cluster may have upstream_bind_config
                # only if it is sidecar_upstream, and that bind may contain only the SO_LINGER
                # abortive-close socket option (no source_address, no other option). Every other
                # static cluster must omit upstream_bind_config. The egress mark stays forbidden
                # everywhere static (by description and by int_value).
                bind = c.get("upstream_bind_config")
                if c.get("name") == "sidecar_upstream":
                    self.assertEqual(
                        bind,
                        SIDECAR_UPSTREAM_ABORTIVE_BIND,
                        f"{where}: sidecar_upstream bind must be linger-only",
                    )
                else:
                    self.assertNotIn(
                        "upstream_bind_config",
                        c,
                        f"{where}: static cluster {c['name']} must stay unmarked",
                    )
                if bind is not None:
                    for opt in bind.get("socket_options") or []:
                        self.assertNotEqual(
                            opt.get("description"),
                            "amastan-proxy-egress-mark",
                            f"{where}: static cluster {c['name']} must stay unmarked",
                        )
                        self.assertNotEqual(
                            opt.get("int_value"),
                            EGRESS_MARK,
                            f"{where}: static cluster {c['name']} must stay unmarked",
                        )
        return dfp

    def test_every_dfp_cluster_in_every_rendered_template_is_marked_and_static_ones_are_not(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _render_real(root)
            seen = {}
            for name in TEMPLATES:
                text = (root / "config/generated" / name).read_text(encoding="utf-8")
                seen[name] = self._assert_marked(name, yaml.safe_load(text))
                self.assertEqual(guard_mod.egress_mark_problems(text), [], name)
            self.assertEqual(seen, {"envoy.yaml": 1, "envoy-a.yaml": 1, "envoy-b.yaml": 1, "envoy-standard.yaml": 2})
        # With the AI guard on (its ext_proc cluster and the loopback drill sink are static).
        on = {"enabled": True, "workers": 2, "drill_key": "0f" * 32,
              "apps": [{"id": "chatgpt", "hosts": ["chatgpt.com"], "fail_mode": "open"}]}
        tpl = (ROOT / "config/envoy-standard.yaml.tmpl").read_text(encoding="utf-8")
        out = renderer.render_text(ROOT, tpl, {"classify_jwt": "a.b.c", "ai_guard": on}, guard_template=True,
                                   proxy_guard=_fixture_guard())
        self.assertEqual(self._assert_marked("standard+ai", yaml.safe_load(out)), 2)

    def test_static_bind_refusals_for_linger_only_sidecar_upstream(self):
        """Founder 9 Dec: each forbidden static bind shape must fail _assert_marked."""
        tpl = (ROOT / "config/envoy-standard.yaml.tmpl").read_text(encoding="utf-8")
        good = renderer.render_text(
            ROOT, tpl, {"classify_jwt": "a.b.c"}, guard_template=True, proxy_guard=_fixture_guard()
        )
        base = yaml.safe_load(good)
        self._assert_marked("standard-good", base)

        def _cluster(cfg: dict, name: str) -> dict:
            for c in cfg["static_resources"]["clusters"]:
                if c.get("name") == name:
                    return c
            self.fail(f"cluster {name} missing")

        # 1) A second socket option on sidecar_upstream.
        two_opts = copy.deepcopy(base)
        _cluster(two_opts, "sidecar_upstream")["upstream_bind_config"]["socket_options"].append(
            {"description": "extra", "level": 1, "name": 1, "int_value": 0, "state": "STATE_PREBIND"}
        )
        with self.assertRaises(AssertionError):
            self._assert_marked("two-opts", two_opts)

        # 2) source_address on sidecar_upstream (fixed sport / any bind address).
        with_src = copy.deepcopy(base)
        _cluster(with_src, "sidecar_upstream")["upstream_bind_config"]["source_address"] = {
            "address": "0.0.0.0",
            "port_value": 17001,
        }
        with self.assertRaises(AssertionError):
            self._assert_marked("source-address", with_src)

        # 3) upstream_bind_config on another static cluster.
        other = copy.deepcopy(base)
        _cluster(other, "sidecar_cluster")["upstream_bind_config"] = copy.deepcopy(
            SIDECAR_UPSTREAM_ABORTIVE_BIND
        )
        with self.assertRaises(AssertionError):
            self._assert_marked("other-static", other)

        # 4) The egress mark on sidecar_upstream.
        marked = copy.deepcopy(base)
        _cluster(marked, "sidecar_upstream")["upstream_bind_config"]["socket_options"] = [
            {
                "description": "amastan-proxy-egress-mark",
                "level": 1,
                "name": 36,
                "int_value": EGRESS_MARK,
                "state": "STATE_PREBIND",
            }
        ]
        with self.assertRaises(AssertionError):
            self._assert_marked("mark-on-sidecar-upstream", marked)

    def test_the_mark_is_the_one_the_entrypoint_rejects(self):
        self.assertEqual(guard_mod.EGRESS_MARK, EGRESS_MARK)
        ep = (ROOT / "scripts/runtime/envoy-entrypoint.sh").read_text(encoding="utf-8")
        self.assertIn(f"EGRESS_MARK=0x{EGRESS_MARK:08x}\n", ep)

    def test_sidecar_listeners_define_no_cluster(self):
        """listeners.yaml (LDS) holds listeners only; its :443 forward proxy uses the static, marked cluster."""
        text = (ROOT / "sidecar/app/templates/listeners.yaml.j2").read_text(encoding="utf-8")
        self.assertNotIn("envoy.clusters.dynamic_forward_proxy", text)
        doc = _render_listeners(_fixture_guard())
        self.assertEqual(set(doc), {"resources"})
        self.assertEqual(guard_mod.egress_mark_problems(yaml.safe_dump(doc)), [])

    def test_mark_problems_finds_an_unmarked_a_misplaced_and_a_wrong_mark(self):
        tpl = (ROOT / "config/envoy-standard.yaml.tmpl").read_text(encoding="utf-8")
        good = renderer.render_text(ROOT, tpl, {"classify_jwt": "a.b.c"}, guard_template=True, proxy_guard=_fixture_guard())
        s, e = _cluster_text(good, "dynamic_forward_proxy_https_cluster")
        mark = MARK_LINE.search(good, s, e)
        self.assertIsNotNone(mark)
        unmarked = good[:mark.start()] + good[mark.end() + 1:]
        self.assertTrue(any("dynamic_forward_proxy_https_cluster" in p for p in guard_mod.egress_mark_problems(unmarked)),
                        guard_mod.egress_mark_problems(unmarked))
        wrong = good[:mark.start()] + mark.group(0).replace(str(EGRESS_MARK), "7") + good[mark.end():]
        self.assertNotEqual(guard_mod.egress_mark_problems(wrong), [])
        ss, _ = _cluster_text(good, "sidecar_cluster")
        line_end = good.index("\n", ss) + 1
        static = good[:line_end] + "      upstream_bind_config:\n        socket_options:\n" + mark.group(0) + "\n" \
            + good[line_end:]
        self.assertTrue(any("sidecar_cluster" in p or "static" in p for p in guard_mod.egress_mark_problems(static)),
                        guard_mod.egress_mark_problems(static))

    def test_mark_problems_require_the_no_port_option_beside_the_mark(self):
        """Fix round 1 (review P1-1): dropping IP_BIND_ADDRESS_NO_PORT must not pass silently."""
        tpl = (ROOT / "config/envoy-standard.yaml.tmpl").read_text(encoding="utf-8")
        good = renderer.render_text(ROOT, tpl, {"classify_jwt": "a.b.c"}, guard_template=True, proxy_guard=_fixture_guard())
        self.assertEqual(len(NO_PORT_LINE.findall(good)), 2)
        s, e = _cluster_text(good, "dynamic_forward_proxy_cluster")
        np = NO_PORT_LINE.search(good, s, e)
        dropped = good[:np.start()] + good[np.end() + 1:]
        self.assertTrue(any("dynamic_forward_proxy_cluster" in p for p in guard_mod.egress_mark_problems(dropped)),
                        guard_mod.egress_mark_problems(dropped))
        wrong = good[:np.start()] + np.group(0).replace("int_value: 1,", "int_value: 0,") + good[np.end():]
        self.assertNotEqual(guard_mod.egress_mark_problems(wrong), [])

    def test_renderer_refuses_a_dfp_cluster_without_its_mark_placeholder(self):
        placeholder = "# " + renderer.EGRESS_MARK_PLACEHOLDER
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _render_real(root)
            tpl = root / "config/envoy-standard.yaml.tmpl"
            original = tpl.read_text(encoding="utf-8")
            self.assertEqual(original.count(placeholder), 2)
            tpl.write_text(original.replace(placeholder, "# dropped", 1), encoding="utf-8")
            with self.assertRaisesRegex(renderer.RenderError, "egress mark"):
                renderer.render(root, resolv_conf=root / "absent", host_addresses=[], docker_gateway_addresses=[])
            # ... and one on a static cluster.
            tpl.write_text(original.replace("    - name: sidecar_cluster\n",
                                            f"    - name: sidecar_cluster\n      {placeholder}\n", 1), encoding="utf-8")
            with self.assertRaisesRegex(renderer.RenderError, "egress mark"):
                renderer.render(root, resolv_conf=root / "absent", host_addresses=[], docker_gateway_addresses=[])


def _docker_ready(*images: str) -> bool:
    if not shutil.which("docker"):
        return False
    try:
        return all(subprocess.run(["docker", "image", "inspect", i], capture_output=True, timeout=30).returncode == 0
                   for i in images)
    except (OSError, subprocess.TimeoutExpired):
        return False


def live_only(ready: bool, why: str):
    """Skip a live class when docker or a pinned image is missing, except in a gate run
    (AMASTAN_REQUIRE_LIVE=1): there a check that cannot run is a failure (review P3-1, RULES 5)."""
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


STUB_DNS = r"""
import os, socket, struct, threading
from http.server import BaseHTTPRequestHandler, HTTPServer
SELF = os.environ["SELF_IP"]
ZONE = {"rebind.test": ["127.0.0.1", "172.18.0.5"], "mgmt.test": [os.environ["MGMT_IP"]],
        "allowed.test": [SELF],
        # the fake sidecar answers CONNECT to *passthrough.test without inspection (plain DFP tunnel)
        "rebind.passthrough.test": ["127.0.0.1", "172.18.0.5"], "mgmt.passthrough.test": [os.environ["MGMT_IP"]]}
def answer(q):
    i, labels = 12, []
    while q[i]:
        labels.append(q[i + 1:i + 1 + q[i]].decode()); i += 1 + q[i]
    qtype = struct.unpack("!H", q[i + 1:i + 3])[0]
    name = ".".join(labels).lower()
    addrs = ZONE.get(name, []) if qtype == 1 else []
    out = struct.pack("!HHHHHH", struct.unpack("!H", q[:2])[0], 0x8180 | (0 if name in ZONE else 3), 1, len(addrs), 0, 0)
    out += q[12:i + 5]
    for a in addrs:
        out += b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 5, 4) + socket.inet_aton(a)
    return out
def dns():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind((SELF, 53))
    while True:
        q, peer = s.recvfrom(512); s.sendto(answer(q), peer)
class H(BaseHTTPRequestHandler):
    def do_GET(self):
        b = b"ALLOWED-UPSTREAM"; self.send_response(200); self.send_header("content-length", str(len(b)))
        self.end_headers(); self.wfile.write(b)
threading.Thread(target=dns, daemon=True).start()
HTTPServer((SELF, 80), H).serve_forever()
"""

# argv: proxy_host proxy_port proxy_protocol(0|1) then probes "GET <url>" / "CONNECT <host:port>".
# Prints "<probe> <status> <first 40 bytes of the body>"; status 0 = no HTTP answer.
CLIENT = r"""
import socket, sys
host, port, pp = sys.argv[1], int(sys.argv[2]), sys.argv[3] == "1"
for probe in sys.argv[4:]:
    method, target = probe.split(" ", 1)
    try:
        s = socket.create_connection((host, port), timeout=10)
        if pp:
            s.sendall(f"PROXY TCP4 192.0.2.7 {host} 40000 {port}\r\n".encode())
        if method == "CONNECT":
            s.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode())
        else:
            h = target.split("/")[2]
            s.sendall(f"GET {target} HTTP/1.1\r\nHost: {h}\r\nConnection: close\r\n\r\n".encode())
        data = b""
        while b"\r\n\r\n" not in data or (method == "GET" and len(data) < 4096):
            c = s.recv(4096)
            if not c:
                break
            data += c
            if method == "CONNECT" and b"\r\n\r\n" in data:
                break
        head, _, body = data.partition(b"\r\n\r\n")
        code = int(head.split(b" ")[1]) if head.startswith(b"HTTP/") else 0
        # W2-B1: the Wasm port rule names itself in a header; show it ahead of the body.
        refused = [ln.split(b":", 1)[1].strip() for ln in head.split(b"\r\n")[1:]
                   if ln.lower().startswith(b"x-swg-refused:")]
        out = (b"x-swg-refused=" + refused[0] + b" " if refused else b"") + body[:40]
    except Exception as e:
        code, out = 0, repr(e).encode()[:40]
    print(f"{probe}\t{code}\t{' '.join(out.decode(errors='replace').split())}", flush=True)
"""


def _live_config(guard: dict) -> dict:
    """A minimal forward proxy: the real guard filters around a DFP, plus the real rendered Envoy
    admin pieces (pipe admin, read-only listener on 9901 and its cluster) from envoy-standard."""
    cache = {
        "name": "guard_cache",
        "dns_lookup_family": "V4_ONLY",
        "typed_dns_resolver_config": {
            "name": "envoy.network.dns_resolver.cares",
            "typed_config": {
                "@type": "type.googleapis.com/envoy.extensions.network.dns_resolver.cares.v3.CaresDnsResolverConfig",
                "resolvers": yaml.safe_load(guard_mod.resolvers_flow_yaml(guard)),
            },
        },
    }
    filters = [
        *yaml.safe_load(guard_mod.authority_filter_yaml(guard)),
        {"name": "envoy.filters.http.dynamic_forward_proxy", "typed_config": {
            "@type": "type.googleapis.com/envoy.extensions.filters.http.dynamic_forward_proxy.v3.FilterConfig",
            "save_upstream_address": True, "dns_cache_config": cache}},
        *yaml.safe_load(guard_mod.resolved_filter_yaml(guard)),
        {"name": "envoy.filters.http.router",
         "typed_config": {"@type": "type.googleapis.com/envoy.extensions.filters.http.router.v3.Router"}},
    ]
    tpl = (ROOT / "config/envoy-standard.yaml.tmpl").read_text(encoding="utf-8")
    real = yaml.safe_load(renderer.render_text(ROOT, tpl, {"classify_jwt": "a.b.c"}, proxy_guard=guard))
    admin_listener = next(x for x in real["static_resources"]["listeners"] if x["name"] == "envoy_admin_readonly")
    admin_cluster = next(c for c in real["static_resources"]["clusters"] if c["name"] == "envoy_admin_uds")
    hcm = "type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager"
    proxy = {
        "name": "proxy",
        "address": {"socket_address": {"address": "0.0.0.0", "port_value": 10000}},
        "filter_chains": [{"filters": [{"name": "envoy.filters.network.http_connection_manager", "typed_config": {
            "@type": hcm, "stat_prefix": "guard_live",
            "upgrade_configs": [{"upgrade_type": "CONNECT"}],
            "route_config": {"virtual_hosts": [{"name": "all", "domains": ["*"], "routes": [
                {"match": {"connect_matcher": {}},
                 "route": {"cluster": "dfp", "upgrade_configs": [{"upgrade_type": "CONNECT", "connect_config": {}}]}},
                {"match": {"prefix": "/"}, "route": {"cluster": "dfp"}}]}]},
            "http_filters": filters}}]}],
    }
    dfp = {"name": "dfp", "lb_policy": "CLUSTER_PROVIDED", "cluster_type": {
        "name": "envoy.clusters.dynamic_forward_proxy",
        "typed_config": {"@type": "type.googleapis.com/envoy.extensions.clusters.dynamic_forward_proxy.v3.ClusterConfig",
                         "dns_cache_config": cache}}}
    return {"static_resources": {"listeners": [proxy, admin_listener], "clusters": [dfp, admin_cluster]},
            "admin": real["admin"]}


class LiveSwitchTests(unittest.TestCase):
    """Review P3-1: in a gate run (AMASTAN_REQUIRE_LIVE=1) a live proof that cannot run fails."""

    def _run_probe(self, env: dict) -> unittest.TestResult:
        with mock.patch.dict(os.environ, env, clear=False):
            @live_only(False, "no docker here")
            class Probe(unittest.TestCase):
                def test_x(self):
                    pass
        result = unittest.TestResult()
        unittest.defaultTestLoader.loadTestsFromTestCase(Probe).run(result)
        return result

    def test_skips_normally_and_fails_in_a_gate_run(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("AMASTAN_REQUIRE_LIVE", None)
            r = self._run_probe({})
        self.assertEqual((len(r.skipped), len(r.errors), len(r.failures)), (1, 0, 0))
        r = self._run_probe({"AMASTAN_REQUIRE_LIVE": "1"})
        self.assertEqual(len(r.skipped), 0)
        self.assertEqual(len(r.errors), 1)
        self.assertIn("AMASTAN_REQUIRE_LIVE=1", r.errors[0][1])


TLS_PROBE = r"""
import socket, ssl, struct, sys
host = sys.argv[1]
def proxy_v2():
    a = socket.inet_aton("192.0.2.7") + socket.inet_aton("192.0.2.10") + struct.pack("!HH", 40000, 443)
    return b"\r\n\r\n\x00\r\nQUIT\n" + bytes([0x21, 0x11]) + struct.pack("!H", len(a)) + a
for name, pre in (("proxy_v2_tls", proxy_v2()), ("plain_tls", b"")):
    try:
        s = socket.create_connection((host, 443), timeout=8)
        s.sendall(pre)
        ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
        t = ctx.wrap_socket(s, server_hostname="example.test")
        print(f"{name}\tok\t{t.version()}")
    except (OSError, ssl.SSLError) as e:
        print(f"{name}\tfailed\t{type(e).__name__}")
"""


@live_only(_docker_ready(ENVOY_IMAGE, PY_IMAGE) and bool(shutil.which("openssl")),
           "docker, a pinned image (Envoy, python) or openssl is not available locally")
class ResolvedAddressLiveTests(unittest.TestCase):
    """A2 on the pinned Envoy 1.30, on a private internal network created and removed here (never
    0.0.0.0 on the host), with a stub DNS that rebinds names to internal addresses:

    - a minimal HCM (the real guard blocks around a DFP): GET and CONNECT;
    - the real rendered envoy-standard (Wasm, Lua, guard) with the e2e fake sidecar as classifier:
      GET and CONNECT through :80 (PROXY v1), the :443 listener behind PROXY v2 (pinned, F-006), and
      no per-request RBAC warning from routes to non-DFP clusters.

    These are the RBAC layers alone (Envoy started directly, no egress rules). The entrypoint, the
    multi-answer fallback and the egress rules are EgressGuardLiveTests (derived image).
    """

    SUB = "10.213.97"

    @classmethod
    def setUpClass(cls):
        cls.net = f"w1a-guard-{uuid.uuid4().hex[:8]}"
        cls.tmp = tempfile.mkdtemp(prefix="w1a-guard-", dir=os.environ.get("TMPDIR"))
        os.chmod(cls.tmp, 0o755)
        dns_ip, envoy_ip, std_ip = f"{cls.SUB}.10", f"{cls.SUB}.20", f"{cls.SUB}.21"
        guard = {"version": 1, "resolvers": [{"address": dns_ip, "port": 53}], "resolver_source": "test",
                 "appliance_addresses": [f"{cls.SUB}.30", f"{cls.SUB}.31"]}
        Path(cls.tmp, "envoy.yaml").write_text(yaml.safe_dump(_live_config(guard), sort_keys=False), encoding="utf-8")
        Path(cls.tmp, "stub.py").write_text(STUB_DNS, encoding="utf-8")
        Path(cls.tmp, "client.py").write_text(CLIENT, encoding="utf-8")
        Path(cls.tmp, "tls_probe.py").write_text(TLS_PROBE, encoding="utf-8")
        std = Path(cls.tmp, "std")
        (std / "dynamic").mkdir(parents=True)
        (std / "certs").mkdir()
        tpl = (ROOT / "config/envoy-standard.yaml.tmpl").read_text(encoding="utf-8")
        cfg = {"enforce": True, "shadow": False, "tls_inspect": True, "classify_jwt": "e2e.e2e.e2e"}
        (std / "envoy.yaml").write_text(renderer.render_text(ROOT, tpl, cfg, guard_template=True, proxy_guard=guard),
                                        encoding="utf-8")
        env = Environment(loader=FileSystemLoader(str(ROOT / "sidecar/app/templates")), autoescape=False,
                          undefined=StrictUndefined)
        (std / "dynamic/listeners.yaml").write_text(env.get_template("listeners.yaml.j2").render(
            edge_policy_wasm_config="{}", **guard_mod.listener_template_vars(guard)), encoding="utf-8")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=t",
                        "-keyout", f"{std}/certs/server.key", "-out", f"{std}/certs/server.crt"],
                       check=True, capture_output=True, timeout=60)
        install_product_sds_layout(std)
        shutil.copy(ROOT / "config/my_wasm_filter.wasm", std / "my_wasm_filter.wasm")
        for dirpath, _dirs, files in os.walk(cls.tmp):
            os.chmod(dirpath, 0o755)
            for f in files:
                os.chmod(Path(dirpath, f), 0o644)

        def run(*args, timeout=120):
            return subprocess.run(["docker", *args], capture_output=True, text=True, timeout=timeout)

        cls.docker = staticmethod(run)
        try:
            cls._start(run, dns_ip, envoy_ip, std_ip, std)
        except BaseException:
            cls.tearDownClass()
            raise

    @classmethod
    def _start(cls, run, dns_ip, envoy_ip, std_ip, std):
        r = run("network", "create", "--internal", "--subnet", f"{cls.SUB}.0/24", cls.net)
        if r.returncode != 0:
            raise AssertionError(f"cannot create the test network {cls.SUB}.0/24: {r.stderr.strip()}")
        common = ["--pull", "never", "--memory", "512m"]
        starts = [
            ("run", "-d", "--name", f"{cls.net}-dns", "--network", cls.net, "--ip", dns_ip, *common,
             "-e", f"SELF_IP={dns_ip}", "-e", f"MGMT_IP={cls.SUB}.30",
             "-v", f"{cls.tmp}/stub.py:/stub.py:ro", PY_IMAGE, "python", "-u", "/stub.py"),
            ("run", "-d", "--name", f"{cls.net}-sidecar", "--network", cls.net, "--network-alias", "sidecar-a", *common,
             "-v", f"{ROOT}/tests/productization/tls-inspection-e2e/fake_sidecar.py:/app.py:ro", PY_IMAGE,
             "python3", "/app.py"),
            ("run", "-d", "--name", f"{cls.net}-envoy", "--network", cls.net, "--ip", envoy_ip, *common,
             "-v", f"{cls.tmp}/envoy.yaml:/etc/envoy/envoy.yaml:ro", ENVOY_IMAGE, "-c", "/etc/envoy/envoy.yaml"),
            # ENVOY_UID=0: Envoy as root, as compose's entrypoint runs it. The image's own entrypoint otherwise
            # drops to uid 101 without capabilities, and the DFP clusters' SO_MARK (W1-F) then fails (503).
            ("run", "-d", "--name", f"{cls.net}-std", "--network", cls.net, "--ip", std_ip, *common, "-e", "ENVOY_UID=0",
             "-v", f"{std}:/etc/envoy:ro", ENVOY_IMAGE, "-c", "/etc/envoy/envoy.yaml", "--disable-hot-restart"),
        ]
        for args in starts:
            r = run(*args)
            if r.returncode:
                raise AssertionError(f"container did not start: {r.stderr}")
        for c in (f"{cls.net}-envoy", f"{cls.net}-std"):
            deadline = time.time() + 40
            while "starting main dispatch loop" not in run("logs", c).stderr:
                if time.time() > deadline:
                    raise AssertionError(f"{c} did not start: {run('logs', c).stderr[-2000:]}")
                time.sleep(1)
        time.sleep(2)   # sidecar_cluster (STRICT_DNS) and the fake sidecar
        client = ["run", "--rm", "--network", cls.net, "--pull", "never", "-v", f"{cls.tmp}:/t:ro", PY_IMAGE, "python"]
        cls.results, cls.std_results = {}, {}
        for target, pp, probes, out in (
            (envoy_ip, "0", ["GET http://rebind.test:9901/ready", "GET http://mgmt.test/", "GET http://allowed.test/",
                             "GET http://127.0.0.1:9901/ready",
                             "CONNECT rebind.test:9901", "CONNECT mgmt.test:22", "CONNECT allowed.test:80"], cls.results),
            # The real chain refuses a port outside its list (W2-B1) before the forward proxy: the rebound name
            # goes on :80 so the resolved-address rule is what refuses it; :9901 shows the port rule.
            (std_ip, "1", ["GET http://rebind.test/ready", "GET http://rebind.test:9901/", "GET http://mgmt.test/",
                           "GET http://allowed.test/", "CONNECT rebind.passthrough.test:9901",
                           "CONNECT mgmt.passthrough.test:22", "CONNECT allowed.test:443"], cls.std_results),
        ):
            port = "10000" if target == envoy_ip else "80"
            r = run(*client, "/t/client.py", target, port, pp, *probes)
            for line in r.stdout.splitlines():
                parts = line.split("\t")
                if len(parts) == 3 and parts[1].isdigit():
                    out[parts[0]] = (int(parts[1]), parts[2])
            out["_raw"] = (r.returncode, (r.stdout + r.stderr)[-1500:])
        r = run(*client, "/t/tls_probe.py", std_ip)
        cls.tls443 = dict(line.split("\t")[:2] for line in r.stdout.splitlines())
        cls.std_logs = run("logs", f"{cls.net}-std").stderr
        print("\nA2 minimal-HCM probes:", json.dumps(cls.results, indent=1))
        print("A2 real envoy-standard probes:", json.dumps(cls.std_results, indent=1), cls.tls443)

    @classmethod
    def tearDownClass(cls):
        for c in ("dns", "sidecar", "envoy", "std"):
            subprocess.run(["docker", "rm", "-f", f"{cls.net}-{c}"], capture_output=True, timeout=60)
        subprocess.run(["docker", "network", "rm", cls.net], capture_output=True, timeout=60)
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_name_rebound_to_loopback_and_docker_range_is_denied(self):
        self.assertEqual(self.results["GET http://rebind.test:9901/ready"][0], 403, self.results)

    def test_name_pointing_at_the_appliance_is_denied(self):
        self.assertEqual(self.results["GET http://mgmt.test/"][0], 403, self.results)

    def test_loopback_literal_is_denied(self):
        self.assertEqual(self.results["GET http://127.0.0.1:9901/ready"][0], 403, self.results)

    def test_ordinary_name_is_proxied(self):
        self.assertEqual(self.results["GET http://allowed.test/"], (200, "ALLOWED-UPSTREAM"), self.results)

    def test_connect_to_a_rebound_name_is_denied(self):
        """Review P3-2: the resolved deny on CONNECT, not only on GET."""
        self.assertEqual(self.results["CONNECT rebind.test:9901"][0], 403, self.results)
        self.assertEqual(self.results["CONNECT mgmt.test:22"][0], 403, self.results)
        self.assertEqual(self.results["CONNECT allowed.test:80"][0], 200, self.results)

    def test_real_rendered_chain_denies_rebound_names_on_get_and_connect(self):
        """Review P3-2: through the real rendered http_listener (Wasm classify -> fake sidecar allow, Lua, DFP)."""
        r = self.std_results
        self.assertEqual(r["GET http://allowed.test/"], (200, "ALLOWED-UPSTREAM"), r)   # the chain does proxy
        for probe in ("GET http://rebind.test/ready", "GET http://mgmt.test/",
                      "CONNECT rebind.passthrough.test:9901", "CONNECT mgmt.passthrough.test:22"):
            self.assertEqual(r[probe][0], 403, f"{probe}: {r}")
            self.assertIn("RBAC: access denied", r[probe][1] or "RBAC: access denied", probe)
        # W2-B1 (review P3-4): plain HTTP to a port outside the list never reaches the forward proxy at all.
        self.assertEqual(r["GET http://rebind.test:9901/"][0], 403, r)
        self.assertTrue(r["GET http://rebind.test:9901/"][1].startswith("x-swg-refused=port_not_allowed"), r)

    def test_no_rbac_warning_per_request_on_non_dfp_routes(self):
        """Fix round 2 item 5: CONNECT allowed.test:443 goes to the TLS bump route (not a DFP cluster); the
        resolved deny has no address to check there and must not log a warning for each such request."""
        self.assertIn("CONNECT allowed.test:443", self.std_results)
        self.assertEqual(self.std_logs.count("Did not find filter state with key: envoy.stream.upstream_address"), 0,
                         [ln for ln in self.std_logs.splitlines() if "filter state" in ln][:3])

    def test_port_443_behind_proxy_v2_fails_the_handshake(self):
        """Review P3-4, pinned for the F-006 owner: data :443 reaches this listener with HAProxy's PROXY v2
        header and no proxy_protocol filter, so TLS fails; without the header TLS works (compose network only)."""
        self.assertEqual(self.tls443, {"proxy_v2_tls": "failed", "plain_tls": "ok"})


APPEAL_TLS_STUB = r"""
import os, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
SELF, PORT, BODY = os.environ["SELF_IP"], int(os.environ["PORT"]), os.environ["BODY"].encode()
class H(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200); self.send_header("content-length", str(len(BODY))); self.end_headers(); self.wfile.write(BODY)
    def log_message(self, *a):
        pass
ThreadingHTTPServer((SELF, PORT), H).serve_forever()
"""

APPEAL_TLS_CLIENT = r"""
import socket, sys
host, port = sys.argv[1], int(sys.argv[2])
for probe in sys.argv[3:]:
    method, target = probe.split(" ", 1)
    try:
        s = socket.create_connection((host, port), timeout=10)
        s.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode())
        data = b""
        while b"\r\n\r\n" not in data:
            c = s.recv(4096)
            if not c:
                break
            data += c
        head, _, body = data.partition(b"\r\n\r\n")
        code = int(head.split(b" ")[1]) if head.startswith(b"HTTP/") else 0
        if method == "CONNECT" and code == 200:
            s.sendall(b"GET /ready HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
            more = b""
            while len(more) < 4096:
                c = s.recv(4096)
                if not c:
                    break
                more += c
            inner_head, _, inner_body = more.partition(b"\r\n\r\n")
            text = " ".join((inner_head.split(b"\r\n")[0] + b" | " + inner_body).decode(errors="replace").split())[:200]
        else:
            text = " ".join(body[:80].decode(errors="replace").split())
    except Exception as e:
        code, text = 0, repr(e)[:200]
    print(f"{probe}\t{code}\t{text}", flush=True)
"""


@live_only(_docker_ready(ENVOY_IMAGE, PY_IMAGE),
           "docker or a pinned image (Envoy, python) is not available locally")
class AppealTlsDestGuardLiveTests(unittest.TestCase):
    """W3-R1 r6: RBAC hole for CONNECT <data>:8443 on the pinned Envoy (no nft); every other appliance
    address/port stays refused. Private 10.213.0.0/16 network only."""

    SUB = "10.213.98"
    APPEAL_PORT = 8443

    @classmethod
    def setUpClass(cls):
        cls.net = f"w3r1-appeal-guard-{uuid.uuid4().hex[:8]}"
        cls.tmp = tempfile.mkdtemp(prefix="w3r1-appeal-guard-", dir=os.environ.get("TMPDIR"))
        os.chmod(cls.tmp, 0o755)
        cls.mgmt, cls.data, cls.other = f"{cls.SUB}.30", f"{cls.SUB}.31", f"{cls.SUB}.32"
        envoy_ip = f"{cls.SUB}.20"
        guard = {
            "version": 1,
            "resolvers": [{"address": "10.9.8.7", "port": 53}],
            "resolver_source": "test",
            "appliance_addresses": [cls.mgmt, cls.data, cls.other],
            "appeal_tls_connect_address": cls.data,
        }
        Path(cls.tmp, "envoy.yaml").write_text(yaml.safe_dump(_live_config(guard), sort_keys=False), encoding="utf-8")
        Path(cls.tmp, "stub.py").write_text(APPEAL_TLS_STUB, encoding="utf-8")
        Path(cls.tmp, "client.py").write_text(APPEAL_TLS_CLIENT, encoding="utf-8")
        for dirpath, _dirs, files in os.walk(cls.tmp):
            os.chmod(dirpath, 0o755)
            for f in files:
                os.chmod(Path(dirpath, f), 0o644)

        def run(*args, timeout=120):
            return subprocess.run(["docker", *args], capture_output=True, text=True, timeout=timeout)

        cls.docker = staticmethod(run)
        try:
            r = run("network", "create", "--internal", "--subnet", f"{cls.SUB}.0/24", cls.net)
            if r.returncode != 0:
                raise AssertionError(f"cannot create the test network {cls.SUB}.0/24: {r.stderr.strip()}")
            common = ["--pull", "never", "--memory", "512m"]
            starts = [
                ("run", "-d", "--name", f"{cls.net}-data", "--network", cls.net, "--ip", cls.data, *common,
                 "-e", f"SELF_IP={cls.data}", "-e", f"PORT={cls.APPEAL_PORT}", "-e", "BODY=APPEAL-TLS-UPSTREAM",
                 "-v", f"{cls.tmp}/stub.py:/stub.py:ro", PY_IMAGE, "python", "-u", "/stub.py"),
                ("run", "-d", "--name", f"{cls.net}-envoy", "--network", cls.net, "--ip", envoy_ip, *common,
                 "-v", f"{cls.tmp}/envoy.yaml:/etc/envoy/envoy.yaml:ro", ENVOY_IMAGE, "-c", "/etc/envoy/envoy.yaml"),
            ]
            for args in starts:
                r = run(*args)
                if r.returncode:
                    raise AssertionError(f"container did not start: {r.stderr}")
            deadline = time.time() + 40
            while "starting main dispatch loop" not in run("logs", f"{cls.net}-envoy").stderr:
                if time.time() > deadline:
                    raise AssertionError(f"envoy did not start: {run('logs', f'{cls.net}-envoy').stderr[-2000:]}")
                time.sleep(1)
            probes = [
                f"CONNECT {cls.data}:{cls.APPEAL_PORT}",
                f"CONNECT {cls.data}:8444",
                f"CONNECT {cls.data}:22",
                f"CONNECT {cls.mgmt}:{cls.APPEAL_PORT}",
                f"CONNECT {cls.other}:{cls.APPEAL_PORT}",
            ]
            r = run("run", "--rm", "--network", cls.net, "--pull", "never", "-v", f"{cls.tmp}:/t:ro",
                    PY_IMAGE, "python", "/t/client.py", envoy_ip, "10000", *probes)
            cls.results = {}
            for line in r.stdout.splitlines():
                parts = line.split("\t")
                if len(parts) == 3 and parts[1].isdigit():
                    cls.results[parts[0]] = (int(parts[1]), parts[2])
            cls.results["_raw"] = (r.returncode, (r.stdout + r.stderr)[-1500:])
            print("\nW3-R1 appeal TLS dest-guard probes:", json.dumps(cls.results, indent=1))
        except BaseException:
            cls.tearDownClass()
            raise

    @classmethod
    def tearDownClass(cls):
        for c in ("data", "envoy"):
            subprocess.run(["docker", "rm", "-f", f"{cls.net}-{c}"], capture_output=True, timeout=60)
        subprocess.run(["docker", "network", "rm", cls.net], capture_output=True, timeout=60)
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_connect_data_8443_reaches_upstream_stub(self):
        probe = f"CONNECT {self.data}:{self.APPEAL_PORT}"
        self.assertEqual(self.results[probe][0], 200, self.results)
        self.assertIn("APPEAL-TLS-UPSTREAM", self.results[probe][1], self.results)

    def test_connect_data_other_ports_refused(self):
        for probe in (f"CONNECT {self.data}:8444", f"CONNECT {self.data}:22"):
            self.assertEqual(self.results[probe][0], 403, f"{probe}: {self.results}")

    def test_connect_mgmt_and_other_appliance_8443_refused(self):
        for probe in (f"CONNECT {self.mgmt}:{self.APPEAL_PORT}", f"CONNECT {self.other}:{self.APPEAL_PORT}"):
            self.assertEqual(self.results[probe][0], 403, f"{probe}: {self.results}")


def _appeal_nft_live_mark_yaml() -> str:
    """Egress-mark block inserted into yaml.safe_dump output for AppealTlsEgressNftLiveTests.

    ``yaml.safe_dump`` places cluster keys at 4 spaces under ``  - name: dfp``; upstream_bind_config
    must sit at that same field indent (4) with children at 6 so F-001 / the entrypoint awk check pass.
    """
    return (
        "    # amastan-proxy-egress-mark v1 mark=0x46303031\n"
        "    upstream_bind_config:\n"
        "      source_address: { address: 0.0.0.0, port_value: 0 }\n"
        "      socket_options:\n"
        f"      - {{ description: amastan-proxy-egress-mark, level: 1, name: 36, "
        f"int_value: {EGRESS_MARK}, state: STATE_PREBIND }}\n"
        "      - { description: amastan-proxy-egress-bind-no-port, level: 0, name: 24, "
        "int_value: 1, state: STATE_PREBIND }\n"
    )


# envoy-entrypoint.sh:129 — resolved-address deny prefixes are read only in this flow style.
_ENTRYPOINT_UPSTREAM_IP_FLOW = re.compile(
    r'upstream_ip: \{ address_prefix: "([0-9.]*)", prefix_len: ([0-9]*) \}'
)


def _to_entrypoint_upstream_ip_flow(body: str) -> str:
    """Same transform AppealTlsEgressNftLiveTests applies so the F-001 sed at envoy-entrypoint.sh:129 matches."""
    return re.sub(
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


class AppealTlsEgressNftLiveFixtureTests(unittest.TestCase):
    """W3-R1 r8/r9: live nft fixture must satisfy F-001 mark + entrypoint :129 flow-style regex."""

    def test_mark_yaml_indent_satisfies_f001_egress_mark_check(self):
        # Reproduce the live setUpClass YAML shape without Docker.
        mgmt, data, other = "10.213.99.30", "10.213.99.31", "10.213.99.32"
        guard = {
            "version": 1,
            "resolvers": [{"address": "10.9.8.7", "port": 53}],
            "resolver_source": "test",
            "appliance_addresses": [mgmt, data, other],
            "appeal_tls_connect_address": data,
        }
        body = yaml.safe_dump(_live_config(guard), sort_keys=False)
        needle = "  - name: dfp\n    lb_policy: CLUSTER_PROVIDED\n"
        self.assertIn(needle, body)
        marked = body.replace(needle, needle + _appeal_nft_live_mark_yaml(), 1)
        self.assertEqual(
            guard_mod.egress_mark_problems(marked),
            [],
            "live mark_yaml indent must satisfy F-001 (4-space upstream_bind_config under dfp)",
        )
        flowed = _to_entrypoint_upstream_ip_flow(marked)
        found = _ENTRYPOINT_UPSTREAM_IP_FLOW.findall(flowed)
        self.assertGreaterEqual(len(found), 1, "entrypoint :129 flow-style upstream_ip must appear after transform")
        self.assertTrue(
            any(addr == data and plen == "32" for addr, plen in found),
            f"data /32 must be among flow-style upstream_ip lines: {found}",
        )
        # Block-style leftovers would not match the entrypoint sed — none may remain.
        self.assertIsNone(
            re.search(r"(?m)^[ \t]*upstream_ip:\n[ \t]+address_prefix:", flowed),
            "block-style upstream_ip must be rewritten to flow style for envoy-entrypoint.sh:129",
        )

    def test_entrypoint_cites_in_this_file_name_the_deny_prefix_sed(self):
        """W6F-P4 round 2: the comments and messages in this file cite the entrypoint line whose sed reads the
        resolved-address deny prefixes (flow style). The W6R accept code moved that line; the cites kept the old one."""
        src = Path(__file__).read_text(encoding="utf-8")
        cites = [int(n) for n in re.findall(r"\bentrypoint(?:\.sh)?\s?:(\d+)", src)]
        self.assertGreaterEqual(len(cites), 5, cites)
        lines = (ROOT / "scripts/runtime/envoy-entrypoint.sh").read_text(encoding="utf-8").splitlines()
        sed = [n for n, ln in enumerate(lines, 1)
               if ln.startswith("mapfile -t denied < <(sed ") and "upstream_ip: { address_prefix:" in ln]
        self.assertEqual(len(sed), 1, sed)
        self.assertEqual(sorted(set(cites)), sed, f"cites {sorted(set(cites))}; the deny-prefix sed is at {sed}")
        # ... and it reads the flow style _ENTRYPOINT_UPSTREAM_IP_FLOW mirrors.
        self.assertIn(r'upstream_ip: { address_prefix: "\([0-9.]*\)", prefix_len: \([0-9]*\) }', lines[sed[0] - 1])

    def test_live_class_passes_swg_data_ip_into_envoy_container(self):
        src = Path(__file__).read_text(encoding="utf-8")
        # Match the class definition line only (not this assertion's own string literal).
        m = re.search(r"(?m)^class AppealTlsEgressNftLiveTests\(unittest\.TestCase\):", src)
        self.assertIsNotNone(m)
        start = m.start()
        end = src.find("\nclass ", start + 1)
        chunk = src[start:end if end != -1 else len(src)]
        self.assertRegex(chunk, r'''(?s)["']-e["'].*SWG_DATA_IP=\{cls\.data\}''')
        self.assertRegex(
            chunk,
            r'(?s)upstream_ip: \{ address_prefix: |"\'\s*\+\s*m\.group\(1\).*prefix_len:',
            "live class must rewrite upstream_ip to the flow style envoy-entrypoint.sh:129 parses",
        )


@live_only(_docker_ready(DERIVED_ENVOY_IMAGE, ENVOY_IMAGE, PY_IMAGE) and bool(shutil.which("openssl")),
           f"docker, {DERIVED_ENVOY_IMAGE} (docker build -f Dockerfile.envoy -t {DERIVED_ENVOY_IMAGE} .), the pinned "
           "Envoy or python image, or openssl is not available locally")
class AppealTlsEgressNftLiveTests(unittest.TestCase):
    """W3-R1 r7: derived Envoy + real entrypoint nft rules: CONNECT <data>:8443 reaches a stub;
    <data>:8444 and <data>:22 are refused. Private 10.213.0.0/16 network only."""

    SUB = "10.213.99"
    APPEAL_PORT = 8443

    @classmethod
    def setUpClass(cls):
        cls.net = f"w3r1-appeal-nft-{uuid.uuid4().hex[:8]}"
        cls.tmp = tempfile.mkdtemp(prefix="w3r1-appeal-nft-", dir=os.environ.get("TMPDIR"))
        os.chmod(cls.tmp, 0o755)
        cls.mgmt, cls.data, cls.other = f"{cls.SUB}.30", f"{cls.SUB}.31", f"{cls.SUB}.32"
        envoy_ip = f"{cls.SUB}.20"
        guard = {
            "version": 1,
            "resolvers": [{"address": "10.9.8.7", "port": 53}],
            "resolver_source": "test",
            "appliance_addresses": [cls.mgmt, cls.data, cls.other],
            "appeal_tls_connect_address": cls.data,
        }
        cfg = _live_config(guard)
        # Mark the DFP cluster and emit upstream_ip in the flow style the renderer produces and
        # envoy-entrypoint.sh's F-001 checks parse (never relax the entrypoint checks).
        body = yaml.safe_dump(cfg, sort_keys=False)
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
        needle = "  - name: dfp\n    lb_policy: CLUSTER_PROVIDED\n"
        if needle not in body:
            raise AssertionError(f"live config lost the dfp cluster:\n{body[:500]}")
        body = body.replace(needle, needle + _appeal_nft_live_mark_yaml(), 1)
        header = "\n".join(
            m for m in (guard_mod.egress_nft_ipv4_marker(guard), guard_mod.egress_nft_appeal_tls_marker(guard)) if m
        )
        envoy_dir = Path(cls.tmp, "envoy")
        envoy_dir.mkdir()
        (envoy_dir / "envoy.yaml").write_text(header + "\n" + body, encoding="utf-8")
        (envoy_dir / "certs").mkdir()
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=t",
             "-keyout", str(envoy_dir / "certs/server.key"), "-out", str(envoy_dir / "certs/server.crt")],
            check=True, capture_output=True, timeout=60,
        )
        shutil.copy(envoy_dir / "certs/server.crt", envoy_dir / "certs/ca.crt")
        install_product_sds_layout(envoy_dir)
        Path(cls.tmp, "stub.py").write_text(APPEAL_TLS_STUB, encoding="utf-8")
        Path(cls.tmp, "client.py").write_text(APPEAL_TLS_CLIENT, encoding="utf-8")
        for dirpath, _dirs, files in os.walk(cls.tmp):
            os.chmod(dirpath, 0o755)
            for f in files:
                os.chmod(Path(dirpath, f), 0o644)

        def run(*args, timeout=120):
            return subprocess.run(["docker", *args], capture_output=True, text=True, timeout=timeout)

        cls.docker = staticmethod(run)
        try:
            r = run("network", "create", "--internal", "--subnet", f"{cls.SUB}.0/24", cls.net)
            if r.returncode != 0:
                raise AssertionError(f"cannot create the test network {cls.SUB}.0/24: {r.stderr.strip()}")
            common = ["--pull", "never", "--memory", "512m"]
            starts = [
                ("run", "-d", "--name", f"{cls.net}-data", "--network", cls.net, "--ip", cls.data, *common,
                 "-e", f"SELF_IP={cls.data}", "-e", f"PORT={cls.APPEAL_PORT}", "-e", "BODY=APPEAL-TLS-NFT-UPSTREAM",
                 "-v", f"{cls.tmp}/stub.py:/stub.py:ro", PY_IMAGE, "python", "-u", "/stub.py"),
                ("run", "-d", "--name", f"{cls.net}-envoy", "--network", cls.net, "--ip", envoy_ip, *common,
                 "--cap-add", "NET_ADMIN",
                 "-e", f"AMASTAN_E2E_UNGUARDED_SUBNETS={cls.SUB}.0/24",
                 "-e", f"SWG_DATA_IP={cls.data}",
                 "-v", f"{envoy_dir}:/etc/envoy:ro",
                 "-v", f"{ROOT}/scripts/runtime/envoy-entrypoint.sh:/usr/local/bin/amastan-envoy-entrypoint.sh:ro",
                 "--entrypoint", "/bin/bash", DERIVED_ENVOY_IMAGE,
                 "/usr/local/bin/amastan-envoy-entrypoint.sh",
                 "envoy", "-c", "/etc/envoy/envoy.yaml", "--disable-hot-restart"),
            ]
            for args in starts:
                r = run(*args)
                if r.returncode:
                    raise AssertionError(f"container did not start: {r.stderr}")
            deadline = time.time() + 60
            logs = ""
            while time.time() < deadline:
                logs = run("logs", f"{cls.net}-envoy").stdout + run("logs", f"{cls.net}-envoy").stderr
                if "starting main dispatch loop" in logs:
                    break
                if "ERROR: refusing to start Envoy" in logs:
                    raise AssertionError(f"envoy refused to start: {logs[-3000:]}")
                time.sleep(1)
            else:
                raise AssertionError(f"envoy did not start: {logs[-3000:]}")
            probes = [
                f"CONNECT {cls.data}:{cls.APPEAL_PORT}",
                f"CONNECT {cls.data}:8444",
                f"CONNECT {cls.data}:22",
            ]
            r = run("run", "--rm", "--network", cls.net, "--pull", "never", "-v", f"{cls.tmp}:/t:ro",
                    PY_IMAGE, "python", "/t/client.py", envoy_ip, "10000", *probes)
            cls.results = {}
            for line in r.stdout.splitlines():
                parts = line.split("\t")
                if len(parts) == 3 and parts[1].isdigit():
                    cls.results[parts[0]] = (int(parts[1]), parts[2])
            cls.results["_raw"] = (r.returncode, (r.stdout + r.stderr)[-1500:])
            cls.chain = run("exec", f"{cls.net}-envoy", "nft", "list", "chain", "inet", "amastan_egress", "output")
            print("\nW3-R1 appeal TLS nft egress probes:", json.dumps(cls.results, indent=1))
            print("W3-R1 appeal TLS nft chain:\n", cls.chain.stdout)
        except BaseException:
            cls.tearDownClass()
            raise

    @classmethod
    def tearDownClass(cls):
        for c in ("data", "envoy"):
            subprocess.run(["docker", "rm", "-f", f"{cls.net}-{c}"], capture_output=True, timeout=60)
        subprocess.run(["docker", "network", "rm", cls.net], capture_output=True, timeout=60)
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_nft_chain_has_data_8443_accept_before_reject(self):
        text = self.chain.stdout
        # Real nft list chain prints bare IPv4 (no /32) for a single-host match.
        accept = f"ip daddr {self.data} tcp dport {self.APPEAL_PORT} accept"
        self.assertIn(accept, text)
        self.assertNotIn(f"ip daddr {self.data}/32 tcp dport {self.APPEAL_PORT} accept", text)
        reject = "ip daddr @internal4 meta l4proto 6 counter"
        self.assertIn(reject, text)
        self.assertLess(text.index(accept), text.index(reject))

    def test_connect_data_8443_reaches_upstream_stub(self):
        probe = f"CONNECT {self.data}:{self.APPEAL_PORT}"
        self.assertEqual(self.results[probe][0], 200, self.results)
        self.assertIn("APPEAL-TLS-NFT-UPSTREAM", self.results[probe][1], self.results)

    def test_connect_data_8444_and_22_refused(self):
        for probe in (f"CONNECT {self.data}:8444", f"CONNECT {self.data}:22"):
            code, _text = self.results[probe]
            self.assertIn(code, (403, 503), f"{probe}: {self.results}")
            self.assertNotIn("APPEAL-TLS-NFT-UPSTREAM", self.results[probe][1], f"{probe}: {self.results}")


EGRESS_STUB_DNS = r"""
import os, socket, struct
SELF = os.environ["SELF_IP"]
SITE, HANG, NBR, APPL, REFUSE80 = (os.environ[k] for k in ("SITE_IP", "HANG_IP", "NBR_IP", "APPL_IP", "REFUSE80_IP"))
# First answer allowed (a routed customer host whose port refuses, or an address that never answers), second
# internal: loopback (Envoy's read-only admin), a neighbour on the attached network, an appliance address.
# The fake sidecar answers CONNECT to *.passthrough.test as a plain DFP tunnel (no inspection).
# GET names (*.test) are probed on :80 (W2-B1: plain HTTP to another port is refused before the forward proxy),
# where SITE answers, so their refusing first address is REFUSE80 (a routed customer address with :80 closed).
ZONE = {}
for zone, refusing in ((".test", REFUSE80), (".passthrough.test", SITE)):
    ZONE["allowed" + zone] = [SITE]
    ZONE["multi" + zone] = [refusing, "127.0.0.1"]
    for kind, first in (("refuse", refusing), ("hang", HANG)):
        for target, addr in (("lo", "127.0.0.1"), ("nbr", NBR), ("app", APPL)):
            ZONE[f"{kind}-{target}{zone}"] = [first, addr]
def answer(q):
    i, labels = 12, []
    while q[i]:
        labels.append(q[i + 1:i + 1 + q[i]].decode()); i += 1 + q[i]
    qtype = struct.unpack("!H", q[i + 1:i + 3])[0]
    name = ".".join(labels).lower()
    addrs = ZONE.get(name, []) if qtype == 1 else []
    out = struct.pack("!HHHHHH", struct.unpack("!H", q[:2])[0], 0x8180 | (0 if name in ZONE else 3), 1, len(addrs), 0, 0)
    out += q[12:i + 5]
    for a in addrs:
        out += b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 5, 4) + socket.inet_aton(a)
    return out
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind((SELF, 53))
while True:
    q, peer = s.recvfrom(512)
    try:
        s.sendto(answer(q), peer)
    except (IndexError, struct.error, UnicodeDecodeError):
        pass
"""

# PORTS="port:body,..." on SELF_IP; ROUTE="<cidr> via <gw>" first (the routed customer side).
EGRESS_SERVE = r"""
import os, subprocess, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
if os.environ.get("ROUTE"):
    subprocess.run(["ip", "route", "add", *os.environ["ROUTE"].split()], check=True)
SELF = os.environ["SELF_IP"]
def serve(port, body):
    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            b = body.encode()
            self.send_response(200); self.send_header("content-length", str(len(b))); self.end_headers(); self.wfile.write(b)
        def log_message(self, *a):
            pass
    ThreadingHTTPServer((SELF, int(port)), H).serve_forever()
items = [i.split(":", 1) for i in os.environ["PORTS"].split(",")]
for port, body in items[1:]:
    threading.Thread(target=serve, args=(port, body), daemon=True).start()
serve(*items[0])
"""

# argv: proxy_host proxy_port probes...; all probes at once (a hanging first address costs Envoy's 15 s
# connect timeout). After a CONNECT 200 it asks the tunnel GET /ready, so the line shows what was reached.
EGRESS_CLIENT = r"""
import socket, sys, threading
host, port = sys.argv[1], int(sys.argv[2])
probes = sys.argv[3:]
out = [""] * len(probes)
def run(i, probe):
    method, target = probe.split(" ", 1)
    try:
        s = socket.create_connection((host, port), timeout=40)
        s.sendall(f"PROXY TCP4 192.0.2.7 {host} 40000 {port}\r\n".encode())
        if method == "CONNECT":
            s.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode())
        else:
            s.sendall(f"GET {target} HTTP/1.1\r\nHost: {target.split('/')[2]}\r\nConnection: close\r\n\r\n".encode())
        data = b""
        while b"\r\n\r\n" not in data:
            c = s.recv(4096)
            if not c:
                break
            data += c
        head, _, body = data.partition(b"\r\n\r\n")
        code = int(head.split(b" ")[1]) if head.startswith(b"HTTP/") else 0
        length = None
        if method == "CONNECT" and code == 200:
            s.sendall(b"GET /ready HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        else:
            length = next((int(h.split(b":", 1)[1]) for h in head.split(b"\r\n")
                           if h.lower().startswith(b"content-length:")), None)
        while (length is None or len(body) < length) and len(body) < 8192:
            c = s.recv(4096)
            if not c:
                break
            body += c
        if method == "CONNECT" and code == 200:
            inner_head, _, inner_body = body.partition(b"\r\n\r\n")
            body = inner_head.split(b"\r\n")[0] + b" | " + inner_body   # what answered, and its body
        text = " ".join(body.decode(errors="replace").split())[:200]
    except Exception as e:
        code, text = 0, repr(e)[:200]
    out[i] = f"{probe}\t{code}\t{text}"
threads = [threading.Thread(target=run, args=(i, p)) for i, p in enumerate(probes)]
for th in threads:
    th.start()
for th in threads:
    th.join()
print("\n".join(out), flush=True)
"""

# argv: proxy_host proxy_port host:port...; opens one CONNECT tunnel per target, one after the other, and keeps
# every one open until all are tried (review P1-1). Prints "target<TAB>status line".
EGRESS_HOLD_CLIENT = r"""
import socket, sys
host, port = sys.argv[1], int(sys.argv[2])
held, out = [], []
for target in sys.argv[3:]:
    try:
        s = socket.create_connection((host, port), timeout=30)
        s.sendall(f"PROXY TCP4 192.0.2.7 {host} 40000 {port}\r\nCONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode())
        data = b""
        while b"\r\n\r\n" not in data:
            c = s.recv(4096)
            if not c:
                break
            data += c
        out.append(target + "\t" + data.split(b"\r\n", 1)[0].decode(errors="replace"))
        held.append(s)
    except Exception as e:
        out.append(target + "\t" + repr(e))
print("\n".join(out), flush=True)
"""

# In the Envoy container's netns, unmarked (docker exec): "host:port<TAB>rc<TAB>answer"; rc 124 = no answer in 4 s.
EGRESS_CONTROL = r"""
for t in "$@"; do
  out=$(timeout 4 bash -c "exec 3<>/dev/tcp/${t%:*}/${t#*:} && printf 'GET /ready HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n' >&3 && cat <&3" 2>&1)
  rc=$?
  printf '%s\t%s\t%s\n' "$t" "$rc" "$(printf '%s' "$out" | tr -s '\r\n' '  ' | tail -c 160)"
done
"""


def _caps(status: str) -> dict[str, int]:
    return {k: int(v, 16) for k, v in re.findall(r"^(Cap\w+):\s*([0-9a-f]+)$", status, re.M)}


CAP_NET_ADMIN, CAP_NET_RAW = 12, 13


@live_only(_docker_ready(DERIVED_ENVOY_IMAGE, ENVOY_IMAGE, PY_IMAGE) and bool(shutil.which("openssl")),
           f"docker, {DERIVED_ENVOY_IMAGE} (docker build -f Dockerfile.envoy -t {DERIVED_ENVOY_IMAGE} .), the pinned "
           "Envoy or python image, or openssl is not available locally")
class EgressGuardLiveTests(unittest.TestCase):
    """W1-F, F-001 multi-answer fallback: the derived image and the real entrypoint (compose's argv, NET_ADMIN),
    the real rendered envoy-standard (Wasm -> e2e fake sidecar, Lua, both RBAC layers, marked DFP clusters).

    Two private macvlan networks, created and removed here (internal; Docker's bridge firewall drops routed
    off-subnet frames, macvlan does not):
    - A 10.213.111.0/24, attached to Envoy (.20): stub DNS (.10), a neighbour service (.30), the router (.2);
    - B 10.213.112.0/24, a routed customer intranet (Envoy reaches it via the router, it is not attached): a site
      (.20; :80 answers, :9901 refuses), an "appliance" address (.50, in the guard's appliance list), and .99,
      which the router black-holes (an address that never answers).
    Each name answers [allowed first address that refuses or hangs, internal address]: GET and CONNECT, then
    the same after `docker restart`. Then four starts that must be refused, each with one ERROR line.
    """

    A, B = "10.213.111", "10.213.112"
    HOLD_PORTS = tuple(range(81, 89))       # review P1-1: 8 tunnels held open ...
    PORT_RANGE = "40000 40003"              # ... through an Envoy with 4 ephemeral ports (its own netns only)
    VARIANTS = ("multi", "refuse-lo", "hang-lo", "refuse-nbr", "hang-nbr", "refuse-app", "hang-app")
    # W2-B1: plain HTTP may use 80, 443 and the admin's ports only, so the GET probes go to :80, where the
    # neighbour and the appliance also answer with their markers. Loopback :80 and :443 are Envoy's own
    # listeners (no marker either way), so the loopback variants keep their egress proof on CONNECT (the same
    # marked DFP cluster) and their GET on :9901 shows the port rule instead.
    GET_EGRESS_VARIANTS = ("refuse-nbr", "hang-nbr", "refuse-app", "hang-app")
    LOOPBACK_VARIANTS = ("multi", "refuse-lo", "hang-lo")
    MARKERS = ("LIVE", "NEIGHBOUR", "APPLIANCE")

    @classmethod
    def setUpClass(cls):
        cls.p = f"w1f-egress-{uuid.uuid4().hex[:8]}"
        cls.tmp = tempfile.mkdtemp(prefix="w1f-egress-", dir=os.environ.get("TMPDIR"))
        os.chmod(cls.tmp, 0o755)
        A, B = cls.A, cls.B
        guard = {"version": 1, "resolvers": [{"address": f"{A}.10", "port": 53}], "resolver_source": "test",
                 "appliance_addresses": [f"{B}.50", f"{B}.51"]}
        for name, body in (("stub.py", EGRESS_STUB_DNS), ("serve.py", EGRESS_SERVE), ("client.py", EGRESS_CLIENT),
                           ("hold.py", EGRESS_HOLD_CLIENT)):
            Path(cls.tmp, name).write_text(body, encoding="utf-8")
        std = Path(cls.tmp, "std")
        (std / "dynamic").mkdir(parents=True)
        (std / "certs").mkdir()
        tpl = (ROOT / "config/envoy-standard.yaml.tmpl").read_text(encoding="utf-8")
        cfg = {"enforce": True, "shadow": False, "tls_inspect": True, "classify_jwt": "e2e.e2e.e2e"}
        rendered = renderer.render_text(ROOT, tpl, cfg, guard_template=True, proxy_guard=guard)
        (std / "envoy.yaml").write_text(rendered, encoding="utf-8")
        env = Environment(loader=FileSystemLoader(str(ROOT / "sidecar/app/templates")), autoescape=False,
                          undefined=StrictUndefined)
        (std / "dynamic/listeners.yaml").write_text(env.get_template("listeners.yaml.j2").render(
            edge_policy_wasm_config="{}", **guard_mod.listener_template_vars(guard)), encoding="utf-8")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=t",
                        "-keyout", f"{std}/certs/server.key", "-out", f"{std}/certs/server.crt"],
                       check=True, capture_output=True, timeout=60)
        install_product_sds_layout(std)
        shutil.copy(ROOT / "config/my_wasm_filter.wasm", std / "my_wasm_filter.wasm")
        nomark = Path(cls.tmp, "nomark")
        shutil.copytree(std, nomark)
        (nomark / "envoy.yaml").write_text(MARK_LINE.sub("", rendered), encoding="utf-8")
        for dirpath, _dirs, files in os.walk(cls.tmp):
            os.chmod(dirpath, 0o755)
            for f in files:
                os.chmod(Path(dirpath, f), 0o644)
        cls.std, cls.nomark = std, nomark

        def run(*args, timeout=120):
            return subprocess.run(["docker", *args], capture_output=True, text=True, timeout=timeout)

        cls.docker = staticmethod(run)
        try:
            cls._start(run)
        except BaseException:
            cls.tearDownClass()
            raise

    @classmethod
    def _envoy_args(cls, image: str, config_dir: Path, *, cap: bool = True, knob: bool = True,
                    accept: str | None = None) -> list[str]:
        # compose's entrypoint argv; the 10.x test network is outside 172.16/12, so the P2-3 subnet check
        # needs the e2e exemption (logged as a WARNING) unless the test is that check (W6R: then nothing, or the
        # operator setting AMASTAN_ENVOY_ACCEPT_ATTACHED_SUBNETS as compose passes it from .env).
        return [*(["--cap-add", "NET_ADMIN"] if cap else []),
                *(["-e", f"AMASTAN_E2E_UNGUARDED_SUBNETS={cls.A}.0/24"] if knob else []),
                *(["-e", f"AMASTAN_ENVOY_ACCEPT_ATTACHED_SUBNETS={accept}"] if accept is not None else []),
                "--network", cls.net_a, "--pull", "never", "--memory", "512m",
                "-v", f"{config_dir}:/etc/envoy:ro",
                "-v", f"{ROOT}/scripts/runtime/envoy-entrypoint.sh:/usr/local/bin/amastan-envoy-entrypoint.sh:ro",
                "--entrypoint", "/bin/bash", image, "/usr/local/bin/amastan-envoy-entrypoint.sh",
                "envoy", "-c", "/etc/envoy/envoy.yaml", "--disable-hot-restart"]

    @classmethod
    def _start(cls, run):
        A, B, p = cls.A, cls.B, cls.p
        cls.net_a, cls.net_b = f"{p}-a", f"{p}-b"
        for net, sub in ((cls.net_a, A), (cls.net_b, B)):
            # Fixed addresses sit below --ip-range: a container without one never takes them.
            r = run("network", "create", "-d", "macvlan", "--internal", "--subnet", f"{sub}.0/24",
                    "--ip-range", f"{sub}.128/25", net)
            if r.returncode:
                raise AssertionError(f"cannot create the test network {sub}.0/24: {r.stderr.strip()}")
        common = ["--pull", "never", "--memory", "128m"]
        serve = ["-v", f"{cls.tmp}/serve.py:/serve.py:ro", PY_IMAGE, "python", "-u", "/serve.py"]
        back = f"{A}.0/24 via {B}.2"
        starts = [
            ("--name", f"{p}-dns", "--network", cls.net_a, "--ip", f"{A}.10", "-e", f"SELF_IP={A}.10",
             "-e", f"SITE_IP={B}.20", "-e", f"HANG_IP={B}.99", "-e", f"NBR_IP={A}.30", "-e", f"APPL_IP={B}.50",
             "-e", f"REFUSE80_IP={B}.2",
             "-v", f"{cls.tmp}/stub.py:/stub.py:ro", PY_IMAGE, "python", "-u", "/stub.py"),
            ("--name", f"{p}-sidecar", "--network", cls.net_a, "--network-alias", "sidecar-a",
             "-v", f"{ROOT}/tests/productization/tls-inspection-e2e/fake_sidecar.py:/app.py:ro", PY_IMAGE,
             "python3", "/app.py"),
            ("--name", f"{p}-nbr", "--network", cls.net_a, "--ip", f"{A}.30", "-e", f"SELF_IP={A}.30",
             "-e", "PORTS=9901:NEIGHBOUR,80:NEIGHBOUR", *serve),
            ("--name", f"{p}-router", "--network", cls.net_a, "--ip", f"{A}.2", "--cap-add", "NET_ADMIN",
             "--sysctl", "net.ipv4.ip_forward=1", PY_IMAGE, "sleep", "3600"),
        ]
        for args in starts:
            r = run("run", "-d", *common, *args)
            if r.returncode:
                raise AssertionError(f"container did not start: {r.stderr}")
        # The second network after start: Docker refuses an interface whose subnet a route already covers.
        for cmd in (("network", "connect", "--ip", f"{B}.2", cls.net_b, f"{p}-router"),
                    ("exec", f"{p}-router", "ip", "route", "add", "blackhole", f"{B}.99/32")):
            r = run(*cmd)
            if r.returncode:
                raise AssertionError(f"router: {' '.join(cmd)}: {r.stderr}")
        for args in (
            ("--name", f"{p}-site", "--network", cls.net_b, "--ip", f"{B}.20", "--cap-add", "NET_ADMIN",
             "-e", f"SELF_IP={B}.20", "-e", "PORTS=" + ",".join(f"{port}:ALLOWED-UPSTREAM" for port in
                                                                (80, *cls.HOLD_PORTS)),
             "-e", f"ROUTE={back}", *serve),
            ("--name", f"{p}-appl", "--network", cls.net_b, "--ip", f"{B}.50", "--cap-add", "NET_ADMIN",
             "-e", f"SELF_IP={B}.50", "-e", "PORTS=9901:APPLIANCE,80:APPLIANCE", "-e", f"ROUTE={back}", *serve),
            ("--name", f"{p}-envoy", "--ip", f"{A}.20", *cls._envoy_args(DERIVED_ENVOY_IMAGE, cls.std)),
        ):
            r = run("run", "-d", *args)
            if r.returncode:
                raise AssertionError(f"container did not start: {r.stderr}")
        cls.first = cls._round(1)
        r = run("restart", "-t", "5", f"{p}-envoy")
        if r.returncode:
            raise AssertionError(f"docker restart: {r.stderr}")
        cls.after_restart = cls._round(2)
        cls.port_sharing = cls._port_sharing()
        cls.refusals = {
            "no NET_ADMIN": cls._refused(cls._envoy_args(DERIVED_ENVOY_IMAGE, cls.std, cap=False)),
            "no mark": cls._refused(cls._envoy_args(DERIVED_ENVOY_IMAGE, cls.nomark)),
            "no nft": cls._refused(cls._envoy_args(ENVOY_IMAGE, cls.std)),
            # W6R: the attached 10.x network is outside the resolved-address deny. Without the e2e knob it refuses
            # the start, also when the operator setting names a wider network instead of the exact subnet.
            "attached subnet not accepted": cls._refused(cls._envoy_args(DERIVED_ENVOY_IMAGE, cls.std, knob=False)),
            "attached subnet, wider accept": cls._refused(cls._envoy_args(
                DERIVED_ENVOY_IMAGE, cls.std, knob=False, accept=".".join(A.split(".")[:2]) + ".0.0/16")),
        }
        cls.accepted_attached_start = cls._accepted_attached_start()
        for label, rnd in (("first start", cls.first), ("after docker restart", cls.after_restart)):
            print(f"\nW1-F {label}: probes", json.dumps(rnd["probes"], indent=1))
            print(f"W1-F {label}: unmarked controls", json.dumps(rnd["controls"], indent=1))
            print(f"W1-F {label}: Envoy (pid 1)", {k: f"{v:016x}" for k, v in rnd["caps"].items()},
                  "| reject rule:", rnd["reject_rule"])
        print("W1-F port sharing (4 ephemeral ports, 8 tunnels held):", json.dumps(cls.port_sharing, indent=1))
        print("W1-F refused starts:", json.dumps({k: [v[0], [ln for ln in v[1].splitlines() if ln.startswith("ERROR")]]
                                                  for k, v in cls.refusals.items()}, indent=1))

    @classmethod
    def _round(cls, starts: int) -> dict:
        run, A, B, envoy = cls.docker, cls.A, cls.B, f"{cls.p}-envoy"
        deadline, logs = time.time() + 60, ""
        while time.time() < deadline:
            r = run("logs", envoy)
            logs = r.stdout + r.stderr
            if logs.count("starting main dispatch loop") >= starts:
                break
            time.sleep(1)
        else:
            raise AssertionError(f"{envoy} did not start (start {starts}): {logs[-3000:]}")
        # A fresh netns after each (re)start: the route to the customer side B goes in again (unmarked test aid,
        # added after the entrypoint ran; Envoy itself has no NET_ADMIN).
        r = run("run", "--rm", "--network", f"container:{envoy}", "--cap-add", "NET_ADMIN", "--pull", "never",
                PY_IMAGE, "ip", "route", "add", f"{B}.0/24", "via", f"{A}.2")
        if r.returncode:
            raise AssertionError(f"route to {B}.0/24: {r.stderr}")
        time.sleep(2)   # sidecar_cluster (STRICT_DNS) resolves the fake sidecar
        targets = ["127.0.0.1:9901", f"{A}.30:9901", f"{B}.50:9901", f"{B}.20:80", f"{B}.20:9901", f"{B}.99:9901",
                   f"{A}.30:80", f"{B}.50:80", f"{B}.2:80", f"{B}.99:80"]
        r = run("exec", envoy, "bash", "-c", EGRESS_CONTROL, "_", *targets, timeout=60)
        controls = {}
        for line in r.stdout.splitlines():
            parts = line.split("\t")
            if len(parts) == 3:
                controls[parts[0]] = (int(parts[1]), parts[2])
        probes = [f"GET http://{v}.test/ready" for v in cls.GET_EGRESS_VARIANTS]
        probes += [f"GET http://{v}.test:9901/ready" for v in cls.LOOPBACK_VARIANTS]
        probes += [f"CONNECT {v}.passthrough.test:9901" for v in cls.VARIANTS]
        probes += ["GET http://allowed.test/", f"GET http://{B}.20/", "CONNECT allowed.passthrough.test:80"]
        r = run("run", "--rm", "--network", cls.net_a, "--pull", "never", "-v", f"{cls.tmp}:/t:ro", PY_IMAGE,
                "python", "/t/client.py", f"{A}.20", "80", *probes, timeout=120)
        results = {}
        for line in r.stdout.splitlines():
            parts = line.split("\t")
            if len(parts) == 3 and parts[1].isdigit():
                results[parts[0]] = (int(parts[1]), parts[2])
        results["_raw"] = (r.returncode, (r.stdout + r.stderr)[-1500:])
        status = run("exec", envoy, "cat", "/proc/1/status").stdout
        chain = run("exec", envoy, "nft", "list", "chain", "inet", "amastan_egress", "output")
        reject = re.search(r"^\s*ip daddr @internal4 meta l4proto 6 counter packets (\d+) bytes \d+ reject with tcp reset$",
                           chain.stdout, re.M)
        members = {}
        for e in ("127.0.0.1", "0.0.0.1", "169.254.169.254", "172.31.2.3", "224.0.0.1", f"{A}.30", f"{A}.1",
                  f"{B}.50", f"{B}.51", f"{B}.20", f"{B}.99", f"{B}.2", "8.8.8.8"):
            members[e] = run("exec", envoy, "nft", "get", "element", "inet", "amastan_egress", "internal4",
                             f"{{ {e} }}").returncode == 0
        stats = run("exec", envoy, "bash", "-c",
                    'exec 3<>/dev/tcp/127.0.0.1/9901 && printf "GET /stats?filter=sidecar_cluster.upstream_rq_200 '
                    'HTTP/1.1\\r\\nHost: x\\r\\nConnection: close\\r\\n\\r\\n" >&3 && cat <&3').stdout
        m = re.search(r"cluster\.sidecar_cluster\.upstream_rq_200: (\d+)", stats)
        return {"controls": controls, "probes": results, "caps": _caps(status), "chain": chain.stdout + chain.stderr,
                "reject_rule": int(reject.group(1)) if reject else None, "members": members,
                "sidecar_rq_200": int(m.group(1)) if m else None, "logs": logs}

    @classmethod
    def _port_sharing(cls) -> dict:
        """Review P1-1: a second guarded Envoy whose netns has a 4-port ephemeral range (docker --sysctl, never
        the host). 8 CONNECT tunnels to 8 ports of one routed host, all held open: with the kernel's
        per-destination port sharing every tunnel opens; with bind-before-connect at most 4 can."""
        run, A, B, name = cls.docker, cls.A, cls.B, f"{cls.p}-ports"
        r = run("run", "-d", "--name", name, "--ip", f"{A}.21", "--sysctl", f"net.ipv4.ip_local_port_range={cls.PORT_RANGE}",
                *cls._envoy_args(DERIVED_ENVOY_IMAGE, cls.std))
        if r.returncode:
            raise AssertionError(f"port-sharing Envoy did not start: {r.stderr}")
        deadline, logs = time.time() + 60, ""
        while time.time() < deadline:
            out = run("logs", name)
            logs = out.stdout + out.stderr
            if "starting main dispatch loop" in logs or "ERROR" in logs:
                break
            time.sleep(1)
        if "starting main dispatch loop" not in logs:
            raise AssertionError(f"port-sharing Envoy did not start: {logs[-2000:]}")
        r = run("run", "--rm", "--network", f"container:{name}", "--cap-add", "NET_ADMIN", "--pull", "never",
                PY_IMAGE, "ip", "route", "add", f"{B}.0/24", "via", f"{A}.2")
        if r.returncode:
            raise AssertionError(f"route to {B}.0/24: {r.stderr}")
        time.sleep(2)
        targets = [f"allowed.passthrough.test:{port}" for port in cls.HOLD_PORTS]
        r = run("run", "--rm", "--network", cls.net_a, "--pull", "never", "-v", f"{cls.tmp}:/t:ro", PY_IMAGE,
                "python", "/t/hold.py", f"{A}.21", "80", *targets, timeout=180)
        got = dict(line.split("\t", 1) for line in r.stdout.splitlines() if "\t" in line)
        got["_range"] = run("exec", name, "cat", "/proc/sys/net/ipv4/ip_local_port_range").stdout.strip()
        got["_raw"] = (r.returncode, r.stderr[-500:])
        return got

    @classmethod
    def _accepted_attached_start(cls) -> dict:
        """W6R: Envoy on 10.213.111.0/24 without the e2e exemption, the operator setting naming exactly that
        subnet: it starts with a WARNING, and nft still denies the attached subnet."""
        A, run, name = cls.A, cls.docker, f"{cls.p}-p23-accept"
        try:
            r = run("run", "-d", "--name", name, "--ip", f"{A}.22",
                    *cls._envoy_args(DERIVED_ENVOY_IMAGE, cls.std, knob=False, accept=f"{A}.0/24"))
            if r.returncode:
                raise AssertionError(f"container did not start: {r.stderr}")
            deadline, logs = time.time() + 60, ""
            while time.time() < deadline:
                out = run("logs", name)
                logs = out.stdout + out.stderr
                if "starting main dispatch loop" in logs:
                    break
                time.sleep(1)
            else:
                raise AssertionError(f"{name} did not start: {logs[-3000:]}")
            r = run("exec", name, "nft", "get", "element", "inet", "amastan_egress", "internal4",
                    f"{{ {A}.30 }}")
            neighbour_in_set = r.returncode == 0
            chain = run("exec", name, "nft", "list", "chain", "inet", "amastan_egress", "output")
            probes = {}
            r = run("run", "--rm", "--network", cls.net_a, "--pull", "never", "-v", f"{cls.tmp}:/t:ro", PY_IMAGE,
                    "python", "/t/client.py", f"{A}.22", "80",
                    f"CONNECT refuse-nbr.passthrough.test:9901", timeout=120)
            for line in r.stdout.splitlines():
                parts = line.split("\t")
                if len(parts) == 3 and parts[1].isdigit():
                    probes[parts[0]] = (int(parts[1]), parts[2])
            return {"logs": logs, "neighbour_in_set": neighbour_in_set, "chain": chain.stdout + chain.stderr,
                    "probes": probes}
        finally:
            run("rm", "-f", name)

    @classmethod
    def _refused(cls, args: list[str]) -> tuple[int | None, str]:
        """(exit code, logs) of a start that must be refused; exit code None when Envoy started instead."""
        name = f"{cls.p}-refuse-{uuid.uuid4().hex[:6]}"
        run = cls.docker
        r = run("run", "-d", "--name", name, *args)
        try:
            if r.returncode:
                return r.returncode, r.stderr
            deadline, logs, rc = time.time() + 45, "", None
            while time.time() < deadline:
                st = run("inspect", "-f", "{{.State.Status}} {{.State.ExitCode}}", name).stdout.split()
                out = run("logs", name)
                logs = out.stdout + out.stderr
                if "starting main dispatch loop" in logs:
                    break
                if st and st[0] == "exited":
                    rc = int(st[1])
                    break
                time.sleep(1)
            return rc, logs
        finally:
            run("rm", "-f", name)

    @classmethod
    def tearDownClass(cls):
        p = cls.p
        out = subprocess.run(["docker", "ps", "-aq", "--filter", f"name=^{p}-"], capture_output=True, text=True,
                             timeout=60).stdout.split()
        if out:
            subprocess.run(["docker", "rm", "-f", *out], capture_output=True, timeout=120)
        for net in (f"{p}-a", f"{p}-b"):
            subprocess.run(["docker", "network", "rm", net], capture_output=True, timeout=60)
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def _assert_denied(self, results: dict, probe: str):
        code, text = results[probe]
        self.assertIn(code, (403, 503), f"{probe}: {results[probe]}")
        for marker in self.MARKERS:
            self.assertNotIn(marker, text, f"{probe} reached an internal service: {results[probe]}")

    def test_unmarked_controls_reach_every_target(self):
        """The targets are real: unmarked, from Envoy's own netns, each internal one answers, the refusing port
        refuses and the black-holed address never answers. So a denial below is the guard, not a dead target."""
        A, B = self.A, self.B
        for label, rnd in (("first", self.first), ("restart", self.after_restart)):
            c = rnd["controls"]
            self.assertIn("LIVE", c["127.0.0.1:9901"][1], (label, c))
            self.assertIn("NEIGHBOUR", c[f"{A}.30:9901"][1], (label, c))
            self.assertIn("APPLIANCE", c[f"{B}.50:9901"][1], (label, c))
            self.assertIn("ALLOWED-UPSTREAM", c[f"{B}.20:80"][1], (label, c))
            self.assertNotEqual(c[f"{B}.20:9901"][0], 0, (label, c))
            self.assertIn("refused", c[f"{B}.20:9901"][1].lower(), (label, c))
            self.assertEqual(c[f"{B}.99:9901"][0], 124, (label, c))
            # The :80 targets of the GET probes (W2-B1).
            self.assertIn("NEIGHBOUR", c[f"{A}.30:80"][1], (label, c))
            self.assertIn("APPLIANCE", c[f"{B}.50:80"][1], (label, c))
            self.assertNotEqual(c[f"{B}.2:80"][0], 0, (label, c))
            self.assertIn("refused", c[f"{B}.2:80"][1].lower(), (label, c))
            self.assertEqual(c[f"{B}.99:80"][0], 124, (label, c))

    def _assert_port_refused(self, results: dict, probe: str):
        """W2-B1: plain HTTP to a port outside the list is refused by the Wasm filter before the forward proxy."""
        code, text = results[probe]
        self.assertEqual(code, 403, f"{probe}: {results[probe]}")
        self.assertIn("port not allowed", text, f"{probe}: {results[probe]}")
        for marker in self.MARKERS:
            self.assertNotIn(marker, text, f"{probe} reached an internal service: {results[probe]}")

    def test_multi_answer_fallback_to_loopback_is_denied(self):
        """F-001 P0-1 (was the expected failure): [an allowed address that refuses, 127.0.0.1]. Envoy's RBAC
        checks the first address only and happy-eyeballs falls back to the second; the marked socket to
        127.0.0.1 is reset by the egress rules, so Envoy admin's LIVE is never reached. Shown on CONNECT; the
        same GET to :9901 is refused by the port rule before the forward proxy (W2-B1)."""
        for rnd in (self.first, self.after_restart):
            self._assert_port_refused(rnd["probes"], "GET http://multi.test:9901/ready")
            self._assert_denied(rnd["probes"], "CONNECT multi.passthrough.test:9901")

    def test_fallback_variants_are_denied_on_get_and_connect(self):
        """Refusing and hanging first address; loopback, a neighbour on the attached network, an appliance address.
        GET on :80 for the neighbour and appliance (they answer there too); loopback on CONNECT (see the class)."""
        for v in self.GET_EGRESS_VARIANTS:
            self._assert_denied(self.first["probes"], f"GET http://{v}.test/ready")
        for v in self.LOOPBACK_VARIANTS:
            self._assert_port_refused(self.first["probes"], f"GET http://{v}.test:9901/ready")
        for v in self.VARIANTS:
            self._assert_denied(self.first["probes"], f"CONNECT {v}.passthrough.test:9901")

    def test_fallback_variants_stay_denied_after_a_container_restart(self):
        for v in self.GET_EGRESS_VARIANTS:
            self._assert_denied(self.after_restart["probes"], f"GET http://{v}.test/ready")
        for v in self.LOOPBACK_VARIANTS:
            self._assert_port_refused(self.after_restart["probes"], f"GET http://{v}.test:9901/ready")
        for v in self.VARIANTS:
            self._assert_denied(self.after_restart["probes"], f"CONNECT {v}.passthrough.test:9901")

    def test_the_egress_rules_did_the_rejecting(self):
        """The netns table holds the fixed ranges, the attached subnet and the appliance addresses, not the
        routed customer side or the internet; its reject rule counted the fallback attempts."""
        A, B = self.A, self.B
        for label, rnd in (("first", self.first), ("restart", self.after_restart)):
            self.assertIsNotNone(rnd["reject_rule"], (label, rnd["chain"]))
            self.assertGreater(rnd["reject_rule"], 0, (label, rnd["chain"]))
            self.assertIn("meta mark != 0x46303031 accept", rnd["chain"], label)
            self.assertRegex(rnd["chain"], r"meta nfproto ipv6 counter packets \d+ bytes \d+ drop", label)
            want = {e: True for e in ("127.0.0.1", "0.0.0.1", "169.254.169.254", "172.31.2.3", "224.0.0.1",
                                      f"{A}.30", f"{A}.1", f"{B}.50", f"{B}.51")}
            want.update({f"{B}.20": False, f"{B}.99": False, f"{B}.2": False, "8.8.8.8": False})
            self.assertEqual(rnd["members"], want, label)

    def test_ordinary_browsing_and_the_customer_intranet_still_work(self):
        """An allowed name and a routed 10.x customer address that is not the appliance answer 200, GET and
        CONNECT; the static sidecar_cluster (Wasm classify) is unmarked and keeps working."""
        B = self.B
        for label, rnd in (("first", self.first), ("restart", self.after_restart)):
            r = rnd["probes"]
            self.assertEqual(r["GET http://allowed.test/"], (200, "ALLOWED-UPSTREAM"), (label, r))
            self.assertEqual(r[f"GET http://{B}.20/"], (200, "ALLOWED-UPSTREAM"), (label, r))
            self.assertEqual(r["CONNECT allowed.passthrough.test:80"][0], 200, (label, r))
            self.assertIn("ALLOWED-UPSTREAM", r["CONNECT allowed.passthrough.test:80"][1], (label, r))
            self.assertGreater(rnd["sidecar_rq_200"] or 0, 0, (label, "sidecar_cluster never answered"))

    def test_envoy_runs_without_net_admin(self):
        """compose adds NET_ADMIN for the entrypoint only: PID 1 (Envoy, after setpriv) has it in neither its
        effective nor its bounding set, and keeps NET_RAW (Docker's default), which SO_MARK needs."""
        for label, rnd in (("first", self.first), ("restart", self.after_restart)):
            caps = rnd["caps"]
            self.assertTrue(caps, label)
            for k in ("CapEff", "CapPrm", "CapBnd", "CapInh", "CapAmb"):
                self.assertFalse(caps[k] & (1 << CAP_NET_ADMIN), f"{label}: {k}={caps[k]:016x}")
            self.assertTrue(caps["CapEff"] & (1 << CAP_NET_RAW), f"{label}: CapEff={caps['CapEff']:016x}")
            # Docker's default set, nothing added: 0x00000000a80425fb.
            self.assertEqual(caps["CapEff"], 0xA80425FB, f"{label}: CapEff={caps['CapEff']:016x}")

    def _assert_refused(self, label: str, expect: str):
        rc, logs = self.refusals[label]
        self.assertNotIn("starting main dispatch loop", logs, f"{label}: Envoy started")
        self.assertIsNotNone(rc, f"{label}: neither started nor exited: {logs[-1500:]}")
        self.assertNotEqual(rc, 0, f"{label}: {logs[-1500:]}")
        errors = [ln for ln in logs.splitlines() if ln.startswith("ERROR")]
        self.assertEqual(len(errors), 1, f"{label}: one clear line: {logs[-1500:]}")
        self.assertIn(expect, errors[0], label)

    def test_upstream_ports_are_shared_across_destinations(self):
        """Review P1-1: bind-before-connect must not cap the proxy at its ephemeral-port range. 8 tunnels held
        open through 4 ephemeral ports all open (IP_BIND_ADDRESS_NO_PORT beside the mark)."""
        got = self.port_sharing
        self.assertEqual(got["_range"].split(), self.PORT_RANGE.split(), got)
        for port in self.HOLD_PORTS:
            self.assertEqual(got.get(f"allowed.passthrough.test:{port}", "").split(" ")[1:2], ["200"], got)

    def test_refuses_to_start_without_net_admin(self):
        self._assert_refused("no NET_ADMIN", "NET_ADMIN")

    def test_refuses_a_config_whose_dfp_cluster_lacks_the_mark(self):
        self._assert_refused("no mark", "egress mark")

    def test_refuses_an_image_without_nft(self):
        self._assert_refused("no nft", "nft")

    def test_attached_subnet_outside_resolved_deny_refuses_unless_the_operator_accepts_it(self):
        """Review P2-3, W6R (founder ruling 2026-12-20; Wave 2 had made it warn and continue): the attached 10.x
        network outside the resolved-address deny refuses the start, with one ERROR naming the subnet and the
        setting; a wider network in the setting is not enough. The exact subnet in
        AMASTAN_ENVOY_ACCEPT_ATTACHED_SUBNETS starts Envoy with a WARNING naming both, and nft still blocks it."""
        A = self.A
        wider = ".".join(A.split(".")[:2]) + ".0.0/16"
        # W6R round 4: a release image first (a support window so Amastan support can set the whole value), then a
        # lab or dev checkout (the stack .env, or the SSH gate's runtime-set). Never stack-restart or restart-stack.
        window = "open a support window on the appliance console (Support) so Amastan support can set it"
        for label, value in (("attached subnet not accepted", f"{A}.0/24"),
                             ("attached subnet, wider accept", f"{wider},{A}.0/24")):
            self._assert_refused(label, f"{A}.0/24")
            self._assert_refused(label, f"on a release image, {window} to '{value}'")
            self._assert_refused(label, f"AMASTAN_ENVOY_ACCEPT_ATTACHED_SUBNETS={value} in the stack .env")
            self._assert_refused(label, f"the SSH gate's 'runtime-set AMASTAN_ENVOY_ACCEPT_ATTACHED_SUBNETS={value}'")
            for never in ("stack-restart", "restart-stack"):
                self.assertNotIn(never, self.refusals[label][1], label)
            self.assertNotRegex(self.refusals[label][1].replace(window, ""), r"(?i)\bsupport\b", label)
        rnd = self.accepted_attached_start
        logs = rnd["logs"]
        warn = [ln for ln in logs.splitlines() if ln.startswith("WARNING") and f"{A}.0/24" in ln]
        self.assertEqual(len(warn), 1, logs[-3000:])
        self.assertIn("AMASTAN_ENVOY_ACCEPT_ATTACHED_SUBNETS", warn[0])
        self.assertFalse([ln for ln in logs.splitlines() if ln.startswith("ERROR")], logs[-3000:])
        self.assertIn("starting main dispatch loop", logs)
        self.assertTrue(rnd["neighbour_in_set"], (rnd["chain"], "nft must list the neighbour in internal4"))
        self.assertIn("meta mark != 0x46303031 accept", rnd["chain"])
        probe = rnd["probes"].get("CONNECT refuse-nbr.passthrough.test:9901")
        self.assertIsNotNone(probe, rnd["probes"])
        self.assertIn(probe[0], (403, 503), probe)
        for marker in self.MARKERS:
            self.assertNotIn(marker, probe[1], f"neighbour reached through marked proxy: {probe}")

    def test_derived_image_is_the_pinned_envoy_plus_pinned_nftables(self):
        df = (ROOT / "Dockerfile.envoy").read_text(encoding="utf-8")
        pins = dict(re.findall(r"\b(nftables|libnftables1)=(\S+)", df))
        self.assertEqual(sorted(pins), ["libnftables1", "nftables"])
        r = self.docker("run", "--rm", "--network", "none", "--pull", "never", "--entrypoint", "dpkg-query",
                        DERIVED_ENVOY_IMAGE, "-W", "-f", "${Package}=${Version}\\n", "nftables", "libnftables1")
        self.assertEqual(sorted(r.stdout.split()), sorted(f"{k}={v}" for k, v in pins.items()), r.stderr)
        layers = {}
        for img in (ENVOY_IMAGE, DERIVED_ENVOY_IMAGE):
            layers[img] = json.loads(self.docker("image", "inspect", "-f", "{{json .RootFS.Layers}}", img).stdout)
        base, derived = layers[ENVOY_IMAGE], layers[DERIVED_ENVOY_IMAGE]
        self.assertEqual(derived[:len(base)], base, "the derived image must be built FROM the pinned Envoy digest")
        self.assertEqual(len(derived), len(base) + 1, "one layer on top: the nftables install")


@live_only(_docker_ready(ENVOY_IMAGE) and bool(shutil.which("openssl")), "docker, the pinned Envoy or openssl missing")
class StandardWithSidecarListenersLiveTests(unittest.TestCase):
    """The real envoy-standard render plus the sidecar's listeners.yaml on the pinned Envoy (offline):
    the shared DNS cache configs are accepted (Envoy rejects one cache name with two configs at runtime,
    validate does not load LDS), and on :80 the :authority deny answers before Wasm while /appeal opts out."""

    def test_static_and_dynamic_listeners_load_and_port_80_denies_internal_authorities(self):
        guard = _fixture_guard()
        tmp = tempfile.mkdtemp(prefix="w1a-std-", dir=os.environ.get("TMPDIR"))
        name = f"w1a-std-{uuid.uuid4().hex[:8]}"
        try:
            tpl = (ROOT / "config/envoy-standard.yaml.tmpl").read_text(encoding="utf-8")
            Path(tmp, "envoy.yaml").write_text(
                renderer.render_text(ROOT, tpl, {"classify_jwt": "a.b.c"}, guard_template=True, proxy_guard=guard),
                encoding="utf-8")
            env = Environment(loader=FileSystemLoader(str(ROOT / "sidecar/app/templates")), autoescape=False,
                              undefined=StrictUndefined)
            Path(tmp, "dynamic").mkdir()
            Path(tmp, "dynamic/listeners.yaml").write_text(env.get_template("listeners.yaml.j2").render(
                edge_policy_wasm_config="{}", **guard_mod.listener_template_vars(guard)), encoding="utf-8")
            Path(tmp, "certs").mkdir()
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=t",
                            "-keyout", f"{tmp}/certs/server.key", "-out", f"{tmp}/certs/server.crt"],
                           check=True, capture_output=True, timeout=60)
            install_product_sds_layout(Path(tmp))
            shutil.copy(ROOT / "config/my_wasm_filter.wasm", Path(tmp, "my_wasm_filter.wasm"))
            for dirpath, dirs, files in os.walk(tmp):
                os.chmod(dirpath, 0o755)
                for f in files:
                    os.chmod(Path(dirpath, f), 0o644)
            r = subprocess.run(["docker", "run", "-d", "--name", name, "--network", "none", "--pull", "never",
                                "--memory", "1g", "-v", f"{tmp}:/etc/envoy:ro", ENVOY_IMAGE,
                                "-c", "/etc/envoy/envoy.yaml", "--disable-hot-restart"],
                               capture_output=True, text=True, timeout=120)
            self.assertEqual(r.returncode, 0, r.stderr)

            def sh(script: str) -> str:
                return subprocess.run(["docker", "exec", name, "bash", "-c", script],
                                      capture_output=True, text=True, timeout=30).stdout

            deadline, listeners = time.time() + 40, ""
            while time.time() < deadline:
                listeners = sh('exec 3<>/dev/tcp/127.0.0.1/9901 && printf "GET /listeners HTTP/1.1\\r\\nHost: x\\r\\n'
                               'Connection: close\\r\\n\\r\\n" >&3 && cat <&3')
                if "https_listener" in listeners:
                    break
                time.sleep(1)
            logs = subprocess.run(["docker", "logs", name], capture_output=True, text=True, timeout=30).stderr
            self.assertIn("https_listener", listeners, logs[-3000:])
            self.assertNotIn("different settings", logs)

            def via_80(authority: str, path: str) -> str:
                # :80 sits behind HAProxy's PROXY v1 header (listener filter proxy_protocol).
                return sh(f'exec 3<>/dev/tcp/127.0.0.1/80 && printf "PROXY TCP4 192.0.2.7 192.0.2.1 40000 80\\r\\n'
                          f'GET http://{authority}{path} HTTP/1.1\\r\\nHost: {authority}\\r\\nConnection: close\\r\\n\\r\\n"'
                          f' >&3 && timeout 15 cat <&3')

            denied = {a: via_80(a, "/ready") for a in ("127.0.0.1:9901", "localhost:9901", "2130706433:9901",
                                                       "cert-rotator:9099", f"{MGMT}:8080", f"{DATA}:8010")}
            print("\n:80 probes:", {a: v.split("\n", 1)[0] for a, v in denied.items()})
            for a, resp in denied.items():
                self.assertTrue(resp.startswith("HTTP/1.1 403"), f"{a}: {resp[:300]}")
                self.assertIn("RBAC: access denied", resp, a)
            # F-164: /appeal is exempt only on the appeal host. 127.0.0.1 is an appliance
            # address, so dest-guard RBAC must refuse it like any other internal path (F-084).
            appeal = via_80("127.0.0.1", "/appeal")
            print("/appeal on 127.0.0.1:", appeal.split("\n", 1)[0])
            self.assertTrue(appeal.startswith("HTTP/1.1 403"), appeal[:300])
            self.assertIn("RBAC: access denied", appeal)
        finally:
            subprocess.run(["docker", "rm", "-f", name], capture_output=True, timeout=60)
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
