"""W6F LABA-05 (P1): when a website cannot be reached, the proxy says so within seconds.

Lab A S38 (default route blackholed): allowed sites gave no answer at 15 s and at 150 s (HTTPS: the
CONNECT answered 200, then nothing). The cause, in the rendered configs:

* the forward-proxy clusters reuse a kept-alive upstream connection; a connection that went dead when
  the line went down is never "connecting", so ``connect_timeout`` never applies to it;
* the forward routes have ``timeout: 0s`` (long downloads must not be cut) and the only other bound is
  ``stream_idle_timeout: 300s``: a request written on that dead connection waits up to five minutes;
* when Envoy does give up (connect timeout on a fresh connection, DNS failure) the employee gets
  Envoy's one-line text "upstream connect error or disconnect/reset before headers...".

The contract checked here on every shipped template (envoy-standard: Community/Lite/Standard;
envoy-a / envoy-b: HA; envoy: the single-profile compose):

1. every listener that forwards to a dynamic forward proxy cluster maps upstream failures (and only
   those: response flags) to a plain-words page in English, French and Arabic, never the policy page;
2. every dynamic forward proxy cluster gives a dead connection a bound (TCP_USER_TIMEOUT on its
   upstream sockets) and a fresh connection a connect timeout of at most 10 s;
3. long downloads are still not cut (route timeout 0s, stream_idle_timeout 300s).

The live proof (real Envoy, a blackholed origin) is test_w6f_laba05_upstream_unreachable_live.py.
"""

from __future__ import annotations

import importlib.util
import json
import re
import shutil
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def load_module(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(module)
    return module


renderer = load_module(ROOT / "scripts/runtime/render-envoy-configs.py", "w6f_laba05_render_envoy")
guard_mod = load_module(ROOT / "sidecar/app/proxy_dest_guard.py", "w6f_laba05_proxy_dest_guard")

FIXTURE_ENV = "SWG_PROXY_DNS_RESOLVERS=10.9.8.7\nSWG_MGMT_IP=10.0.2.15\nSWG_DATA_IP=10.0.3.15\n"
PLUGIN = {
    "classify_jwt": "header.payload.signature",
    "policy_bundle": json.dumps({"suffix_b64": "cG9saWN5"}),
    "appeal_bypass_host": "10.0.3.15",
    "file_scan_enabled": True,
    "tls_inspect": True,
}
TEMPLATES = ("envoy-standard", "envoy-a", "envoy-b", "envoy")
DFP_CLUSTER_TYPE = "envoy.clusters.dynamic_forward_proxy"
HCM = "envoy.filters.network.http_connection_manager"

# Response flags that mean "the site could not be reached" (Envoy access-log flags):
# UF connect failure (connect timeout included), UC upstream connection ended (a dead connection
# aborted by TCP_USER_TIMEOUT), URX retries exhausted, UH no host, DF DNS resolution failed.
REQUIRED_FLAGS = {"UF", "UC", "URX", "UH", "DF"}
# Plain words, by hand, for the three languages the brief names (stable phrases of the page).
PAGE_WORDS = {
    "en": "This website cannot be reached right now",
    "en_not_policy": "This is not a block by your organisation's policy",
    "fr": "Ce site web est injoignable pour le moment",
    "ar": "يتعذّر الوصول إلى هذا الموقع حاليًا",
}
POLICY_PAGE_WORDS = ("Access blocked", "blocked by your organisation's security policy")
ENVOY_RAW_TEXT = "upstream connect error"
TCP_USER_TIMEOUT = (6, 18)  # IPPROTO_TCP, TCP_USER_TIMEOUT (linux/tcp.h)
MAX_CONNECT_TIMEOUT_S = 10.0
MAX_USER_TIMEOUT_MS = 20000


def render_all(*, include_lds: bool = True) -> dict[str, str]:
    """The four Envoy configs rendered from the real templates (fixture addresses), and the sidecar's
    listeners.yaml (needs Jinja2) unless include_lds is False."""
    out: dict[str, str] = {}
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "config/generated").mkdir(parents=True)
        (root / ".env").write_text(FIXTURE_ENV, encoding="utf-8")
        for name in renderer.CONFIGS:
            (root / "config" / f"{name}.tmpl").write_bytes((ROOT / "config" / f"{name}.tmpl").read_bytes())
        lua = root / renderer.LUA_SCAN_SOURCE
        lua.parent.mkdir(parents=True, exist_ok=True)
        lua.write_bytes((ROOT / renderer.LUA_SCAN_SOURCE).read_bytes())
        (root / "sidecar/app").mkdir(parents=True)
        shutil.copy(ROOT / "sidecar/app/proxy_dest_guard.py", root / "sidecar/app/proxy_dest_guard.py")
        (root / "config/generated/wasm_plugin_config.json").write_text(json.dumps(PLUGIN), encoding="utf-8")
        renderer.render(root, resolv_conf=root / "absent", environ={}, host_addresses=[],
                        docker_gateway_addresses=[])
        for name in TEMPLATES:
            out[name] = (root / "config/generated" / f"{name}.yaml").read_text(encoding="utf-8")
        if include_lds:
            out["listeners.yaml"] = render_sidecar_listeners(root / "config/dynamic/proxy-dns.json")
    return out


def render_sidecar_listeners(guard_path: Path) -> str:
    """The sidecar's dynamic listeners (sidecar/app/templates/listeners.yaml.j2), as admin_network renders
    them, from the guard file the host renderer wrote."""
    from jinja2 import Environment, FileSystemLoader, StrictUndefined

    guard = json.loads(guard_path.read_text(encoding="utf-8"))
    env = Environment(loader=FileSystemLoader(str(ROOT / "sidecar/app/templates")), autoescape=False,
                      undefined=StrictUndefined)
    return env.get_template("listeners.yaml.j2").render(
        edge_policy_wasm_config="{}", **guard_mod.listener_template_vars(guard, appeal_bypass_host="10.0.3.15"))


def _doc(text: str) -> dict:
    import yaml

    return yaml.safe_load(text)


def _walk(node):
    yield node
    if isinstance(node, dict):
        for v in node.values():
            yield from _walk(v)
    elif isinstance(node, list):
        for v in node:
            yield from _walk(v)


def dfp_cluster_names(doc: dict) -> set[str]:
    names = set()
    for c in doc["static_resources"]["clusters"]:
        if (c.get("cluster_type") or {}).get("name") == DFP_CLUSTER_TYPE:
            names.add(c["name"])
    return names


def forwarding_hcms(doc: dict) -> list[tuple[str, dict]]:
    """(listener name, HCM typed_config) for every HCM whose routes reach a forward-proxy cluster."""
    dfp = dfp_cluster_names(doc)
    out = []
    for listener in doc["static_resources"]["listeners"]:
        for chain in listener.get("filter_chains") or []:
            for f in chain.get("filters") or []:
                if f.get("name") != HCM:
                    continue
                hcm = f["typed_config"]
                clusters = {
                    n.get("cluster") for n in _walk(hcm.get("route_config") or {}) if isinstance(n, dict)
                }
                if clusters & dfp:
                    out.append((listener["name"], hcm))
    return out


def unreachable_mapper(hcm: dict) -> dict | None:
    """The local-reply mapper that answers upstream failures, or None."""
    for m in ((hcm.get("local_reply_config") or {}).get("mappers") or []):
        flags = set((((m.get("filter") or {}).get("response_flag_filter") or {}).get("flags")) or [])
        if REQUIRED_FLAGS <= flags:
            return m
    return None


def _seconds(value: str) -> float:
    m = re.fullmatch(r"(\d+(?:\.\d+)?)s", str(value).strip())
    if not m:
        raise AssertionError(f"not a duration in seconds: {value!r}")
    return float(m.group(1))


class UnreachablePageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rendered = render_all()
        cls.lds = _doc(cls.rendered.pop("listeners.yaml"))
        cls.docs = {name: _doc(text) for name, text in cls.rendered.items()}

    def test_every_forwarding_listener_answers_upstream_failures_with_plain_words(self):
        for name, doc in self.docs.items():
            hcms = forwarding_hcms(doc)
            self.assertTrue(hcms, f"{name}: no listener forwards to a dynamic forward proxy cluster")
            for listener, hcm in hcms:
                with self.subTest(template=name, listener=listener):
                    m = unreachable_mapper(hcm)
                    self.assertIsNotNone(
                        m,
                        f"{name}/{listener}: no local_reply_config mapper for the upstream failure flags "
                        f"{sorted(REQUIRED_FLAGS)}: the employee gets Envoy's one-line text (LABA-05)",
                    )
                    body = m["body_format_override"]["text_format_source"]["inline_string"]
                    for key, words in PAGE_WORDS.items():
                        self.assertIn(words, body, f"{name}/{listener}: page lacks the {key} words")
                    self.assertIn("text/html", m["body_format_override"].get("content_type", ""))
                    for words in POLICY_PAGE_WORDS:
                        self.assertNotIn(words, body, "an unreachable site is not a policy block")
                    self.assertNotIn(ENVOY_RAW_TEXT, body)

    def test_mapper_matches_upstream_failures_only(self):
        """Policy pages (Wasm local replies, direct 403s) carry no upstream flag: the filter must be the
        response-flag filter alone, so they are never rewritten (fail-closed policy stays as it is)."""
        for name, doc in self.docs.items():
            for listener, hcm in forwarding_hcms(doc):
                m = unreachable_mapper(hcm)
                if m is None:
                    self.fail(f"{name}/{listener}: no upstream-failure mapper")
                with self.subTest(template=name, listener=listener):
                    self.assertEqual(set(m["filter"]), {"response_flag_filter"})
                    flags = set(m["filter"]["response_flag_filter"]["flags"])
                    # Never a policy or local-limit flag (the Wasm/RBAC denies, rate limits, overload).
                    self.assertFalse(flags & {"UAEX", "RL", "RLSE", "OM", "NR", "DI", "FI", "IH"}, flags)
                    self.assertNotIn("status_code", m, "keep Envoy's status code (503)")

    def test_page_has_no_stray_substitution_and_no_reflected_input(self):
        for name, doc in self.docs.items():
            for listener, hcm in forwarding_hcms(doc):
                m = unreachable_mapper(hcm)
                if m is None:
                    self.fail(f"{name}/{listener}: no upstream-failure mapper")
                body = m["body_format_override"]["text_format_source"]["inline_string"]
                with self.subTest(template=name, listener=listener):
                    commands = re.findall(r"%[A-Z_]+(?:\([^)]*\))?%", body.replace("%%", ""))
                    # Only Envoy's own short flag codes: never a request header (no reflected host/path).
                    self.assertTrue(set(commands) <= {"%RESPONSE_FLAGS%"}, commands)

    def test_same_page_in_every_template(self):
        bodies = set()
        for name, doc in self.docs.items():
            for _listener, hcm in forwarding_hcms(doc):
                m = unreachable_mapper(hcm)
                if m is not None:
                    bodies.add(json.dumps(m, sort_keys=True))
        self.assertEqual(len(bodies), 1, "the page drifted between templates")

    def test_sidecar_dynamic_listener_has_the_same_page(self):
        """listeners.yaml (LDS, rendered by the sidecar) forwards to the same cluster: same page."""
        static = None
        for _listener, hcm in forwarding_hcms(self.docs["envoy-standard"]):
            static = unreachable_mapper(hcm)
        self.assertIsNotNone(static, "envoy-standard has no upstream-failure mapper")
        hcms = [
            f["typed_config"]
            for res in self.lds["resources"]
            for chain in res.get("filter_chains") or []
            for f in chain.get("filters") or []
            if f.get("name") == HCM
        ]
        self.assertTrue(hcms)
        for hcm in hcms:
            self.assertEqual(unreachable_mapper(hcm), static)


class DeadConnectionBoundTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rendered = render_all()
        cls.rendered.pop("listeners.yaml")
        cls.docs = {name: _doc(text) for name, text in cls.rendered.items()}

    def test_every_forward_proxy_cluster_bounds_a_dead_connection(self):
        for name, doc in self.docs.items():
            dfp = [c for c in doc["static_resources"]["clusters"] if c["name"] in dfp_cluster_names(doc)]
            self.assertTrue(dfp, name)
            for c in dfp:
                with self.subTest(template=name, cluster=c["name"]):
                    opts = ((c.get("upstream_bind_config") or {}).get("socket_options")) or []
                    user = [o for o in opts if (o.get("level"), o.get("name")) == TCP_USER_TIMEOUT]
                    self.assertEqual(
                        len(user), 1,
                        f"{name}/{c['name']}: no TCP_USER_TIMEOUT on the upstream sockets: a request "
                        "written on a kept-alive connection that went dead waits up to 300 s (LABA-05)",
                    )
                    self.assertLessEqual(int(user[0]["int_value"]), MAX_USER_TIMEOUT_MS)
                    self.assertGreaterEqual(int(user[0]["int_value"]), 5000)
                    self.assertLessEqual(_seconds(c["connect_timeout"]), MAX_CONNECT_TIMEOUT_S,
                                         f"{name}/{c['name']}: connect_timeout")

    def test_egress_mark_contract_still_holds(self):
        for name, text in self.rendered.items():
            with self.subTest(template=name):
                self.assertEqual(guard_mod.egress_mark_problems(text), [])

    def test_long_downloads_still_not_cut(self):
        for name, doc in self.docs.items():
            for listener, hcm in forwarding_hcms(doc):
                with self.subTest(template=name, listener=listener):
                    self.assertEqual(hcm.get("stream_idle_timeout"), "300s")
                    dfp = dfp_cluster_names(doc)
                    for n in _walk(hcm["route_config"]):
                        if not (isinstance(n, dict) and n.get("cluster") in dfp):
                            continue
                        # CONNECT tunnels (connect_config) carry no route timeout of their own.
                        if any("connect_config" in u for u in n.get("upgrade_configs") or []):
                            continue
                        self.assertEqual(n.get("timeout"), "0s", n)


if __name__ == "__main__":
    unittest.main()
