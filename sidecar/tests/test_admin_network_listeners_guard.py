"""F-001: the sidecar's listeners.yaml (:443) carries the proxy internal-destination guard.

The resolvers and the appliance's own addresses come from the host-rendered
``/etc/envoy/dynamic/proxy-dns.json`` (the same list as the static Envoy config). Without that
file the sidecar refuses to render: it logs and the old listeners.yaml stays.
"""

from __future__ import annotations

import json
import logging

import pytest
import yaml

from sidecar.app import admin_network, config, database
from sidecar.app import proxy_dest_guard as guard_mod

GUARD = {
    "version": 1,
    "resolvers": [{"address": "10.9.8.7", "port": 53}, {"address": "10.9.8.8", "port": 5353}],
    "resolver_source": "SWG_PROXY_DNS_RESOLVERS (.env)",
    "appliance_addresses": ["10.0.2.15", "10.0.3.15"],
}


@pytest.fixture
def guard_file(tmp_path, monkeypatch):
    path = tmp_path / "proxy-dns.json"
    path.write_text(json.dumps(GUARD), encoding="utf-8")
    monkeypatch.setattr(admin_network, "PROXY_GUARD_FILE", path)
    monkeypatch.setattr(config, "EDGE_POLICY_DIR", str(tmp_path / "no-policy"))
    return path


def _https_hcm(text: str) -> dict:
    (listener,) = yaml.safe_load(text)["resources"]
    assert listener["name"] == "https_listener"
    return listener["filter_chains"][0]["filters"][0]["typed_config"]


def test_listeners_render_uses_proxy_dns_json_and_carries_the_guard(guard_file):
    text = admin_network._render_listeners_yaml([])
    assert "127.0.0.11" not in text
    assert guard_mod.GUARD_MARKER in text
    hcm = _https_hcm(text)
    names = [f["name"] for f in hcm["http_filters"]]
    assert names[0] == guard_mod.AUTHORITY_FILTER
    dfp_i = names.index("envoy.filters.http.dynamic_forward_proxy")
    assert names[dfp_i + 1] == guard_mod.RESOLVED_FILTER
    assert names[-1] == "envoy.filters.http.router"
    dfp = hcm["http_filters"][dfp_i]["typed_config"]
    assert dfp["save_upstream_address"] is True
    resolvers = dfp["dns_cache_config"]["typed_dns_resolver_config"]["typed_config"]["resolvers"]
    assert [(r["socket_address"]["address"], r["socket_address"]["port_value"]) for r in resolvers] == [
        ("10.9.8.7", 53),
        ("10.9.8.8", 5353),
    ]
    authority = json.dumps(hcm["http_filters"][0])
    for addr in GUARD["appliance_addresses"]:
        assert addr.replace(".", "\\\\.") in authority  # exact-address :authority rule
        assert f'"address_prefix": "{addr}", "prefix_len": 32' in json.dumps(hcm["http_filters"][dfp_i + 1])


def test_listeners_render_refuses_without_proxy_dns_json(tmp_path, monkeypatch):
    monkeypatch.setattr(admin_network, "PROXY_GUARD_FILE", tmp_path / "absent.json")
    with pytest.raises(guard_mod.ProxyDestGuardError, match="absent.json is missing"):
        admin_network._render_listeners_yaml([])


def test_listeners_render_refuses_a_docker_dns_guard_file(guard_file):
    guard_file.write_text(json.dumps({**GUARD, "resolvers": [{"address": "127.0.0.11", "port": 53}]}), encoding="utf-8")
    with pytest.raises(guard_mod.ProxyDestGuardError, match="not allowed"):
        admin_network._render_listeners_yaml([])


@pytest.mark.asyncio
async def test_reload_keeps_the_old_listeners_file_when_the_guard_is_missing(tmp_path, monkeypatch, caplog):
    dest = tmp_path / "listeners.yaml"
    dest.write_text("OLD\n", encoding="utf-8")
    monkeypatch.setattr(config, "LISTENERS_YAML_PATH", str(dest))
    monkeypatch.setattr(admin_network, "PROXY_GUARD_FILE", tmp_path / "absent.json")
    reloads = []

    async def _reload():
        reloads.append(1)

    monkeypatch.setattr(admin_network, "trigger_envoy_policy_reload", _reload)
    await database.redis_client.sadd("swg:sni_bypass:global", "example.com")
    with caplog.at_level(logging.ERROR, logger=admin_network.logger.name):
        await admin_network._reload_envoy_listeners_yaml()
    assert dest.read_text(encoding="utf-8") == "OLD\n"
    assert reloads == []
    assert any("refusing to write" in r.getMessage() and "absent.json is missing" in r.getMessage() for r in caplog.records)


@pytest.mark.asyncio
async def test_reload_writes_the_guarded_listeners_file(guard_file, tmp_path, monkeypatch):
    dest = tmp_path / "listeners.yaml"
    monkeypatch.setattr(config, "LISTENERS_YAML_PATH", str(dest))

    async def _reload():
        return None

    monkeypatch.setattr(admin_network, "trigger_envoy_policy_reload", _reload)
    await admin_network._reload_envoy_listeners_yaml()
    text = dest.read_text(encoding="utf-8")
    assert guard_mod.GUARD_MARKER in text and "127.0.0.11" not in text


def test_listeners_marker_carries_the_guard_digest(guard_file):
    """Review P2-1: stack-prepare compares this digest with proxy-dns.json to find a listeners.yaml
    rendered under an earlier guard (other resolvers or addresses)."""
    text = admin_network._render_listeners_yaml([])
    stamps = {ln.strip() for ln in text.splitlines() if guard_mod.GUARD_MARKER in ln}
    assert stamps == {guard_mod.marker(GUARD)}
    assert guard_mod.guard_digest(GUARD) in guard_mod.marker(GUARD)


def test_listeners_render_refuses_a_forward_proxy_cluster_without_the_egress_mark(guard_file, monkeypatch):
    """W1-F: the renderer side of "the mark cannot be absent silently". listeners.yaml defines no cluster
    today (its :443 forward proxy routes to the static config's marked cluster); a render that defined a
    dynamic forward proxy cluster without the SO_MARK socket option is refused, never written."""
    text = admin_network._render_listeners_yaml([])
    assert "envoy.clusters.dynamic_forward_proxy" not in text
    assert guard_mod.egress_mark_problems(text) == []

    real = admin_network.Environment

    class Env(real):
        def get_template(self, name, *a, **kw):
            tpl = super().get_template(name, *a, **kw)
            if name != "listeners.yaml.j2":
                return tpl  # W6F LABA-05: the page it includes stays a real template

            class Tpl:
                def render(self, **values):
                    return tpl.render(**values) + (
                        "  clusters:\n    - name: unmarked_dfp\n      cluster_type:\n"
                        "        name: envoy.clusters.dynamic_forward_proxy\n"
                    )

            return Tpl()

    monkeypatch.setattr(admin_network, "Environment", Env)
    with pytest.raises(guard_mod.ProxyDestGuardError, match="egress mark"):
        admin_network._render_listeners_yaml([])
