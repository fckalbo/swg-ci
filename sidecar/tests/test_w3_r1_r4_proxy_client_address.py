"""W3-R1 round 4 (P0-1, P1-2): every hop that reaches the sidecar carries the browser's real address.

- HAProxy's data TLS frontend (``fe_sidecar_tls``, data ``:8443`` -> sidecar-a:8002) overwrites
  ``X-Forwarded-For`` with the TCP source and drops a client's ``X-Envoy-External-Address``.
- Envoy's ``:80`` listener uses the real downstream address (the PROXY-protocol address HAProxy
  sends), trusts no client hop, appends nothing for the websites, and its ``/appeal*`` routes set
  ``X-Forwarded-For`` to that address, overwriting whatever the client sent.
- Every shipped layout tells the sidecar which proxy fronts which listener (Envoy for the main
  listener, HAProxy for the TLS listener) with literal values a stack ``.env`` cannot turn off.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
HAPROXY_CONFIGS = ["config/haproxy.cfg", "config/haproxy/haproxy-standard.cfg"]
# All four shipped Envoy templates (docker-compose mounts generated/envoy.yaml from envoy.yaml.tmpl).
ENVOY_TEMPLATES = [
    "config/envoy-standard.yaml.tmpl",
    "config/envoy-a.yaml.tmpl",
    "config/envoy-b.yaml.tmpl",
    "config/envoy.yaml.tmpl",
]


def _section(text: str, header: str) -> str:
    lines = text.splitlines()
    start = next(i for i, ln in enumerate(lines) if ln.strip() == header)
    end = start + 1
    while end < len(lines) and (not lines[end].strip() or lines[end].startswith((" ", "\t", "#"))):
        end += 1
    return "\n".join(ln for ln in lines[start:end] if not ln.strip().startswith("#"))


@pytest.mark.parametrize("path", HAPROXY_CONFIGS)
def test_haproxy_tls_frontend_overwrites_the_forwarded_address(path: str) -> None:
    fe = _section((ROOT / path).read_text(encoding="utf-8"), "frontend fe_sidecar_tls")
    assert "mode http" in fe
    assert re.search(r"^\s*http-request set-header X-Forwarded-For %\[src\]\s*$", fe, re.M), fe
    assert re.search(r"^\s*http-request del-header X-Envoy-External-Address\s*$", fe, re.M), fe
    # `option forwardfor` appends a second header after the client's own: not an overwrite.
    assert "option forwardfor" not in fe


APPEAL_HOST_DOMAIN = "__AMASTAN_APPEAL_HOST__"


def _hcm(listener: dict) -> dict:
    for chain in listener["filter_chains"]:
        for f in chain["filters"]:
            if f["name"] == "envoy.filters.network.http_connection_manager":
                return f["typed_config"]
    raise AssertionError("no HTTP connection manager")


def _vhosts_with_domain(route_config: dict, domain: str) -> list[dict]:
    return [vh for vh in route_config["virtual_hosts"] if domain in (vh.get("domains") or [])]


def _is_appeal_path_match(route: dict) -> bool:
    match = route.get("match") or {}
    return match.get("path") == "/appeal" or match.get("prefix") == "/appeal"


@pytest.mark.parametrize("path", ENVOY_TEMPLATES)
def test_envoy_http_listener_uses_the_real_downstream_address(path: str) -> None:
    doc = yaml.safe_load((ROOT / path).read_text(encoding="utf-8"))
    listener = next(x for x in doc["static_resources"]["listeners"] if x["name"] == "http_listener")
    hcm = _hcm(listener)
    assert hcm.get("use_remote_address") is True, path
    assert hcm.get("xff_num_trusted_hops") == 0, path
    # Envoy's own append would send the staff PC's address to every plain-HTTP website.
    assert hcm.get("skip_xff_append") is True, path
    route_config = hcm["route_config"]
    removed = set(route_config.get("request_headers_to_remove") or [])
    assert {"x-envoy-external-address", "x-envoy-internal"} <= removed, (path, removed)
    # W3-E F-164: /appeal* lives on the exemption host vhost, not domains: ["*"].
    appeal_hosts = _vhosts_with_domain(route_config, APPEAL_HOST_DOMAIN)
    assert len(appeal_hosts) == 1, path
    star_hosts = _vhosts_with_domain(route_config, "*")
    assert star_hosts, path
    for star in star_hosts:
        star_appeal_to_sidecar = [
            r
            for r in star.get("routes") or []
            if _is_appeal_path_match(r) and (r.get("route") or {}).get("cluster") == "sidecar_cluster"
        ]
        assert not star_appeal_to_sidecar, (path, star.get("name"))
    routes = appeal_hosts[0]["routes"]
    appeal = [r for r in routes if _is_appeal_path_match(r)]
    assert len(appeal) == 2, path
    for route in appeal:
        assert route["route"]["cluster"] == "sidecar_cluster"
        adds = route.get("request_headers_to_add") or []
        xff = [a for a in adds if a["header"]["key"].lower() == "x-forwarded-for"]
        assert len(xff) == 1, (path, route["match"])
        assert xff[0]["header"]["value"] == "%DOWNSTREAM_REMOTE_ADDRESS_WITHOUT_PORT%"
        assert xff[0].get("append_action") == "OVERWRITE_IF_EXISTS_OR_ADD"
    # The forward-proxy routes add nothing about the client.
    for star in star_hosts:
        for route in star.get("routes") or []:
            if route["route"].get("cluster") in ("dynamic_forward_proxy_cluster",):
                assert not route.get("request_headers_to_add"), (path, route["match"])


def _service_env(path: str, service: str) -> dict[str, str]:
    doc = yaml.safe_load((ROOT / path).read_text(encoding="utf-8").replace("!override", ""))
    env = doc["services"][service].get("environment") or []
    out: dict[str, str] = {}
    for item in env:
        k, _, v = str(item).partition("=")
        out[k] = v
    return out


def test_lab_layout_trusts_each_listeners_proxy_with_literal_values() -> None:
    lab = "docker-compose.lab-appliance.yml"
    for svc in ("sidecar-a", "sidecar-b", "sidecar-c", "sidecar-d"):
        env = _service_env(lab, svc)
        assert env.get("TRUST_PROXY_CLIENT_IP") == "true", (svc, env.get("TRUST_PROXY_CLIENT_IP"))
        assert "envoy-a" in env.get("TRUSTED_PROXY_IPS", "") and "envoy-b" in env.get("TRUSTED_PROXY_IPS", "")
        assert "haproxy" not in env.get("TRUSTED_PROXY_IPS", "")
    # The two sidecars HAProxy's TLS backend reaches (sidecar-a, sidecar-b backup) trust HAProxy there.
    for svc in ("sidecar-a", "sidecar-b"):
        assert _service_env(lab, svc).get("TRUSTED_TLS_PROXY_IPS") == "haproxy", svc


def test_standard_layout_used_by_lite_and_community_trusts_its_own_proxies() -> None:
    env = _service_env("compose/layout/standard.yml", "sidecar-a")
    assert env.get("TRUST_PROXY_CLIENT_IP") == "true"
    assert env.get("TRUSTED_PROXY_IPS") == "envoy-a"  # no envoy-b on standard / Lite / Community
    assert env.get("TRUSTED_TLS_PROXY_IPS") == "haproxy"


def test_env_example_does_not_turn_the_trust_off() -> None:
    for path in (".env.example",):
        text = (ROOT / path).read_text(encoding="utf-8")
        assert not re.search(r"^TRUST_PROXY_CLIENT_IP=false", text, re.M), path
