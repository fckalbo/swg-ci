"""W3-R1 round 5 (P1): inspected :10001 /appeal* overwrites X-Forwarded-For like :80.

Without the overwrite, a request that hits inspected /appeal* reaches the sidecar with no XFF
and the rate-limit key collapses to Envoy's address for every client.
"""

from __future__ import annotations

from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
TEMPLATE = ROOT / "config/envoy-standard.yaml.tmpl"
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


def test_inspected_listener_appeal_routes_overwrite_xff() -> None:
    doc = yaml.safe_load(TEMPLATE.read_text(encoding="utf-8"))
    listener = next(x for x in doc["static_resources"]["listeners"] if x["name"] == "inspected_listener")
    assert listener["address"]["socket_address"]["port_value"] == 10001
    route_config = _hcm(listener)["route_config"]
    # W3-E F-164: /appeal* lives on the exemption host vhost, not domains: ["*"].
    appeal_hosts = _vhosts_with_domain(route_config, APPEAL_HOST_DOMAIN)
    assert len(appeal_hosts) == 1
    star_hosts = _vhosts_with_domain(route_config, "*")
    assert star_hosts
    for star in star_hosts:
        star_appeal_to_sidecar = [
            r
            for r in star.get("routes") or []
            if _is_appeal_path_match(r) and (r.get("route") or {}).get("cluster") == "sidecar_cluster"
        ]
        assert not star_appeal_to_sidecar, star.get("name")
    routes = appeal_hosts[0]["routes"]
    appeal = [r for r in routes if _is_appeal_path_match(r)]
    assert len(appeal) == 2
    for route in appeal:
        assert route["route"]["cluster"] == "sidecar_cluster"
        adds = route.get("request_headers_to_add") or []
        xff = [a for a in adds if a["header"]["key"].lower() == "x-forwarded-for"]
        assert len(xff) == 1, route["match"]
        assert xff[0]["header"]["value"] == "%DOWNSTREAM_REMOTE_ADDRESS_WITHOUT_PORT%"
        assert xff[0].get("append_action") == "OVERWRITE_IF_EXISTS_OR_ADD"
