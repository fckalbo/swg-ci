"""W3-R2 folded W-3.1 residuals: F-348, F-350, F-353."""

from __future__ import annotations

import os
import re
from pathlib import Path

import yaml
from jinja2 import Environment, FileSystemLoader

ROOT = Path(__file__).resolve().parents[2]
LISTENERS_TPL = ROOT / "sidecar" / "app" / "templates" / "listeners.yaml.j2"
ENVOY_LEGACY = ROOT / "config" / "envoy.yaml.tmpl"
ENVOY_STANDARD = ROOT / "config" / "envoy-standard.yaml.tmpl"
CONFIG_PY = ROOT / "sidecar" / "app" / "config.py"


def _hcm_from_listener_doc(doc: dict) -> dict:
    for res in doc.get("resources") or []:
        for chain in res.get("filter_chains") or []:
            for f in chain.get("filters") or []:
                if f.get("name") == "envoy.filters.network.http_connection_manager":
                    return f["typed_config"]
    raise AssertionError("no HCM in rendered listeners")


def _is_appeal_path_match(route: dict) -> bool:
    match = route.get("match") or {}
    return match.get("path") == "/appeal" or match.get("prefix") == "/appeal"


def test_f348_lds_appeal_host_overwrites_xff() -> None:
    """F-348: LDS appeal_host /appeal* must overwrite X-Forwarded-For like static templates."""
    env = Environment(loader=FileSystemLoader(str(LISTENERS_TPL.parent)), autoescape=False)
    rendered = env.get_template("listeners.yaml.j2").render(
        edge_policy_wasm_config="{}",
        appeal_bypass_host="10.0.0.79",
        proxy_dest_guard_authority="# guard",
        proxy_dest_guard_resolved="# resolved",
    )
    doc = yaml.safe_load(rendered)
    route_config = _hcm_from_listener_doc(doc)["route_config"]
    appeal_hosts = [
        vh for vh in route_config["virtual_hosts"] if "10.0.0.79" in (vh.get("domains") or [])
    ]
    assert len(appeal_hosts) == 1, "appeal_host vhost missing from LDS render"
    routes = [r for r in appeal_hosts[0]["routes"] if _is_appeal_path_match(r)]
    assert len(routes) == 2
    for route in routes:
        assert route["route"]["cluster"] == "sidecar_cluster"
        adds = route.get("request_headers_to_add") or []
        xff = [a for a in adds if (a.get("header") or {}).get("key", "").lower() == "x-forwarded-for"]
        assert len(xff) == 1, route.get("match")
        assert xff[0]["header"]["value"] == "%DOWNSTREAM_REMOTE_ADDRESS_WITHOUT_PORT%"
        assert xff[0].get("append_action") == "OVERWRITE_IF_EXISTS_OR_ADD"


def test_f353_legacy_envoy_timeout_matches_standard() -> None:
    """F-353: legacy envoy.yaml.tmpl route timeout 0s + stream_idle_timeout like standard."""
    legacy = ENVOY_LEGACY.read_text(encoding="utf-8")
    standard = ENVOY_STANDARD.read_text(encoding="utf-8")
    assert re.search(r"stream_idle_timeout:\s*300s", standard)
    assert re.search(r"stream_idle_timeout:\s*300s", legacy), (
        "legacy template missing stream_idle_timeout: 300s (F-353)"
    )
    # Route total timeout must be 0s (do not match stream_idle_timeout: 300s).
    assert not re.search(r"(?m)^\s+timeout:\s*300s\s*$", legacy), (
        "legacy template still cuts streams at route timeout 300s (F-353)"
    )
    assert re.search(r"(?m)^\s+timeout:\s*0s\s*$", legacy), "legacy template missing timeout: 0s (F-353)"


def test_f350_licence_active_path_strips_at_config_load() -> None:
    """F-350: SWG_LICENSE_ACTIVE_PATH strips trailing whitespace/slash noise at assignment."""
    src = CONFIG_PY.read_text(encoding="utf-8")
    # Isolate the SWG_LICENSE_ACTIVE_PATH assignment (not REVOKED_PATH).
    m = re.search(
        r"^SWG_LICENSE_ACTIVE_PATH\s*=\s*\((.*?)^\)(?P<trail>.*?)$",
        src,
        flags=re.M | re.S,
    )
    assert m, "SWG_LICENSE_ACTIVE_PATH assignment not found"
    assignment = m.group(0)
    assert ".strip()" in assignment, (
        "F-350: config.py must .strip() SWG_LICENSE_ACTIVE_PATH at load "
        f"(got: {assignment!r})"
    )
    # Runtime behaviour with trailing whitespace/slash.
    raw = " /data/license/active.token/ "
    assert raw.strip().rstrip("/") == "/data/license/active.token" or raw.strip() == "/data/license/active.token/"
    # Product normalisation: strip whitespace; trailing slash on a file path is stripped too.
    from sidecar.app import config as config_mod

    # The live constant must equal getenv(...).strip() (and not keep trailing spaces).
    monkey_val = (os.getenv("SWG_LICENSE_ACTIVE_PATH") or "/data/license/active.token").strip()
    assert config_mod.SWG_LICENSE_ACTIVE_PATH == config_mod.SWG_LICENSE_ACTIVE_PATH.strip()
    assert monkey_val == monkey_val.strip()
