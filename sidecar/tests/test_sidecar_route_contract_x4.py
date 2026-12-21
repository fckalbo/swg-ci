"""Phase 4 / X4 contract: every Envoy ``sidecar_cluster`` member serves every path the edge calls.

Envoy load-balances ``sidecar_cluster`` (Wasm http_call + the ``/appeal`` route) across several
sidecar replicas. If one member's ``SWG_SIDECAR_ROLE`` does not mount a path, that share of
requests gets a 404 (fail-open on classify, lost appeals, stale edge policy). This test reads the
real Envoy configs, the real compose role env, the Wasm source and the real router table.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest
import yaml

from sidecar.app import main as app_main
from sidecar.app import sidecar_role as roles

REPO = Path(__file__).resolve().parents[2]
ENVOY_CONFIGS = [
    "config/envoy.yaml.tmpl",
    "config/envoy-a.yaml.tmpl",
    "config/envoy-b.yaml.tmpl",
    "config/envoy-standard.yaml.tmpl",
]
COMPOSE_FILES = [
    "docker-compose.yml",
    "docker-compose.lab-appliance.yml",
    "compose/layout/standard.yml",  # later file wins (sidecar-a role=all on standard)
]
WASM_SRC = REPO / "my-wasm-filter/src/lib.rs"
# BE-03: the download-scan Lua (every Envoy template) posts each download to sidecar_cluster too.
LUA_SCAN_SRC = REPO / "config/envoy/lua/pr15_response_scan.lua"

# Paths the edge sends to sidecar_cluster. Prefix entries end with "/".
EDGE_PATHS = [
    "/classify",
    "/classify/fast",
    "/dlp/tap/chunk",
    "/dlp/tap/enqueue",
    "/audit/tunnel",
    "/edge-policy/bundle",
    "/appeal",
    "/lab/benchmark/",
    "/scan/file",
]


class _ComposeLoader(yaml.SafeLoader):
    """Compose files use !override / !reset merge tags; read them as plain values."""


def _plain(loader, _suffix, node):
    if isinstance(node, yaml.MappingNode):
        return loader.construct_mapping(node, deep=True)
    if isinstance(node, yaml.SequenceNode):
        return loader.construct_sequence(node, deep=True)
    return loader.construct_scalar(node)


_ComposeLoader.add_multi_constructor("!", _plain)


def _sidecar_cluster_hosts(cfg: dict) -> set[str]:
    """Hosts of the real sidecar pool.

    W3-E r2: ``sidecar_cluster`` is a STATIC pipe to ``sidecar_classify_retry_listener``;
    the STRICT_DNS pool lives on ``sidecar_upstream``. Older templates keep hosts on
    ``sidecar_cluster`` directly.
    """
    hosts: set[str] = set()
    clusters = {
        c.get("name"): c
        for c in cfg.get("static_resources", {}).get("clusters", [])
        if isinstance(c, dict) and c.get("name")
    }
    pool = clusters.get("sidecar_upstream") or clusters.get("sidecar_cluster")
    if not pool:
        return hosts
    for ep in pool.get("load_assignment", {}).get("endpoints", []):
        for lb in ep.get("lb_endpoints", []):
            addr = lb.get("endpoint", {}).get("address", {})
            sock = addr.get("socket_address") or {}
            if "address" in sock:
                hosts.add(sock["address"])
    return hosts


def _compose_roles() -> dict[str, str]:
    """service name and network aliases -> SWG_SIDECAR_ROLE (default all)."""
    env_by_service: dict[str, str] = {}
    aliases: dict[str, set[str]] = {}
    for rel in COMPOSE_FILES:
        doc = yaml.load((REPO / rel).read_text(), Loader=_ComposeLoader) or {}
        for name, svc in (doc.get("services") or {}).items():
            env = svc.get("environment") or []
            items = env.items() if isinstance(env, dict) else (e.split("=", 1) for e in env if "=" in e)
            for k, v in items:
                if k == "SWG_SIDECAR_ROLE":
                    env_by_service[name] = str(v)
            nets = svc.get("networks")
            if isinstance(nets, dict):
                for net in nets.values():
                    for alias in (net or {}).get("aliases") or []:
                        aliases.setdefault(name, set()).add(alias)
    out: dict[str, str] = {}
    for name in set(env_by_service) | set(aliases):
        role = roles.normalize_role(env_by_service.get(name, ""))
        out[name] = role
        for alias in aliases.get(name, ()):
            out[alias] = role
    return out


def _mounted_paths(role: str) -> set[str]:
    paths: set[str] = set()
    for group, router in app_main.ROUTER_GROUPS:
        if roles.mounts_group(group, role):
            paths.update(getattr(r, "path", "") for r in router.routes)
    return paths


def _serves(paths: set[str], wanted: str) -> bool:
    if wanted.endswith("/"):
        return any(p.startswith(wanted) for p in paths)
    return wanted in paths


@pytest.mark.parametrize("rel", ENVOY_CONFIGS)
def test_every_sidecar_cluster_member_serves_edge_paths(rel):
    hosts = _sidecar_cluster_hosts(yaml.safe_load((REPO / rel).read_text()))
    assert hosts, f"{rel}: sidecar_cluster has no endpoints"
    compose_roles = _compose_roles()
    for host in sorted(hosts):
        role = compose_roles.get(host, roles.ROLE_ALL)
        mounted = _mounted_paths(role)
        missing = [p for p in EDGE_PATHS if not _serves(mounted, p)]
        assert not missing, f"{rel}: {host} (role={role}) does not serve {missing}"


def test_edge_paths_cover_wasm_calls():
    """A new Wasm call to the sidecar must be added to EDGE_PATHS (and so to this contract)."""
    src = WASM_SRC.read_text()
    literals = set(re.findall(r'"(/(?:classify|dlp/tap|audit|edge-policy|appeal|lab/benchmark)[^"?\\]*)[\\"]', src))
    assert literals, "Wasm source moved? update WASM_SRC"
    for lit in literals:
        assert any(lit == p or (p.endswith("/") and lit.startswith(p)) or lit + "/" == p for p in EDGE_PATHS), lit


def test_edge_paths_cover_lua_scan_calls():
    """BE-03: the Lua hook's sidecar calls are part of the contract (HA pool b/c/d serves them)."""
    src = LUA_SCAN_SRC.read_text()
    assert re.search(r'httpCall\(\s*"sidecar_cluster"', src), "Lua no longer calls sidecar_cluster? update this test"
    literals = set(re.findall(r'\[":path"\]\s*=\s*"([^"?]+)"', src))
    assert literals, "Lua source moved? update LUA_SCAN_SRC"
    for lit in literals:
        assert lit in EDGE_PATHS, lit


def test_classify_role_has_no_admin_or_pilot():
    mounted = _mounted_paths(roles.ROLE_CLASSIFY)
    assert not [p for p in mounted if p.startswith(("/admin", "/pilot", "/api/"))]


def test_leader_candidates_exist_and_classify_never_leads():
    compose_roles = _compose_roles()
    sidecars = {n: r for n, r in compose_roles.items() if n.startswith("sidecar-")}
    leaders = [n for n, r in sidecars.items() if roles.runs_leader_jobs(r)]
    assert len(leaders) >= 2, f"need a fallback leader, got {leaders}"
    assert not roles.runs_leader_jobs(roles.ROLE_CLASSIFY)


# --- W3-C1: capability map vs server require_role ---
# Mirrors admin-ui/src/app/capabilities.js CAPABILITY_API_ROUTES.
CAPABILITY_API_ROUTES = [
    ("POST", "/admin/classify/test", "policy_editor"),
    ("GET", "/admin/notifications/preferences", "auditor"),
    ("PUT", "/admin/notifications/preferences", "auditor"),
    ("POST", "/admin/notifications/inbox/{item_id}/ack", "admin"),
    ("GET", "/admin/endpoints/enrollment-codes", "admin"),
    ("DELETE", "/admin/endpoints/enrollment-codes/{code_id}", "admin"),
    ("GET", "/admin/endpoints/rollout", "admin"),
]


def _route_role_map() -> dict[tuple[str, str], str]:
    """Walk ROUTER_GROUPS (same as X4 mount) for path+method → require_role from endpoint source."""
    import inspect
    import re

    out: dict[tuple[str, str], str] = {}
    for _group, router in app_main.ROUTER_GROUPS:
        for route in router.routes:
            path = getattr(route, "path", None)
            methods = getattr(route, "methods", None) or set()
            endpoint = getattr(route, "endpoint", None)
            if not path or not endpoint:
                continue
            try:
                src = inspect.getsource(endpoint)
            except (OSError, TypeError):
                src = ""
            role = ""
            # with_write_limit(role) wraps require_role(role) then the admin write rate limit.
            m = re.search(r'(?:require_role|with_write_limit)\(\s*["\']([\w]+)["\']\s*\)', src)
            if m:
                role = m.group(1)
            for method in methods:
                if method in ("HEAD", "OPTIONS"):
                    continue
                out[(method.upper(), path)] = role
    return out


def test_capability_map_routes_match_require_role():
    """Every API route named in the capability map must exist with that require_role."""
    have = _route_role_map()
    missing = []
    mismatch = []
    for method, path, want in CAPABILITY_API_ROUTES:
        role = have.get((method, path))
        if role is None:
            role = next(
                (r for (m, p), r in have.items() if m == method and p.rstrip("/") == path.rstrip("/")),
                None,
            )
        if role is None:
            missing.append(f"{method} {path}")
            continue
        if role != want:
            mismatch.append(f"{method} {path}: map={want} server={role}")
    assert not missing, f"capability map routes missing on server: {missing}"
    assert not mismatch, f"capability map vs require_role mismatch: {mismatch}"
