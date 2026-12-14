"""Compose locks for embedded Goblin — run via scripts/goblin/test-compose-locks.sh on Docker hosts."""

from __future__ import annotations

import json
import os
import shutil
from pathlib import Path

import pytest

pytestmark = pytest.mark.skipif(
    shutil.which("docker") is None,
    reason="docker CLI not installed (CI compose-validate has Docker)",
)

ROOT = Path(__file__).resolve().parents[2]
FORBIDDEN_HOST_NETS = frozenset({"swg-network", "default"})
HOP_ALLOWED = frozenset(
    {
        "goblin-control",
        "goblin-proxy",
        "sidecar",
        "sidecar-a",
        "sidecar-b",
        "sidecar-c",
        "sidecar-d",
    }
)
SENSITIVE_PREFIXES = (
    "sidecar",
    "mongo",
    "redis",
    "keycloak",
    "envoy",
)

GOBLIN_SERVICES = (
    "goblin-volume-init",
    "goblin-control",
    "goblin-runner",
    "goblin-proxy",
    "goblin-turn-render",
    "goblin-turn",
)

GOBLIN_SIDE_SESSION_EXCEPTIONS = frozenset({"goblin-control", "goblin-proxy"})


def _nets(services: dict, name: str) -> set[str]:
    return set((services.get(name) or {}).get("networks") or {})


def _is_sensitive_service(name: str) -> bool:
    if name.startswith("goblin-"):
        return False
    return any(name == p or name.startswith(f"{p}-") or name.startswith(p) for p in SENSITIVE_PREFIXES)


@pytest.fixture(scope="module")
def cfg() -> dict:
    path = os.environ.get("GOBLIN_COMPOSE_LOCKS_JSON")
    if not path or not Path(path).is_file():
        pytest.fail(
            "Set GOBLIN_COMPOSE_LOCKS_JSON via scripts/goblin/test-compose-locks.sh"
        )
    return json.loads(Path(path).read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def appliance_env_text() -> str:
    path = os.environ.get("GOBLIN_APPLIANCE_ENV")
    if not path or not Path(path).is_file():
        pytest.fail("GOBLIN_APPLIANCE_ENV not set — use test-compose-locks.sh")
    return Path(path).read_text(encoding="utf-8")


@pytest.fixture(scope="module")
def compose_test_env() -> dict[str, str]:
    import sys

    sys.path.insert(0, str(ROOT / "scripts/goblin"))
    from compose_config_test import build_compose_test_env, render_goblin_fixture_dir  # noqa: E402

    fixture_dir = render_goblin_fixture_dir()
    return build_compose_test_env(fixture_dir=fixture_dir)


def test_compose_config_render_deploy_argv(compose_test_env: dict[str, str]) -> None:
    import sys

    sys.path.insert(0, str(ROOT / "scripts/goblin"))
    from compose_config_test import deploy_print_compose_argv, run_compose_config  # noqa: E402

    env = dict(compose_test_env)
    for key, val in os.environ.items():
        if key.startswith(("GOBLIN_", "SWG_")) or key in ("RBI_MAX_SESSIONS",):
            env[key] = val

    cases = (
        ("lite pack", "lite", None, "lite"),
        ("community pack", "lite", None, "community"),
        ("lite none", "lite", "none", "lite"),
        ("ha default", "ha", None, None),
    )
    for label, layout, modules, pack in cases:
        argv = deploy_print_compose_argv(layout=layout, modules=modules, pack=pack)
        cfg = run_compose_config(argv, env)
        assert cfg.get("services"), label
        if pack == "lite" and modules is None:
            assert "goblin-control" in cfg["services"], label
        if pack == "community" and modules is None:
            assert "goblin-control" in cfg["services"], label
            assert "triton" in cfg["services"], label
        if modules == "none":
            assert "goblin-control" not in cfg["services"], label


def test_goblin_no_privileged(cfg: dict) -> None:
    services = cfg.get("services") or {}
    for name in GOBLIN_SERVICES:
        svc = services.get(name)
        assert svc, f"missing {name}"
        assert svc.get("privileged") is not True, name


def test_goblin_cap_drop_all(cfg: dict) -> None:
    services = cfg.get("services") or {}
    for name in GOBLIN_SERVICES:
        svc = services.get(name)
        assert svc, f"missing {name}"
        caps = svc.get("cap_drop") or []
        assert "ALL" in caps, f"{name} must cap_drop ALL, got {caps!r}"


def test_docker_sock_only_on_runner(cfg: dict) -> None:
    services = cfg.get("services") or {}
    for name in GOBLIN_SERVICES:
        vols = [str(v) for v in (services.get(name, {}).get("volumes") or [])]
        sock = [v for v in vols if "docker.sock" in v]
        if name == "goblin-runner":
            assert sock, "runner needs docker.sock"
        else:
            assert not sock, f"{name} must not mount docker.sock"


def test_no_wildcard_publish(cfg: dict) -> None:
    services = cfg.get("services") or {}
    for name, svc in services.items():
        if not name.startswith("goblin-"):
            continue
        for port in svc.get("ports") or []:
            text = port if isinstance(port, str) else json.dumps(port)
            assert "0.0.0.0" not in text and "[::]" not in text, text


def test_goblin_not_on_sensitive_networks(cfg: dict) -> None:
    services = cfg.get("services") or {}
    for name in GOBLIN_SERVICES:
        nets = (services.get(name) or {}).get("networks") or {}
        for bad in FORBIDDEN_HOST_NETS:
            assert bad not in nets, f"{name} on {bad}"


def test_goblin_hop_members_only_control_proxy_sidecars(cfg: dict) -> None:
    services = cfg.get("services") or {}
    on_hop = [n for n, s in services.items() if "goblin-hop" in ((s or {}).get("networks") or {})]
    extras = set(on_hop) - HOP_ALLOWED
    assert not extras, f"unexpected goblin-hop members: {sorted(extras)}"


def test_goblin_no_sensitive_net_except_control_proxy(cfg: dict) -> None:
    """Only goblin-control and goblin-proxy may share a network with sidecar/DB/keycloak/envoy."""
    services = cfg.get("services") or {}
    sensitive = {n for n in services if _is_sensitive_service(n)}
    for name in GOBLIN_SERVICES:
        if name in GOBLIN_SIDE_SESSION_EXCEPTIONS:
            continue
        g_nets = _nets(services, name)
        for other in sensitive:
            shared = g_nets & _nets(services, other)
            assert not shared, f"{name} shares {sorted(shared)} with {other}"


def test_sidecar_hop_not_sessions(cfg: dict) -> None:
    services = cfg.get("services") or {}
    for name in sorted(HOP_ALLOWED):
        if not name.startswith("sidecar"):
            continue
        svc = services.get(name)
        if not svc:
            continue
        nets = svc.get("networks") or {}
        assert "goblin-hop" in nets, name
        assert "goblin-sessions" not in nets, name


def test_tor_disabled_in_fixture_env(appliance_env_text: str) -> None:
    assert "GOBLIN_ENABLE_TOR=false" in appliance_env_text