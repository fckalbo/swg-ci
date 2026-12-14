"""W1-F: every layout runs Envoy from the derived image (Dockerfile.envoy: the pinned Envoy plus nftables)
with NET_ADMIN added and no other capability; envoy-entrypoint.sh drops NET_ADMIN before Envoy runs.

Layouts (rendered with ``docker compose config``, never started): Community and Lite (the product argv,
scripts/release/lib-community-compose.sh, image amastan/envoy:<release tag>), the HA lab (envoy-a and
envoy-b), standard (deploy-appliance.sh) and the single profile (built from Dockerfile.envoy).
"""

from __future__ import annotations

import re
import shlex
import shutil
import sys
from pathlib import Path

import pytest

if not shutil.which("docker"):
    pytest.skip("docker CLI required for compose config", allow_module_level=True)

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/goblin"))

from compose_config_test import (  # noqa: E402
    appliance_pack_argv,
    build_compose_test_env,
    compose_argv_with_env_file,
    deploy_print_compose_argv,
    render_goblin_fixture_dir,
    run_compose_config,
)

ENTRYPOINT = ["/bin/bash", "/usr/local/bin/amastan-envoy-entrypoint.sh"]


def _lab_ha_argv() -> list[str]:
    text = (ROOT / "scripts/appliance/deploy-lab-appliance-ha.sh").read_text(encoding="utf-8")
    m = re.search(r"^HA_COMPOSE='(.*)'$", text, re.M)
    assert m, "HA_COMPOSE line not found in deploy-lab-appliance-ha.sh"
    return shlex.split(m.group(1))


@pytest.fixture(scope="module")
def env() -> dict[str, str]:
    e = build_compose_test_env(fixture_dir=render_goblin_fixture_dir())
    e.pop("ADMIN_UI_SCHEME", None)
    return e


@pytest.fixture(scope="module")
def rendered(env):
    cases = [
        ("community", compose_argv_with_env_file(appliance_pack_argv("community", env)), ("envoy-a",), "image"),
        ("lite", compose_argv_with_env_file(appliance_pack_argv("lite", env)), ("envoy-a",), "image"),
        ("ha lab", _lab_ha_argv(), ("envoy-a", "envoy-b"), "build"),
        ("standard", deploy_print_compose_argv(layout="standard"), ("envoy-a",), "build"),
        ("single", ["docker", "compose", "-p", "swg-single", "-f", "docker-compose.yml", "--profile", "single"],
         ("envoy",), "build"),
    ]
    return [(label, run_compose_config(argv, env), services, how) for label, argv, services, how in cases]


def test_every_layout_runs_the_derived_envoy_image(rendered, env):
    tag = env["AMASTAN_PRODUCT_IMAGE_TAG"]
    for label, cfg, services, how in rendered:
        for name in services:
            svc = cfg["services"][name]
            where = f"{label}: {name}"
            if how == "image":
                assert svc.get("image") == f"amastan/envoy:{tag}", (where, svc.get("image"))
            else:
                build = svc.get("build") or {}
                assert Path(build.get("context", "")).resolve() == ROOT, (where, build)
                assert build.get("dockerfile") == "Dockerfile.envoy", (where, build)
                assert "envoyproxy/envoy" not in str(svc.get("image", "")), (where, svc.get("image"))
            assert svc.get("entrypoint") == ENTRYPOINT, where
        # The pinned upstream image is a build base only, never a running service.
        for name, svc in cfg["services"].items():
            assert not str(svc.get("image", "")).startswith("envoyproxy/envoy"), (label, name)


def test_envoy_gets_net_admin_and_nothing_else(rendered):
    for label, cfg, services, _how in rendered:
        for name in services:
            svc = cfg["services"][name]
            where = f"{label}: {name}"
            assert svc.get("cap_add") == ["NET_ADMIN"], (where, svc.get("cap_add"))
            # NET_RAW (Docker's default) sets SO_MARK; SETPCAP lets setpriv shrink the bounding set.
            assert not svc.get("cap_drop"), (where, svc.get("cap_drop"))
            assert not svc.get("privileged"), where
            assert svc.get("network_mode") in (None, ""), (where, "the rules live in the container's own netns")


def test_compose_comments_say_net_admin_is_dropped():
    text = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    for name in ("envoy", "envoy-a", "envoy-b"):
        block = re.search(rf"^  {name}:\n(.*?)(?=^  \S)", text, re.M | re.S).group(1)
        assert "cap_add:\n      - NET_ADMIN" in block, name
        assert re.search(r"#[^\n]*dropp?ed[^\n]*before[^\n]*Envoy|#[^\n]*drops NET_ADMIN", block), name
