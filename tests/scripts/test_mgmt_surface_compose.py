"""F-060 / F-061: management-port surfaces in the rendered compose.

- Product (Lite / Community, scripts/release/lib-community-compose.sh): Prometheus publishes
  only 127.0.0.1:9090, without --web.enable-lifecycle and without the remote-write receiver.
- HA lab (HA_COMPOSE in scripts/appliance/deploy-lab-appliance-ha.sh) and standard
  (deploy-appliance.sh --print-compose): no --web.enable-lifecycle. Remote write stays on HA
  (Tempo writes to it). W9-2 (ruling R1, option A): the HA lab publishes 127.0.0.1:9090 only.
- Grafana keeps anonymous Viewer for the Admin UI embeds, so its host publish must be
  loopback or none on every layout: the only way in from the LAN is the Admin UI /grafana/
  behind the session check.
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

LIFECYCLE = "--web.enable-lifecycle"
REMOTE_WRITE = "--web.enable-remote-write-receiver"
HTTPS_OVERLAY = "compose/admin-ui-https.yml"
LOOPBACK = "127.0.0.1"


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
def product(env):
    https_env = dict(env, ADMIN_UI_SCHEME="https")
    community_https = appliance_pack_argv("community", https_env)
    assert HTTPS_OVERLAY in community_https
    return [
        ("community http", run_compose_config(compose_argv_with_env_file(appliance_pack_argv("community", env)), env)),
        ("lite http", run_compose_config(compose_argv_with_env_file(appliance_pack_argv("lite", env)), env)),
        ("community https", run_compose_config(compose_argv_with_env_file(community_https), https_env)),
    ]


@pytest.fixture(scope="module")
def lab(env):
    https_env = dict(env, ADMIN_UI_SCHEME="https")
    return [
        ("ha lab http", run_compose_config(_lab_ha_argv(), env)),
        ("ha lab https", run_compose_config([*_lab_ha_argv(), "-f", HTTPS_OVERLAY], https_env)),
        ("standard http", run_compose_config(deploy_print_compose_argv(layout="standard"), env)),
    ]


def _command(svc: dict) -> list[str]:
    cmd = svc.get("command") or []
    return shlex.split(cmd) if isinstance(cmd, str) else [str(c) for c in cmd]


def _publishes(svc: dict) -> list[tuple[str, str]]:
    return [(str(p.get("host_ip") or ""), str(p.get("published") or "")) for p in (svc.get("ports") or [])]


def test_product_prometheus_is_loopback_only(product) -> None:
    for label, cfg in product:
        pubs = _publishes(cfg["services"]["prometheus_ha"])
        assert pubs == [(LOOPBACK, "9090")], (label, pubs)
        # Nothing else publishes 9090 on any address but loopback.
        for name, svc in cfg["services"].items():
            for host_ip, port in _publishes(svc):
                if port == "9090":
                    assert host_ip == LOOPBACK, (label, name, host_ip)


def test_product_prometheus_has_no_lifecycle_or_remote_write(product) -> None:
    for label, cfg in product:
        cmd = _command(cfg["services"]["prometheus_ha"])
        assert "--config.file=/etc/prometheus/prometheus.yml" in cmd, (label, cmd)
        assert LIFECYCLE not in cmd, (label, cmd)
        assert REMOTE_WRITE not in cmd, (label, cmd)


def test_lab_prometheus_has_no_lifecycle(lab) -> None:
    for label, cfg in lab:
        cmd = _command(cfg["services"]["prometheus_ha"])
        assert "--config.file=/etc/prometheus/prometheus.yml" in cmd, (label, cmd)
        assert LIFECYCLE not in cmd, (label, cmd)


def test_ha_lab_keeps_remote_write_for_tempo(lab) -> None:
    for label, cfg in lab:
        if not label.startswith("ha lab"):
            continue
        assert "tempo" in cfg["services"], label
        assert REMOTE_WRITE in _command(cfg["services"]["prometheus_ha"]), label


def test_grafana_host_publish_is_loopback_or_none(product, lab) -> None:
    for label, cfg in [*product, *lab]:
        for name in ("grafana_ha", "grafana"):
            if name not in cfg["services"]:
                continue
            for host_ip, port in _publishes(cfg["services"][name]):
                assert host_ip == LOOPBACK, (label, name, host_ip, port)


def test_no_repo_dotenv_left_behind() -> None:
    assert not (ROOT / ".env").exists()


# --- W9-2 ruling R1 (option A): Prometheus :9090 loopback only on every HA argv -----------------


@pytest.fixture(scope="module")
def ha_argvs(env):
    """Every argv that loads docker-compose.lab-appliance.yml (deploy-lab-appliance-ha.sh and
    deploy-appliance.sh --layout ha|standard|lite): they all inherit its Prometheus publish."""
    https_env = dict(env, ADMIN_UI_SCHEME="https")
    return [
        ("ha lab http", run_compose_config(_lab_ha_argv(), env)),
        ("ha lab https", run_compose_config([*_lab_ha_argv(), "-f", HTTPS_OVERLAY], https_env)),
        ("deploy ha", run_compose_config(deploy_print_compose_argv(layout="ha"), env)),
        ("deploy standard", run_compose_config(deploy_print_compose_argv(layout="standard"), env)),
        ("deploy lite", run_compose_config(deploy_print_compose_argv(layout="lite"), env)),
    ]


def test_lab_prometheus_is_loopback_only(ha_argvs) -> None:
    for label, cfg in ha_argvs:
        pubs = _publishes(cfg["services"]["prometheus_ha"])
        assert pubs == [(LOOPBACK, "9090")], (label, pubs)
        for name, svc in cfg["services"].items():
            for host_ip, port in _publishes(svc):
                if port == "9090":
                    assert host_ip == LOOPBACK, (label, name, host_ip)


# --- W9-2 ruling R2 item 2: option A holds whatever OBSERVABILITY_BIND says ---------------------
# docker-compose.yml:1729 (prometheus_ha) publishes "${OBSERVABILITY_BIND:-127.0.0.1}:9090". An operator who sets
# OBSERVABILITY_BIND (docker-compose.yml:24 documents 0.0.0.0) must still get loopback only on HA.
# SWG_MGMT_IP is set in the process env: the lab file interpolates it there, not from the env file.

FIXTURE_MGMT_IP = "192.0.2.11"  # scripts/goblin/render-appliance-env.sh --fixture


@pytest.mark.parametrize("bind", ["0.0.0.0", FIXTURE_MGMT_IP], ids=["bind-any", "bind-mgmt"])
def test_lab_prometheus_loopback_whatever_the_bind(env, bind: str) -> None:
    e = dict(env, SWG_MGMT_IP=FIXTURE_MGMT_IP, OBSERVABILITY_BIND=bind)
    https_env = dict(e, ADMIN_UI_SCHEME="https")
    renders = [
        ("ha lab http", run_compose_config(_lab_ha_argv(), e)),
        ("ha lab https", run_compose_config([*_lab_ha_argv(), "-f", HTTPS_OVERLAY], https_env)),
        ("deploy ha", run_compose_config(deploy_print_compose_argv(layout="ha"), e)),
        ("deploy standard", run_compose_config(deploy_print_compose_argv(layout="standard"), e)),
        ("deploy lite", run_compose_config(deploy_print_compose_argv(layout="lite"), e)),
    ]
    for label, cfg in renders:
        pubs = _publishes(cfg["services"]["prometheus_ha"])
        assert pubs == [(LOOPBACK, "9090")], (label, bind, pubs)
        for name, svc in cfg["services"].items():
            for host_ip, port in _publishes(svc):
                if port == "9090":
                    assert host_ip == LOOPBACK, (label, bind, name, host_ip)
