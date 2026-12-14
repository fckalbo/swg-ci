"""query_docker_subnets: a partial answer from Docker is not an answer (W2-N final re-review P1).

A fake ``docker`` on PATH (in the test's own temporary directory) plays the daemon.
"""

from __future__ import annotations

import ipaddress
import stat
from pathlib import Path

import pytest

from sidecar.app import proxy_dest_guard as g


def _fake_docker(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, body: str) -> None:
    bindir = tmp_path / "bin"
    bindir.mkdir()
    exe = bindir / "docker"
    exe.write_text("#!/bin/sh\n" + body, encoding="utf-8")
    exe.chmod(exe.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    monkeypatch.setenv("PATH", f"{bindir}:/usr/bin:/bin")


_LS_TWO = 'if [ "$1" = info ]; then exit 0; fi\nif [ "$1 $2" = "network ls" ]; then echo net1; echo net2; exit 0; fi\n'


def test_all_networks_inspected_is_ok(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _fake_docker(
        tmp_path,
        monkeypatch,
        _LS_TWO
        + 'case "$*" in *net1) echo "172.18.0.0/16 ";; *net2) echo "172.19.0.0/16 fd00::/64 ";; esac\nexit 0\n',
    )
    state, found, reason = g.query_docker_subnets()
    assert (state, reason) == ("ok", "")
    assert found == [ipaddress.IPv4Network("172.18.0.0/16"), ipaddress.IPv4Network("172.19.0.0/16")]


def test_a_network_without_ipam_config_is_ok(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # host and none networks print nothing: that is a complete answer
    _fake_docker(tmp_path, monkeypatch, _LS_TWO + 'case "$*" in *net1) echo "172.18.0.0/16 ";; esac\nexit 0\n')
    state, found, _ = g.query_docker_subnets()
    assert state == "ok"
    assert found == [ipaddress.IPv4Network("172.18.0.0/16")]


def test_one_failed_inspect_makes_the_answer_unavailable(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _fake_docker(
        tmp_path,
        monkeypatch,
        _LS_TWO + 'case "$*" in *net1) echo "172.18.0.0/16 "; exit 0;; *net2) exit 1;; esac\nexit 0\n',
    )
    state, found, reason = g.query_docker_subnets()
    assert state == "unavailable", "a stack network we could not read must not be treated as absent"
    assert found == []
    assert "net2" in reason


def test_every_inspect_failing_is_unavailable_not_no_networks(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _fake_docker(tmp_path, monkeypatch, _LS_TWO + 'case "$1 $2" in "network inspect") exit 1;; esac\nexit 0\n')
    state, found, _ = g.query_docker_subnets()
    assert (state, found) == ("unavailable", [])


def test_an_unreadable_subnet_makes_the_answer_unavailable(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _fake_docker(
        tmp_path,
        monkeypatch,
        _LS_TWO + 'case "$*" in *net1) echo "172.18.0.0/16 ";; *net2) echo "not-a-subnet ";; esac\nexit 0\n',
    )
    state, found, reason = g.query_docker_subnets()
    assert (state, found) == ("unavailable", [])
    assert "net2" in reason


def test_no_envoy_service_can_write_the_directory_the_sidecar_trusts() -> None:
    """Every Envoy service mounts config/dynamic read-only (final re-review P2: the single profile did not)."""
    import yaml

    class _Compose(yaml.SafeLoader):
        """Compose files use tags such as !override and !reset; keep the tagged value as it is."""

    def _any_tag(loader, _suffix, node):
        if isinstance(node, yaml.SequenceNode):
            return loader.construct_sequence(node, deep=True)
        if isinstance(node, yaml.MappingNode):
            return loader.construct_mapping(node, deep=True)
        return loader.construct_scalar(node)

    _Compose.add_multi_constructor("!", _any_tag)

    root = Path(__file__).resolve().parents[2]
    for name in ("docker-compose.yml", "compose/layout/standard.yml"):
        path = root / name
        if not path.is_file():
            continue
        services = (yaml.load(path.read_text(encoding="utf-8"), Loader=_Compose) or {}).get("services") or {}  # noqa: S506
        for svc, body in services.items():
            if not str(svc).startswith("envoy"):
                continue
            for vol in (body or {}).get("volumes") or []:
                if isinstance(vol, str) and ":/etc/envoy/dynamic" in vol:
                    assert vol.endswith(":ro"), f"{name}: {svc} mounts {vol!r} writable"
