"""W4-OBS C18: host-agent link status for management and data role NICs."""

from __future__ import annotations

import json
from pathlib import Path

from swg_host_agent import link_status


def test_read_operstate_from_sysfs(tmp_path: Path, monkeypatch) -> None:
    root = tmp_path / "sys" / "class" / "net"
    (root / "ens3").mkdir(parents=True)
    (root / "ens3" / "operstate").write_text("up\n", encoding="utf-8")
    (root / "ens4").mkdir(parents=True)
    (root / "ens4" / "operstate").write_text("down\n", encoding="utf-8")
    monkeypatch.setattr(link_status, "SYS_CLASS_NET", root)

    assert link_status.read_operstate("ens3") == "up"
    assert link_status.read_operstate("ens4") == "down"
    assert link_status.read_operstate("missing") is None


def test_role_link_status_uses_applied_interfaces(monkeypatch) -> None:
    monkeypatch.setattr(
        link_status,
        "applied_role_interfaces",
        lambda: {"management": "ens3", "data": "ens4"},
    )
    monkeypatch.setattr(
        link_status,
        "read_operstate",
        lambda name, sys_root=None: {"ens3": "up", "ens4": "down"}.get(name),
    )
    out = link_status.collect_role_link_status()
    assert out["management"]["interface"] == "ens3"
    assert out["management"]["operstate"] == "up"
    assert out["management"]["known"] is True
    assert out["data"]["operstate"] == "down"
    assert out["data"]["known"] is True


def test_missing_role_interface_is_not_known(monkeypatch) -> None:
    monkeypatch.setattr(link_status, "applied_role_interfaces", lambda: {"management": None, "data": None})
    out = link_status.collect_role_link_status()
    assert out["management"]["known"] is False
    assert out["management"]["operstate"] is None
    assert out["data"]["known"] is False
