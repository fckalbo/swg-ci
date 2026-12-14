"""W2-J: sync_intranet_not_applied reads docker-networks.json — never calls Docker."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import AsyncMock

import pytest

from sidecar.app import proxy_dest_guard as guard
from sidecar.app.notifications import inbox


def _write_snapshot(
    dyn: Path,
    *,
    subnets: list[str],
    discovery_ok: bool = True,
    epoch: int = 1_700_000_000,
) -> None:
    dyn.mkdir(parents=True, exist_ok=True)
    (dyn / "stack-epoch.json").write_text(json.dumps({"epoch": epoch}), encoding="utf-8")
    (dyn / "docker-networks.json").write_text(
        json.dumps(
            {
                "version": 1,
                "discovery_ok": discovery_ok,
                "written_at_unix": epoch + 10,
                "stack_epoch_unix": epoch,
                "subnets": subnets,
                "gateways": [],
            }
        ),
        encoding="utf-8",
    )


@pytest.mark.asyncio
async def test_intranet_applied_resolves(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    dyn = tmp_path / "dynamic"
    _write_snapshot(dyn, subnets=["172.18.0.0/16"])
    monkeypatch.setattr(guard, "dynamic_guard_dir", lambda: dyn)
    monkeypatch.setattr(guard, "load_intranet_allowlist_file", lambda _repo: ["10.0.0.0/8"])

    fired: list[str] = []
    resolved: list[str] = []

    async def _fire(key, **_k):
        fired.append(key)

    async def _resolve(key):
        resolved.append(key)

    monkeypatch.setattr(inbox, "upsert_firing", _fire)
    monkeypatch.setattr(inbox, "resolve", _resolve)

    def _boom():
        raise AssertionError("query_docker_subnets must not be called from inbox")

    monkeypatch.setattr(guard, "query_docker_subnets", _boom)

    await inbox.sync_intranet_not_applied()
    assert fired == []
    assert "network:intranet_not_applied" in resolved


@pytest.mark.asyncio
async def test_intranet_overlapping_fires(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    dyn = tmp_path / "dynamic"
    _write_snapshot(dyn, subnets=["172.18.0.0/16"])
    monkeypatch.setattr(guard, "dynamic_guard_dir", lambda: dyn)
    monkeypatch.setattr(guard, "load_intranet_allowlist_file", lambda _repo: ["172.18.0.0/24"])

    fired: list[dict] = []

    async def _fire(key, **kwargs):
        fired.append({"key": key, **kwargs})

    monkeypatch.setattr(inbox, "upsert_firing", _fire)
    monkeypatch.setattr(inbox, "resolve", AsyncMock())
    monkeypatch.setattr(
        guard,
        "query_docker_subnets",
        lambda: (_ for _ in ()).throw(AssertionError("no docker")),
    )

    await inbox.sync_intranet_not_applied()
    assert len(fired) == 1
    assert fired[0]["key"] == "network:intranet_not_applied"
    assert fired[0]["name"] == "network.intranet_not_applied"


@pytest.mark.asyncio
async def test_intranet_no_snapshot_is_unknown_not_warning(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Missing / unreadable snapshot → unknown: no warning that a range was not applied."""
    dyn = tmp_path / "dynamic"
    dyn.mkdir(parents=True, exist_ok=True)
    # no docker-networks.json
    monkeypatch.setattr(guard, "dynamic_guard_dir", lambda: dyn)
    monkeypatch.setattr(guard, "load_intranet_allowlist_file", lambda _repo: ["10.0.0.0/8"])

    fired: list[str] = []
    resolved: list[str] = []

    async def _fire(key, **_k):
        fired.append(key)

    async def _resolve(key):
        resolved.append(key)

    monkeypatch.setattr(inbox, "upsert_firing", _fire)
    monkeypatch.setattr(inbox, "resolve", _resolve)
    monkeypatch.setattr(
        guard,
        "query_docker_subnets",
        lambda: (_ for _ in ()).throw(AssertionError("no docker")),
    )

    await inbox.sync_intranet_not_applied()
    assert fired == []
    assert "network:intranet_not_applied" in resolved
