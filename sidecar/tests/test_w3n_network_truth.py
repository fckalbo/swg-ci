"""W3-N: network truth after Setup (F-077, F-121, F-161, F-190)."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from unittest.mock import AsyncMock

import pytest
from fastapi.testclient import TestClient

from sidecar.app import admin_network as an
from sidecar.app import admin_network_host as anh
from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.app import proxy_dest_guard as g
from sidecar.tests.test_admin_routes_coverage import PolicyRedis, _audit_setup
from sidecar.tests.test_logs_api import _mint_bearer, _patch_lifespan_deps

MGMT = "10.213.5.10"
DATA = "10.213.5.11"


def _snapshot(tmp_path: Path, *, written_at: int, stack_epoch: int) -> None:
    dyn = tmp_path / "dynamic"
    dyn.mkdir(parents=True, exist_ok=True)
    (dyn / "stack-epoch.json").write_text(json.dumps({"epoch": stack_epoch}), encoding="utf-8")
    (dyn / "docker-networks.json").write_text(
        json.dumps(
            {
                "version": 1,
                "discovery_ok": True,
                "written_at_unix": written_at,
                "stack_epoch_unix": stack_epoch,
                "subnets": ["172.20.10.0/24"],
                "gateways": ["172.20.10.1"],
            }
        ),
        encoding="utf-8",
    )


# --- F-190: empty Redis must not answer 127.0.0.1 ---


def test_f190_empty_redis_gateway_host_not_loopback(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(config_mod, "SWG_APPLIANCE_MODE", True)
    monkeypatch.setattr(config_mod, "SWG_DATA_IP", "")
    rds = PolicyRedis()
    monkeypatch.setattr(database_mod, "redis_client", rds)
    _audit_setup(monkeypatch)
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["superadmin"])
    with TestClient(app_main.app) as client:
        r = client.get("/admin/network/client-gateway", headers={"Authorization": f"Bearer {tok}"})
    assert r.status_code == 200
    assert r.json()["gateway_host"] != "127.0.0.1"
    assert r.json()["gateway_host"] == ""


# --- F-121: placeholder materialise is one compare-and-set ---


@pytest.mark.asyncio
async def test_f121_placeholder_cas_is_atomic(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Two concurrent materialisations must not both write (race under two reads)."""
    _patch_lifespan_deps(monkeypatch)
    rds = PolicyRedis()
    # Empty profile (placeholder): stored 127.0.0.1 no longer validates on read (F-190).
    rds.kv[anh.CLIENT_GATEWAY_REDIS_KEY] = json.dumps(
        {"gateway_host": "", "http_port": 80, "https_port": 443, "bypass_list": ["localhost"]}
    )
    monkeypatch.setattr(database_mod, "redis_client", rds)
    _audit_setup(monkeypatch)
    monkeypatch.setattr(config_mod, "SWG_APPLIANCE_MODE", True)
    monkeypatch.setattr(config_mod, "SWG_DATA_IP", DATA)
    writes: list[str] = []
    real_eval = rds.eval
    gate = asyncio.Event()
    started = 0
    lock = asyncio.Lock()

    async def counting_eval(script, numkeys, *args):
        nonlocal started
        async with lock:
            started += 1
            first = started == 1
            result = await real_eval(script, numkeys, *args)
            if int(result or 0) == 1 and numkeys >= 1:
                writes.append(str(args[numkeys]))
            if first:
                gate.set()
            return result

    monkeypatch.setattr(rds, "eval", counting_eval)
    principal = type("P", (), {"user_id": "u1", "tenant_id": "global", "roles": ["superadmin"]})()

    async def one():
        await anh._materialize_client_gateway_placeholder_cas(
            principal, DATA, audit_action="client_gateway_get_sync", system_actor=True
        )

    await asyncio.gather(one(), one())
    hosts = [json.loads(w)["gateway_host"] for w in writes]
    # Exactly one winning write of the data address (compare-and-set), not two blind SETs.
    assert hosts.count(DATA) == 1, f"expected one CAS write, got {hosts!r}"


# --- F-161: applied follows last proxy render, not only the docker snapshot ---


def test_f161_applied_false_until_proxy_render(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    _snapshot(tmp_path, stack_epoch=400, written_at=410)
    _patch_lifespan_deps(monkeypatch)
    rds = PolicyRedis()
    rds.sync_sadd(g.INTRANET_ALLOWLIST_REDIS_KEY, "172.20.5.0/24")
    monkeypatch.setattr(database_mod, "redis_client", rds)
    monkeypatch.setattr(g, "dynamic_guard_dir", lambda: tmp_path / "dynamic")
    # Guard from the *previous* proxy start has no intranet ranges yet.
    (tmp_path / "dynamic" / "proxy-dns.json").write_text(
        json.dumps({"version": 1, "intranet_allowlist": []}),
        encoding="utf-8",
    )
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["superadmin"])
    with TestClient(app_main.app) as client:
        body = client.get(
            "/admin/network/intranet-cidrs",
            headers={"Authorization": f"Bearer {tok}"},
        ).json()
    by_cidr = {e["cidr"]: e for e in body["entries"]}
    assert by_cidr["172.20.5.0/24"]["applied"] is False
    assert by_cidr["172.20.5.0/24"]["reason"]


def test_f161_applied_true_when_in_last_render(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    _snapshot(tmp_path, stack_epoch=500, written_at=510)
    _patch_lifespan_deps(monkeypatch)
    rds = PolicyRedis()
    rds.sync_sadd(g.INTRANET_ALLOWLIST_REDIS_KEY, "172.20.5.0/24")
    monkeypatch.setattr(database_mod, "redis_client", rds)
    monkeypatch.setattr(g, "dynamic_guard_dir", lambda: tmp_path / "dynamic")
    (tmp_path / "dynamic" / "proxy-dns.json").write_text(
        json.dumps({"version": 1, "intranet_allowlist": ["172.20.5.0/24"]}),
        encoding="utf-8",
    )
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["superadmin"])
    with TestClient(app_main.app) as client:
        body = client.get(
            "/admin/network/intranet-cidrs",
            headers={"Authorization": f"Bearer {tok}"},
        ).json()
    by_cidr = {e["cidr"]: e for e in body["entries"]}
    assert by_cidr["172.20.5.0/24"]["applied"] is True


# --- F-077: admins read isolation; applied/env truth when host agent is absent ---


def test_f077_admin_can_read_isolation_from_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(config_mod, "SWG_APPLIANCE_MODE", True)
    monkeypatch.setattr(config_mod, "SWG_MGMT_IP", MGMT)
    monkeypatch.setattr(config_mod, "SWG_DATA_IP", DATA)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    _audit_setup(monkeypatch)
    monkeypatch.setattr(anh, "fetch_network_desired", AsyncMock(return_value=None))
    monkeypatch.setattr(anh, "fetch_network_applied", AsyncMock(return_value=None))
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["admin"])  # not superadmin
    with TestClient(app_main.app) as client:
        r = client.get("/admin/network/isolation", headers={"Authorization": f"Bearer {tok}"})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["mode"] == "isolated"
    assert body["management_address"] == MGMT
    assert body["data_address"] == DATA
