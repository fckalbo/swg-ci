"""W2-N: intranet allowlist API, overlap refusal, and guard holes in RBAC/nft markers."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import AsyncMock

import pytest

from sidecar.app import proxy_dest_guard as _guard_mod  # noqa: E402
from fastapi.testclient import TestClient

from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.app import proxy_dest_guard as guard_mod
from sidecar.tests.test_admin_routes_coverage import PolicyRedis, _audit_setup
from sidecar.tests.test_logs_api import _mint_bearer, _patch_lifespan_deps


def _write_docker_snapshot(tmp_path: Path, *, discovery_ok: bool = True, stack_epoch: int = 1_700_000_000) -> None:
    dyn = tmp_path / "dynamic"
    dyn.mkdir(parents=True)
    (dyn / "stack-epoch.json").write_text(json.dumps({"epoch": stack_epoch}), encoding="utf-8")
    (dyn / "docker-networks.json").write_text(
        json.dumps(
            {
                "version": 1,
                "discovery_ok": discovery_ok,
                "written_at_unix": stack_epoch + 10,
                "stack_epoch_unix": stack_epoch,
                "subnets": ["172.18.0.0/16"] if discovery_ok else [],
                "gateways": ["172.18.0.1"] if discovery_ok else [],
            }
        ),
        encoding="utf-8",
    )


def test_intranet_overlap_with_docker_refused(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """An allowlisted CIDR that overlaps a Docker subnet is refused."""
    _write_docker_snapshot(tmp_path)
    monkeypatch.setattr(_guard_mod, "dynamic_guard_dir", lambda: tmp_path / "dynamic")
    _patch_lifespan_deps(monkeypatch)
    rds = PolicyRedis()
    monkeypatch.setattr(database_mod, "redis_client", rds)
    _audit_setup(monkeypatch)
    monkeypatch.setattr(config_mod, "ENVOY_ADMIN_URLS", [])
    allow_path = tmp_path / "intranet-allowlist.json"
    monkeypatch.setenv("SWG_INTRANET_ALLOWLIST_FILE", str(allow_path))
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["superadmin"])
    with TestClient(app_main.app) as client:
        r = client.put(
            "/admin/network/intranet-cidrs",
            json={"cidrs": ["172.18.0.0/24"]},
            headers={"Authorization": f"Bearer {tok}"},
        )
    assert r.status_code == 422
    assert "overlap" in r.json()["detail"]


def test_intranet_outside_private_refused(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    _write_docker_snapshot(tmp_path)
    monkeypatch.setattr(_guard_mod, "dynamic_guard_dir", lambda: tmp_path / "dynamic")
    _audit_setup(monkeypatch)
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["superadmin"])
    with TestClient(app_main.app) as client:
        r = client.put(
            "/admin/network/intranet-cidrs",
            json={"cidrs": ["8.8.8.0/24"]},
            headers={"Authorization": f"Bearer {tok}"},
        )
    assert r.status_code == 422


def test_intranet_put_reports_still_denied_appliance_addresses(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    audits: list[dict] = []

    async def _capture(coll, meta, entry):  # type: ignore[no-untyped-def]
        audits.append(entry)

    _write_docker_snapshot(tmp_path)
    monkeypatch.setattr(_guard_mod, "dynamic_guard_dir", lambda: tmp_path / "dynamic")
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    monkeypatch.setattr("sidecar.app.admin_network.write_audit_entry", _capture)
    monkeypatch.setattr(config_mod, "ENVOY_ADMIN_URLS", [])
    monkeypatch.setenv("SWG_MGMT_IP", "172.20.8.10")
    monkeypatch.setenv("SWG_DATA_IP", "172.20.8.11")
    monkeypatch.setenv("SWG_INTRANET_ALLOWLIST_FILE", str(tmp_path / "allow.json"))
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["superadmin"])
    with TestClient(app_main.app) as client:
        r = client.put(
            "/admin/network/intranet-cidrs",
            json={"cidrs": ["172.20.8.0/24"]},
            headers={"Authorization": f"Bearer {tok}"},
        )
    assert r.status_code == 200
    body = r.json()
    assert body["still_denied_in_allowlist"]["172.20.8.0/24"] == ["172.20.8.10", "172.20.8.11"]
    assert "172.20.8.10" in body.get("still_denied_appliance_addresses", [])
    assert audits[-1]["details"]["still_denied_in_allowlist"]["172.20.8.0/24"] == [
        "172.20.8.10",
        "172.20.8.11",
    ]


def test_intranet_put_audited(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    audits: list[dict] = []

    async def _capture(coll, meta, entry):  # type: ignore[no-untyped-def]
        audits.append(entry)

    _write_docker_snapshot(tmp_path)
    monkeypatch.setattr(_guard_mod, "dynamic_guard_dir", lambda: tmp_path / "dynamic")
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    monkeypatch.setattr("sidecar.app.admin_network.write_audit_entry", _capture)
    monkeypatch.setattr(config_mod, "ENVOY_ADMIN_URLS", [])
    monkeypatch.setenv("SWG_INTRANET_ALLOWLIST_FILE", str(tmp_path / "allow.json"))
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["superadmin"])
    with TestClient(app_main.app) as client:
        r = client.put(
            "/admin/network/intranet-cidrs",
            json={"cidrs": ["172.20.8.0/24"]},
            headers={"Authorization": f"Bearer {tok}"},
        )
    assert r.status_code == 200
    assert audits and audits[-1]["action"] == "intranet_allowlist_set"


def test_intranet_put_non_superadmin_forbidden(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    _write_docker_snapshot(tmp_path)
    monkeypatch.setattr(_guard_mod, "dynamic_guard_dir", lambda: tmp_path / "dynamic")
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    _audit_setup(monkeypatch)
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["admin"])
    with TestClient(app_main.app) as client:
        r = client.put(
            "/admin/network/intranet-cidrs",
            json={"cidrs": ["172.20.5.0/24"]},
            headers={"Authorization": f"Bearer {tok}"},
        )
    assert r.status_code == 403


def test_build_guard_includes_discovered_host_addresses(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    dyn = tmp_path / "config" / "dynamic"
    dyn.mkdir(parents=True)
    (dyn / "intranet-allowlist.json").write_text(
        json.dumps({"cidrs": ["172.20.5.0/24"]}), encoding="utf-8"
    )
    (tmp_path / ".env").write_text(
        "SWG_PROXY_DNS_RESOLVERS=10.9.8.7\nSWG_MGMT_IP=172.20.5.10\nSWG_DATA_IP=172.20.5.11\n",
        encoding="utf-8",
    )
    guard = guard_mod.build_guard(
        tmp_path,
        host_addresses=["172.20.5.10", "172.20.5.11", "172.20.5.12"],
        docker_gateway_addresses=[],
        docker_subnets=[],
    )
    assert "172.20.5.12" in guard["appliance_addresses"]
    assert "172.20.5.12/32" in {f"{a}/{p}" for a, p in guard_mod.resolved_deny_prefixes(guard)}


def test_rendered_guard_punches_holes(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """RBAC resolved deny and nft marker lose the allowed 172.20.5.0/24 hole in 172.16/12."""
    dyn = tmp_path / "config" / "dynamic"
    dyn.mkdir(parents=True)
    (dyn / "intranet-allowlist.json").write_text(
        json.dumps({"cidrs": ["172.20.5.0/24"]}), encoding="utf-8"
    )
    (tmp_path / ".env").write_text(
        "SWG_PROXY_DNS_RESOLVERS=10.9.8.7\nSWG_MGMT_IP=10.0.2.15\nSWG_DATA_IP=10.0.3.15\n",
        encoding="utf-8",
    )
    guard = guard_mod.build_guard(tmp_path, host_addresses=[], docker_gateway_addresses=[], docker_subnets=[])
    assert guard["intranet_allowlist"] == ["172.20.5.0/24"]
    resolved = guard_mod.resolved_filter_yaml(guard)
    assert "172.16.0.0/12" not in resolved
    assert "172.20.5.0" in resolved or "172.20.4.0" in resolved
    nft = guard_mod.egress_nft_ipv4_marker(guard)
    assert "172.20.5.0/24" not in nft
    assert "172.16.0.0/12" not in nft or "172.21" in nft