"""W2-N round 7: host-reported Docker networks for intranet allowlist PUT validation."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from sidecar.app import proxy_dest_guard as _guard_mod  # noqa: E402
from fastapi.testclient import TestClient

from sidecar.app import admin_network
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.app import proxy_dest_guard as g
from sidecar.tests.test_admin_routes_coverage import PolicyRedis, _audit_setup
from sidecar.tests.test_logs_api import _mint_bearer, _patch_lifespan_deps


def _snapshot(tmp_path: Path, *, written_at: int, stack_epoch: int, discovery_ok: bool = True) -> None:
    dyn = tmp_path / "dynamic"
    dyn.mkdir(parents=True)
    (dyn / "stack-epoch.json").write_text(json.dumps({"epoch": stack_epoch}), encoding="utf-8")
    (dyn / "docker-networks.json").write_text(
        json.dumps(
            {
                "version": 1,
                "discovery_ok": discovery_ok,
                "written_at_unix": written_at,
                "stack_epoch_unix": stack_epoch,
                "subnets": ["172.20.10.0/24"],
                "gateways": ["172.20.10.1"],
            }
        ),
        encoding="utf-8",
    )


def test_put_refuses_missing_docker_networks_snapshot(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    _audit_setup(monkeypatch)
    monkeypatch.setattr(_guard_mod, "dynamic_guard_dir", lambda: tmp_path / "dynamic")
    monkeypatch.setenv("SWG_INTRANET_ALLOWLIST_FILE", str(tmp_path / "allow.json"))
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["superadmin"])
    with TestClient(app_main.app) as client:
        r = client.put(
            "/admin/network/intranet-cidrs",
            json={"cidrs": ["172.20.5.0/24"]},
            headers={"Authorization": f"Bearer {tok}"},
        )
    assert r.status_code == 422
    assert "has not reported its networks" in r.json()["detail"]


def test_put_refuses_stale_docker_snapshot(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    _snapshot(tmp_path, stack_epoch=100, written_at=50)
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    _audit_setup(monkeypatch)
    monkeypatch.setattr(_guard_mod, "dynamic_guard_dir", lambda: tmp_path / "dynamic")
    monkeypatch.setenv("SWG_INTRANET_ALLOWLIST_FILE", str(tmp_path / "allow.json"))
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["superadmin"])
    with TestClient(app_main.app) as client:
        r = client.put(
            "/admin/network/intranet-cidrs",
            json={"cidrs": ["172.20.5.0/24"]},
            headers={"Authorization": f"Bearer {tok}"},
        )
    assert r.status_code == 422
    assert "after the proxy has started" in r.json()["detail"]


def test_put_accepts_when_snapshot_fresh_and_no_overlap(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    _snapshot(tmp_path, stack_epoch=200, written_at=210)
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    _audit_setup(monkeypatch)
    monkeypatch.setattr(_guard_mod, "dynamic_guard_dir", lambda: tmp_path / "dynamic")
    monkeypatch.setenv("SWG_INTRANET_ALLOWLIST_FILE", str(tmp_path / "allow.json"))
    monkeypatch.setenv("SWG_MGMT_IP", "172.20.5.10")
    monkeypatch.setenv("SWG_DATA_IP", "172.20.5.11")
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["superadmin"])
    with TestClient(app_main.app) as client:
        r = client.put(
            "/admin/network/intranet-cidrs",
            json={"cidrs": ["172.20.5.0/24"]},
            headers={"Authorization": f"Bearer {tok}"},
        )
    assert r.status_code == 200


def test_get_reports_per_cidr_apply_status(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    _snapshot(tmp_path, stack_epoch=300, written_at=310)
    _patch_lifespan_deps(monkeypatch)
    rds = PolicyRedis()
    rds.sync_sadd(g.INTRANET_ALLOWLIST_REDIS_KEY, "172.20.5.0/24", "172.18.0.0/16")
    monkeypatch.setattr(database_mod, "redis_client", rds)
    monkeypatch.setattr(_guard_mod, "dynamic_guard_dir", lambda: tmp_path / "dynamic")
    # 172.18.0.0/16 overlaps a saved hole conceptually; status uses snapshot subnets only
    (tmp_path / "dynamic" / "docker-networks.json").write_text(
        (tmp_path / "dynamic" / "docker-networks.json").read_text().replace(
            "172.20.10.0/24", "172.18.0.0/16"
        ),
        encoding="utf-8",
    )
    # F-161: applied also requires the CIDR in the last proxy start's rendered guard.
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
    assert by_cidr["172.18.0.0/16"]["applied"] is False
    assert "Docker" in by_cidr["172.18.0.0/16"]["reason"]