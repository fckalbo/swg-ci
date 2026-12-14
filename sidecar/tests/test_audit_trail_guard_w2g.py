"""Fix round 1: no security effect before the admin trail row exists (state=started)."""

from __future__ import annotations

from unittest.mock import AsyncMock

import pytest
from fastapi import HTTPException

from sidecar.app import admin_audit_chain
from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from fastapi import HTTPException
import pytest
from sidecar.tests.test_audit_chain_verify_w2 import MemColl, MemMeta
from sidecar.tests.test_audit_writes_inventory import CASES, PRINCIPAL, _endpoints, _request


@pytest.fixture
def trail(monkeypatch: pytest.MonkeyPatch) -> MemColl:
    coll, meta = MemColl(), MemMeta()
    monkeypatch.setattr(database_mod, "admin_audit_collection", coll)
    monkeypatch.setattr(database_mod, "admin_audit_meta_collection", meta)
    monkeypatch.setattr(config_mod, "TRUST_PROXY_CLIENT_IP", False)
    return coll


@pytest.mark.asyncio
@pytest.mark.parametrize("case", CASES, ids=[f"{c.method} {c.path}" for c in CASES])
async def test_trail_unavailable_blocks_the_change(case, trail, monkeypatch, tmp_path) -> None:
    """When the first trail write fails, the route must not change anything (stores stay stubbed)."""
    monkeypatch.setattr(
        admin_audit_chain,
        "append_admin_audit_entry",
        AsyncMock(side_effect=RuntimeError("mongo down")),
    )
    endpoint = _endpoints()[(case.method, case.path)]
    case.setup(monkeypatch, tmp_path)
    kwargs = case.kwargs()
    params = endpoint.__code__.co_varnames[: endpoint.__code__.co_argcount]
    if "principal" in params:
        kwargs["principal"] = PRINCIPAL
    kwargs["request"] = _request()
    with pytest.raises(HTTPException) as exc:
        await endpoint(**kwargs)
    assert exc.value.status_code == 503
    assert trail.rows == []