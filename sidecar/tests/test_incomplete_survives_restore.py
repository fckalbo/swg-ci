"""W3-S2 / F-150: the sticky incomplete mark is sealed into the signed checkpoint.

A restored database copy without ``meta.incomplete_started`` still verifies as incomplete
when a checkpoint carried the mark.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from sidecar.app import audit_chain
from sidecar.app import config as config_mod
from sidecar.tests.test_audit_chain_verify_w2 import KEY, BoxKey, MemColl, MemMeta, T0, _write


@pytest.fixture
def signing_key(monkeypatch: pytest.MonkeyPatch) -> str:
    monkeypatch.setattr(config_mod, "AUDIT_CHAIN_SIGNING_KEY", KEY)
    return KEY


@pytest.mark.asyncio
async def test_incomplete_in_checkpoint_survives_meta_restore(signing_key: str) -> None:
    coll, meta, cps, box = MemColl(), MemMeta(), MemColl(), BoxKey()
    await _write(coll, meta, 5)
    sticky = [
        {
            "seq": 2,
            "action": "backup_create",
            "at": (datetime.now(timezone.utc) - timedelta(minutes=10)).isoformat(),
        }
    ]
    meta.doc["incomplete_started"] = sticky
    meta.doc["incomplete_count"] = 1

    # Force a checkpoint now (ignore the usual every-N / every-hour gate via enough rows + time).
    cp = await audit_chain.make_checkpoint(
        coll,
        cps,
        identity=box,
        now=T0,
        incomplete_started=sticky,
    )
    assert cp is not None
    sealed = (cp.get("checkpoint") or {}).get("incomplete_started")
    assert sealed == sticky, "checkpoint must carry the incomplete mark in its signed payload"

    # Simulate restore of an older meta without the sticky field.
    meta.doc.pop("incomplete_started", None)
    meta.doc.pop("incomplete_count", None)

    rep = await audit_chain.verify_chain_report(
        coll, meta_coll=meta, checkpoints_coll=cps, public_pem=box.public_pem
    )
    assert rep["ok"] is False
    assert rep["status"] == "incomplete"
    assert int(rep.get("incomplete_count") or 0) >= 1
