"""Legacy Kasm RBI session id migration."""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from sidecar.app.rbi.migrations import migrate_legacy_rbi_session_ids
from sidecar.tests.fake_rbi_mongo import FakeRbiMongoStore


@pytest.mark.asyncio
async def test_migrate_legacy_rbi_session_ids_idempotent() -> None:
    store = FakeRbiMongoStore()
    store.docs.append(
        {
            "_id": "1",
            "kasm_id": "legacy-kasm-uuid",
            "status": "active",
            "expires_at": datetime.now(timezone.utc),
        }
    )
    n1 = await migrate_legacy_rbi_session_ids(store)
    assert n1 == 1
    assert store.docs[0]["rbi_session_id"] == "legacy-kasm-uuid"
    n2 = await migrate_legacy_rbi_session_ids(store)
    assert n2 == 0