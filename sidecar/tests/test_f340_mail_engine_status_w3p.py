"""F-340: mail-engine status uses a dedicated collection, not notifications_inbox."""

from __future__ import annotations

import asyncio
from typing import Any

from sidecar.app.mail_engine import sync_graph


class _FakeColl:
    def __init__(self) -> None:
        self.docs: dict[str, dict[str, Any]] = {}

    async def update_one(self, filt, update, upsert=False):  # noqa: ANN001
        _id = filt.get("_id")
        doc = self.docs.get(_id, {"_id": _id})
        if "$set" in update:
            doc.update(update["$set"])
        if "$unset" in update:
            for k in update["$unset"]:
                doc.pop(k, None)
        self.docs[_id] = doc
        return None

    async def find_one(self, filt):  # noqa: ANN001
        return self.docs.get(filt.get("_id"))


def test_raise_or_clear_writes_mail_engine_status_not_inbox(monkeypatch) -> None:
    coll = _FakeColl()

    class _DB:
        def __getitem__(self, name: str):
            assert name == "mail_engine_status"
            return coll

    class _MC:
        database = _DB()

    import sidecar.app.database as database

    monkeypatch.setattr(database, "mongo_collection", _MC())

    import sidecar.app.notifications as notifications

    def _boom(*_a, **_k):
        raise AssertionError("mail-engine must not touch notifications.inbox")

    monkeypatch.setattr(
        notifications, "inbox", type("I", (), {"upsert_firing": _boom, "resolve": _boom})
    )

    asyncio.run(sync_graph._raise_or_clear({"box@example.com": "boom"}))
    assert coll.docs, "firing status must land in mail_engine_status"

    asyncio.run(sync_graph._raise_or_clear({}))
    assert coll.docs, "status clear must write the dedicated collection"
