"""W3-C1 P4: cancelling an already-cancelled enrolment code answers success, not 404."""

from __future__ import annotations

from dataclasses import dataclass

import pytest

from sidecar.app.pilot import store as store_mod


@dataclass
class _UpdateResult:
    matched_count: int
    modified_count: int


class _CodesColl:
    def __init__(self) -> None:
        self.docs: dict[str, dict] = {
            "c-already": {"code_id": "c-already", "revoked": True, "revoked_at": "earlier"},
            "c-live": {"code_id": "c-live", "revoked": False},
        }

    async def update_one(self, query, update, upsert=False):
        _ = upsert
        code_id = query.get("code_id")
        doc = self.docs.get(code_id)
        if doc is None:
            return _UpdateResult(0, 0)
        # Honour a revoked filter when present (pre-fix behaviour used modified_count).
        if "revoked" in query and doc.get("revoked") != query.get("revoked"):
            return _UpdateResult(1 if doc else 0, 0)
        already = bool(doc.get("revoked"))
        doc.update(update.get("$set") or {})
        return _UpdateResult(matched_count=1, modified_count=0 if already else 1)

    async def find_one(self, query):
        return self.docs.get(query.get("code_id"))


@pytest.mark.asyncio
async def test_revoke_already_revoked_enrollment_code_is_success(monkeypatch: pytest.MonkeyPatch) -> None:
    coll = _CodesColl()
    monkeypatch.setattr(store_mod, "_codes_coll", lambda: coll)
    ok = await store_mod.revoke_enrollment_code("c-already")
    assert ok is True


@pytest.mark.asyncio
async def test_revoke_missing_enrollment_code_still_false(monkeypatch: pytest.MonkeyPatch) -> None:
    coll = _CodesColl()
    monkeypatch.setattr(store_mod, "_codes_coll", lambda: coll)
    ok = await store_mod.revoke_enrollment_code("c-missing")
    assert ok is False


@pytest.mark.asyncio
async def test_revoke_live_enrollment_code_still_works(monkeypatch: pytest.MonkeyPatch) -> None:
    coll = _CodesColl()
    monkeypatch.setattr(store_mod, "_codes_coll", lambda: coll)
    ok = await store_mod.revoke_enrollment_code("c-live")
    assert ok is True
    assert coll.docs["c-live"]["revoked"] is True
