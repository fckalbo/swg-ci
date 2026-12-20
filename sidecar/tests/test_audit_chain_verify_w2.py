"""W2-G / F-032: the admin trail proves it is complete and unaltered.

A forged signature, a deleted middle row and a truncated head are each detected. An unsigned
legacy prefix (rows written before the signing key existed) is reported once, never as tampering.
Checkpoints seal the head every 1,000 rows or every hour, signed with the appliance box key.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import os
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest
from bson import ObjectId
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from pymongo.errors import DuplicateKeyError

from sidecar.app import admin_audit_chain, audit_chain
from sidecar.app import config as config_mod
from sidecar.app import database as database_mod

KEY = "k" * 44  # same length as the 32 random bytes Setup writes (base64)
T0 = datetime(2026, 11, 30, 8, 0, tzinfo=timezone.utc)


# ---------------------------------------------------------------- in-memory Motor-style fakes


def _matches(doc: dict[str, Any], query: dict[str, Any]) -> bool:
    for key, want in query.items():
        if isinstance(want, dict) and "$exists" in want:
            if (key in doc) != bool(want["$exists"]):
                return False
        elif isinstance(want, dict) and ("$gt" in want or "$lt" in want):
            # Mongo range on seq (audit paging batches; CTO Wave 3 self-audit).
            v = doc.get(key)
            if v is None:
                return False
            if "$gt" in want and not v > want["$gt"]:
                return False
            if "$lt" in want and not v < want["$lt"]:
                return False
        elif doc.get(key) != want:
            return False
    return True


class _Cursor:
    def __init__(self, rows: list[dict[str, Any]]) -> None:
        self._rows = rows
        self._key: str | None = None
        self._dir = 1
        self._lim: int | None = None

    def sort(self, key: str, direction: int) -> "_Cursor":
        self._key, self._dir = key, direction
        return self

    def limit(self, n: int) -> "_Cursor":
        self._lim = n
        return self

    async def to_list(self, length: int | None = None) -> list[dict[str, Any]]:
        out = list(self._rows)
        if self._key:
            out.sort(key=lambda d: d.get(self._key), reverse=self._dir == -1)
        if self._lim:
            out = out[: self._lim]
        return [dict(d) for d in out]

    def __aiter__(self):
        async def _gen():
            for row in await self.to_list():
                yield row

        return _gen()


class MemColl:
    def __init__(self) -> None:
        self.rows: list[dict[str, Any]] = []

    def find(self, query: dict[str, Any] | None = None, *_a: Any, **_k: Any) -> _Cursor:
        return _Cursor([r for r in self.rows if _matches(r, query or {})])

    async def find_one(self, query: dict[str, Any] | None = None, *_a: Any, **_k: Any) -> dict[str, Any] | None:
        for r in self.rows:
            if _matches(r, query or {}):
                return dict(r)
        return None

    async def insert_one(self, doc: dict[str, Any], **_k: Any) -> Any:
        row = dict(doc)
        row.setdefault("_id", ObjectId())
        if any(r["_id"] == row["_id"] for r in self.rows):
            raise DuplicateKeyError("duplicate _id")
        self.rows.append(row)
        return type("Ins", (), {"inserted_id": row["_id"]})()

    def by_seq(self, seq: int) -> dict[str, Any]:
        return next(r for r in self.rows if r.get("seq") == seq)

    def drop_seq(self, seq: int) -> None:
        self.rows = [r for r in self.rows if r.get("seq") != seq]


class MemMeta:
    """The ``admin_audit_meta`` singleton, as Mongo keeps it."""

    def __init__(self) -> None:
        self.doc: dict[str, Any] | None = None

    async def find_one_and_update(self, _filt: dict, upd: dict, upsert: bool = True, **_k: Any) -> dict:
        if self.doc is None:
            self.doc = {"_id": "singleton", "last_seq": 0, "head_hash": None}
        self.doc["last_seq"] += upd["$inc"]["last_seq"]
        return dict(self.doc)

    async def update_one(self, _filt: dict, upd: dict, **_k: Any) -> Any:
        assert self.doc is not None
        self.doc.update(upd.get("$set") or {})
        return type("R", (), {"modified_count": 1})()

    async def find_one(self, _filt: dict, *_a: Any, **_k: Any) -> dict | None:
        return dict(self.doc) if self.doc else None


class BoxKey:
    """Stands in for ``licensing.identity.BoxIdentity`` (sign + public_pem)."""

    def __init__(self) -> None:
        self._key = Ed25519PrivateKey.generate()
        self.public_pem = self._key.public_key().public_bytes(
            Encoding.PEM, PublicFormat.SubjectPublicKeyInfo
        ).decode()

    def sign(self, data: bytes) -> bytes:
        return self._key.sign(data)


@pytest.fixture
def signing_key(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(config_mod, "AUDIT_CHAIN_SIGNING_KEY", KEY)
    return KEY


async def _write(coll: MemColl, meta: MemMeta, n: int, *, start: int = 0) -> None:
    for i in range(start, start + n):
        await audit_chain.write_audit_entry(
            coll, meta, {"user_id": "qaproof", "tenant_id": "global", "action": "blocklist_add",
                         "details": {"domain": f"site-{i}.example"}}
        )


async def _report(coll: MemColl, meta: MemMeta, cps: MemColl | None = None, box: BoxKey | None = None) -> dict:
    return await audit_chain.verify_chain_report(
        coll, meta_coll=meta, checkpoints_coll=cps, public_pem=box.public_pem if box else None
    )


def _reasons(rep: dict) -> set[str]:
    return {i["reason"] for i in rep["issues"]}


# ---------------------------------------------------------------- verify: signatures, links, head


@pytest.mark.asyncio
async def test_signed_chain_with_checkpoint_is_intact(signing_key: str) -> None:
    coll, meta, cps, box = MemColl(), MemMeta(), MemColl(), BoxKey()
    await _write(coll, meta, 5)
    cp = await audit_chain.make_checkpoint(coll, cps, identity=box, now=T0)
    assert cp is not None and cp["checkpoint"]["seq"] == 5
    rep = await _report(coll, meta, cps, box)
    assert rep["ok"] is True, rep["issues"]
    assert rep["status"] == "intact"
    assert rep["entries_checked"] == 5
    assert rep["signatures_checked"] == 5
    assert rep["unsigned_before_seq"] is None
    assert rep["last_checkpoint"]["seq"] == 5
    assert rep["last_checkpoint"]["made_at"].startswith("2026-11-30T08:00:00")
    assert rep["checks"] == {"signatures": True, "head": True, "checkpoints": True}


@pytest.mark.asyncio
async def test_forged_signature_is_detected(signing_key: str) -> None:
    coll, meta = MemColl(), MemMeta()
    await _write(coll, meta, 4)
    row = coll.by_seq(3)
    row["entry_signature"] = hmac.new(b"not-the-key", b"x", hashlib.sha256).hexdigest()
    rep = await _report(coll, meta)
    assert rep["ok"] is False
    assert {"seq": 3, "reason": "signature_mismatch"} in [
        {"seq": i["seq"], "reason": i["reason"]} for i in rep["issues"]
    ]


@pytest.mark.asyncio
async def test_rewritten_row_with_relinked_hashes_is_detected(signing_key: str) -> None:
    """Without the key an attacker can redo every hash link, but not the signatures."""
    coll, meta = MemColl(), MemMeta()
    await _write(coll, meta, 4)
    prev = coll.by_seq(1)["entry_hash"]
    coll.by_seq(2)["details"] = {"domain": "innocent.example"}
    for seq in (2, 3, 4):
        row = coll.by_seq(seq)
        row["prev_hash"] = prev
        row["entry_hash"] = audit_chain.compute_entry_hash(prev, row)
        prev = row["entry_hash"]
    meta.doc["head_hash"] = prev
    rep = await _report(coll, meta)
    assert rep["ok"] is False
    assert [i["seq"] for i in rep["issues"] if i["reason"] == "signature_mismatch"] == [2, 3, 4]


@pytest.mark.asyncio
async def test_deleted_middle_row_is_detected(signing_key: str) -> None:
    coll, meta = MemColl(), MemMeta()
    await _write(coll, meta, 5)
    coll.drop_seq(3)
    rep = await _report(coll, meta)
    assert rep["ok"] is False
    assert any(i["reason"] == "prev_hash_mismatch" and i["seq"] == 4 for i in rep["issues"])


@pytest.mark.asyncio
async def test_truncated_head_is_detected_by_the_chain_meta(signing_key: str) -> None:
    coll, meta = MemColl(), MemMeta()
    await _write(coll, meta, 4)
    coll.drop_seq(4)
    rep = await _report(coll, meta)
    assert rep["ok"] is False
    assert "head_missing" in _reasons(rep)


@pytest.mark.asyncio
async def test_truncated_head_is_detected_by_the_checkpoint(signing_key: str) -> None:
    """The meta is moved back too: only the signed checkpoint still knows the head was at 6."""
    coll, meta, cps, box = MemColl(), MemMeta(), MemColl(), BoxKey()
    await _write(coll, meta, 6)
    assert await audit_chain.make_checkpoint(coll, cps, identity=box, now=T0)
    coll.drop_seq(6)
    coll.drop_seq(5)
    meta.doc.update({"last_seq": 4, "head_hash": coll.by_seq(4)["entry_hash"]})
    rep = await _report(coll, meta, cps, box)
    assert rep["ok"] is False
    assert {"seq": 6, "reason": "truncated"} in [{"seq": i["seq"], "reason": i["reason"]} for i in rep["issues"]]


@pytest.mark.asyncio
async def test_checkpoint_with_forged_signature_is_detected(signing_key: str) -> None:
    coll, meta, cps, box = MemColl(), MemMeta(), MemColl(), BoxKey()
    await _write(coll, meta, 3)
    await audit_chain.make_checkpoint(coll, cps, identity=box, now=T0)
    cps.rows[0]["signature_b64"] = base64.b64encode(BoxKey().sign(b"other")).decode()
    rep = await _report(coll, meta, cps, box)
    assert rep["ok"] is False
    assert "checkpoint_bad_signature" in _reasons(rep)


@pytest.mark.asyncio
async def test_rewritten_row_under_a_checkpoint_is_detected(signing_key: str) -> None:
    coll, meta, cps, box = MemColl(), MemMeta(), MemColl(), BoxKey()
    await _write(coll, meta, 3)
    await audit_chain.make_checkpoint(coll, cps, identity=box, now=T0)
    coll.by_seq(3)["entry_hash"] = "0" * 64
    meta.doc["head_hash"] = "0" * 64
    rep = await _report(coll, meta, cps, box)
    assert "checkpoint_hash_mismatch" in _reasons(rep)


# ---------------------------------------------------------------- unsigned legacy prefix (upgrade)


@pytest.mark.asyncio
async def test_unsigned_legacy_prefix_is_reported_not_failed(monkeypatch: pytest.MonkeyPatch) -> None:
    coll, meta = MemColl(), MemMeta()
    monkeypatch.setattr(config_mod, "AUDIT_CHAIN_SIGNING_KEY", "")
    await _write(coll, meta, 3)  # r1.0.x rows: no signature
    monkeypatch.setattr(config_mod, "AUDIT_CHAIN_SIGNING_KEY", KEY)
    await _write(coll, meta, 2, start=3)
    rep = await _report(coll, meta)
    assert rep["ok"] is True, rep["issues"]
    assert rep["issues"] == []
    assert rep["status"] == "intact"
    assert rep["unsigned_before_seq"] == 4
    assert rep["signatures_checked"] == 2
    ok, issues = await audit_chain.verify_chain(coll, meta_coll=meta)
    assert (ok, issues) == (True, [])


@pytest.mark.asyncio
async def test_signature_stripped_after_the_prefix_is_detected(monkeypatch: pytest.MonkeyPatch) -> None:
    coll, meta = MemColl(), MemMeta()
    monkeypatch.setattr(config_mod, "AUDIT_CHAIN_SIGNING_KEY", "")
    await _write(coll, meta, 2)
    monkeypatch.setattr(config_mod, "AUDIT_CHAIN_SIGNING_KEY", KEY)
    await _write(coll, meta, 3, start=2)
    coll.by_seq(5).pop("entry_signature")
    rep = await _report(coll, meta)
    assert rep["ok"] is False
    assert any(i["reason"] == "signature_missing" and i["seq"] == 5 for i in rep["issues"])


@pytest.mark.asyncio
async def test_moving_the_unsigned_boundary_is_detected_by_the_checkpoint(monkeypatch: pytest.MonkeyPatch) -> None:
    """Stripping the first signatures would make them look like legacy rows; the checkpoint recorded the boundary."""
    coll, meta, cps, box = MemColl(), MemMeta(), MemColl(), BoxKey()
    monkeypatch.setattr(config_mod, "AUDIT_CHAIN_SIGNING_KEY", "")
    await _write(coll, meta, 2)
    monkeypatch.setattr(config_mod, "AUDIT_CHAIN_SIGNING_KEY", KEY)
    await _write(coll, meta, 3, start=2)
    await audit_chain.make_checkpoint(coll, cps, identity=box, now=T0)
    assert cps.rows[0]["checkpoint"]["first_signed_seq"] == 3
    coll.by_seq(3).pop("entry_signature")
    rep = await _report(coll, meta, cps, box)
    assert rep["ok"] is False
    # A bare strip leaves the hashed signing_state="signed": a missing signature at row 3.
    assert {"seq": 3, "reason": "signature_missing"} in rep["issues"], rep["issues"]

    # Make row 3 look like a legacy row (unsigned state, no key id): the boundary sealed in the
    # checkpoint (first_signed_seq=3) must catch the move.
    row3 = coll.by_seq(3)
    row3["signing_state"] = "unsigned"
    row3.pop("signing_key_id")
    rep = await _report(coll, meta, cps, box)
    assert rep["ok"] is False
    assert {"seq": 3, "reason": "signature_boundary_moved"} in rep["issues"], rep["issues"]


@pytest.mark.asyncio
async def test_signed_rows_without_the_key_cannot_be_called_intact(signing_key: str, monkeypatch) -> None:
    coll, meta = MemColl(), MemMeta()
    await _write(coll, meta, 2)
    monkeypatch.setattr(config_mod, "AUDIT_CHAIN_SIGNING_KEY", "")
    rep = await _report(coll, meta)
    assert rep["ok"] is False
    assert rep["status"] == "key_missing"


@pytest.mark.asyncio
async def test_a_chain_nobody_signed_is_reported_as_unsigned(monkeypatch: pytest.MonkeyPatch) -> None:
    coll, meta = MemColl(), MemMeta()
    monkeypatch.setattr(config_mod, "AUDIT_CHAIN_SIGNING_KEY", "")
    await _write(coll, meta, 3)
    rep = await _report(coll, meta)
    # W6-R (ruling L3141): rows nobody signed cannot be verified, so the trail is not ok.
    assert rep["ok"] is False
    assert rep["status"] == "unsigned"
    assert rep["unsigned_before_seq"] == 4


# ---------------------------------------------------------------- checkpoints: cadence, leader, export


@pytest.mark.asyncio
async def test_checkpoint_every_1000_rows_or_every_hour(signing_key: str) -> None:
    coll, meta, cps, box = MemColl(), MemMeta(), MemColl(), BoxKey()
    await _write(coll, meta, 1)
    assert (await audit_chain.make_checkpoint(coll, cps, identity=box, now=T0))["checkpoint"]["seq"] == 1
    assert await audit_chain.make_checkpoint(coll, cps, identity=box, now=T0 + timedelta(hours=2)) is None  # nothing new
    await _write(coll, meta, 1, start=1)
    assert await audit_chain.make_checkpoint(coll, cps, identity=box, now=T0 + timedelta(minutes=10)) is None
    hourly = await audit_chain.make_checkpoint(coll, cps, identity=box, now=T0 + timedelta(minutes=61))
    assert hourly["checkpoint"]["seq"] == 2
    await _write(coll, meta, 999, start=2)
    assert await audit_chain.make_checkpoint(coll, cps, identity=box, now=T0 + timedelta(minutes=62)) is None
    await _write(coll, meta, 1, start=1001)
    by_count = await audit_chain.make_checkpoint(coll, cps, identity=box, now=T0 + timedelta(minutes=63))
    assert by_count["checkpoint"]["seq"] == 1002
    assert [d["_id"] for d in cps.rows] == [1, 2, 1002]


@pytest.mark.asyncio
async def test_checkpoint_task_runs_on_the_leader_only(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[int] = []

    async def fake_make(**_k: Any) -> None:
        calls.append(1)
        database_mod.background_leader = False  # demoted after one tick: the loop must end

    async def no_sleep(_s: float) -> None:
        return None

    monkeypatch.setattr(admin_audit_chain, "make_admin_audit_checkpoint", fake_make)
    monkeypatch.setattr(admin_audit_chain.asyncio, "sleep", no_sleep)
    monkeypatch.setattr(database_mod, "background_leader", False)
    await asyncio.wait_for(admin_audit_chain.admin_audit_checkpoint_task(), timeout=2)
    assert calls == []
    monkeypatch.setattr(database_mod, "background_leader", True)
    await asyncio.wait_for(admin_audit_chain.admin_audit_checkpoint_task(), timeout=2)
    assert calls == [1]


@pytest.mark.asyncio
async def test_export_hook_receives_each_new_checkpoint(signing_key: str, monkeypatch: pytest.MonkeyPatch) -> None:
    coll, meta, cps, box = MemColl(), MemMeta(), MemColl(), BoxKey()
    await _write(coll, meta, 2)
    monkeypatch.setattr(database_mod, "admin_audit_collection", coll)
    monkeypatch.setattr(database_mod, "admin_audit_meta_collection", meta)
    monkeypatch.setattr(admin_audit_chain, "_checkpoints_coll", lambda: cps)

    async def fake_identity() -> BoxKey:
        return box

    monkeypatch.setattr(admin_audit_chain, "get_box_identity", fake_identity)
    seen: list[dict] = []

    async def hook(doc: dict, public_pem: str) -> None:
        seen.append({"doc": doc, "pem": public_pem})

    monkeypatch.setattr(admin_audit_chain, "_export_hooks", [])
    admin_audit_chain.register_checkpoint_export_hook(hook)
    doc = await admin_audit_chain.make_admin_audit_checkpoint(now=T0)
    assert doc is not None and len(seen) == 1
    assert seen[0]["doc"]["checkpoint"]["seq"] == 2 and seen[0]["pem"] == box.public_pem
    assert await admin_audit_chain.make_admin_audit_checkpoint(now=T0 + timedelta(minutes=5)) is None
    assert len(seen) == 1


# ---------------------------------------------------------------- the route's verify (admin.py) and the report


@pytest.mark.asyncio
async def test_route_verify_sees_truncation_and_report_has_checkpoint_time(signing_key: str, monkeypatch) -> None:
    """``GET /admin/audit/verify`` calls ``verify_audit_chain(coll)``: it now checks head and checkpoints."""
    coll, meta, cps, box = MemColl(), MemMeta(), MemColl(), BoxKey()
    await _write(coll, meta, 4)
    monkeypatch.setattr(database_mod, "admin_audit_collection", coll)
    monkeypatch.setattr(database_mod, "admin_audit_meta_collection", meta)
    monkeypatch.setattr(admin_audit_chain, "_checkpoints_coll", lambda: cps)

    async def fake_identity() -> BoxKey:
        return box

    monkeypatch.setattr(admin_audit_chain, "get_box_identity", fake_identity)
    await admin_audit_chain.make_admin_audit_checkpoint(now=T0)
    rep = await admin_audit_chain.verify_audit_chain_report()
    assert (rep["ok"], rep["status"], rep["last_checkpoint"]["seq"]) == (True, "intact", 4)
    assert rep["checked_at"]
    coll.drop_seq(4)
    meta.doc["head_hash"] = coll.by_seq(3)["entry_hash"]
    ok, issues = await admin_audit_chain.verify_audit_chain(coll)
    assert ok is False
    assert "truncated" in {i["reason"] for i in issues}


# ---------------------------------------------------------------- production refuses to start without the key


def _import_chain(env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    root = Path(__file__).resolve().parents[2]
    child = os.environ.copy()
    for key in ("PYTHONPATH", "AUDIT_CHAIN_SIGNING_KEY"):
        child.pop(key, None)
    child.update(
        {
            "ENVIRONMENT": "production",
            "DEV_MODE": "false",
            "METRICS_REQUIRE_AUTH": "true",
            "ADMIN_PASSWORD_HASH": "$2b$12$testhashforproductionguardchecks",
            "CLASSIFY_RATE_LIMIT_RPS": "100",
            "ADMIN_ALLOW_BASIC_AUTH": "false",
            "SWG_LICENSE_AUTO_ACTIVATE": "false",
            **env,
        }
    )
    return subprocess.run(
        [sys.executable, "-c", "from sidecar.app import audit_chain"],
        cwd=str(root), env=child, capture_output=True, text=True, timeout=120,
    )


def test_production_starts_without_the_signing_key() -> None:
    """Upgrades must not brick the sidecar when the key is not in .env yet (fix round 1)."""
    res = _import_chain({})
    assert res.returncode == 0, (res.stderr + res.stdout)[-2000:]


def test_production_starts_with_the_signing_key() -> None:
    res = _import_chain({"AUDIT_CHAIN_SIGNING_KEY": KEY})
    assert res.returncode == 0, res.stderr[-2000:]
