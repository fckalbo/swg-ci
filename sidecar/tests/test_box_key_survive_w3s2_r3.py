"""W3-S2-r3: never delete the only matching box private key copy.

P1 — insert_one applied on the server then the client raises: re-read Mongo; if
``public_pem`` matches this attempt, promote the staged file (do not discard).

P2 — migrate must not ``$unset`` Mongo ``private_pem`` when an existing file's
derived public disagrees with Mongo ``public_pem``; keep Mongo for recovery.

General — every create/migrate/load failure path leaves at least one private copy
that matches ``public_pem``.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
    load_pem_private_key,
)

from sidecar.app import config as config_mod
from sidecar.app.ai_pack import box_key_store
from sidecar.app.licensing import identity as identity_mod
from sidecar.app.notifications import inbox as inbox_mod


class _MemBoxColl:
    def __init__(self, doc: dict[str, Any] | None = None) -> None:
        self.doc = dict(doc) if doc else None
        self.insert_calls = 0
        self.update_calls: list[dict] = []

    async def find_one(self, _q: dict, *_a: Any, **_k: Any) -> dict | None:
        return dict(self.doc) if self.doc else None

    async def insert_one(self, doc: dict, *_a: Any, **_k: Any) -> Any:
        self.insert_calls += 1
        if self.doc is not None:
            raise Exception("DuplicateKeyError")
        self.doc = dict(doc)
        return type("Ins", (), {"inserted_id": doc.get("_id")})()

    async def update_one(self, _filt: dict, upd: dict, *_a: Any, **_k: Any) -> Any:
        self.update_calls.append(dict(upd))
        assert self.doc is not None
        if "$unset" in upd:
            for k in upd["$unset"]:
                self.doc.pop(k, None)
        if "$set" in upd:
            self.doc.update(upd["$set"])
        return type("R", (), {"modified_count": 1})()


def _public_pem_from_private(private_pem: str) -> str:
    key = load_pem_private_key(private_pem.encode(), password=None)
    return key.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo).decode()


def _gen_pair() -> tuple[str, str]:
    key = Ed25519PrivateKey.generate()
    private_pem = key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()).decode()
    public_pem = key.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo).decode()
    return private_pem, public_pem


@pytest.fixture(autouse=True)
def _clear_identity_cache() -> None:
    identity_mod._cached = None
    yield
    identity_mod._cached = None


@pytest.mark.asyncio
async def test_p1_insert_applied_then_client_raises_promotes_matching_file(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """P1: server applied insert_one, client then raises → staged matching key is promoted."""
    key_path = tmp_path / "secrets" / "box-private.pem"
    monkeypatch.setattr(config_mod, "BOX_PRIVATE_KEY_PATH", str(key_path))
    coll = _MemBoxColl()
    monkeypatch.setattr(identity_mod, "_collection", lambda: coll)
    monkeypatch.setattr(inbox_mod, "upsert_firing", AsyncMock())

    async def _apply_then_raise(doc: dict, *_a: Any, **_k: Any) -> Any:
        coll.insert_calls += 1
        coll.doc = dict(doc)  # applied on the server
        raise ConnectionError("timed out after write")

    monkeypatch.setattr(coll, "insert_one", _apply_then_raise)

    box = await identity_mod.get_box_identity()

    assert key_path.is_file(), "matching private key file must survive apply-then-raise"
    file_pem = key_path.read_text(encoding="utf-8")
    assert _public_pem_from_private(file_pem).strip() == box.public_pem.strip()
    assert _public_pem_from_private(file_pem).strip() == str(coll.doc["public_pem"]).strip()
    assert box.private_pem.strip() == file_pem.strip()
    leftovers = list((tmp_path / "secrets").glob("box-private.pem.creating.*"))
    assert leftovers == [], "staging must be promoted, not left or discarded"


@pytest.mark.asyncio
async def test_p1_insert_exception_other_public_discards_staging(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """P1: another public won the insert → discard this attempt's staging file."""
    key_path = tmp_path / "secrets" / "box-private.pem"
    monkeypatch.setattr(config_mod, "BOX_PRIVATE_KEY_PATH", str(key_path))
    winner_priv, winner_pub = _gen_pair()
    # Winner already landed (public only); loser insert will fail.
    coll = _MemBoxColl(
        {
            "_id": "singleton",
            "deployment_id": "dep-aabbccddeeff0011",
            "public_pem": winner_pub,
            "created_at": 1_700_000_000,
        }
    )
    # Force the create path: start with empty, then race-lose after staging.
    coll.doc = None
    monkeypatch.setattr(identity_mod, "_collection", lambda: coll)
    fire = AsyncMock()
    monkeypatch.setattr(inbox_mod, "upsert_firing", fire)

    staged_pems: list[str] = []
    real_stage = box_key_store.stage_private_key_file

    def _capture_stage(pem: str, *, path=None):
        staged_pems.append(pem)
        return real_stage(pem, path=path)

    monkeypatch.setattr(box_key_store, "stage_private_key_file", _capture_stage)

    async def _lose_after_other_wins(doc: dict, *_a: Any, **_k: Any) -> Any:
        coll.insert_calls += 1
        # Another sidecar's public already won (different from this attempt).
        coll.doc = {
            "_id": "singleton",
            "deployment_id": "dep-aabbccddeeff0011",
            "public_pem": winner_pub,
            "created_at": 1_700_000_000,
        }
        # Canonical file already holds the winner's private (shared volume).
        box_key_store.write_private_key_file(winner_priv, path=key_path)
        raise ConnectionError("network blip after peer insert")

    monkeypatch.setattr(coll, "insert_one", _lose_after_other_wins)

    box = await identity_mod.get_box_identity()
    assert box.public_pem.strip() == winner_pub.strip()
    assert _public_pem_from_private(key_path.read_text()).strip() == winner_pub.strip()
    leftovers = list((tmp_path / "secrets").glob("box-private.pem.creating.*"))
    assert leftovers == []
    assert staged_pems, "loser must have staged a key"
    assert _public_pem_from_private(staged_pems[0]).strip() != winner_pub.strip()


@pytest.mark.asyncio
async def test_p1_insert_exception_no_doc_keeps_staging_and_retries(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """P1: insert raises with no Mongo doc → keep staging and retry until insert lands."""
    key_path = tmp_path / "secrets" / "box-private.pem"
    monkeypatch.setattr(config_mod, "BOX_PRIVATE_KEY_PATH", str(key_path))
    coll = _MemBoxColl()
    monkeypatch.setattr(identity_mod, "_collection", lambda: coll)
    monkeypatch.setattr(inbox_mod, "upsert_firing", AsyncMock())

    attempts = {"n": 0}
    staged_paths: list[Path] = []
    real_stage = box_key_store.stage_private_key_file

    def _capture_stage(pem: str, *, path=None):
        p = real_stage(pem, path=path)
        staged_paths.append(p)
        return p

    monkeypatch.setattr(box_key_store, "stage_private_key_file", _capture_stage)

    async def _fail_once_then_ok(doc: dict, *_a: Any, **_k: Any) -> Any:
        attempts["n"] += 1
        if attempts["n"] == 1:
            # Client error; nothing applied on the server.
            raise ConnectionError("connection reset before write")
        coll.doc = dict(doc)
        return type("Ins", (), {"inserted_id": doc.get("_id")})()

    monkeypatch.setattr(coll, "insert_one", _fail_once_then_ok)

    box = await identity_mod.get_box_identity()
    assert attempts["n"] >= 2, "must retry insert when no document exists"
    assert len(staged_paths) == 1, "must keep the same staged file across retry"
    assert key_path.is_file()
    assert _public_pem_from_private(key_path.read_text()).strip() == box.public_pem.strip()
    assert not staged_paths[0].exists(), "staging promoted after successful retry"


@pytest.mark.asyncio
async def test_p2_stale_file_keeps_mongo_private_refuses_unset(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """P2: stale/wrong file + correct Mongo private → do not $unset; Mongo kept; refuse sign."""
    correct_priv, correct_pub = _gen_pair()
    stale_priv, _stale_pub = _gen_pair()
    key_path = tmp_path / "secrets" / "box-private.pem"
    key_path.parent.mkdir(parents=True)
    key_path.write_text(stale_priv)
    key_path.chmod(0o600)

    coll = _MemBoxColl(
        {
            "_id": "singleton",
            "deployment_id": "dep-aabbccddeeff0011",
            "private_pem": correct_priv,
            "public_pem": correct_pub,
            "created_at": 1_700_000_000,
        }
    )
    monkeypatch.setattr(config_mod, "BOX_PRIVATE_KEY_PATH", str(key_path))
    monkeypatch.setattr(identity_mod, "_collection", lambda: coll)
    fire = AsyncMock()
    monkeypatch.setattr(inbox_mod, "upsert_firing", fire)

    with pytest.raises(RuntimeError, match="(?i)(mismatch|refusing|disagree|stale|recovery)"):
        await identity_mod.get_box_identity()

    assert "private_pem" in (coll.doc or {}), "Mongo private must be kept for recovery"
    assert coll.doc["private_pem"].strip() == correct_priv.strip()
    assert not any("$unset" in u and "private_pem" in u.get("$unset", {}) for u in coll.update_calls)
    assert identity_mod._cached is None
    assert fire.await_count >= 1
    kwargs = fire.await_args.kwargs
    assert kwargs.get("severity") == "critical"
    blob = str(fire.await_args) + str(kwargs)
    assert "PRIVATE KEY" not in blob
    assert correct_priv.strip() not in blob
    assert stale_priv.strip() not in blob
    # Stale file still on disk (not overwritten); recovery copy is Mongo.
    assert key_path.read_text().strip() == stale_priv.strip()


@pytest.mark.asyncio
async def test_p2_matching_existing_file_unsets_mongo_private(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Matching file already present: migrate may $unset Mongo private (partial prior run)."""
    private_pem, public_pem = _gen_pair()
    key_path = tmp_path / "secrets" / "box-private.pem"
    key_path.parent.mkdir(parents=True)
    key_path.write_text(private_pem)
    key_path.chmod(0o600)

    coll = _MemBoxColl(
        {
            "_id": "singleton",
            "deployment_id": "dep-aabbccddeeff0011",
            "private_pem": private_pem,
            "public_pem": public_pem,
            "created_at": 1_700_000_000,
        }
    )
    monkeypatch.setattr(config_mod, "BOX_PRIVATE_KEY_PATH", str(key_path))
    monkeypatch.setattr(identity_mod, "_collection", lambda: coll)
    monkeypatch.setattr(inbox_mod, "upsert_firing", AsyncMock())

    box = await identity_mod.get_box_identity()
    assert "private_pem" not in (coll.doc or {})
    assert any("$unset" in u and "private_pem" in u.get("$unset", {}) for u in coll.update_calls)
    assert box.private_pem.strip() == private_pem.strip()
    assert _public_pem_from_private(key_path.read_text()).strip() == public_pem.strip()


@pytest.mark.asyncio
async def test_general_create_failure_paths_keep_matching_private_copy(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """General: after apply-then-raise create failure, a matching private copy still exists."""
    key_path = tmp_path / "secrets" / "box-private.pem"
    monkeypatch.setattr(config_mod, "BOX_PRIVATE_KEY_PATH", str(key_path))
    coll = _MemBoxColl()
    monkeypatch.setattr(identity_mod, "_collection", lambda: coll)
    monkeypatch.setattr(inbox_mod, "upsert_firing", AsyncMock())

    captured: dict[str, str] = {}
    real_stage = box_key_store.stage_private_key_file

    def _stage(pem: str, *, path=None):
        captured["pem"] = pem
        return real_stage(pem, path=path)

    monkeypatch.setattr(box_key_store, "stage_private_key_file", _stage)

    async def _apply_then_raise(doc: dict, *_a: Any, **_k: Any) -> Any:
        coll.doc = dict(doc)
        raise ConnectionError("socket closed")

    monkeypatch.setattr(coll, "insert_one", _apply_then_raise)

    await identity_mod.get_box_identity()
    assert "pem" in captured
    mongo_pub = str(coll.doc["public_pem"])
    # Surviving copy: canonical file after promote (or staging if promote deferred).
    survivors: list[str] = []
    if key_path.is_file():
        survivors.append(key_path.read_text(encoding="utf-8"))
    for leftover in (tmp_path / "secrets").glob("box-private.pem.creating.*"):
        survivors.append(leftover.read_text(encoding="utf-8"))
    assert survivors, "at least one private key copy must survive"
    assert any(_public_pem_from_private(s).strip() == mongo_pub.strip() for s in survivors)
