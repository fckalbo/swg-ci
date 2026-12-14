"""W3-S2-r2 / F-116 P0: first-create race must not pair Mongo public with another private.

Winner promotes the private key file only after winning the Mongo insert; loser discards its
staging file. Every load derives the public key from the file private and refuses to sign
when it differs from Mongo ``public_pem`` (fail closed + inbox critical).
"""

from __future__ import annotations

import asyncio
import threading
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
from pymongo.errors import DuplicateKeyError

from sidecar.app import config as config_mod
from sidecar.app.ai_pack import box_key_store
from sidecar.app.licensing import identity as identity_mod
from sidecar.app.notifications import inbox as inbox_mod


class _MemBoxColl:
    """Thread-safe enough for two asyncio loops racing insert_one."""

    def __init__(self, doc: dict[str, Any] | None = None) -> None:
        self.doc = dict(doc) if doc else None
        self._lock = threading.Lock()
        self.insert_calls = 0

    async def find_one(self, _q: dict, *_a: Any, **_k: Any) -> dict | None:
        with self._lock:
            return dict(self.doc) if self.doc else None

    async def insert_one(self, doc: dict, *_a: Any, **_k: Any) -> Any:
        with self._lock:
            self.insert_calls += 1
            if self.doc is not None:
                raise DuplicateKeyError("duplicate _id")
            self.doc = dict(doc)
            return type("Ins", (), {"inserted_id": doc.get("_id")})()

    async def update_one(self, _filt: dict, upd: dict, *_a: Any, **_k: Any) -> Any:
        with self._lock:
            assert self.doc is not None
            if "$unset" in upd:
                for k in upd["$unset"]:
                    self.doc.pop(k, None)
            if "$set" in upd:
                self.doc.update(upd["$set"])
            return type("R", (), {"modified_count": 1})()


def _fingerprint_from_private(private_pem: str) -> str:
    import hashlib

    key = load_pem_private_key(private_pem.encode(), password=None)
    der = key.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    return hashlib.sha256(der).hexdigest()


def _public_pem_from_private(private_pem: str) -> str:
    key = load_pem_private_key(private_pem.encode(), password=None)
    return key.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo).decode()


@pytest.fixture(autouse=True)
def _clear_identity_cache() -> None:
    identity_mod._cached = None
    yield
    identity_mod._cached = None


@pytest.mark.asyncio
async def test_loser_canonical_overwrite_after_winner_refuses_mismatch(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Review P0 scenario without threads: winner lands, loser overwrites canonical file.

    Pre-fix ``_new_identity_doc`` wrote the private key before insert; a losing sidecar
    could overwrite the winner's file then load the winner's ``public_pem``.
    """
    key_path = tmp_path / "secrets" / "box-private.pem"
    monkeypatch.setattr(config_mod, "BOX_PRIVATE_KEY_PATH", str(key_path))
    coll = _MemBoxColl()
    monkeypatch.setattr(identity_mod, "_collection", lambda: coll)
    fire = AsyncMock()
    monkeypatch.setattr(inbox_mod, "upsert_firing", fire)

    winner = await identity_mod.get_box_identity()
    assert key_path.is_file()
    assert _public_pem_from_private(key_path.read_text()).strip() == winner.public_pem.strip()

    # Simulate the losing sidecar's pre-insert write onto the shared path.
    other = Ed25519PrivateKey.generate()
    other_pem = other.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()).decode()
    box_key_store.write_private_key_file(other_pem, path=key_path)
    assert _public_pem_from_private(key_path.read_text()).strip() != winner.public_pem.strip()

    identity_mod._cached = None
    with pytest.raises(RuntimeError, match="(?i)(mismatch|refusing|disagree|unavailable)"):
        await identity_mod.get_box_identity()
    assert identity_mod._cached is None
    assert fire.await_count >= 1
    assert fire.await_args.kwargs.get("severity") == "critical"


@pytest.mark.asyncio
async def test_concurrent_first_creates_file_matches_mongo_public(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Two concurrent first-creates across threads: file private must match Mongo public."""
    key_path = tmp_path / "secrets" / "box-private.pem"
    monkeypatch.setattr(config_mod, "BOX_PRIVATE_KEY_PATH", str(key_path))
    coll = _MemBoxColl()
    monkeypatch.setattr(identity_mod, "_collection", lambda: coll)
    monkeypatch.setattr(inbox_mod, "upsert_firing", AsyncMock())

    # Serialize the generate+write window so the second create's write can land after the
    # first insert when using the pre-fix "write then insert" order; with the fix,
    # staging keeps the loser's bytes off the canonical path.
    create_lock = threading.Lock()
    real_new = identity_mod._new_identity_doc

    def _serialized_new_identity_doc() -> dict:
        with create_lock:
            return real_new()

    # Also cover the post-fix API shape if ``_new_identity_doc`` returns (doc, pem).
    if hasattr(identity_mod, "_new_identity_material"):
        real_material = identity_mod._new_identity_material

        def _serialized_material():
            with create_lock:
                return real_material()

        monkeypatch.setattr(identity_mod, "_new_identity_material", _serialized_material)
    else:
        monkeypatch.setattr(identity_mod, "_new_identity_doc", _serialized_new_identity_doc)

    barrier = threading.Barrier(2)
    outcomes: list[Any] = []

    def _worker() -> None:
        async def _run() -> identity_mod.BoxIdentity:
            barrier.wait(timeout=5.0)
            # Per-task cache clear: each "sidecar" starts cold.
            identity_mod._cached = None
            return await identity_mod.get_box_identity()

        try:
            outcomes.append(asyncio.run(_run()))
        except Exception as exc:  # noqa: BLE001 — capture race outcomes
            outcomes.append(exc)

    threads = [threading.Thread(target=_worker) for _ in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=15.0)
        assert not t.is_alive()

    assert key_path.is_file(), "canonical private key file must exist after a winning create"
    assert coll.doc is not None
    file_pem = key_path.read_text(encoding="utf-8")
    assert _public_pem_from_private(file_pem).strip() == str(coll.doc["public_pem"]).strip(), (
        "P0 race: on-disk private does not match Mongo public_pem"
    )
    matched_ok = 0
    for item in outcomes:
        if isinstance(item, identity_mod.BoxIdentity):
            assert _public_pem_from_private(item.private_pem).strip() == item.public_pem.strip()
            assert item.public_pem.strip() == str(coll.doc["public_pem"]).strip()
            matched_ok += 1
        else:
            assert isinstance(item, RuntimeError), item
    assert matched_ok >= 1
    leftovers = list((tmp_path / "secrets").glob("box-private.pem.creating.*"))
    assert leftovers == []


@pytest.mark.asyncio
async def test_mismatched_file_private_fails_closed_and_inbox_critical(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    key_a = Ed25519PrivateKey.generate()
    key_b = Ed25519PrivateKey.generate()
    public_a = key_a.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo).decode()
    private_b = key_b.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()).decode()
    key_path = tmp_path / "secrets" / "box-private.pem"
    key_path.parent.mkdir(parents=True)
    key_path.write_text(private_b)
    key_path.chmod(0o600)

    coll = _MemBoxColl(
        {
            "_id": "singleton",
            "deployment_id": "dep-aabbccddeeff0011",
            "public_pem": public_a,
            "created_at": 1_700_000_000,
        }
    )
    monkeypatch.setattr(config_mod, "BOX_PRIVATE_KEY_PATH", str(key_path))
    monkeypatch.setattr(identity_mod, "_collection", lambda: coll)
    fire = AsyncMock()
    monkeypatch.setattr(inbox_mod, "upsert_firing", fire)

    with pytest.raises(RuntimeError, match="(?i)(mismatch|refusing|unavailable|disagree)"):
        await identity_mod.get_box_identity()

    assert identity_mod._cached is None
    assert fire.await_count >= 1
    kwargs = fire.await_args.kwargs
    assert kwargs.get("severity") == "critical"
    # Never log or pass key material into the inbox call.
    blob = str(fire.await_args) + str(kwargs)
    assert "PRIVATE KEY" not in blob
    assert private_b.strip() not in blob


@pytest.mark.asyncio
async def test_second_sidecar_loads_same_shared_file_after_migrate(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """P1: after migrate, another process reading the same BOX_PRIVATE_KEY_PATH can sign."""
    key = Ed25519PrivateKey.generate()
    private_pem = key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()).decode()
    public_pem = key.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo).decode()
    key_path = tmp_path / "shared" / "box-private.pem"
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

    first = await identity_mod.get_box_identity()
    assert "private_pem" not in (coll.doc or {})
    assert key_path.is_file()
    identity_mod._cached = None  # second sidecar process
    second = await identity_mod.get_box_identity()
    assert first.private_pem.strip() == second.private_pem.strip() == key_path.read_text().strip()
    assert _fingerprint_from_private(second.private_pem) == _fingerprint_from_private(first.private_pem)


@pytest.mark.asyncio
async def test_sidecar_without_shared_file_fails_closed_after_mongo_cleared(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """P1: a sidecar that lacks the private key file after Mongo unset must not invent a key."""
    key = Ed25519PrivateKey.generate()
    public_pem = key.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo).decode()
    missing = tmp_path / "other-sidecar" / "box-private.pem"
    coll = _MemBoxColl(
        {
            "_id": "singleton",
            "deployment_id": "dep-aabbccddeeff0011",
            "public_pem": public_pem,
            "created_at": 1_700_000_000,
        }
    )
    monkeypatch.setattr(config_mod, "BOX_PRIVATE_KEY_PATH", str(missing))
    monkeypatch.setattr(identity_mod, "_collection", lambda: coll)
    monkeypatch.setattr(inbox_mod, "upsert_firing", AsyncMock())

    with pytest.raises(RuntimeError, match="(?i)(unavailable|missing)"):
        await identity_mod.get_box_identity()
    assert identity_mod._cached is None
    assert not missing.exists()
