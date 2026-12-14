"""W3-S2 / F-116: the appliance box private key moves from Mongo to a 0600 file.

Public key bytes (fingerprint) stay the same; Mongo no longer holds the private key;
a second start is idempotent.
"""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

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
from sidecar.app.licensing import identity as identity_mod


def _box_key_store():
    from sidecar.app.ai_pack import box_key_store

    return box_key_store


class _MemBoxColl:
    def __init__(self, doc: dict[str, Any] | None = None) -> None:
        self.doc = dict(doc) if doc else None

    async def find_one(self, _q: dict, *_a: Any, **_k: Any) -> dict | None:
        return dict(self.doc) if self.doc else None

    async def insert_one(self, doc: dict, *_a: Any, **_k: Any) -> Any:
        if self.doc is not None:
            raise Exception("DuplicateKeyError")
        self.doc = dict(doc)
        return type("Ins", (), {"inserted_id": doc.get("_id")})()

    async def update_one(self, _filt: dict, upd: dict, *_a: Any, **_k: Any) -> Any:
        assert self.doc is not None
        if "$unset" in upd:
            for k in upd["$unset"]:
                self.doc.pop(k, None)
        if "$set" in upd:
            self.doc.update(upd["$set"])
        return type("R", (), {"modified_count": 1})()


def _fingerprint(public_pem: str) -> str:
    from cryptography.hazmat.primitives.serialization import load_pem_public_key

    der_bytes = load_pem_public_key(public_pem.encode()).public_bytes(
        Encoding.DER, PublicFormat.SubjectPublicKeyInfo
    )
    return hashlib.sha256(der_bytes).hexdigest()


def _mongo_doc() -> dict[str, Any]:
    key = Ed25519PrivateKey.generate()
    return {
        "_id": "singleton",
        "deployment_id": "dep-aabbccddeeff0011",
        "private_pem": key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()).decode(),
        "public_pem": key.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo).decode(),
        "created_at": 1_700_000_000,
    }


@pytest.fixture(autouse=True)
def _clear_identity_cache() -> None:
    identity_mod._cached = None
    yield
    identity_mod._cached = None


@pytest.mark.asyncio
async def test_migrate_writes_file_removes_mongo_private_keeps_fingerprint(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    assert hasattr(config_mod, "BOX_PRIVATE_KEY_PATH"), "BOX_PRIVATE_KEY_PATH setting missing"
    doc = _mongo_doc()
    before = _fingerprint(doc["public_pem"])
    coll = _MemBoxColl(doc)
    key_path = tmp_path / "secrets" / "box-private.pem"
    monkeypatch.setattr(config_mod, "BOX_PRIVATE_KEY_PATH", str(key_path))
    monkeypatch.setattr(identity_mod, "_collection", lambda: coll)

    box = await identity_mod.get_box_identity()

    assert _fingerprint(box.public_pem) == before
    assert key_path.is_file()
    assert (key_path.stat().st_mode & 0o777) == 0o600
    assert "private_pem" not in (coll.doc or {})
    # File holds the same private key.
    file_pem = key_path.read_text()
    assert load_pem_private_key(file_pem.encode(), password=None)
    assert box.private_pem.strip() == file_pem.strip()


@pytest.mark.asyncio
async def test_second_start_is_idempotent(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    assert hasattr(config_mod, "BOX_PRIVATE_KEY_PATH"), "BOX_PRIVATE_KEY_PATH setting missing"
    doc = _mongo_doc()
    before = _fingerprint(doc["public_pem"])
    coll = _MemBoxColl(doc)
    key_path = tmp_path / "secrets" / "box-private.pem"
    monkeypatch.setattr(config_mod, "BOX_PRIVATE_KEY_PATH", str(key_path))
    monkeypatch.setattr(identity_mod, "_collection", lambda: coll)

    first = await identity_mod.get_box_identity()
    mtime1 = key_path.stat().st_mtime_ns
    identity_mod._cached = None
    second = await identity_mod.get_box_identity()
    mtime2 = key_path.stat().st_mtime_ns

    assert _fingerprint(first.public_pem) == before == _fingerprint(second.public_pem)
    assert first.private_pem == second.private_pem
    assert "private_pem" not in (coll.doc or {})
    assert mtime2 == mtime1


@pytest.mark.asyncio
async def test_box_key_store_helpers_round_trip(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    assert hasattr(config_mod, "BOX_PRIVATE_KEY_PATH"), "BOX_PRIVATE_KEY_PATH setting missing"
    key_path = tmp_path / "box-private.pem"
    monkeypatch.setattr(config_mod, "BOX_PRIVATE_KEY_PATH", str(key_path))
    key = Ed25519PrivateKey.generate()
    pem = key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()).decode()
    store = _box_key_store()
    store.write_private_key_file(pem, path=key_path)
    assert (key_path.stat().st_mode & 0o777) == 0o600
    loaded = store.read_private_key_file(path=key_path)
    assert loaded.strip() == pem.strip()
