"""W3-S2-r4: recover matching staged box private key on load.

P1 recovery — when the canonical file is missing and Mongo has ``public_pem``
but no ``private_pem``, scan sibling ``box-private.pem.creating.*`` staging
files, promote the first whose derived public matches, then delete only
non-matching stale staging files. If none match: inbox critical (path/type
only), refuse to sign.

P1 create — if promote fails after a successful insert, keep the staging file,
raise the inbox critical, and let the load path recover on the next start.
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
async def test_a_insert_ok_skip_promote_next_load_recovers_and_signs(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """(a) insert lands, promote never runs → next load promotes matching staging and signs."""
    key_path = tmp_path / "secrets" / "box-private.pem"
    monkeypatch.setattr(config_mod, "BOX_PRIVATE_KEY_PATH", str(key_path))
    coll = _MemBoxColl()
    monkeypatch.setattr(identity_mod, "_collection", lambda: coll)
    fire = AsyncMock()
    monkeypatch.setattr(inbox_mod, "upsert_firing", fire)

    real_promote = box_key_store.promote_staged_private_key
    staged: dict[str, Any] = {}
    real_stage = box_key_store.stage_private_key_file

    def _stage(pem: str, *, path=None):
        p = real_stage(pem, path=path)
        staged["path"] = p
        staged["pem"] = pem
        return p

    monkeypatch.setattr(box_key_store, "stage_private_key_file", _stage)

    # Simulate process stop after insert: skip promote entirely (crash before promote).
    def _skip_promote(staging, *, path=None):
        raise SystemExit("simulated crash before promote")

    monkeypatch.setattr(box_key_store, "promote_staged_private_key", _skip_promote)

    with pytest.raises(SystemExit, match="simulated crash before promote"):
        await identity_mod.get_box_identity()

    assert coll.doc is not None
    assert "private_pem" not in coll.doc
    assert "public_pem" in coll.doc
    assert not key_path.is_file(), "canonical must still be missing after skipped promote"
    assert staged["path"].is_file(), "matching staging must remain the only private copy"
    assert _public_pem_from_private(staged["pem"]).strip() == str(coll.doc["public_pem"]).strip()

    # Next load (fresh cache): recover from staging with the real promote.
    monkeypatch.setattr(box_key_store, "promote_staged_private_key", real_promote)
    identity_mod._cached = None

    box = await identity_mod.get_box_identity()
    assert key_path.is_file(), "load must promote matching staging to canonical"
    assert not staged["path"].exists(), "promoted staging file must be gone"
    assert _public_pem_from_private(key_path.read_text()).strip() == box.public_pem.strip()
    sig = box.sign(b"w3-s2-r4-recovery")
    assert isinstance(sig, bytes) and len(sig) == 64
    leftovers = list((tmp_path / "secrets").glob("box-private.pem.creating.*"))
    assert leftovers == []


@pytest.mark.asyncio
async def test_b_promote_oserror_keeps_staging_inbox_later_load_recovers(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """(b) promote raises OSError after insert → staging kept, inbox critical, later load recovers."""
    key_path = tmp_path / "secrets" / "box-private.pem"
    monkeypatch.setattr(config_mod, "BOX_PRIVATE_KEY_PATH", str(key_path))
    coll = _MemBoxColl()
    monkeypatch.setattr(identity_mod, "_collection", lambda: coll)
    fire = AsyncMock()
    monkeypatch.setattr(inbox_mod, "upsert_firing", fire)

    real_promote = box_key_store.promote_staged_private_key
    staged: dict[str, Any] = {}
    real_stage = box_key_store.stage_private_key_file

    def _stage(pem: str, *, path=None):
        p = real_stage(pem, path=path)
        staged["path"] = p
        staged["pem"] = pem
        return p

    monkeypatch.setattr(box_key_store, "stage_private_key_file", _stage)

    def _promote_fail(staging, *, path=None):
        raise OSError("Read-only file system")

    monkeypatch.setattr(box_key_store, "promote_staged_private_key", _promote_fail)

    with pytest.raises(RuntimeError, match="(?i)(promot|staging|unavailable|refusing|box private)"):
        await identity_mod.get_box_identity()

    assert coll.doc is not None and "public_pem" in coll.doc
    assert not key_path.is_file()
    assert staged["path"].is_file(), "staging must be kept when promote fails"
    assert fire.await_count >= 1
    kwargs = fire.await_args.kwargs
    assert kwargs.get("severity") == "critical"
    blob = str(fire.await_args) + str(kwargs)
    assert "PRIVATE KEY" not in blob
    assert staged["pem"].strip() not in blob
    assert identity_mod._cached is None

    # Later load recovers via staging scan (real promote).
    monkeypatch.setattr(box_key_store, "promote_staged_private_key", real_promote)
    fire2 = AsyncMock()
    monkeypatch.setattr(inbox_mod, "upsert_firing", fire2)
    identity_mod._cached = None

    box = await identity_mod.get_box_identity()
    assert key_path.is_file()
    assert _public_pem_from_private(key_path.read_text()).strip() == box.public_pem.strip()
    assert box.sign(b"after-promote-oserror")
    assert not staged["path"].exists()


@pytest.mark.asyncio
async def test_c_non_matching_staging_never_promoted(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """(c) a non-matching staging file is never promoted; inbox critical; refuse to sign."""
    correct_priv, correct_pub = _gen_pair()
    wrong_priv, _wrong_pub = _gen_pair()
    key_path = tmp_path / "secrets" / "box-private.pem"
    key_path.parent.mkdir(parents=True)
    # Stale non-matching staging sibling; no canonical file; Mongo public-only.
    staging = key_path.parent / f"{key_path.name}.creating.99999.deadbeefcafebabe"
    staging.write_text(wrong_priv)
    staging.chmod(0o600)

    coll = _MemBoxColl(
        {
            "_id": "singleton",
            "deployment_id": "dep-aabbccddeeff0011",
            "public_pem": correct_pub,
            "created_at": 1_700_000_000,
        }
    )
    monkeypatch.setattr(config_mod, "BOX_PRIVATE_KEY_PATH", str(key_path))
    monkeypatch.setattr(identity_mod, "_collection", lambda: coll)
    fire = AsyncMock()
    monkeypatch.setattr(inbox_mod, "upsert_firing", fire)

    with pytest.raises(RuntimeError, match="(?i)(unavailable|refusing|staging|mismatch|recover)"):
        await identity_mod.get_box_identity()

    assert not key_path.is_file(), "non-matching staging must never be promoted to canonical"
    assert staging.is_file(), "non-matching staging must not be deleted when no match was promoted"
    assert identity_mod._cached is None
    assert fire.await_count >= 1
    kwargs = fire.await_args.kwargs
    assert kwargs.get("severity") == "critical"
    blob = str(fire.await_args) + str(kwargs)
    assert "PRIVATE KEY" not in blob
    assert wrong_priv.strip() not in blob
    assert correct_priv.strip() not in blob
    assert correct_pub.strip() not in blob


@pytest.mark.asyncio
async def test_c_matching_staging_promotes_and_deletes_non_matching_after(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """After a match is promoted, only non-matching stale staging siblings are deleted."""
    match_priv, match_pub = _gen_pair()
    stale_priv, _stale_pub = _gen_pair()
    key_path = tmp_path / "secrets" / "box-private.pem"
    key_path.parent.mkdir(parents=True)
    match_staging = key_path.parent / f"{key_path.name}.creating.11111.aaaaaaaaaaaaaaaa"
    stale_staging = key_path.parent / f"{key_path.name}.creating.22222.bbbbbbbbbbbbbbbb"
    match_staging.write_text(match_priv)
    match_staging.chmod(0o600)
    stale_staging.write_text(stale_priv)
    stale_staging.chmod(0o600)

    coll = _MemBoxColl(
        {
            "_id": "singleton",
            "deployment_id": "dep-aabbccddeeff0011",
            "public_pem": match_pub,
            "created_at": 1_700_000_000,
        }
    )
    monkeypatch.setattr(config_mod, "BOX_PRIVATE_KEY_PATH", str(key_path))
    monkeypatch.setattr(identity_mod, "_collection", lambda: coll)
    monkeypatch.setattr(inbox_mod, "upsert_firing", AsyncMock())

    box = await identity_mod.get_box_identity()
    assert key_path.is_file()
    assert _public_pem_from_private(key_path.read_text()).strip() == match_pub.strip()
    assert box.private_pem.strip() == match_priv.strip()
    assert not match_staging.exists()
    assert not stale_staging.exists(), "non-matching stale staging deleted only after promote"
    assert box.sign(b"matched-staging")
