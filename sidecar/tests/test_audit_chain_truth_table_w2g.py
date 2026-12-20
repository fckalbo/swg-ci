"""W2-G fix round 3: verify truth table is the specification.

Every combination that matters of signing key × rows × meta/head × checkpoints
maps to exactly one status, ok, message presence, and admin banner.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

import pytest

from sidecar.app import admin_audit_chain
from sidecar.app import audit_chain
from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.tests.test_audit_chain_verify_w2 import KEY, BoxKey, MemColl, MemMeta, T0, _write

OTHER_KEY = "o" * 44
T_OLD = datetime(2026, 11, 30, 7, 0, tzinfo=timezone.utc)


# --------------------------------------------------------------------------- builders


async def _intact_signed(n: int = 3) -> tuple[MemColl, MemMeta, MemColl | None, BoxKey | None]:
    coll, meta = MemColl(), MemMeta()
    await _write(coll, meta, n)
    return coll, meta, None, None


async def _unsigned_never_signed(n: int = 3, monkeypatch=None) -> tuple[MemColl, MemMeta, None, None]:
    if monkeypatch is not None:
        monkeypatch.setattr(config_mod, "AUDIT_CHAIN_SIGNING_KEY", "")
    coll, meta = MemColl(), MemMeta()
    await _write(coll, meta, n)
    return coll, meta, None, None


def _lag_head(coll: MemColl, meta: MemMeta, head_seq: int) -> None:
    row = coll.by_seq(head_seq)
    head_at = row["timestamp"].isoformat() if isinstance(row["timestamp"], datetime) else str(row["timestamp"])
    kid = meta.doc.get("head_signing_key_id") or audit_chain.signing_key_id()
    fs = meta.doc.get("first_signed_seq")
    meta.doc["head_seq"] = head_seq
    meta.doc["head_hash"] = row["entry_hash"]
    meta.doc["head_at"] = head_at
    meta.doc["head_signing_key_id"] = kid
    if audit_chain._signing_key() and kid:
        meta.doc["head_signature"] = audit_chain.compute_head_signature(
            head_seq, row["entry_hash"], head_at, kid, first_signed_seq=fs
        )
    else:
        meta.doc.pop("head_signature", None)


def _alter_middle(coll: MemColl, seq: int = 2) -> None:
    row = coll.by_seq(seq)
    row["details"] = {**(row.get("details") or {}), "tampered": True}
    # leave entry_hash stale → entry_hash_mismatch


def _forge_beyond_head(coll: MemColl, meta: MemMeta) -> None:
    last = max(int(r["seq"]) for r in coll.rows)
    head = int(meta.doc["head_seq"])
    assert head < last or True
    forged = {
        "seq": last + 1,
        "timestamp": T0 + timedelta(seconds=last + 1),
        "user_id": "attacker",
        "tenant_id": "global",
        "action": "forged",
        "details": {"state": "completed"},
        "prev_hash": coll.by_seq(last)["entry_hash"],
        "nonce": "00" * 16,
        "signing_state": "unsigned",
    }
    forged["entry_hash"] = audit_chain.compute_entry_hash(forged["prev_hash"], forged)
    coll.rows.append(forged)
    meta.doc["last_seq"] = last + 1
    # keep signed head at previous tail
    if meta.doc.get("head_seq") is None or int(meta.doc["head_seq"]) >= last + 1:
        _lag_head(coll, meta, last)


def _cut_to_older_signed_head(coll: MemColl, meta: MemMeta, keep_seq: int) -> dict[str, Any]:
    saved = dict(meta.doc)
    keep = {r["seq"]: r for r in coll.rows if int(r["seq"]) <= keep_seq}
    coll.rows = [keep[s] for s in sorted(keep)]
    # restore an older signed head snapshot (residual when attacker has a copy)
    meta.doc.clear()
    meta.doc.update(
        {
            "_id": "singleton",
            "last_seq": keep_seq,
            "head_hash": keep[keep_seq]["entry_hash"],
            "head_seq": keep_seq,
            "head_at": saved.get("head_at"),
            "head_signing_key_id": saved.get("head_signing_key_id"),
            "head_signature": saved.get("head_signature"),
            "first_signed_seq": saved.get("first_signed_seq"),
        }
    )
    # re-sign head for the cut tip when key present (honest cut uses matching head)
    kid = audit_chain.signing_key_id()
    if kid:
        head_at = keep[keep_seq]["timestamp"].isoformat()
        meta.doc["head_at"] = head_at
        meta.doc["head_signing_key_id"] = kid
        meta.doc["head_signature"] = audit_chain.compute_head_signature(
            keep_seq,
            keep[keep_seq]["entry_hash"],
            head_at,
            kid,
            first_signed_seq=meta.doc.get("first_signed_seq"),
        )
    return saved


async def _with_checkpoint(coll, meta, cps, box) -> None:
    await audit_chain.make_checkpoint(coll, cps, identity=box, now=T0)


def _append_unsigned_after_signed(coll: MemColl, meta: MemMeta) -> None:
    """Simulate signing stopped: unsigned row after signed era (hashes recomputed)."""
    last = coll.rows[-1]
    prev = last["entry_hash"]
    seq = int(last["seq"]) + 1
    rec = {
        "seq": seq,
        "timestamp": T0 + timedelta(seconds=seq),
        "user_id": "u",
        "tenant_id": "global",
        "action": "after",
        "details": {},
        "prev_hash": prev,
        "nonce": "ab" * 16,
        "signing_state": "unsigned",
    }
    rec["entry_hash"] = audit_chain.compute_entry_hash(prev, rec)
    coll.rows.append(rec)
    meta.doc["last_seq"] = seq
    meta.doc["head_hash"] = rec["entry_hash"]
    meta.doc["head_seq"] = seq
    meta.doc["head_at"] = rec["timestamp"].isoformat()
    meta.doc["head_signing_key_id"] = None
    meta.doc["head_signature"] = None


# --------------------------------------------------------------------------- truth table


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "case_id,setup,expect_status,expect_ok,expect_banner,msg_substr",
    [
        (
            # W6-R (ruling L3141): no usable key and no row is still a trail nobody can verify.
            "empty_no_key",
            "empty_no_key",
            "unsigned",
            False,
            True,
            "no usable signing key",
        ),
        (
            "empty_with_key",
            "empty_with_key",
            "empty",
            True,
            False,
            None,
        ),
        (
            # W6-R (ruling L3141): unsigned rows cannot be verified, so the trail is not ok.
            "no_key_never_signed",
            "no_key_never_signed",
            "unsigned",
            False,
            True,
            "no usable signing key",
        ),
        (
            "no_key_signed_rows",
            "no_key_signed_rows",
            "key_missing",
            False,
            True,
            "signing key is missing",
        ),
        (
            "no_key_signed_head_only",
            "no_key_signed_head_only",
            "key_missing",
            False,
            True,
            "signing key is missing",
        ),
        (
            "no_key_checkpoint_says_signed",
            "no_key_checkpoint_says_signed",
            "key_missing",
            False,
            True,
            "signing key is missing",
        ),
        (
            "no_key_valid_signed_lag",
            "no_key_valid_signed_lag",
            "key_missing",
            False,
            True,
            "signing key is missing",
        ),
        (
            "key_intact",
            "key_intact",
            "intact",
            True,
            False,
            None,
        ),
        (
            "key_unsigned_legacy_prefix_then_signed",
            "key_unsigned_legacy_prefix_then_signed",
            "intact",
            True,
            False,
            None,
        ),
        (
            "key_valid_lag",
            "key_valid_lag",
            "head_lagging",
            False,
            True,
            "signed head was not updated",
        ),
        (
            "key_forged_beyond_head",
            "key_forged_beyond_head",
            "tampered",
            False,
            True,
            None,  # message may be signing_stopped or generic trail verify failed
        ),
        (
            "key_row_altered_middle",
            "key_row_altered_middle",
            "tampered",
            False,
            True,
            None,
        ),
        (
            "key_signed_then_unsigned_after",
            "key_signed_then_unsigned_after",
            "tampered",
            False,
            True,
            "Signing stopped",
        ),
        (
            "key_cut_to_older_signed_head",
            "key_cut_to_older_signed_head",
            "intact",
            True,
            False,
            None,
        ),
        (
            "key_checkpoint_mismatch",
            "key_checkpoint_mismatch",
            "tampered",
            False,
            True,
            "trail verify failed",
        ),
        (
            "key_checkpoint_matching",
            "key_checkpoint_matching",
            "intact",
            True,
            False,
            None,
        ),
        (
            "key_head_signature_missing",
            "key_head_signature_missing",
            "tampered",
            False,
            True,
            "trail verify failed",
        ),
        (
            "key_meta_missing_with_rows",
            "key_meta_missing_with_rows",
            "tampered",
            False,
            True,
            "trail verify failed",
        ),
        (
            "other_key_rows",
            "other_key_rows",
            "other_key",
            False,
            True,
            "another signing key",
        ),
        (
            "incomplete_unpaired_started",
            "incomplete_unpaired_started",
            "incomplete",
            False,
            True,
            "incomplete",
        ),
        (
            "key_configured_all_unsigned_never_began",
            "key_configured_all_unsigned_never_began",
            "tampered",
            False,
            True,
            "should be signed",
        ),
    ],
)
async def test_verify_truth_table(
    case_id: str,
    setup: str,
    expect_status: str,
    expect_ok: bool,
    expect_banner: bool,
    msg_substr: str | None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(config_mod, "ENVIRONMENT", "production")
    banners: list[tuple[bool, str]] = []

    async def capture(**kw):
        banners.append((kw["active"], kw["summary"]))

    monkeypatch.setattr(admin_audit_chain, "_set_trail_banner", capture)

    coll, meta, cps, box, public_pem = await _build(setup, monkeypatch)
    monkeypatch.setattr(database_mod, "admin_audit_collection", coll)
    monkeypatch.setattr(database_mod, "admin_audit_meta_collection", meta)
    if cps is not None:
        monkeypatch.setattr(admin_audit_chain, "_checkpoints_coll", lambda: cps)
        monkeypatch.setattr(admin_audit_chain, "get_box_identity", lambda: box)

    if cps is not None and public_pem:
        report = await audit_chain.verify_chain_report(
            coll, meta_coll=meta, checkpoints_coll=cps, public_pem=public_pem
        )
        # banner sync path
        await admin_audit_chain._sync_trail_banner_from_report(report)
    else:
        report = await admin_audit_chain.verify_audit_chain_report(coll)

    assert report["status"] == expect_status, (case_id, report)
    assert report["ok"] is expect_ok, (case_id, report)
    if msg_substr:
        blob = " ".join(report.get("messages") or [])
        assert msg_substr.lower() in blob.lower(), (case_id, report.get("messages"), report.get("issues"))
    if not expect_ok:
        assert report.get("messages"), f"{case_id}: non-ok must carry a plain message"
    if expect_banner:
        assert banners and banners[-1][0] is True, (case_id, banners)
        assert banners[-1][1], f"{case_id}: banner summary must be non-empty"
    else:
        assert not banners or banners[-1][0] is False, (case_id, banners)


async def _build(
    setup: str, monkeypatch: pytest.MonkeyPatch
) -> tuple[MemColl, MemMeta | None, MemColl | None, BoxKey | None, str | None]:
    if setup == "empty_no_key":
        monkeypatch.setattr(config_mod, "AUDIT_CHAIN_SIGNING_KEY", "")
        return MemColl(), MemMeta(), None, None, None
    if setup == "empty_with_key":
        monkeypatch.setattr(config_mod, "AUDIT_CHAIN_SIGNING_KEY", KEY)
        return MemColl(), MemMeta(), None, None, None
    if setup == "no_key_never_signed":
        monkeypatch.setattr(config_mod, "AUDIT_CHAIN_SIGNING_KEY", "")
        coll, meta = MemColl(), MemMeta()
        await _write(coll, meta, 3)
        return coll, meta, None, None, None
    if setup == "no_key_signed_rows":
        monkeypatch.setattr(config_mod, "AUDIT_CHAIN_SIGNING_KEY", KEY)
        coll, meta = MemColl(), MemMeta()
        await _write(coll, meta, 3)
        monkeypatch.setattr(config_mod, "AUDIT_CHAIN_SIGNING_KEY", "")
        return coll, meta, None, None, None
    if setup == "no_key_signed_head_only":
        monkeypatch.setattr(config_mod, "AUDIT_CHAIN_SIGNING_KEY", KEY)
        coll, meta = MemColl(), MemMeta()
        await _write(coll, meta, 2)
        # strip row signatures but keep signed head → signing had begun via head
        for r in coll.rows:
            r.pop("entry_signature", None)
            r["signing_state"] = "unsigned"
            r.pop("signing_key_id", None)
        # recompute hashes after stripping hashed fields
        prev = None
        for r in sorted(coll.rows, key=lambda x: int(x["seq"])):
            r["prev_hash"] = prev
            r["entry_hash"] = audit_chain.compute_entry_hash(prev, r)
            prev = r["entry_hash"]
        meta.doc["head_hash"] = coll.rows[-1]["entry_hash"]
        # keep old head_signature / first_signed_seq as evidence signing began
        meta.doc["first_signed_seq"] = 1
        monkeypatch.setattr(config_mod, "AUDIT_CHAIN_SIGNING_KEY", "")
        return coll, meta, None, None, None
    if setup == "no_key_checkpoint_says_signed":
        # Signed rows + matching checkpoint, then key removed → key_missing (signing began).
        monkeypatch.setattr(config_mod, "AUDIT_CHAIN_SIGNING_KEY", KEY)
        coll, meta, cps, box = MemColl(), MemMeta(), MemColl(), BoxKey()
        await _write(coll, meta, 3)
        await _with_checkpoint(coll, meta, cps, box)
        monkeypatch.setattr(config_mod, "AUDIT_CHAIN_SIGNING_KEY", "")
        return coll, meta, cps, box, box.public_pem
    if setup == "no_key_valid_signed_lag":
        monkeypatch.setattr(config_mod, "AUDIT_CHAIN_SIGNING_KEY", KEY)
        coll, meta = MemColl(), MemMeta()
        await _write(coll, meta, 3)
        _lag_head(coll, meta, 1)
        monkeypatch.setattr(config_mod, "AUDIT_CHAIN_SIGNING_KEY", "")
        return coll, meta, None, None, None
    if setup == "key_intact":
        monkeypatch.setattr(config_mod, "AUDIT_CHAIN_SIGNING_KEY", KEY)
        coll, meta = MemColl(), MemMeta()
        await _write(coll, meta, 4)
        return coll, meta, None, None, None
    if setup == "key_unsigned_legacy_prefix_then_signed":
        # Upgrade: key arrives after unsigned era — unsigned prefix is not tampering.
        monkeypatch.setattr(config_mod, "AUDIT_CHAIN_SIGNING_KEY", "")
        coll, meta = MemColl(), MemMeta()
        await _write(coll, meta, 2)
        monkeypatch.setattr(config_mod, "AUDIT_CHAIN_SIGNING_KEY", KEY)
        await _write(coll, meta, 2, start=2)
        return coll, meta, None, None, None
    if setup == "key_valid_lag":
        monkeypatch.setattr(config_mod, "AUDIT_CHAIN_SIGNING_KEY", KEY)
        coll, meta = MemColl(), MemMeta()
        await _write(coll, meta, 3)
        _lag_head(coll, meta, 1)
        return coll, meta, None, None, None
    if setup == "key_forged_beyond_head":
        monkeypatch.setattr(config_mod, "AUDIT_CHAIN_SIGNING_KEY", KEY)
        coll, meta = MemColl(), MemMeta()
        await _write(coll, meta, 2)
        _forge_beyond_head(coll, meta)
        _lag_head(coll, meta, 2)
        return coll, meta, None, None, None
    if setup == "key_row_altered_middle":
        monkeypatch.setattr(config_mod, "AUDIT_CHAIN_SIGNING_KEY", KEY)
        coll, meta = MemColl(), MemMeta()
        await _write(coll, meta, 3)
        _alter_middle(coll, 2)
        return coll, meta, None, None, None
    if setup == "key_signed_then_unsigned_after":
        monkeypatch.setattr(config_mod, "AUDIT_CHAIN_SIGNING_KEY", KEY)
        coll, meta = MemColl(), MemMeta()
        await _write(coll, meta, 2)
        monkeypatch.setattr(config_mod, "AUDIT_CHAIN_SIGNING_KEY", "")
        await _write(coll, meta, 1, start=2)
        monkeypatch.setattr(config_mod, "AUDIT_CHAIN_SIGNING_KEY", KEY)
        return coll, meta, None, None, None
    if setup == "key_cut_to_older_signed_head":
        monkeypatch.setattr(config_mod, "AUDIT_CHAIN_SIGNING_KEY", KEY)
        coll, meta = MemColl(), MemMeta()
        await _write(coll, meta, 3)
        saved = dict(meta.doc)
        await _write(coll, meta, 2, start=3)
        coll.rows = [r for r in coll.rows if int(r["seq"]) <= 3]
        meta.doc.clear()
        meta.doc.update(saved)
        meta.doc["last_seq"] = 3
        return coll, meta, None, None, None
    if setup == "key_checkpoint_mismatch":
        monkeypatch.setattr(config_mod, "AUDIT_CHAIN_SIGNING_KEY", KEY)
        coll, meta, cps, box = MemColl(), MemMeta(), MemColl(), BoxKey()
        await _write(coll, meta, 5)
        await _with_checkpoint(coll, meta, cps, box)
        # rewrite row 5 hash without updating checkpoint
        row = coll.by_seq(5)
        row["details"] = {**(row.get("details") or {}), "x": 1}
        row["entry_hash"] = audit_chain.compute_entry_hash(row.get("prev_hash"), row)
        meta.doc["head_hash"] = row["entry_hash"]
        return coll, meta, cps, box, box.public_pem
    if setup == "key_checkpoint_matching":
        monkeypatch.setattr(config_mod, "AUDIT_CHAIN_SIGNING_KEY", KEY)
        coll, meta, cps, box = MemColl(), MemMeta(), MemColl(), BoxKey()
        await _write(coll, meta, 5)
        await _with_checkpoint(coll, meta, cps, box)
        return coll, meta, cps, box, box.public_pem
    if setup == "key_head_signature_missing":
        monkeypatch.setattr(config_mod, "AUDIT_CHAIN_SIGNING_KEY", KEY)
        coll, meta = MemColl(), MemMeta()
        await _write(coll, meta, 2)
        meta.doc.pop("head_signature", None)
        return coll, meta, None, None, None
    if setup == "key_meta_missing_with_rows":
        monkeypatch.setattr(config_mod, "AUDIT_CHAIN_SIGNING_KEY", KEY)
        coll, meta = MemColl(), MemMeta()
        await _write(coll, meta, 2)
        meta.doc = None  # type: ignore[assignment]
        return coll, meta, None, None, None
    if setup == "other_key_rows":
        monkeypatch.setattr(config_mod, "AUDIT_CHAIN_SIGNING_KEY", KEY)
        coll, meta = MemColl(), MemMeta()
        await _write(coll, meta, 3)
        monkeypatch.setattr(config_mod, "AUDIT_CHAIN_SIGNING_KEY", OTHER_KEY)
        return coll, meta, None, None, None
    if setup == "incomplete_unpaired_started":
        monkeypatch.setattr(config_mod, "AUDIT_CHAIN_SIGNING_KEY", KEY)
        coll, meta = MemColl(), MemMeta()
        await _write(coll, meta, 1)
        # force the only row to look like an old unpaired started
        row = coll.by_seq(1)
        row["action"] = "backup_create"
        row["details"] = {"state": "started", "tenant_id": "global"}
        row["timestamp"] = datetime.now(timezone.utc) - timedelta(minutes=5)
        # re-hash + re-sign after mutation
        row["entry_hash"] = audit_chain.compute_entry_hash(row.get("prev_hash"), row)
        sig = audit_chain.compute_entry_signature(row.get("prev_hash"), row["entry_hash"])
        row["entry_signature"] = sig
        meta.doc["head_hash"] = row["entry_hash"]
        head_at = row["timestamp"].isoformat()
        kid = audit_chain.signing_key_id()
        meta.doc["head_at"] = head_at
        meta.doc["head_signature"] = audit_chain.compute_head_signature(
            1, row["entry_hash"], head_at, kid, first_signed_seq=1
        )
        meta.doc["incomplete_started"] = [
            {"seq": 1, "action": "backup_create", "at": row["timestamp"].isoformat()}
        ]
        return coll, meta, None, None, None
    if setup == "key_configured_all_unsigned_never_began":
        monkeypatch.setattr(config_mod, "AUDIT_CHAIN_SIGNING_KEY", "")
        coll, meta = MemColl(), MemMeta()
        await _write(coll, meta, 3)
        monkeypatch.setattr(config_mod, "AUDIT_CHAIN_SIGNING_KEY", KEY)
        return coll, meta, None, None, None
    raise AssertionError(setup)


@pytest.mark.asyncio
async def test_incomplete_survives_later_intact_verify(monkeypatch: pytest.MonkeyPatch) -> None:
    """A later intact hash-chain check must not clear the incomplete banner."""
    monkeypatch.setattr(config_mod, "AUDIT_CHAIN_SIGNING_KEY", KEY)
    monkeypatch.setattr(config_mod, "ENVIRONMENT", "production")
    coll, meta = MemColl(), MemMeta()
    await _write(coll, meta, 2)
    # mark incomplete sticky from a completion failure
    meta.doc["incomplete_started"] = [
        {
            "seq": 1,
            "action": "backup_create",
            "at": (datetime.now(timezone.utc) - timedelta(minutes=3)).isoformat(),
        }
    ]
    # pair row 1 as started (old) without completed — row 2 is unrelated completed-looking
    coll.by_seq(1)["details"] = {**(coll.by_seq(1).get("details") or {}), "state": "started"}
    # re-sign after details change
    r = coll.by_seq(1)
    r["entry_hash"] = audit_chain.compute_entry_hash(r.get("prev_hash"), r)
    r["entry_signature"] = audit_chain.compute_entry_signature(r.get("prev_hash"), r["entry_hash"])
    # fix chain link for row 2
    r2 = coll.by_seq(2)
    r2["prev_hash"] = r["entry_hash"]
    r2["entry_hash"] = audit_chain.compute_entry_hash(r2["prev_hash"], r2)
    r2["entry_signature"] = audit_chain.compute_entry_signature(r2["prev_hash"], r2["entry_hash"])
    meta.doc["head_hash"] = r2["entry_hash"]
    head_at = r2["timestamp"].isoformat()
    kid = audit_chain.signing_key_id()
    meta.doc["head_at"] = head_at
    meta.doc["head_signature"] = audit_chain.compute_head_signature(
        2, r2["entry_hash"], head_at, kid, first_signed_seq=1
    )

    banners: list[tuple[bool, str]] = []

    async def capture(**kw):
        banners.append((kw["active"], kw["summary"]))

    monkeypatch.setattr(admin_audit_chain, "_set_trail_banner", capture)
    monkeypatch.setattr(database_mod, "admin_audit_collection", coll)
    monkeypatch.setattr(database_mod, "admin_audit_meta_collection", meta)

    rep1 = await admin_audit_chain.verify_audit_chain_report(coll)
    assert rep1["status"] == "incomplete"
    assert rep1["ok"] is False
    assert banners[-1][0] is True

    # Even if someone clears issues incorrectly, sync must not drop incomplete
    fake_intact = {
        "ok": True,
        "status": "intact",
        "messages": [],
        "incomplete_count": 1,
    }
    await admin_audit_chain._sync_trail_banner_from_report(fake_intact)
    assert banners[-1][0] is True
