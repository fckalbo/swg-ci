"""W9-1e R3 item 1 (P0) and R4 items 3-4: signed admin-trail checkpoints reach the SIEM from the exporter.

Design: docs/design/w9-1-siem-tls.md §13.1 (choice (b)) and §14.3-§14.4. Written before the code:
must fail on 6c46734a.

The checkpoint hook is process-local and runs on the sidecar that seals the trail
(admin_audit_chain.py:306-342); a sidecar no longer exports (§12.2). So the exporter reads the
checkpoints from Mongo by change stream, like every other exported collection.

Trust in the public key (R4 item 4): the **box key mount** is the trust source. The sealing
sidecar (it holds the private key) publishes the public key alone to ``BOX_PUBLIC_PEM_PATH`` (volume
``box_public_key``, read-only in the exporter; the private-key volume is never mounted there). The
frame carries that key only when the checkpoint's ``key_id`` is the mount's; the unsigned Mongo
``public_pem`` is a cross-check, used only when its key id matches the mount. A missing mount, a
checkpoint from another key, or a Mongo key that disagrees is named, never sent. ``how_to_verify``
tells the SOC never to trust the event's PEM alone.

Continuity (R4 item 3): with no resume token (first start, or after Redis was wiped) the exporter
sends one ``gap`` (reason ``no_resume_token``) and, for checkpoints, the newest checkpoint once. Its
``prev_checkpoint`` hash links it to the earlier seals, but those earlier checkpoint documents are
not re-sent: they stay in Mongo (R4b item 4, design §14.3 "Not guaranteed"). With a token it sends
neither.
"""

from __future__ import annotations

import asyncio
from typing import Any
from unittest.mock import MagicMock

import pytest

from sidecar.app import admin_audit_chain, audit_chain
from sidecar.app import database as database_mod
from sidecar.app.workers import siem_forwarder as siem
from sidecar.tests.test_audit_chain_verify_w2 import (  # noqa: F401  (fixture)
    T0,
    BoxKey,
    MemColl,
    MemMeta,
    _write,
    signing_key,
)


async def _sealed(monkeypatch: pytest.MonkeyPatch) -> tuple[MemColl, BoxKey]:
    coll, meta, cps, box = MemColl(), MemMeta(), MemColl(), BoxKey()
    await _write(coll, meta, 3)
    monkeypatch.setattr(database_mod, "admin_audit_collection", coll)
    monkeypatch.setattr(database_mod, "admin_audit_meta_collection", meta)
    monkeypatch.setattr(admin_audit_chain, "_checkpoints_coll", lambda: cps)

    async def fake_identity() -> BoxKey:
        return box

    monkeypatch.setattr(admin_audit_chain, "get_box_identity", fake_identity)
    monkeypatch.setattr(admin_audit_chain, "_export_hooks", [])
    assert await admin_audit_chain.make_admin_audit_checkpoint(now=T0) is not None
    return cps, box


@pytest.fixture
def box_mount(tmp_path, monkeypatch: pytest.MonkeyPatch):
    """The public-key file of the box key mount (sealer writes it, the exporter reads it)."""
    path = tmp_path / "swg-box-pub" / "box-public.pem"
    monkeypatch.setenv("BOX_PUBLIC_PEM_PATH", str(path))
    return path


async def test_the_sealer_publishes_the_box_public_key_for_the_exporter(signing_key: str, monkeypatch, box_mount) -> None:
    """R4 item 4 (retargets the R3 pin that read the key from Mongo): the trust source is the
    mount, written by the process that holds the private key, with the public key only."""
    cps, box = await _sealed(monkeypatch)
    assert box_mount.is_file(), "the sealer publishes the box public key to the mount"
    text = box_mount.read_text(encoding="utf-8")
    assert text.strip() == box.public_pem.strip()
    assert "PRIVATE" not in text, "the mount holds the public key only"
    assert box_mount.stat().st_mode & 0o022 == 0, "not writable by group or others"
    stored = cps.rows[0]
    assert audit_chain.box_key_id(text) == stored["key_id"] == stored["checkpoint"]["key_id"]
    assert stored.get("public_pem") == box.public_pem, "the Mongo copy stays, as a cross-check only"
    rep = await admin_audit_chain.verify_audit_chain_report()
    assert rep["ok"] is True, "an unsigned extra field does not change what is verified"


def _write_mount(path, pem: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(pem, encoding="utf-8")


async def test_the_checkpoint_frame_carries_the_chain_head_and_the_mounted_key(
    signing_key: str, monkeypatch, box_mount
) -> None:
    cps, box = await _sealed(monkeypatch)
    _write_mount(box_mount, box.public_pem)
    doc = dict(cps.rows[0])
    cp = doc["checkpoint"]
    ev = siem.siem_event_from_audit_checkpoint(doc)
    d = ev["details"]
    assert ev["event_type"] == "audit_checkpoint"
    assert d.get("seq_to") == cp["seq"] == 3
    assert d.get("head_hash") == cp["entry_hash"], "the admin chain head, not None"
    assert d.get("key_id") == cp["key_id"]
    assert d.get("signature_b64") == doc["signature_b64"]
    assert d.get("prev_checkpoint") == cp["prev_checkpoint"]
    assert d.get("first_signed_seq") == cp["first_signed_seq"]
    assert d.get("box_public_pem") == box.public_pem
    assert d.get("box_public_pem_source") == "box_key_mount"
    assert not d.get("box_public_pem_error")


async def test_the_mounted_key_is_sent_when_the_document_has_none(signing_key: str, monkeypatch, box_mount) -> None:
    """The mount is the trust source: a checkpoint sealed before the Mongo copy existed still
    gets the box key, from the mount."""
    cps, box = await _sealed(monkeypatch)
    _write_mount(box_mount, box.public_pem)
    doc = dict(cps.rows[0])
    doc.pop("public_pem", None)
    d = siem.siem_event_from_audit_checkpoint(doc)["details"]
    assert d.get("box_public_pem") == box.public_pem
    assert d.get("box_public_pem_source") == "box_key_mount"


@pytest.mark.parametrize(
    "how,reason",
    [
        ("mongo_key_differs", "key_id_mismatch"),
        ("no_mount", "box_key_unavailable"),
        ("mount_is_another_key", "key_id_not_this_box"),
    ],
)
async def test_an_untrusted_public_key_is_named_not_sent(
    signing_key: str, monkeypatch, box_mount, how: str, reason: str
) -> None:
    """Never the Mongo key alone: without the mount, or when Mongo or the checkpoint disagrees
    with it, the frame has no key and names why. The anchor itself is still sent."""
    cps, box = await _sealed(monkeypatch)
    doc = dict(cps.rows[0])
    if how == "mongo_key_differs":
        _write_mount(box_mount, box.public_pem)
        doc["public_pem"] = BoxKey().public_pem
    elif how == "no_mount":
        # Harness: the sealer above just published the key; the exporter's view has no mount.
        box_mount.unlink(missing_ok=True)
    elif how == "mount_is_another_key":
        # A key rotated since this checkpoint, or a forged checkpoint whose Mongo key matches its own key_id.
        _write_mount(box_mount, BoxKey().public_pem)
    d = siem.siem_event_from_audit_checkpoint(doc)["details"]
    assert d.get("box_public_pem") is None
    assert d.get("box_public_pem_error") == reason
    assert d.get("signature_b64") == doc["signature_b64"], "the anchor itself is still sent"
    assert d.get("key_id") == doc["key_id"]


async def test_how_to_verify_never_trusts_the_event_key_alone(signing_key: str, monkeypatch, box_mount) -> None:
    cps, box = await _sealed(monkeypatch)
    _write_mount(box_mount, box.public_pem)
    text = str(siem.siem_event_from_audit_checkpoint(dict(cps.rows[0]))["details"].get("how_to_verify") or "")
    assert "not from this event alone" in text, text
    assert "key_id" in text, "the SOC compares the key id with a key it got from the box itself"
    assert "verify the signature with the PEM." not in text, "the old text trusted the event's PEM"


async def test_the_exporter_watches_the_checkpoint_collection(monkeypatch) -> None:
    seen: list[dict[str, Any]] = []

    async def _consume(coll, pipeline, map_fn, label, queue, *, ops=frozenset({"insert"})):
        seen.append({"label": label, "coll": coll, "map_fn": map_fn, "ops": set(ops)})

    async def _idle(*_a, **_k):
        await asyncio.sleep(3600)

    async def _cfg() -> dict[str, Any]:
        return {"enabled": True}

    cps = MagicMock(name="admin_audit_checkpoints")
    monkeypatch.setattr(siem, "_consume_insert_stream", _consume)
    monkeypatch.setattr(siem, "_siem_batch_delivery_worker", _idle)
    monkeypatch.setattr(siem, "_siem_spill_drain_loop", _idle)
    monkeypatch.setattr(siem, "get_log_export_config", _cfg)
    monkeypatch.setattr(admin_audit_chain, "_checkpoints_coll", lambda: cps)
    for name in (
        "admin_audit_collection",
        "mongo_collection",
        "offline_heavy_actions_collection",
        "dlp_events_collection",
        "dlp_cases_collection",
        "investigation_cases_collection",
    ):
        monkeypatch.setattr(database_mod, name, MagicMock(name=name))
    monkeypatch.setattr(database_mod, "background_leader", True)
    monkeypatch.setattr(database_mod, "shutdown_event", None)
    await asyncio.wait_for(siem._parallel_siem_consumers(MagicMock()), timeout=5.0)
    by_label = {s["label"]: s for s in seen}
    assert "admin_audit_checkpoints" in by_label, sorted(by_label)
    cp = by_label["admin_audit_checkpoints"]
    assert cp["coll"] is cps
    assert "insert" in cp["ops"]
    assert cp["map_fn"] is siem.siem_event_from_audit_checkpoint


# ---------- R4 item 3: no resume token (first start, Redis wiped) -> one gap, and the latest checkpoint once ----------

CP_LABEL = "admin_audit_checkpoints"


def _cp_doc(seq: int) -> dict[str, Any]:
    cp = {"seq": seq, "entry_hash": f"h{seq}", "made_at": "2026-12-22T10:00:00+00:00", "key_id": "k1",
          "first_signed_seq": 1, "prev_checkpoint": f"p{seq - 1}" if seq > 1 else None}
    return {"_id": seq, "checkpoint": cp, "signature_b64": f"sig{seq}", "key_id": "k1"}


class _Cursor:
    def __init__(self, rows: list[dict[str, Any]]) -> None:
        self.rows = list(rows)

    def sort(self, key, direction=1):
        if isinstance(key, list):
            key, direction = key[0]
        self.rows.sort(key=lambda r: r.get(key), reverse=direction == -1)
        return self

    def limit(self, n: int):
        self.rows = self.rows[:n] if n else self.rows
        return self

    async def to_list(self, length=None):
        return list(self.rows if length is None else self.rows[:length])

    def __aiter__(self):
        self._it = iter(self.rows)
        return self

    async def __anext__(self):
        try:
            return next(self._it)
        except StopIteration:
            raise StopAsyncIteration from None


class _Stream:
    """A change stream with no new insert. Ending it asks the consumer to stop (test harness)."""

    def __init__(self, stop: asyncio.Event, token: dict[str, Any]) -> None:
        self._stop = stop
        self.resume_token = token

    def __aiter__(self):
        return self

    async def __anext__(self):
        self._stop.set()
        raise StopAsyncIteration

    async def close(self) -> None:
        return None


class _Coll:
    def __init__(self, rows: list[dict[str, Any]], stop: asyncio.Event) -> None:
        self.rows, self.stop = rows, stop
        self.watch_kwargs: list[dict[str, Any]] = []
        self.reads = 0

    def watch(self, **kw):
        self.watch_kwargs.append(kw)
        return _Stream(self.stop, {"_data": f"post-batch-{len(self.watch_kwargs)}"})

    def find(self, *_a, **_k):
        self.reads += 1
        return _Cursor(self.rows)

    async def find_one(self, *_a, sort=None, **_k):
        self.reads += 1
        cur = _Cursor(self.rows)
        if sort:
            cur.sort(sort)
        return (await cur.to_list(1) or [None])[0]


async def _consume(coll: _Coll, label: str, map_fn) -> list[Any]:
    queue: asyncio.Queue = asyncio.Queue()
    coll.stop.clear()
    await asyncio.wait_for(
        siem._consume_insert_stream(coll, [{"$match": {"operationType": "insert"}}], map_fn, label, queue),
        timeout=5.0,
    )
    items = []
    while not queue.empty():
        item = queue.get_nowait()
        if item is not None:
            items.append(item)
    return items


@pytest.fixture
def stream_env(fake_redis, monkeypatch: pytest.MonkeyPatch):
    stop = asyncio.Event()
    monkeypatch.setattr(database_mod, "redis_client", fake_redis)
    monkeypatch.setattr(database_mod, "background_leader", True)
    monkeypatch.setattr(database_mod, "shutdown_event", stop)
    return stop


def _gap_reason(item) -> str | None:
    ev = item.event
    return (ev.get("details") or {}).get("reason") if ev.get("event_type") == "gap" else None


async def test_a_first_start_sends_a_gap_and_the_latest_checkpoint_once(stream_env, fake_redis) -> None:
    coll = _Coll([_cp_doc(5), _cp_doc(9), _cp_doc(7)], stream_env)
    items = await _consume(coll, CP_LABEL, siem.siem_event_from_audit_checkpoint)
    kinds = [it.event.get("event_type") for it in items]
    assert kinds == ["gap", "audit_checkpoint"], kinds
    gap = items[0].event["details"]
    assert gap.get("label") == CP_LABEL and gap.get("reason") == "no_resume_token", gap
    assert gap.get("count_unknown") is True
    assert items[1].event["details"].get("seq_to") == 9, "the newest checkpoint only; 5 and 7 are not re-sent"
    assert items[1].resume_token == {"_data": "post-batch-1"}, (
        "the head carries the stream's token, so once it is delivered a restart does not send it again"
    )


async def test_after_a_redis_wipe_the_gap_and_the_latest_checkpoint_are_sent_again(stream_env, fake_redis) -> None:
    coll = _Coll([_cp_doc(5), _cp_doc(9)], stream_env)
    await siem._save_resume_token(CP_LABEL, {"_data": "delivered-up-to-here"})
    assert await _consume(coll, CP_LABEL, siem.siem_event_from_audit_checkpoint) == [], (
        "with a token: no gap and no re-send (guard)"
    )
    assert coll.watch_kwargs[-1].get("resume_after") == {"_data": "delivered-up-to-here"}
    fake_redis.kv.clear()  # Redis wiped (restore, flush, new volume): the token is gone
    items = await _consume(coll, CP_LABEL, siem.siem_event_from_audit_checkpoint)
    assert [_gap_reason(it) for it in items[:1]] == ["no_resume_token"], [it.event for it in items]
    assert [it.event["details"].get("seq_to") for it in items[1:]] == [9]


async def test_the_latest_checkpoint_is_not_sent_again_once_its_token_is_stored(stream_env, fake_redis) -> None:
    coll = _Coll([_cp_doc(9)], stream_env)
    first = await _consume(coll, CP_LABEL, siem.siem_event_from_audit_checkpoint)
    assert [it.event.get("event_type") for it in first] == ["gap", "audit_checkpoint"]
    # What the delivery worker does once the batch is sent (_save_resume_token after delivery).
    await siem._save_resume_token(CP_LABEL, first[-1].resume_token)
    reads = coll.reads
    assert await _consume(coll, CP_LABEL, siem.siem_event_from_audit_checkpoint) == []
    assert coll.reads == reads, "no second read of the latest checkpoint"


async def test_a_first_start_on_another_collection_sends_a_gap_only(stream_env, fake_redis) -> None:
    """The guarantee is the same for every watched collection: no token means a gap event. Only
    checkpoints are re-read (one document); other events from before the stream are not replayed."""
    coll = _Coll([{"_id": "r1", "action": "blocked"}], stream_env)
    items = await _consume(coll, "requests", siem.siem_event_from_request)
    assert [_gap_reason(it) for it in items] == ["no_resume_token"], [it.event for it in items]
    assert items[0].event["details"].get("label") == "requests"
    assert coll.reads == 0, "no read of past requests"
