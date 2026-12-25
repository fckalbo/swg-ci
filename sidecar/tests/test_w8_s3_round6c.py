"""W11 slice 3, round 6c part 1 (FINDING W11-S3-SYNC-FAILED-KEYCLOAK-CLEAR, CTO ruling 2): a good tick never
clears a Keycloak failure it did not check.

``identity.sync_failed`` carries two failures under one event id: the AD read or apply, and the Keycloak
full-sync trigger of a manual sync. An auto or drift tick never runs the trigger, so it clears the event only
when no trigger failure is recorded. The record is one Mongo document per tenant in ``directory_sync_keycloak``
(``_id`` = tenant): a failed trigger sets it, a good trigger clears it, a 429 cooldown leaves it. An unreadable
record keeps the alert, logged and counted. No new event id and no new string.

Part 3 (P3, UPDATE 2): a Redis or Mongo error can carry host:port in its text. The store's error log
(``_store_error``) and the round 6/6b/6c publish-failure logs name the exception type only.

The record-write gap (CTO, 6c rulings, item 2): before the trigger the record is written ``failed: True`` with
``pending: True``; only a good trigger writes ``failed: False``. A pending write that fails means Keycloak is not
triggered at all (the alert stands, nothing clears it). A 429 cooldown leaves the pending record in place (the
choice made here: fail closed; the next good trigger clears it).
"""

from __future__ import annotations

import logging
import re
from pathlib import Path

import pytest
import redis.exceptions
from fastapi import HTTPException
from pymongo.errors import AutoReconnect, WriteError

from sidecar.app import admin_directory_users
from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app.directory_sync import service as dsvc
from sidecar.app.directory_sync import store as dir_store
from sidecar.app.directory_sync.models import SyncPolicy
from sidecar.tests.test_w8_s3_round2 import _sync, ad  # noqa: F401  (``ad`` is the fixture)
from sidecar.tests.test_w8_s3_round6 import (  # noqa: F401  (``pol`` is a fixture)
    NEW,
    SKIP_ALERT,
    STORE_KINDS,
    STORE_OPS,
    _PolicyWillNotRead,
    _PolicyWillNotSave,
    _store_errors,
    pol,
)
from sidecar.tests.test_w8_s3_round6b import breaker  # noqa: F401  (a fixture)
from sidecar.tests.test_w8_s3_sync_dry_run import _RecordingCollection

KEYCLOAK_COLLECTION = "directory_sync_keycloak"
CLEARED = {"active": False, "detail": "sync_ok"}


class _KeycloakRecords:
    """``directory_sync_keycloak``: one document per tenant, keyed by ``_id``. ``fail_find`` / ``fail_update`` raise."""

    def __init__(self) -> None:
        self.docs: dict[str, dict] = {}
        self.updates: list[tuple[dict, dict, dict]] = []
        self.fail_find: Exception | None = None
        self.fail_update: Exception | None = None

    async def find_one(self, query, *_a, **_k):  # noqa: ANN001, ANN002, ANN003
        if self.fail_find is not None:
            raise self.fail_find
        doc = self.docs.get(query.get("_id"))
        return dict(doc) if doc else None

    async def update_one(self, filt, update, **kwargs):  # noqa: ANN001, ANN003
        if self.fail_update is not None:
            raise self.fail_update
        self.updates.append((filt, update, kwargs))
        self.docs[filt["_id"]] = {**self.docs.get(filt["_id"], {"_id": filt["_id"]}), **update["$set"]}


def _collections(ad, monkeypatch, records=None, *, kind=_RecordingCollection, absent=False):  # noqa: ANN001, ANN201
    """Round 2's recording Mongo, with the Keycloak record served by ``records`` (or no such collection)."""
    records = records if records is not None else _KeycloakRecords()

    def _coll(name):  # noqa: ANN001, ANN202
        if name == KEYCLOAK_COLLECTION:
            return None if absent else records
        return kind(name, ad["mongo_writes"], ad["groups_docs"])

    monkeypatch.setattr(database_mod, "authenticated_collection", _coll)
    return records


def _keycloak(monkeypatch, how: str) -> None:  # noqa: ANN001
    async def _trigger(**_kw):  # noqa: ANN003
        if how == "fails":
            raise RuntimeError("Keycloak admin API refused the full sync")
        if how == "refused":
            raise HTTPException(status_code=502, detail="Keycloak full sync failed")
        if how == "cooldown":
            raise HTTPException(status_code=429, detail="Keycloak full sync on cooldown")

    monkeypatch.setattr(admin_directory_users, "trigger_keycloak_ldap_full_sync", _trigger)


def _trigger_spy(monkeypatch, how: str, records: _KeycloakRecords, *, mongo_down_after: bool = False) -> list:  # noqa: ANN001
    """The trigger, recording the tenant's record as it stood when Keycloak was called. ``mongo_down_after``:
    the database stops taking writes as the trigger answers (so a record written after it is lost)."""
    seen: list = []

    async def _trigger(**_kw):  # noqa: ANN003
        seen.append(dict(records.docs.get("global") or {}))
        if mongo_down_after:
            records.fail_update = AutoReconnect("database not answering")
        if how == "fails":
            raise RuntimeError("Keycloak admin API refused the full sync")

    monkeypatch.setattr(admin_directory_users, "trigger_keycloak_ldap_full_sync", _trigger)
    return seen


def _sync_failed(ad) -> list[dict]:  # noqa: ANN001
    return [f for e, f in ad["published"] if e == "identity.sync_failed"]


async def _tick(monkeypatch, *, auto: bool):  # noqa: ANN001, ANN202
    monkeypatch.setattr(config_mod, "DIRECTORY_AUTO_SYNC", auto)
    return await dsvc.reconcile_periodic()


async def _manual_sync_whose_trigger_fails(ad, monkeypatch, how: str = "fails") -> None:  # noqa: ANN001
    _keycloak(monkeypatch, how)
    result = await _sync(selected_group_dns=[])  # a good sync of the saved policy; only the trigger fails
    assert result.keycloak_triggered is False and result.users_imported == 2
    assert [f["active"] for f in _sync_failed(ad)] == [True]
    ad["published"].clear()


# --- k1, k2: a good tick that never ran the trigger keeps a recorded failure -------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize("how", ["fails", "refused"], ids=["exception", "http-502"])
async def test_r6c_k1_a_failed_trigger_then_a_good_auto_tick_keeps_sync_failed(ad, monkeypatch, how) -> None:
    _collections(ad, monkeypatch)
    await _manual_sync_whose_trigger_fails(ad, monkeypatch, how)
    assert await _tick(monkeypatch, auto=True) is not None       # a good auto tick
    assert _sync_failed(ad) == []                                # not cleared: it never ran Keycloak


@pytest.mark.asyncio
async def test_r6c_k2_a_failed_trigger_then_a_good_drift_tick_keeps_sync_failed(ad, monkeypatch) -> None:
    _collections(ad, monkeypatch)
    await _manual_sync_whose_trigger_fails(ad, monkeypatch)
    assert await _tick(monkeypatch, auto=False) is not None      # a good drift tick
    assert ("identity.ldap_unreachable", {"active": False, "detail": "ldap_ok"}) in ad["published"]
    assert _sync_failed(ad) == []


# --- k3: a good trigger clears the record and the alert ----------------------------------------------------


@pytest.mark.asyncio
async def test_r6c_k3_a_manual_sync_with_a_good_trigger_clears_the_record_and_the_alert(ad, monkeypatch) -> None:
    records = _collections(ad, monkeypatch)
    await _manual_sync_whose_trigger_fails(ad, monkeypatch)
    assert records.docs["global"]["failed"] is True
    _keycloak(monkeypatch, "ok")
    assert (await _sync(selected_group_dns=[])).keycloak_triggered is True
    assert records.docs["global"]["failed"] is False
    assert _sync_failed(ad) == [CLEARED]
    ad["published"].clear()
    assert await _tick(monkeypatch, auto=True) is not None       # nothing recorded now: a good tick clears again
    assert _sync_failed(ad) == [CLEARED]


# --- k4: an unreadable record keeps the alert ----------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize("tick", ["auto", "drift"])
@pytest.mark.parametrize("unreadable", ["mongo_error", "mongo_absent"])
async def test_r6c_k4_an_unreadable_record_keeps_the_alert_logged_and_counted(
        ad, monkeypatch, caplog, tick, unreadable) -> None:
    records = _collections(ad, monkeypatch, absent=unreadable == "mongo_absent")
    records.fail_find = AutoReconnect("database not answering")
    before = _store_errors("load_keycloak_record", unreadable)
    with caplog.at_level(logging.WARNING, logger=dsvc.logger.name):
        assert await _tick(monkeypatch, auto=tick == "auto") is not None
    assert _sync_failed(ad) == []
    assert _store_errors("load_keycloak_record", unreadable) == before + 1
    assert "directory sync_failed kept: directory Keycloak trigger record not readable" in caplog.text


# --- k5: a 429 cooldown raises nothing, and leaves the pending record (round 6c rulings, item 2) ----------------


@pytest.mark.asyncio
@pytest.mark.parametrize("recorded", [True, False], ids=["a-failure-recorded", "nothing-recorded"])
async def test_r6c_k5_a_cooldown_leaves_the_pending_record_and_raises_nothing(ad, monkeypatch, recorded) -> None:
    records = _collections(ad, monkeypatch)
    if recorded:
        records.docs["global"] = {"_id": "global", "tenant_id": "global", "failed": True, "pending": False,
                                  "detail": "an earlier failure", "failed_at": "2026-12-25T09:00:00+00:00"}
    _keycloak(monkeypatch, "cooldown")
    assert (await _sync(selected_group_dns=[])).keycloak_triggered is False
    doc = records.docs["global"]
    assert (doc["failed"], doc["pending"]) == (True, True)       # Keycloak did not sync: not known good
    assert doc.get("detail") == ("an earlier failure" if recorded else None)   # an earlier detail is kept
    assert _sync_failed(ad) == []                                # neither raised nor cleared, as today
    assert await _tick(monkeypatch, auto=True) is not None
    assert _sync_failed(ad) == []                                # the next good tick does not clear either


# --- k6: nothing recorded, so 6b's clear stands ---------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize("auto", [True, False], ids=["auto-sync", "drift-only"])
async def test_r6c_k6_with_nothing_recorded_a_good_tick_still_clears_a_skip_alert(ad, monkeypatch, auto) -> None:
    records = _collections(ad, monkeypatch, kind=_PolicyWillNotRead)
    assert await _tick(monkeypatch, auto=auto) is None           # skipped: the policy is unreadable
    assert ad["published"] == [SKIP_ALERT]
    ad["published"].clear()
    _collections(ad, monkeypatch, records)                      # the database answers again
    assert await _tick(monkeypatch, auto=auto) is not None
    assert _sync_failed(ad) == [CLEARED]
    assert records.docs == {}


# --- k7: the document and its tenant ----------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_r6c_k7_the_record_is_one_document_per_tenant(monkeypatch) -> None:
    records = _KeycloakRecords()
    monkeypatch.setattr(database_mod, "authenticated_collection",
                        lambda name: records if name == KEYCLOAK_COLLECTION else None)
    assert await dir_store.mark_keycloak_pending("global") is True            # before the trigger
    doc = records.docs["global"]
    assert set(doc) == {"_id", "tenant_id", "failed", "pending", "pending_at"}
    assert (doc["failed"], doc["pending"]) == (True, True)
    assert await dir_store.keycloak_failure_recorded("global") is True       # pending counts as not good
    await dir_store.record_keycloak_failure("global", "Keycloak admin API refused the full sync")
    doc = records.docs["global"]
    assert set(doc) == {"_id", "tenant_id", "failed", "pending", "pending_at", "detail", "failed_at"}
    assert (doc["_id"], doc["tenant_id"], doc["failed"], doc["pending"], doc["detail"]) == (
        "global", "global", True, False, "Keycloak admin API refused the full sync")
    assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d.*", doc["failed_at"])
    assert records.updates[0][0] == {"_id": "global"} and records.updates[0][2] == {"upsert": True}
    assert await dir_store.keycloak_failure_recorded("global") is True
    assert await dir_store.keycloak_failure_recorded("branch") is False      # scoped to its tenant
    await dir_store.clear_keycloak_failure("global")
    assert records.docs["global"]["failed"] is False and "cleared_at" in records.docs["global"]
    assert records.docs["global"]["pending"] is False
    assert await dir_store.keycloak_failure_recorded("global") is False
    await dir_store.record_keycloak_failure(" branch ", "x" * 500)
    assert records.docs["branch"]["tenant_id"] == "branch" and records.docs["branch"]["detail"] == "x" * 200
    assert records.docs["global"]["failed"] is False                         # the other tenant is untouched


# --- the record-write gap (round 6c rulings, item 2) --------------------------------------------------------------


@pytest.mark.asyncio
async def test_r6c_gap_i_a_lost_failure_write_still_keeps_the_alert_on_the_next_ticks(ad, monkeypatch) -> None:
    # (i) The trigger fails and the database stops taking writes as it answers: the failure write is lost.
    records = _collections(ad, monkeypatch)
    before = _store_errors("save_keycloak_record", "mongo_error")
    seen = _trigger_spy(monkeypatch, "fails", records, mongo_down_after=True)
    assert (await _sync(selected_group_dns=[])).keycloak_triggered is False
    assert len(seen) == 1 and [f["active"] for f in _sync_failed(ad)] == [True]
    assert _store_errors("save_keycloak_record", "mongo_error") == before + 1
    records.fail_update = None                                   # the database is back
    ad["published"].clear()
    assert await _tick(monkeypatch, auto=True) is not None
    assert await _tick(monkeypatch, auto=False) is not None
    assert _sync_failed(ad) == []                                # neither the auto nor the drift tick clears it


@pytest.mark.asyncio
@pytest.mark.parametrize("why", ["mongo_error", "mongo_absent"])
async def test_r6c_gap_ii_a_pending_write_that_fails_never_calls_keycloak_and_keeps_the_alert(
        ad, monkeypatch, caplog, why) -> None:
    records = _collections(ad, monkeypatch)
    await _manual_sync_whose_trigger_fails(ad, monkeypatch)     # an alert is up and recorded
    _collections(ad, monkeypatch, records, absent=why == "mongo_absent")
    records.fail_update = WriteError("write failed", 2)
    before = _store_errors("save_keycloak_record", why)
    seen = _trigger_spy(monkeypatch, "ok", records)
    with caplog.at_level(logging.ERROR, logger=dir_store.__name__):
        result = await _sync(selected_group_dns=[])              # the sync itself still answers
    assert seen == [] and result.keycloak_triggered is False     # Keycloak is never called
    assert _sync_failed(ad) == []                                # the alert stands: nothing clears it
    assert _store_errors("save_keycloak_record", why) == before + 1
    assert "directory Keycloak trigger pending for global not recorded" in caplog.text
    _collections(ad, monkeypatch, records)                      # the database is back
    records.fail_update = None
    assert await _tick(monkeypatch, auto=True) is not None
    assert await _tick(monkeypatch, auto=False) is not None
    assert _sync_failed(ad) == []


@pytest.mark.asyncio
async def test_r6c_gap_iii_a_good_trigger_after_the_pending_write_clears_it(ad, monkeypatch) -> None:
    records = _collections(ad, monkeypatch)
    await _manual_sync_whose_trigger_fails(ad, monkeypatch)
    seen = _trigger_spy(monkeypatch, "ok", records)
    assert (await _sync(selected_group_dns=[])).keycloak_triggered is True
    assert [(d["failed"], d["pending"]) for d in seen] == [(True, True)]   # pending was written first
    assert (records.docs["global"]["failed"], records.docs["global"]["pending"]) == (False, False)
    assert _sync_failed(ad) == [CLEARED]
    ad["published"].clear()
    assert await _tick(monkeypatch, auto=False) is not None
    assert _sync_failed(ad) == [CLEARED]


@pytest.mark.asyncio
@pytest.mark.parametrize("tick", ["auto", "drift"])
async def test_r6c_gap_iv_a_pending_record_left_by_a_crash_keeps_the_alert(ad, monkeypatch, tick) -> None:
    # (iv) The process stopped between the pending write and the trigger: the pending record is all there is.
    records = _collections(ad, monkeypatch)
    records.docs["global"] = {"_id": "global", "tenant_id": "global", "failed": True, "pending": True,
                              "pending_at": "2026-12-25T09:00:00+00:00"}
    assert await _tick(monkeypatch, auto=tick == "auto") is not None
    assert _sync_failed(ad) == []
    assert records.updates == []                                 # a tick never writes the record


def test_r6c_the_record_ops_are_in_the_closed_label_set() -> None:
    calls = set(re.findall(r'_store_error\("(\w+)", "(\w+)"', Path(dir_store.__file__).read_text(encoding="utf-8")))
    assert {("load_keycloak_record", "mongo_absent"), ("load_keycloak_record", "mongo_error"),
            ("save_keycloak_record", "mongo_absent"), ("save_keycloak_record", "mongo_error")} <= calls
    assert {op for op, _ in calls} <= STORE_OPS and {kind for _, kind in calls} <= STORE_KINDS


# --- part 3: the log names the exception type, never its host or port ------------------------------------------

REDIS_DOWN = "Error 111 connecting to redis-master.swg.internal:6379. Connection refused."
MONGO_DOWN = "mongo-1.swg.internal:27017: [Errno 111] Connection refused"


def _no_host_or_port(caplog, *pairs: tuple[str, str]) -> None:  # noqa: ANN001
    text = caplog.text + "".join(repr(r.args) for r in caplog.records)
    for host, port in pairs:
        assert host not in text and f":{port}" not in text, text


@pytest.mark.asyncio
@pytest.mark.parametrize("path", ["redis-copy-write", "mongo-policy-read"])
async def test_r6c_p3_the_store_error_log_has_no_host_or_port(pol, breaker, monkeypatch, caplog, path) -> None:
    async def _refused(*_a, **_k):  # noqa: ANN002, ANN003
        raise redis.exceptions.ConnectionError(REDIS_DOWN)

    with caplog.at_level(logging.DEBUG):
        if path == "redis-copy-write":
            monkeypatch.setattr(pol["redis"], "set", _refused)
            await dir_store.save_policy("global", SyncPolicy.from_dict(NEW))
            assert "directory store save_policy: database error (ConnectionError)" in caplog.text
        else:
            pol["coll"].fail_find = AutoReconnect(MONGO_DOWN)
            with pytest.raises(dir_store.PolicyUnreadable):
                await dir_store.load_policy("global")
            assert "directory store load_policy: database error (AutoReconnect)" in caplog.text
    _no_host_or_port(caplog, ("redis-master.swg.internal", "6379"), ("mongo-1.swg.internal", "27017"))


@pytest.mark.asyncio
@pytest.mark.parametrize("path", ["skip-alert-publish", "policy-not-saved-publish", "keycloak-record-write"])
async def test_r6c_p3_the_round_6_publish_and_record_logs_have_no_host_or_port(ad, monkeypatch, caplog, path) -> None:
    async def _publish_down(*_a, **_k):  # noqa: ANN002, ANN003
        raise redis.exceptions.ConnectionError(REDIS_DOWN)

    with caplog.at_level(logging.DEBUG):
        if path == "skip-alert-publish":
            _collections(ad, monkeypatch, kind=_PolicyWillNotRead)
            monkeypatch.setattr(dsvc, "_publish", _publish_down)
            assert await _tick(monkeypatch, auto=True) is None
            assert "directory periodic failure notification failed (ConnectionError)" in caplog.text
        elif path == "policy-not-saved-publish":
            _collections(ad, monkeypatch, kind=_PolicyWillNotSave)
            monkeypatch.setattr(dsvc, "_publish", _publish_down)
            with pytest.raises(HTTPException) as err:
                await _sync()                                           # a policy change; Mongo refuses it
            assert err.value.detail["code"] == "directory_policy_not_saved"
            assert "directory sync failure notification failed (ConnectionError)" in caplog.text
        else:
            records = _collections(ad, monkeypatch)
            records.fail_update = AutoReconnect(MONGO_DOWN)
            assert (await _sync(selected_group_dns=[])).keycloak_triggered is False
            assert "directory Keycloak trigger pending for global not recorded: AutoReconnect" in caplog.text
    _no_host_or_port(caplog, ("redis-master.swg.internal", "6379"), ("mongo-1.swg.internal", "27017"))
