"""W11 slice 3 (RULING (CTO) W11 FACTS (e), P2): a failed automatic directory sync raises the bell.

With ``DIRECTORY_AUTO_SYNC`` on (the default) the periodic tick calls ``sync_now(auto=True)``. Before this
change ``reconcile_periodic`` logged a refusal at info and returned, so the directory stopped updating with
no bell. The usual cause is the stored bind password being gone (the 502 of ``_load_federation_bind``).

* Every failure of the auto sync publishes ``identity.sync_failed`` active, except the mass-removal hold: it
  publishes ``identity.sync_held`` itself. ``selected_ou_missing`` and SSO off are 409s too, and they bell.
* The detail: an HTTP refusal's text (200 characters, as the drift path) or its dict's ``code``; any other
  error its type only (its text can carry host:port). Never a password, a token or a bind DN.
* An HTTP refusal returns None, as before; any other error is re-raised after the publish (``loop.py`` logs
  it). ``asyncio.CancelledError`` publishes nothing.
* A publish that fails is logged at warning (the type only) and never raised.
* A later good auto sync clears the item (the round 6c rule: no Keycloak failure recorded).
* Round 2 (W11 lead): a path that has already published ``identity.sync_failed`` with its own detail
  (``_fail_incomplete``, ``_fail_over_envelope``, ``_fail_snapshot``, ``_fail_groups_not_saved``, the import
  failure) marks its refusal, and the reconciler publishes nothing over that detail. The mark is set only once
  that publish went through; an unmarked refusal (the 502 of no bind password, SSO off, ...) still gets the
  reconciler's detail.
* ``_resolve_ldap_bind_password``: env, then the Redis copy, never Keycloak's ``bindCredential`` (a pin).
"""

from __future__ import annotations

import asyncio
import logging
from types import SimpleNamespace

import pytest
import redis.exceptions
from fastapi import HTTPException
from prometheus_client import REGISTRY
from pymongo.errors import AutoReconnect

from sidecar.app import admin_keycloak_ldap as ldap_mod
from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app.auth import Identity
from sidecar.app.directory_sync import loop as dir_loop
from sidecar.app.directory_sync import service as dsvc
from sidecar.app.directory_sync import store as dir_store
from sidecar.app.directory_sync.models import InventoryRecord, InventorySnapshot
from sidecar.app.identity import member_index as mi
from sidecar.app.ldap_connect import LDAP_TLS_UNVERIFIED, LDAP_TLS_UNVERIFIED_DETAIL, LdapTlsUnverified
from sidecar.app.notifications import inbox
from sidecar.app.notifications import service as notify_service
from sidecar.app.notifications.channels.prometheus import PrometheusChannel
from sidecar.app.notifications.policy import policy_from_dict
from sidecar.app.notifications.types import ChannelId
from sidecar.tests.conftest import FakeRedis
from sidecar.tests.test_notifications_inbox import FakeColl
from sidecar.tests.test_w8_s3_round2 import BIND_DN, STAFF, _assert_nothing_written, ad  # noqa: F401  (``ad``)
from sidecar.tests.test_w8_s3_round6b import breaker  # noqa: F401  (a fixture)
from sidecar.tests.test_w8_s3_round6c import _collections, _tick

REAL_LOAD_BIND = dsvc._load_federation_bind
REAL_PUBLISH = dsvc._publish
RECONCILER = Identity(tenant_id="global", user_id="directory-reconciler", claims={})
NO_PASSWORD = "LDAP bind password unavailable — re-save LDAP settings with bind password."
SYNC_FAILED_ROW = "evt:identity.sync_failed"
REFUSED = "Error 111 connecting to redis-master:6379. Connection refused."


def _events(ad, name: str) -> list[dict]:  # noqa: ANN001
    return [f for e, f in ad["published"] if e == name]


def _raises(exc: BaseException):  # noqa: ANN202
    async def _call(*_a, **_k):  # noqa: ANN002, ANN003
        raise exc

    return _call


def _keycloak(monkeypatch, how: str = "masked") -> list[str]:  # noqa: ANN001
    """The real ``_load_federation_bind`` against a Keycloak stand-in; env and Redis hold no bind password.
    ``how``: masked (the provider's ``bindCredential`` as Keycloak returns it), sso_off, not_configured,
    unreachable, no_provider. Returns the component reads (so a test can see the bind stage ran)."""
    reads: list[str] = []
    component = {"id": "ldap-1", "providerId": "ldap", "name": "swg-ldap",
                 "config": {"connectionUrl": ["ldap://dc01.corp.example:389"], "bindDn": [BIND_DN],
                            "bindCredential": ["**********"], "usersDn": [STAFF], "startTls": ["false"]}}

    async def _token(_client):  # noqa: ANN001, ANN202
        if how == "unreachable":
            raise ldap_mod.KeycloakUnreachable()
        return "kc-token"

    async def _components(_client, _token):  # noqa: ANN001, ANN202
        reads.append("components")
        return [] if how == "no_provider" else [component]

    monkeypatch.setattr(dsvc, "_load_federation_bind", REAL_LOAD_BIND)
    monkeypatch.setattr(config_mod, "SWG_SSO_ENABLED", how != "sso_off")
    monkeypatch.setattr(config_mod, "LDAP_DIRECTORY_BIND_PASSWORD", "")
    monkeypatch.setattr(dsvc, "_kc_configured", lambda: how != "not_configured")
    monkeypatch.setattr(dsvc, "_master_token", _token)
    monkeypatch.setattr(dsvc, "_list_user_storage_components", _components)
    monkeypatch.setattr(dsvc, "_pick_ldap_component", lambda comps: comps[0] if comps else None)
    return reads


def _refuse(ad, monkeypatch, case: str) -> None:  # noqa: ANN001
    """A refusal after the bind stage (the round 2 directory, or one store write that fails)."""
    if case == "selected_ou_missing":
        ad["dir"].refuse["users"] = ("noSuchObject", 1)
    elif case == "directory_read_incomplete":
        ad["dir"].refuse["users"] = ("busy", 1)
    elif case == "import_failed":
        monkeypatch.setattr(dsvc, "_import_live", _raises(RuntimeError("dc01.corp.example:389 reset the connection")))
    elif case == "tls_unverified":
        monkeypatch.setattr(dsvc, "_import_live", _raises(LdapTlsUnverified()))
    elif case == "snapshot_not_saved":
        monkeypatch.setattr(dir_store, "save_snapshot", _raises(dir_store.SnapshotNotSaved(
            "directory snapshot not saved: database error AutoReconnect")))
    elif case == "over_envelope":
        monkeypatch.setattr(dsvc, "snapshot_bytes", lambda _tenant, _snapshot: mi.ENVELOPE_BYTES + 1)
    elif case == "groups_not_saved":
        monkeypatch.setattr(dir_store, "replace_groups", _raises(RuntimeError("directory groups write refused")))
    else:
        raise AssertionError(case)


# The detail each path publishes itself (its own text, unchanged by round 2).
PATH_DETAIL = {
    "selected_ou_missing": f"paged directory search (users) under {STAFF} stopped after 0 entries: noSuchObject",
    "directory_read_incomplete": f"paged directory search (users) under {STAFF} stopped after 0 entries: busy",
    "import_failed": "dc01.corp.example:389 reset the connection",
    "tls_unverified": LDAP_TLS_UNVERIFIED,
    "snapshot_not_saved": "directory snapshot not saved: database error AutoReconnect",
    "over_envelope": "directory_over_envelope",
    "groups_not_saved": "directory groups write refused",
}


@pytest.fixture
def bell(ad, monkeypatch):  # noqa: ANN001, ANN201, F811
    """The real publish (catalog, ``swg_notification_active``, inbox) into an in-memory inbox collection;
    ``ad["published"]`` still records each call."""
    rows = FakeColl()
    monkeypatch.setattr(inbox, "_coll", lambda: rows)
    monkeypatch.setattr(notify_service, "_SERVICE", notify_service.NotificationService(
        policy=policy_from_dict({"version": 1, "defaults": {"channels": ["prometheus"]}}),
        channels={ChannelId.PROMETHEUS: PrometheusChannel()}))

    async def _publish(event_id, **fields):  # noqa: ANN001, ANN003, ANN202
        ad["published"].append((event_id, dict(fields)))
        await REAL_PUBLISH(event_id, **fields)

    monkeypatch.setattr(dsvc, "_publish", _publish)
    return rows


def _gauge() -> float | None:
    return REGISTRY.get_sample_value(
        "swg_notification_active", {"event_id": "identity.sync_failed", "domain": "identity", "severity": "warning"})


# --- the finding: no bind password, no bell -------------------------------------------------------------------


@pytest.mark.asyncio
async def test_an_auto_tick_with_no_bind_password_raises_sync_failed(ad, monkeypatch) -> None:  # noqa: F811
    """Env empty, no Redis copy, Keycloak masked: the 502 the admin sees on Sync now, now on the bell too."""
    reads = _keycloak(monkeypatch)
    assert await _tick(monkeypatch, auto=True) is None
    assert reads == ["components"]                               # the real bind stage ran and refused
    assert ad["published"] == [("identity.sync_failed", {"active": True, "detail": NO_PASSWORD})]
    assert ad["dir"].calls == []                                 # no directory read, no bind attempted
    _assert_nothing_written(ad)


@pytest.mark.asyncio
@pytest.mark.parametrize(("how", "code", "want"), [
    ("masked", 502, NO_PASSWORD),
    ("sso_off", 409, ldap_mod.SSO_OFF_DETAIL),                   # a 409 that is not the hold
    ("not_configured", 503, "Keycloak admin not configured"),
    ("unreachable", 503, ldap_mod.KEYCLOAK_UNREACHABLE_DETAIL),
    ("no_provider", 404, "No LDAP user storage provider found for this realm."),
])
async def test_every_bind_stage_refusal_bells_with_its_text(ad, monkeypatch, how, code, want) -> None:  # noqa: F811
    _keycloak(monkeypatch, how)
    with pytest.raises(HTTPException) as err:                    # the refusal as sync_now gives it (control)
        await dsvc.sync_now(RECONCILER, auto=True)
    assert (err.value.status_code, err.value.detail) == (code, want) and len(want) <= 200
    assert ad["published"] == []                                 # sync_now itself raises no bell for these
    assert await _tick(monkeypatch, auto=True) is None
    assert ad["published"] == [("identity.sync_failed", {"active": True, "detail": want})]


@pytest.mark.asyncio
@pytest.mark.parametrize(("case", "code", "detail"), [
    ("selected_ou_missing", 409, {"code": "selected_ou_missing", "dn": STAFF,  # a 409 that is not the hold
                                  "message": f"A selected OU no longer exists: {STAFF}"}),
    ("directory_read_incomplete", 502, None),
    ("import_failed", 502, "Could not import directory objects from the selected OUs."),
    ("tls_unverified", 502, LDAP_TLS_UNVERIFIED_DETAIL),
    ("snapshot_not_saved", 503, None),
    ("over_envelope", 507, None),
    ("groups_not_saved", 503, None),
])
async def test_every_read_or_save_refusal_bells_once_with_its_paths_detail(ad, monkeypatch, case, code, detail) -> None:  # noqa: F811
    """Each of these paths publishes ``identity.sync_failed`` itself; round 2: the tick adds no second publish
    over that detail (the bell is the path's own)."""
    _refuse(ad, monkeypatch, case)
    with pytest.raises(HTTPException) as err:                    # control: the refusal sync_now gives
        await dsvc.sync_now(RECONCILER, auto=True)
    assert err.value.status_code == code and (detail is None or err.value.detail == detail)
    ad["published"].clear()
    assert await _tick(monkeypatch, auto=True) is None
    assert _events(ad, "identity.sync_failed") == [{"active": True, "detail": PATH_DETAIL[case]}]
    assert _events(ad, "identity.sync_held") == []
    assert all(BIND_DN not in str(f) for _, f in ad["published"])


# --- the hold is not a failure --------------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_the_mass_removal_hold_raises_sync_held_and_not_sync_failed(ad, monkeypatch) -> None:  # noqa: F811
    previous = [InventoryRecord(object_guid="u-alice", kind="user", name="alice", ou_dn=STAFF, last_seen="t",
                                samaccountname="alice")]
    previous += [InventoryRecord(object_guid=f"u-gone{i}", kind="user", name=f"gone{i}", ou_dn=STAFF,
                                 last_seen="t", samaccountname=f"gone{i}") for i in range(10)]
    dir_store._memory_snapshot["global"] = InventorySnapshot(
        users=previous, synced_at="2026-12-23T00:00:00Z", selected_ou_dns=[STAFF]).to_dict()
    with pytest.raises(HTTPException) as err:                    # the hold as sync_now gives it: unchanged
        await dsvc.sync_now(RECONCILER, auto=True)
    assert err.value.status_code == 409
    assert err.value.detail == "Sync held: it would remove 10 of 11 users. Review, then Sync now."
    ad["published"].clear()
    assert await _tick(monkeypatch, auto=True) is None
    assert ad["published"] == [("identity.sync_held", {"active": True, "removed_users": 10, "previous_users": 11})]


# --- the detail is short and safe -----------------------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize(("detail", "want"), [
    ("x" * 300, "x" * 200),
    ({"code": "directory_groups_not_saved", "message": "Could not save the directory groups."},
     "directory_groups_not_saved"),
    ({"dn": BIND_DN, "message": f"bind as {BIND_DN} refused"}, "HTTP 503"),  # no code: the status, never the DN
    (["a", BIND_DN], "HTTP 503"),
], ids=["long-text", "dict-code", "dict-no-code", "list"])
async def test_the_detail_is_the_text_or_the_code(ad, monkeypatch, detail, want) -> None:  # noqa: F811
    monkeypatch.setattr(dsvc, "sync_now", _raises(HTTPException(status_code=503, detail=detail)))
    assert await _tick(monkeypatch, auto=True) is None
    assert ad["published"] == [("identity.sync_failed", {"active": True, "detail": want})]


# --- any other error: bell, then re-raise; cancelled: nothing --------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize("error", [AutoReconnect("mongo-a:27017: connection refused"), RuntimeError("boom")],
                         ids=["database-error", "runtime-error"])
async def test_any_other_error_bells_then_propagates(ad, monkeypatch, error) -> None:  # noqa: F811
    monkeypatch.setattr(dir_store, "list_groups", _raises(error))  # inside sync_now, before any read
    with pytest.raises(type(error)) as err:
        await _tick(monkeypatch, auto=True)
    assert err.value is error
    assert ad["published"] == [("identity.sync_failed", {"active": True, "detail": type(error).__name__})]


@pytest.mark.asyncio
async def test_a_cancelled_tick_publishes_nothing(ad, monkeypatch) -> None:  # noqa: F811
    monkeypatch.setattr(dir_store, "list_groups", _raises(asyncio.CancelledError()))
    with pytest.raises(asyncio.CancelledError):
        await _tick(monkeypatch, auto=True)
    assert ad["published"] == []


@pytest.mark.asyncio
async def test_the_loop_still_logs_an_error_the_tick_re_raises(ad, monkeypatch, caplog) -> None:  # noqa: F811
    monkeypatch.setattr(config_mod, "DIRECTORY_AUTO_SYNC", True)
    monkeypatch.setattr(dir_store, "list_groups", _raises(RuntimeError("boom")))
    stop = asyncio.Event()
    sleeps: list[float] = []

    async def _sleep(seconds):  # noqa: ANN001, ANN202
        sleeps.append(seconds)
        if len(sleeps) == 2:                                     # one tick ran: stop before the next
            stop.set()

    monkeypatch.setattr(database_mod, "shutdown_event", stop)
    monkeypatch.setattr(dir_loop, "asyncio", SimpleNamespace(sleep=_sleep, CancelledError=asyncio.CancelledError))
    with caplog.at_level(logging.WARNING, logger=dir_loop.logger.name):
        await asyncio.wait_for(dir_loop._directory_drift_loop(), timeout=5)
    assert len(sleeps) == 2
    logged = [r for r in caplog.records if r.getMessage() == "directory periodic reconcile failed"]
    assert len(logged) == 1 and isinstance(logged[0].exc_info[1], RuntimeError)
    assert ad["published"] == [("identity.sync_failed", {"active": True, "detail": "RuntimeError"})]


# --- a publish that fails changes nothing ---------------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize("failure", ["http", "other"])
async def test_a_publish_that_fails_does_not_change_the_tick(ad, monkeypatch, caplog, failure) -> None:  # noqa: F811
    attempts: list[tuple[str, dict]] = []

    async def _publish(event_id, **fields):  # noqa: ANN001, ANN003, ANN202
        attempts.append((event_id, fields))
        raise redis.exceptions.ConnectionError(REFUSED)

    monkeypatch.setattr(dsvc, "_publish", _publish)
    error = AutoReconnect("mongo-a:27017: connection refused")
    if failure == "http":
        _keycloak(monkeypatch)                                   # the 502: no bind password
    else:
        monkeypatch.setattr(dir_store, "list_groups", _raises(error))
    with caplog.at_level(logging.WARNING, logger=dsvc.logger.name):
        if failure == "http":
            assert await _tick(monkeypatch, auto=True) is None
        else:
            with pytest.raises(AutoReconnect) as err:
                await _tick(monkeypatch, auto=True)
            assert err.value is error                            # the sync's error, not the publish's
    want = NO_PASSWORD if failure == "http" else "AutoReconnect"
    assert attempts == [("identity.sync_failed", {"active": True, "detail": want})]
    assert "directory auto sync failure notification failed (ConnectionError)" in caplog.text
    assert "redis-master:6379" not in caplog.text


# --- the bell itself: one row, cleared by a later good auto tick ----------------------------------------------


@pytest.mark.asyncio
async def test_a_later_good_auto_tick_clears_sync_failed(ad, bell, monkeypatch) -> None:  # noqa: F811
    records = _collections(ad, monkeypatch)                      # the Keycloak trigger record: nothing recorded
    _keycloak(monkeypatch)
    assert await _tick(monkeypatch, auto=True) is None
    row = bell.docs[SYNC_FAILED_ROW]
    assert (row["state"], row["count"], row["category"]) == ("open", 1, "identity")
    assert row["summary"] == f"Directory sync failed: {NO_PASSWORD}"
    assert (row["title"], row["what_to_do"]) == inbox.guidance("identity.sync_failed", row["summary"])
    assert _gauge() == 1.0

    monkeypatch.setattr(config_mod, "LDAP_DIRECTORY_BIND_PASSWORD", "fixture-not-a-secret")  # re-saved
    ad["published"].clear()
    result = await _tick(monkeypatch, auto=True)
    assert result is not None and result.users_imported == 2 and result.keycloak_triggered is False
    assert records.docs == {}                                    # an auto tick never runs the trigger
    assert _events(ad, "identity.sync_failed") == [{"active": False, "detail": "sync_ok"}]
    assert bell.docs[SYNC_FAILED_ROW]["state"] == inbox.RESOLVED
    assert [k for k in bell.docs if k.endswith("identity.sync_failed")] == [SYNC_FAILED_ROW] and _gauge() == 0.0


@pytest.mark.asyncio
@pytest.mark.parametrize("case", ["selected_ou_missing", "directory_read_incomplete", "snapshot_not_saved",
                                  "import_failed", "no_bind_password"])
async def test_an_auto_tick_leaves_the_detail_its_path_wrote(ad, bell, monkeypatch, case) -> None:  # noqa: F811
    """Round 2 (W11 lead): the item keeps the detail the failure path wrote (one publish, one open row counted
    once). Control: the unmarked 502 (no bind password) gets the reconciler's detail."""
    if case == "no_bind_password":
        _keycloak(monkeypatch)
        want = NO_PASSWORD
    else:
        _refuse(ad, monkeypatch, case)
        want = PATH_DETAIL[case]
    assert await _tick(monkeypatch, auto=True) is None
    assert _events(ad, "identity.sync_failed") == [{"active": True, "detail": want}]
    assert [k for k in bell.docs if k.endswith("identity.sync_failed")] == [SYNC_FAILED_ROW]
    row = bell.docs[SYNC_FAILED_ROW]
    assert (row["state"], row["count"], row["summary"]) == ("open", 1, f"Directory sync failed: {want}")


@pytest.mark.asyncio
@pytest.mark.parametrize(("mark", "bells"), [(True, False), (False, True), (None, True)],
                         ids=["marked", "marked-false", "unmarked"])
async def test_only_a_refusal_whose_path_published_is_not_published_again(ad, monkeypatch, mark, bells) -> None:  # noqa: F811
    err = HTTPException(status_code=503, detail={"code": "directory_snapshot_not_saved"})
    if mark is not None:
        err.sync_failed_published = mark
    monkeypatch.setattr(dsvc, "sync_now", _raises(err))
    assert await _tick(monkeypatch, auto=True) is None
    want = [("identity.sync_failed", {"active": True, "detail": "directory_snapshot_not_saved"})]
    assert ad["published"] == (want if bells else [])


@pytest.mark.asyncio
@pytest.mark.parametrize(("case", "code"), [("selected_ou_missing", "selected_ou_missing"),
                                            ("snapshot_not_saved", "directory_snapshot_not_saved")])
async def test_a_path_whose_own_publish_failed_still_bells(ad, monkeypatch, case, code) -> None:  # noqa: F811
    """The mark is set only once the path's publish went through. When it failed, the reconciler publishes (its
    coarser detail), so the failure is never left without a bell."""
    _refuse(ad, monkeypatch, case)
    calls: list[tuple[str, dict]] = []

    async def _publish(event_id, **fields):  # noqa: ANN001, ANN003, ANN202
        calls.append((event_id, dict(fields)))
        if len(calls) == 1:
            raise redis.exceptions.ConnectionError(REFUSED)

    monkeypatch.setattr(dsvc, "_publish", _publish)
    assert await _tick(monkeypatch, auto=True) is None
    assert calls == [("identity.sync_failed", {"active": True, "detail": PATH_DETAIL[case]}),
                     ("identity.sync_failed", {"active": True, "detail": code})]


# --- _resolve_ldap_bind_password: env, then the Redis copy; never Keycloak's value (a pin) ---------------------


@pytest.mark.asyncio
@pytest.mark.parametrize("redis_state", ["no-redis", "no-copy"])
@pytest.mark.parametrize("credential", [
    ["**********"], "**********", "***masked", ["plain-not-a-secret"], "plain-not-a-secret",
    ["${vault.ldap_bind}"], "${vault.x}", "", None,
], ids=["masked-list", "masked", "masked-prefix", "plain-list", "plain", "vault-list", "vault", "empty", "absent"])
async def test_resolve_bind_password_never_returns_keycloaks_value(
        monkeypatch, breaker, redis_state, credential) -> None:  # noqa: F811
    monkeypatch.setattr(breaker, "state", breaker.CLOSED)
    monkeypatch.setattr(config_mod, "LDAP_DIRECTORY_BIND_PASSWORD", "")
    monkeypatch.setattr(database_mod, "redis_client", None if redis_state == "no-redis" else FakeRedis())
    cfg = {} if credential is None else {"bindCredential": credential}
    assert await ldap_mod._resolve_ldap_bind_password(cfg) == ""


@pytest.mark.asyncio
async def test_resolve_bind_password_reads_env_then_the_redis_copy(monkeypatch, breaker) -> None:  # noqa: F811
    """Control for the pin above: the two sources it does read still answer."""
    monkeypatch.setattr(breaker, "state", breaker.CLOSED)
    cache = FakeRedis()
    cache.kv[ldap_mod._ldap_bind_redis_key()] = "redis-copy-not-a-secret"
    monkeypatch.setattr(database_mod, "redis_client", cache)
    monkeypatch.setattr(config_mod, "LDAP_DIRECTORY_BIND_PASSWORD", "")
    cfg = {"bindCredential": ["keycloak-value-not-used"]}
    assert await ldap_mod._resolve_ldap_bind_password(cfg) == "redis-copy-not-a-secret"
    monkeypatch.setattr(config_mod, "LDAP_DIRECTORY_BIND_PASSWORD", "env-not-a-secret")
    assert await ldap_mod._resolve_ldap_bind_password(cfg) == "env-not-a-secret"
