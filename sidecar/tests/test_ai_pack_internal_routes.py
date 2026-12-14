"""The sidecar's internal endpoint for the ai-guard: auth, gate, shapes, no prompt text."""

from __future__ import annotations

import copy
from unittest.mock import AsyncMock

import httpx
import pytest
from fastapi import FastAPI

from sidecar.app import config, database
from sidecar.app.ai_pack import gate, internal_routes, policy_store

P = "/internal/ai-guard"
TOKEN = "t" * 40
GOOD = {"X-SWG-Internal-Token": TOKEN}


def _tok(v: str) -> dict[str, str]:
    return {"X-SWG-Internal-Token": v}


EVENT_BLOCK_CARD = {
    "id": "6f1c7d0e-2b7e-4c57-9c35-0d1f0a7b9a11",
    "ts": 1795800000.5,
    "app": "chatgpt",
    "app_class": "chat",
    "level": "universal",
    "client_ip": "10.0.0.7",
    "identity": {"source": "agent", "hostname": "PC-FIN-07", "os_user": "k.amrani", "device_id": "dev-1"},
    "decision": "block",
    "mode": "enforce",
    "reason": "card_number",
    "detectors": [{"type": "card", "certainty": "near_certain", "count": 1}],
    "masked_samples": ["4111********1111"],
    "reader_version": "1",
    "latency_ms": 12.5,
    "dest_host": "chatgpt.com",
    "content_length": 512,
}


class FakeColl:
    def __init__(self):
        self.docs: dict[tuple, dict] = {}

    async def update_one(self, flt, upd, upsert=False):
        key = (flt["day"], flt["app"])
        doc = self.docs.setdefault(key, dict(flt)) if upsert else self.docs[key]
        for k, v in upd["$inc"].items():
            doc[k] = doc.get(k, 0) + v

    async def find_one(self, flt):
        return self.docs.get((flt["day"], flt["app"]))


class NoPolicyDoc:
    async def find_one(self, flt):
        return None


class Mongo:
    def __init__(self):
        from sidecar.tests.test_ai_chain import Coll, Meta

        self.ai_usage_daily = FakeColl()
        self.ai_event_chain, self.ai_event_chain_meta, self.ai_chain_checkpoints = Coll(), Meta(), Coll()
        self.ai_guard_policy = NoPolicyDoc()  # the real read path: no stored document


@pytest.fixture
def mongo(monkeypatch):
    m = Mongo()
    policy_store._cache = None
    monkeypatch.setattr(database, "authenticated_collection", lambda name: getattr(m, name))
    return m


class FakeEvents:
    """dlp_events stand-in: insert_one + find(...).to_list."""

    def __init__(self):
        self.docs: list[dict] = []

    async def insert_one(self, doc):
        self.docs.append(doc)

    def find(self, flt, proj=None):
        ids = set(flt["correlation_id"]["$in"])
        hits = [d for d in self.docs if d["channel"] == flt["channel"] and d["correlation_id"] in ids]

        class _C:
            async def to_list(self, length=None):
                return hits

        return _C()


@pytest.fixture
def events_coll(monkeypatch):
    c = FakeEvents()
    monkeypatch.setattr(database, "dlp_events_collection", c)
    return c


@pytest.fixture
def settle_spy(monkeypatch, events_coll):
    spy = AsyncMock()
    monkeypatch.setattr(internal_routes, "settle_dlp_event", spy)
    monkeypatch.setattr(internal_routes, "get_active_lic_id", AsyncMock(return_value="lic-1"))
    return spy


def _app() -> FastAPI:
    a = FastAPI()
    a.include_router(internal_routes.router)
    return a


def _http(app) -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t")


@pytest.fixture
async def client(monkeypatch, mongo):
    monkeypatch.setattr(config, "AI_GUARD_INTERNAL_TOKEN", TOKEN)
    monkeypatch.setattr(gate, "ai_guard_available", lambda: True)
    async with _http(_app()) as c:
        yield c


@pytest.fixture
async def client_off(monkeypatch, mongo):
    monkeypatch.setattr(config, "AI_GUARD_INTERNAL_TOKEN", TOKEN)
    monkeypatch.setattr(gate, "ai_guard_available", lambda: False)
    async with _http(_app()) as c:
        yield c


async def test_no_token_is_401(client):
    assert (await client.get(P + "/policy")).status_code == 401


async def test_wrong_token_is_401(client):
    assert (await client.get(P + "/policy", headers=_tok("x" * 40))).status_code == 401


async def test_module_off_is_409(client_off):
    assert (await client_off.get(P + "/policy", headers=GOOD)).status_code == 409


async def test_token_is_checked_before_the_module_gate(client_off):
    assert (await client_off.get(P + "/policy")).status_code == 401


@pytest.mark.parametrize("value", ["", "short", "change-me", "__SET_ME__" + "x" * 40])
async def test_unset_or_invalid_token_config_is_503(monkeypatch, mongo, value):
    monkeypatch.setattr(config, "AI_GUARD_INTERNAL_TOKEN", value)
    monkeypatch.setattr(gate, "ai_guard_available", lambda: True)
    async with _http(_app()) as c:
        for r in (
            await c.get(P + "/policy", headers=GOOD),
            await c.post(P + "/events", headers=GOOD, json={"events": []}),
            await c.get(P + "/policy"),
        ):
            assert r.status_code == 503


async def test_policy_shape(client):
    body = (await client.get(P + "/policy", headers=GOOD)).json()
    assert body["enabled"] is True and body["cannot_check"] == "block" and body["body_cap_bytes"] == 1048576
    assert len(body["version"]) == 12 and {"id", "class", "hosts", "mode", "fail_mode"} <= set(body["apps"][0])
    # Policy JSON v2 (Plan 5) adds these three; the Plan 1 five are unchanged.
    assert set(body["apps"][0]) == {"id", "class", "hosts", "mode", "fail_mode", "warn_level", "cannot_check", "actions"}


async def test_policy_version_is_stable(client):
    a = (await client.get(P + "/policy", headers=GOOD)).json()["version"]
    b = (await client.get(P + "/policy", headers=GOOD)).json()["version"]
    assert a == b


async def test_event_is_stored_as_ai_prompt(client, settle_spy):
    r = await client.post(P + "/events", headers=GOOD, json={"events": [EVENT_BLOCK_CARD]})
    assert r.json() == {"stored": 1, "skipped": 0}
    kw = settle_spy.call_args.kwargs
    assert kw["channel"] == "ai_prompt" and kw["verdict"] == "block" and kw["scan_path"] == "ai_guard"
    assert kw["user_id"] == "PC-FIN-07\\k.amrani" and kw["triggered_rule"] == "card_number"
    assert kw["risk_action"] == "block" and kw["lic_id"] == "lic-1"
    assert kw["extra"]["app"] == "chatgpt" and kw["extra"]["level"] == "universal"


async def test_record_event_from_ip_identity(client, settle_spy):
    ev = copy.deepcopy(EVENT_BLOCK_CARD)
    ev.update(decision="record", identity={"source": "ip", "hostname": "", "os_user": "", "device_id": ""})
    assert (await client.post(P + "/events", headers=GOOD, json={"events": [ev]})).json() == {"stored": 1, "skipped": 0}
    kw = settle_spy.call_args.kwargs
    assert kw["risk_action"] == "alert" and kw["user_id"] == "ip:10.0.0.7"


async def test_same_batch_twice_is_stored_once(client, monkeypatch, events_coll):
    monkeypatch.setattr(internal_routes, "get_active_lic_id", AsyncMock(return_value="lic-1"))
    e2 = {**EVENT_BLOCK_CARD, "id": "7f1c7d0e-2b7e-4c57-9c35-0d1f0a7b9a22"}
    batch = {"events": [EVENT_BLOCK_CARD, e2, e2]}
    first = (await client.post(P + "/events", headers=GOOD, json=batch)).json()
    assert first == {"stored": 2, "skipped": 1}
    second = (await client.post(P + "/events", headers=GOOD, json=batch)).json()
    assert second == {"stored": 0, "skipped": 3}
    assert len(events_coll.docs) == 2
    assert {d["correlation_id"] for d in events_coll.docs} == {EVENT_BLOCK_CARD["id"], e2["id"]}


def _store_into(events_coll):
    async def settle(**kw):
        events_coll.docs.append({"channel": kw["channel"], "correlation_id": kw["correlation_id"]})

    return settle


async def test_drill_events_go_to_the_chain_only(client, mongo, monkeypatch, events_coll):
    monkeypatch.setattr(internal_routes, "settle_dlp_event", _store_into(events_coll))
    monkeypatch.setattr(internal_routes, "get_active_lic_id", AsyncMock(return_value="lic-1"))
    r = await client.post(P + "/events", headers=GOOD, json={"events": [{**EVENT_BLOCK_CARD, "drill": True}]})
    assert r.status_code == 200 and r.json() == {"stored": 0, "skipped": 0}
    assert len(mongo.ai_event_chain.rows) == 1 and mongo.ai_event_chain.rows[0]["event"]["drill"] is True
    assert events_coll.docs == []


async def test_a_chain_failure_stores_nothing_and_a_retry_stores_once(client, mongo, monkeypatch, events_coll):
    monkeypatch.setattr(internal_routes, "settle_dlp_event", _store_into(events_coll))
    monkeypatch.setattr(internal_routes, "get_active_lic_id", AsyncMock(return_value="lic-1"))
    real = internal_routes.ai_chain.append_events
    calls = []

    async def flaky(evs):
        calls.append(1)
        if len(calls) == 1:
            raise ConnectionError("down")
        return await real(evs)

    monkeypatch.setattr(internal_routes.ai_chain, "append_events", flaky)
    body = {"events": [EVENT_BLOCK_CARD]}
    assert (await client.post(P + "/events", headers=GOOD, json=body)).status_code == 503
    assert mongo.ai_event_chain.rows == [] and events_coll.docs == []
    assert (await client.post(P + "/events", headers=GOOD, json=body)).json() == {"stored": 1, "skipped": 0}
    assert len(mongo.ai_event_chain.rows) == 1 and len(events_coll.docs) == 1
    # a retry of the same batch after a full success changes nothing
    assert (await client.post(P + "/events", headers=GOOD, json=body)).json() == {"stored": 0, "skipped": 1}
    assert len(mongo.ai_event_chain.rows) == 1 and len(events_coll.docs) == 1


async def test_a_retry_after_a_partial_dlp_write_does_not_duplicate(client, mongo, monkeypatch, events_coll):
    """Chain done, dlp_events write died: the retry skips the chained row and stores the missing dlp row once."""
    monkeypatch.setattr(internal_routes, "get_active_lic_id", AsyncMock(return_value="lic-1"))
    monkeypatch.setattr(internal_routes, "settle_dlp_event", AsyncMock(side_effect=ConnectionError("down")))
    body = {"events": [EVENT_BLOCK_CARD]}
    assert (await client.post(P + "/events", headers=GOOD, json=body)).status_code == 503
    assert len(mongo.ai_event_chain.rows) == 1
    monkeypatch.setattr(internal_routes, "settle_dlp_event", _store_into(events_coll))
    assert (await client.post(P + "/events", headers=GOOD, json=body)).json() == {"stored": 1, "skipped": 0}
    assert len(mongo.ai_event_chain.rows) == 1 and len(events_coll.docs) == 1


async def test_level_none_is_valid_and_other_is_422(client, settle_spy):
    ok = {**EVENT_BLOCK_CARD, "level": "none"}
    assert (await client.post(P + "/events", headers=GOOD, json={"events": [ok]})).status_code == 200
    bad = {**EVENT_BLOCK_CARD, "level": "other"}
    assert (await client.post(P + "/events", headers=GOOD, json={"events": [bad]})).status_code == 422


@pytest.mark.parametrize("extra", [{"prompt": "x"}, {"text": "x"}, {"body": "x"}])
async def test_prompt_text_cannot_be_sent(client, extra):
    assert (await client.post(P + "/events", headers=GOOD, json={"events": [{**EVENT_BLOCK_CARD, **extra}]})).status_code == 422


async def test_identity_cannot_carry_extra_fields(client):
    ev = copy.deepcopy(EVENT_BLOCK_CARD)
    ev["identity"]["prompt"] = "x"
    assert (await client.post(P + "/events", headers=GOOD, json={"events": [ev]})).status_code == 422


async def test_long_masked_sample_is_refused(client):
    bad = {**EVENT_BLOCK_CARD, "masked_samples": ["x" * 121]}
    assert (await client.post(P + "/events", headers=GOOD, json={"events": [bad]})).status_code == 422


async def test_too_many_masked_samples_refused(client):
    bad = {**EVENT_BLOCK_CARD, "masked_samples": ["x"] * 6}
    assert (await client.post(P + "/events", headers=GOOD, json={"events": [bad]})).status_code == 422


async def test_more_than_200_events_refused(client, settle_spy):
    r = await client.post(P + "/events", headers=GOOD, json={"events": [EVENT_BLOCK_CARD] * 201})
    assert r.status_code == 422


async def test_counters_add_up(client, mongo):
    for _ in range(2):
        r = await client.post(P + "/counters", headers=GOOD, json={"day": "2026-11-27", "counts": [{"app": "chatgpt", "checked": 3, "blocked": 1, "recorded": 0, "cannot_check": 0, "upload_unchecked": 0}]})
        assert r.status_code == 200
    doc = await mongo.ai_usage_daily.find_one({"day": "2026-11-27", "app": "chatgpt"})
    assert doc["checked"] == 6 and doc["blocked"] == 2


@pytest.mark.parametrize(
    "patch",
    [
        {"day": "27-11-2026"},
        {"day": "2026-13-45"},
        {"counts": [{"app": "a", "checked": -1, "blocked": 0, "recorded": 0, "cannot_check": 0, "upload_unchecked": 0}]},
        {"counts": [{"app": "a", "checked": 10_000_001, "blocked": 0, "recorded": 0, "cannot_check": 0, "upload_unchecked": 0}]},
        {"counts": [{"app": "a", "checked": 1, "blocked": 0, "recorded": 0, "cannot_check": 0, "upload_unchecked": 0, "x": 1}]},
        {"counts": [{"app": "a", "checked": 0, "blocked": 0, "recorded": 0, "cannot_check": 0, "upload_unchecked": 0}] * 201},
    ],
)
async def test_bad_counters_refused(client, patch):
    body = {"day": "2026-11-27", "counts": [], **patch}
    assert (await client.post(P + "/counters", headers=GOOD, json=body)).status_code == 422


async def test_heartbeat_is_stored_with_ttl(client, monkeypatch):
    calls = []

    class R:
        async def set(self, key, value, ex=None, nx=False):
            calls.append((key, value, ex))

    monkeypatch.setattr(database, "redis_client", R())
    body = {"workers": 2, "serving": 2, "policy_version": "abc123abc123", "isolation": {"ok": True, "checked_at": 1.5, "failures": []}}
    r = await client.post(P + "/heartbeat", headers=GOOD, json=body)
    assert r.status_code == 200
    key, value, ex = calls[0]
    assert key == "swg:ai_guard:heartbeat" and ex == 180
    import json
    assert json.loads(value)["workers"] == 2


async def test_heartbeat_needs_serving(client):
    body = {"workers": 2, "policy_version": "v", "isolation": {"ok": True, "checked_at": 1.5, "failures": []}}
    assert (await client.post(P + "/heartbeat", headers=GOOD, json=body)).status_code == 422


async def test_heartbeat_rejects_extra_fields(client):
    body = {"workers": 2, "serving": 2, "policy_version": "v", "isolation": {"ok": True, "checked_at": 1.5, "failures": []}, "x": 1}
    assert (await client.post(P + "/heartbeat", headers=GOOD, json=body)).status_code == 422


def test_not_served_on_the_data_plane_ports(monkeypatch):
    from fastapi.testclient import TestClient

    from sidecar.app import main as app_main
    from sidecar.tests.test_resilience import _patch_resilience_lifespan

    _patch_resilience_lifespan(monkeypatch)
    monkeypatch.setattr(config, "SIDECAR_DATA_PLANE_PORT", 80)
    monkeypatch.setattr(config, "AI_GUARD_INTERNAL_TOKEN", TOKEN)
    monkeypatch.setattr(gate, "ai_guard_available", lambda: True)
    with TestClient(app_main.app) as c:
        assert c.get(P + "/policy", headers=GOOD).status_code in (403, 404)


def test_router_is_registered_in_the_app():
    from sidecar.app import main as app_main

    paths = {getattr(r, "path", "") for _g, rt in app_main.ROUTER_GROUPS for r in rt.routes}
    assert {P + "/policy", P + "/events", P + "/counters", P + "/heartbeat"} <= paths


_BAD = "ma carte 4111"


def _nested(path, value):
    ev = copy.deepcopy(EVENT_BLOCK_CARD)
    if path == "detector.type":
        ev["detectors"][0]["type"] = value
    elif path == "detector.certainty":
        ev["detectors"][0]["certainty"] = value
    else:
        ev[path] = value
    return ev


@pytest.mark.parametrize(
    "path,value",
    [
        ("reason", _BAD),
        ("app", _BAD),
        ("detector.type", _BAD),
        ("detector.certainty", _BAD),
        ("reader_version", _BAD),
        ("dest_host", _BAD),
        ("client_ip", _BAD),
        ("content_length", 2**70),
        ("latency_ms", 10**9),
        ("ts", 1e12),
    ],
)
async def test_free_text_and_unbounded_fields_refused(client, path, value):
    r = await client.post(P + "/events", headers=GOOD, json={"events": [_nested(path, value)]})
    assert r.status_code == 422


async def test_counter_app_name_is_constrained(client):
    row = {"app": _BAD, "checked": 1, "blocked": 0, "recorded": 0, "cannot_check": 0, "upload_unchecked": 0}
    assert (await client.post(P + "/counters", headers=GOOD, json={"day": "2026-11-27", "counts": [row]})).status_code == 422


@pytest.mark.parametrize("patch", [{"workers": 0}, {"workers": 65}, {"serving": -1}, {"serving": 65}, {"serving": None},
                                   {"isolation": {"ok": True, "checked_at": 1e12, "failures": []}}])
async def test_heartbeat_bounds(client, patch):
    body = {"workers": 2, "serving": 2, "policy_version": "v", "isolation": {"ok": True, "checked_at": 1.5, "failures": []}, **patch}
    assert (await client.post(P + "/heartbeat", headers=GOOD, json=body)).status_code == 422


async def test_policy_is_503_when_the_store_is_unreadable(client, monkeypatch, caplog):
    class Boom:
        async def find_one(self, flt):
            raise RuntimeError("mongo down")

    monkeypatch.setattr(database, "authenticated_collection", lambda name: Boom())
    with caplog.at_level("WARNING"):
        r = await client.get(P + "/policy", headers=GOOD)
    assert r.status_code == 503
    assert not any(rec.exc_info for rec in caplog.records)


# ---- Plan 5 Task 5: preview and exception events (made-up rule and exception ids)
PREVIEW = {**EVENT_BLOCK_CARD, "id": "8f1c7d0e-2b7e-4c57-9c35-0d1f0a7b9a33", "decision": "allow", "mode": "preview",
           "reason": "custom_rule", "would": "block", "rules": ["kw_0a1b2c3d"],
           "detectors": [{"type": "keyword", "certainty": "near_certain", "count": 1}],
           "masked_samples": ["note: le Projet Atlas avance"], "exception": None, "drill": False,
           "rules_block": ["kw_0a1b2c3d"], "rules_record": []}


async def test_allow_needs_preview_or_an_exception(client, settle_spy):
    for bad in ({**PREVIEW, "mode": "enforce"}, {**EVENT_BLOCK_CARD, "decision": "allow"},
                {**PREVIEW, "decision": "record"}, {**PREVIEW, "would": None}):
        r = await client.post(P + "/events", headers=GOOD, json={"events": [bad]})
        assert r.status_code == 422, bad
    ok = {**EVENT_BLOCK_CARD, "decision": "allow", "exception": "ex_0a1b2c3d", "reason": "classification"}
    assert (await client.post(P + "/events", headers=GOOD, json={"events": [ok]})).status_code == 200
    assert settle_spy.call_args.kwargs["risk_action"] == "exception"


async def test_a_preview_event_is_stored_as_preview(client, settle_spy):
    assert (await client.post(P + "/events", headers=GOOD, json={"events": [PREVIEW]})).json() == {"stored": 1, "skipped": 0}
    kw = settle_spy.call_args.kwargs
    assert kw["risk_action"] == "preview" and kw["verdict"] == "allow" and kw["triggered_rule"] == "custom_rule"
    assert kw["extra"]["rules"] == ["kw_0a1b2c3d"] and kw["extra"]["would"] == "block"
    assert kw["extra"]["mode"] == "preview" and kw["extra"]["exception"] is None
    assert (kw["extra"]["rules_block"], kw["extra"]["rules_record"]) == (["kw_0a1b2c3d"], [])


def test_plan_1_shaped_events_still_validate():
    ev = internal_routes.Event.model_validate(EVENT_BLOCK_CARD)
    assert (ev.mode, ev.would, ev.rules, ev.exception, ev.drill) == ("enforce", None, [], None, False)
    assert (ev.rules_block, ev.rules_record) == ([], [])
    no_own = {k: v for k, v in PREVIEW.items() if k not in ("rules_block", "rules_record")}   # the first Task 5 shape
    assert internal_routes.Event.model_validate(no_own).rules_block == []
    no_mode = {k: v for k, v in EVENT_BLOCK_CARD.items() if k != "mode"}
    assert internal_routes.Event.model_validate(no_mode).mode == "enforce"


_17 = [f"kw_{i:08x}" for i in range(17)]


@pytest.mark.parametrize("patch", [{"rules": ["kw_0A1B2C3D"]}, {"rules": ["projet atlas"]}, {"rules": ["kw_0a1b2c3d"] * 17},
                                   {"exception": "ex_xyz"}, {"would": "allow"}, {"mode": "other"}, {"drill": "yes"},
                                   {"rules_block": ["kw_ffffffff"]}, {"rules_record": ["kw_ffffffff"], "rules_block": []},
                                   {"rules_block": ["extra.rules"]}, {"rules_block": ["kw_0A1B2C3D"]},
                                   {"rules": _17[:16], "rules_block": _17}, {"rules_record": ["kw_0a1b2c3d"]},
                                   {"rules_block": "kw_0a1b2c3d"}])
async def test_new_fields_are_bounded(client, patch):
    assert (await client.post(P + "/events", headers=GOOD, json={"events": [{**PREVIEW, **patch}]})).status_code == 422


class _Store:
    """dlp_events with the real settle_dlp_event writing into it and the preview's count/find filters read back
    (equality on dotted keys, a value inside a stored list, $gte, $in)."""

    def __init__(self):
        self.docs: list[dict] = []

    async def insert_one(self, doc):
        self.docs.append(copy.deepcopy(doc))

    @staticmethod
    def _get(doc, dotted):
        for part in dotted.split("."):
            doc = doc.get(part) if isinstance(doc, dict) else None
        return doc

    def _match(self, flt):
        out = []
        for d in self.docs:
            ok = True
            for k, want in flt.items():
                got = self._get(d, k)
                if isinstance(want, dict) and "$gte" in want:
                    ok = got is not None and got >= want["$gte"]
                elif isinstance(want, dict) and "$in" in want:
                    ok = got in want["$in"]
                else:
                    ok = got == want or (isinstance(got, list) and want in got)
                if not ok:
                    break
            if ok:
                out.append(d)
        return out

    async def count_documents(self, flt, **kw):
        return len(self._match(flt))

    def find(self, flt, proj=None):
        rows = self._match(flt)

        class _C:
            def sort(self, *a):
                return self

            async def to_list(self, length=None):
                return rows if length is None else rows[:length]

        return _C()


async def test_each_rule_s_preview_counts_its_own_outcome(client, monkeypatch):
    """One request hit a warn preview rule and a block preview rule (would: block). Each rule's preview shows
    what that rule alone would do: the warn rule is no would_block."""
    from types import SimpleNamespace

    from sidecar.app.ai_pack import admin_routes

    warn, block = "kw_aaaaaaaa", "kw_bbbbbbbb"
    store = _Store()
    monkeypatch.setattr(database, "dlp_events_collection", store)
    monkeypatch.setattr(internal_routes, "get_active_lic_id", AsyncMock(return_value="lic-1"))

    async def _stored():
        return SimpleNamespace(keywords=[SimpleNamespace(id=warn, preview_start=0.0, state="preview", enforced_at=None),
                                         SimpleNamespace(id=block, preview_start=0.0, state="preview", enforced_at=None)])

    monkeypatch.setattr(admin_routes, "_load", _stored)
    ev = {**PREVIEW, "rules": [warn, block], "rules_block": [block], "rules_record": [warn]}
    assert (await client.post(P + "/events", headers=GOOD, json={"events": [ev]})).json() == {"stored": 1, "skipped": 0}
    w = await admin_routes.preview_keyword(warn, None, days=7)
    b = await admin_routes.preview_keyword(block, None, days=7)
    assert (w["would_block"], w["would_record"]) == (0, 1)
    assert (b["would_block"], b["would_record"]) == (1, 0)
    assert store.docs[0]["extra"]["would"] == "block" and store.docs[0]["extra"]["rules"] == [warn, block]


async def test_a_posted_preview_event_is_read_back_by_the_keyword_preview(client, monkeypatch):
    from types import SimpleNamespace

    from sidecar.app.ai_pack import admin_routes

    store = _Store()
    monkeypatch.setattr(database, "dlp_events_collection", store)
    monkeypatch.setattr(internal_routes, "get_active_lic_id", AsyncMock(return_value="lic-1"))

    async def _stored():
        return SimpleNamespace(keywords=[SimpleNamespace(id="kw_0a1b2c3d", preview_start=0.0, state="preview", enforced_at=None)])

    monkeypatch.setattr(admin_routes, "_load", _stored)
    record = {**PREVIEW, "id": "9f1c7d0e-2b7e-4c57-9c35-0d1f0a7b9a44", "decision": "record", "mode": "enforce",
              "would": "record", "reason": "classification", "rules_block": [], "rules_record": ["kw_0a1b2c3d"]}
    other = {**PREVIEW, "id": "af1c7d0e-2b7e-4c57-9c35-0d1f0a7b9a55", "rules": ["kw_ffffffff"], "rules_block": ["kw_ffffffff"]}
    r = await client.post(P + "/events", headers=GOOD, json={"events": [PREVIEW, record, other]})
    assert r.json() == {"stored": 3, "skipped": 0}
    body = await admin_routes.preview_keyword("kw_0a1b2c3d", None, days=7)
    assert (body["would_block"], body["would_record"], body["capped"]) == (1, 1, False)
    assert body["samples"] == ["note: le Projet Atlas avance"] * 2
    assert {d["risk_action"] for d in store.docs} == {"preview", "alert"}
    assert all(d["tenant_id"] == internal_routes.EVENT_TENANT and d["channel"] == internal_routes.EVENT_CHANNEL for d in store.docs)


# ---- Plan 5 task 11: refused event batches are counted for the doctor

async def test_refused_batches_are_counted_and_an_accepted_batch_resets(client, mongo, monkeypatch, events_coll):
    from sidecar.tests.test_ai_pack_doctor import KV

    kv = KV()
    monkeypatch.setattr(database, "redis_client", kv)
    real = internal_routes.ai_chain.append_events
    state = {"fail": True}

    async def flaky(events):
        if state["fail"]:
            raise RuntimeError("chain down")
        return await real(events)

    monkeypatch.setattr(internal_routes.ai_chain, "append_events", flaky)
    body = {"events": [EVENT_BLOCK_CARD]}
    for _ in range(2):
        assert (await client.post(P + "/events", headers=GOOD, json=body)).status_code == 503
    assert kv.kv["ai:events:refused"] == "2"
    first = float(kv.kv["ai:events:refused_since"])
    assert (await client.post(P + "/events", headers=GOOD, json=body)).status_code == 503
    assert kv.kv["ai:events:refused"] == "3" and float(kv.kv["ai:events:refused_since"]) == first
    state["fail"] = False
    assert (await client.post(P + "/events", headers=GOOD, json=body)).status_code == 200
    assert "ai:events:refused" not in kv.kv and "ai:events:refused_since" not in kv.kv


async def test_a_missing_event_store_counts_as_a_refused_batch(client, mongo, monkeypatch):
    from sidecar.tests.test_ai_pack_doctor import KV

    kv = KV()
    monkeypatch.setattr(database, "redis_client", kv)
    monkeypatch.setattr(database, "dlp_events_collection", None)
    assert (await client.post(P + "/events", headers=GOOD, json={"events": [EVENT_BLOCK_CARD]})).status_code == 503
    assert kv.kv["ai:events:refused"] == "1" and "ai:events:refused_since" in kv.kv
