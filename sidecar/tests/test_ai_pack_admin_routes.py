"""Admin API for AI tools and AI rules: roles, gate, revisions, audit hygiene, preview, coverage."""

from __future__ import annotations

import copy
from datetime import datetime, timedelta, timezone

import httpx
import pytest
from fastapi import FastAPI
from pymongo.errors import DuplicateKeyError

from sidecar.app import admin_rate_limit, config, database, rbac, tls_inspect
from sidecar.app.ai_pack import admin_routes, gate, policy_store
from sidecar.app.auth import Identity

P = "/api/v1/ai-guard"
PHRASE = "projet atlas"


class PolicyColl:
    def __init__(self):
        self.doc = None
        self.down = False

    async def find_one(self, flt):
        if self.down:
            raise ConnectionError("down")
        d = self.doc
        return copy.deepcopy(d) if d is not None and d["_id"] == flt["_id"] else None

    async def find_one_and_replace(self, flt, repl, upsert=False, return_document=None):
        d = self.doc
        match = d is not None and all(d.get(k) == v for k, v in flt.items())
        if not match:
            if upsert and d is not None:
                raise DuplicateKeyError("dup")
            if not (upsert and d is None and flt.get("revision") == 0):
                return None
        self.doc = copy.deepcopy(repl)
        return copy.deepcopy(repl)


class AuditColl:
    def __init__(self):
        self.rows = []

    async def insert_one(self, doc):
        self.rows.append(dict(doc))
        return type("R", (), {"inserted_id": 1})()

    async def update_one(self, *a, **k):
        return type("R", (), {"modified_count": 1})()


class Meta:
    n = 0

    async def find_one_and_update(self, flt, upd, **kw):
        self.n += upd["$inc"]["last_seq"]
        return {"last_seq": self.n, "head_hash": None}

    async def update_one(self, *a, **k):
        return type("R", (), {"modified_count": 1})()


class Redis:
    def __init__(self):
        self.kv = {}

    async def set(self, k, v, **kw):
        self.kv[k] = v

    async def get(self, k):
        return self.kv.get(k)


class Usage:
    def __init__(self):
        self.docs = {}

    async def find_one(self, flt):
        return self.docs.get((flt["day"], flt["app"]))


class Events:
    def __init__(self):
        self.docs = []
        self.seen = []  # every filter the route sent, as (method, filter, kwargs)

    def _match(self, flt):
        out = []
        for d in self.docs:
            if d.get("tenant_id", "global") != flt["tenant_id"] or d["channel"] != flt["channel"] or flt["extra.rules"] not in d["extra"]["rules"]:
                continue
            if d["timestamp"] < flt["timestamp"]["$gte"]:
                continue
            own = [k for k in ("extra.rules_block", "extra.rules_record") if k in flt]   # each rule's own outcome
            if any(flt[k] not in d["extra"].get(k.split(".", 1)[1], []) for k in own):
                continue
            out.append(d)
        return out

    async def count_documents(self, flt, **kw):
        self.seen.append(("count", copy.deepcopy(flt), kw))
        return len(self._match(flt))

    def find(self, flt, proj=None):
        self.seen.append(("find", copy.deepcopy(flt), {}))
        rows = sorted(self._match(flt), key=lambda d: d["timestamp"], reverse=True)

        class _C:
            def sort(self, *a):
                return self

            async def to_list(self, n):
                return rows[:n]

        return _C()


@pytest.fixture
def stores(monkeypatch):
    s = type("S", (), {})()
    s.coll, s.audit, s.redis, s.usage, s.events = PolicyColl(), AuditColl(), Redis(), Usage(), Events()
    colls = {"ai_guard_policy": s.coll, "ai_usage_daily": s.usage}
    monkeypatch.setattr(database, "authenticated_collection", lambda name: colls.get(name))
    monkeypatch.setattr(database, "admin_audit_collection", s.audit)
    monkeypatch.setattr(database, "admin_audit_meta_collection", Meta())
    monkeypatch.setattr(database, "redis_client", s.redis)
    monkeypatch.setattr(database, "dlp_events_collection", s.events)

    async def _no_limit(principal):
        return None

    monkeypatch.setattr(admin_rate_limit, "enforce_admin_write_limit", _no_limit)
    policy_store._cache = None
    yield s
    policy_store._cache = None


@pytest.fixture
def audit(stores):
    return stores.audit


@pytest.fixture
def dlp_events(stores):
    return stores.events


def _client(role: str, available: bool, monkeypatch):
    monkeypatch.setattr(gate, "ai_guard_available", lambda: available)
    app = FastAPI()
    app.include_router(admin_routes.router)
    app.dependency_overrides[rbac.get_admin_identity] = lambda: Identity(
        tenant_id="t1", user_id="ana", claims={}, roles=[role])
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t")


@pytest.fixture
async def as_editor(stores, monkeypatch):
    async with _client("policy_editor", True, monkeypatch) as c:
        yield c


@pytest.fixture
async def as_auditor(stores, monkeypatch):
    async with _client("auditor", True, monkeypatch) as c:
        yield c


@pytest.fixture
async def client_lite(stores, monkeypatch):
    async with _client("superadmin", False, monkeypatch) as c:
        yield c


@pytest.fixture
def inspect_off_for_claude(monkeypatch):
    monkeypatch.setattr(tls_inspect, "should_inspect", lambda h: h != "claude.ai")


async def _rev(c) -> int:
    return (await c.get(f"{P}/rules")).json()["revision"]


async def _mk_rule(c, phrases=(PHRASE,), name="Atlas"):
    r = await c.post(f"{P}/rules/keywords", json={"revision": await _rev(c), "name": name,
                                                  "phrases": list(phrases), "action": "block"})
    assert r.status_code == 200, r.text
    return r.json()


def _backdate(stores, rule_id, days):
    """Move a stored rule's preview start (and creation) back, as if it had been in preview for `days`."""
    t = datetime.now(timezone.utc).timestamp() - days * 86400
    for k in stores.coll.doc["policy"]["keywords"] if "policy" in stores.coll.doc else stores.coll.doc["keywords"]:
        if k["id"] == rule_id:
            k["created_at"] = t
            if "preview_since" in k:
                k["preview_since"] = t
    policy_store._cache = None


async def test_lite_and_module_off_answer_409(client_lite):
    assert (await client_lite.get(f"{P}/tools")).json()["detail"]["code"] == "module_off"
    assert (await client_lite.get(f"{P}/rules")).status_code == 409


async def test_auditor_reads_but_cannot_write(as_auditor):
    assert (await as_auditor.get(f"{P}/rules")).status_code == 200
    assert (await as_auditor.get(f"{P}/tools")).status_code == 200
    assert (await as_auditor.patch(f"{P}/tools/poe", json={"revision": 0, "mode": "allow"})).status_code == 403
    assert (await as_auditor.post(f"{P}/rules/keywords", json={
        "revision": 0, "name": "n", "phrases": ["ab"], "action": "warn"})).status_code == 403
    assert (await as_auditor.delete(f"{P}/rules/exceptions/ex_00000000?revision=0")).status_code == 403


async def test_write_with_an_old_revision_is_409(as_editor):
    assert (await as_editor.patch(f"{P}/tools/poe", json={"revision": 0, "mode": "allow"})).json() == {"revision": 1}
    r = await as_editor.patch(f"{P}/tools/poe", json={"revision": 0, "mode": "block"})
    assert r.status_code == 409 and r.json()["detail"]["code"] == "stale_revision"
    tools = (await as_editor.get(f"{P}/tools")).json()
    assert tools["revision"] == 1 and {a["id"]: a for a in tools["apps"]}["poe"]["mode"] == "allow"


async def test_unknown_app_is_404(as_editor):
    assert (await as_editor.patch(f"{P}/tools/nope", json={"revision": 0, "mode": "allow"})).status_code == 404
    assert (await as_editor.put(f"{P}/tools/nope/actions", json={"revision": 0, "actions": {}})).status_code == 404


@pytest.mark.parametrize("body", [{"mode": "remote_browser"}, {"mode": "account_only"}])
async def test_later_modes_are_not_in_this_release(as_editor, body):
    r = await as_editor.patch(f"{P}/tools/poe", json={"revision": 0, **body})
    assert r.status_code == 422 and r.json()["detail"]["code"] == "not_in_this_release"
    assert (await _rev(as_editor)) == 0


@pytest.mark.parametrize("action", ["redact", "mask"])
async def test_later_actions_are_not_in_this_release(as_editor, action):
    r = await as_editor.put(f"{P}/tools/poe/actions", json={"revision": 0, "actions": {"card_number": action}})
    assert r.status_code == 422 and r.json()["detail"]["code"] == "not_in_this_release"
    r = await as_editor.put(f"{P}/rules/actions", json={"revision": 0, "actions": {"chat": {"password": action}}})
    assert r.status_code == 422 and r.json()["detail"]["code"] == "not_in_this_release"
    r = await as_editor.post(f"{P}/rules/keywords", json={"revision": 0, "name": "n", "phrases": ["ab"], "action": action})
    assert r.status_code == 422 and r.json()["detail"]["code"] == "not_in_this_release"


async def test_actions_overrides_set_and_clear(as_editor):
    r = await as_editor.put(f"{P}/tools/poe/actions", json={"revision": 0, "actions": {"card_number": "warn"}})
    assert r.json() == {"revision": 1}
    rules = (await as_editor.get(f"{P}/rules")).json()
    assert rules["overrides"] == {"poe": {"card_number": "warn"}}
    assert (await as_editor.put(f"{P}/tools/poe/actions", json={"revision": 1, "actions": {}})).json() == {"revision": 2}
    assert (await as_editor.get(f"{P}/rules")).json()["overrides"] == {}
    # business_id cannot be blocked
    r = await as_editor.put(f"{P}/tools/poe/actions", json={"revision": 2, "actions": {"business_id": "block"}})
    assert r.status_code == 422


async def test_class_actions_replace_and_validate(as_editor):
    assert (await as_editor.put(f"{P}/rules/actions", json={"revision": 0, "actions": {"chat": {"password": "warn"}}})
            ).json() == {"revision": 1}
    assert (await as_editor.get(f"{P}/rules")).json()["actions"] == {"chat": {"password": "warn"}}
    assert (await as_editor.put(f"{P}/rules/actions", json={"revision": 1, "actions": {"nope": {}}})).status_code == 422
    rules = (await as_editor.get(f"{P}/rules")).json()
    assert rules["groups_available"] is False and "card_number" in rules["data_types"]
    assert rules["actions_for"]["business_id"] == ["allow", "warn"] and rules["builtin"]["chat"]["card_number"] == "block"


async def test_keyword_rule_starts_in_preview_and_new_phrases_reset_it(as_editor):
    rule = await _mk_rule(as_editor, ["Projet  ATLAS", "deux"])
    assert rule["state"] == "preview" and rule["phrases"] == ["projet atlas", "deux"] and rule["revision"] == 1
    r = await as_editor.patch(f"{P}/rules/keywords/{rule['id']}", json={"revision": 1, "state": "enforce"})
    assert r.status_code == 200 and r.json()["state"] == "enforce" and r.json()["enforced_at"] is not None
    r = await as_editor.patch(f"{P}/rules/keywords/{rule['id']}", json={"revision": 2, "phrases": ["autre terme"]})
    assert r.json()["state"] == "preview" and r.json()["enforced_at"] is None
    # same terms again: no change
    r = await as_editor.patch(f"{P}/rules/keywords/{rule['id']}", json={"revision": 3, "phrases": ["Autre  Terme"]})
    assert r.status_code == 422
    # enforce plus new phrases in one call is refused
    r = await as_editor.patch(f"{P}/rules/keywords/{rule['id']}",
                              json={"revision": 3, "phrases": ["encore"], "state": "enforce"})
    assert r.status_code == 422
    r = await as_editor.delete(f"{P}/rules/keywords/{rule['id']}?revision=3")
    assert r.json() == {"revision": 4}
    assert (await as_editor.get(f"{P}/rules")).json()["keywords"] == []
    assert (await as_editor.delete(f"{P}/rules/keywords/{rule['id']}?revision=4")).status_code == 404


async def test_keyword_validation_is_422(as_editor):
    for body in ({"name": "  ", "phrases": ["ab"]}, {"name": "n", "phrases": ["a"]}, {"name": "n", "phrases": ["  "]},
                 {"name": "n", "phrases": ["ab", "AB"]}, {"name": "n", "phrases": []}):
        r = await as_editor.post(f"{P}/rules/keywords", json={"revision": 0, "action": "warn", **body})
        assert r.status_code == 422, body
    assert (await _rev(as_editor)) == 0


async def test_audit_never_holds_phrases(as_editor, audit):
    rule = await _mk_rule(as_editor)
    await as_editor.patch(f"{P}/rules/keywords/{rule['id']}", json={"revision": 1, "phrases": ["secret nouveau"]})
    await as_editor.patch(f"{P}/rules/keywords/{rule['id']}", json={"revision": 2, "state": "enforce"})
    await as_editor.delete(f"{P}/rules/keywords/{rule['id']}?revision=3")
    assert len(audit.rows) == 4
    blob = repr(audit.rows)
    assert PHRASE not in blob and "secret nouveau" not in blob
    first = audit.rows[0]
    assert first["action"] == "ai_guard.keyword.create"
    assert first["details"] == {"rule": rule["id"], "name": "Atlas", "phrase_count": 1}


async def test_ids_never_collide(as_editor, monkeypatch):
    seq = iter(["aaaaaaaa", "aaaaaaaa", "bbbbbbbb", "cccccccc", "cccccccc", "dddddddd"])
    from types import SimpleNamespace

    from sidecar.app.ai_pack import policy_model

    fake = SimpleNamespace(token_hex=lambda n: next(seq))  # only these two modules; audit nonces stay real
    monkeypatch.setattr(admin_routes, "secrets", fake)
    monkeypatch.setattr(policy_model, "secrets", fake)
    a = await _mk_rule(as_editor, ["un mot"], "A")
    b = await _mk_rule(as_editor, ["deux mots"], "B")
    assert a["id"] == "kw_aaaaaaaa" and b["id"] == "kw_bbbbbbbb"
    e1 = await as_editor.post(f"{P}/rules/exceptions", json={
        "revision": 2, "kind": "pc", "subject": "PC-1", "reasons": ["classification"], "days": 3, "why": "w"})
    e2 = await as_editor.post(f"{P}/rules/exceptions", json={
        "revision": 3, "kind": "pc", "subject": "PC-2", "reasons": ["classification"], "days": 3, "why": "w"})
    assert (e1.json()["id"], e2.json()["id"]) == ("ex_cccccccc", "ex_dddddddd")


async def test_preview_counts_and_samples(as_editor, dlp_events, stores):
    rule = await _mk_rule(as_editor)
    _backdate(stores, rule["id"], 25)
    now = datetime.now(timezone.utc)

    def ev(rules, own, ago_days, samples, would=None):
        # own: what the first rule alone would do; would: the event's (every preview rule enforced)
        extra = {"rules": rules, "would": would or own, "rules_block": rules[:1] if own == "block" else [],
                 "rules_record": rules[:1] if own == "record" else []}
        dlp_events.docs.append({"channel": "ai_prompt", "timestamp": now - timedelta(days=ago_days),
                                "extra": extra, "masked_samples": samples})

    for i in range(3):
        ev([rule["id"]], "block", 1, [f"x{i} " + "a" * 200])
    ev([rule["id"], "kw_00000000"], "record", 2, ["rec"], would="block")   # another rule made the event's would block
    ev(["kw_00000000"], "block", 1, ["other rule"])
    ev([rule["id"]], "block", 20, ["too old"])
    r = await as_editor.get(f"{P}/rules/keywords/{rule['id']}/preview?days=7")
    body = r.json()
    assert (body["would_block"], body["would_record"]) == (3, 1)
    assert len(body["samples"]) == 4 and all(len(s) <= 120 for s in body["samples"])
    assert "other rule" not in body["samples"] and "too old" not in body["samples"]
    assert (await as_editor.get(f"{P}/rules/keywords/{rule['id']}/preview?days=30")).json()["would_block"] == 4
    for d in (0, 31):
        assert (await as_editor.get(f"{P}/rules/keywords/{rule['id']}/preview?days={d}")).status_code == 422
    assert (await as_editor.get(f"{P}/rules/keywords/kw_ffffffff/preview")).status_code == 404


async def test_preview_samples_are_capped_at_twenty(as_editor, dlp_events):
    rule = await _mk_rule(as_editor)
    for i in range(30):
        dlp_events.docs.append({"channel": "ai_prompt", "timestamp": datetime.now(timezone.utc),
                                "extra": {"rules": [rule["id"]], "would": "record", "rules_record": [rule["id"]]},
                                "masked_samples": [f"s{i}"]})
    body = (await as_editor.get(f"{P}/rules/keywords/{rule['id']}/preview")).json()
    assert body["would_record"] == 30 and len(body["samples"]) == 20


async def test_group_exceptions_wait_for_directory_groups(as_editor):
    r = await as_editor.post(f"{P}/rules/exceptions", json={
        "revision": 0, "kind": "group", "subject": "IT", "reasons": ["classification"], "days": 5, "why": "w"})
    assert r.status_code == 409 and r.json()["detail"]["code"] == "groups_unavailable"


async def test_exceptions_create_validate_audit_and_delete(as_editor, audit):
    ok = {"revision": 0, "kind": "user", "subject": "CORP\\K.Amrani", "reasons": ["classification", "business_id"],
          "days": 10, "why": "audit week"}
    r = await as_editor.post(f"{P}/rules/exceptions", json=ok)
    assert r.status_code == 200 and r.json()["kind"] == "user" and r.json()["revision"] == 1
    ex_id = r.json()["id"]
    for patch in ({"days": 0}, {"days": 91}, {"subject": "   "}, {"subject": "CORP\\"}, {"why": " "},
                  {"reasons": ["nope"]}, {"reasons": []}, {"kind": "team"}):
        r = await as_editor.post(f"{P}/rules/exceptions", json={**ok, "revision": 1, **patch})
        assert r.status_code == 422, patch
    row = audit.rows[0]
    assert row["action"] == "ai_guard.exception.create"
    assert {"exception", "kind", "subject", "reasons", "expires_at", "why"} <= set(row["details"])
    assert len((await as_editor.get(f"{P}/rules")).json()["exceptions"]) == 1
    assert (await as_editor.delete(f"{P}/rules/exceptions/{ex_id}?revision=0")).json()["detail"]["code"] == "stale_revision"
    assert (await as_editor.delete(f"{P}/rules/exceptions/{ex_id}?revision=1")).json() == {"revision": 2}
    assert (await as_editor.delete(f"{P}/rules/exceptions/{ex_id}?revision=2")).status_code == 404


async def test_unreadable_store_is_503_and_changes_nothing(as_editor, as_auditor, stores):
    stores.coll.down = True
    assert (await as_auditor.get(f"{P}/rules")).status_code == 503
    assert (await as_auditor.get(f"{P}/tools")).status_code == 503
    r = await as_editor.patch(f"{P}/tools/poe", json={"revision": 0, "mode": "allow"})
    assert r.status_code == 503 and not stores.audit.rows
    stores.coll.down = False
    assert (await _rev(as_editor)) == 0


async def test_tools_coverage_and_today(as_auditor, as_editor, stores, inspect_off_for_claude):
    day = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    stores.usage.docs[(day, "chatgpt")] = {"checked": 5, "blocked": 2, "recorded": 1, "cannot_check": 1}
    assert (await as_editor.patch(f"{P}/tools/deepseek", json={"revision": 0, "mode": "block"})).json() == {"revision": 1}
    body = (await as_auditor.get(f"{P}/tools")).json()
    apps = {a["id"]: a for a in body["apps"]}
    assert body["revision"] == 1
    assert apps["claude"]["coverage"] == "not_inspected"
    assert apps["deepseek"]["coverage"] == "blocked" and apps["deepseek"]["mode"] == "block"
    assert apps["chatgpt"]["coverage"] == "universal"
    assert apps["copilot"]["coverage"] == "not_checked"  # catalogue mode allow
    assert (apps["claude"]["inspected"], apps["chatgpt"]["inspected"], apps["deepseek"]["inspected"]) == (
        False, True, True)
    assert apps["chatgpt"]["today"] == {"checked": 5, "blocked": 2, "recorded": 1, "cannot_check": 1}
    assert apps["poe"]["today"] == {"checked": 0, "blocked": 0, "recorded": 0, "cannot_check": 0}
    assert {"id", "name", "class", "hosts", "mode", "fail_mode", "warn_level", "cannot_check", "coverage",
            "note", "risk", "today"} <= set(apps["poe"])
    assert apps["poe"]["warn_level"] == "record" and apps["poe"]["cannot_check"] == "block"


async def test_a_block_mode_app_whose_sites_are_not_inspected_is_never_reported_blocked(
        as_auditor, as_editor, stores, inspect_off_for_claude):
    """The guard never sees an app that is not inspected (a CONNECT tunnel is never tagged), so nothing
    blocks it: its coverage says so instead of "blocked"."""
    assert (await as_editor.patch(f"{P}/tools/claude", json={"revision": 0, "mode": "block"})).json() == {"revision": 1}
    apps = {a["id"]: a for a in (await as_auditor.get(f"{P}/tools")).json()["apps"]}
    assert apps["claude"]["mode"] == "block"
    assert apps["claude"]["coverage"] == "block_not_enforced" and apps["claude"]["inspected"] is False


async def test_with_tls_inspection_off_no_app_reads_checked_or_blocked(as_auditor, as_editor, stores, monkeypatch):
    monkeypatch.setattr(config, "TLS_INSPECTION_ENABLED", False)
    assert (await as_editor.patch(f"{P}/tools/deepseek", json={"revision": 0, "mode": "block"})).json() == {"revision": 1}
    apps = (await as_auditor.get(f"{P}/tools")).json()["apps"]
    assert {a["coverage"] for a in apps} <= {"not_inspected", "block_not_enforced", "not_checked"}
    assert {a["id"]: a["coverage"] for a in apps}["deepseek"] == "block_not_enforced"


async def test_tool_patch_audit_has_old_and_new(as_editor, audit):
    await as_editor.patch(f"{P}/tools/poe", json={"revision": 0, "mode": "block", "warn_level": "block"})
    d = audit.rows[0]["details"]
    assert audit.rows[0]["action"] == "ai_guard.app.update" and d["app"] == "poe"
    assert d["changes"] == {"mode": ["check", "block"], "warn_level": ["record", "block"]}
    assert (await as_editor.patch(f"{P}/tools/poe", json={"revision": 1})).status_code == 422


async def _enforced(c, action):
    r = await c.post(f"{P}/rules/keywords", json={"revision": await _rev(c), "name": "R",
                                                  "phrases": ["un terme"], "action": action})
    rule = r.json()
    r = await c.patch(f"{P}/rules/keywords/{rule['id']}", json={"revision": await _rev(c), "state": "enforce"})
    assert r.json()["state"] == "enforce"
    return rule["id"]


async def test_a_stricter_action_sends_an_enforced_rule_back_to_preview(as_editor, audit):
    rid = await _enforced(as_editor, "warn")
    r = await as_editor.patch(f"{P}/rules/keywords/{rid}", json={"revision": await _rev(as_editor), "action": "block"})
    assert r.status_code == 200 and r.json()["action"] == "block"
    assert r.json()["state"] == "preview" and r.json()["enforced_at"] is None
    d = audit.rows[-1]["details"]
    assert d["action"] == ["warn", "block"] and d["state"] == ["enforce", "preview"]
    assert "un terme" not in repr(audit.rows)


async def test_a_looser_action_keeps_the_state(as_editor):
    rid = await _enforced(as_editor, "block")
    r = await as_editor.patch(f"{P}/rules/keywords/{rid}", json={"revision": await _rev(as_editor), "action": "warn"})
    assert r.status_code == 200 and r.json()["state"] == "enforce" and r.json()["enforced_at"] is not None


async def test_stricter_action_with_enforce_in_one_call_is_refused(as_editor):
    rid = await _enforced(as_editor, "warn")
    rev = await _rev(as_editor)
    r = await as_editor.patch(f"{P}/rules/keywords/{rid}", json={"revision": rev, "action": "block", "state": "enforce"})
    assert r.status_code == 422 and r.json()["detail"]["code"] == "stricter_action_needs_preview"
    assert (await _rev(as_editor)) == rev


async def test_preview_filter_is_tenant_scoped_and_bounded(as_editor, dlp_events, stores):
    rule = await _mk_rule(as_editor)
    _backdate(stores, rule["id"], 25)
    before = datetime.now(timezone.utc)
    body = (await as_editor.get(f"{P}/rules/keywords/{rule['id']}/preview?days=3")).json()
    assert body["capped"] is False
    kinds = [k for k, _, _ in dlp_events.seen]
    assert kinds == ["count", "count", "find"]
    for kind, flt, kw in dlp_events.seen:
        assert flt["tenant_id"] == "global" and flt["channel"] == "ai_prompt" and flt["extra.rules"] == rule["id"]
        lo = flt["timestamp"]["$gte"]
        assert before - timedelta(days=3, seconds=60) <= lo <= before - timedelta(days=3) + timedelta(seconds=60)
        if kind == "count":
            assert kw == {"limit": 10_000, "maxTimeMS": 3000}
    assert [(f.get("extra.rules_block"), f.get("extra.rules_record")) for k, f, _ in dlp_events.seen if k == "count"] == \
        [(rule["id"], None), (None, rule["id"])]                 # each rule's own outcome, not the event's would
    assert not any("extra.would" in f for _, f, _ in dlp_events.seen)


async def test_preview_reports_when_the_count_is_capped(as_editor, dlp_events, monkeypatch):
    rule = await _mk_rule(as_editor)
    monkeypatch.setattr(admin_routes, "PREVIEW_COUNT_CAP", 2)
    for _ in range(3):
        dlp_events.docs.append({"channel": "ai_prompt", "timestamp": datetime.now(timezone.utc),
                                "extra": {"rules": [rule["id"]], "would": "block", "rules_block": [rule["id"]]},
                                "masked_samples": []})
    real = dlp_events.count_documents

    async def capped(flt, limit=None, **kw):
        return min(await real(flt, limit=limit, **kw), limit)

    monkeypatch.setattr(dlp_events, "count_documents", capped)
    body = (await as_editor.get(f"{P}/rules/keywords/{rule['id']}/preview")).json()
    assert body["would_block"] == 2 and body["capped"] is True


async def test_stricter_action_with_enforce_is_refused_from_preview_too(as_editor):
    rule = await _mk_rule(as_editor)
    r = await as_editor.patch(f"{P}/rules/keywords/{rule['id']}", json={"revision": 1, "action": "warn"})
    assert r.json()["state"] == "preview"
    r = await as_editor.patch(f"{P}/rules/keywords/{rule['id']}",
                              json={"revision": 2, "action": "block", "state": "enforce"})
    assert r.status_code == 422 and r.json()["detail"]["code"] == "stricter_action_needs_preview"
    assert (await _rev(as_editor)) == 2


# ---- Plan 5 Task 6: group exceptions compile to logins

class Directory:
    """The directory mirror the routes read: the sync policy, the groups and the user snapshot."""

    def __init__(self):
        from sidecar.app.directory_sync import models
        self.m = models
        self.include_groups = True
        self.groups = [
            models.DirectoryGroupRecord(object_guid="g-it", sid="s1", dn="CN=IT", cn="IT",
                                        member_user_guids=["u1", "u2", "u-gone"], member_count=3),
            models.DirectoryGroupRecord(object_guid="g-big", sid="s2", dn="CN=Big", cn="Big",
                                        member_user_guids=["u1"], member_count=9000, truncated=True),
            models.DirectoryGroupRecord(object_guid="g-empty", sid="s3", dn="CN=Empty", cn="Empty"),
        ]
        self.users = [models.InventoryRecord(object_guid="u1", kind="user", name="K.Amrani", ou_dn="OU=x", last_seen="t"),
                      models.InventoryRecord(object_guid="u2", kind="user", name="S.Benali", ou_dn="OU=x", last_seen="t")]


@pytest.fixture
def directory(monkeypatch):
    from sidecar.app.directory_sync import store as dstore
    d = Directory()

    async def load_policy(tenant):
        return d.m.SyncPolicy(include_groups=d.include_groups)

    async def list_groups(tenant, *, members, include_deleted=False, limit=500):  # W11 round 5: members is required
        return list(d.groups)

    async def groups_count(tenant):
        return len(d.groups)

    async def load_snapshot(tenant):
        return d.m.InventorySnapshot(users=list(d.users), synced_at="t")

    monkeypatch.setattr(dstore, "load_policy", load_policy)
    monkeypatch.setattr(dstore, "list_groups", list_groups)
    monkeypatch.setattr(dstore, "groups_count", groups_count)
    monkeypatch.setattr(dstore, "load_snapshot", load_snapshot)
    return d


def _group_body(guid, **kw):
    return {"revision": 0, "kind": "group", "subject": guid, "reasons": ["classification"], "days": 5, "why": "w", **kw}


async def test_group_exception_compiles_to_logins(as_editor, directory):
    assert (await as_editor.get(f"{P}/rules")).json()["groups_available"] is True
    r = await as_editor.post(f"{P}/rules/exceptions", json=_group_body("g-it"))
    assert r.status_code == 200, r.text
    pol = await policy_store.current_policy()
    (ex,) = pol["exceptions"]
    assert ex["users"] == ["k.amrani", "s.benali"] and ex["pcs"] == [] and ex["id"] == r.json()["id"]


async def test_a_truncated_group_is_refused(as_editor, directory):
    r = await as_editor.post(f"{P}/rules/exceptions", json=_group_body("g-big"))
    assert r.status_code == 409 and r.json()["detail"]["code"] == "group_truncated"
    assert (await as_editor.get(f"{P}/rules")).json()["exceptions"] == []


@pytest.mark.parametrize("guid,code", [("g-nope", "unknown_group"), ("g-empty", "group_has_no_members")])
async def test_an_unknown_or_empty_group_is_refused(as_editor, directory, guid, code):
    r = await as_editor.post(f"{P}/rules/exceptions", json=_group_body(guid))
    assert r.status_code == 422 and r.json()["detail"]["code"] == code


async def test_groups_off_or_not_synced_refuse_a_group_exception(as_editor, directory):
    directory.include_groups = False
    assert (await as_editor.get(f"{P}/rules")).json()["groups_available"] is False
    r = await as_editor.post(f"{P}/rules/exceptions", json=_group_body("g-it"))
    assert r.status_code == 409 and r.json()["detail"]["code"] == "groups_unavailable"
    directory.include_groups, directory.groups = True, []
    r = await as_editor.post(f"{P}/rules/exceptions", json=_group_body("g-it"))
    assert r.status_code == 409 and r.json()["detail"]["code"] == "groups_unavailable"


async def test_a_group_exception_the_last_build_dropped_is_shown_as_not_applied(as_editor, directory):
    r = await as_editor.post(f"{P}/rules/exceptions", json=_group_body("g-it"))
    assert r.status_code == 200
    policy_store._cache = None
    ex = (await as_editor.get(f"{P}/rules")).json()["exceptions"][0]
    assert ex["not_applied"] is None
    directory.groups[0].truncated = True                      # the directory changed after the exception was made
    policy_store._cache = None
    ex = (await as_editor.get(f"{P}/rules")).json()["exceptions"][0]
    assert ex["not_applied"] == "group_truncated" and ex["expired"] is False
    directory.groups[:] = []
    policy_store._cache = None
    assert (await as_editor.get(f"{P}/rules")).json()["exceptions"][0]["not_applied"] == "group_gone"


# ---- The AI event chain endpoints (Plan 5, Task 8) ----

@pytest.fixture
def chain_stores(stores, monkeypatch):
    from sidecar.tests import test_ai_chain as tc

    box = tc.BoxIdentity.__new__(tc.BoxIdentity)
    key = tc.Ed25519PrivateKey.generate()
    object.__setattr__(box, "deployment_id", "dep-0123456789abcdef")
    object.__setattr__(box, "private_pem", key.private_bytes(tc.Encoding.PEM, tc.PrivateFormat.PKCS8, tc.NoEncryption()).decode())
    object.__setattr__(box, "public_pem", key.public_key().public_bytes(tc.Encoding.PEM, tc.PublicFormat.SubjectPublicKeyInfo).decode())
    object.__setattr__(box, "created_at", 1)
    chain, meta, cps = tc.Coll(), tc.Meta(), tc.Coll()
    colls = {"ai_event_chain": chain, "ai_event_chain_meta": meta, "ai_chain_checkpoints": cps, "ai_usage_daily": tc.Usage()}
    monkeypatch.setattr(database, "authenticated_collection", lambda name: colls.get(name) or stores.coll)

    async def _ident():
        return box

    monkeypatch.setattr(admin_routes.ai_chain, "get_box_identity", _ident)
    monkeypatch.setattr(admin_routes, "get_box_identity", _ident)
    return type("C", (), {"box": box, "cps": cps, "tc": tc})


async def test_chain_endpoints_roles_and_bytes(chain_stores, as_editor, audit, monkeypatch):
    tc = chain_stores.tc
    await admin_routes.ai_chain.append_events([tc.ev(1), tc.ev(2)])
    r = await as_editor.post(f"{P}/chain/checkpoint")
    assert r.status_code == 200 and r.json()["seq_to"] == 2
    assert [a["action"] for a in audit.rows] == ["ai_guard.chain.checkpoint"]
    assert (await as_editor.post(f"{P}/chain/checkpoint")).json() is None and len(audit.rows) == 1
    assert (await as_editor.get(f"{P}/chain/verify")).json()["ok"] is True
    lst = (await as_editor.get(f"{P}/chain/checkpoints?limit=60")).json()["checkpoints"]
    assert lst[0]["seq_to"] == 2
    body = await as_editor.get(f"{P}/chain/checkpoints/2/checkpoint.json")
    sig = await as_editor.get(f"{P}/chain/checkpoints/2/checkpoint.sig")
    assert sig.headers["content-type"] == "application/octet-stream" and len(sig.content) == 64
    tc.load_pem_public_key(chain_stores.box.public_pem.encode()).verify(sig.content, body.content)  # exact signed bytes
    pem = await as_editor.get(f"{P}/proof/public-key.pem")
    assert pem.text == chain_stores.box.public_pem
    assert pem.headers["x-key-id"] == admin_routes.ai_chain.box_key_id(chain_stores.box.public_pem)
    assert (await as_editor.get(f"{P}/chain/checkpoints/99/checkpoint.json")).status_code == 404


async def test_chain_writes_need_policy_editor(chain_stores, as_auditor):
    assert (await as_auditor.post(f"{P}/chain/checkpoint")).status_code == 403
    assert (await as_auditor.get(f"{P}/chain/verify")).status_code == 200


async def test_chain_endpoints_are_off_without_the_module(chain_stores, client_lite):
    assert (await client_lite.get(f"{P}/chain/verify")).status_code == 409


async def test_new_phrases_start_a_new_preview_window(as_editor, dlp_events, stores):
    rule = await _mk_rule(as_editor)
    _backdate(stores, rule["id"], 25)
    before = (await as_editor.get(f"{P}/rules")).json()["keywords"][0]["preview_since"]
    dlp_events.docs.append({"channel": "ai_prompt", "timestamp": datetime.now(timezone.utc) - timedelta(days=1),
                            "extra": {"rules": [rule["id"]], "would": "block", "rules_block": [rule["id"]]},
                            "masked_samples": ["old phrases hit"]})
    assert (await as_editor.get(f"{P}/rules/keywords/{rule['id']}/preview")).json()["would_block"] == 1
    r = await as_editor.patch(f"{P}/rules/keywords/{rule['id']}", json={"revision": await _rev(as_editor), "phrases": ["autre terme"]})
    assert r.status_code == 200 and r.json()["preview_since"] > before
    body = (await as_editor.get(f"{P}/rules/keywords/{rule['id']}/preview")).json()
    assert (body["would_block"], body["samples"]) == (0, [])           # the event predates the new phrases


async def test_an_enforced_rule_counts_only_since_it_was_enforced(as_editor, dlp_events, stores):
    """Row 48: an enforced rule's card reads "Stopped … · recorded …", so its counts must not hold the hits its
    preview only would have stopped."""
    rule = await _mk_rule(as_editor)
    _backdate(stores, rule["id"], 25)
    now = datetime.now(timezone.utc)
    dlp_events.docs.append({"channel": "ai_prompt", "timestamp": now - timedelta(days=2),
                            "extra": {"rules": [rule["id"]], "would": "block", "rules_block": [rule["id"]]},
                            "masked_samples": ["a preview hit"]})
    r = await as_editor.patch(f"{P}/rules/keywords/{rule['id']}", json={"revision": await _rev(as_editor), "state": "enforce"})
    assert r.status_code == 200 and r.json()["state"] == "enforce" and r.json()["enforced_at"]
    dlp_events.docs.append({"channel": "ai_prompt", "timestamp": datetime.now(timezone.utc) + timedelta(seconds=1),
                            "extra": {"rules": [rule["id"]], "would": "block", "rules_block": [rule["id"]]},
                            "masked_samples": ["an enforced block"]})
    body = (await as_editor.get(f"{P}/rules/keywords/{rule['id']}/preview")).json()
    assert (body["would_block"], body["samples"]) == (1, ["an enforced block"])


async def test_a_stricter_action_restarts_preview_and_a_looser_one_keeps_it(as_editor, stores):
    rule = await as_editor.post(f"{P}/rules/keywords", json={"revision": await _rev(as_editor), "name": "W",
                                                             "phrases": ["un terme"], "action": "warn"})
    rid = rule.json()["id"]
    _backdate(stores, rid, 10)
    t0 = (await as_editor.get(f"{P}/rules")).json()["keywords"][0]["preview_since"]
    r = await as_editor.patch(f"{P}/rules/keywords/{rid}", json={"revision": await _rev(as_editor), "action": "block"})
    t1 = r.json()["preview_since"]
    assert t1 > t0
    r = await as_editor.patch(f"{P}/rules/keywords/{rid}", json={"revision": await _rev(as_editor), "action": "warn"})
    assert r.status_code == 200 and r.json()["preview_since"] == t1


async def test_a_rule_stored_without_preview_since_falls_back_to_created_at(as_editor, stores):
    rule = await _mk_rule(as_editor)
    doc = stores.coll.doc
    kws = doc["policy"]["keywords"] if "policy" in doc else doc["keywords"]
    kws[0].pop("preview_since", None)
    kws[0]["created_at"] = 1_700_000_000.0
    policy_store._cache = None
    got = (await as_editor.get(f"{P}/rules")).json()["keywords"][0]
    assert got["id"] == rule["id"] and got["preview_since"] == 1_700_000_000.0
