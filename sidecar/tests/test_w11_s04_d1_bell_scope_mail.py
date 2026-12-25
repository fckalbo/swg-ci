"""W11 slice 4 round 2b: the ``rules`` bell category (W8 clearance, CTO Q4 (b) and Q7).

- Scope: ``rules`` is for admin and superadmin only. Every other role, the full-view auditor and policy_editor
  included, never sees a rules row on any bell route; a row stored without a category stays visible; the bell
  cache and the stale copies are keyed on the hidden set (``scope_key`` "all" vs "all-rules").
- ``made_by_viewer`` on rules rows, per request (list, single item, summary top), never stored.
- E-mail: rules mail goes only to a personal row whose server-written ``console_roles`` hold admin or superadmin
  and were refreshed within 7 days; the refresh (``GET /preferences``, the bell summary) writes on a change or
  once a day, never creates a row, skips API tokens, is bounded, memoised (bounded at 10,000) and backs off 60 s
  after a failure; its failure never changes an answer.
- W8's pin: every call that passes a bell ``categories`` value passes ``hidden`` too (AST over ``sidecar/app``).
- The texts: GUIDANCE v3 verbatim, ``_LABEL["rules"]`` equal to the locales' ``notifPrefs.cat.rules``.
"""

from __future__ import annotations

import ast
import asyncio
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from zoneinfo import ZoneInfo

import pytest
from fastapi import HTTPException

from sidecar.app import stale_read
from sidecar.app.auth import Identity
from sidecar.app.notifications import bell as bell_mod
from sidecar.app.notifications import dispatch, inbox, preferences, scope
from sidecar.tests.test_directory_reconcile import ad  # noqa: F401 (fixture used by test_w8c_bell)
from sidecar.tests.test_w6f_laba04_bell_scope import bell  # noqa: F401 (fixture: list_items mocked)
from sidecar.tests.test_w8c_bell import MiniColl, _client, _match, _seed, db, no_sync  # noqa: F401

APP = Path(__file__).resolve().parents[1] / "app"
REPO = Path(__file__).resolve().parents[2]
INBOX = "/admin/notifications/inbox"
PREFS = "/admin/notifications/preferences"
RULE_KEY = "rules.more_than_group:ir_0000000000000001"
NO_CAT = "legacy:no-category"
HIDDEN_ROLES = ["auditor", "policy_editor", "soc_analyst", "helpdesk"]


@pytest.fixture(autouse=True)
def fresh_roles(monkeypatch: pytest.MonkeyPatch) -> None:
    """The refresh memo and back-off are per worker; each test starts without them. The W8 console is on, as
    for the W8 tests (conftest ``_W8_CONSOLE_ON_MODULES``), so the single-item read is mounted."""
    monkeypatch.setattr(preferences, "_roles_memo", {})
    monkeypatch.setattr(preferences, "_roles_backoff_until", 0.0)
    monkeypatch.setenv("SWG_CONSOLE_W8", "1")


@pytest.fixture
def stale_dir(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    monkeypatch.setenv(stale_read.DIR_ENV, str(tmp_path / "stale"))
    monkeypatch.setattr(stale_read, "_process_memo", {}, raising=False)
    return tmp_path / "stale"


async def _rules_rows(db, given_by: str = "ana") -> None:
    await _seed(db)
    await inbox.upsert_firing(
        RULE_KEY, source="identity_rules", name="rules.more_than_group", severity="warning",
        labels={"rule_id": "ir_0000000000000001", "given_by": given_by, "person_key": "p"},
    )
    await inbox.upsert_firing(NO_CAT, source="sidecar", name="legacy.thing", severity="warning")
    db["notifications_inbox"].by_id(NO_CAT).pop("category")


def _ids(body: dict) -> set[str]:
    return {i["id"] for i in body.get("items") or body.get("top") or []}


# --- scope ------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "roles,hidden",
    [(["admin"], ()), (["superadmin"], ()), (["auditor", "admin"], ()), (["auditor"], ("rules",)),
     (["policy_editor"], ("rules",)), (["soc_analyst"], ("rules",)), (["helpdesk"], ("rules",)), ([], ("rules",))],
)
def test_hidden_for_each_role(roles: list[str], hidden: tuple) -> None:
    assert scope.hidden_for(Identity(tenant_id="global", user_id="u", claims={}, roles=roles)) == hidden


def test_the_filter_and_the_cache_key_carry_the_hidden_set() -> None:
    assert scope.mongo_filter(None) == {} and scope.mongo_filter(None, ()) == {}
    assert scope.mongo_filter(None, ("rules",)) == {"category": {"$nin": ["rules"]}}
    assert scope.mongo_filter(None, ("rules", "rules")) == {"category": {"$nin": ["rules"]}}
    assert scope.mongo_filter(["dlp", "security"], ("rules",)) == {"category": {"$in": ["dlp", "security"]}}
    assert scope.scope_key(None) == "all" and scope.scope_key(None, ("rules",)) == "all-rules"
    assert scope.scope_key(None, ("rules", "rules")) == "all-rules"
    assert scope.scope_key(["dlp", "security"], ("rules",)) == "dlp,security"
    assert preferences.ROLE_ONLY_CATEGORIES == {"rules": frozenset({"admin", "superadmin"})}


@pytest.mark.parametrize("role", HIDDEN_ROLES)
@pytest.mark.asyncio
async def test_no_other_role_sees_a_rules_row_on_any_bell_route(db, no_sync, stale_dir, role: str) -> None:
    await _rules_rows(db)
    with _client([role]) as c:
        summary = c.get(f"{INBOX}/summary").json()
        assert RULE_KEY not in _ids(summary) and "rules" not in (summary.get("counts") or {}).get("by_category", {})
        listed = c.get(INBOX, params={"state": "open,acknowledged,resolved"}).json()
        assert RULE_KEY not in _ids(listed)
        assert c.get(f"{INBOX}/{RULE_KEY}").status_code == 404
        assert c.post(f"{INBOX}/{RULE_KEY}/read").status_code == 404
        assert c.post(f"{INBOX}/{RULE_KEY}/snooze", json={"for": "1h"}).status_code == 404
        assert c.post(f"{INBOX}/{RULE_KEY}/ack").status_code == 403
        assert c.post(f"{INBOX}/{RULE_KEY}/close", json={"reason": "x"}).status_code == 403
        c.post(f"{INBOX}/read-all")
    reads = db["notification_reads"].docs if "notification_reads" in db.colls else []
    assert all(RULE_KEY not in json.dumps(d, default=str) for d in reads)


@pytest.mark.parametrize("role", ["auditor", "policy_editor"])
@pytest.mark.asyncio
async def test_a_full_view_role_still_sees_every_other_row_and_a_row_without_category(db, no_sync, stale_dir, role) -> None:
    await _rules_rows(db)
    with _client([role]) as c:
        listed = _ids(c.get(INBOX, params={"state": "open,acknowledged"}).json())
        summary = c.get(f"{INBOX}/summary").json()
    everything = {d["_id"] for d in db["notifications_inbox"].docs}
    assert listed == everything - {RULE_KEY}
    assert NO_CAT in listed and NO_CAT in _ids(summary)


@pytest.mark.parametrize("role", ["soc_analyst", "helpdesk"])
@pytest.mark.asyncio
async def test_the_narrow_scopes_are_unchanged(db, no_sync, stale_dir, role: str) -> None:
    from sidecar.tests.test_w8c_bell import SCOPE

    await _rules_rows(db)
    with _client([role]) as c:
        assert _ids(c.get(INBOX).json()) == SCOPE[role]


@pytest.mark.parametrize("role", ["admin", "superadmin"])
@pytest.mark.asyncio
async def test_admins_see_the_rules_row(db, no_sync, stale_dir, role: str) -> None:
    await _rules_rows(db)
    with _client([role]) as c:
        assert RULE_KEY in _ids(c.get(INBOX).json())
        assert RULE_KEY in _ids(c.get(f"{INBOX}/summary").json())
        assert c.get(f"{INBOX}/{RULE_KEY}").status_code == 200


@pytest.mark.asyncio
async def test_the_bell_cache_never_serves_rules_rows_across_roles(db, no_sync, stale_dir) -> None:
    await _rules_rows(db)
    with _client(["admin"], user="ana") as c:
        assert RULE_KEY in _ids(c.get(f"{INBOX}/summary").json())
    with _client(["auditor"], user="ana") as c:  # the same person, within the 10 s cache
        assert RULE_KEY not in _ids(c.get(f"{INBOX}/summary").json())
    assert {k[0] for k in bell_mod._cache} == {"all", "all-rules"}


# --- made_by_viewer ---------------------------------------------------------------------------------------


@pytest.mark.parametrize("user,mine", [("ana", True), ("bob", False)])
@pytest.mark.asyncio
async def test_made_by_viewer_is_per_request_and_never_stored(db, no_sync, stale_dir, user: str, mine: bool) -> None:
    await _rules_rows(db, given_by="ana")
    with _client(["admin"], user=user) as c:
        items = {i["id"]: i for i in c.get(INBOX).json()["items"]}
        top = {i["id"]: i for i in c.get(f"{INBOX}/summary").json()["top"]}
        one = c.get(f"{INBOX}/{RULE_KEY}").json()["item"]
    assert items[RULE_KEY]["made_by_viewer"] is mine and top[RULE_KEY]["made_by_viewer"] is mine
    assert one["made_by_viewer"] is mine
    assert all("made_by_viewer" not in i for k, i in items.items() if k != RULE_KEY)
    assert all("made_by_viewer" not in i for k, i in top.items() if k != RULE_KEY)
    assert all("made_by_viewer" not in d for d in db["notifications_inbox"].docs)


# --- e-mail --------------------------------------------------------------------------------------------------


class _PrefsColl(MiniColl):
    """``notification_prefs`` with the refresh filter's ``$not`` (W8's MiniColl has no ``$not``)."""

    def __init__(self) -> None:
        super().__init__("notification_prefs")
        self.updates: list[dict] = []
        self.fail: BaseException | None = None
        self.slow = 0.0

    async def update_one(self, flt, update, upsert=False):
        self.updates.append(flt)
        if self.slow:
            await asyncio.sleep(self.slow)
        if self.fail is not None:
            raise self.fail
        target = next((d for d in self.docs if _match_not(d, flt)), None)
        if target is None:
            if not upsert:
                return SimpleNamespace(modified_count=0, matched_count=0, upserted_id=None)
            return await super().update_one({"_id": flt["_id"]}, update, upsert=True)
        return await super().update_one({"_id": target["_id"]}, update)


def _match_not(doc: dict, flt: dict) -> bool:
    for k, v in flt.items():
        if k == "$or":
            if not any(_match_not(doc, sub) for sub in v):
                return False
        elif isinstance(v, dict) and "$not" in v:
            if _match_not(doc, {k: v["$not"]}):
                return False
        elif not _match(doc, {k: v}):
            return False
    return True


@pytest.fixture
def prefs(db) -> _PrefsColl:
    coll = _PrefsColl()
    db.colls["notification_prefs"] = coll
    return coll


def _row(uid: str, roles: list[str] | None, at: datetime | None, **kw) -> dict:
    doc = {"_id": uid, "email": f"{uid}@corp.example", **preferences.default_prefs(f"{uid}@corp.example")}
    if roles is not None:
        doc["console_roles"] = roles
    if at is not None:
        doc["console_roles_at"] = at
    doc.update(kw)
    return doc


def _rules_item(now: datetime) -> dict:
    return {"id": RULE_KEY, "name": "rules.more_than_group", "category": "rules", "state": "open", "count": 1,
            "severity": "warning", "title": "A person was given more than their group", "opened_at": now}


def _mails(doc: dict, now: datetime) -> list[dict]:
    mails, _st = dispatch.plan(str(doc["_id"]), preferences.normalize(doc), {"created_at": now - timedelta(hours=1)},
                               [_rules_item(now)], now, ZoneInfo("UTC"))
    return mails


def test_rules_mail_only_for_fresh_admin_roles() -> None:
    now = datetime.now(UTC)
    sent = _mails(_row("ana", ["admin"], now - timedelta(days=6)), now)
    assert len(sent) == 1 and sent[0]["subject"] == "[Amastan · Rules] A person was given more than their group"
    assert len(_mails(_row("boss", ["superadmin"], now), now)) == 1
    for doc in (
        _row("leila", ["auditor"], now),
        _row("pe", ["policy_editor"], now),
        _row("old", None, None),  # a row from before 2b
        _row("stale", ["admin"], now - timedelta(days=7, minutes=1)),  # 7 days without a refresh
        _row("noat", ["admin"], None),
        _row("shared:ops@corp.example", ["admin"], now, kind="shared"),
    ):
        assert _mails(doc, now) == [], doc["_id"]


def test_recorded_roles_expire_after_7_days_and_a_naive_time_is_utc() -> None:
    now = datetime.now(UTC)
    assert preferences.recorded_roles(_row("a", ["admin"], now - timedelta(days=6)), now=now) == {"admin"}
    assert preferences.recorded_roles(_row("a", ["admin"], now - timedelta(days=8)), now=now) == set()
    naive = (now - timedelta(days=1)).replace(tzinfo=None)
    assert preferences.recorded_roles(_row("a", ["admin"], naive), now=now) == {"admin"}
    assert preferences.recorded_roles(_row("a", "admin", now), now=now) == set()  # not a list
    assert preferences.ROLES_TTL == timedelta(days=7) and preferences.ROLES_REWRITE_AFTER == timedelta(days=1)


def test_a_rules_row_never_reaches_chat_or_traps() -> None:
    now = datetime.now(UTC)
    posts, _st = dispatch.chat_plan({"created_at": now - timedelta(hours=1)}, [_rules_item(now)], now)
    assert posts == []


@pytest.mark.parametrize("role,shown", [("admin", True), ("superadmin", True), ("auditor", False), ("policy_editor", False)])
def test_get_preferences_shows_rules_only_to_admins(db, prefs, role: str, shown: bool) -> None:
    with _client([role], user="ana") as c:
        body = c.get(PREFS).json()
    assert body["category_order"] == [c for c in preferences.CATEGORIES if c != "rules" or shown]
    if shown:
        assert body["categories"]["rules"] == {"frequency": "immediate", "channels": ["email"], "locked": False}
    else:
        assert body["categories"]["rules"] == {"frequency": "off", "channels": [], "locked": True}


def test_put_records_the_sessions_roles_never_the_clients(db, prefs) -> None:
    sent = {"categories": {"rules": {"frequency": "daily"}}, "console_roles": ["admin"],
            "console_roles_at": "2099-01-01T00:00:00Z"}
    with _client(["auditor"], user="leila") as c:
        r = c.put(PREFS, json=sent)
    assert r.status_code == 200, r.text
    assert r.json()["categories"]["rules"] == {"frequency": "off", "channels": [], "locked": True}
    row = prefs.by_id("leila")
    assert row["console_roles"] == ["auditor"] and isinstance(row["console_roles_at"], datetime)
    assert row["categories"]["rules"]["frequency"] == "off"
    with _client(["admin"], user="ana") as c:
        c.put(PREFS, json={**sent, "console_roles": ["superadmin", "admin"]})
    row = prefs.by_id("ana")
    assert row["console_roles"] == ["admin"] and row["categories"]["rules"]["frequency"] == "daily"


def test_a_shared_mailbox_never_gets_rules(db, prefs) -> None:
    saved = asyncio.run(preferences.save_shared({"email": "ops@corp.example", "categories": {"rules": {"frequency": "immediate"}}}, actor="ana"))
    assert saved["categories"]["rules"] == {"frequency": "off", "channels": [], "locked": True}


@pytest.mark.parametrize("path", [PREFS, f"{INBOX}/summary"])
def test_the_refresh_records_the_roles_on_an_existing_row(db, no_sync, prefs, path: str) -> None:
    prefs.docs.append(_row("ana", None, None))
    with _client(["admin"], user="ana") as c:
        assert c.get(path).status_code == 200
    row = prefs.by_id("ana")
    assert row["console_roles"] == ["admin"] and isinstance(row["console_roles_at"], datetime)


@pytest.mark.parametrize("path", [PREFS, f"{INBOX}/summary"])
def test_the_refresh_never_creates_a_row(db, no_sync, prefs, path: str) -> None:
    with _client(["admin"], user="ana") as c:
        assert c.get(path).status_code == 200
    assert prefs.docs == []


def test_the_refresh_writes_on_a_change_or_once_a_day(db, no_sync, prefs) -> None:
    now = datetime.now(UTC)
    recent = now - timedelta(hours=2)
    prefs.docs.append(_row("ana", ["admin"], recent))
    with _client(["admin"], user="ana") as c:
        c.get(PREFS)
    assert prefs.by_id("ana")["console_roles_at"] == recent  # same roles, refreshed under a day ago: no write
    preferences._roles_memo.clear()
    with _client(["admin", "auditor"], user="ana") as c:
        c.get(PREFS)
    row = prefs.by_id("ana")
    assert row["console_roles"] == ["admin", "auditor"] and row["console_roles_at"] > recent
    preferences._roles_memo.clear()
    row["console_roles_at"] = now - timedelta(hours=25)
    with _client(["admin", "auditor"], user="ana") as c:
        c.get(PREFS)
    assert prefs.by_id("ana")["console_roles_at"] > now - timedelta(minutes=1)


def test_the_memo_saves_the_round_trip_for_an_hour(db, no_sync, prefs, monkeypatch: pytest.MonkeyPatch) -> None:
    clock = [1000.0]
    monkeypatch.setattr(preferences, "time", SimpleNamespace(monotonic=lambda: clock[0]))
    prefs.docs.append(_row("ana", ["admin"], datetime.now(UTC)))
    with _client(["admin"], user="ana") as c:
        c.get(PREFS)
        c.get(f"{INBOX}/summary")
        assert len(prefs.updates) == 1
        clock[0] += 3601
        c.get(PREFS)
    assert len(prefs.updates) == 2


def test_the_memo_is_bounded(db, prefs, monkeypatch: pytest.MonkeyPatch) -> None:
    assert preferences._ROLES_MEMO_MAX == 10_000
    monkeypatch.setattr(preferences, "_ROLES_MEMO_MAX", 3)

    async def run() -> None:
        for i in range(3):
            await preferences.refresh_console_roles(f"u{i}", ["admin"])
        assert len(preferences._roles_memo) == 3
        await preferences.refresh_console_roles("u3", ["admin"])
        assert set(preferences._roles_memo) == {"u3"}

    asyncio.run(run())


def test_a_failed_refresh_backs_off_60_s_and_never_changes_an_answer(db, no_sync, prefs, monkeypatch) -> None:
    clock = [1000.0]
    monkeypatch.setattr(preferences, "time", SimpleNamespace(monotonic=lambda: clock[0]))
    monkeypatch.setattr(preferences, "_ROLES_WRITE_TIMEOUT_SECONDS", 0.05)
    prefs.docs.append(_row("ana", ["auditor"], None))
    with _client(["admin"], user="ana") as c:
        good_prefs, good_summary = c.get(PREFS).json(), c.get(f"{INBOX}/summary").json()
    preferences._roles_memo.clear()
    prefs.updates.clear()
    prefs.docs[0].pop("console_roles_at", None)
    prefs.slow = 1.0  # times out at the bound
    bell_mod.clear_cache()
    with _client(["admin"], user="ana") as c:
        s1 = c.get(f"{INBOX}/summary")
        s2 = c.get(f"{INBOX}/summary")
        p1 = c.get(PREFS)
        assert len(prefs.updates) == 1  # one attempt in the 60 s
        assert s1.status_code == s2.status_code == p1.status_code == 200
        assert p1.json() == good_prefs
        assert s1.json()["top"] == good_summary["top"] and s1.json()["counts"] == good_summary["counts"]
        clock[0] += 61
        prefs.slow, prefs.fail = 0.0, RuntimeError("store down (test)")
        assert c.get(f"{INBOX}/summary").status_code == 200
        assert len(prefs.updates) == 2  # a new attempt after 60 s; it fails too
        assert c.get(PREFS).status_code == 200 and len(prefs.updates) == 2
    assert preferences._ROLES_BACKOFF_SECONDS == 60.0


@pytest.mark.parametrize("path", [PREFS, f"{INBOX}/summary"])
def test_an_api_token_never_refreshes_the_roles(db, no_sync, prefs, path: str) -> None:
    at = datetime.now(UTC) - timedelta(days=3)
    prefs.docs.append(_row("token:t1", ["admin"], at))
    with _client(["admin"], user="token:t1") as c:
        assert c.get(path).status_code == 200
    assert prefs.updates == [] and prefs.by_id("token:t1")["console_roles_at"] == at


def test_a_token_principal_by_claim_never_refreshes_the_roles(db, prefs) -> None:
    from sidecar.app.notifications import routes

    token = Identity(tenant_id="global", user_id="svc", claims={"api_token_id": "t1"}, roles=["admin"])
    prefs.docs.append(_row("svc", ["admin"], None))
    asyncio.run(routes._refresh_mail_roles(token))
    assert prefs.updates == []


# --- W8's pin: categories always travel with hidden ------------------------------------------------------

_SCOPED = {"mongo_filter", "scope_key", "summary", "read_inbox", "list_items"}
_POSITIONAL = {"mongo_filter", "scope_key"}  # categories, hidden


def _scoped_calls(tree: ast.AST) -> list[tuple[int, str, bool]]:
    out = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        f = node.func
        name = f.id if isinstance(f, ast.Name) else f.attr if isinstance(f, ast.Attribute) else ""
        if name not in _SCOPED:
            continue
        kws = {k.arg for k in node.keywords}
        cats = "categories" in kws or (name in _POSITIONAL and len(node.args) >= 1)
        if not cats:
            continue
        hidden = "hidden" in kws or (name in _POSITIONAL and len(node.args) >= 2)
        out.append((node.lineno, name, hidden))
    return out


def test_every_call_with_categories_also_passes_hidden() -> None:
    seen, missing = [], []
    for path in sorted(APP.rglob("*.py")):
        for line, name, hidden in _scoped_calls(ast.parse(path.read_text(encoding="utf-8"))):
            rel = f"{path.relative_to(APP)}:{line} {name}"
            seen.append(rel)
            if not hidden:
                missing.append(rel)
    assert missing == [], missing
    files = {s.split(":")[0] for s in seen}
    assert {"notifications/routes.py", "notifications/bell.py", "notifications/inbox.py", "stale_read.py"} <= files
    assert len(seen) >= 9, seen


def test_the_pin_catches_a_call_without_hidden() -> None:
    src = "mongo_filter(cats)\nbell.summary(categories=c, user_id=u)\nlist_items(states=s, categories=c, hidden=h)\n"
    assert [(n, h) for _l, n, h in _scoped_calls(ast.parse(src))] == [
        ("mongo_filter", False), ("summary", False), ("list_items", True)
    ]


# --- the stale copies (CTO conditions) ---------------------------------------------------------------------


def _who(user: str, roles: list[str]) -> Identity:
    return Identity(tenant_id="default", user_id=user, claims={}, roles=roles)


async def _read(user: str, hidden: tuple) -> dict:
    return await stale_read.read_inbox(
        ["open"], _who(user, ["admin"]), categories=None, hidden=hidden, user_id=user, include_snoozed=False
    )


def _by_hidden(**kw):
    rows = [{"id": "evt:system.backup_failed", "category": "system"}]
    if not tuple(kw.get("hidden") or ()):
        rows.append({"id": RULE_KEY, "category": "rules"})
    return {"items": rows, "counts": {}, "available": True}


@pytest.mark.asyncio
async def test_a_copy_saved_without_hidden_is_never_served_with_hidden(bell) -> None:
    bell.side_effect = _by_hidden
    first = await _read("karim", ())
    assert RULE_KEY in _ids(first)
    bell.side_effect = RuntimeError("mongo stopped")
    with pytest.raises(HTTPException) as exc:
        await _read("karim", ("rules",))
    assert exc.value.status_code == 503
    bell.side_effect = _by_hidden
    own = await _read("karim", ("rules",))
    bell.side_effect = RuntimeError("mongo stopped")
    kept = await _read("karim", ("rules",))
    assert kept.get("stale_since") and _ids(kept) == _ids(own) and RULE_KEY not in _ids(kept)
    kept_admin = await _read("karim", ())
    assert RULE_KEY in _ids(kept_admin)


@pytest.mark.asyncio
async def test_equal_hidden_sets_share_one_copy(bell, tmp_path: Path) -> None:
    bell.side_effect = _by_hidden
    await _read("karim", ("rules", "rules"))
    bell.side_effect = RuntimeError("mongo stopped")
    kept = await _read("karim", ("rules",))
    assert kept.get("stale_since") and RULE_KEY not in _ids(kept)
    bell.side_effect = _by_hidden
    await _read("karim", ("rules",))
    assert len([p for p in (tmp_path / "stale").iterdir() if p.name.startswith("inbox-")]) == 1


@pytest.mark.asyncio
async def test_the_read_passes_hidden_to_the_list(bell) -> None:
    await _read("leila", ("rules",))
    bell.assert_awaited_once_with(
        states=["open"], categories=None, hidden=("rules",), user_id="leila", include_snoozed=False
    )


# --- the texts and the closed set ---------------------------------------------------------------------------

GUIDANCE_V3 = {
    "rules.more_than_group": (
        "A person was given more than their group",
        "A rule for one person gives them more access to a site or category than their groups do. Open Protect "
        "web › Rules and check that this person needs it. If so, acknowledge this "
        "item; that records who accepted it. If not, remove or narrow the rule, or give the access through a "
        "group. If the person's groups could not be read when the rule was saved, the check could not be done "
        "and this is raised anyway: check the directory on System › Service status, then decide. This stays "
        "open until an admin acknowledges it.",
    ),
    "rules.more_than_group.import": (
        "A rules import gave people more than their groups",
        "The rules import gave some people more access to sites or categories than their groups give them; the "
        "item shows how many. Open Protect web › Rules and review those person rules. Acknowledge the ones that "
        "are meant, and remove or narrow the rest, or move them to a group. This stays open until an admin "
        "acknowledges it.",
    ),
}


def test_the_guidance_is_w8s_v3_text_verbatim() -> None:
    for name, (title, todo) in GUIDANCE_V3.items():
        assert inbox.GUIDANCE[name] == (title, todo)
        assert inbox.guidance(name, "") == (title, todo)


def test_no_rules_guidance_says_the_rule_is_in_force() -> None:
    """FINDING W11-MORE-THAN-GROUP-IN-FORCE: no decision path reads the person and group rules yet (slice 6), so no
    rules item may say a rule is in force, in its title or its text."""
    names = [name for name in inbox.GUIDANCE if name.startswith("rules.")]
    assert {"rules.more_than_group", "rules.more_than_group.import"} <= set(names)  # never a vacuous pass
    for name in names:
        title, todo = inbox.GUIDANCE[name]
        assert "in force" not in f"{title} {todo}".casefold(), name


def test_the_mail_label_equals_the_console_label() -> None:
    for lang, loc in (("en", "en-US"), ("fr", "fr-FR")):
        for page in ("system", "overview"):
            text = json.loads((REPO / f"admin-ui/src/i18n/locales/{loc}/{page}.json").read_text(encoding="utf-8"))
            assert dispatch._LABEL[lang]["rules"] == text["notifPrefs"]["cat"]["rules"], (lang, page)
    assert (dispatch._LABEL["en"]["rules"], dispatch._LABEL["fr"]["rules"]) == ("Rules", "Règles")
    for page in ("system", "overview"):
        ar = json.loads((REPO / f"admin-ui/src/i18n/locales/ar-SA/{page}.json").read_text(encoding="utf-8"))
        assert ar["notifPrefs"]["cat"]["rules"] == "القواعد"


@pytest.mark.parametrize(
    "name,cat",
    [("rules.more_than_group", "rules"), ("rules.more_than_group.import", "rules"),
     ("rules.more_than_group_x", "security"), ("rules.other", "security"), ("rules", "security")],
)
def test_only_the_two_names_are_rules(name: str, cat: str) -> None:
    assert preferences.category_for(name, "warning") == cat


def test_the_rules_category_defaults() -> None:
    assert preferences.CATEGORIES["rules"] == ("immediate", False)
    assert preferences.default_prefs()["categories"]["rules"]["frequency"] == "immediate"
    assert preferences.normalize({})["categories"]["rules"] == {"frequency": "off", "channels": [], "locked": True}
    assert preferences.normalize({}, console_roles=["admin"])["categories"]["rules"]["frequency"] == "immediate"
