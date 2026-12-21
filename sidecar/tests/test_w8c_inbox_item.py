"""W8C-4 round 4 (review P2): one alert by id, GET /admin/notifications/inbox/{item_id}.

``/alerts?item=`` looked the id up in the scoped list, which is capped at 200 rows (``inbox.list_items``),
so an alert this person may see could be shown as "not found" once it fell out of that window. The
single-item read is ``require_role("console")`` and scoped by the same ``_item_in_scope`` the personal
actions use:
- an in-scope id is found wherever it sits in the list order (beyond row 200 too);
- an id of another role's areas gets the very same 404 as an id that does not exist (no oracle);
- a non-console session gets 403;
- snoozed and resolved rows are readable (an emailed link may point at either);
- a store that is not there or does not answer is 503 with ``available: false``, never 404;
- the GET never runs a sync job (``no_sync``).
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from sidecar.app import database
from sidecar.app.notifications import inbox
from sidecar.tests.test_w8c_bell import (  # noqa: F401 (fixtures)
    CONSOLE_ROLES,
    SCOPE,
    _client,
    _seed,
    db,
    no_sync,
)
from sidecar.tests.test_directory_reconcile import ad  # noqa: F401 (fixture used by test_w8c_bell)

URL = "/admin/notifications/inbox/{}"


@pytest.mark.asyncio
async def test_in_scope_item_beyond_the_200_row_list_window_is_found(db, no_sync) -> None:
    await _seed(db)
    for i in range(205):
        await inbox.upsert_firing(f"spray:{i}", source="sidecar", name="auth.login_spray", severity="warning")
    coll = db["notifications_inbox"]
    base = datetime.now(UTC)
    for i in range(205):
        coll.by_id(f"spray:{i}")["last_seen"] = base - timedelta(minutes=i)
    # the oldest in-scope row for soc_analyst sorts after row 200 of the list
    coll.by_id("auth.login_spray")["last_seen"] = base - timedelta(days=30)
    with _client(["soc_analyst"]) as c:
        listed = c.get("/admin/notifications/inbox", params={"state": "open,acknowledged,resolved"}).json()
        assert len(listed["items"]) == 200
        assert "auth.login_spray" not in {i["id"] for i in listed["items"]}
        r = c.get(URL.format("auth.login_spray"))
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["available"] is True
    assert body["item"]["id"] == "auth.login_spray"
    assert body["item"]["state"] == inbox.OPEN
    assert body["item"]["read"] is False
    assert isinstance(body["item"]["last_seen"], str)


@pytest.mark.parametrize("role", CONSOLE_ROLES)
@pytest.mark.asyncio
async def test_every_console_role_reads_each_item_of_its_scope_and_no_other(db, no_sync, role) -> None:
    await _seed(db)
    with _client([role]) as c:
        for item_id in sorted(SCOPE["admin"]):
            r = c.get(URL.format(item_id))
            if item_id in SCOPE[role]:
                assert r.status_code == 200, (role, item_id, r.text)
                assert r.json()["item"]["id"] == item_id
            else:
                assert r.status_code == 404, (role, item_id, r.text)


@pytest.mark.asyncio
async def test_other_scope_id_gets_the_same_404_as_a_missing_id(db, no_sync) -> None:
    await _seed(db)
    with _client(["helpdesk"]) as c:
        outside = c.get(URL.format("auth.login_spray"))
        missing = c.get(URL.format("no-such-alert"))
    assert outside.status_code == missing.status_code == 404
    assert outside.json() == missing.json()
    assert outside.headers.get("content-type") == missing.headers.get("content-type")
    assert "auth.login_spray" not in outside.text


@pytest.mark.parametrize("roles", [[], ["viewer"], ["dlp_partner"]])
@pytest.mark.asyncio
async def test_non_console_sessions_are_refused(db, no_sync, roles) -> None:
    await _seed(db)
    with _client(roles) as c:
        assert c.get(URL.format("am:disk")).status_code == 403
        assert c.get(URL.format("no-such-alert")).status_code == 403


@pytest.mark.asyncio
async def test_snoozed_item_is_readable_and_says_until_when(db, no_sync) -> None:
    await _seed(db)
    with _client(["soc_analyst"]) as c:
        assert c.post(URL.format("auth.login_spray") + "/snooze", json={"for": "1h"}).status_code == 200
        hidden = c.get("/admin/notifications/inbox").json()
        assert "auth.login_spray" not in {i["id"] for i in hidden["items"]}
        r = c.get(URL.format("auth.login_spray"))
    assert r.status_code == 200, r.text
    item = r.json()["item"]
    until = datetime.fromisoformat(item["snoozed_until"])
    assert until > datetime.now(UTC)


@pytest.mark.asyncio
async def test_resolved_item_is_readable_and_says_it_cleared_by_itself(db, no_sync) -> None:
    await _seed(db)
    await inbox.resolve("dlp:files_flagged")
    with _client(["soc_analyst"]) as c:
        r = c.get(URL.format("dlp:files_flagged"))
    assert r.status_code == 200, r.text
    item = r.json()["item"]
    assert item["state"] == inbox.RESOLVED
    assert item["cleared_by_itself"] is True


@pytest.mark.asyncio
async def test_read_mark_is_personal(db, no_sync) -> None:
    await _seed(db)
    with _client(["soc_analyst"], user="ana") as c:
        assert c.post(URL.format("auth.login_spray") + "/read").status_code == 200
        assert c.get(URL.format("auth.login_spray")).json()["item"]["read"] is True
    with _client(["soc_analyst"], user="omar") as c:
        assert c.get(URL.format("auth.login_spray")).json()["item"]["read"] is False


def test_no_store_is_503_unavailable_never_404(monkeypatch, no_sync) -> None:
    monkeypatch.setattr(database, "mongo_collection", None)
    with _client(["admin"]) as c:
        r = c.get(URL.format("am:disk"))
    assert r.status_code == 503, r.text
    assert r.json()["available"] is False


@pytest.mark.asyncio
async def test_store_that_does_not_answer_is_503_unavailable_never_404(db, no_sync, monkeypatch) -> None:
    await _seed(db)
    coll = db["notifications_inbox"]

    async def _down(*_a, **_k):
        raise ConnectionError("mongo down")

    monkeypatch.setattr(coll, "find_one", _down)
    with _client(["admin"]) as c:
        r = c.get(URL.format("am:disk"))
    assert r.status_code == 503, r.text
    assert r.json()["available"] is False


def test_summary_route_is_not_shadowed_by_the_item_route(db, no_sync) -> None:
    with _client(["admin"]) as c:
        r = c.get("/admin/notifications/inbox/summary")
    assert r.status_code == 200
    assert "item" not in r.json()
