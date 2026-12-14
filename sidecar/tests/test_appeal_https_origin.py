"""W2-PF9: appeals from inspected HTTPS block pages, refusals that cost nothing, answers a person can read.

Proof attempt 3 (reports/w2-qa-proof.md, "Attempt 3: the appeal"):

1. From an inspected HTTPS block page Chromium posted the appeal with ``Origin: null`` and no Referer,
   and the sidecar refused it (403). The page now carries ``<meta name="referrer" content="origin">``, so
   the browser sends the blocked site's origin (the real-browser proof:
   test_appeal_https_browser_live.py). The sidecar is NOT widened: ``Origin: null`` with no Referer is
   still refused, whatever token the form carries (valid, missing, used, another URL's).
2. A refused appeal (the token already used) took the address's 5-minute slot, so the next valid appeal
   got 429. Only a stored appeal takes the slot now; refusals have their own, generous hourly limit.
   And a browser form post is answered with a small page in the block page's language, not JSON.
3. ``APPEAL_BYPASS_HOST`` set to the management address: the filter keeps the data address, and the
   sidecar now says so (start log, inbox).
"""

from __future__ import annotations

import logging
import re

import pytest
from fastapi.testclient import TestClient

from sidecar.app import appeals as appeals_mod
from sidecar.app import classifier_io
from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.app import warn_proceed
from sidecar.app.appeal_tokens import consume_appeal_token, generate_csrf_token, issue_appeal_token, verify_appeal_token
from sidecar.app.block_page_i18n import BLOCK_PAGE_STRINGS, LOCALE_CODES
from sidecar.tests.test_admin_routes_coverage import PolicyRedis
from sidecar.tests.test_appeals_and_block_html import fake_appeals_store  # noqa: F401 (fixture)
from sidecar.tests.test_logs_api import _patch_lifespan_deps

DATA = "192.0.2.10"
BLOCKED = "https://blocked.example/path"
SITE = "https://blocked.example"
BROWSER = {"Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"}
REFERRER_META = '<meta name="referrer" content="origin"/>'
ERR_KEYS = ("appeal_err_title", "appeal_err_refused", "appeal_err_reload", "appeal_err_wait", "appeal_err_too_many",
            "appeal_err_busy")  # fmt: skip


def _form(url: str = BLOCKED, user: str = "anonymous") -> dict[str, str]:
    csrf = generate_csrf_token()
    token = issue_appeal_token(tenant_id="global", user_id=user, url=url, csrf_token=csrf)
    return {"url": url, "appeal_token": token, "csrf_token": csrf, "reason": "needed for work"}


@pytest.fixture
def box(monkeypatch, jwt_key_paths, fake_appeals_store):  # noqa: F811
    _patch_lifespan_deps(monkeypatch)
    rds = PolicyRedis()
    monkeypatch.setattr(database_mod, "redis_client", rds)
    monkeypatch.setattr(database_mod, "appeals_collection", fake_appeals_store)
    monkeypatch.setattr(config_mod, "APPEAL_BASE_URL", f"http://{DATA}")
    monkeypatch.setattr(config_mod, "APPEAL_BYPASS_HOST", DATA)
    monkeypatch.setattr(appeals_mod, "client_ip_for_rate_limit", lambda _request: "10.9.8.7")
    with TestClient(app_main.app) as client:
        yield client, rds, fake_appeals_store


# ---- 1. the page makes the browser send its origin; the sidecar is not widened

def test_the_block_page_asks_the_browser_to_send_its_origin(monkeypatch, jwt_key_paths):
    monkeypatch.setattr(config_mod, "APPEAL_BASE_URL", f"http://{DATA}")
    page = classifier_io.build_block_page_html(BLOCKED, "global", "anonymous", "", lang="fr-FR")
    head = page.split("</head>", 1)[0]
    assert REFERRER_META in head, "without it a browser sends Origin: null from an HTTPS page to an http:// address"
    # The form says which language the page is in, for the answer to the post.
    assert re.search(r'<input type="hidden" name="lang" value="fr"/>', page)


def test_the_warning_page_asks_the_browser_to_send_its_origin(monkeypatch, jwt_key_paths):
    """"Continue anyway" posts to the same address from the same kind of page: same fix, same check."""
    monkeypatch.setattr(config_mod, "APPEAL_BASE_URL", f"http://{DATA}")
    page = warn_proceed.build_warn_page_html("https://warned.example/x", "global", "alice", "10.9.8.7")
    assert REFERRER_META in page.split("</head>", 1)[0]


def test_what_chromium_sends_from_the_fixed_https_page_is_accepted(box):
    """Origin and Referer as Chromium sent them after "Send anyway" with the referrer policy origin."""
    client, _, store = box
    r = client.post("/appeal", data=_form(), headers={"Origin": SITE, "Referer": f"{SITE}/"})
    assert r.status_code == 200, r.text
    assert store.docs[-1]["url"] == BLOCKED


@pytest.mark.parametrize("token", ["valid", "none", "used", "another url"])
def test_origin_null_without_a_referer_is_refused_whatever_the_token(box, token):
    """The forged post: Origin null, no Referer. Never stored, whatever the body carries."""
    client, _, store = box
    form = _form()
    if token == "none":
        form.pop("appeal_token")
        form.pop("csrf_token")
    elif token == "used":
        _use_up(client, form)
    elif token == "another url":
        other = _form("https://other.example/x")
        form.update(appeal_token=other["appeal_token"], csrf_token=other["csrf_token"])
    r = client.post("/appeal", data=form, headers={"Origin": "null"})
    assert r.status_code in (401, 403), (token, r.status_code, r.text)
    assert not store.docs
    # ... and with no Origin header at all.
    r = client.post("/appeal", data=form)
    assert r.status_code in (401, 403) and not store.docs


def test_origin_null_is_not_accepted_for_continue_anyway_either(box, monkeypatch, jwt_key_paths):
    client, _, _ = box
    monkeypatch.setattr(config_mod, "AI_ONLY_ACTION", "warn")
    url = "https://warned.example/x"
    csrf = generate_csrf_token()
    tok = warn_proceed.issue_proceed_token(tenant_id="global", user_id="alice", client_ip="10.9.8.7", url=url, csrf_token=csrf)
    r = client.post("/appeal", data={"action": "proceed", "url": url, "proceed_token": tok, "csrf_token": csrf},
                    headers={"Origin": "null"}, follow_redirects=False)  # fmt: skip
    assert r.status_code == 403
    r = client.post("/appeal", data={"action": "proceed", "url": url, "proceed_token": tok, "csrf_token": csrf},
                    headers={"Origin": "https://warned.example"}, follow_redirects=False)  # fmt: skip
    assert r.status_code == 303


# ---- 2. the 5-minute slot is taken by a stored appeal only; refusals have their own limit

def _use_up(client, form: dict) -> None:
    """Mark the form's appeal token used, as a stored appeal does."""
    claims = verify_appeal_token(form["appeal_token"], csrf_token=form["csrf_token"], url=form["url"],
                                 public_key_pem=appeals_mod._load_jwt_public_key())  # fmt: skip
    client.portal.call(lambda: consume_appeal_token(claims[2], exp=claims[3]))


def test_a_refused_appeal_does_not_take_the_five_minute_slot(box):
    """QA's sequence: a used token was refused (401) after the slot was taken, the next valid appeal got 429."""
    client, _, store = box
    used = _form()
    _use_up(client, used)
    r = client.post("/appeal", data=used, headers={"Origin": SITE})
    assert r.status_code == 401 and "already used" in r.json()["detail"]
    r = client.post("/appeal", data=_form(), headers={"Origin": SITE})
    assert r.status_code == 200, r.text
    assert len(store.docs) == 1
    # A stored appeal still takes the slot.
    r = client.post("/appeal", data=_form(), headers={"Origin": SITE})
    assert r.status_code == 429 and "5 minutes" in r.json()["detail"]


def test_a_store_failure_gives_the_slot_back(box, monkeypatch):
    """The answer says "reload the block page and submit again": that must not end in 429."""
    client, _, store = box
    real = store.insert_one
    fails = [True]

    async def _once(doc):
        if fails.pop() if fails else False:
            raise RuntimeError("mongo down")
        return await real(doc)

    monkeypatch.setattr(store, "insert_one", _once)
    r = client.post("/appeal", data=_form(), headers={"Origin": SITE})
    assert r.status_code == 503 and "Reload the block page" in r.json()["detail"]
    r = client.post("/appeal", data=_form(), headers={"Origin": SITE})
    assert r.status_code == 200, r.text


def test_a_flood_of_refusals_is_limited_on_its_own(box, monkeypatch, caplog):
    client, _, store = box
    monkeypatch.setattr(config_mod, "APPEAL_MAX_REFUSALS_PER_HOUR", 3)
    for _ in range(3):
        bad = _form()
        bad["csrf_token"] = "wrong"
        assert client.post("/appeal", data=bad, headers={"Origin": SITE}).status_code == 401
    with caplog.at_level(logging.INFO, logger=appeals_mod.logger.name):
        r = client.post("/appeal", data=_form(), headers={"Origin": SITE})
    assert r.status_code == 429 and "refused" in r.json()["detail"].lower(), r.text
    assert not store.docs
    assert any("appeal refused" in rec.getMessage() and "429" in rec.getMessage() for rec in caplog.records)


def test_the_default_refusal_limit_is_generous():
    assert config_mod.APPEAL_MAX_REFUSALS_PER_HOUR >= 30


def test_every_refusal_is_logged_with_its_reason_never_the_form(box, caplog):
    client, _, _ = box
    form = _form()
    with caplog.at_level(logging.INFO, logger=appeals_mod.logger.name):
        client.post("/appeal", data=form, headers={"Origin": "null"})
    lines = [rec.getMessage() for rec in caplog.records if "appeal refused" in rec.getMessage()]
    assert len(lines) == 1 and "403" in lines[0] and "Origin or Referer required" in lines[0], lines
    assert form["appeal_token"] not in lines[0] and form["csrf_token"] not in lines[0]


# ---- 2b. a browser gets a page it can read, in the block page's language; an API caller gets JSON

def test_every_language_has_the_answer_texts():
    for code in LOCALE_CODES:
        for key in ERR_KEYS + ("appeal_ok",):
            assert BLOCK_PAGE_STRINGS[code].get(key), (code, key)


def test_a_browser_form_post_that_is_refused_gets_a_page_in_the_block_pages_language(box):
    client, _, _ = box
    fr = BLOCK_PAGE_STRINGS["fr-FR"]
    r = client.post("/appeal", data={**_form(), "lang": "fr"}, headers={**BROWSER, "Origin": "null"})
    assert r.status_code == 403
    assert r.headers["content-type"].startswith("text/html")
    assert '<html lang="fr" dir="ltr">' in r.text and fr["appeal_err_refused"] in r.text and fr["appeal_err_title"] in r.text
    assert "detail" not in r.text and "Origin or Referer" not in r.text


def test_the_language_comes_from_accept_language_when_the_form_has_none(box):
    client, _, _ = box
    ar = BLOCK_PAGE_STRINGS["ar-SA"]
    r = client.post("/appeal", data=_form(), headers={**BROWSER, "Origin": "null", "Accept-Language": "ar,en;q=0.5"})
    assert '<html lang="ar" dir="rtl">' in r.text and ar["appeal_err_refused"] in r.text


def test_an_odd_language_value_is_never_repeated(box):
    client, _, _ = box
    r = client.post("/appeal", data={**_form(), "lang": '"><script>x</script>'}, headers={**BROWSER, "Origin": "null"})
    assert "<script>" not in r.text and '<html lang="en" dir="ltr">' in r.text


@pytest.mark.parametrize(
    ("setup", "status", "key"),
    [("wait", 429, "appeal_err_wait"), ("used", 401, "appeal_err_reload"), ("flood", 429, "appeal_err_too_many")],
)
def test_each_refusal_says_what_to_do(box, monkeypatch, setup, status, key):
    client, _, store = box
    de = BLOCK_PAGE_STRINGS["de-DE"]
    form = _form()
    if setup == "wait":
        assert client.post("/appeal", data=_form(), headers={"Origin": SITE}).status_code == 200
    elif setup == "used":
        _use_up(client, form)
    else:
        monkeypatch.setattr(config_mod, "APPEAL_MAX_REFUSALS_PER_HOUR", 1)
        client.post("/appeal", data={**_form(), "csrf_token": "wrong"}, headers={"Origin": SITE})
    r = client.post("/appeal", data={**form, "lang": "de"}, headers={**BROWSER, "Origin": SITE})
    assert r.status_code == status and de[key] in r.text, (setup, r.status_code, r.text[:400])


def test_a_stored_appeal_thanks_the_browser_in_its_language(box):
    client, _, _ = box
    r = client.post("/appeal", data={**_form(), "lang": "fr"}, headers={**BROWSER, "Origin": SITE})
    assert r.status_code == 200 and '<html lang="fr"' in r.text and BLOCK_PAGE_STRINGS["fr-FR"]["appeal_ok"] in r.text


def test_an_api_caller_still_gets_json(box):
    client, _, _ = box
    r = client.post("/appeal", data={**_form(), "lang": "fr"}, headers={"Origin": "null", "Accept": "application/json"})
    assert r.status_code == 403 and r.json()["detail"] == "Origin or Referer required for appeal submission"
    r = client.post("/appeal", data=_form(), headers={"Origin": "null"})          # curl: Accept */*
    assert r.headers["content-type"].startswith("application/json")
