"""W2-PF4: the block page on a real box (F-015 after the Wave 2 proof).

W2-P's tests called the page builder. On the proof appliance a French and an Arabic browser got
``<html lang="en" dir="ltr">``, English first, and every view after the first got a 163-byte English
fragment from the filter. These tests pin what was missing in front of the builder:

- the language is the request's ``Accept-Language``, chosen on the appliance, and the page is rendered
  in that one language (no script needed to read it);
- the page's own Content-Security-Policy allows the page's own script and style (the hash is over the
  exact text between the tags);
- nothing on the page links to a ``GET`` of the appeal address;
- ``POST /block-page``: the page for a request the filter blocked itself (its block list, a cached
  verdict), for the filter's identity only, a fresh single-use token on every call;
- two users, two languages: neither the classify coalescer nor ``/block-page`` ever hands one
  requester the other's page, language or token (F-010);
- the texts the filter answers with on its own travel in the plugin config.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import html.parser
import json
import re
from pathlib import Path
from unittest.mock import AsyncMock

import jwt
import pytest
from fastapi import Request
from fastapi.testclient import TestClient

from sidecar.app import appeal_tokens, block_page, classifier as classifier_mod, classifier_io, classify_inflight, config
from sidecar.app import auth as auth_mod
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.app.auth import Identity
from sidecar.app.block_page_i18n import (
    BLOCK_PAGE_STRINGS,
    LOCALE_CODES,
    REASON_I18N,
    edge_block_texts,
    pick_locale,
    reason_text,
)
from sidecar.app.edge_policy.wasm_bundle import build_wasm_plugin_config_payload
from sidecar.app.jwt_tokens import issue_access_token, issue_classify_service_token
from sidecar.tests.test_admin_routes_coverage import PolicyRedis
from sidecar.tests.test_logs_api import _patch_lifespan_deps

FIXTURES = Path(__file__).resolve().parent / "fixtures"
VECTORS = json.loads((FIXTURES / "accept_language_vectors.json").read_text(encoding="utf-8"))
URL = "http://blocked.example/account/login?session=secret"
ENGLISH_ONLY = ("Access blocked", "Submit appeal", "Request a review (optional)", "Copy reference", "Questions? Contact")


class _Page(html.parser.HTMLParser):
    """The root tag, the title, the forms, the links and the exact text of each style and script."""

    def __init__(self, text: str):
        super().__init__(convert_charrefs=True)
        self.root: dict[str, str] = {}
        self.title = ""
        self.forms: list[dict] = []
        self.links: list[str] = []
        self.inline_style_attrs = 0
        self.handlers: list[str] = []
        self.csp = ""
        self._in = ""
        self.feed(text)
        self.close()

    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag == "html":
            self.root = a
        elif tag == "title":
            self._in = "title"
        elif tag == "form":
            self.forms.append({"method": a.get("method", "get").lower(), "action": a.get("action", "")})
        elif tag == "a" and "href" in a:
            self.links.append(a["href"])
        elif tag == "meta" and a.get("http-equiv", "").lower() == "content-security-policy":
            self.csp = a.get("content", "")
        if "style" in a:
            self.inline_style_attrs += 1
        self.handlers += [k for k in a if k.startswith("on")]

    def handle_endtag(self, tag):
        if tag == "title":
            self._in = ""

    def handle_data(self, data):
        if self._in == "title":
            self.title += data


def _sha256_source(text: str) -> str:
    return "'sha256-" + base64.b64encode(hashlib.sha256(text.encode("utf-8")).digest()).decode("ascii") + "'"


def _directive(csp: str, name: str) -> str:
    for part in csp.split(";"):
        words = part.split()
        if words and words[0] == name:
            return " ".join(words[1:])
    return ""


def _token(page: str) -> str:
    return re.search(r'name="appeal_token" value="([^"]+)"', page).group(1)


def _csrf(page: str) -> str:
    return re.search(r'name="csrf_token" value="([^"]+)"', page).group(1)


def _claims(page: str) -> dict:
    return jwt.decode(_token(page), options={"verify_signature": False})


def _build(locale: str | None = None, **kw) -> str:
    return classifier_io.build_block_page_html(URL, "t-acme", "alice", "", decided_by="block_list", request_id="ref-1", lang=locale, **kw)


# ---- the language is the request's Accept-Language


@pytest.mark.parametrize("case", VECTORS, ids=[repr(c["header"]) for c in VECTORS])
def test_language_choice_follows_accept_language(case) -> None:
    assert pick_locale(case["header"]) == case["locale"]


def test_language_choice_survives_any_input() -> None:
    for raw in (None, 7, "fr" * 5000, ";;;,,,", "q=1", "fr;q=1;q=0", b"fr"):
        assert pick_locale(raw) in LOCALE_CODES  # type: ignore[arg-type]


@pytest.mark.parametrize("locale", LOCALE_CODES)
def test_page_is_rendered_in_one_language(locale: str, jwt_key_paths) -> None:
    copy = BLOCK_PAGE_STRINGS[locale]
    page = _build(locale)
    parsed = _Page(page)
    assert (parsed.root.get("lang"), parsed.root.get("dir")) == (copy["lang"], copy["dir"])
    assert parsed.title == copy["title"]
    for key in ("reason_heading", "reference_heading", "reason_label", "submit", "hint", "copy_ref"):
        assert copy[key] in html_unescaped(page), f"{locale}: {key}"
    assert "http://blocked.example/account/login" in page.split("</h1>", 1)[0]
    assert "secret" not in page.split("</h1>", 1)[0]
    if locale != "en-US":
        # The proof box served English first and the translation after it.
        for english in ENGLISH_ONLY:
            assert english not in page, f"{locale}: English text {english!r} on the page"
    assert "<noscript" not in page, "no second language block: the page is already in the reader's language"
    assert "your IT team" not in page or locale == "en-US"


def html_unescaped(page: str) -> str:
    import html as html_mod

    return html_mod.unescape(page)


def test_arabic_page_is_right_to_left(jwt_key_paths) -> None:
    page = _build("ar-SA")
    assert re.search(r'<html lang="ar" dir="rtl">', page)
    assert REASON_I18N["ar-SA"]["block_list"] in html_unescaped(page)
    assert REASON_I18N["en-US"]["block_list"] not in html_unescaped(page)
    # The address stays left to right inside the Arabic sentence.
    assert "<bdi>http://blocked.example/account/login</bdi>" in page


def test_reason_is_in_the_page_language_where_a_translation_exists(jwt_key_paths) -> None:
    for locale in ("en-US", "fr-FR", "ar-SA"):
        for decided_by in ("block_list", "override", "category", "ai", "default_block"):
            page = classifier_io.build_block_page_html(URL, "t", "u", "", decided_by=decided_by, lang=locale)
            assert reason_text(decided_by, locale) in html_unescaped(page), (locale, decided_by)


def test_page_language_defaults_to_english_and_follows_the_request(jwt_key_paths) -> None:
    async def scenario() -> tuple[str, str]:
        before = classifier_io.build_block_page_html(URL, "t", "u", "")
        block_page.set_request_language("fr-CA,fr;q=0.9,en;q=0.8")
        return before, classifier_io.build_block_page_html(URL, "t", "u", "")

    before, after = asyncio.run(scenario())
    assert '<html lang="en" dir="ltr">' in before
    assert '<html lang="fr" dir="ltr">' in after
    # Another request (another task) is not touched by it.
    assert '<html lang="en" dir="ltr">' in classifier_io.build_block_page_html(URL, "t", "u", "")


# ---- the page works in a browser: its CSP allows its own script and style


@pytest.mark.parametrize("show_rbi", [False, True])
def test_page_csp_allows_exactly_the_script_and_style_on_the_page(show_rbi: bool, jwt_key_paths) -> None:
    page = _build("fr-FR", show_rbi=show_rbi)
    parsed = _Page(page)
    assert parsed.csp, "no Content-Security-Policy on the page"
    styles = re.findall(r"<style>([\s\S]*?)</style>", page)
    scripts = re.findall(r"<script>([\s\S]*?)</script>", page)
    assert len(styles) == 1 and len(scripts) == 1, (len(styles), len(scripts))
    # A browser hashes the exact text between the tags, leading and trailing white space included.
    assert _sha256_source(styles[0]) in _directive(parsed.csp, "style-src").split()
    assert _sha256_source(scripts[0]) in _directive(parsed.csp, "script-src").split()
    assert "unsafe-inline" not in parsed.csp
    assert parsed.inline_style_attrs == 0 and parsed.handlers == [], "style attributes and on* handlers are refused by the CSP"
    assert not re.search(r"<script[^>]+src=", page) and "<link" not in page
    if show_rbi:
        # W3-R1 r4 ruling c: the remote-browser button is a top-level form post (no fetch, no
        # connect-src); form-action must let that form reach the appliance.
        assert not _directive(parsed.csp, "connect-src"), "the button no longer calls the appliance from script"
        rbi_action = next(f["action"] for f in parsed.forms if f["action"].endswith("/appeal/rbi/sessions"))
        assert rbi_action in _directive(parsed.csp, "form-action").split() or rbi_action == "/appeal/rbi/sessions"


def test_nothing_on_the_page_links_to_a_get_of_the_appeal_address(jwt_key_paths, monkeypatch: pytest.MonkeyPatch) -> None:
    for base in ("", "http://gw.example.test:8010"):
        monkeypatch.setattr(config, "APPEAL_BASE_URL", base)
        for locale in LOCALE_CODES:
            parsed = _Page(_build(locale, show_rbi=True))
            assert parsed.links == [], f"{locale}: {parsed.links}"
            # W3-R1 r4 ruling c: the remote-browser button is a second form; both post.
            assert [f["method"] for f in parsed.forms] == ["post", "post"], parsed.forms
            assert parsed.forms[0]["action"].endswith("/appeal")
            assert parsed.forms[1]["action"].endswith("/appeal/rbi/sessions")


@pytest.mark.parametrize("locale", LOCALE_CODES)
def test_block_answer_fits_the_filters_response_limit(locale: str, jwt_key_paths) -> None:
    """The filter reads at most 65,536 bytes of a sidecar answer (``MAX_CLASSIFY_BODY``); a cut answer
    does not parse and becomes a 503."""
    long_url = "http://blocked.example/" + "p" * 1800 + "?q=" + "x" * 200
    page = classifier_io.build_block_page_html(long_url, "t-acme", "alice", "", decided_by="block_list", lang=locale, show_rbi=True)
    answer = json.dumps({"verdict": "block", "score": 1.0, "reason": "blocklisted", "block_html": page}, ensure_ascii=False)
    assert len(answer.encode("utf-8")) < 32_768, len(answer.encode("utf-8"))


# ---- the classify route


@pytest.fixture
def classify_env(monkeypatch: pytest.MonkeyPatch, jwt_key_paths):
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    monkeypatch.setattr(classifier_mod, "is_blocklisted", AsyncMock(return_value=True))
    monkeypatch.setattr(classifier_mod, "log_and_update_wildcard", AsyncMock())
    classify_inflight._inflight.clear()

    async def _identity(request: Request):
        who = request.headers.get("x-test-user") or "u1"
        return Identity(tenant_id="t-acme", user_id=who, claims={}, roles=[])

    app_main.app.dependency_overrides[auth_mod.get_current_identity] = _identity
    yield jwt_key_paths
    app_main.app.dependency_overrides.pop(auth_mod.get_current_identity, None)
    classify_inflight._inflight.clear()


def _classify(client: TestClient, user: str, accept_language: str | None, url: str = URL) -> dict:
    body = {"url": url, "method": "GET", "jwt_token": "Bearer test.jwt"}
    if accept_language is not None:
        body["accept_language"] = accept_language
    r = client.post("/classify", json=body, headers={"x-test-user": user})
    assert r.status_code == 200, r.text
    return r.json()


def test_classify_block_page_follows_the_requests_accept_language(classify_env) -> None:
    with TestClient(app_main.app) as client:
        for header, lang, direction in (
            ("fr-FR,fr;q=0.9,en;q=0.8", "fr", "ltr"),
            ("ar", "ar", "rtl"),
            ("en-GB", "en", "ltr"),
            (None, "en", "ltr"),  # an older filter sends none
            ("de", "de", "ltr"),
        ):
            body = _classify(client, "u1", header)
            assert body["verdict"] == "block"
            assert f'<html lang="{lang}" dir="{direction}">' in body["block_html"], header


def test_classify_two_users_two_languages_each_get_their_own_page(classify_env) -> None:
    """The same blocked site, asked by Alice in French and then by Bob in Arabic (the sidecar may reuse
    the verdict): each answer is in its own language with a token bound to its own user and address."""
    _, pub = classify_env
    pub_pem = Path(pub).read_text(encoding="utf-8")
    alice_url = "http://blocked.example/alice-private?session=alice-secret"
    bob_url = "http://blocked.example/bob-page"
    with TestClient(app_main.app) as client:
        a1 = _classify(client, "alice", "fr", alice_url)["block_html"]
        b1 = _classify(client, "bob", "ar", bob_url)["block_html"]
        a2 = _classify(client, "alice", "fr", alice_url)["block_html"]
    assert '<html lang="fr" dir="ltr">' in a1 and '<html lang="fr" dir="ltr">' in a2
    assert '<html lang="ar" dir="rtl">' in b1
    for page, user, url, other in ((a1, "alice", alice_url, "bob-page"), (b1, "bob", bob_url, "alice-private")):
        assert other not in page
        bound = appeal_tokens.canonical_appeal_url(url)
        got = appeal_tokens.verify_appeal_token(_token(page), csrf_token=_csrf(page), url=bound, public_key_pem=pub_pem)
        assert got[:2] == ("t-acme", user)
    assert len({_token(a1), _token(b1), _token(a2)}) == 3, "a fresh token on every view"
    assert len({_claims(a1)["jti"], _claims(b1)["jti"], _claims(a2)["jti"]}) == 3


@pytest.mark.asyncio
async def test_coalesced_waiter_gets_its_own_language_and_token(monkeypatch: pytest.MonkeyPatch, jwt_key_paths) -> None:
    """F-010 with a language: Alice (French) leads the classification, Bob (Arabic) waits on it. Bob's
    page is rebuilt for Bob: Arabic, right to left, his user, his address, his token."""
    monkeypatch.setattr(config, "CLASSIFY_REDIS_COALESCE", False)
    classify_inflight._inflight.clear()
    alice = Identity(tenant_id="t-acme", user_id="alice", claims={})
    bob = Identity(tenant_id="t-acme", user_id="bob", claims={})
    alice_url, bob_url = "http://blocked.example/alice-private", "http://blocked.example/bob-page"
    key = "t-acme:blocked.example:GET:web"
    ran: list[str] = []

    async def classify_as(identity: Identity, url: str, accept_language: str):
        block_page.set_request_language(accept_language)  # what the classify route does first

        async def fn():
            ran.append(identity.user_id)
            await asyncio.sleep(0.05)
            return classifier_io._block_payload(
                {"verdict": "block", "score": 1.0, "reason": "blocklisted", "channel": "web"},
                url=url, identity=identity, jwt_raw=None,
            )

        return await classify_inflight.coalesce_classify(
            key, fn, materialize=lambda c: c["body"],
            requester=classify_inflight.ClassifyRequester(url=url, identity=identity), tenant_id="t-acme",
        )

    leader = asyncio.create_task(classify_as(alice, alice_url, "fr"))
    await asyncio.sleep(0.01)
    waiter = asyncio.create_task(classify_as(bob, bob_url, "ar"))
    a, b = await asyncio.gather(leader, waiter)
    assert ran == ["alice"], "one classification: Bob reused the verdict"
    assert '<html lang="fr" dir="ltr">' in a["block_html"]
    assert '<html lang="ar" dir="rtl">' in b["block_html"]
    assert (_claims(a["block_html"])["sub"], _claims(b["block_html"])["sub"]) == ("alice", "bob")
    assert "alice-private" not in b["block_html"] and "bob-page" not in a["block_html"]
    assert _token(a["block_html"]) != _token(b["block_html"])


# ---- POST /block-page: the page for a request the filter blocked itself


@pytest.fixture
def edge_env(monkeypatch: pytest.MonkeyPatch, jwt_key_paths):
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    return jwt_key_paths


def _edge_page(client: TestClient, token: str, **fields) -> tuple[int, dict]:
    body = {"url": URL, "method": "GET", "jwt_token": token, **fields}
    r = client.post("/block-page", json=body)
    return r.status_code, (r.json() if r.headers.get("content-type", "").startswith("application/json") else {})


def test_edge_block_page_is_for_the_filter_only(edge_env) -> None:
    person = issue_access_token(sub="alice", tenant_id="t-acme", roles=[], audience=config.JWT_AUDIENCE_CLASSIFY)
    admin = issue_access_token(sub="root", tenant_id="t-acme", roles=["superadmin"], audience=config.JWT_AUDIENCE_ADMIN)
    with TestClient(app_main.app) as client:
        assert client.post("/block-page", json={"url": URL}).status_code == 401
        assert _edge_page(client, person)[0] == 403
        assert _edge_page(client, admin)[0] == 401
        assert _edge_page(client, "not-a-jwt")[0] == 401
        assert client.get("/block-page").status_code in (404, 405)
        status, body = _edge_page(client, issue_classify_service_token(), url="")
        assert status == 400, body


def test_edge_block_page_has_the_language_reason_reference_and_a_working_form(edge_env) -> None:
    _, pub = edge_env
    pub_pem = Path(pub).read_text(encoding="utf-8")
    svc = issue_classify_service_token()
    ref = "0123456789abcdef0123456789abcdef"
    with TestClient(app_main.app) as client:
        r = client.post("/block-page", json={
            "url": URL, "method": "GET", "jwt_token": svc, "client_ip": "10.213.86.101",
            "accept_language": "fr-FR,fr;q=0.9", "decided_by": "override", "record_id": ref,
        })
    assert r.status_code == 200, r.text
    assert "no-store" in r.headers.get("cache-control", "")
    body = r.json()
    page = body["block_html"]
    parsed = _Page(page)
    assert (parsed.root.get("lang"), parsed.root.get("dir")) == ("fr", "ltr")
    assert REASON_I18N["fr-FR"]["override"] in html_unescaped(page)
    assert f'<code class="ref" id="bp-ref">{ref}</code>' in page, "the reference is the filter's record of this request"
    assert (body["decided_by"], body["request_id"]) == ("override", ref)
    assert [f["method"] for f in parsed.forms] == ["post"]
    bound = appeal_tokens.canonical_appeal_url(URL)
    tenant, user, jti, _exp = appeal_tokens.verify_appeal_token(_token(page), csrf_token=_csrf(page), url=bound, public_key_pem=pub_pem)
    assert tenant == "global" and jti


def test_edge_block_page_never_fails_on_what_the_filter_could_not_know(edge_env) -> None:
    svc = issue_classify_service_token()
    with TestClient(app_main.app) as client:
        status, body = _edge_page(client, svc, decided_by="<script>", record_id="not-a-record", accept_language="\x00\x01")
        assert status == 200, body
        page = body["block_html"]
        assert '<html lang="en" dir="ltr">' in page
        assert body["decided_by"] == "default_block" and 'data-decided-by="default_block"' in page
        assert re.search(r'<code class="ref" id="bp-ref">[0-9a-f-]{36}</code>', page), "a reference all the same"
        status, body = _edge_page(client, svc, decided_by="l2_cache")
        assert status == 200 and body["decided_by"] == "l2_cache"


def test_edge_block_page_two_users_two_languages_never_share_a_page(edge_env) -> None:
    """Two PCs open the same cached-blocked site: a French one, an Arabic one, then the French one again.
    Nothing is kept between calls: every answer has its own language, reference and single-use token."""
    svc = issue_classify_service_token()
    views = [
        ("10.213.86.101", "fr", "1" * 32, "fr", "ltr"),
        ("10.213.86.102", "ar", "2" * 32, "ar", "rtl"),
        ("10.213.86.101", "fr", "3" * 32, "fr", "ltr"),
    ]
    pages = []
    with TestClient(app_main.app) as client:
        for ip, header, ref, lang, direction in views:
            status, body = _edge_page(client, svc, client_ip=ip, accept_language=header, decided_by="block_list", record_id=ref)
            assert status == 200, body
            page = body["block_html"]
            assert f'<html lang="{lang}" dir="{direction}">' in page
            assert f'id="bp-ref">{ref}</code>' in page
            pages.append(page)
    assert len({_token(p) for p in pages}) == 3 and len({_csrf(p) for p in pages}) == 3
    assert len({_claims(p)["jti"] for p in pages}) == 3, "single-use: one token id per view"
    for i, page in enumerate(pages):
        for j, other in enumerate(pages):
            if i != j:
                assert _token(other) not in page and views[j][2] not in page
    assert BLOCK_PAGE_STRINGS["ar-SA"]["title"] not in pages[0] and BLOCK_PAGE_STRINGS["fr-FR"]["title"] not in pages[1]


# ---- the texts the filter answers with on its own


def test_plugin_config_ships_the_filters_own_texts(jwt_key_paths) -> None:
    payload = build_wasm_plugin_config_payload(version=3, suffix_bytes=b"")
    texts = payload["block_texts"]
    assert texts == edge_block_texts()
    assert [t["locale"] for t in texts] == list(LOCALE_CODES)
    keys = {"locale", "lang", "dir", "title", "blocked", "contact", "unavailable_title", "unavailable"}
    for t in texts:
        assert set(t) == keys
        assert (t["lang"], t["dir"]) == (BLOCK_PAGE_STRINGS[t["locale"]]["lang"], BLOCK_PAGE_STRINGS[t["locale"]]["dir"])
        assert all(isinstance(v, str) and v.strip() and len(v) <= 400 for v in t.values()), t
        assert "{" not in "".join(t.values()), "no unfilled placeholder"
    assert [t["dir"] for t in texts if t["lang"] == "ar"] == ["rtl"]
    english = " ".join(texts[0].values()).lower()
    assert "appeal" not in english, "the filter's own page has no form: it must not promise one"
    # The plugin configuration reaches Envoy as one line of ASCII JSON (render-envoy-configs.py).
    assert json.loads(json.dumps(payload, ensure_ascii=True))["block_texts"] == texts


def test_filter_texts_fixture_is_what_the_sidecar_ships() -> None:
    """``my-wasm-filter/src/block_page_tests.rs`` renders its pages from this fixture."""
    fixture = json.loads((FIXTURES / "edge_block_texts.json").read_text(encoding="utf-8"))
    assert fixture == edge_block_texts()


# ---- round 2 (review P2): POST /block-page is rate limited per client address


def _limit():
    from sidecar.app import classifier_routes

    return classifier_routes.BLOCK_PAGE_RATE_LIMIT, classifier_routes.BLOCK_PAGE_RATE_WINDOW_SECONDS


def test_block_page_limit_spares_a_person_and_stops_a_reload_loop() -> None:
    """30 pages per 10 s per address: a person reloading (even fast, several tabs) stays far below; a reload
    loop (tens per second) reaches it within a second or two. Fixed in code: no setting turns it off."""
    limit, window = _limit()
    assert (limit, window) == (30, 10)
    assert not any(hasattr(config, n) for n in ("BLOCK_PAGE_RATE_LIMIT", "BLOCK_PAGE_RATE_LIMIT_RPS"))


def test_edge_block_page_over_the_limit_is_refused_without_a_page(edge_env) -> None:
    limit, _ = _limit()
    svc = issue_classify_service_token()
    with TestClient(app_main.app) as client:
        for i in range(limit):
            status, body = _edge_page(client, svc, client_ip="10.213.86.101", accept_language="fr")
            assert status == 200 and "block_html" in body, (i, status, body)
        r = client.post("/block-page", json={"url": URL, "method": "GET", "jwt_token": svc,
                                             "client_ip": " 10.213.86.101 ", "accept_language": "fr"})
        assert r.status_code == 429, r.text
        assert r.headers.get("retry-after") and "block_html" not in r.text, "over the limit: no page, no token"
        # Another PC has its own budget.
        status, body = _edge_page(client, svc, client_ip="10.213.86.102", accept_language="ar")
        assert status == 200 and '<html lang="ar" dir="rtl">' in body["block_html"]


def test_edge_block_page_limit_fails_like_the_classify_limiter(monkeypatch: pytest.MonkeyPatch, edge_env) -> None:
    """Redis refusing the count: 503 (the filter then serves its own block page, the site stays blocked), as
    /classify answers 503 "Rate limiting temporarily unavailable". No Redis client at all: no limit, as /classify."""

    class _Broken(PolicyRedis):
        async def eval(self, *a, **k):
            raise ConnectionError("redis down")

    svc = issue_classify_service_token()
    with TestClient(app_main.app) as client:
        monkeypatch.setattr(database_mod, "redis_client", _Broken())
        status, body = _edge_page(client, svc, client_ip="10.213.86.101")
        assert status == 503 and "block_html" not in body, body
        monkeypatch.setattr(database_mod, "redis_client", None)
        status, body = _edge_page(client, svc, client_ip="10.213.86.101")
        assert status == 200 and body["block_html"], body
