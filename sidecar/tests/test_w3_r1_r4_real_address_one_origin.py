"""W3-R1 round 4: the real browser address on every hop, one origin per box, a form-post button.

CTO rulings (round-3 review, verdict CHANGES NEEDED on 22caacdf):

- a (P0-1, P1-2): HAProxy (data TLS listener) and Envoy (``:80``) hand the sidecar the browser's
  address in ``X-Forwarded-For``; the sidecar believes it only from the proxy of that listener and
  only the right-most entry. Launch tokens minted with the filter-body address then verify, a
  spoofed left-most value is ignored, and one address's refused appeals never lock another.
- b: page and status poll on one origin (``https://<data>:8443`` when it exists, else ``:80``);
  no CORS, no ``OPTIONS`` route; the page polls same-origin and gives up quietly.
- c (P1-1, F-165): the block page's remote-browser button is a top-level form POST answered 303.
- d (P2-1): strict token decode, only the canonical token embedded, inline JSON escaped, a CSP.
- e (P2-2): device-bound tokens are IP-checked too.
- f (P3-1): the browser paths are admitted on the data TLS listener only, never on ``:8010``.
- g (P3-3, P3-4): one ticket channel; the page GET never redeems.
- h (P4): uniform 404, no read-modify-write of the launch document by a poll, the requester's
  language, a missing poll key in ``/health``.
"""

from __future__ import annotations

import asyncio
import base64
import html as html_mod
import json
import re
import subprocess
import time
from unittest.mock import AsyncMock
from urllib.parse import parse_qs, urlparse

import pytest
from fastapi.testclient import TestClient
from starlette.requests import Request

from sidecar.app import block_page as block_page_mod
from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.app import rbi_service
from sidecar.app.appeal_tokens import generate_csrf_token, issue_appeal_token
from sidecar.app.block_page_boot import BLOCK_PAGE_BOOT_SCRIPT
from sidecar.app.block_page_i18n import BLOCK_PAGE_STRINGS
from sidecar.app.data_plane_guard import data_plane_path_allowed
from sidecar.app.http_client_ip import client_ip_for_rate_limit
from sidecar.app.rbi import engine as rbi_engine
from sidecar.tests.fake_rbi_mongo import FakeRbiMongoStore
from sidecar.tests.test_admin_routes_coverage import PolicyRedis
from sidecar.tests.test_appeals_and_block_html import fake_appeals_store  # noqa: F401 (fixture)
from sidecar.tests.test_logs_api import _patch_lifespan_deps

DATA = "10.0.0.79"
REQUESTER_IP = "10.0.0.8"
OTHER_IP = "10.0.0.9"
STRANGER_IP = "10.0.0.66"
HAPROXY_PEER = "172.18.0.7"  # HAProxy fe_sidecar_tls (data :8443) -> sidecar-a:8002
ENVOY_PEER = "172.18.0.5"  # Envoy http_listener (data :80) -> sidecar-a:8000
TLS_BASE = "https://testserver:8002"
BLOCKED = "https://blocked.example/path"
SITE = "https://blocked.example"
HOP = "https://hop.example/s/x/?t=ticket"
HTML = {"Accept": "text/html,application/xhtml+xml"}


def _xff(ip: str) -> dict[str, str]:
    return {"X-Forwarded-For": ip}


@pytest.fixture
def r4(monkeypatch: pytest.MonkeyPatch, jwt_key_paths):
    store = FakeRbiMongoStore()
    redis = PolicyRedis()
    monkeypatch.setattr(database_mod, "rbi_sessions_collection", store)
    monkeypatch.setattr(database_mod, "redis_client", redis)
    monkeypatch.setattr(config_mod, "APPEAL_BASE_URL", f"http://{DATA}")
    monkeypatch.setattr(config_mod, "SWG_APPLIANCE_MODE", True)
    monkeypatch.setattr(config_mod, "SWG_DATA_IP", DATA)
    monkeypatch.setattr(config_mod, "SIDECAR_DATA_PLANE_PORT", 8001)
    monkeypatch.setattr(config_mod, "SIDECAR_PILOT_TLS_PORT", 8002)
    monkeypatch.setattr(config_mod, "TRUST_PROXY_CLIENT_IP", True)
    monkeypatch.setattr(config_mod, "TRUSTED_PROXY_IPS", ENVOY_PEER)
    monkeypatch.setattr(config_mod, "TRUSTED_TLS_PROXY_IPS", HAPROXY_PEER, raising=False)
    monkeypatch.setattr(config_mod, "SAAS_RBI_MINUTES", 15)
    monkeypatch.setattr(config_mod, "RBI_MAX_SESSIONS", 4)
    monkeypatch.setattr(config_mod, "RBI_MAX_SESSIONS_PER_USER", 2)
    monkeypatch.setattr(rbi_service, "is_rbi_available", AsyncMock(return_value=True))
    monkeypatch.setattr(rbi_service, "find_active_session_for_user", AsyncMock(return_value=None))
    monkeypatch.setattr(rbi_service, "RBI_LAUNCH_IDLE_CANCEL_SEC", 30)

    async def _open(*_a, **_k):
        await asyncio.sleep(0.01)
        return {
            "rbi_session_id": "gbl_r4probe00000001",
            "kasm_id": "gbl_r4probe00000001",
            "connect_url": HOP,
            "reused": False,
            "engine": "goblin",
            "user_key": "global:alice",
        }

    monkeypatch.setattr(rbi_engine, "open_for_user", _open)
    return store, redis


async def _begin(ip: str = REQUESTER_IP, user: str = "alice") -> dict:
    """What the classify path does: the filter-body address is the requester address."""
    return await rbi_service.begin_saas_rbi_launch(
        url="https://risky.example/", user_id=user, tenant_id="global", client_ip=ip
    )


def _path_query(url: str) -> str:
    p = urlparse(url)
    return f"{p.path}?{p.query}"


def _tls() -> TestClient:
    return TestClient(app_main.app, base_url=TLS_BASE, client=(HAPROXY_PEER, 5000))


def _envoy() -> TestClient:
    return TestClient(app_main.app, client=(ENVOY_PEER, 5000))


async def _poll_until_ticket(client: TestClient, launch_id: str, token: str, ip: str) -> dict:
    hdr = {rbi_service.RBI_POLL_TOKEN_HEADER: token, **_xff(ip)}
    body: dict = {}
    for _ in range(150):
        r = client.get(f"/appeal/rbi/launch/{launch_id}/status", headers=hdr)
        assert r.status_code == 200, r.text
        body = r.json()
        if body.get("connect_url"):
            return body
        await asyncio.sleep(0.02)
    pytest.fail(f"the launch never handed over its ticket: {body}")


def _request(port: int, peer: str, headers: dict[str, str]) -> Request:
    return Request(
        {
            "type": "http",
            "method": "GET",
            "path": "/appeal/rbi/launch/x/status",
            "headers": [(k.lower().encode(), v.encode()) for k, v in headers.items()],
            "client": (peer, 40000),
            "server": ("172.18.0.10", port),
            "scheme": "http",
            "query_string": b"",
            "root_path": "",
        }
    )


# ---------- a. the real address, from the listener's own proxy, right-most only ----------


def test_client_address_comes_only_from_the_listeners_own_proxy(r4) -> None:
    spoof = {"X-Forwarded-For": f"6.6.6.6, {REQUESTER_IP}"}
    # Data TLS listener: HAProxy is the proxy; the entry it wrote is the right-most one.
    assert client_ip_for_rate_limit(_request(8002, HAPROXY_PEER, spoof)) == REQUESTER_IP
    # HAProxy never sets x-envoy-external-address: on the TLS listener that header is not believed.
    assert (
        client_ip_for_rate_limit(
            _request(8002, HAPROXY_PEER, {"x-envoy-external-address": "6.6.6.6", **_xff(REQUESTER_IP)})
        )
        == REQUESTER_IP
    )
    # Envoy is not the TLS hop's proxy.
    assert client_ip_for_rate_limit(_request(8002, ENVOY_PEER, _xff(REQUESTER_IP))) == ENVOY_PEER
    # pf15-B: HAProxy also forwards /appeal* to classify :8000 — still trust TRUSTED_TLS_PROXY_IPS.
    assert client_ip_for_rate_limit(_request(8000, HAPROXY_PEER, _xff(REQUESTER_IP))) == REQUESTER_IP
    # Envoy on the main listener: right-most entry (the route overwrites it with the downstream address).
    assert client_ip_for_rate_limit(_request(8000, ENVOY_PEER, spoof)) == REQUESTER_IP
    # The enrolment listener (:8010 -> 8001) is reached directly: no forwarded address, ever.
    assert client_ip_for_rate_limit(_request(8001, ENVOY_PEER, _xff(REQUESTER_IP))) == ENVOY_PEER
    assert client_ip_for_rate_limit(_request(8001, HAPROXY_PEER, _xff(REQUESTER_IP))) == HAPROXY_PEER


@pytest.mark.asyncio
async def test_token_minted_with_filter_ip_verifies_via_haproxy_on_one_origin(r4) -> None:
    h = await _begin()
    redirect = h["redirect_url"]
    # b: the Preparing page is on the data TLS listener when it exists.
    assert redirect.startswith(f"https://{DATA}:8443/appeal/rbi/launch/{h['launch_id']}?"), redirect
    tls = _tls()
    page = tls.get(_path_query(redirect), headers=_xff(REQUESTER_IP), follow_redirects=False)
    assert page.status_code == 200, page.text
    # Same origin: the page polls a relative path, never another origin.
    assert f'"/appeal/rbi/launch/{h["launch_id"]}/status"' in page.text
    assert "https://" not in re.search(r"<script[^>]*>(.*?)</script>", page.text, re.S).group(1)
    got = await _poll_until_ticket(tls, h["launch_id"], h["poll_token"], REQUESTER_IP)
    assert got["connect_url"] == HOP
    for r in (page,):
        assert not [k for k in r.headers if k.lower().startswith("access-control-")]


@pytest.mark.asyncio
async def test_token_verifies_via_envoy_when_the_tls_listener_is_absent(r4, monkeypatch) -> None:
    monkeypatch.setattr(config_mod, "SIDECAR_PILOT_TLS_PORT", 0)
    h = await _begin()
    assert h["redirect_url"].startswith(f"http://{DATA}/appeal/rbi/launch/"), h["redirect_url"]
    envoy = _envoy()
    page = envoy.get(_path_query(h["redirect_url"]), headers=_xff(REQUESTER_IP), follow_redirects=False)
    assert page.status_code == 200, page.text
    got = await _poll_until_ticket(envoy, h["launch_id"], h["poll_token"], REQUESTER_IP)
    assert got["connect_url"] == HOP


@pytest.mark.asyncio
async def test_spoofed_leftmost_forwarded_address_is_ignored(r4) -> None:
    h = await _begin()
    lid, tok = h["launch_id"], h["poll_token"]
    pq = _path_query(h["redirect_url"])
    spoofed = {"X-Forwarded-For": f"{REQUESTER_IP}, {STRANGER_IP}"}
    status_hdr = {rbi_service.RBI_POLL_TOKEN_HEADER: tok}
    for client in (_tls(), _envoy()):
        assert client.get(pq, headers=spoofed, follow_redirects=False).status_code == 404
        assert client.get(f"/appeal/rbi/launch/{lid}/status", headers={**status_hdr, **spoofed}).status_code == 404
    # A stranger talking to the TLS listener directly cannot claim the requester's address.
    direct = TestClient(app_main.app, base_url=TLS_BASE, client=(STRANGER_IP, 5000))
    assert direct.get(pq, headers=_xff(REQUESTER_IP), follow_redirects=False).status_code == 404
    doc = await rbi_service._launch_store_get(lid)
    assert doc and doc.get("last_poll_at") is None, "a refused poll must not arm the launch"


def test_sixty_bad_appeals_do_not_lock_out_another_address_on_tls(r4, fake_appeals_store) -> None:  # noqa: F811
    tls = _tls()
    bad = {"url": BLOCKED, "appeal_token": "x" * 40, "csrf_token": "y" * 40, "reason": "r"}
    limit = int(config_mod.APPEAL_MAX_REFUSALS_PER_HOUR)
    assert limit == 60
    for _ in range(limit):
        r = tls.post("/appeal", data=bad, headers={"Origin": SITE, **_xff(REQUESTER_IP)})
        assert r.status_code in (401, 403), r.text
    r = tls.post("/appeal", data=bad, headers={"Origin": SITE, **_xff(REQUESTER_IP)})
    assert r.status_code == 429, r.text
    other = tls.post("/appeal", data=bad, headers={"Origin": SITE, **_xff(OTHER_IP)})
    assert other.status_code in (401, 403), other.text


# ---------- b. one origin, no CORS, a page that gives up quietly ----------


@pytest.mark.asyncio
async def test_no_cors_and_no_options_route(r4) -> None:
    h = await _begin()
    lid, tok = h["launch_id"], h["poll_token"]
    tls = _tls()
    hdr = {"Origin": f"http://{DATA}", rbi_service.RBI_POLL_TOKEN_HEADER: tok, **_xff(REQUESTER_IP)}
    got = tls.get(f"/appeal/rbi/launch/{lid}/status", headers=hdr)
    assert got.status_code == 200
    assert not [k for k in got.headers if k.lower().startswith("access-control-")]
    pre = {"Origin": f"http://{DATA}", "Access-Control-Request-Method": "GET"}
    assert tls.options(f"/appeal/rbi/launch/{lid}/status", headers=pre).status_code == 404
    assert _envoy().options(f"/appeal/rbi/launch/{lid}/status", headers=pre).status_code == 405
    assert not hasattr(rbi_service, "rbi_poll_cors_origins")


def _preparing_script(html: str) -> str:
    m = re.search(r"<script[^>]*>(.*?)</script>", html, re.S)
    assert m, "Preparing page has no inline script"
    return m.group(1)


def _run_preparing_js(script: str, responses: list[dict], ticks: int = 60) -> dict:
    """Run the page script in Node with a fake fetch/DOM. ``responses`` are served in order (the
    last one repeats): {"reject": true} | {"status": int, "body": {...}}."""
    driver = """
const SCRIPT = %s;
const RESPONSES = %s;
const calls = [];
const timers = [];
let replaced = null;
const err = { hidden: true, textContent: "" };
globalThis.document = { getElementById: (id) => (id === "rbi-prep-err" ? err : { hidden: true }) };
globalThis.window = { location: { replace: (u) => { replaced = u; } } };
globalThis.setTimeout = (fn) => { timers.push(fn); return timers.length; };
globalThis.fetch = (url, opts) => {
  calls.push({ url: String(url), headers: (opts && opts.headers) || {}, credentials: opts && opts.credentials });
  const r = RESPONSES[Math.min(calls.length - 1, RESPONSES.length - 1)];
  if (r.reject) return Promise.reject(new TypeError("Failed to fetch"));
  return Promise.resolve({ ok: r.status < 400, status: r.status, json: () => Promise.resolve(r.body || {}) });
};
(async () => {
  new Function(SCRIPT)();
  for (let i = 0; i < %d; i++) {
    for (let j = 0; j < 5; j++) await new Promise((r) => setImmediate(r));
    const fn = timers.shift();
    if (!fn) break;
    fn();
  }
  for (let j = 0; j < 5; j++) await new Promise((r) => setImmediate(r));
  process.stdout.write(JSON.stringify({ replaced, calls, pending: timers.length,
                                        errHidden: err.hidden, errText: err.textContent }));
})();
""" % (json.dumps(script), json.dumps(responses), ticks)
    proc = subprocess.run(["node", "-e", driver], capture_output=True, text=True, check=False, timeout=30)
    assert proc.returncode == 0, proc.stderr or proc.stdout
    return json.loads(proc.stdout)


def _page(launch_id: str = "abcdef0123456789") -> str:
    return rbi_service.preparing_safe_browser_html(
        launch_id=launch_id, poll_url=f"/appeal/rbi/launch/{launch_id}/status", poll_token="tok-123"
    )


def test_preparing_js_polls_same_origin_with_the_header_and_opens_the_ticket() -> None:
    out = _run_preparing_js(
        _preparing_script(_page()),
        [{"status": 200, "body": {"status": "preparing"}}, {"status": 200, "body": {"status": "ready", "connect_url": HOP}}],
    )
    assert out["replaced"] == HOP, out
    for c in out["calls"]:
        assert c["url"] == "/appeal/rbi/launch/abcdef0123456789/status", c
        assert c["headers"].get(rbi_service.RBI_POLL_TOKEN_HEADER) == "tok-123"
        assert c["credentials"] != "include"


@pytest.mark.parametrize(
    "responses",
    [
        [{"reject": True}],
        [{"status": 502, "body": {}}],
        [{"status": 404, "body": {"detail": "launch not found"}}],
        [{"status": 200, "body": {"status": "ready", "connect_url": None}}],
    ],
    ids=["network-error", "server-error", "not-found", "ready-without-ticket"],
)
def test_preparing_js_stops_quietly_instead_of_spinning(responses) -> None:
    out = _run_preparing_js(_preparing_script(_page()), responses)
    assert out["replaced"] is None
    assert out["errHidden"] is False and out["errText"], out
    assert out["pending"] == 0, "the page must stop polling"
    assert len(out["calls"]) <= 10, len(out["calls"])


# ---------- c. the block page's remote-browser button: a form POST answered 303 ----------


def test_block_page_rbi_button_is_a_top_level_form_post(r4) -> None:
    page = block_page_mod.build_block_page_html(BLOCKED, "global", "alice", "", show_rbi=True)
    endpoint = f"https://{DATA}:8443/appeal/rbi/sessions"
    forms = re.findall(r"<form\b[^>]*>.*?</form>", page, re.S)
    rbi = [f for f in forms if f'action="{endpoint}"' in f]
    assert len(rbi) == 1, forms
    assert 'method="post"' in rbi[0]
    for name in ("url", "appeal_token", "csrf_token", "lang"):
        assert re.search(rf'<input type="hidden" name="{name}" value="[^"]+"/>', rbi[0]), name
    assert re.search(r'<button type="submit"[^>]*id="rbi-open"', rbi[0])
    csp = html_mod.unescape(re.search(r'http-equiv="Content-Security-Policy" content="([^"]+)"', page).group(1))
    assert "connect-src" not in csp
    assert f"form-action 'self' https://{DATA}:8443/appeal https://{DATA}:8443/appeal/rbi/sessions" in csp, csp
    assert "fetch(" not in BLOCK_PAGE_BOOT_SCRIPT


def test_block_page_rbi_button_on_plain_http_when_tls_absent(r4, monkeypatch) -> None:
    monkeypatch.setattr(config_mod, "SIDECAR_PILOT_TLS_PORT", 0)
    page = block_page_mod.build_block_page_html(BLOCKED, "global", "alice", "", show_rbi=True)
    assert f'action="http://{DATA}/appeal/rbi/sessions"' in page


@pytest.fixture
def user_rbi(r4, monkeypatch):
    monkeypatch.setattr(
        rbi_service, "list_rbi_images",
        AsyncMock(return_value=[{"image_id": "ff-1", "friendly_name": "Firefox", "enabled": True}]),
    )
    monkeypatch.setattr(
        rbi_engine, "open_for_user",
        AsyncMock(return_value={"kasm_id": "gbl_r4form00000001", "rbi_session_id": "gbl_r4form00000001",
                                "connect_url": HOP, "reused": False, "engine": "goblin"}),
    )
    monkeypatch.setattr(config_mod, "RBI_USER_DEFAULT_MINUTES", 15)
    monkeypatch.setattr(config_mod, "RBI_USER_MAX_MINUTES", 30)
    monkeypatch.setattr(config_mod, "RBI_USER_MAX_PER_USER", 1)
    monkeypatch.setattr(config_mod, "RBI_USER_RATE_PER_HOUR", 3)
    _patch_lifespan_deps(monkeypatch)
    return r4


def _rbi_form(user: str = "alice", url: str = BLOCKED) -> dict[str, str]:
    csrf = generate_csrf_token()
    token = issue_appeal_token(tenant_id="global", user_id=user, url=url, csrf_token=csrf)
    return {"url": url, "appeal_token": token, "csrf_token": csrf, "lang": "en"}


def test_block_page_form_post_303_then_same_origin_preparing_and_poll(user_rbi) -> None:
    store, _redis = user_rbi
    with TestClient(app_main.app, base_url=TLS_BASE, client=(HAPROXY_PEER, 5000)) as tls:
        r = tls.post(
            "/appeal/rbi/sessions",
            data=_rbi_form(),
            headers={"Origin": SITE, **HTML, **_xff(REQUESTER_IP)},
            follow_redirects=False,
        )
        assert r.status_code == 303, r.text
        loc = r.headers["location"]
        assert loc.startswith("/appeal/rbi/launch/"), loc  # same origin as the POST
        assert parse_qs(urlparse(loc).query).get("poll_token")
        assert not [k for k in r.headers if k.lower().startswith("access-control-")]
        lid = urlparse(loc).path.rsplit("/", 1)[1]
        token = parse_qs(urlparse(loc).query)["poll_token"][0]
        page = tls.get(loc, headers=_xff(REQUESTER_IP), follow_redirects=False)
        assert page.status_code == 200, page.text
        body: dict = {}
        for _ in range(150):
            st = tls.get(
                f"/appeal/rbi/launch/{lid}/status",
                headers={rbi_service.RBI_POLL_TOKEN_HEADER: token, **_xff(REQUESTER_IP)},
            )
            assert st.status_code == 200, st.text
            body = st.json()
            if body.get("connect_url"):
                break
            time.sleep(0.02)
        assert body.get("connect_url") == HOP, body
    assert store.docs and store.docs[0]["purpose"] == "user_block"
    assert store.docs[0]["requester_user_id"] == "alice"


def test_block_page_form_post_refusal_is_a_page_not_json(user_rbi) -> None:
    form = _rbi_form()
    form["csrf_token"] = "wrong-csrf-value"
    with TestClient(app_main.app, base_url=TLS_BASE, client=(HAPROXY_PEER, 5000)) as tls:
        r = tls.post("/appeal/rbi/sessions", data=form, headers={"Origin": SITE, **HTML, **_xff(REQUESTER_IP)},
                     follow_redirects=False)
    assert r.status_code == 401
    assert r.headers["content-type"].startswith("text/html")
    assert BLOCK_PAGE_STRINGS["en-US"]["rbi_error"] in r.text


# ---------- d. no script injection on the Preparing page ----------


async def _token_needing_padding() -> tuple[dict, str]:
    for last in range(1, 250):
        ip = f"10.0.1.{last}"
        h = await _begin(ip=ip)
        if len(h["poll_token"]) % 4:
            return h, ip
    pytest.fail("no token length needing padding")


@pytest.mark.asyncio
async def test_review_payload_is_refused_and_never_reflected(r4) -> None:
    h, ip = await _token_needing_padding()
    tok = h["poll_token"]
    evil = tok + "=" * (-len(tok) % 4) + "</script><script>alert(document.domain)</script>"
    assert not rbi_service.verify_rbi_poll_token(
        evil, launch_id=h["launch_id"], user_id="alice", client_ip=ip, request_client_ip=ip
    )
    r = _envoy().get(f"/appeal/rbi/launch/{h['launch_id']}", params={"poll_token": evil},
                     headers=_xff(ip), follow_redirects=False)
    assert r.status_code == 404
    assert "alert(document.domain)" not in r.text


@pytest.mark.asyncio
async def test_non_canonical_token_is_refused(r4) -> None:
    h, ip = await _token_needing_padding()
    tok = h["poll_token"]
    want = base64.urlsafe_b64decode(tok + "=" * (-len(tok) % 4))
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    twins = [
        tok[:-1] + c for c in alphabet
        if c != tok[-1] and base64.urlsafe_b64decode(tok[:-1] + c + "=" * (-len(tok) % 4)) == want
    ]
    assert twins, "a token needing padding has unused trailing bits"
    for twin in twins:
        assert not rbi_service.verify_rbi_poll_token(
            twin, launch_id=h["launch_id"], user_id="alice", client_ip=ip, request_client_ip=ip
        )
    assert rbi_service.verify_rbi_poll_token(
        tok, launch_id=h["launch_id"], user_id="alice", client_ip=ip, request_client_ip=ip
    )


def test_inline_json_is_escaped() -> None:
    html = rbi_service.preparing_safe_browser_html(
        launch_id="abc",
        poll_url="/x</script><script>alert(1)</script>&\u2028\u2029",
        poll_token="tok",
    )
    script = _preparing_script(html)
    assert "</script><script>alert(1)" not in html
    for raw in ("<", ">", "&", "\u2028", "\u2029"):
        assert raw not in script.split("var poll = ", 1)[1].split(";", 1)[0], raw
    assert "\\u003c/script\\u003e" in script


@pytest.mark.asyncio
async def test_page_has_a_strict_csp_and_embeds_the_canonical_token(r4) -> None:
    h = await _begin()
    r = _tls().get(_path_query(h["redirect_url"]), headers=_xff(REQUESTER_IP), follow_redirects=False)
    assert r.status_code == 200
    csp = r.headers.get("content-security-policy") or ""
    nonce = re.search(r"script-src 'nonce-([A-Za-z0-9+/=_-]+)'", csp)
    assert nonce, csp
    assert "default-src 'none'" in csp and "unsafe-inline" not in csp and "base-uri 'none'" in csp
    assert "frame-ancestors 'none'" in csp and "connect-src 'self'" in csp
    assert re.search(rf'<script nonce="{re.escape(nonce.group(1))}">', r.text)
    assert json.dumps(h["poll_token"]) in r.text


# ---------- e. device-bound tokens are IP-bound too ----------


def test_device_bound_token_is_refused_from_another_address(jwt_key_paths) -> None:
    tok = rbi_service.mint_rbi_poll_token(launch_id="lid", user_id="alice", client_ip=REQUESTER_IP, device_id="dev-1")
    kw = dict(launch_id="lid", user_id="alice", client_ip=REQUESTER_IP, device_id="dev-1")
    assert rbi_service.verify_rbi_poll_token(tok, request_client_ip=REQUESTER_IP, **kw)
    assert not rbi_service.verify_rbi_poll_token(tok, request_client_ip="203.0.113.9", **kw)


# ---------- f. the browser paths only on the data TLS listener ----------

_BROWSER_PATHS = [
    ("POST", "/appeal"),
    ("POST", "/appeal/rbi/sessions"),
    ("GET", "/appeal/rbi/launch/abcdef0123456789"),
    ("GET", "/appeal/rbi/launch/abcdef0123456789/status"),
]


def test_guard_admits_browser_paths_on_the_tls_port_only(r4) -> None:
    for method, path in _BROWSER_PATHS:
        assert data_plane_path_allowed(method, path, 8002) is True, (method, path)
        assert data_plane_path_allowed(method, path, 8001) is False, (method, path)
        assert data_plane_path_allowed(method, path) is False, (method, path)
    for method, path in (("OPTIONS", "/appeal/rbi/launch/abcdef0123456789/status"),
                         ("GET", "/appeal/rbi/sessions"), ("GET", "/appeal/rbi/launch/x/status/extra"),
                         ("POST", "/appeal/rbi/launch/abcdef0123456789")):
        assert data_plane_path_allowed(method, path, 8002) is False, (method, path)
    # The agent surface is unchanged on both data ports.
    for port in (8001, 8002, None):
        assert data_plane_path_allowed("POST", "/pilot/enroll", port) is True
        assert data_plane_path_allowed("GET", "/health", port) is True


def _valve_bearer(device: str) -> str:
    b = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")  # noqa: E731
    return f"{b({'alg': 'none'})}.{b({'device_id': device})}.x"


@pytest.mark.parametrize("mode", ["strict", "break-glass", "valve"])
def test_enrolment_listener_refuses_browser_paths_in_every_mode(r4, monkeypatch, mode) -> None:
    headers = {"Origin": SITE}
    if mode == "break-glass":
        monkeypatch.setattr(config_mod, "PILOT_HTTP_STRICT", False)
    if mode == "valve":
        monkeypatch.setattr(config_mod, "PILOT_HTTP_VALVE_DEVICES", frozenset({"dev-valve"}))
        headers["Authorization"] = f"Bearer {_valve_bearer('dev-valve')}"
    enrol = TestClient(app_main.app, base_url="http://testserver:8001", client=(REQUESTER_IP, 5000))
    for method, path in _BROWSER_PATHS:
        r = enrol.request(method, path, headers=headers, data={} if method == "POST" else None)
        assert (r.status_code, r.json()) == (404, {"detail": "Not Found"}), (mode, method, path, r.text)


# ---------- g. one ticket channel; the page GET never redeems ----------


@pytest.mark.asyncio
async def test_page_reload_never_redeems_and_nothing_is_kept_for_the_agent(r4) -> None:
    _store, redis = r4
    h = await _begin()
    lid, tok = h["launch_id"], h["poll_token"]
    tls = _tls()
    hdr = {rbi_service.RBI_POLL_TOKEN_HEADER: tok, **_xff(REQUESTER_IP)}
    assert tls.get(f"/appeal/rbi/launch/{lid}/status", headers=hdr).status_code == 200  # arms
    for _ in range(150):
        doc = await rbi_service._launch_store_get(lid)
        if doc and doc.get("status") == "ready":
            break
        await asyncio.sleep(0.02)
    else:
        pytest.fail("launch never became ready")
    for _ in range(2):
        page = tls.get(_path_query(h["redirect_url"]), headers=_xff(REQUESTER_IP), follow_redirects=False)
        assert page.status_code == 200, (page.status_code, page.headers.get("location"))
        assert HOP not in page.text
    got = tls.get(f"/appeal/rbi/launch/{lid}/status", headers=hdr).json()
    assert got.get("connect_url") == HOP
    assert not [k for k in redis.kv if str(k).startswith("swg:rbi:pending:")]
    assert not [str(v) for v in redis.kv.values() if HOP in str(v)], "the ticket must not be copied anywhere"


# ---------- h. P4s ----------


@pytest.mark.asyncio
async def test_unknown_and_unauthorised_launches_answer_the_same_404(r4) -> None:
    h = await _begin()
    lid = h["launch_id"]
    tls = _tls()
    unknown_id = "0" * 32
    a = tls.get(f"/appeal/rbi/launch/{unknown_id}", params={"poll_token": h["poll_token"]}, headers=_xff(REQUESTER_IP))
    b = tls.get(f"/appeal/rbi/launch/{lid}", params={"poll_token": "nope"}, headers=_xff(REQUESTER_IP))
    c = tls.get(f"/appeal/rbi/launch/{lid}", params={"poll_token": h["poll_token"]}, headers=_xff(OTHER_IP))
    assert a.status_code == b.status_code == c.status_code == 404
    assert a.content == b.content == c.content
    hdr = {rbi_service.RBI_POLL_TOKEN_HEADER: h["poll_token"]}
    d = tls.get(f"/appeal/rbi/launch/{unknown_id}/status", headers={**hdr, **_xff(REQUESTER_IP)})
    e = tls.get(f"/appeal/rbi/launch/{lid}/status", headers={rbi_service.RBI_POLL_TOKEN_HEADER: "nope",
                                                            **_xff(REQUESTER_IP)})
    f = tls.get(f"/appeal/rbi/launch/{lid}/status", headers={**hdr, **_xff(OTHER_IP)})
    assert d.status_code == e.status_code == f.status_code == 404
    assert d.content == e.content == f.content


@pytest.mark.asyncio
async def test_a_poll_never_rewrites_the_launch_document(r4, monkeypatch) -> None:
    """Both P4 races came from a poll writing back a stale copy of the launch document."""
    _store, redis = r4
    h = await _begin()
    lid, tok = h["launch_id"], h["poll_token"]
    doc_key = f"swg:rbi:launch:{lid}"
    writes: list[str] = []
    real_set, real_setex = redis.set, redis.setex

    async def _set(key, value, *a, **k):
        writes.append(key)
        return await real_set(key, value, *a, **k)

    async def _setex(key, ttl, value):
        writes.append(key)
        return await real_setex(key, ttl, value)

    async def _status():
        writes.clear()
        out = await rbi_service.saas_rbi_launch_status(lid, poll_token=tok, client_ip=REQUESTER_IP)
        assert doc_key not in writes, writes
        return out

    monkeypatch.setattr(redis, "set", _set)
    monkeypatch.setattr(redis, "setex", _setex)
    await _status()  # the arming poll
    got = None
    for _ in range(150):
        got = await _status()
        if got and got.get("connect_url"):
            break
        await asyncio.sleep(0.02)
    assert got and got.get("connect_url") == HOP
    after = await _status()
    assert after["status"] == "ready" and not after.get("connect_url")
    doc = await rbi_service._launch_store_get(lid)
    assert doc["status"] == "ready" and doc.get("ticket_redeemed") is True


@pytest.mark.asyncio
async def test_a_poll_after_the_idle_cancel_cannot_revive_the_launch(r4, monkeypatch) -> None:
    monkeypatch.setattr(rbi_service, "RBI_LAUNCH_IDLE_CANCEL_SEC", 0.1)
    opened = AsyncMock()
    monkeypatch.setattr(rbi_engine, "open_for_user", opened)
    h = await _begin()
    lid, tok = h["launch_id"], h["poll_token"]
    for _ in range(100):
        doc = await rbi_service._launch_store_get(lid)
        if doc and doc.get("status") == "cancelled":
            break
        await asyncio.sleep(0.02)
    assert doc and doc["status"] == "cancelled"
    late = await rbi_service.saas_rbi_launch_status(lid, poll_token=tok, client_ip=REQUESTER_IP)
    assert late["status"] == "cancelled"
    await asyncio.sleep(0.1)
    doc = await rbi_service._launch_store_get(lid)
    assert doc["status"] == "cancelled" and doc.get("last_poll_at") is None
    opened.assert_not_awaited()


@pytest.mark.asyncio
async def test_preparing_page_speaks_the_requesters_language(r4) -> None:
    block_page_mod.set_request_language("de-DE,de;q=0.9")
    try:
        h = await _begin()
    finally:
        block_page_mod.set_request_language("")
    assert BLOCK_PAGE_STRINGS["de-DE"]["rbi_preparing_title"] in h["preparing_html"]
    assert '<html lang="de"' in h["preparing_html"]
    page = _tls().get(_path_query(h["redirect_url"]), headers={**_xff(REQUESTER_IP), "Accept-Language": "fr-FR"})
    assert page.status_code == 200
    assert BLOCK_PAGE_STRINGS["fr-FR"]["rbi_preparing_title"] in page.text
    # No Accept-Language on the page GET: the language of the request that started the launch.
    page2 = _tls().get(_path_query(h["redirect_url"]), headers=_xff(REQUESTER_IP))
    assert BLOCK_PAGE_STRINGS["de-DE"]["rbi_preparing_title"] in page2.text


@pytest.mark.asyncio
async def test_health_reports_a_missing_launch_key(r4, monkeypatch, tmp_path) -> None:
    from sidecar.app import jwt_tokens as jwt_tokens_mod

    monkeypatch.setattr(database_mod, "mongo_client", None)
    monkeypatch.setattr(database_mod, "mongo_collection", None)
    monkeypatch.setattr(app_main, "_ai_health_state", AsyncMock(return_value="off"))
    ok = await app_main.health()
    assert ok["remote_browser_launch_key"] == "ok", ok
    monkeypatch.setattr(config_mod, "JWT_SECRET_KEY", "")
    monkeypatch.setattr(config_mod, "JWT_PRIVATE_KEY_PATH", str(tmp_path / "absent.pem"))
    jwt_tokens_mod._load_jwt_private_key.cache_clear()
    missing = await app_main.health()
    assert missing["status"] == "ok"
    assert missing["remote_browser_launch_key"] == "missing", missing


# ---------- a (continued): trust on in every layout must not stall a start or the hot path ----------


def test_startup_check_accepts_a_proxy_name_that_does_not_resolve_yet(monkeypatch) -> None:
    """Envoy starts only once the sidecar is healthy (compose ``depends_on``), so its name cannot
    resolve when the sidecar starts: refusing to start for that would deadlock the stack. Syntax
    and unsafe literal addresses are still refused; an unresolved name is simply not trusted."""
    from sidecar.app import http_client_ip as mod
    from sidecar.app.http_client_ip import validate_trust_proxy_config

    def _nx(*_a, **_k):
        raise OSError("Name or service not known")

    monkeypatch.setattr(mod.socket, "getaddrinfo", _nx)
    monkeypatch.setattr(mod, "_PEER_DNS_CACHE", {}, raising=False)
    monkeypatch.setattr(config_mod, "TRUST_PROXY_CLIENT_IP", True)
    monkeypatch.setattr(config_mod, "TRUSTED_PROXY_IPS", "envoy-a-r4-start")
    monkeypatch.setattr(config_mod, "TRUSTED_TLS_PROXY_IPS", "haproxy-r4-start", raising=False)
    validate_trust_proxy_config()
    assert client_ip_for_rate_limit(_request(8000, ENVOY_PEER, _xff(REQUESTER_IP))) == ENVOY_PEER
    for bad in ("10.0.0.0/8", "*", "0.0.0.0", ""):
        monkeypatch.setattr(config_mod, "TRUSTED_PROXY_IPS", bad)
        with pytest.raises(RuntimeError):
            validate_trust_proxy_config()
    monkeypatch.setattr(config_mod, "TRUSTED_PROXY_IPS", "envoy-a-r4-start")
    for bad in ("10.0.0.0/8", "*", "0.0.0.0"):
        monkeypatch.setattr(config_mod, "TRUSTED_TLS_PROXY_IPS", bad, raising=False)
        with pytest.raises(RuntimeError):
            validate_trust_proxy_config()


def test_proxy_names_are_resolved_once_not_on_every_request(monkeypatch) -> None:
    """Every classify call reads the client address: no blocking DNS lookup per request."""
    import socket as socket_mod

    from sidecar.app import http_client_ip as mod

    calls: list[str] = []

    def _resolve(host, *_a, **_k):
        calls.append(host)
        return [(socket_mod.AF_INET, socket_mod.SOCK_STREAM, 6, "", (ENVOY_PEER, 0))]

    monkeypatch.setattr(mod.socket, "getaddrinfo", _resolve)
    monkeypatch.setattr(mod, "_PEER_DNS_CACHE", {}, raising=False)
    monkeypatch.setattr(config_mod, "TRUST_PROXY_CLIENT_IP", True)
    monkeypatch.setattr(config_mod, "TRUSTED_PROXY_IPS", "envoy-a-r4-cache")
    for _ in range(50):
        assert client_ip_for_rate_limit(_request(8000, ENVOY_PEER, _xff(REQUESTER_IP))) == REQUESTER_IP
    assert calls.count("envoy-a-r4-cache") == 1, calls
