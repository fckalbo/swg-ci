"""W9-2: the customer metrics token (``amst_`` scope ``metrics_read``) and its federate check route.

Design: docs/design/w9-2-metrics-export.md §1-§2.

* The token is accepted only by the check route nginx asks before ``/federate``.
* It is refused on ``GET /metrics``, on every ``/api/*`` and ``/admin/*`` route, on ``/classify``
  and ``/pilot``. The internal ``swg-metrics`` scrape JWT is refused on the check route.
* The check route is a control route: 404 on the data ports (DataPlaneGuard).
* Creating and revoking a token go through the guarded admin trail: no trail, no change.
"""

from __future__ import annotations

import secrets
import time
from pathlib import Path
from unittest.mock import AsyncMock

import pytest
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient

from sidecar.app import admin_audit_chain
from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.tests.fake_admin_users import account, cookie_header, login, session_env
from sidecar.tests.test_api_tokens import FakeApiTokens

CHECK_PATH = "/metrics-export/federate-check"


class _Tokens(FakeApiTokens):
    """FakeApiTokens with a working ``find`` (its cursor calls an async generator object; the product's
    owner count and destinations list iterate ``find``). Equality keys only; unrevoked tokens, as there
    (the product filters expiry itself)."""

    async def find_one(self, query: dict, *_a, **_k):
        # As Mongo: {"token_hash", "revoked_at": None} also finds an expired token, so the resolver can
        # refuse it as "expired" (the base fake drops it, which reads as unknown).
        if query.get("token_hash"):
            for d in self.docs.values():
                if d.get("token_hash") == query["token_hash"] and d.get("revoked_at") is None:
                    return dict(d)
            return None
        return await super().find_one(query, *_a, **_k)

    def find(self, filt=None, *_a, **_k):
        filt = {k: v for k, v in (filt or {}).items() if not isinstance(v, dict)}
        docs = [
            d
            for d in self.docs.values()
            if d.get("revoked_at") is None
            and all(d.get(k, None if k != "scope" else "console") == v for k, v in filt.items() if k != "revoked_at")
        ]

        class _Cursor:
            def sort(self, *_a, **_k):
                return self

            def limit(self, *_a, **_k):
                return self

            def __aiter__(self):
                async def gen():
                    for d in docs:
                        yield d

                return gen()

        return _Cursor()


@pytest.fixture
def env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    e = session_env(monkeypatch, tmp_path, [account("root", ["superadmin"])])
    store = _Tokens()
    monkeypatch.setattr(database_mod, "authenticated_collection", lambda name: store if name == "api_tokens" else None)
    # The management port is the TestClient's port (80); the data ports are elsewhere.
    monkeypatch.setattr(config_mod, "SIDECAR_DATA_PLANE_PORT", 8001)
    monkeypatch.setattr(config_mod, "SIDECAR_PILOT_TLS_PORT", 8002)
    return e, store


def _bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _create_metrics_token(client: TestClient, sid: str, name: str = "corp-prometheus") -> dict:
    r = client.post(
        "/admin/api-tokens",
        json={"name": name, "scope": "metrics_read", "expires_in_days": 30},
        headers=cookie_header(sid),
    )
    assert r.status_code == 200, (r.status_code, r.text)
    body = r.json()
    assert body["token"].startswith("amst_")
    return body


def test_check_route_token_states(env) -> None:
    _, store = env
    with TestClient(app_main.app) as client:
        sid = login(client, "root")[1]
        good = _create_metrics_token(client, sid, "good")
        expired = _create_metrics_token(client, sid, "expired")
        revoked = _create_metrics_token(client, sid, "revoked")
        store.docs[expired["token_id"]]["expires_at"] = time.time() - 60
        rv = client.post(
            "/admin/api-tokens/revoke", json={"token_id": revoked["token_id"]}, headers=cookie_header(sid)
        )
        assert rv.status_code == 200, rv.text
        client.cookies.clear()

        assert client.get(CHECK_PATH).status_code == 401
        wrong = "amst_" + secrets.token_urlsafe(32)
        assert client.get(CHECK_PATH, headers=_bearer(wrong)).status_code == 401
        assert client.get(CHECK_PATH, headers=_bearer(expired["token"])).status_code == 401
        assert client.get(CHECK_PATH, headers=_bearer(revoked["token"])).status_code == 401
        ok = client.get(CHECK_PATH, headers=_bearer(good["token"]))
        assert ok.status_code == 200, (ok.status_code, ok.text)


def test_console_token_refused_on_check_route(env) -> None:
    with TestClient(app_main.app) as client:
        sid = login(client, "root")[1]
        r = client.post(
            "/admin/api-tokens",
            json={"name": "automation", "role": "auditor", "expires_in_days": 7},
            headers=cookie_header(sid),
        )
        assert r.status_code == 200, r.text
        client.cookies.clear()
        assert client.get(CHECK_PATH, headers=_bearer(r.json()["token"])).status_code == 401


def test_internal_scrape_jwt_refused_on_check_route(env) -> None:
    from sidecar.app.jwt_tokens import issue_metrics_scrape_token

    scrape = issue_metrics_scrape_token(expires_seconds=300)
    with TestClient(app_main.app) as client:
        r = client.get(CHECK_PATH, headers=_bearer(scrape))
        assert r.status_code == 401, (r.status_code, r.text)


def test_customer_token_refused_on_metrics_scrape(env) -> None:
    """``GET /metrics`` with METRICS_REQUIRE_AUTH on uses ``require_metrics_reader`` (main.py:853)."""
    from sidecar.app.jwt_tokens import issue_metrics_scrape_token
    from sidecar.app.metrics_scrape_auth import require_metrics_reader

    with TestClient(app_main.app) as client:
        sid = login(client, "root")[1]
        token = _create_metrics_token(client, sid)["token"]

    scrape_app = FastAPI()

    @scrape_app.get("/metrics", dependencies=[Depends(require_metrics_reader)])
    async def _metrics() -> dict:
        return {"ok": True}

    with TestClient(scrape_app) as scrape:
        assert scrape.get("/metrics", headers=_bearer(token)).status_code == 401
        # The internal scrape JWT still reads /metrics (unchanged).
        internal = issue_metrics_scrape_token(expires_seconds=300)
        assert scrape.get("/metrics", headers=_bearer(internal)).status_code == 200


LANE_SAMPLE = [
    ("GET", "/api/dashboard/system-health"),
    ("GET", "/admin/auth-check"),
    ("GET", "/admin/api-tokens"),
    ("GET", "/admin/audit"),
    ("GET", "/api/update/status"),
    ("GET", "/admin/license/status"),
    ("GET", "/admin/metrics-export/destinations"),
]


def test_customer_token_stays_in_its_lane(env) -> None:
    with TestClient(app_main.app) as client:
        sid = login(client, "root")[1]
        token = _create_metrics_token(client, sid)["token"]
        client.cookies.clear()
        # The token works where it should, so the refusals below are about the lane, not the token.
        assert client.get(CHECK_PATH, headers=_bearer(token)).status_code == 200
        for method, path in LANE_SAMPLE:
            r = client.request(method, path, headers=_bearer(token))
            assert r.status_code in (401, 403), (path, r.status_code, r.text[:200])
        r = client.post("/classify", json={"url": "https://example.com"}, headers=_bearer(token))
        assert r.status_code in (401, 403), ("/classify", r.status_code)
        r = client.get("/pilot/status", headers=_bearer(token))
        assert r.status_code in (401, 403), ("/pilot/status", r.status_code)


def test_check_route_not_on_data_ports(env, monkeypatch: pytest.MonkeyPatch) -> None:
    with TestClient(app_main.app) as client:
        sid = login(client, "root")[1]
        token = _create_metrics_token(client, sid)["token"]
        client.cookies.clear()
        # Management port (TestClient's server port 80): served.
        assert client.get(CHECK_PATH, headers=_bearer(token)).status_code == 200
        # Data TLS port (HAProxy :8443 -> SIDECAR_PILOT_TLS_PORT): not served.
        monkeypatch.setattr(config_mod, "SIDECAR_PILOT_TLS_PORT", 80)
        assert client.get(CHECK_PATH, headers=_bearer(token)).status_code == 404
        monkeypatch.setattr(config_mod, "SIDECAR_PILOT_TLS_PORT", 8002)
        # Enrolment port (SIDECAR_DATA_PLANE_PORT): not served.
        monkeypatch.setattr(config_mod, "SIDECAR_DATA_PLANE_PORT", 80)
        assert client.get(CHECK_PATH, headers=_bearer(token)).status_code == 404


def test_check_route_is_a_control_router() -> None:
    from sidecar.app import metrics_export

    assert ("control", metrics_export.router) in app_main.ROUTER_GROUPS


@pytest.mark.parametrize(
    "body",
    [
        {"name": "corp-prometheus", "scope": "metrics_read", "expires_in_days": 30},
        {"name": "automation", "role": "auditor", "expires_in_days": 7},
    ],
    ids=["metrics_read", "console"],
)
def test_create_and_revoke_need_the_trail(env, monkeypatch: pytest.MonkeyPatch, body: dict) -> None:
    _, store = env
    with TestClient(app_main.app) as client:
        sid = login(client, "root")[1]
        # Trail up: a token to revoke later.
        live = client.post(
            "/admin/api-tokens",
            json={**body, "name": body["name"] + "-live"},
            headers=cookie_header(sid),
        )
        assert live.status_code == 200, live.text
        live_id = live.json()["token_id"]
        before = set(store.docs)

        monkeypatch.setattr(
            admin_audit_chain, "record_admin_change", AsyncMock(side_effect=RuntimeError("trail down"))
        )
        r = client.post("/admin/api-tokens", json=body, headers=cookie_header(sid))
        assert r.status_code == 503, (r.status_code, r.text)
        assert set(store.docs) == before, "a token was created while the admin trail was down"

        rv = client.post("/admin/api-tokens/revoke", json={"token_id": live_id}, headers=cookie_header(sid))
        assert rv.status_code == 503, (rv.status_code, rv.text)
        assert store.docs[live_id].get("revoked_at") is None, "a token was revoked while the admin trail was down"


# ---------------------------------------------------------------- ruling W9-2 R1, Q2
# One revoke list: a password reset revokes that owner's metrics tokens too. The reset dialog
# names how many customer metrics feeds will stop, from this count.

IMPACT_PATH = "/admin/metrics-export/owner-tokens/{username}"


@pytest.fixture
def env_owners(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    e = session_env(
        monkeypatch,
        tmp_path,
        [account("root", ["superadmin"]), account("root2", ["superadmin"]), account("mgr", ["admin"])],
    )
    store = _Tokens()
    monkeypatch.setattr(database_mod, "authenticated_collection", lambda name: store if name == "api_tokens" else None)
    return e, store


def test_owner_metrics_token_count_and_reset_revokes(env_owners) -> None:
    with TestClient(app_main.app) as client:
        root = login(client, "root")[1]
        feed_a = _create_metrics_token(client, root, "feed-a")
        _create_metrics_token(client, root, "feed-b")
        console = client.post(
            "/admin/api-tokens",
            json={"name": "automation", "role": "auditor", "expires_in_days": 7},
            headers=cookie_header(root),
        )
        assert console.status_code == 200, console.text

        root2 = login(client, "root2")[1]
        mgr = login(client, "mgr")[1]
        r = client.get(IMPACT_PATH.format(username="root"), headers=cookie_header(root2))
        assert r.status_code == 200, (r.status_code, r.text)
        # Console tokens do not count: only customer metrics feeds.
        assert r.json() == {"username": "root", "metrics_tokens": 2}, r.json()
        r = client.get(IMPACT_PATH.format(username="mgr"), headers=cookie_header(mgr))
        assert r.status_code == 200, (r.status_code, r.text)
        assert r.json() == {"username": "mgr", "metrics_tokens": 0}, r.json()

        client.cookies.clear()
        # A metrics token never reads the count (its lane is the federate check only).
        r = client.get(IMPACT_PATH.format(username="root"), headers=_bearer(feed_a["token"]))
        assert r.status_code in (401, 403), r.status_code

        reset = client.put(
            "/admin/users/root/password", json={"new_password": "brand-new-pass-77-w9"}, headers=cookie_header(root2)
        )
        assert reset.status_code == 200, (reset.status_code, reset.text)
        r = client.get(IMPACT_PATH.format(username="root"), headers=cookie_header(root2))
        assert r.json() == {"username": "root", "metrics_tokens": 0}, r.json()
        client.cookies.clear()
        assert client.get(CHECK_PATH, headers=_bearer(feed_a["token"])).status_code == 401


# ---------------------------------------------------------------- ruling W9-2 R2 item 1: the federate query
# The check route's header is the only series selector nginx forwards. It holds one
# match[]={__name__="<exact>"} per name of the token's pull profile in the closed table: no =~, no other
# matcher, no name outside the table, no third-party series (ruling R3; design §2.1, §5.1).

import json as _json  # noqa: E402
import logging  # noqa: E402
import re  # noqa: E402
from urllib.parse import parse_qsl  # noqa: E402

from sidecar.tests import w9_2_export_table as table_mod  # noqa: E402

EXACT = re.compile(r'\{__name__="([a-zA-Z_:][a-zA-Z0-9_:]*)"\}')


@pytest.mark.parametrize("profile", ["operations", "blocks_incidents"])
def test_federate_query_is_exact_names_of_the_profile(env, profile: str) -> None:
    table = _json.loads(table_mod.FIXTURE.read_text(encoding="utf-8"))
    with TestClient(app_main.app) as client:
        sid = login(client, "root")[1]
        r = client.post(
            "/admin/api-tokens",
            json={"name": f"corp-{profile}", "scope": "metrics_read", "privacy_profile": profile,
                  "expires_in_days": 30},
            headers=cookie_header(sid),
        )
        assert r.status_code == 200, (r.status_code, r.text)
        client.cookies.clear()
        ok = client.get(CHECK_PATH, headers=_bearer(r.json()["token"]))
        assert ok.status_code == 200, (ok.status_code, ok.text)
    query = ok.headers.get("X-Amastan-Federate-Query", "")
    pairs = parse_qsl(query, keep_blank_values=True, strict_parsing=True)
    assert pairs and {k for k, _ in pairs} == {"match[]"}, query
    names = []
    for _k, v in pairs:
        m = EXACT.fullmatch(v)
        assert m, f"not an exact __name__ selector: {v!r}"
        names.append(m.group(1))
    assert len(names) == len(set(names)), "duplicate match[]"
    assert sorted(names) == table["pull_profiles"][profile]


# ---------------------------------------------------------------- ruling W9-2 R2 item 5: logging
# The sidecar logs a token only as its prefix (amst_ + 8) or a hash: never the secret part.


def test_metrics_token_never_logged(env, caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.DEBUG)
    with TestClient(app_main.app) as client:
        sid = login(client, "root")[1]
        good = _create_metrics_token(client, sid, "logged")
        client.cookies.clear()
        assert client.get(CHECK_PATH, headers=_bearer(good["token"])).status_code == 200
        wrong = good["token"][:-4] + ("AAAA" if not good["token"].endswith("AAAA") else "BBBB")
        assert client.get(CHECK_PATH, headers=_bearer(wrong)).status_code == 401
    secret_part = good["token"][len("amst_") + 8:]
    for tok in (good["token"], wrong):
        assert tok not in caplog.text
    assert secret_part not in caplog.text and wrong[len("amst_") + 8:] not in caplog.text


def test_notification_prometheus_link_is_grafana_explore(monkeypatch: pytest.MonkeyPatch) -> None:
    """W9-2 §3.3 (ruled): :9090 is loopback only, so the operator link opens Grafana Explore."""
    from sidecar.app.notifications.query import _operator_links

    monkeypatch.setenv("SWG_MGMT_IP", "192.0.2.10")
    for scheme, port in (("https", "8443"), ("http", "8080")):
        monkeypatch.setenv("ADMIN_UI_SCHEME", scheme)
        link = _operator_links()["prometheus"]
        assert link == f"{scheme}://192.0.2.10:{port}/grafana/explore", link
        assert ":9090" not in link


def test_destinations_show_the_last_refusal_of_a_pull_token(env) -> None:
    """R5 item 9 (§2.1): a pull row carries its last refusal reason and time (expired here)."""
    _, store = env
    with TestClient(app_main.app) as client:
        sid = login(client, "root")[1]
        feed = _create_metrics_token(client, sid, "feed")
        store.docs[feed["token_id"]]["expires_at"] = time.time() - 60
        client.cookies.clear()
        assert client.get(CHECK_PATH, headers=_bearer(feed["token"])).status_code == 401
        sid = login(client, "root")[1]
        r = client.get("/admin/metrics-export/destinations", headers=cookie_header(sid))
    assert r.status_code == 200, r.text
    (row,) = [p for p in r.json()["pull"] if p["token_id"] == feed["token_id"]]
    assert row["last_refused_reason"] == "expired" and row["last_refused_at"], row
    assert row["expired"] is True
    assert "push" in r.json(), "one status list: pull and push (§4.6)"
    assert feed["token"] not in r.text
