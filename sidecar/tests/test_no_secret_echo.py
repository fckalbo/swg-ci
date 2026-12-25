"""W2-PF13 (proof attempt 4, finding 27): a 422 never echoes a submitted secret.

FastAPI's default validation answer carries each error's ``input``: ``POST /admin/users`` with an
invalid body sent the password back (browser devtools, proxies, logs, screenshots). Every route
that receives a secret must answer 422 naming the field and why, with the secret nowhere in the
body. The route list below comes from the OpenAPI schema (request bodies with password / secret /
token / code fields); ``test_the_list_covers_every_secret_field_in_the_schema`` keeps it complete.
"""

from __future__ import annotations

import re

import pytest
from fastapi.testclient import TestClient

from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.tests.test_admin_routes_coverage import PolicyRedis, _audit_setup
from sidecar.tests.test_logs_api import _mint_bearer, _patch_lifespan_deps

SECRET = "Zx9-not-a-real-secret-W2PF13-7q"

# (method, path, secret fields in the body). Non-secrets the schema scan also matches are listed
# in NOT_SECRET with the reason.
SECRET_ROUTES: list[tuple[str, str, tuple[str, ...]]] = [
    ("POST", "/api/auth/login", ("password", "totp_code", "recovery_code")),
    ("POST", "/api/auth/sso-session", ("access_token", "refresh_token")),
    ("POST", "/api/auth/forced-password-change", ("current_password", "new_password", "totp_code", "recovery_code")),
    ("POST", "/api/auth/totp/enroll", ("enrollment_token",)),
    ("POST", "/api/auth/totp/confirm-enrollment", ("enrollment_token", "totp_code")),
    ("POST", "/api/auth/totp/complete-enrollment", ("completion_token",)),
    ("POST", "/api/auth/totp/regenerate-recovery-codes", ("totp_code",)),
    ("PUT", "/api/user/change-password", ("current_password", "new_password")),
    ("POST", "/admin/users", ("password",)),
    ("PUT", "/admin/users/someone/password", ("new_password",)),
    ("PUT", "/admin/console-security", ("totp_code", "enrollment_secret", "enrollment_totp_code")),
    ("POST", "/admin/console-security/reissue-recovery", ("totp_code",)),
    ("POST", "/admin/identity/ldap", ("bind_password",)),
    ("POST", "/admin/identity/ldap/test", ("bind_password",)),
    ("POST", "/admin/identity/ldap/login-smoke", ("password",)),
    ("PUT", "/admin/license/activate", ("token",)),
    ("POST", "/pilot/enroll", ("code",)),
    ("POST", "/admin/preferences/ssh/password", ("password", "confirm_password", "current_password")),
    ("POST", "/appeal/rbi/sessions", ("appeal_token", "csrf_token")),
    ("POST", "/api/v1/security/webhooks/inbound/accept", ("token",)),
    ("POST", "/api/v1/saas-posture/configure", ("key_pem_b64",)),
    ("POST", "/admin/integrations/email/accept", ("token", "rotate_token")),
    # W9-2: the customer Prometheus bearer token (success, refusal, trail and log: test_w9_2_metrics_push).
    ("POST", "/admin/metrics-export/destinations", ("token",)),
    ("PUT", "/admin/integrations/log-export", ("syslog_client_key_pem",)),
    # W9-5: a chat channel's link, bot token or routing key (test_w9_5_routes_audit: response, trail, log).
    ("POST", "/admin/mail/chat", ("webhook_url", "bot_token", "routing_key", "url")),
    # W9-5b (CTO Q1): replacing a channel's link takes the same secret fields (test_w9_5b_chat_replace).
    ("PUT", "/admin/mail/chat/{index}", ("webhook_url", "bot_token", "routing_key", "url")),
    # W9-5 (CTO Q2, Q7): the PagerDuty routing key Alertmanager reads (test_w9_5_pagerduty_console).
    ("PUT", "/admin/mail/pagerduty", ("routing_key",)),
    ("PUT", "/admin/identity/broker", ("client_secret",)),
]
NOT_SECRET = {
    ("POST", "/admin/certificates/ca/rotate/start", "key_size"): "a number of bits",
    ("POST", "/pilot/desired-state/ack", "appliance_pin"): "the public CA pin the agent echoes",
    ("PUT", "/admin/integrations/log-export", "privacy_user_code"): "an on/off switch (user codes in exports)",
    ("PUT", "/admin/identity/broker", "token_url"): "the provider's public token endpoint URL",
}
_RX = re.compile(r"(?:^|_)(password|passwd|secret|token|code|credential|pin|passphrase|key|otp)(?:$|_)", re.I)


@pytest.fixture
def client(monkeypatch: pytest.MonkeyPatch, tmp_path):
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    _audit_setup(monkeypatch)
    from sidecar.app.modules import effective

    # Module gates (409 module_off) answer before the body is read: open them to reach validation.
    monkeypatch.setattr(effective, "module_enabled", lambda _module_id: True)
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["superadmin"], sub="karim")
    with TestClient(app_main.app, raise_server_exceptions=False) as c:
        c.headers.update({"Authorization": f"Bearer {tok}"})
        yield c


def _cases():
    for method, path, fields in SECRET_ROUTES:
        for field in fields:
            yield pytest.param(method, path, field, id=f"{method} {path} {field}")


def _assert_no_echo(r, method: str, path: str) -> list[dict]:
    assert r.status_code == 422, (method, path, r.status_code, r.text[:300])
    assert SECRET not in r.text, f"{method} {path} echoed the submitted secret: {r.text[:400]}"
    detail = r.json()["detail"]
    assert isinstance(detail, list) and detail
    for err in detail:
        assert err.get("loc") and err.get("msg") and err.get("type"), err  # which field, and why
        assert "input" not in err
    return detail


@pytest.mark.parametrize("method,path,field", list(_cases()))
def test_an_invalid_secret_field_is_named_and_never_echoed(client, method, path, field) -> None:
    """The secret sent with the wrong type: the error names that field; the value is not returned.
    Other required fields are absent too, and their "missing" errors used to carry the whole body."""
    r = client.request(method, path, json={field: [SECRET]})
    detail = _assert_no_echo(r, method, path)
    assert any(err["loc"][-1] == field for err in detail), (field, detail)


@pytest.mark.parametrize("method,path", sorted({(m, p) for m, p, _ in SECRET_ROUTES}))
def test_a_body_of_the_wrong_shape_is_never_echoed(client, method, path) -> None:
    r = client.request(method, path, json=[SECRET, {"password": SECRET}])
    detail = _assert_no_echo(r, method, path)
    assert any(err["loc"][0] == "body" for err in detail)


def test_a_non_secret_422_still_says_which_field_and_why(client) -> None:
    r = client.put("/admin/network/client-gateway", json={"gateway_host": "127.0.0.1"})
    assert r.status_code == 422
    detail = r.json()["detail"]
    assert any(e["loc"] == ["body", "gateway_host"] and "loopback" in e["msg"] for e in detail), detail


def test_the_list_covers_every_secret_field_in_the_schema() -> None:
    spec = app_main.app.openapi()
    comps = spec.get("components", {}).get("schemas", {})

    def resolve(s):
        return comps[s["$ref"].split("/")[-1]] if "$ref" in s else s

    def names(s, depth=0):
        s = resolve(s)
        out: set[str] = set()
        if depth > 3:
            return out
        for alt in s.get("anyOf", []) + s.get("allOf", []):
            out |= names(alt, depth + 1)
        for name, sub in (s.get("properties") or {}).items():
            if _RX.search(name) and not name.endswith(("_id", "_name", "_ids")):
                out.add(name)
            out |= names(sub, depth + 1)
        return out

    listed = {(m, p.replace("/someone/", "/{username}/"), f) for m, p, fs in SECRET_ROUTES for f in fs}
    found = set()
    for path, ops in spec["paths"].items():
        for meth, op in ops.items():
            for c in (op.get("requestBody") or {}).get("content", {}).values():
                for f in names(c.get("schema", {})):
                    found.add((meth.upper(), path, f))
    missing = sorted(found - listed - set(NOT_SECRET))
    assert not missing, f"secret-like body fields not covered by this test: {missing}"
