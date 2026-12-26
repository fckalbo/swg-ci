"""W10 A9 (B-124) on W11's role table: CA stage, confirm and abort are superadmin writes that refuse API tokens.

ca-certs made ``POST /admin/certificates/ca/rotate/{start,confirm,abort}`` superadmin only (founder decision 8).
On the release line a superadmin write must refuse console API tokens (CTO ruling W11 role table #10: a write that
changes trust is a superadmin's own act at the console), so the three are exact entries in
``api_tokens.TOKEN_INTERACTIVE_ONLY_ROUTES`` and their snapshot rows say gate superadmin, tokens refused
(RULING (CTO) W10 MERGE-TURN PREP 5). The callers send console JWTs, never an API token: swg-admin.py and
verify-cert-operator-fields.sh / -smoke.sh mint them with scripts/identity/generate_jwt.py, and the console
uses its session.

* The table: the three rows are console, gate superadmin, tokens refused, refused by the exact entry and never by
  a prefix. The other certificate routes keep their gate and still admit a token whose role passes it.
* Behaviour, every handler stubbed (no handler body runs, no cert-rotator call): a superadmin API token gets 403
  "interactive" on each of the three before any handler, with no Redis, trail, token, account or file change; a
  signed-in superadmin (session cookie, second step) and a superadmin console JWT reach the stub of each; an
  admin console JWT and an admin API token are refused (403) before any handler.
"""

from __future__ import annotations

from typing import Any

from sidecar.app import api_tokens
from sidecar.app import main as app_main
from sidecar.app import role_table
from sidecar.app.jwt_tokens import issue_access_token
from sidecar.tests.fake_admin_users import as_user
from sidecar.tests.test_w11_a35_role_table import STUB_HEADER, _owner, _stubbed_handlers
from sidecar.tests.test_w11_a38b_superadmin_writes_refuse_tokens import (  # noqa: F401 (env is the fixture)
    INTERACTIVE,
    _exact_match,
    _state,
    _token_call,
    env,
)

CA_ROTATION: tuple[tuple[str, str], ...] = (
    ("POST", "/admin/certificates/ca/rotate/start"),
    ("POST", "/admin/certificates/ca/rotate/confirm"),
    ("POST", "/admin/certificates/ca/rotate/abort"),
)
# Valid bodies, so a caller who passes the gate reaches the stub (CaStageBody, ConfirmBody; abort takes none).
_BODIES: dict[tuple[str, str], dict[str, Any]] = {
    ("POST", "/admin/certificates/ca/rotate/start"): {"common_name": "Walk CA"},
    ("POST", "/admin/certificates/ca/rotate/confirm"): {"confirm": True},
}


def _kw(key: tuple[str, str]) -> dict[str, Any]:
    return {"json": _BODIES[key]} if key in _BODIES else {}


def _jwt(role: str) -> dict[str, str]:
    token = issue_access_token(sub=_owner(role), tenant_id="global", roles=[role], second_step=True, auth_epoch=0)
    return {"Authorization": f"Bearer {token}"}


def _table() -> dict[str, Any]:
    return role_table.build_table(app_main.app)


# --- the table ------------------------------------------------------------------------------------------


def test_the_three_rows_are_superadmin_writes_that_refuse_tokens() -> None:
    rows = {(r["method"], r["path"]): r for r in _table()["rows"]}
    for key in CA_ROTATION:
        row = rows[key]
        assert row["kind"] == role_table.KIND_CONSOLE, row
        assert row["gate"] == "superadmin", row
        assert row["tokens"] == role_table.TOKENS_REFUSED, row
        assert key in api_tokens.TOKEN_INTERACTIVE_ONLY_ROUTES, key
        # Refused by the exact entry, never by a prefix.
        assert _exact_match(key[0], key[1]), key
        assert not api_tokens.path_requires_interactive_session(key[1]), key
    assert not any(k in role_table.SUPERADMIN_WRITE_TOKEN_ALLOWED for k in CA_ROTATION)


def test_the_other_certificate_routes_keep_their_gate_and_admit_a_token(env) -> None:
    client, tokens = env["client"], env["tokens"]
    table = _table()
    rows = {(r["method"], r["path"]): r for r in table["rows"]}
    others = sorted(k for k in rows if k[1].startswith("/admin/certificates/") and k not in CA_ROTATION)
    assert ("GET", "/admin/certificates/status") in others and ("POST", "/admin/certificates/leaf/rotate") in others
    wrong: list[str] = []
    with _stubbed_handlers(app_main.app, set()):
        for method, path in others:
            row = rows[(method, path)]
            if row["tokens"] != role_table.TOKENS_ALLOWED or api_tokens.route_requires_interactive_session(method, path):
                wrong.append(f"{method} {path}: tokens {row['tokens']}")
                continue
            passing = [r for r in api_tokens._ROLE_RANK if r in table["gate_roles"][row["gate"]]]
            role = min(passing, key=lambda r: api_tokens._ROLE_RANK[r])
            r = _token_call(client, method, path, tokens[role])
            body_only = r.status_code == 422 and all(
                str(e.get("loc", ["?"])[0]) in ("body", "query", "path") for e in r.json().get("detail", [])
            )
            if not (r.status_code == 200 and r.headers.get(STUB_HEADER) == path) and not body_only:
                wrong.append(f"token:{role} {method} {path} (gate {row['gate']}): {r.status_code} {r.text[:120]}")
    assert not wrong, wrong


# --- behaviour, every handler stubbed --------------------------------------------------------------------


def test_a_superadmin_token_is_refused_on_each_and_nothing_changes(env) -> None:
    client, hdr = env["client"], env["tokens"]["superadmin"]
    before = _state(env)
    wrong: list[str] = []
    with _stubbed_handlers(app_main.app, set()) as ran:
        for method, path in CA_ROTATION:
            n = len(ran)
            r = _token_call(client, method, path, hdr, **_kw((method, path)))
            if r.status_code != 403 or r.json().get("detail") != INTERACTIVE:
                wrong.append(f"{method} {path}: {r.status_code} {r.text[:120]}")
            if len(ran) != n:
                wrong.append(f"{method} {path}: a handler ran")
    assert not wrong, wrong
    # No Redis key, trail row, token use (refused before the lookup), account or file changed.
    assert _state(env) == before
    assert all(d.get("last_used_at") is None for d in env["store"].docs.values())


def test_a_signed_in_superadmin_and_a_superadmin_jwt_reach_each(env) -> None:
    client, sid = env["client"], env["sid"]
    jwt_hdr = _jwt("superadmin")
    trail = len(env["audit"].rows)
    wrong: list[str] = []
    with _stubbed_handlers(app_main.app, set()) as ran:
        for method, path in CA_ROTATION:
            kw = _kw((method, path))
            n = len(ran)
            r = as_user(client, sid, method, path, **kw)
            if r.status_code != 200 or r.headers.get(STUB_HEADER) != path or ran[n:] != [("stub", path)]:
                wrong.append(f"session {method} {path}: {r.status_code} {r.headers.get(STUB_HEADER)} {r.text[:160]}")
            n = len(ran)
            r = _token_call(client, method, path, jwt_hdr, **kw)
            if r.status_code != 200 or r.headers.get(STUB_HEADER) != path or ran[n:] != [("stub", path)]:
                wrong.append(f"jwt {method} {path}: {r.status_code} {r.headers.get(STUB_HEADER)} {r.text[:160]}")
    assert not wrong, wrong
    assert len(env["audit"].rows) == trail  # the stubs write nothing


def test_an_admin_jwt_and_an_admin_token_are_refused_before_any_handler(env) -> None:
    client = env["client"]
    callers = {"jwt:admin": _jwt("admin"), "token:admin": env["tokens"]["admin"]}
    wrong: list[str] = []
    with _stubbed_handlers(app_main.app, set()) as ran:
        for method, path in CA_ROTATION:
            for who, hdr in callers.items():
                n = len(ran)
                r = _token_call(client, method, path, hdr, **_kw((method, path)))
                if r.status_code != 403 or len(ran) != n:
                    wrong.append(f"{who} {method} {path}: {r.status_code} ran {ran[n:]} {r.text[:120]}")
    assert not wrong, wrong
