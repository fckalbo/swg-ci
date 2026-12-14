"""Probe for test_pf1_service_tokens.py: the sidecar as an appliance starts it, in its own process.

``main.py`` decides at import whether ``/metrics`` needs a credential (``METRICS_REQUIRE_AUTH``),
and the test process imports it with the flag off. So the test runs this file in a fresh
interpreter with ``METRICS_REQUIRE_AUTH=true`` in the environment, as the stack .env of an
appliance has it. The fakes are the suite's own (``session_env``: in-memory accounts and Redis).

Input: a JSON file (argv[1]) with the service tokens the stack-prepare helper minted.
Output: a JSON report on stdout. No token is ever written to the report.
"""

from __future__ import annotations

import base64
import json
import re
import sys
import tempfile
import time
from pathlib import Path

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient

from sidecar.app import config as config_mod
from sidecar.app import main as app_main
from sidecar.app.jwt_tokens import issue_access_token, issue_classify_service_token
from sidecar.tests.conftest import RSA_PRIVATE_KEY_PATH
from sidecar.tests.fake_admin_users import account, session_env

# Routes every probe uses to show "this is an operator" (an auditor may read both).
ADMIN_READS = ("/admin/auth-check", "/hardware-metrics")
REJECTED = (401, 403)


def _route_dependants():
    """(method, path, dependant) of every API route, through included routers (see the pilot
    inventory test)."""
    for route in app_main.app.routes:
        if isinstance(route, APIRoute):
            found = [(route.path, route.methods, route.dependant)]
        elif hasattr(route, "effective_route_contexts"):
            found = [
                (ctx.path, ctx.methods, ctx.dependant)
                for ctx in route.effective_route_contexts()
                if isinstance(ctx.original_route, APIRoute)
            ]
        else:
            continue
        for path, methods, dependant in found:
            for method in sorted(methods or ()):
                if method not in ("HEAD", "OPTIONS"):
                    yield method, path, dependant


def _api_routes() -> list[tuple[str, str]]:
    return sorted({(method, path) for method, path, _dep in _route_dependants()})


def _depends_on(dependant, target) -> bool:
    return any(dep.call is target or _depends_on(dep, target) for dep in dependant.dependencies)


def _routes_wired_to_the_scrape_verifier() -> list[tuple[str, str]]:
    """Routes whose dependencies include the code that accepts the scrape audience."""
    try:
        from sidecar.app.metrics_scrape_auth import require_metrics_reader
    except ImportError:  # before the fix there is no such verifier
        return []
    return sorted({(m, p) for m, p, dep in _route_dependants() if _depends_on(dep, require_metrics_reader)})


def _concrete(path: str) -> str:
    """Fill path parameters with a harmless value."""
    return re.sub(r"\{[^}]+\}", "pf1-probe", path)


def _call(client: TestClient, method: str, path: str, token: str | None) -> int:
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    kwargs = {"json": {}} if method in ("POST", "PUT", "PATCH") else {}
    client.cookies.clear()
    return client.request(method, _concrete(path), headers=headers, **kwargs).status_code


def _get(client: TestClient, path: str, token: str | None) -> dict:
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    client.cookies.clear()
    r = client.get(path, headers=headers)
    detail = None
    if r.headers.get("content-type", "").startswith("application/json"):
        try:
            detail = r.json().get("detail")
        except Exception:
            detail = None
    return {"status": r.status_code, "detail": detail, "prometheus_text": r.text.startswith("# HELP")}


def _claims_without_verifying(token: str) -> dict:
    seg = token.split(".")[1]
    claims = json.loads(base64.urlsafe_b64decode(seg + "=" * (-len(seg) % 4)))
    return {k: claims.get(k) for k in ("sub", "aud", "roles", "iss")}


def _forgeries(scrape_claims: dict) -> dict[str, str]:
    """Tokens that only *claim* to be the scrape token."""
    now = int(time.time())
    base = {
        "sub": scrape_claims["sub"],
        "aud": scrape_claims["aud"],
        "roles": scrape_claims["roles"],
        "iss": scrape_claims["iss"],
        "tenant_id": "global",
        "iat": now,
        "exp": now + 3600,
    }
    other_key = rsa.generate_private_key(public_exponent=65537, key_size=2048).private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    real_key = RSA_PRIVATE_KEY_PATH.read_text()
    b64 = lambda o: base64.urlsafe_b64encode(json.dumps(o).encode()).decode().rstrip("=")  # noqa: E731
    return {
        # Same claims as the real one, signed by somebody else.
        "other_key": jwt.encode(base, other_key, algorithm="RS256"),
        # Same claims, no signature at all.
        "alg_none": b64({"alg": "none", "typ": "JWT"}) + "." + b64(base) + ".",
        # Same claims, HMAC-signed with a made-up secret.
        "hs256_made_up_secret": jwt.encode(base, "not-the-appliance-key", algorithm="HS256"),
        # Rightly signed and of the right audience, but past its expiry.
        "expired": jwt.encode({**base, "iat": now - 7200, "exp": now - 3600}, real_key, algorithm="RS256"),
        # Rightly signed, but another issuer.
        "other_issuer": jwt.encode({**base, "iss": "somebody-else"}, real_key, algorithm="RS256"),
        # Rightly signed console token that names itself after the service: no such account.
        "console_superadmin_named_scrape": jwt.encode(
            {**base, "aud": config_mod.JWT_AUDIENCE_ADMIN, "roles": ["superadmin"], "second_step": True},
            real_key,
            algorithm="RS256",
        ),
        # The token appliances carried before this fix (admin audience, auditor role, no account).
        "old_shape_admin_auditor": jwt.encode(
            {**base, "aud": config_mod.JWT_AUDIENCE_ADMIN, "roles": ["auditor"]}, real_key, algorithm="RS256"
        ),
        # Rightly signed for the device audience, same subject.
        "pilot_audience": jwt.encode({**base, "aud": config_mod.JWT_AUDIENCE_PILOT}, real_key, algorithm="RS256"),
        # Rightly signed classify token, same subject.
        "classify_audience": jwt.encode(
            {**base, "aud": config_mod.JWT_AUDIENCE_CLASSIFY}, real_key, algorithm="RS256"
        ),
    }


def main() -> None:
    tokens = json.loads(Path(sys.argv[1]).read_text())
    scrape, email = tokens["metrics"], tokens["email"]
    report: dict = {"metrics_require_auth": bool(config_mod.METRICS_REQUIRE_AUTH)}
    mp = pytest.MonkeyPatch()
    with tempfile.TemporaryDirectory() as tmp:
        try:
            _redis, users, _audit, _inbox = session_env(
                mp,
                Path(tmp),
                [
                    account("pf1-auditor", ["auditor"], auth_epoch=3),
                    account("pf1-demoted", ["admin"], auth_epoch=5),
                    account("pf1-root", ["superadmin"], auth_epoch=1),
                ],
            )
            wasm = issue_classify_service_token()
            console = {
                name: issue_access_token(
                    sub=name, tenant_id="global", roles=list(users.docs[name]["roles"]),
                    auth_epoch=int(users.docs[name]["auth_epoch"]),
                )
                for name in ("pf1-auditor", "pf1-demoted")
            }
            report["routes_wired_to_the_scrape_verifier"] = _routes_wired_to_the_scrape_verifier()
            report["claims"] = {"metrics": _claims_without_verifying(scrape), "email": _claims_without_verifying(email)}
            # A handler that raises answers 500 here (never a pass), so the walk goes on.
            with TestClient(app_main.app, raise_server_exceptions=False) as client:
                # 1. What Prometheus does, and the same request with nothing.
                report["metrics_anonymous"] = _get(client, "/metrics", None)
                report["metrics_scrape"] = _get(client, "/metrics", scrape)
                report["metrics_email"] = _get(client, "/metrics", email)
                report["metrics_wasm"] = _get(client, "/metrics", wasm)

                # 2. Every route of the sidecar: with nothing, then with each service token.
                routes = _api_routes()
                walk = []
                for method, path in routes:
                    anon = _call(client, method, path, None)
                    row = {"method": method, "path": path, "anon": anon}
                    for name, tok in (("scrape", scrape), ("email", email), ("wasm", wasm)):
                        row[name] = _call(client, method, path, tok)
                    walk.append(row)
                report["walk"] = walk

                # 3. Tokens that merely claim to be the scrape token.
                forged = {}
                for name, tok in _forgeries(report["claims"]["metrics"]).items():
                    forged[name] = {
                        "metrics": _get(client, "/metrics", tok)["status"],
                        "admin_reads": [_get(client, p, tok)["status"] for p in ADMIN_READS],
                    }
                report["forged"] = forged

                # 4. Console accounts on /metrics and on admin reads: while they exist, and the
                #    moment they are deleted, locked or demoted (what Wave 2 added).
                acct: dict = {}
                acct["auditor_before"] = {
                    "metrics": _get(client, "/metrics", console["pf1-auditor"]),
                    "admin_reads": [_get(client, p, console["pf1-auditor"])["status"] for p in ADMIN_READS],
                }
                users.docs["pf1-auditor"]["disabled"] = True
                acct["auditor_locked"] = {
                    "metrics": _get(client, "/metrics", console["pf1-auditor"]),
                    "admin_reads": [_get(client, p, console["pf1-auditor"])["status"] for p in ADMIN_READS],
                }
                users.docs.pop("pf1-auditor")
                acct["auditor_deleted"] = {
                    "metrics": _get(client, "/metrics", console["pf1-auditor"]),
                    "admin_reads": [_get(client, p, console["pf1-auditor"])["status"] for p in ADMIN_READS],
                }
                acct["admin_before"] = {"metrics": _get(client, "/metrics", console["pf1-demoted"])}
                # A role change as the admin route does it: new roles, the account counter moves on.
                users.docs["pf1-demoted"]["roles"] = ["auditor"]
                users.docs["pf1-demoted"]["auth_epoch"] += 1
                acct["admin_demoted"] = {
                    "metrics": _get(client, "/metrics", console["pf1-demoted"]),
                    "admin_reads": [_get(client, p, console["pf1-demoted"])["status"] for p in ADMIN_READS],
                }
                # A console account that happens to carry the service's name is an account like
                # any other: its token works while it exists and ends with it.
                users.docs["prometheus-scrape"] = account("prometheus-scrape", ["auditor"], auth_epoch=2)
                named = issue_access_token(sub="prometheus-scrape", tenant_id="global", roles=["auditor"], auth_epoch=2)
                acct["account_named_like_the_service_before"] = {
                    "admin_reads": [_get(client, p, named)["status"] for p in ADMIN_READS],
                }
                users.docs.pop("prometheus-scrape")
                acct["account_named_like_the_service_deleted"] = {
                    "metrics": _get(client, "/metrics", named),
                    "admin_reads": [_get(client, p, named)["status"] for p in ADMIN_READS],
                }
                # The real scrape token is not touched by any of that.
                acct["scrape_after_all_that"] = _get(client, "/metrics", scrape)
                report["accounts"] = acct
        finally:
            mp.undo()
    json.dump(report, sys.stdout)


if __name__ == "__main__":
    main()
