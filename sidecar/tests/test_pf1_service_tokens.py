"""W2 proof finding: Prometheus cannot scrape the sidecar (401 "Account no longer exists").

Wave 2 binds every console JWT to its account. The tokens the appliance mints for itself are
not console accounts, so each must be its own kind of token with one job:

* the scrape token (minted at stack prepare, read by Prometheus) reads ``GET /metrics`` and
  nothing else: on no other route does it get more than a request without any token;
* the email and filter tokens stay what they were (classify audience) and pass no admin route;
* a token that merely claims to be the scrape token fails;
* a console account still loses ``/metrics`` and everything else the moment it is deleted,
  locked or demoted.

The tokens are minted by the real stack-prepare helper, the way ``amastan-stack-up`` runs it
in sidecar-a. The requests run in a fresh interpreter with ``METRICS_REQUIRE_AUTH=true``, as on
an appliance (see ``pf1_service_token_probe.py`` for why). No token is printed.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from sidecar.tests.conftest import RSA_PRIVATE_KEY_PATH, RSA_PUBLIC_KEY_PATH

REPO = Path(__file__).resolve().parents[2]
HELPER = REPO / "scripts" / "appliance" / "stack-prepare" / "sidecar-helper.py"
PROBE = Path(__file__).with_name("pf1_service_token_probe.py")
REJECTED = (401, 403)
# Every optional module on, so that no route answers "module off" (409) before it looks at
# the credential (sidecar/tests/test_modules_edition_refusal.py).
ALL_MODULES = "core,ai-edge,ai-heavy,rbi,filescan,dlp,casb,mail,dns,ztna,onestory,soar,genai_report,obs_full,ai_guard"

# What a classify-audience token (aud=swg-classify) reaches: the proxy's data path. The email
# ingester's token and the filter's token are of that audience, as before Wave 2.
CLASSIFY_AUDIENCE_ROUTES = {
    ("GET", "/classify/phish/interstitial"),
    ("GET", "/classify/test-canary"),
    ("POST", "/classify"),
    ("POST", "/classify/fast"),
    ("POST", "/classify/phish"),
    ("POST", "/classify/phish/proceed"),
    ("POST", "/scan/ext_proc/decide"),
    ("POST", "/scan/file"),
}
# On top of that, only the filter's own subject (envoy-wasm): its policy bundle, records, and DLP tap.
FILTER_ONLY_ROUTES = {
    ("GET", "/edge-policy/bundle"),
    ("POST", "/audit/edge-decisions"),
    ("POST", "/audit/tunnel"),
    ("POST", "/block-page"),  # W2-PF4: the page for a block the filter decided itself
    ("POST", "/dlp/tap/chunk"),  # W3-S1 F-156: filter identity only
    ("POST", "/dlp/tap/enqueue"),
}


def _helper_token(kind: str) -> str:
    """``sidecar-helper.py token KIND 365`` as prep_sidecar_exec runs it: the script on stdin,
    the sidecar image's layout (``app`` importable from the working directory)."""
    env = {
        "PATH": os.environ.get("PATH", ""),
        "PYTHONPATH": str(REPO / "sidecar"),
        "PYTHONDONTWRITEBYTECODE": "1",
        "JWT_PRIVATE_KEY_PATH": str(RSA_PRIVATE_KEY_PATH),
        "JWT_PUBLIC_KEY_PATH": str(RSA_PUBLIC_KEY_PATH),
    }
    with HELPER.open("rb") as script:
        out = subprocess.run(
            [sys.executable, "-", "token", kind, "365"],
            stdin=script,
            capture_output=True,
            text=True,
            cwd=REPO / "sidecar",
            env=env,
            timeout=120,
        )
    assert out.returncode == 0, f"the stack-prepare helper could not mint the {kind} token: {out.stderr[-400:]}"
    token = out.stdout.strip().splitlines()[-1]
    is_jwt = token.startswith("eyJ")
    assert is_jwt, f"the helper printed no {kind} token"
    return token


@pytest.fixture(scope="module")
def report(tmp_path_factory: pytest.TempPathFactory) -> dict:
    tokens = tmp_path_factory.mktemp("pf1") / "tokens.json"
    tokens.touch(mode=0o600)
    tokens.write_text(json.dumps({"metrics": _helper_token("metrics"), "email": _helper_token("email")}))
    env = dict(os.environ)
    env.update(
        {
            "METRICS_REQUIRE_AUTH": "true",
            "SWG_MODULES_ENABLED": ALL_MODULES,
            "SWG_PACK": "community",  # the AI guard's routes answer only on that pack
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONPATH": str(REPO),
            "JWT_PRIVATE_KEY_PATH": str(RSA_PRIVATE_KEY_PATH),
            "JWT_PUBLIC_KEY_PATH": str(RSA_PUBLIC_KEY_PATH),
        }
    )
    out = subprocess.run(
        [sys.executable, "-m", "sidecar.tests.pf1_service_token_probe", str(tokens)],
        capture_output=True,
        text=True,
        cwd=REPO,
        env=env,
        timeout=900,
    )
    tokens.unlink()
    assert out.returncode == 0, f"the probe failed: {out.stderr[-1500:]}"
    data = json.loads(out.stdout[out.stdout.index("{") :])
    assert data["metrics_require_auth"] is True, "the probe did not run with METRICS_REQUIRE_AUTH on"
    return data


def _guarded(report: dict) -> list[dict]:
    """Routes a request without a token cannot use."""
    return [r for r in report["walk"] if r["anon"] in REJECTED]


def test_metrics_needs_a_credential(report: dict) -> None:
    assert report["metrics_anonymous"]["status"] == 401


def test_prometheus_scrapes_the_sidecar_with_the_token_stack_prepare_minted(report: dict) -> None:
    """The proof box answered 401 {"detail": "Account no longer exists"} here."""
    got = report["metrics_scrape"]
    assert got["status"] == 200, f"GET /metrics with the scrape token: {got['status']} {got['detail']!r}"
    assert got["prometheus_text"], "the answer is not a Prometheus exposition"


@pytest.mark.parametrize("kind", ["metrics", "email"])
def test_a_token_stack_prepare_mints_is_not_a_console_token(report: dict, kind: str) -> None:
    """Neither carries the console audience or a console role: nothing an admin route can take
    for an operator, whatever else changes."""
    claims = report["claims"][kind]
    assert claims["sub"] == {"metrics": "prometheus-scrape", "email": "email-ingester"}[kind]
    assert claims["aud"] != "swg-admin-api", claims
    assert not set(claims["roles"] or []) & {
        "admin",
        "superadmin",
        "auditor",
        "policy_editor",
        "soc_analyst",
    }, claims


def test_stack_prepare_and_the_sidecar_name_the_same_scrape_audience(report: dict) -> None:
    """stack-prepare (bash) replaces a scrape token of another audience; the sidecar mints and
    accepts one audience. The two must be the same word, or every start would mint again."""
    import re

    from sidecar.app import jwt_tokens

    lib = (REPO / "scripts" / "appliance" / "stack-prepare" / "lib-stack-prepare.sh").read_text()
    found = re.findall(r'^PREP_METRICS_AUD="([^"]+)"$', lib, re.M)
    assert found == [jwt_tokens.METRICS_AUDIENCE], found
    assert report["claims"]["metrics"]["aud"] == jwt_tokens.METRICS_AUDIENCE


def test_the_walk_covers_the_admin_surface(report: dict) -> None:
    """Guard against a walk that silently matched nothing, or stopped at a module switch."""
    guarded = {(r["method"], r["path"]) for r in _guarded(report)}
    assert len(report["walk"]) > 400, len(report["walk"])
    assert len(guarded) > 400, len(guarded)
    module_off = [(r["method"], r["path"]) for r in report["walk"] if r["anon"] == 409]
    assert module_off == [], f"routes that answered 409 before looking at the credential: {module_off[:10]}"
    by_prefix = {p: sum(1 for _m, path in guarded if path.startswith(p)) for p in ("/admin", "/api/", "/pilot")}
    assert by_prefix["/admin"] > 150 and by_prefix["/api/"] > 150 and by_prefix["/pilot"] > 5, by_prefix
    for expected in (
        ("GET", "/admin/auth-check"),
        ("GET", "/admin/users"),
        ("POST", "/admin/users"),
        ("GET", "/admin/console-security"),
        ("PUT", "/admin/console-security"),
        ("GET", "/admin/api-tokens"),
        ("GET", "/api/dashboard/system-health"),
        ("GET", "/api/dashboard/metrics"),
        ("GET", "/hardware-metrics"),
        ("GET", "/metrics"),
    ):
        assert expected in guarded, f"{expected} is not in the walk as a route that needs a credential"


@pytest.mark.parametrize("who", ["scrape", "email", "wasm"])
def test_a_service_token_passes_only_the_routes_of_its_own_job(report: dict, who: str) -> None:
    """Every route of the sidecar, with the token as Bearer. On a route that refuses a request
    without credentials, the token is refused as well: all of /admin and /api, the device
    routes, the rest. The exceptions are each token's own job, listed here and nowhere else."""
    own_job = {
        "scrape": {("GET", "/metrics")},
        "email": CLASSIFY_AUDIENCE_ROUTES,
        "wasm": CLASSIFY_AUDIENCE_ROUTES | FILTER_ONLY_ROUTES,
    }[who]
    passed = {(r["method"], r["path"]) for r in _guarded(report) if r[who] not in REJECTED}
    assert passed - own_job == set(), f"the {who} token passed routes outside its job: {sorted(passed - own_job)[:10]}"
    assert own_job - passed == set(), f"the {who} token is refused on its own job: {sorted(own_job - passed)[:10]}"
    admin_side = sorted(p for p in passed if p[1].startswith(("/admin", "/api/", "/pilot", "/hardware-metrics")))
    assert admin_side == [], f"the {who} token passed admin-side routes: {admin_side[:10]}"


def test_only_metrics_is_wired_to_the_scrape_token_verifier(report: dict) -> None:
    """The code that accepts the scrape audience is a dependency of one route. (The walk above
    shows what the routes answer; this shows what they are wired to.)"""
    assert report["routes_wired_to_the_scrape_verifier"] == [["GET", "/metrics"]]


def test_the_scrape_token_gets_nothing_more_than_no_token_anywhere_else(report: dict) -> None:
    """Also on the routes a request without a token may use (sign-in, health, enrolment): the
    answer with the scrape token is the answer without it."""
    differs = [
        (r["method"], r["path"], r["anon"], r["scrape"])
        for r in report["walk"]
        if (r["method"], r["path"]) != ("GET", "/metrics") and r["scrape"] != r["anon"]
    ]
    assert differs == [], f"routes that answer the scrape token differently: {differs[:10]}"


def test_the_classify_tokens_do_not_read_metrics(report: dict) -> None:
    assert report["metrics_email"]["status"] in REJECTED
    assert report["metrics_wasm"]["status"] in REJECTED


def test_a_token_that_only_claims_to_be_the_scrape_token_fails(report: dict) -> None:
    """Wrong key, no signature, wrong algorithm, expired, another issuer, another audience, and
    the admin-audience shapes (the token of before this fix; a "superadmin" of that name)."""
    for name, got in report["forged"].items():
        assert got["metrics"] in REJECTED, f"forged token {name} read /metrics: {got['metrics']}"
        assert all(s in REJECTED for s in got["admin_reads"]), f"forged token {name} passed an admin read: {got}"


def test_a_console_account_reads_metrics_only_while_it_exists(report: dict) -> None:
    """What Wave 2 added stays: deleted, locked or demoted, the account's token ends at once,
    on /metrics as on every admin route."""
    acct = report["accounts"]
    assert acct["auditor_before"]["metrics"]["status"] == 200
    assert acct["auditor_before"]["admin_reads"] == [200, 200]
    assert acct["auditor_locked"]["metrics"]["status"] == 401
    assert acct["auditor_locked"]["metrics"]["detail"] == "Account is locked"
    assert all(s == 401 for s in acct["auditor_locked"]["admin_reads"])
    assert acct["auditor_deleted"]["metrics"]["status"] == 401
    assert acct["auditor_deleted"]["metrics"]["detail"] == "Account no longer exists"
    assert all(s == 401 for s in acct["auditor_deleted"]["admin_reads"])
    assert acct["admin_before"]["metrics"]["status"] == 200
    assert acct["admin_demoted"]["metrics"]["status"] == 401
    assert all(s == 401 for s in acct["admin_demoted"]["admin_reads"])


def test_an_account_named_like_the_service_is_an_account_like_any_other(report: dict) -> None:
    """The name gives nothing: such an account's token is bound to the account and ends with it."""
    acct = report["accounts"]
    assert acct["account_named_like_the_service_before"]["admin_reads"] == [200, 200]
    gone = acct["account_named_like_the_service_deleted"]
    assert (gone["metrics"]["status"], gone["metrics"]["detail"]) == (401, "Account no longer exists")
    assert all(s == 401 for s in gone["admin_reads"])
    assert acct["scrape_after_all_that"]["status"] == 200
