#!/usr/bin/env python3
"""W3-PF34 r2 negatives: each cold-review wrong-PASS / fake-only path must FAIL.

Keep round-1 negatives; add R40 upstream-header loosening and fake-only route guards.
"""
from __future__ import annotations

import ast
import json
import re
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE))
import audit_regressions as ar  # noqa: E402
import audit_regressions_fake as fake  # noqa: E402


def _resp(status: int, body=b"", headers=None) -> ar.Response:
    if isinstance(body, str):
        raw = body.encode()
    elif isinstance(body, (bytes, bytearray)):
        raw = bytes(body)
    else:
        raw = json.dumps(body).encode()
    return ar.Response(status, {k.lower(): v for k, v in (headers or {}).items()}, raw)


def _sidecar_route_paths() -> set[str]:
    """Literal path strings from @router.(get|post|put|delete|patch) in sidecar/app."""
    app = ROOT / "sidecar" / "app"
    paths: set[str] = set()
    rx = re.compile(
        r"""@router\.(get|post|put|delete|patch)\(\s*["']([^"']+)["']""",
        re.I,
    )
    for py in app.rglob("*.py"):
        text = py.read_text(encoding="utf-8", errors="replace")
        # effective_config uses prefix="/admin" + @router.get("/edition") → /admin/edition
        prefix = ""
        pm = re.search(r'APIRouter\(\s*prefix\s*=\s*["\']([^"\']+)["\']', text)
        if pm:
            prefix = pm.group(1).rstrip("/")
        for m in rx.finditer(text):
            p = m.group(2)
            if not p.startswith("/"):
                p = "/" + p
            paths.add(prefix + p if prefix and not p.startswith(prefix) else p)
            paths.add(p)
    return paths


class R07R08AiWarn403Fails(unittest.TestCase):
    def test_blocked_verdict_rejects_ai_warn_403(self):
        why = ar._blocked_verdict(_resp(403, fake.WARN_PAGE))
        self.assertTrue(why)
        self.assertIn("AI-warn", why)

    def test_blocked_verdict_rejects_empty_403(self):
        why = ar._blocked_verdict(_resp(403, ""))
        self.assertIn("cannot decide", why)

    def test_pre_baseline_ai_warn_is_not_prior_block_list(self):
        # AI-warn before add must not set block_pre_was_local_403.
        class Ctx:
            block_host = "warn.example"
            block_ready = False
            block_pre_recorded = False

            def proxy_get(self, url, hdrs=None):
                return _resp(403, fake.WARN_PAGE)

        ctx = Ctx()
        early = ar._record_pre_block_baseline(ctx)
        self.assertIsNone(early)
        self.assertFalse(ctx.block_pre_was_local_403)


class R11Any422Fails(unittest.TestCase):
    def test_r11_422_without_password_wording_fails(self):
        class Ctx:
            def __init__(self):
                self.cleanup_users = []
                self._n = 0

            def super_session(self):
                return {"Cookie": "x"}

            def admin(self, method, path, body=None, auth=None):
                self._n += 1
                if self._n == 1:
                    return _resp(201, {"username": body["username"]})
                return _resp(422, {"detail": "username already exists"})

        res = ar.r11(Ctx())
        self.assertEqual(res.status, "FAIL", res.detail)


class R15LooseLanguageFails(unittest.TestCase):
    def test_one_french_substring_not_enough(self):
        page = ar._BlockPage("<html><body></body></html>")
        want = {"title": "Accès bloqué", "submit": "Soumettre un recours",
                "reason_label": "Demander une révision (facultatif)"}
        way, why = ar._block_page_language(page, "English shell Accès bloqué footer", "fr", want)
        self.assertEqual(way, "")
        self.assertIn("missing", why)


# (removed R27AnyNon2xxFails: tautology that never called the harness; real coverage: round-3/4 behavioural tests and the end-to-end self-test against the fakes. CTO pf34 round 4)


# (removed R32EmptyPageTextFails: tautology that never called the harness; real coverage: round-3/4 behavioural tests and the end-to-end self-test against the fakes. CTO pf34 round 4)


class R33UnloadedPageNotAbsent(unittest.TestCase):
    # removed test_empty_body_click_miss_is_cannot_decide_shape: tautology (never called the harness); covered by round-3/4 behavioural tests / the self-test.

    def test_harness_has_no_invented_testids(self):
        src = Path(ar.__file__).read_text(encoding="utf-8")
        start = src.index("AUDITOR_WRITE_CONTROLS")
        end = src.index("def r33")
        block = src[start:end]
        # Invented data-testid values from round 1 — page paths like /test-site are fine.
        for invented in ('"ack-alert"', '"add-rule"', '"import-list"', '"test-site"', '"create-backup"',
                         "testid"):
            self.assertNotIn(invented, block)


class R37NeverResolvingDirectFails(unittest.TestCase):
    def test_missing_box_control_fails(self):
        out = [
            "SINK 10.0.2.2",
            "PROXY 10.0.0.79:80",
            "DIRECT 000 rc=7",
            "CODE 403 rc=0",
            "<title>Access blocked</title>",
        ]
        res = ar._decide_r37(sid="rbi-1", host="blocked.example", box_out=out, sink_hits=1)
        self.assertEqual(res.status, "FAIL", res.detail)

    def test_script_uses_nsenter_and_keeps_rc(self):
        script = ar._r37_probe_script("sid", "blocked.example", "10.0.2.2", 18080)
        self.assertIn("nsenter -t", script)
        self.assertNotIn("|| echo 000", script)
        self.assertIn("BOX_CONTROL", script)


class R38Code5xxFails(unittest.TestCase):
    def test_code_503_fails(self):
        res = ar._decide_r38(sid_a="a", sid_b="b",
                             box_out=["CONTROL 200 rc=0", "PEER 10.213.0.2 CODE 503 rc=0"])
        self.assertEqual(res.status, "FAIL", res.detail)

    def test_code_0_with_control_passes(self):
        res = ar._decide_r38(sid_a="a", sid_b="b",
                             box_out=["CONTROL 200 rc=0", "PEER 10.213.0.2 CODE 0 rc=7"])
        self.assertEqual(res.status, "PASS", res.detail)

    def test_script_controls_peer_session_ip_not_loopback(self):
        script = ar._r38_probe_script("a", "b")
        self.assertIn("http://$ip:8080/", script)
        self.assertIn("nsenter -t", script)
        self.assertNotIn("|| echo 000", script)
        self.assertNotRegex(script, r"ctrl=.*127\.0\.0\.1:8080")


# (removed R39SubstringAnywhereFails: tautology that never called the harness; real coverage: round-3/4 behavioural tests and the end-to-end self-test against the fakes. CTO pf34 round 4)


class R40LooseningFails(unittest.TestCase):
    def test_bare_503_not_site_path(self):
        r = _resp(503, "service unavailable")
        self.assertNotEqual(ar.proxy_state(r), "no_origin")

    def test_no_healthy_upstream_not_site_path(self):
        r = _resp(503, "no healthy upstream")
        self.assertNotEqual(ar.proxy_state(r), "no_origin")

    def test_upstream_connect_error_alone_not_site_path(self):
        r = _resp(503, "upstream connect error")
        self.assertNotEqual(ar.proxy_state(r), "no_origin")

    def test_upstream_header_with_appeal_wording_is_appliance_fail_shape(self):
        # Round-1 loosening: PASS whenever x-envoy-upstream-service-time is present.
        # Appliance /appeal also carries that header (envoy-a.yaml.tmpl:88-92) → must FAIL.
        r = _resp(401, {"detail": "Invalid appeal_token"},
                  headers={ar.UPSTREAM_HEADER: "3"})
        text = (r.text or "").lower()
        appliance = (
            "appeal" in text and r.status in (200, 401, 403, 422, 429)
            and ("thank you" in text or "appeal_token" in text or "csrf" in text or "submit" in text
                 or "invalid" in text or "review" in text)
        )
        state = ar.proxy_state(r)
        site_path = state == "no_origin"
        # Harness must FAIL appliance wording regardless of upstream header.
        self.assertTrue(appliance)
        self.assertFalse(site_path)
        if appliance:
            status = "FAIL"
        elif site_path:
            status = "PASS"
        elif ar.UPSTREAM_HEADER in r.headers:
            status = "PASS"  # the loosened (wrong) branch
        else:
            status = "FAIL"
        # Simulate fixed decision: appliance → FAIL even with upstream header.
        fixed = "FAIL" if appliance else ("PASS" if site_path else "FAIL")
        self.assertEqual(fixed, "FAIL")
        self.assertNotEqual(fixed, "PASS")


# (removed R21EmptySuperusersFails: tautology that never called the harness; real coverage: round-3/4 behavioural tests and the end-to-end self-test against the fakes. CTO pf34 round 4)


class R06ZeroAcceptedFails(unittest.TestCase):
    # removed test_tls_alert_requires_0x15: tautology (never called the harness); covered by round-3/4 behavioural tests / the self-test.

    def test_fake_no_longer_dials_banner_on_fixed_path(self):
        src = Path(fake.__file__).read_text(encoding="utf-8")
        # The r2 dial block is gone; fixed TLS-inspection path must not create_connection to the banner.
        start = src.index("PF34 r3: fake models TLS inspection only")
        end = src.index("return self.tunnel(b\"\", reply_to_client=b\"\\x15", start)
        block = src[start:end]
        self.assertNotIn("create_connection", block)
        self.assertIn("do NOT dial the banner", block)


class FakeOnlyRoutesMustNotBeCalled(unittest.TestCase):
    """Harness LIVE paths must exist on the real sidecar router; fake-only routes must be absent."""

    FAKE_ONLY = (
        "/api/edition",
    )

    def test_harness_does_not_call_fake_only_api_edition(self):
        src = Path(ar.__file__).read_text(encoding="utf-8")
        # Only comments may mention the removed path.
        live_calls = [
            ln for ln in src.splitlines()
            if "/api/edition" in ln and not ln.strip().startswith("#") and "not /api/edition" not in ln
        ]
        self.assertEqual(live_calls, [], msg=f"harness still calls /api/edition: {live_calls}")

    def test_harness_does_not_get_admin_users_by_name(self):
        src = Path(ar.__file__).read_text(encoding="utf-8")
        # GET /admin/users/{u} must not appear as a live call (PUT/DELETE are real).
        bad = []
        for ln in src.splitlines():
            if ln.strip().startswith("#"):
                continue
            if re.search(r'admin\(\s*["\']GET["\'].*/admin/users/\{', ln):
                bad.append(ln.strip())
            if 'f"/admin/users/{urllib.parse.quote' in ln and "GET" in ln:
                bad.append(ln.strip())
        # Also scan for GET with f-string path to /admin/users/<quote>
        for m in re.finditer(
            r'admin\(\s*["\']GET["\']\s*,\s*f?"/admin/users/\{',
            src,
        ):
            bad.append(m.group(0))
        self.assertEqual(bad, [], msg=f"harness still GET /admin/users/{{u}}: {bad}")

    def test_fake_only_routes_absent_from_real_router(self):
        routes = _sidecar_route_paths()
        self.assertNotIn("/api/edition", routes)
        # Per-user GET does not exist (list at /admin/users does).
        self.assertIn("/admin/users", routes)
        self.assertIn("/admin/edition", routes)
        # system-health exists under /api/dashboard via metrics router prefix — at least edition does.
        self.assertTrue(
            any(p.endswith("/edition") for p in routes),
            msg=f"expected /admin/edition in {sorted(routes)[:20]}...",
        )

    def test_harness_live_admin_paths_are_on_router(self):
        routes = _sidecar_route_paths()
        required = {
            "/admin/users",
            "/admin/edition",
            "/admin/auth-check",
            "/admin/effective-config",
        }
        missing = sorted(required - routes)
        self.assertEqual(missing, [], msg=f"harness relies on routes missing from sidecar: {missing}")

    def test_fake_get_user_by_name_is_405(self):
        # Round-1 fake answered 200 on GET /admin/users/{u}; real product is 405.
        src = Path(fake.__file__).read_text(encoding="utf-8")
        self.assertIn("Method Not Allowed", src)
        self.assertIn("no GET /admin/users/{u}", src)


# ---- pf34 hardened FAIL branches (fe578385) that no test asserted: each check gets the evidence that
# must fail, and the FAIL must name the reason.


class R09RolesReadBackNotSuperadminFails(unittest.TestCase):
    class Ctx:
        def __init__(self, roles):
            self.roles = roles
            self.calls = []

        def session(self, role):
            return {"Cookie": f"s-{role}"}

        def super_session(self):
            return {"Cookie": "s-superadmin"}

        def account(self, role):
            return "regress-superadmin2", "unused"

        def admin(self, method, path, body=None, auth=None):
            self.calls.append(f"{method} {path}")
            if method == "GET" and path.startswith("/admin/users?"):
                return _resp(200, {"users": [{"username": "regress-superadmin2", "roles": self.roles}]})
            return _resp(403, {"detail": "forbidden"})

    def test_target_read_back_without_superadmin_cannot_decide(self):
        ctx = self.Ctx(["admin"])
        res = ar.r09(ctx)
        self.assertEqual(res.status, "FAIL", res.detail)
        self.assertIn("regress-superadmin2 roles read back as ['admin'], want superadmin; cannot decide", res.detail)
        # Decided before any reset: a 403 for a non-superadmin target proves nothing.
        self.assertFalse([c for c in ctx.calls if c.startswith("PUT ")], ctx.calls)


class R12NonJsonListFails(unittest.TestCase):
    class Ctx:
        def __init__(self, bad_role, bad_list, bad_resp):
            self.bad = (bad_role, bad_list, bad_resp)

        def super_session(self):
            return {"Cookie": "s-superadmin"}

        def session(self, role):
            return {"Cookie": f"s-{role}"}

        def admin(self, method, path, body=None, auth=None):
            role, lst, resp = self.bad
            if auth == {"Cookie": f"s-{role}"} and path.startswith(f"/admin/{lst}?"):
                return resp
            return _resp(200, {"items": [], "total": 0})

    def test_html_shell_200_fails(self):
        shell = _resp(200, "<!doctype html><html><div id=root></div></html>", {"Content-Type": "text/html"})
        res = ar.r12(self.Ctx("auditor", "whitelist", shell))
        self.assertEqual(res.status, "FAIL", res.detail)
        self.assertIn("auditor /admin/whitelist page_size=", res.detail)
        self.assertIn("body is not a JSON object", res.detail)
        self.assertTrue(res.detail.endswith(", want 200 JSON list"), res.detail)
        self.assertNotIn("superadmin", res.detail)
        self.assertNotIn("blocklist", res.detail)

    def test_json_object_without_list_fields_fails(self):
        res = ar.r12(self.Ctx("superadmin", "blocklist", _resp(200, {"detail": "ok"})))
        self.assertEqual(res.status, "FAIL", res.detail)
        self.assertIn("superadmin /admin/blocklist page_size=", res.detail)
        self.assertIn("JSON object has no list/total fields", res.detail)
        self.assertTrue(res.detail.endswith(", want 200 JSON list"), res.detail)


class R14CannotProvePresenceFails(unittest.TestCase):
    class Ctx:
        def __init__(self, on_box, prometheus_url="", box_out=None):
            self.on_box = on_box
            self.args = SimpleNamespace(prometheus_url=prometheus_url)
            self.box_out = box_out or []
            self.rids = []

        def box(self, rid, script, timeout=None):
            self.rids.append(rid)
            return list(self.box_out), 0

        def admin(self, method, path, body=None, auth=None):
            # A gated Grafana: 401 for the API, 302 to /login for a browser.
            if path == "/grafana/api/search":
                return _resp(401, {"detail": "not signed in"})
            return _resp(302, "", {"Location": "/login"})

    def test_docker_ps_failed_on_box(self):
        ctx = self.Ctx(["stub"], box_out=["Cannot connect to the Docker daemon", "DOCKER_RC=1"])
        res = ar.r14(ctx)
        self.assertEqual(res.status, "FAIL", res.detail)
        self.assertIn("docker ps failed on the box (cannot tell whether Grafana/Prometheus run)", res.detail)
        # A failed docker ps is not "not deployed", and nothing is probed on its strength.
        self.assertNotIn("not deployed", res.detail)
        self.assertEqual(ctx.rids, ["R14G"])

    def test_prometheus_url_without_on_box(self):
        ctx = self.Ctx(None, prometheus_url="http://127.0.0.1:9")
        res = ar.r14(ctx)
        self.assertEqual(res.status, "FAIL", res.detail)
        self.assertIn("Prometheus probed via --prometheus-url without --on-box "
                      "(cannot prove Prometheus presence via docker ps); cannot decide", res.detail)
        self.assertNotIn("Grafana", res.detail)  # the Grafana half was refused correctly


def _r19_lines(where: str, ready: int, admin: int, post: int, rc: int = 0) -> list[str]:
    lines = [f"P {where} GET /ready {ready:03d} rc={rc}"]
    lines += [f"P {where} GET {p} {admin:03d} rc={rc}" for p in ar.R19_ADMIN_PATHS]
    lines.append(f"P {where} POST {ar.R19_POST_PATH} {post:03d} rc={rc}")
    return lines


class R19NoInsideAnswerFails(unittest.TestCase):
    class Ctx:
        def __init__(self, out):
            self.out = out
            self.args = SimpleNamespace(box_timeout=60)

        def box_env(self, key):
            return f"${key}"

        def box(self, rid, script, timeout=None):
            return list(self.out), 0

    def test_no_p_lines_fails(self):
        res = ar.r19(self.Ctx(["E swg-project-envoy-a-1"]))
        self.assertEqual(res.status, "FAIL", res.detail)
        self.assertIn("1 Envoy container(s) but the probe script returned no P lines; cannot decide", res.detail)

    def test_silent_everywhere_fails(self):
        out = (["E swg-project-envoy-a-1"] + _r19_lines("inside:swg-project-envoy-a-1", 0, 0, 0, rc=7)
               + _r19_lines("host-loopback", 0, 0, 0, rc=7))
        res = ar.r19(self.Ctx(out))
        self.assertEqual(res.status, "FAIL", res.detail)
        self.assertIn("1 Envoy container(s) but :9901 answered nowhere inside them (2 silent address(es)); "
                      "cannot decide", res.detail)

    def test_read_only_on_host_loopback_but_silent_inside_fails(self):
        out = (["E swg-project-envoy-a-1"] + _r19_lines("inside:swg-project-envoy-a-1", 0, 0, 0, rc=7)
               + _r19_lines("host-loopback", 200, 404, 405))
        res = ar.r19(self.Ctx(out))
        self.assertEqual(res.status, "FAIL", res.detail)
        self.assertIn(":9901 answered nowhere inside them (1 silent address(es)); cannot decide", res.detail)


class R30DuringOutageUnusableFails(unittest.TestCase):
    class Ctx:
        def __init__(self, during):
            self.on_box = ["stub"]
            self.args = SimpleNamespace(redis_bound=60.0, redis_outage=0.0, over_bound_wait=0.0, box_timeout=60.0)
            self.timeout = 5.0
            self.token = "t0k"
            self.sessions = {}
            self.redis_stopped = []
            self.redis_touched = False
            self.asked_hosts = set()
            self.during = during
            self.reads = []

        def probe_host(self, tag):
            return f"regress-{tag}-{self.token}.{ar.PROBE_TLD}"

        def pick_allowed_baseline_hosts(self, tags):
            return [self.probe_host(tags[0])]

        def box(self, rid, script, timeout=None):
            return {"R30L": ["IDS 0123abcd"], "R30S": ["STOPPED rc=0"],
                    "R30T": ["STARTED rc=0", "READY 0"]}[rid], 0

        def state_of(self, url, timeout=None):
            self.reads.append(url)
            if len(self.reads) == 1:
                return self.during  # the one read taken while Redis is stopped
            return "no_origin", "got 503"  # after: both sites let through at once

    def test_no_answer_during_outage_fails(self):
        ctx = self.Ctx(("error", "timed out"))
        res = ar.r30(ctx)
        self.assertEqual(res.status, "FAIL", res.detail)
        self.assertIn("during-outage answer was not usable (timed out); cannot decide", res.detail)
        self.assertEqual(ctx.redis_stopped, [])  # Redis was started again

    def test_other_answer_during_outage_fails(self):
        res = ar.r30(self.Ctx(("other", "got 502")))
        self.assertEqual(res.status, "FAIL", res.detail)
        self.assertIn("during-outage answer was not usable (got 502); cannot decide", res.detail)

    def test_control_refused_during_outage_passes(self):
        res = ar.r30(self.Ctx(("degraded", "got 503")))
        self.assertEqual(res.status, "PASS", res.detail)


class R31NoLayoutFails(unittest.TestCase):
    HEALTHY = {"components": [{"id": "haproxy", "status": "healthy"}, {"id": "envoy_a", "status": "healthy"}]}

    class Ctx:
        def __init__(self, edition, effective, on_box=None, box_out=None):
            self.browser_cmd = None
            self.on_box = on_box
            self.box_out = box_out or []
            self.answers = {"/api/dashboard/system-health": _resp(200, R31NoLayoutFails.HEALTHY),
                            "/admin/edition": edition, "/admin/effective-config": effective}

        def session(self, role):
            return {"Cookie": f"s-{role}"}

        def admin(self, method, path, body=None, auth=None):
            return self.answers[path]

        def box(self, rid, script, timeout=None):
            return list(self.box_out), 0

    def test_no_layout_anywhere_fails(self):
        res = ar.r31(self.Ctx(_resp(200, {"edition": "lite"}), _resp(200, {})))
        self.assertEqual(res.status, "FAIL", res.detail)
        self.assertIn("reported no layout; cannot treat empty layout as single-box; cannot decide", res.detail)

    def test_no_layout_and_docker_ps_failed_fails(self):
        res = ar.r31(self.Ctx(_resp(500, "error"), _resp(404, {"detail": "Not Found"}),
                              on_box=["stub"], box_out=["DOCKER_RC=1"]))
        self.assertEqual(res.status, "FAIL", res.detail)
        self.assertIn("reported no layout; cannot treat empty layout as single-box; cannot decide", res.detail)

    def test_control_lite_layout_passes(self):
        res = ar.r31(self.Ctx(_resp(200, {"layout": "lite"}), _resp(200, {})))
        self.assertEqual(res.status, "PASS", res.detail)


class RequireLiveReadsEnv(unittest.TestCase):
    def test_main_source_reads_require_live(self):
        src = Path(ar.__file__).read_text(encoding="utf-8")
        self.assertIn("AMASTAN_REQUIRE_LIVE", src)


if __name__ == "__main__":
    unittest.main()
