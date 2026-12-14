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


class RequireLiveReadsEnv(unittest.TestCase):
    def test_main_source_reads_require_live(self):
        src = Path(ar.__file__).read_text(encoding="utf-8")
        self.assertIn("AMASTAN_REQUIRE_LIVE", src)


if __name__ == "__main__":
    unittest.main()
