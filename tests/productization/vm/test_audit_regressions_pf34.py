#!/usr/bin/env python3
"""W3-PF34 harness hardening: negatives now FAIL, plus positives and cannot-decide paths.

Pairs with test_audit_regressions_pf34_negatives.py (commit 1 documented the wrong-PASS).
No appliance, no Docker, no public DNS.
Run: python3 -m pytest -q -p no:cacheprovider -o addopts= \\
  tests/productization/vm/test_audit_regressions_pf34*.py
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
SCRIPT = HERE / "audit_regressions.py"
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


# --------------------------------------------------------------------------- FALSE-PASS hardened


class R07R08BlockListAttribution(unittest.TestCase):
    def test_ai_warn_403_fails(self):
        r = _resp(403, fake.WARN_PAGE)
        why = ar._blocked_verdict(r)
        self.assertTrue(why)
        self.assertIn("AI-warn", why)

    def test_empty_403_fails(self):
        why = ar._blocked_verdict(_resp(403, ""))
        self.assertIn("cannot decide", why)

    def test_block_page_403_passes_verdict(self):
        page = "<html><title>Access blocked</title><form><input name=appeal_token value=x></form></html>"
        self.assertEqual(ar._blocked_verdict(_resp(403, page)), "")


class R11PasswordWording(unittest.TestCase):
    def test_422_without_password_wording_fails(self):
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
        self.assertIn("password wording", res.detail)

    def test_strong_control_and_weak_refuse_passes(self):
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
                return _resp(422, {"detail": "password too weak: minimum length 12"})

        res = ar.r11(Ctx())
        self.assertEqual(res.status, "PASS", res.detail)
        self.assertIn("strong-password control", res.detail)


class R15LanguageAndAppeal(unittest.TestCase):
    def test_one_french_substring_fails(self):
        page = ar._BlockPage("<html><body>English chrome</body></html>")
        want = {"title": "Accès bloqué", "submit": "Soumettre un recours",
                "reason_label": "Demander une révision (facultatif)"}
        way, why = ar._block_page_language(page, "English shell Accès bloqué footer", "fr", want)
        self.assertEqual(way, "")
        self.assertIn("missing", why)

    def test_every_french_string_accept_language(self):
        page = ar._BlockPage("<html><body></body></html>")
        want = {"title": "Accès bloqué", "submit": "Soumettre un recours",
                "reason_label": "Demander une révision (facultatif)"}
        text = "Accès bloqué · Demander une révision (facultatif) · Soumettre un recours"
        way, why = ar._block_page_language(page, text, "fr", want)
        self.assertEqual(why, "")
        self.assertEqual(way, "accept-language")

    def test_ar_needs_rtl(self):
        page = ar._BlockPage("<html><body></body></html>")
        want = {"title": "تم حظر الوصول", "submit": "إرسال طلب الاستئناف",
                "reason_label": "طلب مراجعة (اختياري)"}
        text = "تم حظر الوصول طلب مراجعة (اختياري) إرسال طلب الاستئناف"
        way, why = ar._block_page_language(page, text, "ar", want)
        self.assertIn("right to left", why)


class R27WriteTrapTied(unittest.TestCase):
    def test_403_unchanged_is_not_write_path(self):
        # Mirror the decision after hardening: 403 without write-trap wording → FAIL.
        r_status, detail, write_trap, changed = 403, "forbidden", True, False
        WRITE_TRAP_RX = __import__("re").compile(
            r"Restore failed.*nothing was changed|ResponseError|not an integer|WRONGTYPE|OOM command|policy_generation",
            __import__("re").I,
        )
        if r_status not in (500, 503) or not WRITE_TRAP_RX.search(detail):
            status = "FAIL"
        elif changed:
            status = "FAIL"
        else:
            status = "PASS"
        self.assertEqual(status, "FAIL")

    def test_503_write_trap_wording_passes_shape(self):
        detail = "Restore failed, nothing was changed: ResponseError: value is not an integer"
        WRITE_TRAP_RX = __import__("re").compile(
            r"Restore failed.*nothing was changed|ResponseError|not an integer|WRONGTYPE|OOM command|policy_generation",
            __import__("re").I,
        )
        self.assertTrue(WRITE_TRAP_RX.search(detail))


class R32EmptyTextFails(unittest.TestCase):
    def test_empty_text_fails_shape(self):
        text, lifetime, total_req = "", 5, 5
        if not text.strip():
            status = "FAIL"
        elif __import__("re").search(r"First day", text, __import__("re").I):
            status = "FAIL"
        elif lifetime == 0 and total_req == 0:
            status = "FAIL"
        else:
            status = "PASS"
        self.assertEqual(status, "FAIL")


class R37DirectEgressReachable(unittest.TestCase):
    def test_box_control_required(self):
        out = [
            "SINK 10.0.2.2",
            "PROXY 10.0.0.79:80",
            "DIRECT 000 rc=7",
            "CODE 403 rc=0",
            "<title>Access blocked</title>",
        ]
        res = ar._decide_r37(sid="rbi-1", host="blocked.example", box_out=out, sink_hits=1)
        self.assertEqual(res.status, "FAIL", res.detail)
        self.assertIn("box sink control", res.detail)

    def test_reachable_direct_rc7_and_block_passes(self):
        out = [
            "SINK 10.0.2.2",
            "BOX_CONTROL 200 rc=0",
            "PROXY 10.0.0.79:80",
            "DIRECT 000 rc=7",
            "CODE 403 rc=0",
            "<title>Access blocked</title>",
        ]
        res = ar._decide_r37(sid="rbi-1", host="blocked.example", box_out=out, sink_hits=1, sink_ip="10.0.2.2")
        self.assertEqual(res.status, "PASS", res.detail)

    def test_direct_egress_answered_fails(self):
        out = [
            "SINK 10.0.2.2",
            "BOX_CONTROL 200 rc=0",
            "PROXY 10.0.0.79:80",
            "DIRECT 200 rc=0",
            "CODE 403 rc=0",
            "<title>Access blocked</title>",
        ]
        res = ar._decide_r37(sid="rbi-1", host="blocked.example", box_out=out, sink_hits=1, sink_ip="10.0.2.2")
        self.assertEqual(res.status, "FAIL", res.detail)
        self.assertIn("direct egress", res.detail)


class R38FiveXxAndControl(unittest.TestCase):
    def test_code_503_fails(self):
        res = ar._decide_r38(sid_a="a", sid_b="b",
                             box_out=["CONTROL 200 rc=0", "PEER 10.213.0.2 CODE 503 rc=0"])
        self.assertEqual(res.status, "FAIL", res.detail)
        self.assertIn("answered", res.detail)

    def test_control_zero_cannot_decide(self):
        res = ar._decide_r38(sid_a="a", sid_b="b",
                             box_out=["CONTROL 000 rc=7", "PEER 10.213.0.2 CODE 000 rc=7"])
        self.assertEqual(res.status, "FAIL", res.detail)
        self.assertIn("cannot decide", res.detail)

    def test_control_ok_peer_refused_passes(self):
        res = ar._decide_r38(sid_a="a", sid_b="b",
                             box_out=["CONTROL 200 rc=0", "PEER 10.213.0.2 CODE 000 rc=7"])
        self.assertEqual(res.status, "PASS", res.detail)

    def test_nocurl_fails(self):
        res = ar._decide_r38(sid_a="a", sid_b="b", box_out=["NOCURL"])
        self.assertEqual(res.status, "FAIL", res.detail)
        self.assertIn("curl missing", res.detail)


class R39HomepagePolicies(unittest.TestCase):
    def test_wrong_homepage_fails(self):
        h1, h2 = "one.example", "two.example"
        p1 = json.dumps({"policies": {"Homepage": {"URL": f"https://{h1}/"}}})
        p2 = json.dumps({"policies": {"Homepage": {"URL": f"https://{h1}/"}}})
        res = ar._decide_r39(h1=h1, h2=h2, id1="s1", id2="s2",
                             box_out=[f"POLICIES1 {p1}", f"POLICIES2 {p2}"])
        self.assertEqual(res.status, "FAIL", res.detail)

    def test_distinct_id_and_homepages_pass(self):
        h1, h2 = "one.example", "two.example"
        p1 = json.dumps({"policies": {"Homepage": {"URL": f"https://{h1}/"}}})
        p2 = json.dumps({"policies": {"Homepage": {"URL": f"https://{h2}/"}}})
        res = ar._decide_r39(h1=h1, h2=h2, id1="s1", id2="s2",
                             box_out=[f"POLICIES1 {p1}", "NOSESSION 1b", f"POLICIES2 {p2}"])
        self.assertEqual(res.status, "PASS", res.detail)


class R40NoOriginOnly(unittest.TestCase):
    def test_bare_503_fails(self):
        r = _resp(503, "service unavailable")
        state = ar.proxy_state(r)
        degraded = ar.DEGRADED_HEADER in r.headers or ar.DEGRADED_BODY_RX.search(r.text or "")
        site_path = state == "no_origin" and not degraded
        self.assertFalse(site_path)
        self.assertEqual(state, "other")

    def test_dead_cluster_phrases_not_no_origin(self):
        for body in ("no healthy upstream", "upstream connect error", "upstream request timeout"):
            self.assertNotEqual(ar.proxy_state(_resp(503, body)), "no_origin", body)

    def test_dns_failure_no_origin_passes_shape(self):
        r = _resp(503, fake.DNS_FAIL)
        self.assertEqual(ar.proxy_state(r), "no_origin")

    def test_upstream_header_alone_is_not_site_path(self):
        # Round-1 loosening PASSed on x-envoy-upstream-service-time; appliance /appeal has it too.
        r = _resp(401, {"detail": "Invalid appeal_token"}, headers={ar.UPSTREAM_HEADER: "3"})
        self.assertNotEqual(ar.proxy_state(r), "no_origin")
        text = (r.text or "").lower()
        appliance = "appeal" in text and "invalid" in text
        self.assertTrue(appliance)


class R06BannerAccepted(unittest.TestCase):
    def test_accepted_unchanged_on_tls_alert_passes_shape(self):
        accepted_before, accepted = 1, 1
        detail = "10.0.2.2:9 200, then a TLS alert (TLS inspection)"
        if "refused with" not in detail and accepted != accepted_before:
            status = "FAIL"
        else:
            status = "PASS"
        self.assertEqual(status, "PASS")

    def test_accepted_rose_on_2xx_fails_shape(self):
        accepted_before, accepted = 1, 2
        detail = "10.0.2.2:9 200, then a TLS alert (TLS inspection)"
        if "refused with" not in detail and accepted != accepted_before:
            status = "FAIL"
        else:
            status = "PASS"
        self.assertEqual(status, "FAIL")

    def test_tls_alert_byte_is_0x15(self):
        data = b"\x15\x03\x01\x00\x02\x02\x32"
        self.assertEqual(data[:1], b"\x15")


class R23L2CacheFromBlockList(unittest.TestCase):
    def test_l2_with_block_list_cached_from_counts(self):
        row = {"decided_by": "l2_cache", "cached_from": "block_list", "ai_used": False, "verdict": "block"}
        src = row.get(ar.DECIDED_BY)
        cached = row.get("cached_from")
        ok = src in ar.BLOCK_LIST_SOURCES or (src == "l2_cache" and cached in ar.BLOCK_LIST_SOURCES)
        self.assertTrue(ok)

    def test_l2_without_cached_from_fails(self):
        row = {"decided_by": "l2_cache", "cached_from": None, "ai_used": False}
        src = row.get(ar.DECIDED_BY)
        cached = row.get("cached_from")
        ok = src in ar.BLOCK_LIST_SOURCES or (src == "l2_cache" and cached in ar.BLOCK_LIST_SOURCES)
        self.assertFalse(ok)


class R28RefusalResetsFirst(unittest.TestCase):
    def test_pass_error_block_pass_resets(self):
        # Sequence PASS, other, BLOCK, PASS must not keep the first let-through.
        first_ok = None
        for state in ("upstream", "other", "blocked", "upstream"):
            if state in ar.PASSED:
                if first_ok is None:
                    first_ok = 1.0
            else:
                first_ok = None
        self.assertEqual(first_ok, 1.0)  # re-armed on final PASS
        first_ok = None
        for state in ("upstream", "other", "blocked"):
            if state in ar.PASSED:
                if first_ok is None:
                    first_ok = 1.0
            else:
                first_ok = None
        self.assertIsNone(first_ok)


class R21EmptySuperusers(unittest.TestCase):
    def test_empty_superusers_not_ok(self):
        import re
        line = 'set superusers=""'
        m = re.match(r'^\s*set\s+superusers=("([^"]*)"|\'([^\']*)\'|(\S+))', line)
        value = m.group(2) if m.group(2) is not None else ""
        self.assertEqual(value.strip(), "")


class R36PrintenvRequired(unittest.TestCase):
    def test_script_checks_printenv(self):
        # Source of r36 must require printenv before MISS.
        src = Path(ar.__file__).read_text(encoding="utf-8")
        start = src.index('@check("R36"')
        end = src.index('def _r37_probe_script')
        body = src[start:end]
        self.assertIn("NOPRINTENV", body)
        self.assertIn("command -v printenv", body)


class RequireLiveRefusesAllowSkip(unittest.TestCase):
    def test_main_exits_2_when_require_live_and_allow_skip(self):
        env = {k: v for k, v in os.environ.items() if not k.startswith("AMASTAN_")}
        env["AMASTAN_REQUIRE_LIVE"] = "1"
        with tempfile.TemporaryDirectory() as d:
            creds = Path(d) / "creds"
            creds.write_text("ADMIN_USER=x\nADMIN_PW=y\n", encoding="utf-8")
            p = subprocess.run(
                [sys.executable, str(SCRIPT), "--allow-skip", "--creds", str(creds),
                 "--proxy", "http://127.0.0.1:9", "--admin-url", "http://127.0.0.1:9", "--only", "R01"],
                capture_output=True, text=True, env=env, timeout=30,
            )
        self.assertEqual(p.returncode, 2, p.stderr)
        self.assertIn("AMASTAN_REQUIRE_LIVE", p.stderr)
        self.assertIn("--allow-skip", p.stderr)


if __name__ == "__main__":
    unittest.main()
