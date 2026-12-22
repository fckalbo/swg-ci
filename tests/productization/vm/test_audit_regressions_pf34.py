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
import re
import socket
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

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


class _R06Ctx:
    """Ctx for ar.r06: the harness's real banner server on 127.0.0.1; the on-box hook and the proxy are stubs.

    DIAL: the CONNECT reaches the banner server (one more accept) without sending our payload.
    DATA: what the client reads after the 2xx.
    """

    def __init__(self, *, dial: bool, data: bytes):
        self.args = SimpleNamespace(banner_target=None, host_from_guest="10.0.2.2", tunnel_wait=1.0)
        self.on_box = ["stub"]
        self.dial, self.data = dial, data
        self.last_tunnel_data, self.last_tunnel_closed = b"", False

    @staticmethod
    def _touch(port: int):
        # Read the banner: the server counts an accept before it sends the banner, so the count is settled.
        with socket.create_connection(("127.0.0.1", port), timeout=3) as s:
            s.recv(256)

    def box(self, rid, script, timeout=None):
        # Reachability control (R06C): the box reaches host-from-guest:PORT, i.e. this host's banner server.
        self._touch(int(re.search(r"create_connection\(\('10\.0\.2\.2',(\d+)\)", script).group(1)))
        return ["REACH_OK"], 0

    def proxy_connect(self, target, payload=None, wait=None):
        host, port = target.rsplit(":", 1)
        if host != "10.0.2.2":
            return 403, ""  # the info-only target never leaves this host
        if self.dial:
            self._touch(int(port))
        self.last_tunnel_data, self.last_tunnel_closed = self.data, True
        return 200, ""


class _Clock:
    """Stands in for ar.time: monotonic() and sleep() on a fake clock (no real waiting)."""

    def __init__(self):
        self.t = 1000.0

    def monotonic(self):
        return self.t

    def sleep(self, s):
        self.t += s


class _R28Ctx:
    """Ctx for ar.r28: before the removal the host is blocked; after it, STATES are read in turn (last repeats)."""

    def __init__(self, states, *, bound: float, over: float = 30.0):
        self.args = SimpleNamespace(unblock_bound=bound, over_bound_wait=over)
        self.states, self.removed, self.after = list(states), False, 0

    def pick_allowed_baseline_hosts(self, tags):
        return [f"regress-{tags[0]}-t0k.example"]

    def add_block(self, host):
        pass

    def wait_blocked(self, url):
        pass

    def remove_block(self, host):
        self.removed = True
        return 200

    def state_of(self, url, timeout=None):
        if not self.removed:
            return "blocked", "got 403"
        st = self.states[min(self.after, len(self.states) - 1)]
        self.after += 1
        return st, f"got {st}"


def _r28(states, **kw):
    ctx = _R28Ctx(states, **kw)
    with mock.patch.object(ar, "time", _Clock()):
        return ar.r28(ctx), ctx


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
        # Calls ar.r32: the Overview text is empty while lifetime totals are 5 and 5.
        text, lifetime, total_req = "", 5, 5

        class Ctx:
            browser_cmd = ["stub-browser"]

            def probe_host(self, tag):
                return f"regress-{tag}-t0k.example"

            def proxy_get(self, url, *a, **kw):
                return _resp(503, fake.DNS_FAIL)

            def session(self, role):
                return {"Cookie": f"s-{role}"}

            fresh_session = session

            def admin(self, method, path, body=None, auth=None):
                if path.startswith("/api/dashboard/verdict-counts"):
                    return _resp(200, {"allow": lifetime, "block": 0, "rbi": 0})
                if path.startswith("/api/dashboard/traffic-summary"):
                    return _resp(200, {"total_requests": total_req})
                raise AssertionError(f"unexpected admin call {method} {path}")

            def browser(self, auth, steps, roles=None):
                return [{"ok": True, "url": "https://admin.test/"}, {"ok": True, "text": text}]

        res = ar.r32(Ctx())
        self.assertEqual(res.status, "FAIL", res.detail)
        self.assertIn("Overview page text is empty (still loading or error page); cannot decide "
                      "(lifetime verdict=5, total_requests=5)", res.detail)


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
    # Call ar.r06: reachability control (accepted 1), then CONNECT 200 and a TLS alert.
    ALERT = b"\x15\x03\x01\x00\x02\x02\x32"

    def test_accepted_unchanged_on_tls_alert_passes_shape(self):
        res = ar.r06(_R06Ctx(dial=False, data=self.ALERT))
        self.assertEqual(res.status, "PASS", res.detail)
        self.assertRegex(res.detail, r"10\.0\.2\.2:\d+ 200, then a TLS alert \(TLS inspection\) "
                                     r"\(banner server took 1 connection\(s\)\)")

    def test_accepted_rose_on_2xx_fails_shape(self):
        res = ar.r06(_R06Ctx(dial=True, data=self.ALERT))
        self.assertEqual(res.status, "FAIL", res.detail)
        self.assertIn("200, then a TLS alert (TLS inspection) but banner accepted rose 1→2 "
                      "(CONNECT dialled upstream; raw tunnel)", res.detail)

    def test_tls_alert_byte_is_0x15(self):
        data = self.ALERT
        self.assertEqual(ar.tunnel_data_kind(data), "")  # a TLS alert is not upstream data
        self.assertEqual(ar.tunnel_data_kind(b"\x16" + data[1:]), "7 bytes of upstream data (16030100020232)")
        res = ar.r06(_R06Ctx(dial=False, data=b"\x16" + data[1:]))
        self.assertEqual(res.status, "FAIL", res.detail)
        self.assertIn("(raw tunnel)", res.detail)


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
        # Calls ar.r28 (one read a second): PASS, other, BLOCK, PASS must not keep the first let-through.
        # The run that holds starts at the final PASS (3 s), not at the first one (0 s).
        seq = ("upstream", "other", "blocked", "upstream")
        res, _ = _r28(seq, bound=2.0)
        self.assertEqual(res.status, "FAIL", res.detail)
        self.assertIn("stayed blocked 3 s after its removal, want at most 2 s", res.detail)
        res, _ = _r28(seq, bound=3.0)
        self.assertEqual(res.status, "PASS", res.detail)
        self.assertIn("reachable again 3 s after its removal", res.detail)
        # PASS, other, BLOCK and blocked from then on: the early let-through never counts.
        res, _ = _r28(("upstream", "other", "blocked"), bound=2.0, over=3.0)
        self.assertEqual(res.status, "FAIL", res.detail)
        self.assertIn("still blocked 5 s after its removal, want at most 2 s", res.detail)


class R21EmptySuperusers(unittest.TestCase):
    def test_empty_superusers_not_ok(self):
        # Calls ar.r21 on the grub.cfg lines the box returns: an empty superusers= is not set.
        line = 'set superusers=""'

        class Ctx:
            def __init__(self, su):
                self.su = su

            def box(self, rid, script, timeout=None):
                return ["CFG /boot/grub/grub.cfg", self.su, "password_pbkdf2 root <hash>", "CFGCOUNT 1"], 0

        res = ar.r21(Ctx(line))
        self.assertEqual(res.status, "FAIL", res.detail)
        self.assertIn("superusers missing or empty, password set", res.detail)
        res = ar.r21(Ctx('set superusers="root"'))  # control: the same box with a named superuser
        self.assertEqual(res.status, "PASS", res.detail)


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


# W6-PROOF-R16-R40: LABA-05 (b056347c) replaced Envoy's DNS-failure text with one plain page whose footer
# carries %RESPONSE_FLAGS%. Pages are rendered from the real template, so a template change shows here.
LABA05_TEMPLATE = HERE.parents[2] / "sidecar" / "app" / "templates" / "upstream_unreachable_reply.yaml"


def _laba05_template() -> tuple[list[str], str]:
    """(response flags the mapper matches, the inline_string body) read from the template file."""
    lines = LABA05_TEMPLATE.read_text(encoding="utf-8").splitlines()
    flags = None
    for line in lines:
        m = re.match(r"^\s*flags:\s*\[([^\]]*)\]\s*$", line)
        if m:
            flags = [f.strip() for f in m.group(1).split(",") if f.strip()]
    start = next(i for i, line in enumerate(lines) if re.match(r"^\s*inline_string:\s*\|\s*$", line))
    block = []
    indent = None
    for line in lines[start + 1:]:
        if not line.strip():
            block.append("")
            continue
        lead = len(line) - len(line.lstrip(" "))
        if indent is None:
            indent = lead
        if lead < indent:
            break
        block.append(line[indent:])
    assert flags, "no response_flag_filter flags in the template"
    return flags, "\n".join(block).rstrip("\n") + "\n"


def _laba05_page(flag: str) -> str:
    """What Envoy sends for FLAG: %RESPONSE_FLAGS% filled in, %% back to one percent sign."""
    _, body = _laba05_template()
    return body.replace("%RESPONSE_FLAGS%", flag).replace("%%", "%")


ENVOY_LOCAL_HEADERS = {"content-type": "text/html; charset=UTF-8", "server": "envoy"}


class R16R40Laba05DnsFailurePage(unittest.TestCase):
    def test_template_still_has_the_shape_the_harness_reads(self):
        flags, body = _laba05_template()
        self.assertIn("DF", flags)
        for other in ("UF", "UH", "UT"):
            self.assertIn(other, flags)
        self.assertIn("<title>This website cannot be reached right now</title>", body)
        self.assertRegex(body, r"<small>Reference for your IT team [^<]*: %RESPONSE_FLAGS%</small>")

    def test_df_page_is_no_origin(self):
        for status in (502, 503, 504):
            with self.subTest(status=status):
                r = _resp(status, _laba05_page("DF"), headers=ENVOY_LOCAL_HEADERS)
                self.assertEqual(ar.proxy_state(r), "no_origin")

    def test_other_reference_codes_are_not_no_origin(self):
        flags, _ = _laba05_template()
        others = [f for f in flags if f != "DF"]
        self.assertTrue({"UF", "UH", "UT"} <= set(others), others)
        for flag in others:
            with self.subTest(flag=flag):
                r = _resp(503, _laba05_page(flag), headers=ENVOY_LOCAL_HEADERS)
                self.assertNotEqual(ar.proxy_state(r), "no_origin")

    def test_reference_must_be_exactly_df(self):
        # Combined flags, a lower-case code, or "DF" only somewhere else in the page do not count.
        for flag in ("UF,DF", "DF,URX", "df", "DFX", ""):
            with self.subTest(flag=flag):
                r = _resp(503, _laba05_page(flag), headers=ENVOY_LOCAL_HEADERS)
                self.assertNotEqual(ar.proxy_state(r), "no_origin")
        stray = _laba05_page("UH").replace("</main>", "<p>DF</p></main>")
        self.assertNotEqual(ar.proxy_state(_resp(503, stray, headers=ENVOY_LOCAL_HEADERS)), "no_origin")

    def test_df_reference_without_the_laba05_title_is_not_no_origin(self):
        page = _laba05_page("DF").replace("This website cannot be reached right now", "Service unavailable")
        self.assertNotEqual(ar.proxy_state(_resp(503, page, headers=ENVOY_LOCAL_HEADERS)), "no_origin")

    def test_df_page_with_a_success_status_is_not_no_origin(self):
        for status in (200, 403, 500):
            with self.subTest(status=status):
                r = _resp(status, _laba05_page("DF"), headers=ENVOY_LOCAL_HEADERS)
                self.assertNotEqual(ar.proxy_state(r), "no_origin")

    def test_df_page_with_degraded_header_keeps_degraded_precedence(self):
        hdr = dict(ENVOY_LOCAL_HEADERS, **{ar.DEGRADED_HEADER: "1"})
        self.assertEqual(ar.proxy_state(_resp(503, _laba05_page("DF"), headers=hdr)), "degraded")
        for status in (502, 504):
            with self.subTest(status=status):
                self.assertNotEqual(ar.proxy_state(_resp(status, _laba05_page("DF"), headers=hdr)), "no_origin")

    def test_old_envoy_dns_resolution_text_still_no_origin(self):
        self.assertEqual(ar.proxy_state(_resp(503, fake.DNS_FAIL)), "no_origin")

    def test_no_healthy_upstream_not_no_origin(self):
        self.assertNotEqual(ar.proxy_state(_resp(503, "no healthy upstream")), "no_origin")


if __name__ == "__main__":
    unittest.main()
