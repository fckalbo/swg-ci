#!/usr/bin/env python3
"""W3-PF34 round 3: negatives that PASSed on r2 shape must FAIL; positives for the correct product.

Each negative names the false-PASS scenario. Run with:
  python3 -m pytest -q -p no:cacheprovider -o addopts= tests/productization/vm/
"""
from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import audit_regressions as ar  # noqa: E402
from test_audit_regressions_pf34 import _R06Ctx, _r28  # noqa: E402  (stub Ctx for ar.r06 / ar.r28)


class R37DnsBlockedButIpOpen(unittest.TestCase):
    """r2: DNS failure → 000 → PASS; r3: IP literal answers → FAIL."""

    def test_negative_dns_blocked_but_ip_open(self):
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

    def test_positive_direct_refused_and_access_blocked_title(self):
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
        self.assertIn("Access blocked", res.detail)

    def test_rc6_cannot_decide(self):
        out = [
            "SINK 10.0.2.2",
            "BOX_CONTROL 200 rc=0",
            "PROXY 10.0.0.79:80",
            "DIRECT 000 rc=6",
            "CODE 403 rc=0",
            "<title>Access blocked</title>",
        ]
        res = ar._decide_r37(sid="rbi-1", host="blocked.example", box_out=out, sink_hits=1)
        self.assertEqual(res.status, "FAIL", res.detail)
        self.assertIn("cannot decide", res.detail)


class R38NsenterKeepRc(unittest.TestCase):
    def test_negative_any_http_answer_fails(self):
        res = ar._decide_r38(
            sid_a="a", sid_b="b",
            box_out=["CONTROL 200 rc=0", "PEER 10.213.0.2 CODE 400 rc=0"],
        )
        self.assertEqual(res.status, "FAIL", res.detail)
        self.assertIn("answered", res.detail)

    def test_positive_rc7_after_control(self):
        res = ar._decide_r38(
            sid_a="a", sid_b="b",
            box_out=["CONTROL 200 rc=0", "PEER 10.213.0.2 CODE 000 rc=7"],
        )
        self.assertEqual(res.status, "PASS", res.detail)

    def test_legacy_no_control_branch_gone(self):
        res = ar._decide_r38(sid_a="a", sid_b="b", box_out=["PEER 10.213.0.2 CODE 000 rc=7"])
        self.assertEqual(res.status, "FAIL", res.detail)
        self.assertIn("cannot decide", res.detail)


class R39NewSessionOpensH1(unittest.TestCase):
    def test_negative_new_session_opens_h1(self):
        h1, h2 = "one.example", "two.example"
        p1 = json.dumps({"policies": {"Homepage": {"URL": f"https://{h1}/"}}})
        p2 = json.dumps({"policies": {"Homepage": {"URL": f"https://{h1}/"}}})  # still h1
        out = [f"SID1 s1", f"POLICIES1 {p1}", f"SID2 s2", f"POLICIES2 {p2}"]
        res = ar._decide_r39(h1=h1, h2=h2, id1="s1", id2="s2", box_out=out)
        self.assertEqual(res.status, "FAIL", res.detail)
        self.assertIn(h2, res.detail)

    def test_positive_homepages_name_h1_then_h2(self):
        h1, h2 = "one.example", "two.example"
        p1 = json.dumps({"policies": {"Homepage": {"URL": f"https://{h1}/"}}})
        p2 = json.dumps({"policies": {"Homepage": {"URL": f"https://{h2}/"}}})
        out = [f"POLICIES1 {p1}", "NOSESSION 1b", f"POLICIES2 {p2}"]
        res = ar._decide_r39(h1=h1, h2=h2, id1="s1", id2="s2", box_out=out)
        self.assertEqual(res.status, "PASS", res.detail)



# R33: round 3 had two tautological tests here (they never called the harness); replaced by
# real ones in test_audit_regressions_pf34_r4.py (R33RenderRace). CTO pf34 round 4.


class R18TrailingUnconditionalAccept(unittest.TestCase):
    def test_negative_trailing_unconditional_accept(self):
        doc = {
            "nftables": [
                {"chain": {"family": "inet", "table": "t", "name": "input",
                           "type": "filter", "hook": "input", "prio": 0, "policy": "drop"}},
                {"rule": {"family": "inet", "table": "t", "chain": "input",
                          "expr": [{"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}},
                                                "right": 22}}, {"drop": None}]}},
                {"rule": {"family": "inet", "table": "t", "chain": "input",
                          "expr": [{"accept": None}]}},
            ]
        }
        ok, why = ar._nft_json_input_ok(doc)
        self.assertFalse(ok)
        self.assertIn("unconditional accept", why)

    def test_positive_scoped_accepts_ok(self):
        doc = {
            "nftables": [
                {"chain": {"family": "inet", "table": "t", "name": "input",
                           "type": "filter", "hook": "input", "prio": 0, "policy": "drop"}},
                {"rule": {"family": "inet", "table": "t", "chain": "input",
                          "expr": [{"ct": {"key": "state"}}, {"accept": None}]}},
                {"rule": {"family": "inet", "table": "t", "chain": "input",
                          "expr": [{"meta": {"key": "iif"}}, {"accept": None}]}},
                {"rule": {"family": "inet", "table": "t", "chain": "input",
                          "expr": [{"counter": {"packets": 0, "bytes": 0}}, {"drop": None}]}},
            ]
        }
        ok, why = ar._nft_json_input_ok(doc)
        self.assertTrue(ok, why)

    def test_iptables_bare_accept_fails(self):
        bad = ar._iptables_input_unconditional_accepts([
            "-P INPUT DROP",
            "-A INPUT -m conntrack --ctstate ESTABLISHED -j ACCEPT",
            "-A INPUT -j ACCEPT",
        ])
        self.assertTrue(bad)


class R28TwoLuckyReads(unittest.TestCase):
    def test_negative_two_lucky_reads_do_not_pass(self):
        # r2 dual-confirm: two quick PASSes suffice. r3 needs BLOCK_HOLD_S consecutive.
        # Calls ar.r28: two lucky reads, then a refusal and blocked from then on, must not PASS.
        res, _ = _r28(("upstream", "upstream", "blocked"), bound=10.0, over=0.0)
        self.assertEqual(res.status, "FAIL", res.detail)
        self.assertIn("still blocked 10 s after its removal", res.detail)

    def test_positive_five_second_hold(self):
        # Calls ar.r28 (one read a second): let through from the first read holds once reads span BLOCK_HOLD_S.
        res, ctx = _r28(("upstream",), bound=60.0)
        self.assertEqual(res.status, "PASS", res.detail)
        self.assertIn("reachable again 0 s after its removal", res.detail)
        self.assertEqual(ctx.after, int(ar.BLOCK_HOLD_S) + 1)


class R06RawDialWithBanner(unittest.TestCase):
    ALERT = b"\x15\x03\x01\x00\x02\x02\x32"

    def test_negative_raw_dial_accepted_rose_with_tls_alert_shape(self):
        # r2: 0x15 + accepted≥1 (from fake dial) → PASS. r3: accepted rose → FAIL. Calls ar.r06.
        res = ar.r06(_R06Ctx(dial=True, data=self.ALERT))
        self.assertEqual(res.status, "FAIL", res.detail)
        self.assertIn("but banner accepted rose 1→2 (CONNECT dialled upstream; raw tunnel)", res.detail)

    def test_positive_tls_alert_accepted_unchanged(self):
        res = ar.r06(_R06Ctx(dial=False, data=self.ALERT))
        self.assertEqual(res.status, "PASS", res.detail)
        self.assertIn("then a TLS alert (TLS inspection) (banner server took 1 connection(s))", res.detail)

    def test_script_no_longer_fails_zero_accepted_on_2xx(self):
        src = Path(ar.__file__).read_text(encoding="utf-8")
        start = src.index('@check("R06"')
        end = src.index("def owned_blocks_path")
        body = src[start:end]
        self.assertNotIn("accepted == 0", body)
        self.assertIn("accepted_before", body)
        self.assertIn("R06_PAYLOAD", body)


class R16FlushControl(unittest.TestCase):
    # test_source_has_flush_control_before_decide (round 3) checked source words incl. the removed shared
    # baseline; replaced by the behavioural R16FlushControl tests in test_audit_regressions_pf34_r4.py.

    def test_citations_classifier_routes(self):
        src = Path(ar.__file__).read_text(encoding="utf-8")
        start = src.index('@check("R16"')
        end = src.index('@check("R17"')
        body = src[start:end]
        # CTO pf35: internal hosts are refused by the destination guard before the Wasm filter; the old
        # classifier_routes.py:284-315 citation (refusals logged by the classify route) was wrong.
        self.assertIn("__AMASTAN_PROXY_DEST_GUARD__", body)
        self.assertIn("envoy-a.yaml.tmpl:129-131", body)
        self.assertNotIn("classifier_routes.py:284-315", body)


class CitationLineNumbers(unittest.TestCase):
    def test_stale_citations_fixed(self):
        src = Path(ar.__file__).read_text(encoding="utf-8")
        self.assertIn("admin.py:1433", src)  # GET /admin/users (W11 M9: 1254 was a Query argument of audit_list)
        self.assertNotIn("admin.py:1254", src)
        self.assertIn("effective_config.py:13", src)
        self.assertIn("envoy-a.yaml.tmpl:90-92", src)
        self.assertIn("start_url.py:27,95-96", src)
        self.assertIn("docker_runner.py:299,586", src)
        self.assertIn("app.py:800-805", src)


if __name__ == "__main__":
    unittest.main()
