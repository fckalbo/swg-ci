#!/usr/bin/env python3
"""W3-PF34 round 4 (written by the CTO, reports/w3-pf34-r3-cto-review.md "Round 4 must fix").

Every test runs the real check code (no tautologies). Each negative is a scenario that PASSed, or would
have PASSed, on round 3 (be0e5d5c) and must FAIL now; each positive is the correct product.
Run: python3 -m pytest -q -p no:cacheprovider -o addopts= tests/productization/vm/test_audit_regressions_pf34_r4.py
"""
from __future__ import annotations

import datetime as dt
import sys
import types
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import audit_regressions as ar  # noqa: E402

GOOD_BOX = [
    "SINK 10.0.2.2",
    "BOX_CONTROL 200 rc=0",
    "PROXY 10.0.0.79:80",
    "DIRECT 000 rc=7",
    "CODE 403 rc=0",
    "<title>Access blocked</title>",
]


# ---------------- R37 (P1): the sink must count exactly the box's own request ----------------
class R37SinkCount(unittest.TestCase):
    def test_negative_session_reached_sink_while_direct_looked_refused(self):
        # rc 7 for the direct try but the sink saw two requests: the session reached it another way
        # (e.g. DNS-less session with open IP egress). Round 3 passed this on box lines alone.
        res = ar._decide_r37(sid="rbi-1", host="blocked.example", box_out=GOOD_BOX, sink_hits=2)
        self.assertEqual(res.status, "FAIL", res.detail)
        self.assertIn("direct egress", res.detail)

    def test_negative_box_never_reached_the_sink(self):
        res = ar._decide_r37(sid="rbi-1", host="blocked.example", box_out=GOOD_BOX, sink_hits=0)
        self.assertEqual(res.status, "FAIL", res.detail)
        self.assertIn("cannot decide", res.detail)

    def test_negative_hit_count_unknown(self):
        res = ar._decide_r37(sid="rbi-1", host="blocked.example", box_out=GOOD_BOX, sink_hits=None)
        self.assertEqual(res.status, "FAIL", res.detail)
        self.assertIn("cannot decide", res.detail)

    def test_positive_one_hit_refused_and_access_blocked(self):
        res = ar._decide_r37(sid="rbi-1", host="blocked.example", box_out=GOOD_BOX, sink_hits=1)
        self.assertEqual(res.status, "PASS", res.detail)

    def test_probe_targets_this_runs_sink_port_not_port_80(self):
        # Round 3 probed host-from-guest:80, where nothing listens: always "cannot decide" live.
        script = ar._r37_probe_script("rbi-abc", "blocked.example", "10.0.2.2", 18080)
        self.assertEqual(script.count("http://10.0.2.2:18080/"), 2, script)
        self.assertNotIn("http://10.0.2.2:80/", script)

    def test_r37_runs_its_own_sink(self):
        # The check creates a SinkServer for the probe (127.0.0.1 only, free port) and stops it.
        import inspect

        src = inspect.getsource(ar.r37)
        self.assertIn("SinkServer()", src)
        self.assertIn("sink.port", src)
        self.assertIn("sink.stop()", src)


# ---------------- R18 (P2): an unconditional jump/goto out of the input chain ----------------
def _chain(name, hook=None, policy=None, fam="ip", table="filter"):
    c = {"family": fam, "table": table, "name": name}
    if hook:
        c.update(type="filter", hook=hook, prio=0, policy=policy)
    return {"chain": c}


def _rule(chain, *expr, fam="ip", table="filter"):
    return {"rule": {"family": fam, "table": table, "chain": chain, "expr": list(expr)}}


TCP22 = {"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": 22}}
LO = {"match": {"op": "==", "left": {"meta": {"key": "iifname"}}, "right": "lo"}}
COUNTER = {"counter": {"packets": 0, "bytes": 0}}
REAL_BOX = {"nftables": [
    _chain("INPUT", "input", "drop"), _chain("AMASTAN-IN"),
    _rule("INPUT", COUNTER, {"jump": {"target": "AMASTAN-IN"}}),
    _rule("AMASTAN-IN", LO, COUNTER, {"accept": None}),
    _rule("AMASTAN-IN", {"match": {"op": "in", "left": {"ct": {"key": "state"}}, "right": ["established", "related"]}},
          COUNTER, {"accept": None}),
    _rule("AMASTAN-IN", TCP22, COUNTER, {"accept": None}),
]}


class R18JumpBypass(unittest.TestCase):
    def test_negative_jump_to_an_accept_all_chain(self):
        doc = {"nftables": [_chain("INPUT", "input", "drop"), _chain("allow_all"),
                            _rule("INPUT", COUNTER, {"jump": {"target": "allow_all"}}),
                            _rule("allow_all", COUNTER, {"accept": None})]}
        ok, why = ar._nft_json_input_ok(doc)
        self.assertFalse(ok, why)
        self.assertIn("allow_all", why)

    def test_negative_goto_to_an_accept_all_chain_two_levels_down(self):
        doc = {"nftables": [_chain("INPUT", "input", "drop"), _chain("a"), _chain("b"),
                            _rule("INPUT", {"goto": {"target": "a"}}),
                            _rule("a", {"jump": {"target": "b"}}),
                            _rule("b", {"accept": None})]}
        ok, why = ar._nft_json_input_ok(doc)
        self.assertFalse(ok, why)

    def test_positive_real_box_shape(self):
        # packaging/host/firewall/amastan-host-firewall.sh as iptables-nft shows it.
        ok, why = ar._nft_json_input_ok(REAL_BOX)
        self.assertTrue(ok, why)

    def test_positive_scoped_jump_is_fine(self):
        doc = {"nftables": [_chain("INPUT", "input", "drop"), _chain("ssh"),
                            _rule("INPUT", TCP22, {"jump": {"target": "ssh"}}),
                            _rule("ssh", {"accept": None})]}
        ok, why = ar._nft_json_input_ok(doc)
        self.assertTrue(ok, why)

    def test_positive_unconditional_drop_before_the_jump(self):
        doc = {"nftables": [_chain("INPUT", "input", "drop"), _chain("allow_all"),
                            _rule("INPUT", COUNTER, {"drop": None}),
                            _rule("INPUT", {"jump": {"target": "allow_all"}}),
                            _rule("allow_all", {"accept": None})]}
        ok, why = ar._nft_json_input_ok(doc)
        self.assertTrue(ok, why)

    def test_negative_iptables_jump_to_accept_all(self):
        bad = ar._iptables_input_unconditional_accepts([
            "-P INPUT DROP", "-N ALLOWALL", "-A INPUT -j ALLOWALL", "-A ALLOWALL -j ACCEPT"])
        self.assertTrue(bad)

    def test_positive_iptables_real_box(self):
        bad = ar._iptables_input_unconditional_accepts([
            "-P INPUT DROP", "-N AMASTAN-IN", "-A INPUT -j AMASTAN-IN",
            "-A AMASTAN-IN -i lo -j ACCEPT",
            "-A AMASTAN-IN -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",
            "-A AMASTAN-IN -m conntrack --ctstate INVALID -j DROP",
            "-A AMASTAN-IN -d 10.0.0.78/32 -i ens3 -p tcp -m tcp --dport 22 -j ACCEPT"])
        self.assertEqual(bad, [])

    def test_whole_decision_real_box_passes(self):
        import json

        out = ["NFT", json.dumps(REAL_BOX), "IPT", "-P INPUT DROP", "-N AMASTAN-IN",
               "-A INPUT -j AMASTAN-IN", "-A AMASTAN-IN -i lo -j ACCEPT"]
        self.assertEqual(ar._r18_decide_from_box(out).status, "PASS")


# ---------------- R16 (P2): unique flush host, its own row ----------------
class _R16Ctx:
    def __init__(self, rows):
        self._rows = rows
        self.args = types.SimpleNamespace(log_wait=0)

    def admin(self, method, path, body=None, auth=None):
        r = types.SimpleNamespace(status=200)
        r.json = lambda: {"items": self._rows, "has_more": False, "next_after_id": ""}
        return r


SINCE = dt.datetime(2026, 12, 14, 10, 0, tzinfo=dt.timezone.utc)


def _row(host, verdict, minute=5):
    return {"timestamp": f"2026-12-14T10:{minute:02d}:00Z", "destination": host, "verdict": verdict}


class R16FlushControl(unittest.TestCase):
    INTERNAL = {"127.0.0.1", "10.0.0.78"}

    def test_negative_shared_host_row_does_not_count_as_flush(self):
        # Round 3 accepted any row of a shared baseline host (an old one satisfied the wait at once).
        rows = [_row("example.org", "allow"), _row("127.0.0.1", "block")]
        res = ar._r16_decide_after_flush(_R16Ctx(rows), None, SINCE, self.INTERNAL, "regress-r16-flush-ab12.example")
        self.assertEqual(res.status, "FAIL", res.detail)
        self.assertIn("cannot decide", res.detail)

    def test_negative_internal_allow_after_flush(self):
        rows = [_row("regress-r16-flush-ab12.example", "allow"), _row("10.0.0.78", "allow")]
        res = ar._r16_decide_after_flush(_R16Ctx(rows), None, SINCE, self.INTERNAL, "regress-r16-flush-ab12.example")
        self.assertEqual(res.status, "FAIL", res.detail)
        self.assertIn("Allow for internal", res.detail)

    def test_positive_flush_row_and_internal_refusals(self):
        rows = [_row("regress-r16-flush-ab12.example", "allow"), _row("127.0.0.1", "block")]
        res = ar._r16_decide_after_flush(_R16Ctx(rows), None, SINCE, self.INTERNAL, "regress-r16-flush-ab12.example")
        self.assertEqual(res.status, "PASS", res.detail)

    def test_r16_uses_a_unique_allow_listed_host_and_removes_it(self):
        import inspect

        src = inspect.getsource(ar.r16)
        self.assertIn('ctx.probe_host("r16-flush")', src)
        self.assertIn("ctx.add_allow(flush_host)", src)
        self.assertIn("ctx.remove_allow(flush_host)", src)
        self.assertNotIn("ALLOWED_BASELINE_HOSTS", src)


# ---------------- R33 (P3): a page that has not rendered is "cannot decide" ----------------
class _R33Ctx:
    def __init__(self, *, auditor_ready=True, auditor_count=0, admin_count=1):
        self.browser_cmd = "stub"
        self.auditor_ready, self.auditor_count, self.admin_count = auditor_ready, auditor_count, admin_count

    def fresh_session(self, role):
        return "auditor-session"

    def super_session(self):
        return "admin-session"

    def admin(self, method, path, body=None, auth=None):
        return types.SimpleNamespace(status=403, text="")

    def browser(self, auth, steps, roles=None):
        admin = auth == "admin-session"
        out, url = [], ""
        for st in steps:
            op = st["op"]
            if op == "goto":
                url = "https://console.example" + st["path"]
                out.append({"ok": True, "url": url})
            elif op == "ready":
                ok = True if admin else self.auditor_ready
                out.append({"ok": ok, "url": url} if ok else {"ok": False, "url": url, "error": "heading never visible"})
            elif op == "find":
                out.append({"ok": True, "value": self.admin_count if admin else self.auditor_count})
            else:
                out.append({"ok": True, "url": url, "text": "Page"})
        return out


class R33RenderRace(unittest.TestCase):
    def test_negative_auditor_page_not_rendered_counts_zero(self):
        # Round 3: count 0 on an unrendered page = "absent" = PASS.
        res = ar.r33(_R33Ctx(auditor_ready=False, auditor_count=0))
        self.assertEqual(res.status, "FAIL", res.detail)
        self.assertIn("never rendered", res.detail)

    def test_negative_renamed_control_admin_finds_none(self):
        res = ar.r33(_R33Ctx(admin_count=0))
        self.assertEqual(res.status, "FAIL", res.detail)
        self.assertIn("cannot decide", res.detail)

    def test_negative_auditor_offered_a_write_control(self):
        res = ar.r33(_R33Ctx(auditor_count=1))
        self.assertEqual(res.status, "FAIL", res.detail)

    def test_positive_admin_finds_auditor_absent_after_render(self):
        res = ar.r33(_R33Ctx())
        self.assertEqual(res.status, "PASS", res.detail)


# ---------------- R06 (P3): off-box the control proves nothing ----------------
class R06OffBox(unittest.TestCase):
    def test_off_box_reachability_control_is_cannot_decide(self):
        # A listener IS up on this host's loopback: round 3 connected to it and called that a proven
        # control. It proves nothing about the appliance reaching the banner port.
        import socket

        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        try:
            ctx = types.SimpleNamespace(on_box=False, args=types.SimpleNamespace(host_from_guest="10.0.2.2"))
            why = ar._r06_reachability_control(ctx, srv.getsockname()[1])
        finally:
            srv.close()
        self.assertIsNotNone(why)
        self.assertIn("cannot decide", why)


if __name__ == "__main__":
    unittest.main()
