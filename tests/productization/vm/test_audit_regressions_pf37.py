#!/usr/bin/env python3
"""pf37 (CTO, proof 29): R37 waits for the block to hold at the gateway before it opens the session.

Proof 29 Community failed R37 with ``CODE 000 rc=28`` (cannot decide). R37 added the block-list entry and
probed without waiting for it to propagate, unlike R23/R25/R28/R41 (R41 measured 20 s that run). These
tests drive ``r37`` with a fake ctx and pin the order add_block -> wait_blocked -> session create. A block
that never holds stays cannot-decide: the SetupError propagates (the runner records ``FAIL setup: ...``)
and no session is created. ``_decide_r37`` is unchanged.

Run: python3 -m pytest -q -p no:cacheprovider -o addopts= tests/productization/vm/test_audit_regressions_pf37.py
"""
from __future__ import annotations

import sys
import types
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import audit_regressions as ar  # noqa: E402

HOST = "regress-rbi-block-abc123.example"


class _Resp:
    def __init__(self, status: int):
        self.status = status
        self.text = ""

    def json(self):
        return {}


class _Ctx:
    """Records calls; the session POST answers 503 so r37 stops right after it (no box, no sink)."""

    def __init__(self, *, block_holds: bool):
        self.calls: list[str] = []
        self.on_box = True
        self.block_holds = block_holds
        self.args = types.SimpleNamespace(host_from_guest="10.0.2.2", box_timeout=60)

    def probe_host(self, label):
        self.calls.append(f"probe_host {label}")
        return HOST

    def add_block(self, host):
        self.calls.append(f"add_block {host}")

    def wait_blocked(self, url, wait=None):
        self.calls.append(f"wait_blocked {url}")
        if not self.block_holds:
            raise ar.SetupError(f"block-list entry never held on {url}; cannot decide")
        return 1

    def super_session(self):
        self.calls.append("super_session")
        return "sup"

    def admin(self, method, path, body=None, auth=None):
        self.calls.append(f"admin {method} {path}")
        return _Resp(503)

    def box(self, *a, **k):  # pragma: no cover - must not be reached in these tests
        self.calls.append("box")
        raise AssertionError("box must not run")


class R37WaitsForBlock(unittest.TestCase):
    def test_wait_between_add_and_session(self):
        ctx = _Ctx(block_holds=True)
        res = ar.r37(ctx)
        add = ctx.calls.index(f"add_block {HOST}")
        wait = ctx.calls.index(f"wait_blocked http://{HOST}/")
        post = ctx.calls.index("admin POST /admin/rbi/sessions")
        self.assertLess(add, wait)
        self.assertLess(wait, post)
        # 503 from the session API is still cannot-decide, not a pass.
        self.assertEqual(res.status, "FAIL", res.detail)
        self.assertIn("cannot decide", res.detail)

    def test_block_never_holds_is_cannot_decide_and_opens_no_session(self):
        ctx = _Ctx(block_holds=False)
        with self.assertRaises(ar.SetupError) as cm:
            ar.r37(ctx)
        self.assertIn("cannot decide", str(cm.exception))
        self.assertNotIn("admin POST /admin/rbi/sessions", ctx.calls)
        self.assertNotIn("box", ctx.calls)

    def test_r37_registered_and_decision_unchanged(self):
        ids = [c["id"] for c in ar.CHECKS]
        self.assertIn("R37", ids)
        # Proof 29's exact box output still cannot decide: the wait does not soften _decide_r37.
        out = ["SINK 10.0.2.2", "BOX_CONTROL 200 rc=0", "PROXY 10.0.0.79:80", "DIRECT 000 rc=28",
               "CODE 000 rc=28", ""]
        res = ar._decide_r37(sid="gbl_x", host=HOST, box_out=out, sink_hits=1)
        self.assertEqual(res.status, "FAIL", res.detail)
        self.assertIn("cannot decide", res.detail)


if __name__ == "__main__":
    unittest.main()
