#!/usr/bin/env python3
"""Unit tests for W3-PF29 R37: read the block-page body (updated for pf34 r3 nsenter).

No appliance, no Docker, no public DNS. Fake box output and script-string asserts only.
Run: python3 -m pytest -q -p no:cacheprovider -o addopts= \\
  tests/productization/vm/test_audit_regressions_pf29_r37.py
"""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import audit_regressions as ar  # noqa: E402


class R37HostReadBodyTests(unittest.TestCase):
    def test_decide_403_without_body_cannot_decide(self):
        """CODE 403 without Access blocked title → cannot decide / fail."""
        out = [
            "SINK 10.0.2.2",
            "BOX_CONTROL 200 rc=0",
            "PROXY 10.0.0.79:80",
            "DIRECT 000 rc=7",
            "CODE 403 rc=0",
            "",
        ]
        res = ar._decide_r37(sid="rbi-1", host="blocked.example", box_out=out, sink_hits=1)
        self.assertEqual(res.status, "FAIL", res.detail)
        self.assertIn("cannot decide", res.detail)
        self.assertNotIn("answered 403 title Access blocked", res.detail)

    def test_probe_script_reads_and_removes_body_inside_netns(self):
        """pf34 r3: body head/rm via nsenter (host curl in session netns), not host-side path."""
        script = ar._r37_probe_script("rbi-abc", "blocked.example", "10.0.2.2", 18080)
        self.assertIn("nsenter -t", script)
        self.assertIn("/tmp/r37.body", script)
        self.assertIn("rm -f /tmp/r37.body", script)
        self.assertNotIn("|| echo 000", script)


if __name__ == "__main__":
    unittest.main()
