#!/usr/bin/env python3
"""Unit tests for W3-PF29 R37: read the block-page body inside the session container.

Proof attempt 23 (both editions): inside the RBI session the block-list name answered
403 with the Amastan block page, yet R37 said ``could not tell … (code=403); cannot
decide``. Cause: ``_r37_probe_script`` wrote ``/tmp/r37.body`` inside the container
via ``docker exec``, then ran ``head -c 200 /tmp/r37.body`` on the host — body always
empty, so ``_decide_r37`` never saw ``block``.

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
        """Fake box output reproducing the host-read bug: CODE 403, body missing."""
        out = [
            "PROXY 10.0.0.79:80",
            "DIRECT 000",
            "CODE 403",
            "",
        ]
        res = ar._decide_r37(sid="rbi-1", host="blocked.example", box_out=out)
        self.assertEqual(res.status, "FAIL", res.detail)
        self.assertIn("could not tell", res.detail)
        self.assertIn("(code=403); cannot decide", res.detail)
        self.assertNotIn("403 block page", res.detail)

    def test_probe_script_reads_and_removes_body_inside_container(self):
        """Fixed script must head/rm the body via docker exec on the same session cid."""
        script = ar._r37_probe_script("rbi-abc", "blocked.example")
        self.assertIn("docker exec $cid head -c 200 /tmp/r37.body", script)
        self.assertIn("docker exec $cid rm -f /tmp/r37.body", script)
        # Host-side head of the container path is the attempt-23 bug.
        self.assertNotIn("; head -c 200 /tmp/r37.body", script)


if __name__ == "__main__":
    unittest.main()
