#!/usr/bin/env python3
"""Unit tests for W3-PF31 R37: Access blocked title (updated for pf34 r3).

No appliance, no Docker, no public DNS. Fake box output and script-string asserts only.
Run: python3 -m pytest -q -p no:cacheprovider -o addopts= \\
  tests/productization/vm/test_audit_regressions_pf31_r37.py
"""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import audit_regressions as ar  # noqa: E402

ATTEMPT24_HEAD200 = (
    "<!DOCTYPE html>\n"
    '<html lang="en" dir="ltr">\n'
    "<head>\n"
    '  <meta charset="utf-8"/>\n'
    '  <meta name="viewport" content="width=device-width, initial-scale=1"/>\n'
    '  <meta http-equiv="Content-Security-Policy" content'
)
ATTEMPT24_TITLE = "<title>Access blocked</title>"


class R37TitleBeyondHead200Tests(unittest.TestCase):
    def test_attempt24_head200_has_no_block_token(self):
        self.assertEqual(len(ATTEMPT24_HEAD200), 200)
        self.assertNotIn("block", ATTEMPT24_HEAD200.lower())
        self.assertNotIn("title", ATTEMPT24_HEAD200.lower())

    def test_decide_403_with_head200_only_cannot_decide(self):
        out = [
            "SINK 10.0.2.2",
            "BOX_CONTROL 200 rc=0",
            "PROXY 10.0.0.79:80",
            "DIRECT 000 rc=7",
            "CODE 403 rc=0",
            ATTEMPT24_HEAD200,
            "",
        ]
        res = ar._decide_r37(sid="rbi-1", host="blocked.example", box_out=out, sink_hits=1)
        self.assertEqual(res.status, "FAIL", res.detail)
        self.assertIn("cannot decide", res.detail)

    def test_decide_403_with_title_after_head_passes(self):
        out = [
            "SINK 10.0.2.2",
            "BOX_CONTROL 200 rc=0",
            "PROXY 10.0.0.79:80",
            "DIRECT 000 rc=7",
            "CODE 403 rc=0",
            ATTEMPT24_HEAD200,
            "",
            ATTEMPT24_TITLE,
        ]
        res = ar._decide_r37(sid="rbi-1", host="blocked.example", box_out=out, sink_hits=1)
        self.assertEqual(res.status, "PASS", res.detail)
        self.assertIn("Access blocked", res.detail)

    def test_decide_403_without_title_or_block_still_cannot_decide(self):
        out = [
            "SINK 10.0.2.2",
            "BOX_CONTROL 200 rc=0",
            "PROXY 10.0.0.79:80",
            "DIRECT 000 rc=7",
            "CODE 403 rc=0",
            ATTEMPT24_HEAD200,
            "",
            "<title>Something else</title>",
        ]
        res = ar._decide_r37(sid="rbi-1", host="blocked.example", box_out=out, sink_hits=1)
        self.assertEqual(res.status, "FAIL", res.detail)
        self.assertIn("want exactly 'Access blocked'", res.detail)

    def test_probe_script_prints_title_via_nsenter(self):
        script = ar._r37_probe_script("rbi-abc", "blocked.example", "10.0.2.2", 18080)
        self.assertIn("nsenter -t", script)
        self.assertIn("<title>", script)
        self.assertIn("/tmp/r37.body", script)
        title_at = script.index("grep -o")
        rm_at = script.index("rm -f /tmp/r37.body")
        self.assertLess(title_at, rm_at)


if __name__ == "__main__":
    unittest.main()
