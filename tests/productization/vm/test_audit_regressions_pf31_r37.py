#!/usr/bin/env python3
"""Unit tests for W3-PF31 R37: print the block-page <title> inside the session.

Proof attempt 24 (both editions): inside the RBI session the block-list name answered
403 with the Amastan block page, yet R37 still said ``could not tell … (code=403);
cannot decide``. Cause: ``_r37_probe_script`` prints only ``head -c 200`` of the body
read inside the container; those bytes are the ``<head>`` (doctype, viewport, long CSP
meta) and do not contain ``block``. The English title ``Access blocked``
(``sidecar/app/block_page_i18n/strings.py``, rendered in ``block_page.py``) comes after.

Fix (probe only): also print the ``<title>`` line inside the same container before
removing the body. Keep the 200-byte print. ``_decide_r37`` and every PASS/FAIL string
unchanged; a page without a title or without ``block`` in the joined output still
cannot PASS.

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

# First 200 bytes of a real Amastan block page (doctype / viewport / CSP meta start).
# Title "Access blocked" sits after the CSP + referrer metas (~byte 461); these bytes
# contain no "block", matching proof attempt 24's head -c 200 capture.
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
        """Attempt-24 box output: CODE 403 + first 200 head bytes → still cannot decide."""
        out = [
            "PROXY 10.0.0.79:80",
            "DIRECT 000",
            "CODE 403",
            ATTEMPT24_HEAD200,
            "",
        ]
        res = ar._decide_r37(sid="rbi-1", host="blocked.example", box_out=out)
        self.assertEqual(res.status, "FAIL", res.detail)
        self.assertIn("could not tell", res.detail)
        self.assertIn("(code=403); cannot decide", res.detail)
        self.assertNotIn("403 block page", res.detail)

    def test_decide_403_with_title_after_head_passes(self):
        """Same head bytes plus the title line printed from inside the container → PASS."""
        out = [
            "PROXY 10.0.0.79:80",
            "DIRECT 000",
            "CODE 403",
            ATTEMPT24_HEAD200,
            "",
            ATTEMPT24_TITLE,
        ]
        res = ar._decide_r37(sid="rbi-1", host="blocked.example", box_out=out)
        self.assertEqual(res.status, "PASS", res.detail)
        self.assertIn("403 block page", res.detail)

    def test_decide_403_without_title_or_block_still_cannot_decide(self):
        """A 403 body with neither title nor 'block' must not PASS."""
        out = [
            "PROXY 10.0.0.79:80",
            "DIRECT 000",
            "CODE 403",
            ATTEMPT24_HEAD200,
            "",
            "<title>Something else</title>",
        ]
        res = ar._decide_r37(sid="rbi-1", host="blocked.example", box_out=out)
        self.assertEqual(res.status, "FAIL", res.detail)
        self.assertIn("could not tell", res.detail)
        self.assertIn("(code=403); cannot decide", res.detail)

    def test_probe_script_prints_title_inside_container(self):
        """Fixed script must grep the <title> inside the container before rm."""
        script = ar._r37_probe_script("rbi-abc", "blocked.example")
        self.assertIn("docker exec $cid head -c 200 /tmp/r37.body", script)
        self.assertIn(
            'docker exec $cid sh -c \'grep -o "<title>[^<]*</title>" /tmp/r37.body | head -1\'',
            script,
        )
        self.assertIn("docker exec $cid rm -f /tmp/r37.body", script)
        # Title grep must run before the body is removed.
        title_at = script.index("grep -o")
        rm_at = script.index("docker exec $cid rm -f /tmp/r37.body")
        self.assertLess(title_at, rm_at)


if __name__ == "__main__":
    unittest.main()
