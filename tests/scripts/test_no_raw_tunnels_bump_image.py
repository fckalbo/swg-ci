"""F-144: the no-raw-tunnels live proof must build tls-bump from this tree, never :dev."""

from __future__ import annotations

import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
LIVE = ROOT / "tests/scripts/test_no_raw_tunnels_live.py"


class NoRawTunnelsBumpImageTests(unittest.TestCase):
    def test_bump_image_is_built_from_tree_not_dev_tag(self):
        spec = importlib.util.spec_from_file_location("no_raw_tunnels_live", LIVE)
        mod = importlib.util.module_from_spec(spec)
        assert spec and spec.loader
        spec.loader.exec_module(mod)
        self.assertTrue(hasattr(mod, "BUMP_IMAGE"), "BUMP_IMAGE missing")
        self.assertNotEqual(
            mod.BUMP_IMAGE,
            "amastan/tls-bump:dev",
            "F-144: live proof must not use the stale amastan/tls-bump:dev tag",
        )
        self.assertTrue(
            str(mod.BUMP_IMAGE).startswith("amastan/tls-bump:"),
            f"unexpected bump image {mod.BUMP_IMAGE!r}",
        )
        # The prepare path must build Dockerfile.tls-bump (same pattern as PR 146 harnesses).
        src = LIVE.read_text(encoding="utf-8")
        self.assertIn("Dockerfile.tls-bump", src)
        self.assertIn("build", src)


if __name__ == "__main__":
    unittest.main()
