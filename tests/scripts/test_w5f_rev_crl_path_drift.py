"""W5F-REV (B10): the CRL path pattern lives in three places that must agree.

The TLS bump (Go) puts it in every leaf's CRL Distribution Point and serves it, the Wasm filter (Rust) lets exactly
that GET through, and Envoy (the renderer) routes exactly that path to the bump. If one copy drifts, a leaf names a
URL the route refuses (strict Windows clients fail) or the route and the Wasm exception stop matching the same set.
Precedent for a cross-copy test: sidecar/app/appeal_base.py:24-26.
"""
from __future__ import annotations

import importlib.util
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
GO = ROOT / "appliance-cli/internal/tlsbump/crl.go"
RUST = ROOT / "my-wasm-filter/src/policy_snapshot.rs"
RENDERER = ROOT / "scripts/runtime/render-envoy-configs.py"


def _go_const(name: str) -> str:
    m = re.findall(rf"^\s*{name}\s*=\s*(.+?)\s*$", GO.read_text(encoding="utf-8"), re.M)
    if len(m) != 1:
        raise AssertionError(f"{GO}: expected one Go const {name}, found {m}")
    return m[0]


def _rust_const(name: str) -> str:
    m = re.findall(rf"^pub const {name}: [^=]+= (.+?);\s*$", RUST.read_text(encoding="utf-8"), re.M)
    if len(m) != 1:
        raise AssertionError(f"{RUST}: expected one Rust const {name}, found {m}")
    return m[0]


def _renderer():
    spec = importlib.util.spec_from_file_location("render_envoy_configs_crl_drift", RENDERER)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _regex(prefix: str, suffix: str, hex_min: int) -> str:
    return "^" + re.escape(prefix) + "[0-9a-f]{" + str(hex_min) + ",}" + re.escape(suffix) + "$"


class CrlPathDriftTests(unittest.TestCase):
    def test_go_rust_and_renderer_describe_the_same_path(self):
        go = (_go_const("CRLPathPrefix"), _go_const("CRLPathSuffix"), _go_const("CRLKeyIDHexMin"))
        rust = (_rust_const("INSPECTION_CRL_PATH_PREFIX"), _rust_const("INSPECTION_CRL_PATH_SUFFIX"),
                _rust_const("INSPECTION_CRL_HEX_MIN"))
        self.assertEqual(go, ('"/amastan/pki/"', '".crl"', "16"))
        self.assertEqual(rust, go)
        prefix, suffix, hex_min = go[0].strip('"'), go[1].strip('"'), int(go[2])
        self.assertEqual(_renderer().INSPECTION_CRL_PATH_REGEX, _regex(prefix, suffix, hex_min))

    def test_no_copy_carries_an_upper_bound(self):
        """Envoy 1.30 refuses a bounded {16,128} at its default RE2 limit; an upper bound in one copy only would
        make that copy refuse ids the others accept."""
        self.assertNotIn("CRLKeyIDHexMax", GO.read_text(encoding="utf-8"))
        self.assertNotIn("INSPECTION_CRL_HEX_MAX", RUST.read_text(encoding="utf-8"))
        self.assertRegex(_renderer().INSPECTION_CRL_PATH_REGEX, r"\{\d+,\}")

    def test_the_regex_accepts_what_go_mints_and_refuses_the_rest(self):
        rx = _renderer().INSPECTION_CRL_PATH_REGEX
        sha1_id = "6dcf" * 10  # a 20-byte key id, as Go and the repository's CA generator make
        for good in (f"/amastan/pki/{sha1_id}.crl", f"/amastan/pki/{'0' * 16}.crl", f"/amastan/pki/{'a' * 300}.crl"):
            self.assertIsNotNone(re.fullmatch(rx, good), good)
        for bad in (f"/amastan/pki/{'0' * 15}.crl", f"/amastan/pki/{sha1_id.upper()}.crl",
                    f"/amastan/pki/{sha1_id}.crl?x", f"/amastan/pki/{sha1_id}.crl/", f"/amastan/pki/{sha1_id}"):
            self.assertIsNone(re.fullmatch(rx, bad), bad)


if __name__ == "__main__":
    unittest.main()
