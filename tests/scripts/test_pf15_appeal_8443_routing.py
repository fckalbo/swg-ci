"""W-4 pf15-B / R15: data :8443 must serve /appeal* from classify :8000; /pilot/* stays on :8002.

Finding (attempt16 diag §2): fe_sidecar_tls forwarded every :8443 path to sidecar :8002
(full-pilot). Classify mounts /appeal* on :8000; :8002 DataPlaneGuard 404s GET /appeal.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
HA = ROOT / "config" / "haproxy.cfg"
STANDARD = ROOT / "config" / "haproxy" / "haproxy-standard.cfg"


def _extract_block(text: str, header: str) -> str:
    lines = text.splitlines(keepends=True)
    start = None
    for i, line in enumerate(lines):
        if line.startswith(header):
            start = i
            break
    assert start is not None, header
    out = [lines[start]]
    for line in lines[start + 1 :]:
        if re.match(r"^(frontend|backend|global|defaults|resolvers)\b", line):
            break
        out.append(line)
    return "".join(out)


class AppealOnDataTlsRoutingTests(unittest.TestCase):
    def test_fe_sidecar_tls_sends_appeal_prefix_to_classify_backend(self):
        for path in (HA, STANDARD):
            text = path.read_text(encoding="utf-8")
            fe = _extract_block(text, "frontend fe_sidecar_tls")
            self.assertRegex(
                fe,
                r"(?m)^\s*acl\s+\S+\s+path_beg\s+/appeal\s*$",
                f"{path}: need path_beg /appeal ACL",
            )
            self.assertRegex(
                fe,
                r"(?m)^\s*use_backend\s+be_sidecar_classify\s+if\s+\S+\s*$",
                f"{path}: /appeal* must use_backend be_sidecar_classify",
            )
            self.assertIn("default_backend be_sidecar_http", fe, path)

    def test_classify_backend_targets_8000_and_pilot_stays_8002(self):
        for path, expect_b in ((HA, True), (STANDARD, False)):
            text = path.read_text(encoding="utf-8")
            classify = _extract_block(text, "backend be_sidecar_classify")
            pilot = _extract_block(text, "backend be_sidecar_http")
            self.assertIn("server sidecar_a sidecar-a:8000 ", classify, path)
            self.assertNotIn(":8002", classify, f"{path}: classify backend must not hit 8002")
            self.assertIn("server sidecar_a sidecar-a:8002 ", pilot, path)
            if expect_b:
                self.assertIn("server sidecar_b sidecar-b:8000 ", classify, path)
                self.assertIn("server sidecar_b sidecar-b:8002 ", pilot, path)
            else:
                self.assertNotRegex(classify, r"(?m)^\s*server\s+.*sidecar-b", path.name)
                self.assertNotRegex(pilot, r"(?m)^\s*server\s+.*sidecar-b", path.name)

    def test_8010_enrol_stays_off_haproxy_and_tls_bind_unchanged(self):
        for path in (HA, STANDARD):
            text = path.read_text(encoding="utf-8")
            fe = _extract_block(text, "frontend fe_sidecar_tls")
            self.assertIn(
                "bind *:8443 ssl crt /usr/local/etc/haproxy/certs/sidecar-8443.pem alpn http/1.1",
                fe,
            )
            # Enrol publish is not HAProxy's (frozen baseline); comment mentions stay.
            self.assertNotRegex(
                text.replace("HTTP :8010", "").replace("http :8010", ""),
                r"(?m)^\s*bind\s+\*:8010\b",
            )


if __name__ == "__main__":
    unittest.main()
