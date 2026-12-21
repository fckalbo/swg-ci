"""docs/security/hardening-r1.1.md: its docker-compose.yml cites land on the line that holds the fact.

W6F review 4 (P2/P3): the loopback-port rows (section 1) and the certificate rotator rows (section 8)
cited lines that had drifted to unrelated compose text, and section 8 still claimed a Docker socket
and root after both were gone. A compose edit that moves these lines, or a row that claims what the
compose no longer does, fails here instead of drifting silently.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DOC = ROOT / "docs/security/hardening-r1.1.md"
COMPOSE = ROOT / "docker-compose.yml"

_CITE = re.compile(r"`docker-compose\.yml:([0-9,\-]+)`")
# A loopback publish: "127.0.0.1:H:C" or "${VAR:-127.0.0.1}:H:C".
_LOOPBACK_PUBLISH = re.compile(r'^\s*- "(?:127\.0\.0\.1|\$\{[A-Z_]+:-127\.0\.0\.1\}):(\d+):\d+"\s*$')


def _lines(spec: str) -> list[int]:
    out: list[int] = []
    for part in spec.split(","):
        lo, _, hi = part.partition("-")
        out.extend(range(int(lo), int(hi or lo) + 1))
    return out


def _section(text: str, heading: str) -> str:
    start = text.index(heading)
    nxt = text.find("\n## ", start + len(heading))
    return text[start : nxt if nxt != -1 else len(text)]


def _service_block(compose: list[str], name: str) -> tuple[int, int]:
    """1-based [first, last] lines of a top-level compose service."""
    first = compose.index(f"  {name}:") + 1
    last = len(compose)
    for i in range(first, len(compose)):
        if re.match(r"^  [a-z][a-z0-9_-]*:\s*$", compose[i]) or re.match(r"^[a-z]", compose[i]):
            last = i
            break
    return first, last


# PUBLIC CI COPY ONLY (fckalbo/swg-ci): docs/ is deliberately not published, so the hardening doc this test
# reads is absent here. The private tree runs it unchanged (CTO run 2026-12-21: 2 failed before, 2 passed after).
@unittest.skip("[public copy: docs/ not published] hardening doc compose cites")
class HardeningDocComposeCites(unittest.TestCase):
    def setUp(self) -> None:
        self.doc = DOC.read_text(encoding="utf-8")
        self.compose = COMPOSE.read_text(encoding="utf-8").split("\n")

    def _cited(self, row: str) -> list[int]:
        found = [n for spec in _CITE.findall(row) for n in _lines(spec)]
        self.assertTrue(found, f"no docker-compose.yml cite in row: {row[:80]}")
        for n in found:
            self.assertTrue(1 <= n <= len(self.compose), f"docker-compose.yml:{n} is past the end")
            self.assertTrue(self.compose[n - 1].strip(), f"docker-compose.yml:{n} is a blank line")
        return found

    def test_loopback_port_rows_cite_the_publish_line_of_that_port(self):
        table = _section(self.doc, "### Loopback only")
        rows = [r for r in table.splitlines() if r.startswith("| ") and "docker-compose.yml:" in r]
        self.assertGreaterEqual(len(rows), 4, "the loopback table lost its compose rows")
        for row in rows:
            ports = set(re.findall(r"\b(\d{4,5})\b", row.split("|")[1]))
            for n in self._cited(row):
                m = _LOOPBACK_PUBLISH.match(self.compose[n - 1])
                self.assertIsNotNone(m, f"{row.split('|')[1].strip()}: docker-compose.yml:{n} is not a loopback "
                                        f"publish: {self.compose[n - 1].strip()!r}")
                self.assertIn(m.group(1), ports, f"docker-compose.yml:{n} publishes {m.group(1)}, not {ports}")

    def test_certificate_rotator_rows_match_its_service(self):
        sec = _section(self.doc, "## 8. Certificate rotator")
        rows = {r.split("|")[1].strip(): r for r in sec.splitlines() if r.startswith("| ") and "docker-compose" in r}
        first, last = _service_block(self.compose, "cert-rotator")
        block = "\n".join(self.compose[first - 1 : last])

        publish = self._cited(rows["Publish"])
        self.assertTrue(any('"127.0.0.1:9099:9099"' in self.compose[n - 1] for n in publish), rows["Publish"])

        network = self._cited(rows["Network"])
        self.assertTrue(any(self.compose[n - 1].strip() == "certmgmt:" and n < first for n in network),
                        "Network row must cite the top-level certmgmt network")
        self.assertTrue(any(self.compose[n - 1].strip() == "certmgmt:" and first <= n <= last for n in network),
                        "Network row must cite the rotator's own certmgmt attach")

        still_open = rows["Still open"]
        cited = "\n".join(self.compose[n - 1] for n in self._cited(still_open))
        # The row states the rotator's socket and user as the compose has them (either way round).
        if "docker.sock" in block:
            self.assertRegex(still_open, r"(?i)docker socket mounted", "rotator mounts the Docker socket")
        else:
            self.assertRegex(still_open, r"(?i)no docker socket", "rotator mounts no Docker socket")
        user = re.search(r'(?m)^    user: "(\d+):\d+"', block)
        if user is None or user.group(1) == "0":
            self.assertRegex(still_open, r"(?i)rotator runs as root", "rotator runs as root")
        else:
            self.assertIn(f"non-root user (uid {user.group(1)}", still_open)
        # The residual it states must cite the lines that make it true.
        if "CA private key" in still_open:
            self.assertIn("- ./certs:/certs\n", cited + "\n")
            self.assertIn("CA_KEY=/certs/ca.key", cited)


if __name__ == "__main__":
    unittest.main()
