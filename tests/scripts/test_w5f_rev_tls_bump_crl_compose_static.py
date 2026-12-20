"""W5F-REV (B10): the TLS bump names its CRL on the data address (static compose assertions, no Docker).

docs/design/w5f-bump-revocation.md §3.6, §5, §6.1: the CDP host is SWG_DATA_IP only (never management),
on by default in Community with SWG_TLS_BUMP_CRL=off as the kill switch, and no new published port.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OVERLAY = ROOT / "compose/community/appliance-services.yml"

CRL_HOST = "BUMP_CRL_HOST=${SWG_DATA_IP:?set SWG_DATA_IP}"
CRL_SWITCH = "BUMP_CRL=${SWG_TLS_BUMP_CRL:-on}"


def _service_block(text: str, name: str) -> str:
    """Return the indented block for `name:` under top-level services (best-effort)."""
    m = re.search(rf"(?m)^  {re.escape(name)}:\n((?:    .*\n|\n)*)", text)
    assert m, f"service {name!r} not found"
    return m.group(0)


def _environment(block: str) -> list[str]:
    m = re.search(r"(?m)^    environment:\n((?:      .*\n)+)", block)
    assert m, "tls-bump has no environment list"
    return [ln.strip()[2:].strip() for ln in m.group(1).splitlines() if ln.strip().startswith("- ")]


def _bump() -> str:
    return _service_block(OVERLAY.read_text(encoding="utf-8"), "tls-bump")


# unittest classes so CI's `python3 -m unittest` step collects them (plain functions are only seen by pytest).
class TlsBumpCrlComposeTests(unittest.TestCase):
    def test_tls_bump_crl_host_is_the_data_address_and_on_by_default(self):
        env = _environment(_bump())
        assert CRL_HOST in env, env
        assert CRL_SWITCH in env, env
        # Each key once: a second entry would override it.
        keys = [e.split("=", 1)[0] for e in env]
        assert keys.count("BUMP_CRL_HOST") == 1 and keys.count("BUMP_CRL") == 1, env


    def test_tls_bump_crl_host_uses_the_data_plane_publish_form(self):
        """The CDP rides the HAProxy :80 publish on the data address; both refuse to start without SWG_DATA_IP."""
        haproxy = _service_block(OVERLAY.read_text(encoding="utf-8"), "haproxy")
        assert '"${SWG_DATA_IP:?set SWG_DATA_IP}:80:80"' in haproxy
        assert CRL_HOST.split("=", 1)[1] in haproxy


    def test_tls_bump_never_names_management_and_publishes_nothing(self):
        block = _bump()
        assert "SWG_MGMT_IP" not in block
        assert not re.search(r"(?m)^\s+ports:", block), "tls-bump publishes no host port"
        assert "0.0.0.0" not in block
        assert re.search(r"(?m)^    networks:\n      - tls-bump\n(?!      - )", block), "tls-bump network only"


    def test_no_other_compose_file_sets_the_bump_crl_keys(self):
        files = [*ROOT.glob("docker-compose*.yml"), *ROOT.glob("compose/**/*.yml")]
        assert OVERLAY in files
        for path in files:
            text = path.read_text(encoding="utf-8")
            hits = len(re.findall(r"\bBUMP_CRL(?:_HOST)?\s*[=:]", text))
            if path == OVERLAY:
                assert hits == 2, path
                assert text.count("BUMP_CRL") == _bump().count("BUMP_CRL"), "only the tls-bump service sets them"
            else:
                assert hits == 0, path


if __name__ == "__main__":
    unittest.main()
