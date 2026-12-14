"""PR2 honesty: no compose dns:[blocky]; Blocky API not on 0.0.0.0; DATA_IP:53 only."""

from __future__ import annotations

import re
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[2]
_LAB = _ROOT / "docker-compose.lab-appliance.yml"


def test_no_compose_dns_blocky_directive() -> None:
    text = _LAB.read_text(encoding="utf-8")
    # Forbid docker compose dns: [blocky] / dns: blocky on services
    assert not re.search(r"(?m)^\s+dns:\s*\[\s*blocky", text)
    assert not re.search(r"(?m)^\s+dns:\s*\n\s+-\s*blocky\b", text)


def test_blocky_api_host_publish_loopback_only() -> None:
    text = _LAB.read_text(encoding="utf-8")
    m = re.search(r"(?ms)^  blocky:\n(.*?)(?=^  [a-zA-Z0-9_-]+:|\Z)", text)
    assert m, "blocky service missing"
    block = m.group(1)
    assert "127.0.0.1:4000:4000" in block
    assert "0.0.0.0:4000" not in block
    assert "${SWG_DATA_IP" in block and ":53:53" in block


def test_blocky_config_file_exists() -> None:
    cfg = _ROOT / "config" / "blocky" / "config.yml"
    assert cfg.is_file()
    body = cfg.read_text(encoding="utf-8")
    assert "amastan-block.txt" in body
    assert "blockType: nxDomain" in body
