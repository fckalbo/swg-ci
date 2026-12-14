"""W3-L F-351: AI-guard metrics socket test must not depend on a short pytest basetemp.

AF_UNIX paths are ~107 bytes. ``guard-0.sock`` plus sibling ``guard-0-metrics.sock``
under a long pytest ``tmp_path`` (e.g. team/tmp/...) raises ``OSError: AF_UNIX path too long``.
The test must place sockets under a short directory (``/tmp/...``), not bare ``tmp_path``.
"""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TEST_FILE = ROOT / "ai-guard/tests/test_refused_events_counter.py"


def test_refused_counter_metrics_socket_uses_short_tmpdir() -> None:
    text = TEST_FILE.read_text(encoding="utf-8")
    # The metrics exposure test must exist.
    assert "test_guard_server_exposes_refused_counter_on_metrics_path" in text
    # Must not bind GuardServer to pytest tmp_path / "guard-0.sock" directly.
    assert not re.search(
        r"""GuardServer\(\s*str\(\s*tmp_path\s*/\s*["']guard-0\.sock["']""",
        text,
    ), (
        "F-351: GuardServer socket must not use pytest tmp_path directly "
        "(AF_UNIX path too long under a deep basetemp)"
    )
    # Must choose an explicit short directory under /tmp (or tempfile dir=/tmp).
    assert re.search(
        r"""(dir\s*=\s*["']/tmp["']|["']/tmp/|mkdtemp\([^)]*dir\s*=\s*["']/tmp["'])""",
        text,
    ), "F-351: expected a short socket dir under /tmp for guard-0.sock"
