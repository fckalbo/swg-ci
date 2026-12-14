"""W3-L F-134: lab-teardown-legacy-stacks.sh must not silence compose failures."""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts/appliance/lab-teardown-legacy-stacks.sh"


def _code_without_comments(text: str) -> str:
    out: list[str] = []
    for line in text.splitlines():
        if line.lstrip().startswith("#"):
            continue
        out.append(line)
    return "\n".join(out)


def test_teardown_script_exists() -> None:
    assert SCRIPT.is_file(), SCRIPT


def test_teardown_does_not_silence_compose_with_or_true() -> None:
    """Compose down/stop must not end with ``|| true`` (hides render / Docker errors)."""
    text = _code_without_comments(SCRIPT.read_text(encoding="utf-8"))
    problems: list[str] = []
    for i, line in enumerate(text.splitlines(), 1):
        if "docker compose" not in line:
            continue
        if not re.search(r"\b(down|stop)\b", line):
            continue
        if re.search(r"\|\|\s*true\b", line):
            problems.append(f"line {i}: {line.strip()}")
    assert not problems, (
        "lab teardown silences compose failures (F-134):\n  " + "\n  ".join(problems)
    )


def test_teardown_tracks_failure_and_exits_nonzero() -> None:
    """Helper must record compose failures and exit non-zero when any occurred."""
    text = SCRIPT.read_text(encoding="utf-8")
    assert re.search(r"exit\s+1\b", text), (
        "teardown must exit 1 when a compose step fails (F-134)"
    )
    # A status variable (or equivalent) must be updated on compose failure.
    assert re.search(
        r"(rc|status|failed|err|compose_rc)\s*=", text, re.IGNORECASE
    ), "teardown must track compose failure status (F-134)"
