"""W3-K F-132: mongo-rs-init-compose.sh never puts the Mongo password on argv."""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts/runtime/mongo-rs-init-compose.sh"


def _code_without_comments(text: str) -> str:
    """Drop # comments so prose about --password does not fail the argv check."""
    out: list[str] = []
    for line in text.splitlines():
        if line.lstrip().startswith("#"):
            continue
        if " #" in line:
            line = line.split(" #", 1)[0]
        out.append(line)
    return "\n".join(out)


def test_mongosh_does_not_pass_password_on_argv() -> None:
    text = _code_without_comments(SCRIPT.read_text(encoding="utf-8"))
    # Classic finding: mongosh -u … -p "${MONGODB_ROOT_PASSWORD}"
    assert not re.search(r"mongosh[^\n]*-p\s+[\"']?\$\{?MONGODB_ROOT_PASSWORD", text), (
        "mongosh must not take -p with MONGODB_ROOT_PASSWORD on argv (F-132)"
    )
    # Bare `--password` (no value; mongosh reads stdin) is allowed. A value after it is not.
    assert not re.search(
        r"mongosh[^\n]*--password\s+[\"']?\$|mongosh[^\n]*--password\s+[\"']?[^\s\\]",
        text,
    ), "mongosh must not put a password value after --password on argv (F-132)"
    assert "MONGODB_ROOT_PASSWORD" in SCRIPT.read_text(encoding="utf-8")
    assert "--password" in text, "expected bare --password so mongosh reads stdin"
