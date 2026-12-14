"""W3-L F-133: lab/QA/load-test scripts must not put secrets on a command line.

Fails on any of these under ``scripts/`` (and the granted archive compose
healthchecks), comments stripped — including ``*.bak*`` leftovers:

- ``-p "$…PASSWORD|PASS|_PW"`` (database clients; names not only *PASSWORD)
- ``-H "Authorization: Bearer|token $…`` (curl auth on argv)
- Python ``Authorization: Bearer|token {…}`` building an argv header
- ``-e NAME=$SECRET`` for PASSWORD|TOKEN|SECRET|KEY|ADMIN_PW|JWT|_PW|PASS
- ``sshpass -p``
- ``redis-cli -a`` (password on argv; use REDISCLI_AUTH / --env-file)
- ``echo … | sudo -S`` (secret on a pipe/command string; use stdin redirect)
- ``ssh …`` command strings that embed ``SUDO_PASS`` / ``SMB_PASS`` / ``VM_PASS``
- ``python … "$win_pw"|"$SMB_PASS"|…`` (WinRM / local python argv)
- ``echo … $SMB_PASS|…`` (password printed onto echo's argv)

Also fails when any ``*.bak*`` / ``*~`` path is tracked under ``scripts/``.

The golden pattern is a 0600 header/env file and ``-H @file`` / ``--env-file``,
as in ``scripts/appliance/reload-cert-clock-prom.sh``.
"""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = ROOT / "scripts"
# Dispatch grant: mongosh/redis healthchecks in archive compose files.
EXTRA_FILES = [
    ROOT / "compose" / "archive" / "docker-compose.ha-data.yml",
    ROOT / "compose" / "archive" / "docker-compose.prod.yml",
]

# Brief patterns + r2 residuals + r3 (map_windows argv, echo SMB_PASS, bak).
_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        '-p "$…PASSWORD|PASS|_PW"',
        # Scripts: -p "$mongo_pass". Compose healthchecks: -p \"$$MONGODB_ROOT_PASSWORD\".
        re.compile(
            r"""-p\s+\\?["'](?:\$\$|\$\{?)[A-Za-z0-9_]*(?:PASSWORD|PASS|_PW)\b""",
            re.IGNORECASE,
        ),
    ),
    (
        '-H "Authorization: Bearer|token $',
        # P2: pre-fix GitHub PAT used Authorization: token $GITHUB_TOKEN (not only Bearer).
        re.compile(r"""-H\s+["']Authorization:\s*(?:Bearer|token)\s+\$""", re.IGNORECASE),
    ),
    (
        "Authorization: Bearer|token {  (python argv header)",
        re.compile(r"""Authorization:\s*(?:Bearer|token)\s+\{""", re.IGNORECASE),
    ),
    (
        "-e NAME=$SECRET",
        # Names not only by suffix: ADMIN_PW, JWT, *_PASS, *_PW.
        re.compile(
            r"""-e\s+(?:[A-Za-z0-9_]*(?:PASSWORD|TOKEN|SECRET|KEY|PASS|_PW)|ADMIN_PW|JWT)="""
            r"""(?:\$|[\"']\$)"""
        ),
    ),
    (
        "sshpass -p",
        re.compile(r"""sshpass\s+-p\s"""),
    ),
    (
        "redis-cli -a",
        re.compile(r"""redis-cli\s+[^\n#]*?-a\s"""),
    ),
    (
        "echo … | sudo -S",
        re.compile(r"""echo\s+.+?\|\s*sudo\s+-S"""),
    ),
    (
        "ssh … embeds SUDO_PASS|SMB_PASS|VM_PASS",
        # Allow a one-line `\` continuation between `ssh` and the embedded secret.
        re.compile(
            r"""ssh\s+(?:[^\n]|\\\n){0,240}(?:SUDO_PASS|SMB_PASS|VM_PASS)"""
        ),
    ),
    (
        "python argv carries win_pw|SMB_PASS|SUDO_PASS|VM_PASS",
        # map_windows passed WinRM + SMB passwords on the local python argv.
        re.compile(
            r"""(?:^|[^\w.-])(?:python\d*(?:\.\d+)?|\S+/python\d*(?:\.\d+)?)\s+"""
            r"""[^\n]*["']\$\{?(?:win_pw|SMB_PASS|SUDO_PASS|VM_PASS)\b""",
            re.IGNORECASE,
        ),
    ),
    (
        "echo embeds $SMB_PASS|$SUDO_PASS|$VM_PASS|$win_pw",
        # Password must not land on echo's argv (WARN strings, setup summaries).
        re.compile(r"""echo\s+[^\n]*\$\{?(?:SMB_PASS|SUDO_PASS|VM_PASS|win_pw)\b"""),
    ),
]

_SKIP_DIR_PARTS = {".git", "node_modules", "__pycache__"}


def _strip_shell_comments(text: str) -> str:
    """Drop full-line and trailing # comments so prose does not trip the guard."""
    out: list[str] = []
    for line in text.splitlines():
        stripped = line.lstrip()
        if stripped.startswith("#"):
            continue
        # Keep shebang content already skipped; trim trailing comment on code lines.
        if " #" in line:
            # Avoid cutting inside quotes: crude but enough for this guard.
            in_single = False
            in_double = False
            cut = None
            i = 0
            while i < len(line) - 1:
                ch = line[i]
                if ch == "'" and not in_double:
                    in_single = not in_single
                elif ch == '"' and not in_single:
                    in_double = not in_double
                elif ch == "#" and not in_single and not in_double and line[i - 1].isspace():
                    cut = i
                    break
                i += 1
            if cut is not None:
                line = line[:cut].rstrip()
        out.append(line)
    return "\n".join(out)


def _script_files() -> list[Path]:
    files: list[Path] = []
    for path in SCRIPTS.rglob("*"):
        if not path.is_file():
            continue
        if any(part in _SKIP_DIR_PARTS for part in path.parts):
            continue
        # Shell and Python lab helpers; skip binary and huge generated blobs.
        if path.suffix in {".png", ".wasm", ".pyc", ".whl", ".tar", ".gz", ".zip"}:
            continue
        # r3: scan *.bak* / *~ too (leftovers previously skipped and hid F-133 hits).
        try:
            if path.stat().st_size > 2_000_000:
                continue
        except OSError:
            continue
        files.append(path)
    for path in EXTRA_FILES:
        if path.is_file():
            files.append(path)
    return sorted(set(files))


def _is_bak_name(name: str) -> bool:
    return ".bak" in name or name.endswith("~")


def test_no_tracked_bak_under_scripts() -> None:
    """Fail when any editor/backup leftover is tracked under scripts/."""
    out = subprocess.check_output(
        ["git", "-C", str(ROOT), "ls-files", "-z", "--", "scripts"],
        text=True,
    )
    tracked = [p for p in out.split("\0") if p]
    baks = [p for p in tracked if _is_bak_name(Path(p).name)]
    assert not baks, "tracked backup leftovers under scripts/ (F-133):\n  " + "\n  ".join(baks)


@pytest.mark.parametrize("path", _script_files(), ids=lambda p: str(p.relative_to(ROOT)))
def test_no_secret_on_script_argv(path: Path) -> None:
    try:
        raw = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        pytest.fail(f"cannot read {path}: {exc}")
    text = _strip_shell_comments(raw)
    problems: list[str] = []
    for label, rx in _PATTERNS:
        for m in rx.finditer(text):
            line_no = text.count("\n", 0, m.start()) + 1
            line = text.splitlines()[line_no - 1].strip()
            problems.append(f"{path.relative_to(ROOT)}:{line_no}: {label} :: {line[:160]}")
    assert not problems, "secret on command line (F-133):\n  " + "\n  ".join(problems)
