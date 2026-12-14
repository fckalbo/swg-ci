"""The CI job installs the guard's dependencies the way pip allows.

pip's hash-checking mode is all-or-nothing per invocation: as soon as one requirement in a
`pip install` run carries `--hash` (or `--require-hashes` is passed), every requirement in that run
must carry one, or pip stops with "Hashes are required in --require-hashes mode". So the hashed
runtime pins (requirements.txt) and the unhashed test-tool pins (requirements-dev.txt) must be
installed by two separate pip runs.
"""

from __future__ import annotations

import re
import shlex
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github/workflows/test.yml"
GUARD = ROOT / "ai-guard"


def _logical_lines(path: Path) -> list[str]:
    """Requirement lines with continuations joined and comments dropped."""
    out: list[str] = []
    buf = ""
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.split(" #", 1)[0].rstrip() if not raw.lstrip().startswith("#") else ""
        if line.endswith("\\"):
            buf += line[:-1] + " "
            continue
        buf += line
        if buf.strip():
            out.append(buf.strip())
        buf = ""
    if buf.strip():
        out.append(buf.strip())
    return out


def _requirements(path: Path) -> list[tuple[str, bool]]:
    """(requirement, has_hash) for every requirement reached from ``path``, following -r."""
    reqs: list[tuple[str, bool]] = []
    for line in _logical_lines(path):
        tokens = line.split()
        if tokens[0] in ("-r", "--requirement"):
            reqs.extend(_requirements(path.parent / tokens[1]))
            continue
        if tokens[0].startswith("-"):
            continue
        reqs.append((tokens[0], "--hash" in line))
    return reqs


def _guard_job_pip_runs() -> list[list[str]]:
    jobs = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))["jobs"]
    runs: list[list[str]] = []
    for step in jobs["ai-guard-pytest"]["steps"]:
        for cmd in re.split(r"\n|&&|;", step.get("run") or ""):
            argv = shlex.split(cmd)
            if "pip" in argv and "install" in argv:
                runs.append(argv[argv.index("install") + 1 :])
    return runs


def _run_requirements(args: list[str]) -> tuple[list[tuple[str, bool]], bool]:
    reqs: list[tuple[str, bool]] = []
    require_hashes = "--require-hashes" in args
    it = iter(args)
    for a in it:
        if a in ("-r", "--requirement"):
            reqs.extend(_requirements(ROOT / next(it)))
        elif not a.startswith("-"):
            reqs.append((a, False))
    return reqs, require_hashes


def test_every_guard_pip_run_satisfies_hash_mode():
    runs = _guard_job_pip_runs()
    assert runs, "ai-guard-pytest job has no pip install step"
    for args in runs:
        reqs, require_hashes = _run_requirements(args)
        hashed = [r for r, h in reqs if h]
        unhashed = [r for r, h in reqs if not h]
        if hashed or require_hashes:
            assert not unhashed, f"pip hash mode would reject unhashed {unhashed} in: pip install {' '.join(args)}"


def test_runtime_pins_installed_hash_checked_then_dev_tools():
    runs = _guard_job_pip_runs()
    runtime = [i for i, a in enumerate(runs) if "--require-hashes" in a and "ai-guard/requirements.txt" in a]
    dev = [i for i, a in enumerate(runs) if "ai-guard/requirements-dev.txt" in a]
    assert runtime, "runtime pins must be installed with --require-hashes -r ai-guard/requirements.txt"
    assert dev and dev[0] > runtime[0], "dev tools install after the hash-checked runtime install"


def test_dev_requirements_are_only_the_unhashed_test_tools():
    reqs = _requirements(GUARD / "requirements-dev.txt")
    assert reqs and all(re.fullmatch(r"[A-Za-z0-9_.-]+==[A-Za-z0-9_.]+", r) for r, _ in reqs), reqs
    runtime = {re.split(r"==", r)[0].lower() for r, _ in _requirements(GUARD / "requirements.txt")}
    assert not runtime & {r.split("==")[0].lower() for r, _ in reqs}, "dev file repeats a runtime pin"
