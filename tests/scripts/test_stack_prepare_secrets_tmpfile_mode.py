"""prep_write_service_secrets: its temporary file is never readable by others, even for an instant.

The writer used `open(tmp, "w")` and tightened the mode afterwards: until the chmod the file
(with the secrets already in it, or about to be) had the mode the umask gives, 0644 under the
usual 022. It is now created 0600 and exclusively, as the Go writer does (os.CreateTemp).

Proved by running the real function with the two things that could hide a loose creation
mode taken away: the umask is 0 and chmod / fchmod do nothing. Whatever mode a file ends up
with is then the mode it was created with. Made-up values only.
"""

from __future__ import annotations

import os
import re
import shutil
import stat
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
LIB = ROOT / "scripts/appliance/stack-prepare/lib-stack-prepare.sh"
# Every file the writer produces, sorted (W3-K F-131 added the four content workers' files).
FILES = (
    "cert-rotator.env",
    "dlp-engine.env",
    "dlp-worker.env",
    "keycloak-db.env",
    "keycloak.env",
    "mail-engine.env",
    "mongodb.env",
    "saas-posture-worker.env",
    "sidecar.env",
    "siem-exporter.env",
)

# Runs the program on standard input (the function's embedded Python) with umask 0, chmod and
# fchmod disabled, and every file creation through os.open reported with the mode it got.
PRELUDE = r"""
import os, stat, sys
_real_open = os.open
def _open(path, flags, mode=0o777, *args, **kwargs):
    fd = _real_open(path, flags, mode, *args, **kwargs)
    if flags & os.O_CREAT:
        print("CREATED %s %03o excl=%d" % (os.path.basename(os.fspath(path)), stat.S_IMODE(os.fstat(fd).st_mode), bool(flags & os.O_EXCL)), file=sys.stderr)
    return fd
os.open = _open
os.chmod = lambda *args, **kwargs: None
os.fchmod = lambda *args, **kwargs: None
os.umask(0)
sys.argv = ["-", sys.argv[1]]
exec(compile(sys.stdin.read(), "prep_write_service_secrets", "exec"))
"""


def _function_python(lib: Path) -> str:
    text = lib.read_text(encoding="utf-8")
    body = text[text.index("\nprep_write_service_secrets() {\n") :]
    return body[body.index("<<'PY'") : body.index("\nPY\n")]


def _run_with_loose_umask(tmp_path: Path, lib: Path) -> tuple[subprocess.CompletedProcess, Path]:
    python3 = shutil.which("python3")
    if python3 is None:
        pytest.skip("python3 not installed")
    root = tmp_path / "root"
    root.mkdir()
    (root / ".env").write_text(
        "CERT_ROTATOR_API_TOKEN=fixture-rotator-token\n"
        "AUDIT_CHAIN_SIGNING_KEY='fixture $audit #key'\n"
        "MONGODB_ROOT_PASSWORD=fixture-mongo-pw\n"
        "MONGODB_ROOT_USER=fixture_admin\n"
        "KEYCLOAK_DB_PASSWORD=fixture-db-pw\n"
        "KEYCLOAK_ADMIN_PASSWORD='fixture $admin pw'\n",
        encoding="utf-8",
    )
    prelude = tmp_path / "prelude.py"
    prelude.write_text(PRELUDE, encoding="utf-8")
    # Ruling W9-1 GATE-EXEC: AMASTAN_STACK_PYTHON is test-gated, and (W9-SEC1) the fixed interpreter
    # is /usr/bin/python3, no PATH lookup: the loose-umask wrapper is the fixed one of a library copy.
    fake = tmp_path / "loose-umask-bin" / "python3"
    fake.parent.mkdir()
    fake.write_text(
        "#!/bin/bash\n"
        '[[ "$1" == -I && "$2" == - && $# == 3 ]] || { echo "unexpected arguments: $*" >&2; exit 97; }\n'
        f'exec {python3!r} -I -c "$(<{str(prelude)!r})" "$3"\n',
        encoding="utf-8",
    )
    fake.chmod(0o755)
    fixed = "STACK_PREP_PYTHON=$(prep_test_gated_path AMASTAN_STACK_PYTHON /usr/bin/python3)"
    text = lib.read_text(encoding="utf-8")
    assert text.count(fixed) == 1, "the library's fixed interpreter moved: update this test"
    lib_copy = tmp_path / "lib-stack-prepare.sh"
    lib_copy.write_text(text.replace(fixed, f"STACK_PREP_PYTHON=$(prep_test_gated_path AMASTAN_STACK_PYTHON {fake})"), encoding="utf-8")
    proc = subprocess.run(
        ["bash", "-c", 'set -euo pipefail; umask 0; ROOT=$1; log() { :; }; die() { echo "die: $*" >&2; exit 1; }; '
         'source "$2"; prep_write_service_secrets', "bash", str(root), str(lib_copy)],
        env={**os.environ, "PATH": f"{fake.parent}:{os.environ.get('PATH', '')}"}, capture_output=True, text=True, timeout=60,
    )  # fmt: skip
    return proc, root / "secrets"


def test_the_temporary_file_is_0600_from_its_creation(tmp_path: Path):
    proc, secrets = _run_with_loose_umask(tmp_path, LIB)
    assert proc.returncode == 0, proc.stderr
    assert sorted(p.name for p in secrets.iterdir()) == list(FILES), "a temporary file was left behind"
    # chmod did nothing and the umask is 0: these are the creation modes.
    modes = {p.name: stat.S_IMODE(p.stat().st_mode) for p in secrets.iterdir()}
    assert modes == dict.fromkeys(FILES, 0o600), modes
    # And every file the writer created was 0600 and exclusive the moment it existed.
    created = re.findall(r"(?m)^CREATED (\S+) (\d+) excl=(\d)$", proc.stderr)
    assert len(created) == len(FILES), proc.stderr
    for name, mode, excl in created:
        assert mode == "600" and excl == "1", (name, mode, excl)
        assert re.fullmatch(r"\.tmp-[0-9a-f]{12}-(?:%s)" % "|".join(map(re.escape, FILES)), name), name
    assert "fixture" not in proc.stderr and "fixture" not in proc.stdout, "a value was printed"
    assert "$audit #key" in (secrets / "sidecar.env").read_text(encoding="utf-8")


def test_the_writer_has_no_open_then_chmod_left():
    py = _function_python(LIB)
    assert 'open(tmp, "w"' not in py, "the temporary file would have the umask's mode until the chmod"
    assert "os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)" in py
    # Nothing else in the function opens a file by name: the stack .env is read, and every
    # default line is part of the body written to the 0600 temporary file (W3-K: no append to
    # a file already in place).
    opens = re.findall(r"(?<![.\w])open\(([^\n]*)", py)
    assert len(opens) == 1, opens
    assert opens[0].startswith("env_path,") and '"w"' not in opens[0] and '"a"' not in opens[0], opens
    # And no helper that creates a file with the umask's mode (shutil copies do).
    for loose in ("shutil.copy(", "shutil.copy2", "shutil.copytree", "shutil.copyfile(", "NamedTemporaryFile", "mkstemp"):
        assert loose not in py, loose
