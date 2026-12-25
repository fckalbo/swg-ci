"""W3-K r6: the per-service secrets files, one list everywhere; kept files copied safely.

1. The files the writers produce (bash prep_write_service_secrets, Go ServiceSecretFiles), the
   files the compose files name (`env_file: ./secrets/<name>`), the stubs the test checkout
   gets (scripts/ci/ensure-compose-secret-stubs.sh, tests/scripts/conftest.py) and the files a
   temporary render project gets (scripts/goblin/compose_config_test.py) are the same set.
   W3-K added four files to the writers and the compose files but not to the render project,
   so every render in a temporary project failed on a missing `./secrets/<worker>.env`.
2. A render in a temporary project still fails when one of those files is missing: the
   staging is what makes it pass, `env_file` is not optional.
3. prep_write_service_secrets keeps the unmanaged entries of the previous secrets/ (README,
   notes). It creates each copy exclusively with the entry's own permission bits from the first
   instant (umask 0 and chmod disabled here, so a loose creation would show), never through a
   link, and puts the previous secrets/ back when a copy fails.

Made-up values only; nothing is written in the checkout.
"""

from __future__ import annotations

import ast
import os
import re
import shutil
import stat
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
LIB = ROOT / "scripts/appliance/stack-prepare/lib-stack-prepare.sh"
sys.path.insert(0, str(ROOT / "scripts/goblin"))

import compose_config_test as cct  # noqa: E402


def _bash_writer_files() -> set[str]:
    text = LIB.read_text(encoding="utf-8")
    body = text[text.index("\nprep_write_service_secrets() {\n") :]
    py = body[body.index("<<'PY'") : body.index("\nPY\n")]
    return set(re.findall(r'(?m)^write\(\s*"([a-z0-9-]+\.env)"', py))


def _go_writer_files() -> set[str]:
    go = (ROOT / "appliance-cli/internal/stackenv/service_secrets.go").read_text(encoding="utf-8")
    return set(re.findall(r'(?m)^\t\tName: +"([a-z0-9-]+\.env)",$', go))


def _compose_files() -> set[str]:
    names: set[str] = set()
    for path in sorted(ROOT.glob("*.yml")) + sorted((ROOT / "compose").rglob("*.yml")):
        if "archive" in path.relative_to(ROOT).parts:
            continue
        for line in path.read_text(encoding="utf-8").splitlines():
            code = line.split(" #", 1)[0]
            m = re.match(r"^\s*-\s*(?:path:\s*)?\.?/?secrets/([a-z0-9-]+\.env)\s*$", code)
            if m:
                names.add(m.group(1))
    return names


def _stub_helper_files() -> set[str]:
    text = (ROOT / "scripts/ci/ensure-compose-secret-stubs.sh").read_text(encoding="utf-8")
    m = re.search(r"(?m)^for f in ([^;]+); do$", text)
    assert m, "stub list not found in ensure-compose-secret-stubs.sh"
    return set(m.group(1).split())


def _conftest_stub_files() -> set[str]:
    tree = ast.parse((Path(__file__).resolve().parent / "conftest.py").read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(getattr(t, "id", "") == "COMPOSE_SECRET_STUB_FILES" for t in node.targets):
            return set(ast.literal_eval(node.value))
    raise AssertionError("COMPOSE_SECRET_STUB_FILES not found in tests/scripts/conftest.py")


def test_one_list_of_secrets_files_everywhere():
    writers = _bash_writer_files()
    assert len(writers) == 10, sorted(writers)  # W9-1 R3 (CTO ruling, ledgered): + siem-exporter.env
    assert _go_writer_files() == writers
    assert _compose_files() == writers, sorted(_compose_files() ^ writers)
    assert _stub_helper_files() == writers
    assert _conftest_stub_files() == writers
    assert set(cct.SERVICE_SECRET_FILES) == writers
    assert len(cct.SERVICE_SECRET_FILES) == len(writers), "a duplicate in SERVICE_SECRET_FILES"


@pytest.mark.skipif(not shutil.which("docker"), reason="docker CLI required for compose config")
@pytest.mark.parametrize("missing", ["dlp-engine.env", "mail-engine.env", "sidecar.env"])
def test_a_render_without_one_secrets_file_still_fails(monkeypatch: pytest.MonkeyPatch, missing: str):
    """The Community line renders in a temporary project with every file staged (the other
    tests), and fails, naming the file, when the project lacks one of them."""
    env = cct.build_compose_test_env(fixture_dir=cct.render_goblin_fixture_dir())
    argv = cct.compose_argv_with_env_file(cct.appliance_pack_argv("community", env))
    cfg = cct.run_compose_config_in_temp_project(argv, env)
    assert "sidecar-a" in cfg["services"] and "dlp-engine" in cfg["services"]
    monkeypatch.setattr(cct, "SERVICE_SECRET_FILES", tuple(n for n in cct.SERVICE_SECRET_FILES if n != missing))
    with pytest.raises(Exception) as err:
        cct.run_compose_config_in_temp_project(argv, env)
    assert missing in str(err.value), str(err.value)[-2000:]


# --- unmanaged entries kept from the previous secrets/ -------------------------------------

DOTENV = (
    "CERT_ROTATOR_API_TOKEN=fixture-rotator-token\n"
    "MONGODB_ROOT_PASSWORD=fixture-mongo-pw\n"
    "MONGODB_ROOT_USER=fixture_admin\n"
)

# Runs the function's embedded Python with umask 0 and chmod / fchmod disabled, reporting every
# os.open that creates a file (name, mode it got, exclusive, no-follow).
PRELUDE = r"""
import os, stat, sys
_real_open = os.open
def _open(path, flags, mode=0o777, *args, **kwargs):
    fd = _real_open(path, flags, mode, *args, **kwargs)
    if flags & os.O_CREAT:
        print("CREATED %s %03o excl=%d nofollow=%d" % (os.path.basename(os.fspath(path)),
              stat.S_IMODE(os.fstat(fd).st_mode), bool(flags & os.O_EXCL), bool(flags & os.O_NOFOLLOW)), file=sys.stderr)
    return fd
os.open = _open
os.chmod = lambda *args, **kwargs: None
os.fchmod = lambda *args, **kwargs: None
os.umask(0)
sys.argv = ["-", sys.argv[1]]
exec(compile(sys.stdin.read(), "prep_write_service_secrets", "exec"))
"""


def _run_writer(tmp_path: Path, root: Path) -> subprocess.CompletedProcess:
    python3 = shutil.which("python3")
    if python3 is None:
        pytest.skip("python3 not installed")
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
    text = LIB.read_text(encoding="utf-8")
    assert text.count(fixed) == 1, "the library's fixed interpreter moved: update this test"
    lib_copy = tmp_path / "lib-stack-prepare.sh"
    lib_copy.write_text(text.replace(fixed, f"STACK_PREP_PYTHON=$(prep_test_gated_path AMASTAN_STACK_PYTHON {fake})"), encoding="utf-8")
    return subprocess.run(
        ["bash", "-c", 'set -euo pipefail; umask 0; ROOT=$1; log() { :; }; die() { echo "die: $*" >&2; exit 1; }; '
         'source "$2"; prep_write_service_secrets', "bash", str(root), str(lib_copy)],
        env={**os.environ, "PATH": f"{fake.parent}:{os.environ.get('PATH', '')}"}, capture_output=True, text=True, timeout=60,
    )  # fmt: skip


def _root_with_previous_secrets(tmp_path: Path) -> Path:
    root = tmp_path / "root"
    secrets = root / "secrets"
    (secrets / "notes").mkdir(parents=True)
    (root / ".env").write_text(DOTENV, encoding="utf-8")
    (secrets / "README").write_text("operator readme\n", encoding="utf-8")
    (secrets / "README").chmod(0o644)
    (secrets / "operator-note.txt").write_text("fixture note\n", encoding="utf-8")
    (secrets / "operator-note.txt").chmod(0o600)
    (secrets / "notes" / "inner.txt").write_text("fixture inner\n", encoding="utf-8")
    (secrets / "notes" / "inner.txt").chmod(0o640)
    (secrets / "notes").chmod(0o750)
    (secrets / "link").symlink_to("README")
    (secrets / "sidecar.env").write_text("OLD=fixture-old\n", encoding="utf-8")
    return root


def test_kept_entries_are_created_exclusively_with_their_own_mode(tmp_path: Path):
    root = _root_with_previous_secrets(tmp_path)
    proc = _run_writer(tmp_path, root)
    assert proc.returncode == 0, proc.stderr
    secrets = root / "secrets"
    assert (secrets / "README").read_text(encoding="utf-8") == "operator readme\n"
    assert (secrets / "operator-note.txt").read_text(encoding="utf-8") == "fixture note\n"
    assert (secrets / "notes" / "inner.txt").read_text(encoding="utf-8") == "fixture inner\n"
    assert (secrets / "link").is_symlink() and os.readlink(secrets / "link") == "README"
    # chmod did nothing and the umask is 0: these are the creation modes.
    mode = lambda p: stat.S_IMODE(p.lstat().st_mode)  # noqa: E731
    assert mode(secrets / "README") == 0o644
    assert mode(secrets / "operator-note.txt") == 0o600
    assert mode(secrets / "notes") == 0o750
    assert mode(secrets / "notes" / "inner.txt") == 0o640
    # The managed file was replaced, not kept.
    assert "OLD=" not in (secrets / "sidecar.env").read_text(encoding="utf-8")
    created = {m[0]: m[1:] for m in re.findall(r"(?m)^CREATED (\S+) (\d+) excl=(\d) nofollow=(\d)$", proc.stderr)}
    for name, want in (("README", "644"), ("operator-note.txt", "600"), ("inner.txt", "640")):
        assert created.get(name) == (want, "1", "1"), (name, created.get(name), proc.stderr)
    assert "fixture" not in proc.stderr and "fixture" not in proc.stdout, "a value was printed"
    assert not (root / "secrets.next").exists() and not (root / "secrets.prev").exists()


def test_a_failed_copy_puts_the_previous_secrets_back(tmp_path: Path):
    root = _root_with_previous_secrets(tmp_path)
    os.mkfifo(root / "secrets" / "a-fifo")
    before = sorted(p.name for p in (root / "secrets").iterdir())
    proc = _run_writer(tmp_path, root)
    assert proc.returncode != 0, "a FIFO in secrets/ was copied"
    assert sorted(p.name for p in (root / "secrets").iterdir()) == before
    assert (root / "secrets" / "sidecar.env").read_text(encoding="utf-8") == "OLD=fixture-old\n"
    assert not (root / "secrets.next").exists() and not (root / "secrets.prev").exists()
    assert "fixture" not in proc.stderr and "fixture" not in proc.stdout, "a value was printed"
