"""W2-L re-review round 3: exact SWG_SSO_ENABLED=1 semantics (bash, Go and the sidecar agree),
and one reading of the stack .env (the last line wins, `KEY =1` is present) in bash and Go."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]

# Same table fed to every reader: after trim, only exact "1" is on.
SSO_CASES = (
    ("", False),
    ("0", False),
    ("1", True),
    (" 1 ", True),
    ("true", False),
    ("yes", False),
    ("on", False),
    ("TRUE", False),
    ("2", False),
    ("1 #x", False),
)


def _bash_sso_on(raw: str) -> bool:
    script = r"""
set -euo pipefail
ROOT="$1"
RAW="$2"
# shellcheck source=/dev/null
source "$ROOT/scripts/appliance/lib-sso-enabled.sh"
if amastan_sso_enabled_is_on "$RAW"; then
  echo ON
else
  echo OFF
fi
"""
    proc = subprocess.run(
        ["bash", "-c", script, "_", str(ROOT), raw],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise AssertionError(f"bash helper failed: {proc.stderr}\n{proc.stdout}")
    out = proc.stdout.strip()
    if out == "ON":
        return True
    if out == "OFF":
        return False
    raise AssertionError(f"unexpected bash output {out!r}")


def _sidecar_sso_on(raw: str) -> bool:
    """The sidecar's own reader (sidecar/app/config.py: parse_sso_enabled and the line that feeds
    it from the environment), run on this raw value. The source is taken from the file, not
    imported: importing the sidecar configuration needs its whole environment."""
    src = (ROOT / "sidecar/app/config.py").read_text(encoding="utf-8")
    m = re.search(
        r'^def parse_sso_enabled\(.*\n(?:[ \t]+.*\n|\n)+SWG_SSO_ENABLED, SWG_SSO_UNKNOWN = parse_sso_enabled\(os\.getenv\("SWG_SSO_ENABLED"\)\)$',
        src,
        re.M,
    )
    assert m, "sidecar/app/config.py: parse_sso_enabled and its SWG_SSO_ENABLED line were not found"

    class _Os:
        @staticmethod
        def getenv(key, default=None):
            return {"SWG_SSO_ENABLED": raw}.get(key, default)

    scope: dict = {"os": _Os}
    exec("from __future__ import annotations\n" + m.group(0), scope)  # noqa: S102 - product lines, fixture input
    return scope["SWG_SSO_ENABLED"]


def _go() -> str:
    """The `go` on PATH. Without one the Go half is skipped, with the reason; a gate run
    (AMASTAN_REQUIRE_LIVE=1) fails instead, so that it cannot pass without having run."""
    go = shutil.which("go")
    if go:
        return go
    why = "no `go` on PATH: the Go reader (ParseSSOEnabled) was not run against this table"
    if os.environ.get("AMASTAN_REQUIRE_LIVE") == "1":
        raise AssertionError(f"AMASTAN_REQUIRE_LIVE=1 but {why}")
    pytest.skip(why)


@pytest.mark.parametrize("raw,want_on", SSO_CASES)
def test_sso_enabled_readers_agree(raw: str, want_on: bool):
    """The bash reader and the sidecar answer the same on/off for the same raw value."""
    assert (ROOT / "scripts/appliance/lib-sso-enabled.sh").is_file()

    bash = _bash_sso_on(raw)
    side = _sidecar_sso_on(raw)
    assert bash is want_on, f"bash: {raw!r} -> {bash}, want {want_on}"
    assert side is want_on, f"sidecar rule: {raw!r} -> {side}, want {want_on}"


@pytest.mark.parametrize("raw,want_on", SSO_CASES)
def test_sso_enabled_go_reader_agrees(raw: str, want_on: bool):
    """The Go reader, on the same table (the toolchain is the `go` on PATH, nothing forced)."""
    go = _go()
    env = os.environ.copy()
    env["W2L_SSO_RAW"] = raw
    env["W2L_SSO_WANT"] = "1" if want_on else "0"
    proc = subprocess.run(
        [go, "test", "./internal/stackenv/", "-count=1", "-run", "TestParseSSOEnabledHarness", "-v"],
        cwd=str(ROOT / "appliance-cli"),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"go harness failed for {raw!r}:\n{proc.stdout}\n{proc.stderr}"
    assert "--- PASS: TestParseSSOEnabledHarness" in proc.stdout, f"the harness did not run for {raw!r}:\n{proc.stdout}"


def test_there_is_no_python_copy_of_the_reader():
    """scripts/appliance/sso_enabled.py was a third implementation that no product code
    imported (only this test did). It is gone: the readers are the bash library, the Go
    function and the sidecar's two lines."""
    assert not (ROOT / "scripts/appliance/sso_enabled.py").exists()
    for path in (ROOT / "scripts").rglob("*"):
        if path.is_file() and path.suffix in (".py", ".sh"):
            text = path.read_text(encoding="utf-8", errors="replace")
            assert "import sso_enabled" not in text and "sso_enabled.py" not in text, path


# --- the stack .env: which line counts, what "present" means --------------------------------
# One table for both languages: appliance-cli/internal/stackenv/testdata/sso_dotenv_cases.json.
# The Go half is TestSSODotenvCasesTable (go test ./internal/stackenv/), which reads the same
# file and checks ParseDotenv and EnsureUpgradeDefaults against it.

DOTENV_CASES = json.loads(
    (ROOT / "appliance-cli/internal/stackenv/testdata/sso_dotenv_cases.json").read_text(encoding="utf-8")
)

_DOTENV_READ = r"""
set -euo pipefail
source "$1/scripts/appliance/lib-sso-enabled.sh"
if v="$(amastan_sso_enabled_from_dotenv "$2")"; then
  if amastan_sso_enabled_is_on "$v"; then on=ON; else on=OFF; fi
  printf 'present\n%s\n%s' "$on" "$v"
else
  printf 'absent'
fi
"""

_UPGRADE_DEFAULT = r"""
set -euo pipefail
ROOT=$2
log() { :; }
die() { printf 'DIE %s\n' "$*" >&2; exit 1; }
source "$1/scripts/appliance/lib-sso-enabled.sh"
source "$1/scripts/appliance/stack-prepare/lib-stack-prepare.sh"
prep_ensure_upgrade_defaults
"""


def _bash_dotenv(path: Path) -> tuple[bool, str, bool]:
    proc = subprocess.run(["bash", "-c", _DOTENV_READ, "bash", str(ROOT), str(path)], capture_output=True, text=True, check=False)
    assert proc.returncode == 0, proc.stderr
    if proc.stdout == "absent":
        return False, "", False
    head, on, value = proc.stdout.split("\n", 2)
    assert head == "present" and on in ("ON", "OFF"), proc.stdout
    return True, value, on == "ON"


def test_the_shared_table_has_the_two_cases_the_readers_once_disagreed_on():
    names = {c["name"] for c in DOTENV_CASES}
    assert "two lines, the last one is on" in names and "blank before the equals sign" in names
    by_name = {c["name"]: c for c in DOTENV_CASES}
    assert by_name["two lines, the last one is on"]["dotenv"].count("SWG_SSO_ENABLED=") == 2
    assert "SWG_SSO_ENABLED =1" in by_name["blank before the equals sign"]["dotenv"]


@pytest.mark.parametrize("case", DOTENV_CASES, ids=[c["name"] for c in DOTENV_CASES])
def test_bash_reads_the_dotenv_switch_like_the_go_parser(case: dict, tmp_path: Path):
    env_file = tmp_path / ".env"
    env_file.write_bytes(case["dotenv"].encode("utf-8"))
    present, value, on = _bash_dotenv(env_file)
    assert present is case["present"], case["name"]
    assert value == case["value"], case["name"]
    assert on is case["on"], case["name"]


@pytest.mark.parametrize("case", DOTENV_CASES, ids=[c["name"] for c in DOTENV_CASES])
def test_bash_upgrade_default_is_added_only_when_the_key_is_absent(case: dict, tmp_path: Path):
    """prep_ensure_upgrade_defaults (stack start, the lab deploys): the same "present" as the
    Go verb. A present key is never touched, whatever its value; an absent one becomes 1."""
    env_file = tmp_path / ".env"
    env_file.write_bytes(case["dotenv"].encode("utf-8"))
    for _ in range(2):  # the second run must change nothing either way
        proc = subprocess.run(
            ["bash", "-c", _UPGRADE_DEFAULT, "bash", str(ROOT), str(tmp_path)], capture_output=True, text=True, check=False
        )
        assert proc.returncode == 0, proc.stderr
        present, value, on = _bash_dotenv(env_file)
        if case["present"]:
            assert env_file.read_bytes() == case["dotenv"].encode("utf-8"), "a .env that has the key was changed"
        else:
            assert (present, value, on) == (True, "1", True), case["name"]
            assert env_file.read_text(encoding="utf-8").count("\nSWG_SSO_ENABLED=1\n") == 1, "added more than once"


def test_every_bash_reader_of_the_dotenv_switch_is_the_shared_one():
    """No script reads SWG_SSO_ENABLED out of a .env by itself (sed/grep/awk of the key): the
    three that did took the first line, or missed `KEY =1`. They call the library now."""
    offenders = []
    for top in ("scripts", "packaging"):
        for path in sorted((ROOT / top).rglob("*")):
            if not path.is_file() or path.is_symlink() or path.name == "lib-sso-enabled.sh":
                continue
            if path.suffix not in (".sh", "") or path.stat().st_size > 1_000_000:
                continue
            try:
                text = path.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                continue
            for n, line in enumerate(text.splitlines(), 1):
                code = line.split("#", 1)[0]
                if re.search(r"\b(sed|grep|awk|cut)\b[^|;]*SWG_SSO_ENABLED", code):
                    offenders.append(f"{path.relative_to(ROOT)}:{n}: {line.strip()}")
    assert not offenders, offenders
    for rel in (
        "scripts/release/lib-community-compose.sh",
        "scripts/appliance/lib-modules.sh",
        "packaging/image/files/amastan-stack-up",
        "scripts/appliance/stack-prepare/lib-stack-prepare.sh",
        "scripts/goblin/render-appliance-env.sh",
    ):
        text = (ROOT / rel).read_text(encoding="utf-8")
        assert "amastan_sso_enabled_resolve" in text or "amastan_sso_enabled_from_dotenv" in text, rel


def test_upgrade_defaults_leave_empty_sso_line_alone():
    """SWG_SSO_ENABLED= (present, empty) must not be minted to 1 (Go + bash)."""
    prep = (ROOT / "scripts/appliance/stack-prepare/lib-stack-prepare.sh").read_text(encoding="utf-8")
    assert "SWG_SSO_ENABLED=" in prep
    go = (ROOT / "appliance-cli/internal/stackenv/upgrade_defaults.go").read_text(encoding="utf-8")
    assert 'k == "SWG_SSO_ENABLED"' in go
    assert "present" in go


def test_community_http_does_not_bake_oidc_authority():
    text = (ROOT / "compose/community/appliance-services.yml").read_text(encoding="utf-8")
    assert "VITE_OIDC_AUTHORITY: http://" not in text
    assert 'VITE_OIDC_AUTHORITY: ""' in text or "VITE_OIDC_AUTHORITY=" in text


def test_stack_up_uses_shared_sso_helper_and_clears_leftovers_when_off():
    text = (ROOT / "packaging/image/files/amastan-stack-up").read_text(encoding="utf-8")
    assert "lib-sso-enabled.sh" in text
    assert "amastan_sso_enabled_is_on" in text
    # Leftover removal must run whenever SSO is not on (not only when exactly 0).
    assert "amastan_sso_enabled_is_on" in text.split("remove_keycloak_leftover")[1][:800]
