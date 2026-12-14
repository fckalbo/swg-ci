"""scripts/ops/ensure-cert-rotator-token.sh and ensure-dlp-engine-token.sh: the token is never
on a command line.

Arguments and environments of processes can be read by other users of the host (`ps`,
/proc/<pid>/cmdline, /proc/<pid>/environ). The first versions replaced the token in `.env` with
`sed 's/^KEY=.*/KEY=<token>/'`: the token was an argument of sed.

Each script runs here against a temporary directory with PATH holding nothing but recording
wrappers: every program it starts logs its arguments and its exported environment, then runs
the real tool. A program that is not wrapped cannot be started at all, so nothing escapes the
recording. Made-up tokens only.
"""

from __future__ import annotations

import re
import shutil
import stat
import subprocess
from dataclasses import dataclass
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
OPS = ROOT / "scripts/ops"
LIB = "lib-dotenv-token.sh"
BASH = shutil.which("bash")


@dataclass(frozen=True)
class Script:
    name: str
    key: str
    placeholder: str
    mirrors_to: str | None  # secrets file the token is copied to, relative to the root


ROTATOR = Script("ensure-cert-rotator-token.sh", "CERT_ROTATOR_API_TOKEN", "lab-cert-rotator-token", "secrets/cert-rotator.env")
DLP = Script("ensure-dlp-engine-token.sh", "DLP_ENGINE_INTERNAL_TOKEN", "lab-dlp-engine-token", None)
SCRIPTS = [pytest.param(ROTATOR, id="cert-rotator"), pytest.param(DLP, id="dlp-engine")]

# Everything a shell script of this kind may start. Wrapped when the host has it.
TOOLS = (
    "sed", "grep", "egrep", "awk", "tail", "head", "tr", "cut", "cat", "tee", "sort", "wc",
    "mv", "cp", "rm", "ln", "install", "chmod", "chown", "mktemp", "touch", "mkdir", "dirname",
    "basename", "readlink", "realpath", "env", "printf", "echo", "date", "xargs", "sh",
    "openssl", "python3", "python", "perl", "base64", "od", "xxd", "dd",
)  # fmt: skip

STRONG = "fixture0123456789abcdef0123456789abcdef0123456789abcdef"
AWKWARD = 'fixture$tok #en with space "dq" \\b 0123456789abcdef0123456789'


class Harness:
    def __init__(self, tmp: Path, script: Script = ROTATOR, without: tuple[str, ...] = ()) -> None:
        self.spec = script
        self.key = script.key
        self.work = tmp / "work"
        (self.work / "scripts/ops").mkdir(parents=True)
        for name in (script.name, LIB):
            shutil.copy(OPS / name, self.work / "scripts/ops" / name)
        self.script = self.work / "scripts/ops" / script.name
        self.env_file = self.work / ".env"
        self.secret_file = self.work / script.mirrors_to if script.mirrors_to else None
        self.log = tmp / "started-programs.log"
        self.log.write_text("", encoding="utf-8")
        self.bin = tmp / "wrappers"
        self.bin.mkdir()
        for tool in TOOLS:
            real = shutil.which(tool)
            if real is None or tool in without:
                continue
            wrapper = self.bin / tool
            wrapper.write_text(
                f"#!{BASH}\n"
                "{\n"
                f"  printf 'ARGV %s' {tool!r}\n"
                "  for a in \"$@\"; do printf ' [%s]' \"$a\"; done\n"
                "  printf '\\nENV\\n'\n"
                "  export -p\n"
                f"}} >>{str(self.log)!r}\n"
                f"exec {real!r} \"$@\"\n",
                encoding="utf-8",
            )
            wrapper.chmod(0o755)

    def run(self, script: Path | None = None, *args: str) -> subprocess.CompletedProcess:
        env = {"PATH": str(self.bin), "HOME": str(self.work), "LC_ALL": "C"}
        return subprocess.run(
            [BASH, str(script or self.script), *args], env=env, cwd=self.work, capture_output=True, text=True, timeout=60
        )

    def started(self) -> str:
        return self.log.read_text(encoding="utf-8")

    def programs(self) -> list[str]:
        return re.findall(r"(?m)^ARGV (\S+)", self.started())

    def token_in_dotenv(self) -> str:
        lines = [line for line in self.env_file.read_text(encoding="utf-8").splitlines() if line.startswith(f"{self.key}=")]
        assert len(lines) == 1, f"{len(lines)} {self.key} lines in the .env"
        value = lines[0].split("=", 1)[1]
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        return value

    def assert_mirrored(self, line: str) -> None:
        """The secrets file (when the script has one) holds exactly this line, mode 0600."""
        if self.secret_file is None:
            assert not (self.work / "secrets").exists(), "this script has no secrets file to write"
            return
        assert self.secret_file.read_text(encoding="utf-8") == line + "\n"
        assert _mode(self.secret_file) == 0o600


def _assert_never_shown(h: Harness, proc: subprocess.CompletedProcess, token: str) -> None:
    assert token and len(token) >= 32
    started = h.started()
    assert h.programs(), "no program was recorded: the wrappers were not used"
    # Looked for in pieces too: a program given half of it would still have been given it.
    for piece in {token, token[:16], token[-16:]}:
        assert piece not in started, "the token is in the arguments or the environment of a program the script started"
        assert piece not in proc.stdout and piece not in proc.stderr, "the script printed the token"


def _mode(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


def test_the_recorder_sees_a_token_on_a_command_line(tmp_path: Path):
    """What this module would have caught: the old `sed` replacement, run in the same harness."""
    harness = Harness(tmp_path)
    old = harness.work / "old-write.sh"
    old.write_text(
        "set -euo pipefail\n"
        f"token={STRONG}\n"
        "printf 'CERT_ROTATOR_API_TOKEN=change-me\\n' >.env\n"
        "sed 's/^CERT_ROTATOR_API_TOKEN=.*/CERT_ROTATOR_API_TOKEN='\"${token}\"'/' .env >.env.new\n",
        encoding="utf-8",
    )
    proc = harness.run(old)
    assert proc.returncode == 0, proc.stderr
    assert "sed" in harness.programs()
    assert STRONG in harness.started()
    # And an exported variable is seen as well.
    exported = harness.work / "exported.sh"
    exported.write_text(f"export LEAK={STRONG[::-1]}\nmkdir -p x\n", encoding="utf-8")
    harness.run(exported)
    assert STRONG[::-1] in harness.started()


@pytest.mark.parametrize("script", SCRIPTS)
def test_a_new_token_is_generated_without_showing_it(tmp_path: Path, script: Script):
    harness = Harness(tmp_path, script)
    proc = harness.run()
    assert proc.returncode == 0, proc.stderr
    token = harness.token_in_dotenv()
    assert re.fullmatch(r"[0-9a-f]{64}", token)
    assert "openssl" in harness.programs()
    _assert_never_shown(harness, proc, token)
    assert harness.env_file.read_text(encoding="utf-8") == f"{script.key}={token}\n"
    assert _mode(harness.env_file) == 0o600
    harness.assert_mirrored(f"{script.key}={token}")
    assert "generated token" in proc.stdout
    leftovers = [p.name for p in harness.work.iterdir() if p.name.startswith(".env.")]
    if harness.secret_file is not None:
        leftovers += [p.name for p in harness.secret_file.parent.iterdir() if p != harness.secret_file]
    assert not leftovers, leftovers


@pytest.mark.parametrize("script", SCRIPTS)
def test_python_is_the_fallback_generator_and_does_not_show_it_either(tmp_path: Path, script: Script):
    harness = Harness(tmp_path, script, without=("openssl",))
    proc = harness.run()
    assert proc.returncode == 0, proc.stderr
    token = harness.token_in_dotenv()
    assert re.fullmatch(r"[0-9a-f]{64}", token)
    assert "openssl" not in harness.programs() and "python3" in harness.programs()
    _assert_never_shown(harness, proc, token)


@pytest.mark.parametrize("script", SCRIPTS)
@pytest.mark.parametrize("weak", ["change-me", "__PLACEHOLDER__", "short", "'<placeholder>'", ""])
def test_a_weak_token_is_replaced_without_showing_the_new_one(tmp_path: Path, script: Script, weak: str):
    """The path that used `sed` with the token as an argument."""
    harness = Harness(tmp_path, script)
    weak = weak.replace("<placeholder>", script.placeholder)
    before = (
        "# stack secrets (made-up values)\n"
        "REDIS_PASSWORD='fixture keep $this #as it is'\n"
        f"{script.key}={weak}\n"
        "ADMIN_PASSWORD_HASH='$2a$12$fixturefixturefixturefi'\n"
        "LAST_LINE_WITHOUT_NEWLINE=fixture\\back"
    )
    harness.env_file.write_text(before, encoding="utf-8")
    harness.env_file.chmod(0o644)
    proc = harness.run()
    assert proc.returncode == 0, proc.stderr
    token = harness.token_in_dotenv()
    assert re.fullmatch(r"[0-9a-f]{64}", token)
    _assert_never_shown(harness, proc, token)
    # Every other line is kept byte for byte, in place.
    assert harness.env_file.read_text(encoding="utf-8") == before.replace(f"{script.key}={weak}", f"{script.key}={token}") + "\n"
    assert _mode(harness.env_file) == 0o600
    harness.assert_mirrored(f"{script.key}={token}")
    assert ("replaced weak" in proc.stdout) == (weak != "")


@pytest.mark.parametrize("script", SCRIPTS)
def test_every_line_that_sets_the_key_is_replaced(tmp_path: Path, script: Script):
    harness = Harness(tmp_path, script)
    harness.env_file.write_text(f"{script.key}=change-me\nOTHER=1\n  {script.key} = \"short\"  \n", encoding="utf-8")
    proc = harness.run()
    assert proc.returncode == 0, proc.stderr
    lines = harness.env_file.read_text(encoding="utf-8").splitlines()
    assert lines[1] == "OTHER=1" and lines[0] == lines[2] and lines[0].startswith(f"{script.key}=")
    token = lines[0].split("=", 1)[1]
    _assert_never_shown(harness, proc, token)
    harness.assert_mirrored(f"{script.key}={token}")


@pytest.mark.parametrize("script", SCRIPTS)
@pytest.mark.parametrize("line", ["{key}={v}", "{key}='{v}'", '{key}="{v}"', "  {key} = {v}  ", "{key}='{awkward}'"])
def test_a_strong_token_is_kept_without_showing_it(tmp_path: Path, script: Script, line: str):
    harness = Harness(tmp_path, script)
    token = AWKWARD if "{awkward}" in line else STRONG
    before = "OTHER=1\n" + line.format(key=script.key, v=STRONG, awkward=AWKWARD) + "\n"
    harness.env_file.write_text(before, encoding="utf-8")
    proc = harness.run()
    assert proc.returncode == 0, proc.stderr
    _assert_never_shown(harness, proc, token)
    assert harness.env_file.read_text(encoding="utf-8") == before, "a strong token must not be rewritten"
    assert "kept existing value" in proc.stdout
    # Mirrored by the rule of prep_write_service_secrets and the Go writer: bare only for
    # [A-Za-z0-9_./:@%+=,-]*, single-quoted otherwise (compose keeps that literally).
    harness.assert_mirrored(f"{script.key}='{AWKWARD}'" if token == AWKWARD else f"{script.key}={STRONG}")


def test_a_value_that_cannot_be_quoted_is_refused_and_named_by_key_only(tmp_path: Path):
    harness = Harness(tmp_path, ROTATOR)
    bad = "fixture-it's-0123456789abcdef0123456789abcdef"
    harness.env_file.write_text(f'{ROTATOR.key}="{bad}"\n', encoding="utf-8")
    proc = harness.run()
    assert proc.returncode != 0
    assert ROTATOR.key in proc.stderr and "single quote" in proc.stderr
    assert "fixture-it" not in proc.stderr and "fixture-it" not in proc.stdout
    assert bad not in harness.started() and "fixture-it" not in harness.started()
    assert not harness.secret_file.exists()


def test_the_rotator_script_matches_the_stack_prepare_writer_byte_for_byte(tmp_path: Path):
    """secrets/cert-rotator.env has two writers on a lab box: this script, then stack-prepare.
    Both give the same file for the same .env."""
    if shutil.which("python3") is None:
        pytest.skip("python3 not installed")
    lib = ROOT / "scripts/appliance/stack-prepare/lib-stack-prepare.sh"
    for i, value in enumerate([STRONG, AWKWARD, "fixture+/=_-.:@%,0123456789abcdef0123456789abcdef"]):
        harness = Harness(tmp_path / f"case{i}", ROTATOR)
        harness.env_file.write_text(f"{ROTATOR.key}='{value}'\n", encoding="utf-8")
        proc = harness.run()
        assert proc.returncode == 0, proc.stderr
        from_script = harness.secret_file.read_bytes()
        prepare = subprocess.run(
            [BASH, "-c", 'set -euo pipefail; ROOT=$1; log() { :; }; die() { echo "die: $*" >&2; exit 1; }; source "$2"; '
             "prep_write_service_secrets", "bash", str(harness.work), str(lib)],
            capture_output=True, text=True, timeout=60,
        )  # fmt: skip
        assert prepare.returncode == 0, prepare.stderr
        assert harness.secret_file.read_bytes() == from_script


def test_no_token_script_hands_a_variable_to_a_text_tool():
    """Static twin: neither script, nor their library, names a variable in the arguments of a
    text tool, or exports one (the recorder above proves it for the paths it runs; this covers
    the text)."""
    for name in (ROTATOR.name, DLP.name, LIB):
        code = [line for line in (OPS / name).read_text(encoding="utf-8").splitlines() if not line.lstrip().startswith("#")]
        hits = [line.strip() for line in code if re.search(r"(?:^\s*|[|;&(]\s*)(?:sed|awk|grep|perl|tr|cut|tee)\b[^|\n]*\$", line)]
        assert not hits, (name, hits)
        assert not [line for line in code if re.search(r"^\s*export\b", line)], (name, "nothing is exported")
