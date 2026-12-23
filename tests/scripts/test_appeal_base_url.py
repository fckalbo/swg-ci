"""Where the block page's forms post on an appliance (scripts/appliance/stack-prepare/appeal-base.py).

A staff browser never sends a loopback address to its proxy, so the appeal address of an
appliance is the data address unless the admin set a usable one. These are the rule's unit
tests; the compose renders are in test_appeal_base_compose.py, the sidecar's side (the same
rule, its start warning) in sidecar/tests/test_appeal_base_address.py.

The rule has two implementations (this helper and sidecar/app/appeal_base.py) and one table,
sidecar/tests/fixtures/appeal_base_cases.json: both tests read it, and the rule's text is
compared here.
"""

from __future__ import annotations

import importlib.util
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
HELPER = ROOT / "scripts/appliance/stack-prepare/appeal-base.py"
SIDECAR_RULE = ROOT / "sidecar/app/appeal_base.py"
LIB = ROOT / "scripts/appliance/stack-prepare/lib-stack-prepare.sh"
TABLE = json.loads((ROOT / "sidecar/tests/fixtures/appeal_base_cases.json").read_text(encoding="utf-8"))
CASES = TABLE["cases"]
DATA = TABLE["data"]    # TEST-NET-1: a data address that is nobody's
MGMT = TABLE["mgmt"]
assert (DATA, MGMT) == ("192.0.2.10", "192.0.2.11")
ONE_LINE = re.compile(r"appeal-base/1 (explicit|derived|replaced|unknown) ([a-z0-9]+|-) (http://[0-9.]+|-) ([a-z0-9._:\[\]-]+|-)")


def _load():
    spec = importlib.util.spec_from_file_location("appeal_base_helper", HELPER)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


helper = _load()


def _addresses(case: dict) -> tuple[str, str]:
    return case.get("data", DATA), case.get("mgmt", MGMT)


def _reason(case: dict) -> str:
    return "" if case["verdict"] == "usable" else case["verdict"]


def _printable(text: str) -> bool:
    return all(c == "\n" or 0x20 <= ord(c) < 0x7F for c in text)


# ---- the rule: one table, one text

def test_the_table_names_every_reason_of_the_rule():
    verdicts = {case["verdict"] for case in CASES}
    assert verdicts == {"usable", *helper.REASONS}
    assert len({case["name"] for case in CASES}) == len(CASES)
    # The independent review's probes, by value.
    values = {case["value"] for case in CASES}
    assert {"http://127.1", "http://127.0.1", "http://0", "http://2130706433", "http://0x7f.0.0.1",
            "http://192.0.2.10/path", "http://gw.example.com\nexport EVIL=1", f"http://{MGMT}",
            "http://[2001:db8::1]"} <= values  # fmt: skip


@pytest.mark.parametrize("case", CASES, ids=[case["name"] for case in CASES])
def test_the_rule_gives_the_tables_verdict(case):
    data, mgmt = _addresses(case)
    assert helper.unusable(case["value"], data, mgmt) == _reason(case)


@pytest.mark.parametrize("case", CASES, ids=[case["name"] for case in CASES])
def test_the_stack_start_keeps_a_usable_value_and_replaces_every_other(case):
    data, mgmt = _addresses(case)
    value = case["value"]
    got = helper.decide(value, data, mgmt)
    if case["verdict"] == "usable":
        assert got == ("explicit", value.strip().rstrip("/"))
    elif not helper.data_address(data):
        assert got == ("unknown", value.strip().rstrip("/"))
    elif case["verdict"] == "empty":
        assert got == ("derived", f"http://{data}")
    else:
        assert got == ("replaced", f"http://{data}")


def test_the_rule_is_the_same_text_in_the_stack_start_helper_and_the_sidecar():
    def rule(path: Path) -> str:
        text = path.read_text(encoding="utf-8")
        begin, end = text.index("# ---- the rule: BEGIN"), text.index("# ---- the rule: END")
        assert begin < end
        return text[begin:end]

    assert rule(HELPER) == rule(SIDECAR_RULE)
    assert "def unusable(" in rule(HELPER) and "def host_verdict(" in rule(HELPER)


def test_the_management_address_is_never_the_exemption_host():
    """The roles stay apart: the filter must not pass POST /appeal for the management address, whether
    it comes from APPEAL_BYPASS_HOST or from the appeal base, in any spelling."""
    for spelled in (MGMT, f"{MGMT}:80", f"{MGMT}.", "3221225995", "0xc000020b", f"::ffff:{MGMT}", f"[::ffff:{MGMT}]"):
        assert helper.is_management_host(spelled, DATA, MGMT), spelled
        assert helper.bypass_host(f"http://{DATA}", spelled, DATA, MGMT) == DATA, spelled
    assert helper.bypass_host(f"http://{MGMT}", "", DATA, MGMT) == "127.0.0.1"
    assert helper.bypass_host(f"http://{MGMT}", MGMT, DATA, MGMT) == "127.0.0.1"
    # Not the management address: the data address, a name, and the same address when it is not
    # known as the management one or is the data address too.
    for host in (DATA, "gw.example.com", "198.51.100.7"):
        assert not helper.is_management_host(host, DATA, MGMT), host
    assert helper.bypass_host(f"http://{MGMT}", "", DATA, "") == MGMT
    assert helper.bypass_host(f"http://{MGMT}", "", MGMT, MGMT) == MGMT


# ---- the decision

def test_not_set_gives_the_data_address():
    assert helper.decide("", DATA) == ("derived", f"http://{DATA}")
    assert helper.decide("   ", DATA) == ("derived", f"http://{DATA}")


@pytest.mark.parametrize(
    "explicit",
    [
        "https://swg-gw.corp.example.com",          # the public gateway name of the old comments
        "https://swg-gw.corp.example.com:8443",
        "http://gateway.example.test",
        "http://198.51.100.7",                      # another address the admin chose: not ours to judge
        f"http://{DATA}",
    ],
)
def test_an_explicit_usable_value_is_kept(explicit):
    assert helper.decide(explicit, DATA) == ("explicit", explicit)
    # ... whatever the data address is, and also when there is none.
    assert helper.decide(explicit, "") == ("explicit", explicit)


def test_an_explicit_value_loses_only_its_trailing_slash():
    assert helper.decide("https://gw.example.com/", DATA) == ("explicit", "https://gw.example.com")


@pytest.mark.parametrize(
    "loopback",
    [
        "http://127.0.0.1",          # the old compose default of the appliance sidecars
        "http://127.0.0.1:8080",     # the developer single-profile default
        "http://127.8.9.10",
        "http://localhost",
        "http://LOCALHOST:8080/",
        "https://app.localhost",
        "http://[::1]",
        "http://0.0.0.0",
        "127.0.0.1",                 # no scheme: no host a form can post to
        "gateway.example.com",       # the same: the form's action would be a relative path
        "ftp://gateway.example.com",
        "http://",
    ],
)
def test_a_loopback_or_hostless_value_is_replaced_on_an_appliance(loopback):
    assert helper.decide(loopback, DATA) == ("replaced", f"http://{DATA}")


@pytest.mark.parametrize("data", ["", "127.0.0.1", "0.0.0.0", "not-an-address", "2001:db8::1", "192.0.2.10/24"])
def test_without_a_usable_data_address_nothing_is_invented(data):
    assert helper.decide("", data) == ("unknown", "")
    assert helper.decide("http://127.0.0.1", data) == ("unknown", "http://127.0.0.1")


def test_the_exemption_host_is_the_base_host_unless_set():
    assert helper.bypass_host(f"http://{DATA}") == DATA
    assert helper.bypass_host("https://Swg-GW.corp.example.com:8443") == "swg-gw.corp.example.com"
    assert helper.bypass_host(f"http://{DATA}", " GW.Example.Com ") == "gw.example.com"
    assert helper.bypass_host("") == "127.0.0.1"


def test_resolve_reads_the_environment_before_the_stack_dotenv():
    dotenv = {"APPEAL_BASE_URL": "https://from-dotenv.example.com", "SWG_DATA_IP": "192.0.2.99"}
    assert helper.resolve({}, dotenv) == ("explicit", "https://from-dotenv.example.com", "from-dotenv.example.com")
    env = {"APPEAL_BASE_URL": "http://127.0.0.1", "SWG_DATA_IP": DATA}
    # runtime.env (the environment) wins for both keys, as compose reads them.
    assert helper.resolve(env, dotenv) == ("replaced", f"http://{DATA}", DATA)
    # The data address changed through runtime-set: the .env still holds the old one.
    assert helper.resolve({"SWG_DATA_IP": DATA}, {"SWG_DATA_IP": "192.0.2.99"}) == ("derived", f"http://{DATA}", DATA)
    # APPEAL_BYPASS_HOST reaches the sidecars from the .env only (env_file), never from the shell.
    assert helper.resolve({"APPEAL_BYPASS_HOST": "shell.example.com", "SWG_DATA_IP": DATA}, {})[2] == DATA
    assert helper.resolve({"SWG_DATA_IP": DATA}, {"APPEAL_BYPASS_HOST": "gw.example.com"})[2] == "gw.example.com"
    # The management address: the environment's, else the .env's; an appeal base on it is replaced.
    assert helper.resolve({"SWG_DATA_IP": DATA, "SWG_MGMT_IP": MGMT}, {"APPEAL_BASE_URL": f"http://{MGMT}"}) == (
        "replaced", f"http://{DATA}", DATA)  # fmt: skip
    assert helper.resolve({}, {"APPEAL_BASE_URL": f"http://{MGMT}", "SWG_DATA_IP": DATA, "SWG_MGMT_IP": MGMT}) == (
        "replaced", f"http://{DATA}", DATA)  # fmt: skip


def test_read_dotenv_as_setup_writes_it(tmp_path):
    env = tmp_path / ".env"
    env.write_text(
        "# comment\nSWG_DATA_IP='192.0.2.99'\nAPPEAL_BASE_URL=\"https://gw.example.com\"\n"
        "OTHER=x=y\nSWG_DATA_IP='192.0.2.10'\n\nnot a line\n",
        encoding="utf-8",
    )
    got = helper.read_dotenv(str(env))
    assert got["SWG_DATA_IP"] == DATA                      # the last line wins
    assert got["APPEAL_BASE_URL"] == "https://gw.example.com"
    assert got["OTHER"] == "x=y"
    assert helper.read_dotenv(str(tmp_path / "missing")) == {}


def test_read_dotenv_reads_a_byte_that_is_not_utf8_as_a_replacement_character(tmp_path):
    env = tmp_path / ".env"
    env.write_bytes(b"NOTE='caf\xe9'\nSWG_DATA_IP='192.0.2.10'\nAPPEAL_BASE_URL='http://gw\xff.example.com'\n")
    got = helper.read_dotenv(str(env))
    assert got["SWG_DATA_IP"] == DATA
    assert got["APPEAL_BASE_URL"] == "http://gw�.example.com"
    assert helper.unusable(got["APPEAL_BASE_URL"], DATA, MGMT) == "host"


# ---- the hand-over to the stack start: one line

def _cli(tmp_path, dotenv: str | bytes, **env: str) -> subprocess.CompletedProcess:
    path = tmp_path / ".env"
    path.write_bytes(dotenv if isinstance(dotenv, bytes) else dotenv.encode("utf-8"))
    clean = {k: v for k, v in os.environ.items()
             if k not in ("APPEAL_BASE_URL", "APPEAL_BYPASS_HOST", "SWG_DATA_IP", "SWG_MGMT_IP")}  # fmt: skip
    return subprocess.run([sys.executable, "-I", str(HELPER), "resolve", str(path)],
                          env={**clean, **env}, capture_output=True, text=True, timeout=30)  # fmt: skip


def test_cli_prints_why_reason_base_and_host_on_one_line(tmp_path):
    proc = _cli(tmp_path, f"SWG_DATA_IP='{DATA}'\n")
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout == f"appeal-base/1 derived - http://{DATA} {DATA}\n"
    proc = _cli(tmp_path, "", APPEAL_BASE_URL="http://127.0.0.1")
    assert proc.stdout == "appeal-base/1 unknown loopback - 127.0.0.1\n"
    proc = _cli(tmp_path, f"SWG_DATA_IP='{DATA}'\nAPPEAL_BASE_URL='https://GW.example.com:8443/'\n")
    assert proc.stdout == "appeal-base/1 explicit - - gw.example.com\n"
    proc = _cli(tmp_path, f"SWG_DATA_IP='{DATA}'\nSWG_MGMT_IP='{MGMT}'\nAPPEAL_BASE_URL='http://{MGMT}'\n")
    assert proc.stdout == f"appeal-base/1 replaced management http://{DATA} {DATA}\n"
    assert subprocess.run([sys.executable, "-I", str(HELPER)], capture_output=True, timeout=30).returncode == 1


def test_the_handover_is_one_line_of_plain_fields_for_every_value_of_the_table():
    """No value can split the line the stack start reads, add a line or put a blank in a field."""
    for case in CASES:
        data, mgmt = _addresses(case)
        for route in ("environment", "dotenv"):
            settings = {"APPEAL_BASE_URL": case["value"], "SWG_DATA_IP": data, "SWG_MGMT_IP": mgmt}
            line = helper.handover(settings, {}) if route == "environment" else helper.handover({}, settings)
            assert ONE_LINE.fullmatch(line), (case["name"], route, line)
        # ... nor can the exemption host an admin wrote in the .env.
        for junk in ("gw.example.com\nexport EVIL=1", "a b", "$(reboot)", "gw.example.com\x00", "\t"):
            line = helper.handover({"SWG_DATA_IP": data}, {"APPEAL_BASE_URL": case["value"], "APPEAL_BYPASS_HOST": junk})
            assert ONE_LINE.fullmatch(line), (case["name"], junk, line)


def test_cli_a_line_break_in_the_value_cannot_add_a_line(tmp_path):
    proc = _cli(tmp_path, "", APPEAL_BASE_URL="http://gw.example.com\nexport EVIL=1", SWG_DATA_IP=DATA)
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout == f"appeal-base/1 replaced control http://{DATA} {DATA}\n"


def test_cli_a_byte_that_is_not_utf8_in_the_dotenv_is_not_an_error(tmp_path):
    # In a line that has nothing to do with appeals: this step goes on as if it were not there.
    proc = _cli(tmp_path, b"NOTE='caf\xe9'\nSWG_DATA_IP='192.0.2.10'\n")
    assert (proc.returncode, proc.stdout) == (0, f"appeal-base/1 derived - http://{DATA} {DATA}\n"), proc.stderr
    # In the appeal line: that value is not usable, like any other broken one.
    proc = _cli(tmp_path, b"SWG_DATA_IP='192.0.2.10'\nAPPEAL_BASE_URL='http://gw\xff.example.com'\n")
    assert (proc.returncode, proc.stdout) == (0, f"appeal-base/1 replaced host http://{DATA} {DATA}\n"), proc.stderr
    # In the data address: there is none, today's warning path.
    proc = _cli(tmp_path, b"SWG_DATA_IP='192.0.2.\xff10'\n")
    assert (proc.returncode, proc.stdout) == (0, "appeal-base/1 unknown - - 127.0.0.1\n"), proc.stderr


# ---- the stack start step (lib-stack-prepare.sh prep_appeal_base_url), with the real helper

def _prep(tmp_path, dotenv: str | bytes, *, helper_dir: Path = HELPER.parent, runtime: str = "", **env: str) -> tuple[str, str]:
    """(what the step exports and wants, its log) for a stack .env and a start environment.
    runtime: lines of runtime.env, read as amastan-stack-up reads it (sourced, not exported)."""
    root = tmp_path / "root"
    root.mkdir(exist_ok=True)
    (root / ".env").write_bytes(dotenv if isinstance(dotenv, bytes) else dotenv.encode("utf-8"))
    (root / "runtime.env").write_text(runtime, encoding="utf-8")
    script = (
        'set -euo pipefail; ROOT=$1; log() { echo "log: $*" >&2; }; die() { echo "die: $*" >&2; exit 1; }; '
        'source "$3"; source "$2"; prep_appeal_base_url; '
        'echo "base=${APPEAL_BASE_URL-<unset>} host=$PREP_APPEAL_HOST_WANTED"; '
        # What a compose call of this start sees: an exported variable, or nothing.
        "echo \"child=$(bash -c 'echo ${APPEAL_BASE_URL-<unset>}')\""
    )
    clean = {k: v for k, v in os.environ.items()
             if k not in ("APPEAL_BASE_URL", "APPEAL_BYPASS_HOST", "SWG_DATA_IP", "SWG_MGMT_IP")}  # fmt: skip
    # The tree under test holds a stack .env and the helper where an appliance has it, under the stack
    # root (ruling W9-1 GATE-EXEC: AMASTAN_STACK_PREPARE_DIR is test-gated; the library uses the fixed place).
    helpers = root / "scripts/appliance/stack-prepare"
    helpers.parent.mkdir(parents=True, exist_ok=True)
    if helpers.is_symlink():
        helpers.unlink()
    helpers.symlink_to(helper_dir)
    clean.pop("AMASTAN_STACK_PREPARE_DIR", None)
    proc = subprocess.run(["bash", "-c", script, "bash", str(root), str(LIB), str(root / "runtime.env")],
                          env={**clean, **env}, capture_output=True, text=True, timeout=60)  # fmt: skip
    assert proc.returncode == 0, proc.stderr
    return proc.stdout, proc.stderr


def test_stack_start_exports_the_data_address_when_nothing_is_set(tmp_path):
    out, log = _prep(tmp_path, "REDIS_PASSWORD='x'\n", SWG_DATA_IP=DATA)
    assert out.splitlines() == [f"base=http://{DATA} host={DATA}", f"child=http://{DATA}"]
    assert log.count("log:") == 1 and f"block page appeals post to http://{DATA}" in log


def test_stack_start_replaces_a_loopback_value_with_one_log_line(tmp_path):
    out, log = _prep(tmp_path, "APPEAL_BASE_URL='http://127.0.0.1'\n", SWG_DATA_IP=DATA)
    assert out.splitlines() == [f"base=http://{DATA} host={DATA}", f"child=http://{DATA}"]
    assert log.count("log:") == 1
    assert "APPEAL_BASE_URL is a loopback address" in log and f"using http://{DATA} (the data address)" in log


def test_stack_start_keeps_an_explicit_gateway_and_says_nothing(tmp_path):
    out, log = _prep(tmp_path, "APPEAL_BASE_URL='https://swg-gw.corp.example.com'\n", SWG_DATA_IP=DATA)
    # Not exported: compose reads the admin's own line from the stack .env.
    assert out.splitlines() == ["base=<unset> host=swg-gw.corp.example.com", "child=<unset>"]
    assert log == ""


def test_stack_start_follows_a_changed_data_address(tmp_path):
    # runtime-set changed SWG_DATA_IP in runtime.env (the environment); the .env has the old one.
    out, _ = _prep(tmp_path, "SWG_DATA_IP='192.0.2.99'\n", SWG_DATA_IP=DATA)
    assert out.splitlines()[0] == f"base=http://{DATA} host={DATA}"
    # No runtime.env value in the environment (a start by hand): the .env one.
    out, _ = _prep(tmp_path, "SWG_DATA_IP='192.0.2.99'\n")
    assert out.splitlines()[0] == "base=http://192.0.2.99 host=192.0.2.99"


def test_stack_start_warns_when_there_is_no_data_address(tmp_path):
    out, log = _prep(tmp_path, "")
    assert out.splitlines() == ["base=<unset> host=127.0.0.1", "child=<unset>"]
    assert "WARNING: APPEAL_BASE_URL is not usable and SWG_DATA_IP is unknown" in log


# What the one log line says for each reason (lib-stack-prepare.sh prep_appeal_reason_words).
SAID = {
    "control": "holds a control character",
    "scheme": "does not start with http:// or https://",
    "userinfo": "holds a user name or a password",
    "host": "has no host a browser accepts",
    "loopback": "is a loopback address",
    "management": "is the management address",
    "spelling": "in a form a browser rewrites",
    "port": "the port in APPEAL_BASE_URL is not a number from 1 to 65535",
    "path": "has a path after the host",
    "query": "has a query",
    "fragment": "has a fragment",
    "ipv6": "is an IPv6 address",
}


def test_every_reason_has_its_own_words_in_the_start_log():
    assert set(SAID) == set(helper.REASONS) - {"empty"}
    lib = LIB.read_text(encoding="utf-8")
    for reason, words in SAID.items():
        assert re.search(rf"^    {reason}\) echo \"[^\"]*{re.escape(words)}", lib, re.M), reason


@pytest.mark.parametrize("case", CASES, ids=[case["name"] for case in CASES])
def test_stack_start_gives_every_value_of_the_table_its_verdict(case, tmp_path):
    """The step as a whole, for every value: a usable one is left to compose, any other is replaced
    by the data address with one line that says why, and the exemption host wanted is never taken
    from a value that is not usable. A value the stack .env cannot hold (a line break) comes from
    the environment, as runtime.env would set it; NUL cannot be in an environment, so from the .env."""
    data, mgmt = _addresses(case)
    value = case["value"]
    if "\n" in value or "\r" in value:
        dotenv, env = "", {"APPEAL_BASE_URL": value}
    else:
        dotenv, env = f"APPEAL_BASE_URL='{value}'\n", {}
    out, log = _prep(tmp_path, dotenv, SWG_DATA_IP=data, SWG_MGMT_IP=mgmt, **env)
    assert _printable(log), repr(log)
    assert "EVIL" not in log and "not-a-secret" not in log and "export" not in log
    lines = out.splitlines()
    if case["verdict"] == "usable":
        host = re.sub(r"^\[|\]$", "", re.split(r"://", value.strip().lower())[1].split("/")[0])
        host = host if host.count(":") != 1 else host.split(":")[0]
        assert lines == [f"base=<unset> host={host}", "child=<unset>"]
        assert log == ""
    elif not data:
        assert lines[1] == "child=<unset>" and "host=127.0.0.1" in lines[0]
        assert log.count("log:") == 1 and "WARNING: APPEAL_BASE_URL is not usable and SWG_DATA_IP is unknown" in log
    elif case["verdict"] == "empty":
        assert lines == [f"base=http://{data} host={data}", f"child=http://{data}"]
        assert log.count("log:") == 1 and "APPEAL_BASE_URL is not set" in log
    else:
        assert lines == [f"base=http://{data} host={data}", f"child=http://{data}"]
        assert log.count("log:") == 1 and len(log.splitlines()) == 1
        assert SAID[case["verdict"]] in log and f": using http://{data} (the data address) for block page appeals" in log


def test_a_line_break_in_the_value_cannot_change_the_exemption_host_wanted(tmp_path):
    """The review's probe: with three lines handed over, PREP_APPEAL_HOST_WANTED became "export EVIL=1",
    which no rendered config carries, so Envoy was rendered again at every start."""
    out, log = _prep(tmp_path, "", APPEAL_BASE_URL="http://gw.example.com\nexport EVIL=1", SWG_DATA_IP=DATA)
    assert out.splitlines() == [f"base=http://{DATA} host={DATA}", f"child=http://{DATA}"]
    assert log == (
        f"log: APPEAL_BASE_URL holds a control character (a line break, a tab): using http://{DATA} "
        "(the data address) for block page appeals\n"
    )
    # The same through the exemption host of the stack .env: what is no host name is not compared.
    for junk in ("gw.example.com export EVIL=1", "$(reboot)", "gw.example.com\x00evil"):
        out, log = _prep(tmp_path, f"APPEAL_BYPASS_HOST='{junk}'\n".encode(), SWG_DATA_IP=DATA)
        assert out.splitlines() == [f"base=http://{DATA} host=", f"child=http://{DATA}"], junk
        assert "EVIL" not in log and "reboot" not in log


def test_a_value_that_only_runtime_env_holds_is_the_one_compose_gets(tmp_path):
    """runtime.env is sourced, not exported. A usable value from it was judged and its host wanted as
    the exemption host, but compose never saw it: the rendered host differed at every start."""
    gateway = "https://swg-gw.corp.example.com"
    out, log = _prep(tmp_path, "", runtime=f"APPEAL_BASE_URL='{gateway}'\nSWG_DATA_IP='{DATA}'\n")
    assert out.splitlines() == [f"base={gateway} host=swg-gw.corp.example.com", f"child={gateway}"]
    assert log == ""
    # It wins over the stack .env's line, as the helper judged it.
    out, _ = _prep(tmp_path, "APPEAL_BASE_URL='https://other.example.com'\n", runtime=f"APPEAL_BASE_URL='{gateway}'\n")
    assert out.splitlines() == [f"base={gateway} host=swg-gw.corp.example.com", f"child={gateway}"]
    # A line break set there, as a shell reads it: replaced, and compose gets the data address.
    runtime = f"APPEAL_BASE_URL=$'http://gw.example.com\\nexport EVIL=1'\nSWG_DATA_IP='{DATA}'\nSWG_MGMT_IP='{MGMT}'\n"
    out, log = _prep(tmp_path, "", runtime=runtime)
    assert out.splitlines() == [f"base=http://{DATA} host={DATA}", f"child=http://{DATA}"]
    assert log.count("log:") == 1 and SAID["control"] in log and "EVIL" not in log
    # The management address set there: replaced as well.
    runtime = f"APPEAL_BASE_URL='http://{MGMT}'\nSWG_DATA_IP='{DATA}'\nSWG_MGMT_IP='{MGMT}'\n"
    out, log = _prep(tmp_path, "", runtime=runtime)
    assert out.splitlines() == [f"base=http://{DATA} host={DATA}", f"child=http://{DATA}"]
    assert SAID["management"] in log


def test_the_management_address_is_replaced_and_never_wanted_as_the_exemption_host(tmp_path):
    out, log = _prep(tmp_path, f"APPEAL_BASE_URL='http://{MGMT}'\n", SWG_DATA_IP=DATA, SWG_MGMT_IP=MGMT)
    assert out.splitlines() == [f"base=http://{DATA} host={DATA}", f"child=http://{DATA}"]
    assert log == (
        "log: APPEAL_BASE_URL is the management address, and appeals come in through the proxy on the data "
        f"address: using http://{DATA} (the data address) for block page appeals\n"
    )
    # Both addresses in the stack .env only (a start by hand), and the exemption host set to management.
    dotenv = f"SWG_DATA_IP='{DATA}'\nSWG_MGMT_IP='{MGMT}'\nAPPEAL_BYPASS_HOST='{MGMT}'\n"
    out, _ = _prep(tmp_path, dotenv)
    assert out.splitlines()[0] == f"base=http://{DATA} host={DATA}"
    # One address for both roles: it is the data address, and stays.
    out, log = _prep(tmp_path, f"APPEAL_BASE_URL='http://{DATA}'\n", SWG_DATA_IP=DATA, SWG_MGMT_IP=DATA)
    assert out.splitlines() == [f"base=<unset> host={DATA}", "child=<unset>"] and log == ""


def test_a_byte_that_is_not_utf8_in_the_dotenv_does_not_stop_the_stack_start(tmp_path):
    out, log = _prep(tmp_path, b"NOTE='caf\xe9'\nREDIS_PASSWORD='x'\n", SWG_DATA_IP=DATA)
    assert out.splitlines() == [f"base=http://{DATA} host={DATA}", f"child=http://{DATA}"]
    assert log.count("log:") == 1 and f"block page appeals post to http://{DATA}" in log
    out, log = _prep(tmp_path, b"APPEAL_BASE_URL='http://gw\xff.example.com'\n", SWG_DATA_IP=DATA)
    assert out.splitlines() == [f"base=http://{DATA} host={DATA}", f"child=http://{DATA}"]
    assert log.count("log:") == 1 and SAID["host"] in log and _printable(log)
    # The data address itself unreadable and none in the environment: today's warning, no stop.
    out, log = _prep(tmp_path, b"SWG_DATA_IP='192.0.2.\xff10'\n")
    assert out.splitlines() == ["base=<unset> host=127.0.0.1", "child=<unset>"]
    assert "WARNING: APPEAL_BASE_URL is not usable and SWG_DATA_IP is unknown" in log


@pytest.mark.parametrize(
    "answer",
    [
        "print('derived'); print('http://192.0.2.10'); print('192.0.2.10')",          # the old three lines
        "print('appeal-base/1 explicit - - gw.example.com'); print('export EVIL=1')",  # a line too many
        "print('appeal-base/1 explicit - - gw.example.com export EVIL=1')",            # a field too many
        "print('appeal-base/1 derived - http://gw.example.com gw.example.com')",       # derived, not an address
        "print('appeal-base/1 replaced loopback http://192.0.2.10/x 192.0.2.10')",
        "print('appeal-base/1 replaced loopback - 192.0.2.10')",
        "print('appeal-base/2 derived - http://192.0.2.10 192.0.2.10')",
        "print('appeal-base/1 derived - http://192.0.2.10 $(reboot)')",
        "print('appeal-base/1 derived - http://192.0.2.10 192.0.2.10\\tEVIL')",
        "print('')",
        "raise SystemExit(1)",
    ],
)
def test_stack_start_refuses_an_answer_that_is_not_the_one_line(answer, tmp_path):
    """Whatever the helper prints (or when it fails), nothing of it is used unless it is exactly the
    one line: the data address of this start is used, with a warning, and the start goes on."""
    fake = tmp_path / "fake"
    fake.mkdir()
    (fake / "appeal-base.py").write_text(answer + "\n", encoding="utf-8")
    out, log = _prep(tmp_path, "", helper_dir=fake, SWG_DATA_IP=DATA)
    assert out.splitlines() == [f"base=http://{DATA} host={DATA}", f"child=http://{DATA}"]
    assert log == (
        "log: WARNING: cannot work out the appeal address (APPEAL_BASE_URL) for this start: using "
        f"http://{DATA} (the data address) for block page appeals\n"
    )
    # ... and without a data address in the environment: a warning, nothing exported, nothing wanted.
    out, log = _prep(tmp_path, "", helper_dir=fake)
    assert out.splitlines() == ["base=<unset> host=", "child=<unset>"]
    assert log.count("log:") == 1 and "WARNING: cannot work out the appeal address" in log and "SWG_DATA_IP is unknown" in log
    assert "EVIL" not in log and "reboot" not in log


def test_the_rendered_exemption_host_reaches_the_start_log_only_as_a_host_name(tmp_path):
    root = tmp_path / "root"
    (root / "config/generated").mkdir(parents=True)
    script = 'set -euo pipefail; ROOT=$1; source "$2"; printf "<%s>" "$(prep_rendered_appeal_host)"'

    def rendered(config: str) -> str:
        (root / "config/generated/wasm_plugin_config.json").write_text(config, encoding="utf-8")
        proc = subprocess.run(["bash", "-c", script, "bash", str(root), str(LIB)],
                              capture_output=True, text=True, timeout=60)  # fmt: skip
        assert proc.returncode == 0, proc.stderr
        return proc.stdout

    assert rendered(json.dumps({"appeal_bypass_host": " GW.Example.Com "})) == "<gw.example.com>"
    assert rendered(json.dumps({"appeal_bypass_host": DATA})) == f"<{DATA}>"
    assert rendered(json.dumps({"appeal_bypass_host": "gw.example.com\nexport EVIL=1"})) == "<(not a host name)>"
    assert rendered(json.dumps({"appeal_bypass_host": "\x1b[31mgw"})) == "<(not a host name)>"
    assert rendered(json.dumps({})) == "<>" and rendered("not json") == "<>"


# ---- the compose files: a static scan (the renders are in test_appeal_base_compose.py, which needs Docker)

APPLIANCE_DEFAULT = "- APPEAL_BASE_URL=${APPEAL_BASE_URL:-http://${SWG_DATA_IP:-127.0.0.1}}"
SINGLE_PROFILE_DEFAULT = "- APPEAL_BASE_URL=${APPEAL_BASE_URL:-http://127.0.0.1:8080}"


def test_no_appliance_compose_file_defaults_to_loopback_alone():
    """Every APPEAL_BASE_URL line of a compose file: the appliance default (data address first), or
    the single-profile sidecar's. A new loopback-only default would bring the dead form back.
    Reads the files only: it runs where there is no Docker."""
    lines: dict[str, list[str]] = {}
    files = [ROOT / "docker-compose.yml", *sorted(ROOT.glob("docker-compose.*.yml")), *sorted((ROOT / "compose").rglob("*.yml"))]
    for path in files:
        for raw in path.read_text(encoding="utf-8").splitlines():
            if "APPEAL_BASE_URL" in raw and not raw.lstrip().startswith("#"):
                lines.setdefault(str(path.relative_to(ROOT)), []).append(raw.strip())
    assert lines["docker-compose.yml"].count(SINGLE_PROFILE_DEFAULT) == 1
    assert lines["docker-compose.yml"].count(APPLIANCE_DEFAULT) == 4      # sidecar-a, -b, -c, -d
    other = {f: [x for x in found if x != APPLIANCE_DEFAULT] for f, found in lines.items() if f != "docker-compose.yml"}
    assert not any(other.values()), other
    assert [x for x in lines["docker-compose.yml"] if x not in (APPLIANCE_DEFAULT, SINGLE_PROFILE_DEFAULT)] == []


def test_the_static_compose_scan_is_in_a_module_that_does_not_need_docker():
    """A check that cannot verify must not pass silently: the render module skips as a whole
    without the docker CLI, so the scan that needs no Docker lives here."""
    this = Path(__file__).read_text(encoding="utf-8")
    assert "pytest." + "skip(" not in this and "shutil." + "which(" not in this
    renders = (ROOT / "tests/scripts/test_appeal_base_compose.py").read_text(encoding="utf-8")
    assert "def test_no_appliance_compose_file_defaults_to_loopback_alone" not in renders
