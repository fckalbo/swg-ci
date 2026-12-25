"""W9-1e (CTO rulings W9-1 R2 and R3): the siem-exporter's own secrets file and least-privilege Mongo account.

Design: docs/design/w9-1-siem-tls.md §12.1 (Secrets), §12.6 and §13.2/§13.13. Written before the
code: must fail on 6c46734a. No Docker: it reads the Go table and key lists, the stub script, the
render project's list, the test stub list, the bash writer and the mongo-rs-init account list,
and runs the bash writer for real on a made-up .env (mode 0600, owner 10005), as
test_w3_k_r4_mongo_content_accounts.py and test_w3_k_r6_secret_file_lists.py do. The Go writer is
run by appliance-cli/internal/stackenv/service_secrets_siem_exporter_test.go.
"""

from __future__ import annotations

import ast
import json
import os
import re
import shutil
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
GO_TABLE = ROOT / "appliance-cli/internal/stackenv/service_secrets.go"
GO_KEYS = ROOT / "appliance-cli/internal/stackenv/secrets.go"
RENDER_HELPER = ROOT / "scripts/goblin/compose_config_test.py"
TEST_STUBS = ROOT / "tests/scripts/conftest.py"
STUBS = ROOT / "scripts/ci/ensure-compose-secret-stubs.sh"
LIB = ROOT / "scripts/appliance/stack-prepare/lib-stack-prepare.sh"
INIT_SCRIPT = ROOT / "scripts/runtime/mongo-rs-init-compose.sh"

FILE = "siem-exporter.env"
USER = "swg_siem_exporter"
PW_KEY = "MONGODB_SIEM_EXPORTER_PASSWORD"
# Every collection the export loop opens (R3 item 2, read from the code):
# - change streams (find + changeStream): siem_forwarder.py:1356-1361, notifications_inbox at
#   :1417, and admin_audit_checkpoints (R3 item 1, choice (b));
# - siem_dead_letter: insert_one (:958-972);
# - notifications_inbox is also written: the gap path calls notifications.inbox.upsert_firing
#   (:1152), which is find_one + update_one(upsert=True) (inbox.py:413-440): find, insert, update.
WATCHED = (
    "admin_audit",
    "admin_audit_checkpoints",
    "dlp_cases",
    "dlp_events",
    "investigation_cases",
    "offline_heavy_actions",
    "requests",
)


def _go_entry(name: str) -> str:
    go = GO_TABLE.read_text(encoding="utf-8")
    m = re.search(r'(?ms)^\t\{\n\t\tName: +"' + re.escape(name) + r'",\n(.*?)^\t\},?$', go)
    assert m, f"{name} missing from ServiceSecretFiles in service_secrets.go"
    return m.group(1)


def _bash_writer() -> str:
    text = LIB.read_text(encoding="utf-8")
    body = text[text.index("\nprep_write_service_secrets() {\n") :]
    return body[body.index("<<'PY'") : body.index("\nPY\n")]


def _accounts() -> list[dict]:
    text = INIT_SCRIPT.read_text(encoding="utf-8")
    m = re.search(r"(?s)read -r -d '' CONTENT_ACCOUNTS_JSON <<'JSON' \|\| true\n(.*?)\nJSON\n", text)
    assert m, "CONTENT_ACCOUNTS_JSON not found in mongo-rs-init-compose.sh"
    return json.loads(m.group(1))["accounts"]


def test_the_go_table_gives_the_exporter_its_own_file_and_account() -> None:
    entry = _go_entry(FILE)
    keys = re.findall(r'"([A-Z0-9_]+)",', entry.split("OwnerUID", 1)[0])
    assert keys == ["REDIS_PASSWORD"], f"{FILE} carries REDIS_PASSWORD only, not {keys}"
    assert re.search(r"OwnerUID: +10005,", entry), "the exporter runs as 10005"
    assert f'MongoAccount{{User: "{USER}", PasswordKey: "{PW_KEY}"}}' in entry
    assert PW_KEY in _go_entry("mongodb.env"), "mongo-rs-init needs the password to create the account"


def test_the_stub_script_and_the_bash_writer_name_the_file() -> None:
    m = re.search(r"(?m)^for f in ([^;]+); do$", STUBS.read_text(encoding="utf-8"))
    assert m, "stub list not found in ensure-compose-secret-stubs.sh"
    assert FILE in m.group(1).split()
    py = _bash_writer()
    assert re.search(
        r'(?ms)^write\(\s*"' + re.escape(FILE) + r'",\s*\["REDIS_PASSWORD"\],\s*uid=10005,\s*'
        r'mongo_account=\("' + USER + r'", "' + PW_KEY + r'"\),\s*\)',
        py,
    ), f"bash writer: {FILE} with REDIS_PASSWORD, uid 10005 and account {USER}"
    mongo = re.search(r'(?ms)^write\(\s*"mongodb.env",\s*\[(.*?)\]', py)
    assert mongo and f'"{PW_KEY}"' in mongo.group(1), "bash writer: the password in mongodb.env"
    keys = re.search(r"(?ms)^PREP_MONGO_ACCOUNT_PASSWORD_KEYS=\((.*?)\)", LIB.read_text(encoding="utf-8"))
    assert keys and PW_KEY in keys.group(1).split(), "the password is minted at start when absent"


def test_the_exporter_mongo_role_is_least_privilege() -> None:
    accounts = {a["service"]: a for a in _accounts()}
    a = accounts.get("siem-exporter")
    assert a, f"no siem-exporter account in mongo-rs-init-compose.sh: {sorted(accounts)}"
    assert (a["user"], a["password_env"], a["role"]) == (USER, PW_KEY, "amastan_siem_exporter")
    want = {c: ["changeStream", "find"] for c in WATCHED}
    want["notifications_inbox"] = ["changeStream", "find", "insert", "update"]
    want["siem_dead_letter"] = ["insert"]
    assert {c: sorted(v) for c, v in a["collections"].items()} == want


def _go_string_list(text: str, var: str) -> list[str]:
    m = re.search(r"(?ms)^var " + var + r" = \[\]string\{\n(.*?)^\}", text)
    assert m, f"{var} not found in secrets.go"
    return re.findall(r'(?m)^\t"([A-Z0-9_]+)",', m.group(1))


def test_the_password_is_required_and_generated_by_setup() -> None:
    go = GO_KEYS.read_text(encoding="utf-8")
    assert PW_KEY in _go_string_list(go, "RequiredDotenvKeys")
    assert PW_KEY in _go_string_list(go, "GeneratedSecretKeys")


def _py_tuple(path: Path, name: str) -> tuple[str, ...]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(getattr(x, "id", "") == name for x in node.targets):
            return tuple(ast.literal_eval(node.value))
    raise AssertionError(f"{name} not found in {path}")


def test_the_render_project_and_the_test_stubs_name_the_file() -> None:
    assert FILE in _py_tuple(RENDER_HELPER, "SERVICE_SECRET_FILES")
    assert FILE in _py_tuple(TEST_STUBS, "COMPOSE_SECRET_STUB_FILES")


# The bash writer, run for real with made-up values: what it creates and whom it gives it to.
PRELUDE = r"""
import os, stat, sys
_real_open = os.open
def _open(path, flags, mode=0o777, *args, **kwargs):
    fd = _real_open(path, flags, mode, *args, **kwargs)
    if flags & os.O_CREAT:
        print("CREATED %s %03o" % (os.path.basename(os.fspath(path)), stat.S_IMODE(os.fstat(fd).st_mode)), file=sys.stderr)
    return fd
os.open = _open
os.chown = lambda path, uid, gid, *a, **k: print("CHOWN %s %d %d" % (os.path.basename(os.fspath(path)), uid, gid), file=sys.stderr)
os.umask(0)
sys.argv = ["-", sys.argv[1]]
exec(compile(sys.stdin.read(), "prep_write_service_secrets", "exec"))
"""

DOTENV = (
    "REDIS_PASSWORD=fixture-redis\n"
    "MONGODB_ROOT_PASSWORD=fixture-mongo-pw\n"
    "MONGODB_ROOT_USER=fixture_admin\n"
    f"{PW_KEY}=fixture-siem-exporter+/=\n"
)


def test_the_bash_writer_makes_the_file_owner_only_for_10005(tmp_path: Path) -> None:
    python3 = shutil.which("python3")
    assert python3, "python3 is needed to run the writer; cannot verify"
    root = tmp_path / "root"
    root.mkdir()
    (root / ".env").write_text(DOTENV, encoding="utf-8")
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
    proc = subprocess.run(
        ["bash", "-c", 'set -euo pipefail; umask 0; ROOT=$1; log() { :; }; die() { echo "die: $*" >&2; exit 1; }; '
         'source "$2"; prep_write_service_secrets', "bash", str(root), str(lib_copy)],
        env={**os.environ, "PATH": f"{fake.parent}:{os.environ.get('PATH', '')}"}, capture_output=True, text=True, timeout=60,
    )  # fmt: skip
    assert proc.returncode == 0, proc.stderr[-2000:]
    created = re.findall(r"(?m)^CREATED \.tmp-[0-9a-f]+-" + re.escape(FILE) + r" (\d+)$", proc.stderr)
    assert created == ["600"], f"{FILE} is created 0600 from the first instant: {created}"
    chowned = re.findall(r"(?m)^CHOWN \.tmp-[0-9a-f]+-" + re.escape(FILE) + r" (\d+) (\d+)$", proc.stderr)
    assert chowned == [("10005", "10005")], f"{FILE} owner: {chowned}"
    body = (root / "secrets" / FILE).read_text(encoding="utf-8")
    assert body.startswith("REDIS_PASSWORD=") or "\nREDIS_PASSWORD=" in body
    assert USER in body, "MONGODB_URI of the exporter's own account"
    assert "fixture_admin" not in body and "fixture-mongo-pw" not in body, "never the Mongo root"
    assert "fixture" not in proc.stdout and "fixture" not in proc.stderr, "no value is printed"
