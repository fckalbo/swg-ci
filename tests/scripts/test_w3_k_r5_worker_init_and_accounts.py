"""W3-K round 5: the content workers' Mongo accounts hold only what their own code uses, and a
missing account password stops the start with the key's name.

Ruling 1. Each content worker starts with database.init_mongo_worker (no index build, no RBI
migration; sidecar/tests/test_database_init_mongo_worker.py), so no account keeps the shared
createIndex-on-forty-collections grant or find on rbi_sessions (who opened which site in the
remote browser). The account script is run for real under node with a stand-in for mongosh's
admin database: the roles it would create are compared with what each worker's code uses.

Ruling 2. The lab deploy scripts mint the account passwords before they write the secrets
files, and a missing password fails the start naming its key: in mongo-rs-init (before it
signs in to Mongo) and in the stack-start / deploy writer step.

No Docker, no real Mongo: mongosh is a recording stub, node runs the account script.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
INIT_SCRIPT = ROOT / "scripts/runtime/mongo-rs-init-compose.sh"
LIB = ROOT / "scripts/appliance/stack-prepare/lib-stack-prepare.sh"
DEPLOY_APPLIANCE = ROOT / "scripts/appliance/deploy-appliance.sh"
DEPLOY_LAB_HA = ROOT / "scripts/appliance/deploy-lab-appliance-ha.sh"
APP = ROOT / "sidecar/app"

PASSWORD_KEYS = {
    "dlp-engine": "MONGODB_DLP_ENGINE_PASSWORD",
    "dlp-worker": "MONGODB_DLP_WORKER_PASSWORD",
    "saas-posture-worker": "MONGODB_SAAS_POSTURE_WORKER_PASSWORD",
    "mail-engine": "MONGODB_MAIL_ENGINE_PASSWORD",
    # Ruling W9-1 ACCOUNTS (as W9-1 R3): the SIEM exporter's account.
    "siem-exporter": "MONGODB_SIEM_EXPORTER_PASSWORD",
}
FORWARDER = APP / "workers/siem_forwarder.py"
_WATCH = {"changeStream", "find"}
FIXTURE_PW = {k: f"fixture-{k.lower()}-pw" for k in PASSWORD_KEYS.values()}

# What each worker's own code does on which collection (file evidence: the needle must be in the
# file). The account must hold exactly this: no other collection, no other action.
EVIDENCE: dict[str, dict[str, tuple[set[str], Path, str]]] = {
    "dlp-engine": {
        "dlp_policies": ({"find"}, APP / "dlp/policy.py", 'authenticated_collection("dlp_policies")'),
    },
    "dlp-worker": {
        "dlp_events": ({"insert"}, APP / "dlp/verdict.py", "database.dlp_events_collection"),
        "dlp_custom_rules": ({"find"}, APP / "dlp/custom_rules.py", "database.dlp_custom_rules_collection"),
        "dlp_exceptions": ({"find"}, APP / "dlp/exceptions.py", 'authenticated_collection("dlp_exceptions")'),
        "dlp_policies": ({"find"}, APP / "dlp/policy.py", 'authenticated_collection("dlp_policies")'),
    },
    "saas-posture-worker": {
        c: ({"find", "insert", "update"}, APP / "saas_posture/store.py", f'"{c}_collection"')
        for c in ("saas_posture_connectors", "saas_posture_inventory", "saas_posture_findings")
    },
    "mail-engine": {
        # Its own two collections: it creates them on a fresh box and builds mail_deliveries' indexes.
        "mail_settings": ({"createCollection", "find", "insert", "update"}, APP / "mail_engine/settings.py",
                          '_COLLECTION = "mail_settings"'),
        "mail_deliveries": ({"createCollection", "createIndex", "find", "insert", "update"},
                            APP / "mail_engine/outbound.py", "await coll.create_index("),
        # F-340 (W3-P): dedicated status collection — not notifications_inbox.
        "mail_engine_status": ({"createCollection", "find", "insert", "update"},
                               APP / "mail_engine/sync_graph.py",
                               '_STATUS_COLLECTION = "mail_engine_status"'),
    },
    # Ruling W9-1 ACCOUNTS: read and watch what it exports. The two writes are W9-1 R3 §13.2:
    # the dead-letter insert and the gap notice in the inbox (upsert_firing: find_one plus
    # update_one(upsert=True)). Nothing else: config, resume tokens and the leader lock are Redis.
    "siem-exporter": {
        "admin_audit": (_WATCH, FORWARDER, "admin = database.admin_audit_collection"),
        "admin_audit_checkpoints": (_WATCH, FORWARDER, "checkpoints = _checkpoints_coll()"),
        "dlp_cases": (_WATCH, FORWARDER, "dlp_cases = database.dlp_cases_collection"),
        "dlp_events": (_WATCH, FORWARDER, "dlp = database.dlp_events_collection"),
        "investigation_cases": (_WATCH, FORWARDER, "inv_cases = database.investigation_cases_collection"),
        "notifications_inbox": (_WATCH | {"insert", "update"}, FORWARDER, "notifications_inbox.upsert_firing("),
        "offline_heavy_actions": (_WATCH, FORWARDER, "offline = database.offline_heavy_actions_collection"),
        "requests": (_WATCH, FORWARDER, "reqs = database.mongo_collection"),
        "siem_dead_letter": ({"insert"}, FORWARDER, "coll = database.siem_dead_letter_collection"),
    },
}


# ---------------------------------------------------------------------------------------------
# the account script, run under node


def _heredoc(tag: str) -> str:
    text = INIT_SCRIPT.read_text(encoding="utf-8")
    m = re.search(rf"<<'{tag}'(?: \|\| true)?\n(.*?)\n{tag}\n", text, re.S)
    assert m, f"mongo-rs-init-compose.sh: no <<'{tag}' heredoc"
    return m.group(1)


_NODE_HARNESS = r"""
const fs = require('fs');
const calls = [];
const roles = {};
const users = {};
const admin = {
  getRole: (r) => roles[r] || null,
  createRole: (o) => { calls.push({ op: 'createRole', role: o.role, privileges: o.privileges, roles: o.roles }); roles[o.role] = o; },
  updateRole: (r, o) => { calls.push({ op: 'updateRole', role: r, privileges: o.privileges, roles: o.roles }); },
  getUser: (u) => users[u] || null,
  createUser: (o) => { calls.push({ op: 'createUser', user: o.user, roles: o.roles, pwd_set: typeof o.pwd === 'string' && o.pwd.length > 0 }); users[o.user] = o; },
  updateUser: (u, o) => { calls.push({ op: 'updateUser', user: u, roles: o.roles }); },
};
globalThis.db = { getSiblingDB: (n) => { if (n !== 'admin') { throw new Error('other database ' + n); } return admin; } };
globalThis.print = (...a) => process.stderr.write(a.join(' ') + '\n');
const done = (code) => { process.stdout.write(JSON.stringify(calls)); process.exit(code); };
globalThis.quit = done;
(0, eval)(fs.readFileSync(process.argv[2], 'utf8'));
done(0);
"""


def _run_account_js(tmp_path: Path, env_pw: dict[str, str]) -> tuple[int, list[dict], str]:
    node = shutil.which("node")
    assert node, "node is needed to run the account script (FAIL, not SKIP: a check that cannot verify fails)"
    js = tmp_path / "accounts.js"
    js.write_text(_heredoc("JS"), encoding="utf-8")
    harness = tmp_path / "harness.js"
    harness.write_text(_NODE_HARNESS, encoding="utf-8")
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "AMASTAN_CONTENT_ACCOUNTS": _heredoc("JSON")}
    env.update(env_pw)
    proc = subprocess.run([node, str(harness), str(js)], capture_output=True, text=True, env=env, timeout=60)
    calls = json.loads(proc.stdout or "[]")
    return proc.returncode, calls, proc.stderr


def _effective_grants(calls: list[dict]) -> dict[str, dict[str, set[str]]]:
    """service -> collection -> actions, from the roles the script creates (fresh box)."""
    spec = json.loads(_heredoc("JSON"))
    role_of = {a["role"]: a["service"] for a in spec["accounts"]}
    out: dict[str, dict[str, set[str]]] = {}
    for c in calls:
        if c["op"] not in ("createRole", "updateRole"):
            continue
        assert c["roles"] == [], f"{c['role']} inherits a role: {c['roles']}"
        grants = out.setdefault(role_of[c["role"]], {})
        for p in c["privileges"]:
            res = p["resource"]
            assert set(res) == {"db", "collection"} and res["db"] == "swg", f"{c['role']}: resource {res}"
            grants.setdefault(res["collection"], set()).update(p["actions"])
    return out


def _account_problems(grants: dict[str, dict[str, set[str]]]) -> list[str]:
    """Every collection or action an account holds that its worker's code does not use."""
    problems: list[str] = []
    for service, colls in sorted(grants.items()):
        used = EVIDENCE.get(service)
        if used is None:
            problems.append(f"{service}: an account for a service with no evidence table")
            continue
        for coll, actions in sorted(colls.items()):
            if coll == "rbi_sessions":
                problems.append(
                    f"{service}: holds {sorted(actions)} on rbi_sessions (remote-browser sessions: who opened "
                    "which site); no content worker's code uses it"
                )
            elif coll not in used:
                problems.append(f"{service}: names collection {coll} ({sorted(actions)}), which its code does not use")
            elif actions != used[coll][0]:
                problems.append(f"{service} {coll}: holds {sorted(actions)}, its code uses {sorted(used[coll][0])}")
        for coll, (actions, _path, _needle) in sorted(used.items()):
            if coll not in colls:
                problems.append(f"{service}: its code uses {coll} ({sorted(actions)}) but the account cannot")
    return problems


def test_account_spec_has_no_shared_init_grants() -> None:
    spec = json.loads(_heredoc("JSON"))
    assert set(spec) == {"database", "accounts"}, (
        f"shared grant lists left in the account spec: {sorted(set(spec) - {'database', 'accounts'})}"
    )
    js = _heredoc("JS")
    for name in ("init_index_collections", "init_find_collections"):
        assert name not in js, f"the account script still grants {name}"
    assert "rbi_sessions" not in INIT_SCRIPT.read_text(encoding="utf-8"), "rbi_sessions named in mongo-rs-init"


def test_every_account_holds_exactly_what_its_code_uses(tmp_path: Path) -> None:
    for _service, colls in EVIDENCE.items():
        for coll, (_actions, path, needle) in colls.items():
            assert needle in path.read_text(encoding="utf-8"), f"{path.name} no longer shows {coll}: {needle}"
    env = dict(FIXTURE_PW)
    rc, calls, err = _run_account_js(tmp_path, env)
    assert rc == 0, err
    grants = _effective_grants(calls)
    assert set(grants) == set(PASSWORD_KEYS), sorted(grants)
    problems = _account_problems(grants)
    assert not problems, "content accounts hold more (or less) than their code uses:\n" + "\n".join(problems)
    for service, colls in grants.items():
        assert "rbi_sessions" not in colls, f"{service} can read rbi_sessions"
    users = {c["user"] for c in calls if c["op"] == "createUser"}
    assert users == {"swg_dlp_engine", "swg_dlp_worker", "swg_saas_posture_worker", "swg_mail_engine", "swg_siem_exporter"}
    # Each user holds its own role only, in admin (no built-in role, no other database).
    spec = json.loads(_heredoc("JSON"))
    role_of_user = {a["user"]: a["role"] for a in spec["accounts"]}
    for c in calls:
        if c["op"] == "createUser":
            assert c["roles"] == [{"role": role_of_user[c["user"]], "db": "admin"}], c


def test_the_account_check_catches_rbi_sessions_and_unused_collections() -> None:
    """The checker itself: it must fail on the round-4 grants (rbi_sessions, init indexes)."""
    grants = {s: {c: set(a) for c, (a, _p, _n) in colls.items()} for s, colls in EVIDENCE.items()}
    assert _account_problems(grants) == []
    with_rbi = {s: dict(c) for s, c in grants.items()}
    with_rbi["dlp-worker"]["rbi_sessions"] = {"find"}
    problems = _account_problems(with_rbi)
    assert len(problems) == 1 and "rbi_sessions" in problems[0] and problems[0].startswith("dlp-worker:")
    with_index = {s: dict(c) for s, c in grants.items()}
    with_index["saas-posture-worker"]["admin_users"] = {"createIndex"}
    problems = _account_problems(with_index)
    assert len(problems) == 1 and "admin_users" in problems[0] and "does not use" in problems[0]


def test_account_script_refuses_a_missing_password_before_any_change(tmp_path: Path) -> None:
    env = dict(FIXTURE_PW)
    env["MONGODB_SAAS_POSTURE_WORKER_PASSWORD"] = "   "
    del env["MONGODB_MAIL_ENGINE_PASSWORD"]
    rc, calls, err = _run_account_js(tmp_path, env)
    assert rc != 0, "a missing account password must fail mongo-rs-init"
    assert calls == [], f"no role or account may be changed when a password is missing: {calls}"
    for key in ("MONGODB_SAAS_POSTURE_WORKER_PASSWORD", "MONGODB_MAIL_ENGINE_PASSWORD"):
        assert re.search(rf"ERROR: .*{key}", err), f"the error must name {key}: {err!r}"
    assert "WARNING" not in err


# ---------------------------------------------------------------------------------------------
# mongo-rs-init-compose.sh, run for real with a recording mongosh


def _run_init_script(tmp_path: Path, pw: dict[str, str]) -> tuple[subprocess.CompletedProcess[str], list[str]]:
    fake = tmp_path / "bin"
    fake.mkdir()
    log = tmp_path / "mongosh.log"
    log.write_text("", encoding="utf-8")
    (fake / "mongosh").write_text('#!/usr/bin/env bash\necho call >>"$MONGOSH_LOG"\ncat >/dev/null\nexit 0\n')
    (fake / "mongosh").chmod(0o755)
    (fake / "sleep").write_text("#!/usr/bin/env bash\nexit 0\n")
    (fake / "sleep").chmod(0o755)
    env = {
        "PATH": f"{fake}:{os.environ.get('PATH', '/usr/bin:/bin')}",
        "MONGOSH_LOG": str(log),
        "MONGODB_ROOT_USER": "fixture_root",
        "MONGODB_ROOT_PASSWORD": "fixture-root-pw",
        "MONGO_RS_SINGLE_MEMBER": "1",
    }
    env.update(pw)
    proc = subprocess.run(["bash", str(INIT_SCRIPT)], capture_output=True, text=True, env=env, timeout=60)
    return proc, log.read_text(encoding="utf-8").splitlines()


def test_init_script_fails_naming_a_missing_password_before_it_signs_in(tmp_path: Path) -> None:
    pw = dict(FIXTURE_PW)
    del pw["MONGODB_DLP_WORKER_PASSWORD"]
    proc, calls = _run_init_script(tmp_path, pw)
    assert proc.returncode != 0, "mongo-rs-init must fail when an account password is missing"
    assert re.search(r"ERROR: .*MONGODB_DLP_WORKER_PASSWORD", proc.stderr), proc.stderr
    assert "MONGODB_DLP_ENGINE_PASSWORD" not in proc.stderr, "only the missing key is named"
    assert calls == [], "it must stop before it signs in to Mongo"
    for value in (*FIXTURE_PW.values(), "fixture-root-pw"):
        assert value not in proc.stdout + proc.stderr


def test_init_script_treats_a_blank_password_as_missing(tmp_path: Path) -> None:
    pw = dict(FIXTURE_PW)
    pw["MONGODB_MAIL_ENGINE_PASSWORD"] = " \t "
    proc, calls = _run_init_script(tmp_path, pw)
    assert proc.returncode != 0
    assert re.search(r"ERROR: .*MONGODB_MAIL_ENGINE_PASSWORD", proc.stderr), proc.stderr
    assert calls == []


def test_init_script_with_every_password_goes_on(tmp_path: Path) -> None:
    proc, calls = _run_init_script(tmp_path, dict(FIXTURE_PW))
    assert proc.returncode == 0, proc.stderr
    assert len(calls) >= 3, "PRIMARY check, status, accounts"
    for value in (*FIXTURE_PW.values(), "fixture-root-pw"):
        assert value not in proc.stdout + proc.stderr


# ---------------------------------------------------------------------------------------------
# stack start and the lab deploy scripts


def _run_lib(root: Path, call: str) -> subprocess.CompletedProcess[str]:
    script = (
        'set -euo pipefail; ROOT=$1; log() { echo "$*" >&2; }; die() { echo "ERROR: $*" >&2; exit 1; }; '
        f'source "$2"; {call}'
    )
    return subprocess.run(["bash", "-c", script, "bash", str(root), str(LIB)], capture_output=True, text=True,
                          timeout=60)


def test_writer_step_refuses_a_stack_env_without_an_account_password(tmp_path: Path) -> None:
    root = tmp_path / "root"
    root.mkdir()
    values = dict(FIXTURE_PW, REDIS_PASSWORD="fixture-redis")
    del values["MONGODB_DLP_ENGINE_PASSWORD"]
    values["MONGODB_SAAS_POSTURE_WORKER_PASSWORD"] = ""
    (root / ".env").write_text("".join(f"{k}='{v}'\n" for k, v in sorted(values.items())), encoding="utf-8")
    proc = _run_lib(root, "prep_require_mongo_worker_passwords")
    assert proc.returncode != 0, "a stack .env without an account password must stop the start"
    for key in ("MONGODB_DLP_ENGINE_PASSWORD", "MONGODB_SAAS_POSTURE_WORKER_PASSWORD"):
        assert key in proc.stderr, f"the error must name {key}: {proc.stderr!r}"
    assert "MONGODB_DLP_WORKER_PASSWORD" not in proc.stderr
    for value in FIXTURE_PW.values():
        assert value not in proc.stdout + proc.stderr
    assert not (root / "secrets").exists()


def test_writer_step_accepts_a_complete_stack_env(tmp_path: Path) -> None:
    root = tmp_path / "root"
    root.mkdir()
    (root / ".env").write_text("".join(f"{k}={v}\n" for k, v in sorted(FIXTURE_PW.items())), encoding="utf-8")
    proc = _run_lib(root, "prep_require_mongo_worker_passwords")
    assert proc.returncode == 0, proc.stderr


def _code_lines(path: Path) -> list[str]:
    return [line for line in path.read_text(encoding="utf-8").splitlines() if not line.lstrip().startswith("#")]


def _writer_call_sites() -> list[tuple[Path, list[str], int]]:
    sites: list[tuple[Path, list[str], int]] = []
    for base in ("scripts", "packaging"):
        for path in sorted((ROOT / base).rglob("*")):
            if not path.is_file() or path.suffix not in ("", ".sh"):
                continue
            try:
                lines = _code_lines(path)
            except UnicodeDecodeError:
                continue
            for i, line in enumerate(lines):
                if line.strip() == "prep_write_service_secrets":
                    sites.append((path, lines, i))
    return sites


def test_every_writer_call_mints_and_checks_the_passwords_first() -> None:
    sites = _writer_call_sites()
    where = sorted({p.relative_to(ROOT).as_posix() for p, _l, _i in sites})
    assert where == [
        "scripts/appliance/deploy-appliance.sh",
        "scripts/appliance/deploy-lab-appliance-ha.sh",
        "scripts/appliance/stack-prepare/lib-stack-prepare.sh",
    ], where
    assert len(sites) == 4, [(p.name, i) for p, _l, i in sites]
    for path, lines, i in sites:
        before = [line.strip() for line in lines[max(0, i - 2) : i]]
        assert before == ["prep_ensure_mongo_worker_passwords", "prep_require_mongo_worker_passwords"], (
            f"{path.relative_to(ROOT)}:{i}: prep_write_service_secrets must follow "
            f"prep_ensure_mongo_worker_passwords and prep_require_mongo_worker_passwords, got {before}"
        )


def _secrets_block(path: Path) -> str:
    lines = path.read_text(encoding="utf-8").splitlines()
    start = next(i for i, line in enumerate(lines) if 'echo "==> secrets/*.env (per-service env files' in line)
    opener = lines[start + 1]
    assert opener.strip() == "(", (path.name, opener)
    indent = opener[: len(opener) - len(opener.lstrip())]
    end = next(i for i in range(start + 2, len(lines)) if lines[i] == f"{indent})")
    return "\n".join(lines[start + 1 : end + 1])


@pytest.mark.parametrize("script", [DEPLOY_APPLIANCE, DEPLOY_LAB_HA], ids=lambda p: p.name)
def test_lab_deploy_secrets_step_gives_each_worker_its_own_account(tmp_path: Path, script: Path) -> None:
    """The deploy's own secrets step, run for real on a lab .env that has no account password."""
    root = tmp_path / "root"
    root.mkdir()
    (root / "scripts").symlink_to(ROOT / "scripts", target_is_directory=True)
    envf = root / ".env"
    envf.write_text(
        "# made-up lab .env\nMONGODB_ROOT_USER=fixture_root\nMONGODB_ROOT_PASSWORD=fixture-root-pw\n"
        "REDIS_PASSWORD=fixture-redis\nSWG_SSO_ENABLED=1\n",
        encoding="utf-8",
    )
    envf.chmod(0o600)
    block = _secrets_block(script)
    proc = subprocess.run(
        ["bash", "-c", 'set -euo pipefail; ROOT=$1; REMOTE_DIR=$1\n' + block, "bash", str(root)],
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert proc.returncode == 0, proc.stderr
    env_text = envf.read_text(encoding="utf-8")
    for key in PASSWORD_KEYS.values():
        assert re.search(rf"(?m)^{key}=[A-Za-z0-9+/]{{43}}=$", env_text), f"{script.name}: {key} not minted"
    # Ruling W9-1 ACCOUNTS-P3: every account of PASSWORD_KEYS (the exporter's included).
    user_of = {a["service"]: a["user"] for a in json.loads(_heredoc("JSON"))["accounts"]}
    assert set(user_of) == set(PASSWORD_KEYS), sorted(user_of)
    for service in PASSWORD_KEYS:
        user = user_of[service]
        body = (root / "secrets" / f"{service}.env").read_text(encoding="utf-8")
        assert re.search(rf"(?m)^MONGODB_URI='?mongodb://{user}:", body), f"{script.name}: {service}.env has no own account"
        assert "fixture-root-pw" not in body and "fixture_root" not in body
    for line in (proc.stdout + proc.stderr).splitlines():
        assert not re.search(r"[A-Za-z0-9+/]{43}=", line), "a minted value was printed"
