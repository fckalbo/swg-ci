"""W3-K round 4 (F-131 closed for real): the content workers sign in to Mongo with their own
least-privilege accounts, never with root.

The four content workers parse attacker-supplied files (dlp-engine, dlp-worker,
saas-posture-worker, mail-engine). Round 3 kept the five sensitive keys off them but still
wrote the stack's MONGODB_URI into their secrets files, and that URI is built from
MONGODB_ROOT_USER / MONGODB_ROOT_PASSWORD (appliance-cli/internal/stackenv/compose_env.go).

Covered here, without Docker:
  - the bash writer (prep_write_service_secrets, run for real on a made-up stack .env) and the
    Go writer's table (service_secrets.go; the Go writer itself is run by
    appliance-cli/internal/stackenv/service_secrets_mongo_accounts_test.go);
  - every compose file that defines a content worker, and every stack command the product and
    the lab render (merged as compose merges depends_on / env_file);
  - scripts/runtime/mongo-rs-init-compose.sh: the accounts, their roles, and when they are made.
"""

from __future__ import annotations

import json
import os
import re
import stat
import subprocess
from pathlib import Path
from urllib.parse import unquote_plus

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
LIB = ROOT / "scripts/appliance/stack-prepare/lib-stack-prepare.sh"
GO_TABLE = ROOT / "appliance-cli/internal/stackenv/service_secrets.go"
INIT_SCRIPT = ROOT / "scripts/runtime/mongo-rs-init-compose.sh"
DATABASE_PY = ROOT / "sidecar/app/database.py"

# service -> (database account, stack .env key of its password)
ACCOUNTS = {
    "dlp-engine": ("swg_dlp_engine", "MONGODB_DLP_ENGINE_PASSWORD"),
    "dlp-worker": ("swg_dlp_worker", "MONGODB_DLP_WORKER_PASSWORD"),
    "saas-posture-worker": ("swg_saas_posture_worker", "MONGODB_SAAS_POSTURE_WORKER_PASSWORD"),
    "mail-engine": ("swg_mail_engine", "MONGODB_MAIL_ENGINE_PASSWORD"),
    # Ruling W9-1 ACCOUNTS (as W9-1 R3): the SIEM exporter's account.
    "siem-exporter": ("swg_siem_exporter", "MONGODB_SIEM_EXPORTER_PASSWORD"),
}
CONTENT_WORKERS = tuple(ACCOUNTS)
ROOT_KEYS = ("MONGODB_ROOT_USER", "MONGODB_ROOT_PASSWORD")

FIXTURE_ROOT_USER = "fixture_root_admin"
FIXTURE_ROOT_PW = "fixture-root-pw+/="
# As compose_env.go writes it into the stack .env for the sidecars.
FIXTURE_ROOT_URI = (
    "mongodb://fixture_root_admin:fixture-root-pw%2B%2F%3D@mongo-rs-0:27017/?replicaSet=rs0&authSource=admin"
)
# Awkward on purpose: '+', '/', '=' (base64), a blank, '$', '#', a double quote, a backslash.
FIXTURE_WORKER_PW = {
    "MONGODB_DLP_ENGINE_PASSWORD": "fixture-dlp-engine+/=",
    "MONGODB_DLP_WORKER_PASSWORD": "fixture dlp worker $x #y",
    "MONGODB_SAAS_POSTURE_WORKER_PASSWORD": 'fixture-saas"q"\\b',
    "MONGODB_MAIL_ENGINE_PASSWORD": "fixture-mail~engine",
    "MONGODB_SIEM_EXPORTER_PASSWORD": "fixture-siem exporter+/=$x",
}

# Stack commands (file lists) the product and the lab render. Read from the scripts that build
# them, so a new overlay in one of them is covered without editing this test.
COMMUNITY_LIB = ROOT / "scripts/release/lib-community-compose.sh"
MODULES_LIB = ROOT / "scripts/appliance/lib-modules.sh"
DEPLOY_APPLIANCE = ROOT / "scripts/appliance/deploy-appliance.sh"
DEPLOY_LAB_HA = ROOT / "scripts/appliance/deploy-lab-appliance-ha.sh"


# ---------------------------------------------------------------------------------------------
# helpers


def _env_with(values: dict[str, str]) -> str:
    """A stack .env as Setup writes it: every value single-quoted (none of these holds one)."""
    return "".join(f"{k}='{v}'\n" for k, v in sorted(values.items()))


def _run_lib(root: Path, call: str) -> subprocess.CompletedProcess[str]:
    script = (
        'set -euo pipefail; ROOT=$1; log() { echo "$*" >&2; }; die() { echo "die: $*" >&2; exit 1; }; '
        f'source "$2"; {call}'
    )
    return subprocess.run(
        ["bash", "-c", script, "bash", str(root), str(LIB)],
        capture_output=True,
        text=True,
        timeout=60,
    )


def _bash_writer(tmp: Path, values: dict[str, str]) -> dict[str, str]:
    root = tmp / "root"
    root.mkdir(parents=True)
    (root / ".env").write_text(_env_with(values), encoding="utf-8")
    proc = _run_lib(root, "prep_write_service_secrets")
    assert proc.returncode == 0, proc.stderr
    return {p.name: p.read_text(encoding="utf-8") for p in sorted((root / "secrets").iterdir())}


def _parse_env_file(body: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in body.splitlines():
        if not line or "=" not in line:
            continue
        k, v = line.split("=", 1)
        if len(v) >= 2 and v[0] == v[-1] == "'":
            v = v[1:-1]
        out[k] = v
    return out


def _uri_user_password(uri: str) -> tuple[str, str]:
    """User and password as pymongo decodes them (unquote_plus on the userinfo)."""
    assert uri.startswith("mongodb://"), uri
    rest = uri[len("mongodb://") :]
    userinfo = rest[: rest.rindex("@")]
    user, _, pw = userinfo.partition(":")
    return unquote_plus(user), unquote_plus(pw)


def _all_fixture_values() -> dict[str, str]:
    values = {
        "MONGODB_ROOT_USER": FIXTURE_ROOT_USER,
        "MONGODB_ROOT_PASSWORD": FIXTURE_ROOT_PW,
        "MONGODB_URI": FIXTURE_ROOT_URI,
        "REDIS_PASSWORD": "fixture-redis",
        "DLP_ENGINE_INTERNAL_TOKEN": "fixture-dlp-engine-internal-token-0123456789",
        "MAIL_ENGINE_TOKEN": "fixture-mail-engine-token",
    }
    values.update(FIXTURE_WORKER_PW)
    return values


def _assert_no_root(name: str, body: str) -> None:
    for needle in (FIXTURE_ROOT_USER, FIXTURE_ROOT_PW, "fixture-root-pw", FIXTURE_ROOT_URI, *ROOT_KEYS):
        assert needle not in body, f"{name} carries Mongo root material ({needle!r})"


# ---------------------------------------------------------------------------------------------
# writers


def test_bash_writer_gives_each_content_worker_its_own_account_never_root(tmp_path: Path) -> None:
    files = _bash_writer(tmp_path, _all_fixture_values())
    for service, (user, pw_key) in ACCOUNTS.items():
        name = f"{service}.env"
        body = files[name]
        env = _parse_env_file(body)
        assert "MONGODB_URI" in env, f"{name} has no MONGODB_URI"
        got_user, got_pw = _uri_user_password(env["MONGODB_URI"])
        assert got_user == user, f"{name}: MONGODB_URI signs in as {got_user!r}, want {user!r}"
        assert got_pw == FIXTURE_WORKER_PW[pw_key], f"{name}: the password in MONGODB_URI is not {pw_key}"
        assert env["MONGODB_URI"].endswith("@mongo-rs-0:27017/?replicaSet=rs0&authSource=admin"), env["MONGODB_URI"]
        _assert_no_root(name, body)
        # No other worker's password either.
        for other_key, other_pw in FIXTURE_WORKER_PW.items():
            if other_key != pw_key:
                assert other_key not in body and other_pw not in got_pw, f"{name} carries {other_key}"


def test_bash_writer_never_falls_back_to_the_root_uri(tmp_path: Path) -> None:
    """A worker without its own password gets no database address at all, never the stack's."""
    values = _all_fixture_values()
    for key in FIXTURE_WORKER_PW:
        values.pop(key)
    files = _bash_writer(tmp_path, values)
    for service in CONTENT_WORKERS:
        name = f"{service}.env"
        assert "MONGODB_URI" not in files[name], f"{name} got a MONGODB_URI without its own account password"
        _assert_no_root(name, files[name])


def test_bash_writer_hands_the_account_passwords_to_mongo_rs_init_only(tmp_path: Path) -> None:
    """mongodb.env (mongo-rs-init's file) carries the four passwords; no sidecar or worker file does."""
    files = _bash_writer(tmp_path, _all_fixture_values())
    mongodb = _parse_env_file(files["mongodb.env"])
    for key, pw in FIXTURE_WORKER_PW.items():
        assert mongodb.get(key) == pw, f"mongodb.env must carry {key} for mongo-rs-init"
    for name, body in files.items():
        if name == "mongodb.env":
            continue
        for key in FIXTURE_WORKER_PW:
            assert f"{key}=" not in body, f"{name} must not carry {key}"


def _go_table_blocks() -> dict[str, str]:
    text = GO_TABLE.read_text(encoding="utf-8")
    start = text.index("var ServiceSecretFiles = []ServiceSecretFile{")
    body = text[start:]
    blocks: dict[str, str] = {}
    for m in re.finditer(r'Name:\s*"([^"]+)"', body):
        name = m.group(1)
        nxt = body.find("Name:", m.end())
        blocks.setdefault(name, body[m.start() : nxt if nxt > 0 else len(body)])
    return blocks


def test_go_writer_table_never_copies_root_or_the_stack_uri_to_a_worker() -> None:
    blocks = _go_table_blocks()
    for service, (user, pw_key) in ACCOUNTS.items():
        block = blocks.get(f"{service}.env")
        assert block, f"{service}.env missing from ServiceSecretFiles"
        keys = re.search(r"Keys:\s*\[\]string\{(.*?)\}", block, re.S)
        listed = re.findall(r'"([^"]+)"', keys.group(1)) if keys else []
        for forbidden in ("MONGODB_URI", *ROOT_KEYS):
            assert forbidden not in listed, f"Go table copies {forbidden} into {service}.env"
        assert f'"{user}"' in block and f'"{pw_key}"' in block, (
            f"Go table must build {service}.env's MONGODB_URI from account {user} / {pw_key}"
        )
    mongodb = blocks["mongodb.env"]
    for _user, pw_key in ACCOUNTS.values():
        assert f'"{pw_key}"' in mongodb, f"Go table: mongodb.env must carry {pw_key} for mongo-rs-init"


def test_bash_stack_prepare_adds_missing_account_passwords(tmp_path: Path) -> None:
    """Box without amastan-priv (or before merge-missing): the passwords are minted, never changed."""
    root = tmp_path / "root"
    root.mkdir()
    keep = "fixture-keep+/="
    envf = root / ".env"
    envf.write_text(
        "# made-up stack .env\nREDIS_PASSWORD=fixture-redis\n"
        f"MONGODB_DLP_ENGINE_PASSWORD={keep}\nMONGODB_DLP_WORKER_PASSWORD=\n",
        encoding="utf-8",
    )
    os.chmod(envf, 0o600)
    proc = _run_lib(root, "prep_ensure_mongo_worker_passwords")
    assert proc.returncode == 0, proc.stderr
    text = envf.read_text(encoding="utf-8")
    env = _parse_env_file(text)
    assert env["MONGODB_DLP_ENGINE_PASSWORD"] == keep, "an existing password must never change"
    assert env["REDIS_PASSWORD"] == "fixture-redis" and text.startswith("# made-up stack .env\n")
    # Ruling W9-1 ACCOUNTS-P3: exact over every account of the table (the exporter's included).
    all_keys = {pw for _u, pw in ACCOUNTS.values()}
    assert {k for k in env if re.fullmatch(r"MONGODB_[A-Z_]+_PASSWORD", k)} == all_keys, sorted(env)
    minted = [env.get(k, "") for k in sorted(all_keys - {"MONGODB_DLP_ENGINE_PASSWORD"})]
    for value in minted:
        assert len(value) == 44 and re.fullmatch(r"[A-Za-z0-9+/]{43}=", value), "32 random bytes, base64"
    assert len(set(minted + [keep])) == len(ACCOUNTS), "every account gets its own password"
    assert text.count("MONGODB_DLP_WORKER_PASSWORD=") == 1, "a blank line is replaced, not doubled"
    assert stat.S_IMODE(envf.stat().st_mode) == 0o600
    for value in minted:
        assert value not in proc.stdout + proc.stderr, "a minted value was printed"
    # Second run: nothing to add, nothing changes.
    before = envf.read_bytes()
    proc = _run_lib(root, "prep_ensure_mongo_worker_passwords")
    assert proc.returncode == 0, proc.stderr
    assert envf.read_bytes() == before


def test_stack_start_mints_before_it_writes_the_secrets_files() -> None:
    text = LIB.read_text(encoding="utf-8")
    body = text[text.index("\namastan_stack_prepare() {") :]
    body = body[: body.index("\n}\n")]
    calls = [line.strip() for line in body.splitlines() if line.strip().startswith("prep_")]
    assert "prep_ensure_mongo_worker_passwords" in calls, "stack start must mint missing account passwords"
    assert calls.index("prep_merge_missing_secrets") < calls.index("prep_ensure_mongo_worker_passwords")
    assert calls.index("prep_ensure_mongo_worker_passwords") < calls.index("prep_write_service_secrets")
    assert calls.index("prep_write_service_secrets") < calls.index("prep_mongo_rs")


# ---------------------------------------------------------------------------------------------
# compose files


def _compose_files_defining_content_workers() -> list[Path]:
    found: list[Path] = []
    for path in sorted(ROOT.rglob("*.yml")) + sorted(ROOT.rglob("*.yaml")):
        rel = path.relative_to(ROOT).as_posix()
        if any(p in rel for p in ("node_modules/", "third_party/", ".venv/", "vendor/", "tests/")):
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        if any(re.search(rf"(?m)^  {re.escape(n)}:", text) for n in CONTENT_WORKERS):
            found.append(path)
    return found


class _Tagged:
    def __init__(self, tag: str, value: object) -> None:
        self.tag = tag
        self.value = value


class _ComposeLoader(yaml.SafeLoader):
    """Keeps compose's !override / !reset tags so the merge below can honour them."""


def _tagged(loader: yaml.SafeLoader, suffix: str, node: yaml.Node) -> _Tagged:
    if isinstance(node, yaml.MappingNode):
        value: object = loader.construct_mapping(node, deep=True)
    elif isinstance(node, yaml.SequenceNode):
        value = loader.construct_sequence(node, deep=True)
    else:
        value = loader.construct_scalar(node)
    return _Tagged(suffix, value)


_ComposeLoader.add_multi_constructor("!", _tagged)


def _load(rel: str) -> dict:
    return yaml.load((ROOT / rel).read_text(encoding="utf-8"), Loader=_ComposeLoader) or {}


def _plain(v: object) -> object:
    return v.value if isinstance(v, _Tagged) else v


def _as_dep_map(v: object) -> dict:
    v = _plain(v)
    if v is None or v == "":
        return {}
    if isinstance(v, list):
        return {name: {"condition": "service_started"} for name in v}
    return dict(v)


def _as_list(v: object) -> list:
    v = _plain(v)
    if v is None:
        return []
    return list(v) if isinstance(v, list) else [v]


def _merged(files: list[str]) -> dict[str, dict]:
    """Per service: depends_on and env_file after compose's merge of `files` in order."""
    out: dict[str, dict] = {}
    for rel in files:
        services = _load(rel).get("services") or {}
        for name, svc in services.items():
            svc = _plain(svc) or {}
            cur = out.setdefault(name, {"depends_on": {}, "env_file": [], "defined_in": []})
            cur["defined_in"].append(rel)
            if "depends_on" in svc:
                raw = svc["depends_on"]
                if isinstance(raw, _Tagged) and raw.tag in ("override", "reset"):
                    cur["depends_on"] = _as_dep_map(raw)
                else:
                    cur["depends_on"].update(_as_dep_map(raw))
            if "env_file" in svc:
                raw = svc["env_file"]
                entries = [e if isinstance(e, str) else e.get("path") for e in _as_list(raw)]
                if isinstance(raw, _Tagged) and raw.tag in ("override", "reset"):
                    cur["env_file"] = entries
                else:
                    cur["env_file"] += entries
    return out


def _dash_f(line: str) -> list[str]:
    return re.findall(r"-f\s+(\S+)", line)


def _modules(layout: str) -> list[str]:
    text = MODULES_LIB.read_text(encoding="utf-8")
    body = text[text.index("amastan_modules_files() {") :]
    m = re.search(rf"(?ms)^\s+{layout}(?:\|[a-z]+)?\)\s*\n(.*?);;", body)
    assert m, f"layout {layout} not found in {MODULES_LIB.name}"
    return re.findall(r'"(compose/[^"]+|third_party/[^"]+)"', m.group(1))


def _stacks() -> dict[str, list[str]]:
    stacks: dict[str, list[str]] = {}
    community = COMMUNITY_LIB.read_text(encoding="utf-8")
    m = re.search(r"community_compose_base_for_layout\(\) \{.*?printf '%s' \"([^\"]+)\"", community, re.S)
    assert m, "community compose base not found"
    for pack in ("lite", "community"):
        files = [f.replace("${pack}", pack) for f in _dash_f(m.group(1))]
        files += _modules("lite") + ["compose/community/appliance-product-profiles.yml"]
        if pack == "community":
            files.append("compose/community/appliance-ai-guard.yml")
        stacks[f"product {pack}"] = files
    deploy = DEPLOY_APPLIANCE.read_text(encoding="utf-8")
    body = deploy[deploy.index("compose_base_for_layout() {") :]
    for layout in ("ha", "standard", "lite"):
        lm = re.search(rf"(?ms)^\s+{layout}\)\s*\n\s*printf '%s' ['\"]([^'\"]+)['\"]", body)
        assert lm, f"deploy-appliance.sh layout {layout} not found"
        files = [f.replace("${PACK:-lite}", "lite") for f in _dash_f(lm.group(1))]
        files += _modules("ha" if layout == "ha" else "lite")
        stacks[f"lab deploy-appliance {layout}"] = files
    lab = DEPLOY_LAB_HA.read_text(encoding="utf-8")
    hm = re.search(r"(?m)^HA_COMPOSE='([^']+)'", lab)
    assert hm, "HA_COMPOSE not found in deploy-lab-appliance-ha.sh"
    stacks["lab HA"] = _dash_f(hm.group(1))
    stacks["lab HA with mail inbound"] = _dash_f(hm.group(1)) + ["docker-compose.mail-inbound.yml"]
    # Deprecated appliance-data overlay (header of docker-compose.appliance-data.yml): its
    # depends_on: !reset must still wait on mongo-rs-init for every content worker it redefines.
    stacks["lab appliance-data overlay"] = [
        "docker-compose.yml",
        "docker-compose.no-gpu.local.yml",
        "docker-compose.lab-appliance.yml",
        "docker-compose.appliance-data.yml",
    ]
    for name, files in stacks.items():
        missing = [f for f in files if not (ROOT / f).is_file()]
        assert not missing, f"{name}: files not in the repository: {missing}"
    return stacks


def test_compose_content_workers_never_receive_root_or_the_stack_uri() -> None:
    files = _compose_files_defining_content_workers()
    assert any(p.name == "docker-compose.yml" for p in files)
    failures: list[str] = []
    for path in files:
        services = (yaml.load(path.read_text(encoding="utf-8"), Loader=_ComposeLoader) or {}).get("services") or {}
        for name in CONTENT_WORKERS:
            svc = _plain(services.get(name))
            if not svc:
                continue
            env = _plain(svc.get("environment")) or {}
            items = env.items() if isinstance(env, dict) else (
                (e.split("=", 1)[0], e.split("=", 1)[1] if "=" in e else "") for e in env
            )
            for key, value in items:
                value = "" if value is None else str(value)
                if key in ROOT_KEYS or key == "MONGODB_URI":
                    failures.append(f"{path.relative_to(ROOT)} {name}: environment sets {key}")
                for ref in ("MONGODB_ROOT_USER", "MONGODB_ROOT_PASSWORD", "MONGODB_URI"):
                    if re.search(rf"\$\{{?{ref}\b", value):
                        failures.append(f"{path.relative_to(ROOT)} {name}: {key} interpolates {ref}")
            for entry in _as_list(svc.get("env_file")):
                entry = entry if isinstance(entry, str) else entry.get("path")
                if entry != f"./secrets/{name}.env":
                    failures.append(f"{path.relative_to(ROOT)} {name}: env_file {entry} (only its own file)")
    assert not failures, "content workers get Mongo root material:\n" + "\n".join(failures)


def test_every_stack_starts_the_content_workers_after_mongo_rs_init() -> None:
    """Upgrade: the init job creates the accounts before any content worker starts."""
    failures: list[str] = []
    for stack, files in _stacks().items():
        merged = _merged(files)
        assert "mongo-rs-init" in merged, f"{stack}: no mongo-rs-init"
        for name in CONTENT_WORKERS:
            if name not in merged:
                continue
            dep = merged[name]["depends_on"].get("mongo-rs-init")
            cond = dep.get("condition") if isinstance(dep, dict) else None
            if cond != "service_completed_successfully":
                failures.append(f"{stack}: {name} depends_on mongo-rs-init = {dep!r}")
    assert not failures, "\n".join(failures)


def test_every_stack_gives_mongo_rs_init_the_mongodb_secrets_file() -> None:
    failures: list[str] = []
    for stack, files in _stacks().items():
        init = _merged(files)["mongo-rs-init"]
        if "./secrets/mongodb.env" not in init["env_file"]:
            failures.append(f"{stack}: mongo-rs-init env_file = {init['env_file']}")
    assert not failures, "mongo-rs-init cannot read the account passwords:\n" + "\n".join(failures)


# ---------------------------------------------------------------------------------------------
# mongo-rs-init-compose.sh


def _init_spec() -> dict:
    text = INIT_SCRIPT.read_text(encoding="utf-8")
    m = re.search(r"<<'JSON'(?: \|\| true)?\n(.*?)\nJSON\n", text, re.S)
    assert m, "mongo-rs-init-compose.sh must hold the content accounts as a JSON heredoc"
    return json.loads(m.group(1))


# Never on a content account: root-equivalent, user or role administration, cluster or
# database-wide destruction, or document deletion (no worker deletes).
FORBIDDEN_ROLES = {"root", "dbOwner", "userAdmin", "userAdminAnyDatabase", "dbAdmin", "dbAdminAnyDatabase",
                   "readWriteAnyDatabase", "readAnyDatabase", "clusterAdmin", "clusterManager", "clusterMonitor",
                   "hostManager", "restore", "backup", "__system", "readWrite", "read"}
ALLOWED_ACTIONS = {"find", "insert", "update", "createIndex", "createCollection"}
# Ruling W9-1 ACCOUNTS: the SIEM exporter also watches (changeStream) what it exports, and holds
# no createIndex or createCollection; its exact set is pinned in test_w3_k_r5 and test_w9_1e.
ALLOWED_ACTIONS_OF = {"siem-exporter": {"find", "changeStream", "insert", "update"}}


def test_init_script_accounts_are_least_privilege() -> None:
    spec = _init_spec()
    assert spec["database"] == "swg"
    accounts = {a["service"]: a for a in spec["accounts"]}
    assert set(accounts) == set(CONTENT_WORKERS)
    roles_seen = set()
    for service, (user, pw_key) in ACCOUNTS.items():
        a = accounts[service]
        assert a["user"] == user and a["password_env"] == pw_key, a
        assert a["role"] not in FORBIDDEN_ROLES and a["role"].startswith("amastan_"), a["role"]
        roles_seen.add(a["role"])
        for coll, actions in a["collections"].items():
            assert re.fullmatch(r"[a-z_]+", coll), f"{service}: {coll!r} is not one named collection"
            allowed = ALLOWED_ACTIONS_OF.get(service, ALLOWED_ACTIONS)
            assert set(actions) <= allowed, f"{service} {coll}: {sorted(set(actions) - allowed)}"
    assert len(roles_seen) == 5, "one role per account"
    # W3-K r5 (CTO ruling 1): no shared init grants. The workers start with
    # database.init_mongo_worker (no index build, no rbi_sessions migration).
    assert "init_index_collections" not in spec and "init_find_collections" not in spec, sorted(spec)
    # The script gives the role no inherited role and no other database.
    text = INIT_SCRIPT.read_text(encoding="utf-8")
    js = text[text.index("CONTENT_ACCOUNTS_JS") :]
    assert "roles: []" in js, "the custom role inherits no built-in role"
    assert "db: spec.database" in js and "anyResource" not in js and "cluster:" not in js


def test_content_workers_do_not_run_the_full_database_init() -> None:
    """W3-K r5 (CTO ruling 1): database.init_mongo builds the appliance's indexes and runs the
    rbi_sessions migration; it stays the sidecar's. The four content workers start with
    database.init_mongo_worker, so their accounts need no grant for either."""
    text = DATABASE_PY.read_text(encoding="utf-8")
    assert "async def init_mongo():" in text and "async def init_mongo_worker():" in text
    for rel in ("dlp_engine_service.py", "dlp_worker_service.py", "saas_posture_worker_service.py",
                "mail_engine/service.py"):
        code = (ROOT / "sidecar/app" / rel).read_text(encoding="utf-8")
        assert "database.init_mongo_worker()" in code and "database.init_mongo()" not in code, rel


def test_worker_collections_cover_what_their_code_uses() -> None:
    """Each account reaches the collections its worker's code names (file evidence below)."""
    app = ROOT / "sidecar/app"
    fwd = app / "workers/siem_forwarder.py"
    evidence = {
        "dlp-engine": {
            "dlp_policies": ({"find"}, app / "dlp/policy.py", 'authenticated_collection("dlp_policies")'),
        },
        "dlp-worker": {
            "dlp_events": ({"insert"}, app / "dlp/verdict.py", "database.dlp_events_collection"),
            "dlp_custom_rules": ({"find"}, app / "dlp/custom_rules.py", "database.dlp_custom_rules_collection"),
            "dlp_exceptions": ({"find"}, app / "dlp/exceptions.py", 'authenticated_collection("dlp_exceptions")'),
            "dlp_policies": ({"find"}, app / "dlp/policy.py", 'authenticated_collection("dlp_policies")'),
        },
        "saas-posture-worker": {
            c: ({"find", "insert", "update"}, app / "saas_posture/store.py", f'"{c}_collection"')
            for c in ("saas_posture_connectors", "saas_posture_inventory", "saas_posture_findings")
        },
        "mail-engine": {
            "mail_settings": ({"find", "insert", "update"}, app / "mail_engine/settings.py", '_COLLECTION = "mail_settings"'),
            "mail_deliveries": ({"find", "insert", "update", "createIndex"}, app / "mail_engine/outbound.py",
                                '_COLLECTION = "mail_deliveries"'),
            # F-340 (W3-P): dedicated status collection — not notifications_inbox.
            "mail_engine_status": ({"find", "insert", "update"}, app / "mail_engine/sync_graph.py",
                                   '_STATUS_COLLECTION = "mail_engine_status"'),
        },
        # Ruling W9-1 ACCOUNTS-P3 (W9-1 R3 section 13.2): what the SIEM exporter reads, watches and writes.
        "siem-exporter": {
            **{c: ({"find", "changeStream"}, fwd, needle) for c, needle in (
                ("admin_audit", "admin = database.admin_audit_collection"),
                ("admin_audit_checkpoints", "checkpoints = _checkpoints_coll()"),
                ("dlp_cases", "dlp_cases = database.dlp_cases_collection"),
                ("dlp_events", "dlp = database.dlp_events_collection"),
                ("investigation_cases", "inv_cases = database.investigation_cases_collection"),
                ("offline_heavy_actions", "offline = database.offline_heavy_actions_collection"),
                ("requests", "reqs = database.mongo_collection"),
            )},
            "notifications_inbox": ({"find", "changeStream", "insert", "update"}, fwd,
                                    "notifications_inbox.upsert_firing("),
            "siem_dead_letter": ({"insert"}, fwd, "coll = database.siem_dead_letter_collection"),
        },
    }
    accounts = {a["service"]: a for a in _init_spec()["accounts"]}
    for service, colls in evidence.items():
        granted = accounts[service]["collections"]
        for coll, (actions, path, needle) in colls.items():
            assert needle in path.read_text(encoding="utf-8"), f"{path.name} no longer names {needle}"
            assert actions <= set(granted.get(coll, [])), f"{service} needs {sorted(actions)} on {coll}"
        extra = set(granted) - set(colls)
        assert not extra, f"{service} is granted collections its code does not use: {sorted(extra)}"
    assert set(evidence) == set(ACCOUNTS), f"no evidence for {sorted(set(ACCOUNTS) - set(evidence))}"


def _code(text: str) -> str:
    return "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))


def test_init_script_ensures_the_accounts_on_every_start_without_argv_passwords() -> None:
    text = INIT_SCRIPT.read_text(encoding="utf-8")
    code = _code(text)
    assert "ensure_content_accounts()" in code
    # Restart / upgrade path: ensured before the early exit when a PRIMARY already exists.
    early = code[code.index("Replica set already has PRIMARY") :]
    early = early[: early.index("exit 0")]
    assert "ensure_content_accounts" in early, "restart/upgrade path must create or update the accounts"
    # Fresh install: ensured after the root user exists.
    tail = code[code.index("Ensuring root user") :]
    assert "ensure_content_accounts" in tail, "fresh install must create the accounts after root"
    # Idempotent: create or update both the role and the user.
    for op in ("createRole", "updateRole", "createUser", "updateUser"):
        assert op in code, op
    # Passwords: from the container environment inside mongosh, never expanded on a command line.
    for _user, pw_key in ACCOUNTS.values():
        assert not re.search(rf"\$\{{?{pw_key}\b", code), f"{pw_key} expanded by the shell"
    assert "process.env[a.password_env]" in code
    # Root still signs in with its password on stdin (F-132).
    assert re.search(r"printf '%s\\n' \"\$\{MONGODB_ROOT_PASSWORD\}\" \| mongosh", code)
