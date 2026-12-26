"""W7 AS-2a: endpoint activity is never exported (support bundle, SIEM export, logs).

CTO ruling (W7 ACTIVITY NEVER-EXPORTED CLAIM, build plan §13): "activity records are never in a
support bundle or a SIEM export" is enforced by tests, and those tests block the W7 merge. Design
``reports/w7-endpoint-activity-plan.md`` §3.10: not in backups, support bundles, logs or SIEM; logs
and support bundles carry counts only.

Activity data here means: the ``endpoint_activity`` rows (AS-2), the switch document
(``endpoint_switches``), the directory groups and their members, the ``activity_session_users`` AS-1
stores on ``pilot_endpoints``, and the notice contact. Every value below is seeded so that it is easy
to find; none may come out.
"""

from __future__ import annotations

import ast
import asyncio
import io
import json
import logging
import tarfile
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock

import pytest
from fastapi.testclient import TestClient

from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app.directory_sync import store as dstore
from sidecar.app.directory_sync.models import DirectoryGroupRecord, InventoryRecord, InventorySnapshot
from sidecar.app.endpoint_activity import policy
from sidecar.app.integrations import support_bundle as bundle_mod
from sidecar.app.pilot import desired_state as ds
from sidecar.app.workers import siem_forwarder as siem
from sidecar.tests.fake_directory_groups import FakeGroupsCollection
from sidecar.tests.test_endpoint_activity_heartbeat import _beat, pc  # noqa: F401 - pytest fixture
from sidecar.tests.test_endpoint_activity_switches import (  # noqa: F401 - box, trail: pytest fixtures
    CHANGED_AT,
    OFF,
    TENANT,
    DocColl,
    _app,
    _principal,
    box,
    trail,
)

REPO = Path(__file__).resolve().parents[2]
APP = REPO / "sidecar" / "app"

# ---------------------------------------------------------------- seeded values, easy to find

SEED_SID = "S-1-5-21-4242424201-4242424202-4242424203-4277"
SEED_GROUP_SID = "S-1-5-21-4242424201-4242424202-4242424203-1277"
SEED_SAM = "seed.person.q7x"
SEED_ACCOUNT = f"SEEDCORP\\{SEED_SAM}"
SEED_DISPLAY = "Seedname Q7X Person"
SEED_GUID = "seed-guid-q7x-0001"
SEED_GROUP = "Seed Finance Q7X"
SEED_PATH = "C:\\Users\\seed.person.q7x\\Downloads\\seed-tool-q7x.exe"
SEED_FILE = "seed-payroll-q7x.xlsx"
SEED_HASH = "7a1c" * 16
SEED_CONTACT = "Seed desk q7x, extension 4277"
SEED_REASON = "seed reason q7x"
SEED_EXC = "seed-exception-message-q7x"
SEED_V = "seed-v-q7x"
SEEDS = (
    SEED_SID,
    SEED_GROUP_SID,
    SEED_SAM,
    SEED_DISPLAY,
    SEED_GUID,
    SEED_GROUP,
    SEED_PATH,
    SEED_FILE,
    SEED_HASH,
    SEED_CONTACT,
    SEED_REASON,
    SEED_EXC,
    SEED_V,
)

# Names of activity data. A store, a source, a mapper, a config key or a string in a builder that
# carries one of these is activity data.
ACTIVITY_STORES = ("endpoint_activity", "endpoint_switches", "activity_session_users", "pilot_endpoints")


def _leaks(text: str) -> list[str]:
    low = text.lower()
    return [s for s in SEEDS if s.lower() in low]


def _seed_switch_doc(**extra: Any) -> dict[str, Any]:
    doc = {
        "tenant_id": TENANT,
        "v": 1,
        "activity": {
            "box": {"on": True, "changed_at": CHANGED_AT, "changed_by": SEED_SAM},
            "groups": {SEED_GROUP_SID: {"on": True, "name": SEED_GROUP, "changed_by": SEED_SAM}},
            "notice": {"version": 2, "contact": SEED_CONTACT, "lang": "en"},
            "changed_at": CHANGED_AT,
        },
    }
    doc.update(extra)
    return doc


def _seed_activity_rows() -> list[dict[str, Any]]:
    return [
        {"tenant_id": TENANT, "device_id": "dev-1", "user_sid": SEED_SID, "person": SEED_ACCOUNT,
         "kind": "program_start", "program": {"path": SEED_PATH, "sha256": SEED_HASH}},
        {"tenant_id": TENANT, "device_id": "dev-1", "user_sid": SEED_SID, "person": SEED_ACCOUNT,
         "kind": "file_usb_write", "file": {"name": SEED_FILE, "sha256": SEED_HASH}},
    ]


def _seed_endpoint() -> dict[str, Any]:
    return {
        "device_id": "dev-1",
        "tenant_id": TENANT,
        "status": "active",
        "hostname": "PC-01",
        "activity_session_users": [{"sid": SEED_SID, "account": SEED_ACCOUNT, "session_id": 2}],
    }


async def _seed_directory() -> None:
    users = [
        InventoryRecord(object_guid=SEED_GUID, kind="user", name=SEED_SAM, ou_dn=f"OU={SEED_DISPLAY}",
                        last_seen="t", sid=SEED_SID),
    ]
    await dstore.save_snapshot(TENANT, InventorySnapshot(users=users, synced_at="t", selected_ou_dns=["OU=Staff"]))
    group = DirectoryGroupRecord(object_guid="grp-seed", sid=SEED_GROUP_SID, dn=f"CN={SEED_GROUP},OU=Staff",
                                 cn=SEED_GROUP, member_user_guids=[SEED_GUID], member_count=1)
    await dstore.replace_groups(TENANT, [group], synced_at="t")


class _RecordingMongo:
    """``mongo_client["swg"][name]``: records every collection a caller opens."""

    def __init__(self, colls: dict[str, Any]) -> None:
        self.colls = colls
        self.opened: list[str] = []

    def __getitem__(self, _db: str) -> Any:
        outer = self

        class _Db:
            def __getitem__(self, name: str) -> Any:
                outer.opened.append(name)
                return outer.colls.get(name)

        return _Db()


@pytest.fixture
def seeded(monkeypatch: pytest.MonkeyPatch):
    """Every store AS-1 writes (and AS-2's rows) holds seeded values; every Mongo open is recorded."""
    dstore.reset_memory_store()
    monkeypatch.setattr(database_mod, "mongo_client", None)
    # W11 round 5: group member lists live in Mongo only, so the groups go to W11's Mongo fake; the
    # snapshot still goes to the in-memory store, before Mongo is faked.
    groups = FakeGroupsCollection()
    monkeypatch.setattr(database_mod, "authenticated_collection",
                        lambda name: groups if name == dstore.GROUPS_COLLECTION else None)
    asyncio.run(_seed_directory())
    assert asyncio.run(dstore.list_groups(TENANT, members=True))[0].cn == SEED_GROUP
    colls = {
        "endpoint_activity": DocColl(_seed_activity_rows()),
        "endpoint_switches": DocColl([_seed_switch_doc()]),
        "pilot_endpoints": DocColl([_seed_endpoint()]),
        dstore.GROUPS_COLLECTION: groups,
    }
    mongo = _RecordingMongo(colls)
    monkeypatch.setattr(database_mod, "mongo_client", mongo)

    def _authed(name: str) -> Any:
        mongo.opened.append(name)
        return colls.get(name)

    monkeypatch.setattr(database_mod, "authenticated_collection", _authed)
    monkeypatch.setattr(config_mod, "AMASTAN_ACTIVITY_SENSOR_ALLOWED", True, raising=False)
    yield SimpleNamespace(colls=colls, mongo=mongo)
    dstore.reset_memory_store()


def _fake_run(log_tail: str = ""):
    """No Docker on the test host: ``docker logs sidecar`` answers ``log_tail``, the rest a fixed line."""

    def _run(argv, **_k):
        out = log_tail if argv[:2] == ["docker", "logs"] and argv[-1] == "sidecar" else "fake output\n"
        return SimpleNamespace(stdout=out, stderr="", returncode=0)

    return _run


def _bundle_text(raw: bytes) -> tuple[list[str], str]:
    blobs: list[str] = []
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as tar:
        names = tar.getnames()
        for member in tar.getmembers():
            f = tar.extractfile(member) if member.isfile() else None
            if f is not None:
                blobs.append(f.read().decode("utf-8", "replace"))
    return names, "\n".join(names + blobs)


# ---------------------------------------------------------------- 1. support bundle


def test_support_bundle_carries_no_activity_data(seeded, monkeypatch: pytest.MonkeyPatch) -> None:
    # The seeds really are in the stores (else this test would prove nothing).
    stored = json.dumps([c.docs for c in seeded.colls.values()])
    assert SEED_SID in stored and SEED_CONTACT in stored and SEED_PATH.replace("\\", "\\\\") in stored
    monkeypatch.setattr(bundle_mod.subprocess, "run", _fake_run("sidecar log line\n"))
    names, text = _bundle_text(bundle_mod.build_support_bundle_bytes())
    assert "config-redacted.json" in names and "logs/sidecar.tail.txt" in names, names
    assert _leaks(text) == []
    for store in ACTIVITY_STORES:
        assert store not in text, store
    assert seeded.mongo.opened == [], "the support bundle opened a Mongo collection"


def test_support_bundle_log_tail_carries_no_activity_values(box, trail, monkeypatch, caplog) -> None:
    """The bundle copies the sidecar log tail: the activity paths' log lines must carry no value."""
    caplog.set_level(logging.DEBUG)
    _drive_desired_block_failure(box, monkeypatch)
    _drive_switch_store_failure(box)
    tail = _records_text(caplog)
    assert "endpoint" in tail  # the paths logged something, so the tail is not empty
    monkeypatch.setattr(bundle_mod.subprocess, "run", _fake_run(tail))
    _names, text = _bundle_text(bundle_mod.build_support_bundle_bytes())
    assert _leaks(text) == []


_ACTIVITY_KEY_WORDS = frozenset(
    {"ACTIVITY", "SWITCH", "SWITCHES", "SID", "SIDS", "USER", "USERS", "ACCOUNT", "ACCOUNTS", "SESSION",
     "NOTICE", "CONTACT", "GROUP", "GROUPS", "MEMBER", "MEMBERS", "PERSON", "PEOPLE"}
)


def test_support_bundle_config_allowlist_names_no_activity_data(monkeypatch: pytest.MonkeyPatch) -> None:
    keys = [key for key, _kind, _enum in bundle_mod._TYPED_ALLOWLIST]
    assert keys, "the allowlist is empty: nothing to check"
    for key in keys:
        assert not (set(key.upper().split("_")) & _ACTIVITY_KEY_WORDS), key
    # Activity-shaped settings, in the environment and on config: none is copied.
    planted = {
        "AMASTAN_ACTIVITY_SENSOR_ALLOWED": "1",
        "SWG_ENDPOINT_ACTIVITY_NOTICE_CONTACT": SEED_CONTACT,
        "SWG_ACTIVITY_SESSION_USERS": json.dumps([{"sid": SEED_SID, "account": SEED_ACCOUNT}]),
        "SWG_ENDPOINT_SWITCHES": json.dumps(_seed_switch_doc()),
    }
    for name, value in planted.items():
        monkeypatch.setenv(name, value)
        monkeypatch.setattr(config_mod, name, value, raising=False)
    blob = json.dumps(bundle_mod._config_snapshot())
    assert _leaks(blob) == []
    for name in planted:
        assert name not in blob, name


_MONGO_NAMES = frozenset(
    {"database", "motor", "pymongo", "bson", "authenticated_collection", "authenticated_aggregate",
     "mongo_client", "mongo_collection", "find", "find_one", "aggregate", "watch", "count_documents"}
)


def _support_bundle_mongo_reads(source: str) -> list[str]:
    """Every way the module could reach Mongo or name an activity store (empty list = none)."""
    found: list[str] = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            found += [a.name for a in node.names if a.name.split(".")[0] in _MONGO_NAMES]
        elif isinstance(node, ast.ImportFrom):
            mod = (node.module or "").split(".")
            found += [m for m in mod if m in _MONGO_NAMES or m in ("endpoint_activity", "endpoint_switches")]
            found += [a.name for a in node.names if a.name in _MONGO_NAMES or a.name in ACTIVITY_STORES]
        elif isinstance(node, ast.Attribute) and node.attr in _MONGO_NAMES:
            found.append(node.attr)
        elif isinstance(node, ast.Name) and node.id in _MONGO_NAMES:
            found.append(node.id)
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            low = node.value.strip().lower()
            if low.startswith("endpoint_activity") or any(s in low for s in ACTIVITY_STORES):
                found.append(node.value)
    return found


def test_support_bundle_source_reads_no_mongo_collection() -> None:
    """Allowlist-only by construction: the builder imports no store and reads no collection at all.
    Adding any Mongo read, or naming an activity store, fails here."""
    source = (APP / "integrations" / "support_bundle.py").read_text()
    assert "def build_support_bundle_bytes" in source
    assert _support_bundle_mongo_reads(source) == []
    # The guard sees the reads it is meant to refuse.
    for mutated in (
        "from .. import database\nrows = database.authenticated_collection('endpoint_activity')\n",
        "from ..database import mongo_client\n",
        "x = coll.find_one({})\n",
        "NAME = 'endpoint_switches'\n",
    ):
        assert _support_bundle_mongo_reads(source + mutated), mutated


# ---------------------------------------------------------------- 2. SIEM export


class _AnyName(dict):
    """``reqs.database[name]``: a named collection for any name."""

    def __missing__(self, key: str) -> "_NamedColl":
        return _NamedColl(key)


class _NamedColl:
    def __init__(self, name: str) -> None:
        self.name = name

    @property
    def database(self) -> _AnyName:
        return _AnyName()


def _siem_registry(monkeypatch: pytest.MonkeyPatch) -> list[tuple[str, str, str]]:
    """Start the exporter's consumers with the streams stubbed: (collection, label, mapper) per source."""
    from sidecar.app import admin_audit_chain as aac

    seen: list[tuple[str, str, str]] = []

    async def _consume(coll, _pipeline, map_fn, label, _queue, *, ops=None):
        seen.append((str(getattr(coll, "name", "")), str(label), getattr(map_fn, "__name__", "")))

    async def _idle(*_a, **_k):
        await asyncio.sleep(3600)

    async def _cfg():
        return {"enabled": True, "include_notifications": True, "include_investigation_cases": True}

    monkeypatch.setattr(siem, "_consume_insert_stream", _consume)
    monkeypatch.setattr(siem, "_siem_batch_delivery_worker", _idle)
    monkeypatch.setattr(siem, "_siem_spill_drain_loop", _idle)
    monkeypatch.setattr(siem, "get_log_export_config", _cfg)
    monkeypatch.setattr(aac, "_checkpoints_coll", lambda: _NamedColl("admin_audit_checkpoints"))
    for attr, name in (
        ("admin_audit_collection", "admin_audit"),
        ("mongo_collection", "requests"),
        ("offline_heavy_actions_collection", "offline_heavy_actions"),
        ("dlp_events_collection", "dlp_events"),
        ("dlp_cases_collection", "dlp_cases"),
        ("investigation_cases_collection", "investigation_cases"),
    ):
        monkeypatch.setattr(database_mod, attr, _NamedColl(name))
    monkeypatch.setattr(database_mod, "background_leader", True)
    monkeypatch.setattr(database_mod, "shutdown_event", None)
    asyncio.run(asyncio.wait_for(siem._parallel_siem_consumers(MagicMock()), timeout=5.0))
    return seen


def _is_activity(name: str) -> bool:
    low = (name or "").lower()
    return any(s in low for s in ACTIVITY_STORES) or "activity" in low or "switch" in low


def test_siem_source_registry_has_no_activity_source(monkeypatch: pytest.MonkeyPatch) -> None:
    seen = _siem_registry(monkeypatch)
    colls = {c for c, _l, _m in seen}
    # Every source started and named its collection (a source that cannot be named cannot be checked).
    assert {"admin_audit", "requests", "dlp_events", "investigation_cases", "notifications_inbox"} <= colls, seen
    assert all(c and label and mapper for c, label, mapper in seen), seen
    for coll, label, mapper in seen:
        assert not _is_activity(coll) and not _is_activity(label) and not _is_activity(mapper), (coll, label, mapper)


def test_siem_export_modules_name_no_activity_store() -> None:
    """The exporter, its config, its format and its buffer name no activity store and no AS-1 field."""
    files = [
        APP / "workers" / "siem_forwarder.py",
        APP / "integrations" / "log_export.py",
        APP / "integrations" / "siem_format.py",
        APP / "integrations" / "export_buffer.py",
        APP / "integrations" / "siem_privacy.py",
    ]
    for path in files:
        text = path.read_text().lower()
        assert text, path
        for store in ACTIVITY_STORES + ("session_users", "endpoint_activity_"):
            assert store not in text, (path.name, store)


def test_siem_mappers_have_no_activity_mapper() -> None:
    mappers = [n for n in dir(siem) if n.startswith("siem_event_from_")]
    assert len(mappers) >= 6, mappers
    assert [n for n in mappers if _is_activity(n)] == []
    assert [n for n in dir(siem) if n.endswith("_PIPELINE") and _is_activity(n)] == []


# The SIEM consumer set, pinned (W7 lead ruling on AS-2a Q1, CTO rule added: a test, not a runtime guard).
# Each entry is (collection, label, mapper) as written in ``_parallel_siem_consumers``. The scan never
# passes silently: a registry it cannot see as plain literal calls is an error.
SIEM_CONSUMERS_PINNED = sorted(
    [
        ("database.admin_audit_collection", "admin_audit", "siem_event_from_admin_audit"),
        ("database.mongo_collection", "requests(block)", "siem_event_from_request"),
        ("database.offline_heavy_actions_collection", "offline_heavy_actions(blocked)",
         "siem_event_from_offline_heavy"),
        ("_checkpoints_coll()", "admin_audit_checkpoints", "siem_event_from_audit_checkpoint"),
        ("database.dlp_events_collection", "dlp_events", "siem_event_from_dlp"),
        ("database.dlp_cases_collection", "dlp_cases", "siem_event_from_dlp_case"),
        ("reqs.database['notifications_inbox']", "notifications", "siem_event_from_notification"),
        ("database.investigation_cases_collection", "investigation_cases", "_map_inv"),
    ]
)
_CONSUMER_FN = "_consume_insert_stream"
_CONSUMER_HOME = "_parallel_siem_consumers"
_FORWARDER = APP / "workers" / "siem_forwarder.py"
_RULING = "a new SIEM source needs a W7 lead / CTO ruling first (activity data is never exported); then update the pin"
# Iteration builds sources from a list. A ``while`` wait loop (the gated consumers wait for the export
# switch) is not iteration over sources: a while loop could only vary its source by an index or a computed
# value, and the plain-literal rule refuses both.
_LOOPS = (ast.For, ast.AsyncFor, ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)


def _resolve_collection(arg: ast.AST, assigned: dict[str, list[ast.AST]]) -> str | None:
    """A collection written as a plain literal: ``database.x``, or a name assigned once to ``database.x``,
    ``f()`` or ``a.b['literal']``. Anything else (computed, from a list or dict, a loop) is None."""
    def _plain(value: ast.AST) -> bool:
        if isinstance(value, ast.Attribute):
            return isinstance(value.value, ast.Name)
        if isinstance(value, ast.Call):
            return isinstance(value.func, ast.Name) and not value.args and not value.keywords
        if isinstance(value, ast.Subscript):
            return (isinstance(value.value, ast.Attribute) and isinstance(value.slice, ast.Constant)
                    and isinstance(value.slice.value, str))
        return False

    if isinstance(arg, ast.Attribute) and _plain(arg):
        return ast.unparse(arg)
    if isinstance(arg, ast.Name):
        values = assigned.get(arg.id, [])
        if len(values) == 1 and _plain(values[0]):
            return ast.unparse(values[0])
    return None


# What ``_parallel_siem_consumers`` starts, pinned (grok round 2, P2): the callee of every
# ``create_tracked_task(<callee>(...))``. The two gated wrappers each start exactly one pinned consumer.
SIEM_TASKS_PINNED = sorted(
    [_CONSUMER_FN] * 6
    + ["_gated_inv_consumer", "_gated_notification_consumer", "_siem_batch_delivery_worker", "_siem_spill_drain_loop"]
)
_GATED_WRAPPERS = ("_gated_inv_consumer", "_gated_notification_consumer")
_TASK_STARTERS = frozenset(
    {"create_task", "ensure_future", "TaskGroup", "start_soon", "run_coroutine_threadsafe", "to_thread",
     "run_in_executor", "wait", "as_completed", "Thread", "Process", "Timer", "shield", "wait_for"}
)
_AWAITS_ALLOWED = frozenset({"get_log_export_config", "asyncio.sleep", _CONSUMER_FN, "asyncio.gather"})


def _call_name(call: ast.Call) -> str:
    fn = call.func
    return fn.attr if isinstance(fn, ast.Attribute) else (fn.id if isinstance(fn, ast.Name) else "")


def _is_tracked_task(node: ast.AST) -> bool:
    return isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "create_tracked_task"


def _siem_task_errors(tree: ast.Module, home: ast.AST, forwarder: str) -> list[str]:
    """Every change stream outside ``_consume_insert_stream``, and every task, await or list entry in
    ``_parallel_siem_consumers`` that is not one of the pinned ones."""
    errors: list[str] = []
    consumer_def = next(
        (n for n in tree.body if isinstance(n, ast.AsyncFunctionDef | ast.FunctionDef) and n.name == _CONSUMER_FN),
        None,
    )
    inside = {id(n) for n in ast.walk(consumer_def)} if consumer_def is not None else set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "watch" \
                and id(node) not in inside:
            errors.append(f"{forwarder}:{node.lineno}: .watch( outside {_CONSUMER_FN}")
    tasks: list[str] = []
    for node in ast.walk(home):
        where = f"{forwarder}:{getattr(node, 'lineno', '?')}"
        if isinstance(node, ast.Call):
            name = _call_name(node)
            if name == "create_tracked_task":
                arg = node.args[0] if node.args else None
                if isinstance(arg, ast.Call) and isinstance(arg.func, ast.Name):
                    tasks.append(arg.func.id)
                else:
                    errors.append(f"{where}: create_tracked_task of {ast.unparse(arg) if arg else 'nothing'}")
            elif name == "gather":
                if ast.unparse(node) != "asyncio.gather(*consumer_tasks)":
                    errors.append(f"{where}: {ast.unparse(node)[:60]} (only asyncio.gather(*consumer_tasks))")
            elif name in _TASK_STARTERS:
                errors.append(f"{where}: {name}( starts a task outside the pinned set")
            elif name == "append":
                if not (node.args and _is_tracked_task(node.args[0])):
                    errors.append(f"{where}: appends {ast.unparse(node.args[0]) if node.args else 'nothing'}")
        elif isinstance(node, ast.List):
            errors += [f"{where}: list entry {ast.unparse(e)[:60]}" for e in node.elts if not _is_tracked_task(e)]
        elif isinstance(node, ast.Await):
            value = node.value
            if isinstance(value, ast.Name):
                continue
            if not (isinstance(value, ast.Call) and ast.unparse(value.func) in _AWAITS_ALLOWED):
                errors.append(f"{where}: awaits {ast.unparse(value)[:60]}")
    if sorted(tasks) != SIEM_TASKS_PINNED:
        errors.append(f"{_CONSUMER_HOME} starts {sorted(tasks)}, pinned {SIEM_TASKS_PINNED}")
    nested = {n.name: n for n in ast.walk(home) if isinstance(n, ast.AsyncFunctionDef | ast.FunctionDef)}
    for wrapper in _GATED_WRAPPERS:
        fn = nested.get(wrapper)
        starts = [n for n in ast.walk(fn) if isinstance(n, ast.Call) and _call_name(n) == _CONSUMER_FN] if fn else []
        if len(starts) != 1:
            errors.append(f"{wrapper} starts {len(starts)} consumers (pinned: exactly 1)")
    return errors


def _siem_registry_scan(sources: dict[str, str], *, forwarder: str) -> tuple[list[tuple[str, str, str]], list[str]]:
    """(collection, label, mapper) of every consumer in ``_parallel_siem_consumers`` of ``forwarder``, and every
    reason the registry cannot be seen as literal calls (an empty error list is the only pass)."""
    errors: list[str] = []
    found: list[tuple[str, str, str]] = []
    trees = {name: ast.parse(text) for name, text in sources.items()}
    tree = trees.get(forwarder)
    if tree is None:
        return [], [f"{forwarder} not found"]
    constants = {
        t.id: n.value.value
        for n in tree.body
        if isinstance(n, ast.Assign) and isinstance(n.value, ast.Constant) and isinstance(n.value.value, str)
        for t in n.targets
        if isinstance(t, ast.Name)
    }
    module_fns = {n.name for n in tree.body if isinstance(n, ast.FunctionDef | ast.AsyncFunctionDef)}
    homes = [n for n in tree.body if isinstance(n, ast.AsyncFunctionDef | ast.FunctionDef) and n.name == _CONSUMER_HOME]
    if len(homes) != 1:
        return [], [f"{_CONSUMER_HOME} defined {len(homes)} times at module level in {forwarder} (need exactly 1)"]
    home = homes[0]
    parents: dict[int, ast.AST] = {}
    for node in ast.walk(home):
        for child in ast.iter_child_nodes(node):
            parents[id(child)] = node
    assigned: dict[str, list[ast.AST]] = {}
    for node in ast.walk(home):
        targets = node.targets if isinstance(node, ast.Assign) else (
            [node.target] if isinstance(node, ast.AnnAssign | ast.AugAssign | ast.For | ast.AsyncFor) else [])
        for t in targets:
            for name in (n for n in ast.walk(t) if isinstance(n, ast.Name)):
                value = node.value if isinstance(node, ast.Assign | ast.AnnAssign) and t is name else None
                assigned.setdefault(name.id, []).append(value if value is not None else ast.Constant(None))
    nested_fns = {n.name for n in ast.walk(home) if isinstance(n, ast.FunctionDef | ast.AsyncFunctionDef)}
    accepted: set[int] = set()
    for call in (n for n in ast.walk(home) if isinstance(n, ast.Call)):
        fn = call.func
        if not (isinstance(fn, ast.Name) and fn.id == _CONSUMER_FN):
            continue
        accepted.add(id(fn))
        where = f"{forwarder}:{call.lineno}"
        up = parents.get(id(call))
        while up is not None and up is not home:
            if isinstance(up, _LOOPS):
                errors.append(f"{where}: consumer started inside a loop or comprehension")
                break
            up = parents.get(id(up))
        if len(call.args) != 5 or any(isinstance(x, ast.Starred) for x in call.args):
            errors.append(f"{where}: needs exactly 5 plain positional arguments")
            continue
        if any(k.arg is None or k.arg != "ops" for k in call.keywords):
            errors.append(f"{where}: only the keyword ops= is allowed (no **kwargs)")
        coll_arg, _pipe, map_arg, label_arg, _queue = call.args
        coll = _resolve_collection(coll_arg, assigned)
        if coll is None:
            errors.append(f"{where}: collection {ast.unparse(coll_arg)!r} is not a plain literal")
        if isinstance(map_arg, ast.Name) and (map_arg.id in module_fns or map_arg.id in nested_fns) \
                and map_arg.id not in assigned:
            mapper = map_arg.id
        else:
            mapper = None
            errors.append(f"{where}: map_fn {ast.unparse(map_arg)!r} is not a function defined by name")
        if isinstance(label_arg, ast.Constant) and isinstance(label_arg.value, str):
            label = label_arg.value
        elif isinstance(label_arg, ast.Name) and label_arg.id in constants:
            label = constants[label_arg.id]
        else:
            label = None
            errors.append(f"{where}: label {ast.unparse(label_arg)!r} is not a string literal")
        if coll and mapper and label:
            found.append((coll, label, mapper))
    if not accepted:
        errors.append(f"{_CONSUMER_HOME} calls {_CONSUMER_FN} nowhere")
    errors += _siem_task_errors(tree, home, forwarder)
    # Every other mention of the consumer anywhere (alias, import, attribute, reference, string) is an error.
    for name, t in trees.items():
        for node in ast.walk(t):
            hit = None
            if isinstance(node, ast.Name) and node.id == _CONSUMER_FN and id(node) not in accepted:
                hit = "reference"
            elif isinstance(node, ast.Attribute) and node.attr == _CONSUMER_FN:
                hit = "attribute"
            elif isinstance(node, ast.Import | ast.ImportFrom) and any(
                _CONSUMER_FN in (a.name, a.asname) for a in node.names
            ):
                hit = "import"
            elif isinstance(node, ast.Constant) and isinstance(node.value, str) and _CONSUMER_FN in node.value:
                hit = "string"
            elif isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef) and node.name == _CONSUMER_FN and not (
                name == forwarder and node in tree.body
            ):
                hit = "second definition"
            if hit:
                errors.append(f"{name}:{getattr(node, 'lineno', '?')}: {_CONSUMER_FN} {hit} (only direct calls "
                              f"in {_CONSUMER_HOME})")
    return sorted(found), errors


def _app_sources_mentioning_consumer() -> dict[str, str]:
    out = {}
    for path in sorted(APP.rglob("*.py")):
        text = path.read_text()
        if _CONSUMER_FN in text or path == _FORWARDER:
            out[str(path.relative_to(APP))] = text
    return out


_FWD = "workers/siem_forwarder.py"


def test_siem_consumer_set_is_pinned_and_holds_no_activity_store() -> None:
    sources = _app_sources_mentioning_consumer()
    assert _FWD in sources
    found, errors = _siem_registry_scan(sources, forwarder=_FWD)
    assert errors == [], f"the SIEM registry cannot be seen as literal calls: {errors}. {_RULING}"
    assert found == SIEM_CONSUMERS_PINNED, _RULING
    for coll, label, mapper in found:
        assert not _is_activity(coll) and not _is_activity(label) and not _is_activity(mapper), (coll, label, mapper)


def test_siem_registry_scan_refuses_what_it_cannot_see() -> None:
    """The scan fails (never passes) on a registry it cannot read as literal calls."""
    real = _FORWARDER.read_text()

    def _scan(forwarder_text: str, **others: str) -> tuple[list[tuple[str, str, str]], list[str]]:
        return _siem_registry_scan({_FWD: forwarder_text, **others}, forwarder=_FWD)

    found, errors = _scan(real)
    assert errors == [] and found == SIEM_CONSUMERS_PINNED
    home = f"async def {_CONSUMER_HOME}("
    assert real.count(home) == 1
    body_start = real.index(home)
    cases = {
        "renamed": real.replace(home, "async def _parallel_siem_consumers_v2("),
        "missing": real[:body_start] + "async def _gone(" + real[body_start + len(home):],
        "no call": real.replace(f"{_CONSUMER_FN}(", "_noop_stream(").replace(
            f"async def _noop_stream(", f"async def {_CONSUMER_FN}(", 1),
        "loop": real.replace(
            "    try:\n        await asyncio.gather(*consumer_tasks)",
            "    for coll, fn, label in SOURCES:\n"
            f"        consumer_tasks.append(create_tracked_task({_CONSUMER_FN}(coll, [], fn, label, queue)))\n"
            "    try:\n        await asyncio.gather(*consumer_tasks)", 1),
        "dict lookup": real.replace(
            "admin, ADMIN_INSERT_PIPELINE, siem_event_from_admin_audit",
            "COLLS['admin'], ADMIN_INSERT_PIPELINE, siem_event_from_admin_audit", 1),
        "computed map_fn": real.replace(
            "admin, ADMIN_INSERT_PIPELINE, siem_event_from_admin_audit",
            "admin, ADMIN_INSERT_PIPELINE, MAPPERS[0]", 1),
        "kwargs": real.replace("ops=frozenset({\"insert\", \"update\", \"replace\"}),", "**OPTS,", 1),
        "activity consumer": real.replace(
            "    try:\n        await asyncio.gather(*consumer_tasks)",
            "    acts = database.endpoint_activity_collection\n"
            "    consumer_tasks.append(create_tracked_task(_consume_insert_stream(\n"
            "        acts, ADMIN_INSERT_PIPELINE, siem_event_from_admin_audit, 'endpoint_activity', queue)))\n"
            "    try:\n        await asyncio.gather(*consumer_tasks)", 1),
    }
    for case, text in cases.items():
        assert text != real, case
        found, errors = _scan(text)
        assert errors or found != SIEM_CONSUMERS_PINNED, case
    # The single-file mutations above that keep the literal shape must still break the pin.
    assert _scan(cases["activity consumer"])[0] != SIEM_CONSUMERS_PINNED
    for case in ("renamed", "missing", "no call", "loop", "dict lookup", "computed map_fn", "kwargs"):
        assert _scan(cases[case])[1], case
    # Round 2 (grok P2): a consumer that does not go through _consume_insert_stream is refused too.
    gather = "    try:\n        await asyncio.gather(*consumer_tasks)"
    assert real.count(gather) == 1
    for case, plant in {
        "direct watch": "    _cs = admin.watch(pipeline=[], full_document='updateLookup')\n",
        "helper task": "    consumer_tasks.append(create_tracked_task(_extra_feed(queue), name='siem_extra'))\n",
        "awaited helper": "    await _extra_feed(queue)\n",
        "ensure_future": "    consumer_tasks.append(asyncio.ensure_future(_extra_feed(queue)))\n",
        "bare coroutine": "    consumer_tasks.append(_extra_feed(queue))\n",
    }.items():
        found, errors = _scan(real.replace(gather, plant + gather, 1))
        assert errors, case
        assert found == SIEM_CONSUMERS_PINNED, case  # the consumer pin alone would not see it
    helper = "\n\nasync def _extra_feed(q):\n    async with database.mongo_collection.watch() as cs:\n        pass\n"
    assert any(".watch(" in e for e in _scan(real + helper)[1])
    # Any alias or indirect call anywhere in sidecar/app is an error.
    for alias in (
        "from ..workers.siem_forwarder import _consume_insert_stream as start\n",
        "from ..workers import siem_forwarder\nx = siem_forwarder._consume_insert_stream\n",
        "x = getattr(siem_forwarder, '_consume_insert_stream')\n",
    ):
        assert _scan(real, **{"other.py": alias})[1], alias
    assert _scan(real + f"\n_start = {_CONSUMER_FN}\n")[1]


def _functions_naming_activity(source: str) -> list[str]:
    """Functions whose body names an activity store or the switches module (import, name, attribute, string)."""
    bad: list[str] = []
    for fn in ast.walk(ast.parse(source)):
        if not isinstance(fn, ast.FunctionDef | ast.AsyncFunctionDef):
            continue
        for node in ast.walk(fn):
            names: list[str] = []
            if isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom):
                names = [node.module or ""] + [a.name for a in node.names]
            elif isinstance(node, ast.Name):
                names = [node.id]
            elif isinstance(node, ast.Attribute):
                names = [node.attr]
            elif isinstance(node, ast.Constant) and isinstance(node.value, str):
                names = [node.value]
            if any(s in (n or "").lower() for n in names for s in ACTIVITY_STORES):
                bad.append(f"{fn.name} line {node.lineno}")
    return bad


def test_no_siem_mapper_names_an_activity_collection_or_the_switches_module() -> None:
    files = [APP / "workers" / "siem_forwarder.py", APP / "integrations" / "siem_format.py"]
    mappers = 0
    bad: list[str] = []
    for path in files:
        source = path.read_text()
        mappers += len([n for n in ast.walk(ast.parse(source)) if isinstance(n, ast.FunctionDef)
                        and n.name.startswith(("siem_event_from_", "format_"))])
        bad += [f"{path.name} {b}" for b in _functions_naming_activity(source)]
    assert mappers >= 8, "no mapper found: the check cannot verify"
    assert bad == []
    for mutated in (
        "def siem_event_from_x(fd):\n    from .. import endpoint_switches\n    return fd\n",
        "def siem_event_from_x(fd):\n    return database.authenticated_collection('endpoint_activity')\n",
    ):
        assert _functions_naming_activity(mutated), mutated


# ---------------------------------------------------------------- 3. logs carry counts only


class _SeededFail(DocColl):
    """A store whose errors carry seeded values in their message, as a raw driver error could."""

    async def find_one(self, *_a: Any, **_k: Any) -> Any:
        if self.fail:
            raise RuntimeError(f"{SEED_EXC} {SEED_SID} {SEED_ACCOUNT}")
        return await super().find_one(*_a, **_k)


def _records_text(caplog) -> str:
    """Every sidecar record as a formatter writes it (message, arguments and any traceback). The test
    client's own ``httpx`` lines (they echo the request URL the test chose) are not the sidecar's log."""
    fmt = logging.Formatter("%(name)s %(levelname)s %(message)s")
    parts = []
    for rec in caplog.records:
        if not rec.name.startswith("sidecar"):
            continue
        parts.append(fmt.format(rec))
        parts.append(repr(rec.args))
    return "\n".join(parts)


def _activity_records(caplog) -> list[logging.LogRecord]:
    return [
        r for r in caplog.records
        if r.name.startswith(("sidecar.app.endpoint_activity", "sidecar.app.endpoint_switches"))
        and r.levelno >= logging.WARNING
    ]


def _assert_clean(caplog, *, expect_line: bool = True) -> None:
    if expect_line:
        assert _activity_records(caplog), "no activity log line was captured: the check cannot verify"
    assert _leaks(_records_text(caplog)) == []


def test_logs_licence_failure_carries_no_value(monkeypatch, caplog) -> None:
    caplog.set_level(logging.DEBUG)

    def _boom(_ctx):
        raise RuntimeError(f"{SEED_EXC} {SEED_SID}")

    async def _down():
        raise RuntimeError(f"{SEED_EXC} {SEED_CONTACT}")

    monkeypatch.setattr(policy, "effective_enabled_features", _boom)
    monkeypatch.setattr(policy, "resolve_license_context", _down)
    assert policy.licensed(object()) is False
    assert asyncio.run(policy.licensed_now()) is False
    assert len(_activity_records(caplog)) >= 2
    _assert_clean(caplog)


def test_logs_switch_store_read_failure_carries_no_value(box, caplog) -> None:
    caplog.set_level(logging.DEBUG)
    store = _SeededFail([_seed_switch_doc()])
    store.fail = True
    box.colls["endpoint_switches"] = store
    assert asyncio.run(policy.load_settings(TENANT)).box_on is False
    _assert_clean(caplog)


def test_logs_unknown_switch_document_v_carries_no_value(box, caplog) -> None:
    caplog.set_level(logging.DEBUG)
    box.switches.docs = [_seed_switch_doc(v=SEED_V)]
    assert asyncio.run(policy.load_settings(TENANT)).box_on is False
    _assert_clean(caplog)


def _drive_desired_block_failure(box, monkeypatch) -> None:
    box.switches.docs = [_seed_switch_doc()]
    box.endpoints.docs = [_seed_endpoint()]

    asked: list[bool] = []

    async def _groups_down(_tenant: str, *, members: bool, **_k):  # members required, as in the store
        asked.append(members)
        raise RuntimeError(f"{SEED_EXC} {SEED_SID} {SEED_ACCOUNT} {SEED_GROUP}")

    monkeypatch.setattr(dstore, "list_groups", _groups_down)
    body = asyncio.run(ds.build_desired_state(TENANT, "dev-1"))
    assert body["activity"] == OFF
    assert asked == [True]  # the block's member read, not a call the contract refuses


def test_logs_desired_block_failure_carries_no_value(box, monkeypatch, caplog) -> None:
    """``desired_block`` reads off on any failure; its log line names the exception type only, with no
    traceback (a raw exception and its traceback carry the message, and the message can carry values)."""
    caplog.set_level(logging.DEBUG)
    _drive_desired_block_failure(box, monkeypatch)
    _assert_clean(caplog)
    for rec in _activity_records(caplog):
        assert rec.exc_info is None and rec.exc_text is None, rec.getMessage()


def test_logs_bad_switch_block_carries_no_value(box, caplog) -> None:
    """A malformed ``activity`` block (wrong shapes everywhere, seeded values inside) reads off quietly."""
    caplog.set_level(logging.DEBUG)
    doc = _seed_switch_doc()
    doc["activity"] = {
        "box": [SEED_SID, {"on": True}],
        "groups": [SEED_GROUP, SEED_GROUP_SID],
        "notice": {"version": SEED_V, "contact": {"nested": SEED_CONTACT}, "lang": SEED_REASON},
        "changed_at": {"when": SEED_EXC},
    }
    box.switches.docs = [doc]
    box.endpoints.docs = [_seed_endpoint()]
    asyncio.run(_seed_directory())
    body = asyncio.run(ds.build_desired_state(TENANT, "dev-1"))
    assert body["activity"] == OFF
    _assert_clean(caplog, expect_line=False)


def _drive_switch_store_failure(box) -> None:
    """A stored document of an unknown ``v`` (seeded): the read logs, and the write after the trail row
    fails with SwitchStoreError, whose message is type-only ("switch document has an unknown v; not written")."""
    box.switches.docs = [_seed_switch_doc(v=SEED_V)]
    with TestClient(_app(_principal())) as client:
        resp = client.put("/admin/endpoint-activity/notice", json={"contact": SEED_CONTACT, "lang": "en"})
    assert resp.status_code == 503, resp.text


def test_logs_route_store_failure_carries_no_value(box, trail, caplog) -> None:
    caplog.set_level(logging.DEBUG)
    _drive_switch_store_failure(box)
    assert len(trail.rows.rows) == 1  # the trail row was written, then the save failed
    assert any("not saved" in r.getMessage() for r in _activity_records(caplog))
    _assert_clean(caplog)


def test_logs_route_store_write_error_carries_no_value(box, trail, monkeypatch, caplog) -> None:
    caplog.set_level(logging.DEBUG)
    asyncio.run(_seed_directory())

    async def _write_down(*_a: Any, **_k: Any) -> Any:
        raise RuntimeError(f"{SEED_EXC} {SEED_CONTACT}")  # the read before it works

    monkeypatch.setattr(box.switches, "update_one", _write_down)
    with TestClient(_app(_principal())) as client:
        resp = client.put("/admin/endpoint-activity/box", json={"on": False, "reason": SEED_REASON})
    assert resp.status_code == 503, resp.text
    assert any("not saved" in r.getMessage() for r in _activity_records(caplog))
    _assert_clean(caplog)


def test_logs_route_trail_failure_carries_no_value(box, trail, monkeypatch, caplog, tmp_path) -> None:
    """Trail down: a notice change is refused (503); a group off applies and its row is kept on the box
    (W7 AS-2, CTO ruling §9 (b)). Neither logs a value. The kept rows go under ``tmp_path``."""
    from sidecar.app.endpoint_activity import trail as late

    caplog.set_level(logging.DEBUG)
    monkeypatch.setattr(config_mod, "BACKUP_DIRECTORY", str(tmp_path / "state"))
    asyncio.run(_seed_directory())

    async def _down(*_a, **_k):
        raise RuntimeError(f"{SEED_EXC} {SEED_CONTACT} {SEED_GROUP}")

    monkeypatch.setattr("sidecar.app.admin_audit_chain.append_admin_audit_entry", _down)
    with TestClient(_app(_principal())) as client:
        resp = client.put("/admin/endpoint-activity/notice", json={"contact": SEED_CONTACT, "lang": "en"})
        assert resp.status_code == 503, resp.text
        resp = client.put(f"/admin/endpoint-activity/groups/{SEED_GROUP_SID}", json={"on": False, "reason": SEED_REASON})
        assert resp.status_code == 200, resp.text
    assert late.pending_count() == 1
    assert len(_activity_records(caplog)) >= 2
    _assert_clean(caplog)


SEED_USERS = [
    {"sid": SEED_SID, "account": SEED_ACCOUNT, "session_id": 2, "state": "collecting"},
    {"sid": "S-1-5-18", "account": f"NT AUTHORITY\\{SEED_SAM}", "session_id": 1},
    {"sid": SEED_GROUP_SID, "account": SEED_DISPLAY, "session_id": 0},
    {"sid": SEED_EXC, "account": SEED_PATH, "session_id": 3},
]


def test_logs_heartbeat_session_users_carry_no_value(pc, monkeypatch, caplog) -> None:
    caplog.set_level(logging.DEBUG)
    # Box on: stored, service and session-0 entries dropped.
    asyncio.run(_beat({"activity_state": "collecting", "session_users": SEED_USERS}))
    assert [u["sid"] for u in pc.endpoints.docs[0]["activity_session_users"]] == [SEED_SID]
    _assert_clean(caplog, expect_line=False)

    # The switch store fails with seeded text: the stored list is removed, the line names the type only.
    async def _read_down(*_a: Any, **_k: Any) -> Any:
        raise RuntimeError(f"{SEED_EXC} {SEED_SID} {SEED_ACCOUNT}")

    with monkeypatch.context() as m:
        m.setattr(pc.switches, "find_one", _read_down)
        asyncio.run(_beat({"activity_state": "collecting", "session_users": SEED_USERS}))
    assert "activity_session_users" not in pc.endpoints.docs[0]
    _assert_clean(caplog)

    # A bad block: wrong shapes with seeded values.
    for body in (
        {"activity_state": SEED_EXC, "session_users": {SEED_SID: SEED_ACCOUNT}, "activity_sensor": [SEED_HASH]},
        {"activity_state": "armed", "session_users": [SEED_ACCOUNT, [SEED_SID]], "activity_sensor": {SEED_FILE: 1}},
    ):
        asyncio.run(_beat(body))
    _assert_clean(caplog)


def test_switch_store_error_message_carries_no_value(box, monkeypatch) -> None:
    """grok round 2, P3: ``SwitchStoreError`` text is type-only, so a later ``str(exc)`` or traceback of it
    carries no stored value."""
    from sidecar.app import endpoint_switches

    box.switches.docs = [_seed_switch_doc(v=SEED_V)]
    with pytest.raises(endpoint_switches.SwitchStoreError) as unknown_v:
        asyncio.run(endpoint_switches.set_key_paths(TENANT, "activity", {"box.on": False}))
    assert _leaks(str(unknown_v.value)) == [], str(unknown_v.value)
    assert "unknown v" in str(unknown_v.value)
    box.switches.docs = [_seed_switch_doc()]

    async def _write_down(*_a: Any, **_k: Any) -> Any:
        raise RuntimeError(f"{SEED_EXC} {SEED_CONTACT}")

    monkeypatch.setattr(box.switches, "update_one", _write_down)
    with pytest.raises(endpoint_switches.SwitchStoreError) as write_failed:
        asyncio.run(endpoint_switches.set_key_paths(TENANT, "activity", {"notice.contact": SEED_CONTACT}))
    for err in (unknown_v.value, write_failed.value):
        assert _leaks(str(err)) == [] and _leaks(repr(err)) == [], str(err)


# ---------------------------------------------------------------- 3b. every logger call, by source


_LOG_METHODS = frozenset({"debug", "info", "warning", "error", "critical", "exception", "log"})
# Arguments a log line may carry: constants, counts, and exception type names. ``action`` is the
# route's trail action name, always a literal in the caller. W7 AS-2 adds plain counts, each computed
# in the function that logs it: ``accepted``, ``dropped_age``, ``duplicates``, ``refused`` (the ingest
# batch), ``written`` (late trail rows) and ``rows_deleted`` (the off paths).
_ALLOWED_NAMES = frozenset({"action", "accepted", "dropped_age", "duplicates", "refused", "written", "rows_deleted"})


def _bad_log_args(source: str) -> list[str]:
    bad: list[str] = []
    for node in ast.walk(ast.parse(source)):
        if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)):
            continue
        if node.func.attr not in _LOG_METHODS or not (
            isinstance(node.func.value, ast.Name) and node.func.value.id in ("logger", "log", "logging")
        ):
            continue
        where = f"line {node.lineno}"
        if node.func.attr == "exception":
            bad.append(f"{where}: logger.exception logs the traceback")
        for kw in node.keywords:
            if kw.arg in ("exc_info", "stack_info", "extra") and not (
                isinstance(kw.value, ast.Constant) and not kw.value.value
            ):
                bad.append(f"{where}: {kw.arg}=")
        msg_at = 1 if node.func.attr == "log" else 0
        msg = node.args[msg_at] if len(node.args) > msg_at else None
        if not (isinstance(msg, ast.Constant) and isinstance(msg.value, str)):
            kind = type(msg).__name__ if msg is not None else "no message"
            bad.append(f"{where}: message is not a string literal ({kind}: f-string, % format, or a value)")
        args = node.args[2:] if node.func.attr == "log" else node.args[1:]
        for arg in args:
            if isinstance(arg, ast.Constant):
                continue
            if (  # type(x).__name__
                isinstance(arg, ast.Attribute) and arg.attr == "__name__" and isinstance(arg.value, ast.Call)
                and isinstance(arg.value.func, ast.Name) and arg.value.func.id == "type"
            ):
                continue
            if isinstance(arg, ast.Call) and isinstance(arg.func, ast.Name) and arg.func.id == "len":
                continue
            if isinstance(arg, ast.Name) and arg.id in _ALLOWED_NAMES:
                continue
            bad.append(f"{where}: {ast.unparse(arg)}")
    return bad


def _endpoint_activity_parts(source: str) -> list[str]:
    """The endpoint-activity part of a shared module (``retention_settings.py``): every function named
    for it, and every ``if`` that tests ``endpoint_activity`` / ``ENDPOINT_ACTIVITY``."""
    parts: list[str] = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and "endpoint_activity" in node.name:
            parts.append(ast.unparse(node))
        elif isinstance(node, ast.If) and "endpoint_activity" in ast.unparse(node.test).lower():
            parts.append(ast.unparse(node))
    return parts


# W7 AS-2: every module of the ingest, the store, the cache, the late trail and the off paths.
AS2_LOG_FILES = (
    "endpoint_activity/store.py",
    "endpoint_activity/cache.py",
    "endpoint_activity/trail.py",
    "endpoint_activity/off_paths.py",
    "pilot/activity_routes.py",
)


def test_every_activity_log_call_carries_counts_kinds_and_type_names_only() -> None:
    files = sorted((APP / "endpoint_activity").glob("*.py")) + [APP / "endpoint_switches.py", APP / "pilot" / "activity_routes.py"]
    for rel in AS2_LOG_FILES:
        assert APP / rel in files, f"{rel} is not scanned"
    calls = 0
    bad: list[str] = []
    for path in files:
        source = path.read_text()
        calls += source.count("logger.")
        bad += [f"{path.name} {b}" for b in _bad_log_args(source)]
    parts = _endpoint_activity_parts((APP / "retention_settings.py").read_text())
    assert len(parts) >= 4, "the endpoint-activity part of retention_settings.py was not found: the check cannot verify"
    for part in parts:
        calls += part.count("logger.")
        bad += [f"retention_settings.py {b}" for b in _bad_log_args(part)]
    assert bad == []
    assert calls >= 5, "no logger call found: the check cannot verify"
    # The check sees what it is meant to refuse.
    for mutated in (
        "logger.error('x: %s', exc)\n",
        "logger.warning('x', exc_info=True)\n",
        "logger.warning('x %r', doc.get('v'))\n",
        "logger.exception('x')\n",
        "logger.info('user %s', user['sid'])\n",
        'logger.warning(f"failed: {exc}")\n',
        'logger.error("x: %s" % exc)\n',
        "logger.info('%d accepted', answer['accepted'])\n",
        "logger.info('%s', str(int(n)))\n",
        "logger.info('%s', f'{n}')\n",
        "logger.info('%d rows, %d kinds', int(rows), len(kinds))\n",
        "logger.info('rid %d', int(sid_rid))\n",
        "logger.info('rid %d', int(sid.split('-')[-1]))\n",
        "logger.info('hash %d', int(h, 16))\n",
    ):
        assert _bad_log_args(mutated), mutated
    assert _bad_log_args("logger.info('%d rows, %d kinds', rows_deleted, len(kinds))\n") == []


# ---------------------------------------------------------------- 3c. AS-2 paths, at run time
#
# The ingest, the store, the desired-state cache, the late trail, the off paths and the retention
# save, each driven with seeded SIDs, accounts, paths, hashes, names, contacts and exception messages.


def _as2_records(caplog, module: str) -> list[logging.LogRecord]:
    return [r for r in caplog.records if r.name == f"sidecar.app.{module}"]


@pytest.fixture
def as2(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    """AS-2's box (``activity_test_fakes.make_env``) with the seeded person enabled in Finance, the
    seeded contact and group name in the switch document, and the seeded person's rows stored."""
    from sidecar.app.endpoint_activity import cache
    from sidecar.tests import activity_test_fakes as F

    env = F.make_env(monkeypatch, tmp_path)
    snap = env.colls[dstore.SNAPSHOT_COLLECTION].docs[0]
    snap["users"].append(
        InventoryRecord(object_guid=SEED_GUID, kind="user", name=SEED_SAM, ou_dn=f"OU={SEED_DISPLAY}",
                        last_seen="t", sid=SEED_SID).to_dict()
    )
    finance = env.colls[dstore.GROUPS_COLLECTION].docs[0]
    finance["member_user_guids"].append(SEED_GUID)
    doc = env.colls["endpoint_switches"].docs[0]
    doc["activity"]["notice"]["contact"] = SEED_CONTACT
    doc["activity"]["groups"][F.GROUP_SID]["name"] = SEED_GROUP
    doc["activity"]["groups"][F.GROUP_SID]["changed_by"] = SEED_SAM
    env.colls["endpoint_activity"].docs = [
        {**F.activity_row(sid=SEED_SID, person=SEED_ACCOUNT.lower()), "program": {"path": SEED_PATH, "sha256": SEED_HASH}},
        {**F.activity_row(sid=SEED_SID, person=SEED_ACCOUNT.lower()), "file": {"name": SEED_FILE, "sha256": SEED_HASH}},
    ]
    env.F = F
    yield env
    cache.clear()


def _seeded_events(F) -> list[dict[str, Any]]:
    from datetime import datetime, timedelta, timezone

    stored = F.event(sid=SEED_SID, account=SEED_ACCOUNT)
    stored["program"].update({"name": SEED_FILE, "path": SEED_PATH, "sha256": SEED_HASH, "publisher": SEED_DISPLAY})
    # A local account of the PC (PC-01) with a SID nobody enabled: refused, its values still seeded.
    refused = F.event(kind="file_usb_write", sid=SEED_GROUP_SID, account=f"PC-01\\{SEED_SAM}")
    refused["file"].update({"name": SEED_FILE, "path": SEED_PATH, "sha256": SEED_HASH, "dest_label": SEED_GROUP})
    too_old = F.event(sid=SEED_SID, account=SEED_ACCOUNT, occurred=datetime.now(timezone.utc) - timedelta(days=200))
    too_old["program"]["path"] = SEED_PATH
    return [stored, refused, too_old, dict(stored)]


def test_logs_ingest_batch_carries_no_value(as2, caplog) -> None:
    caplog.set_level(logging.DEBUG)
    F = as2.F
    with F.client() as c:
        resp = F.post(c, F.batch(_seeded_events(F)))
    assert resp.status_code == 200, resp.text
    assert resp.json() == {"accepted": 2, "duplicates": 1, "refused_not_enabled": 1}
    assert any(r["user_sid"] == SEED_SID.upper() and r.get("program", {}).get("path") == SEED_PATH
               for r in as2.colls["endpoint_activity"].docs), "the seeded event was not stored: the check cannot verify"
    assert _as2_records(caplog, "pilot.activity_routes"), "no ingest log line was captured: the check cannot verify"
    assert _leaks(_records_text(caplog)) == []


def test_logs_ingest_store_failure_carries_no_value(as2, monkeypatch, caplog) -> None:
    caplog.set_level(logging.DEBUG)
    F = as2.F

    async def _down(*_a: Any, **_k: Any) -> Any:
        raise RuntimeError(f"{SEED_EXC} {SEED_SID} {SEED_ACCOUNT} {SEED_PATH} {SEED_HASH}")

    monkeypatch.setattr(as2.colls["endpoint_activity"], "bulk_write", _down)
    with F.client() as c:
        resp = F.post(c, F.batch(_seeded_events(F)))
    assert resp.status_code == 503, resp.text
    assert _leaks(resp.text) == []
    assert _as2_records(caplog, "pilot.activity_routes"), "no ingest log line was captured: the check cannot verify"
    assert _leaks(_records_text(caplog)) == []


def test_ingest_refusal_of_a_bad_body_echoes_and_logs_no_value(as2, caplog) -> None:
    caplog.set_level(logging.DEBUG)
    F = as2.F
    events = _seeded_events(F)
    events[0][SEED_V] = SEED_CONTACT  # an unknown field, named and valued with seeds
    events[1]["user_sid"] = 4277  # a wrong type next to seeded values
    with F.client() as c:
        resp = F.post(c, F.batch(events))
    assert resp.status_code == 422, resp.text
    assert resp.json()["detail"]["code"] == "BAD_BATCH"
    assert _leaks(resp.text) == [], resp.text
    assert _leaks(_records_text(caplog)) == []


def test_logs_desired_state_cache_failure_carries_no_value(as2, monkeypatch, caplog) -> None:
    caplog.set_level(logging.DEBUG)
    snapshots = as2.colls[dstore.SNAPSHOT_COLLECTION]

    async def _down(*_a: Any, **_k: Any) -> Any:
        raise RuntimeError(f"{SEED_EXC} {SEED_SID} {SEED_GROUP}")

    monkeypatch.setattr(snapshots, "find_one", _down)
    block = asyncio.run(ds.build_desired_state(TENANT, "dev-1"))["activity"]
    assert block == {"v": 1, "on": False}
    assert _activity_records(caplog), "no activity log line was captured: the check cannot verify"
    assert _leaks(_records_text(caplog)) == []


def _ask_delete(as2) -> None:
    activity = as2.colls["endpoint_switches"].docs[0]["activity"]
    activity["box"].update({"on": False, "delete_requested_at": CHANGED_AT, "changed_by": SEED_SAM})
    activity["groups"][as2.F.GROUP_SID]["delete_requested_at"] = CHANGED_AT


def test_logs_off_path_deletion_failure_carries_no_value(as2, monkeypatch, caplog) -> None:
    from sidecar.app.endpoint_activity import off_paths

    caplog.set_level(logging.DEBUG)
    _ask_delete(as2)

    async def _down(*_a: Any, **_k: Any) -> Any:
        raise RuntimeError(f"{SEED_EXC} {SEED_SID} {SEED_ACCOUNT} {SEED_GROUP}")

    monkeypatch.setattr(as2.colls["endpoint_activity"], "delete_many", _down)
    assert asyncio.run(off_paths.process_delete_requests(TENANT)) == {}
    assert len(as2.colls["endpoint_activity"].docs) == 2  # nothing deleted: the requests stay
    assert len(_as2_records(caplog, "endpoint_activity.off_paths")) >= 2
    assert _leaks(_records_text(caplog)) == []


def test_logs_off_path_with_the_trail_down_carry_no_value(as2, monkeypatch, caplog) -> None:
    from sidecar.app.endpoint_activity import off_paths, trail

    caplog.set_level(logging.DEBUG)
    _ask_delete(as2)

    async def _down(*_a: Any, **_k: Any) -> Any:
        raise RuntimeError(f"{SEED_EXC} {SEED_SAM} {SEED_GROUP} {SEED_CONTACT}")

    monkeypatch.setattr("sidecar.app.admin_audit_chain.append_admin_audit_entry", _down)
    done = asyncio.run(off_paths.process_delete_requests(TENANT))
    assert sum(done.values()) == 2 and as2.colls["endpoint_activity"].docs == []
    assert trail.pending_count() == 2  # the box and the group rows, kept late
    assert _as2_records(caplog, "endpoint_activity.trail"), "no trail log line was captured: the check cannot verify"
    assert _leaks(_records_text(caplog)) == []  # the trail-down phase, before the log is cleared
    monkeypatch.undo()  # the trail returns (and every other patch of this test with it)
    caplog.clear()
    as2.F.make_env(monkeypatch, as2.tmp)  # same late-row file under tmp
    assert asyncio.run(trail.flush()) == 2
    assert _as2_records(caplog, "endpoint_activity.trail")
    assert _leaks(_records_text(caplog)) == []


@pytest.mark.parametrize("late_file,code", [("up", 200), ("down", 503)])
def test_logs_retention_save_with_the_trail_down_carry_no_value(as2, monkeypatch, caplog, late_file, code) -> None:
    """Trail down: saved with its row kept to be written late (200); with the late-row file down too,
    nothing is saved (503). Either way the logs carry no value (review P3 ruling: the row after the save)."""
    from fastapi import FastAPI

    from sidecar.app import retention_settings
    from sidecar.app.admin_identity import get_admin_identity
    from sidecar.app.auth import Identity

    caplog.set_level(logging.DEBUG)

    async def _down(*_a: Any, **_k: Any) -> Any:
        raise RuntimeError(f"{SEED_EXC} {SEED_SAM} {SEED_SID}")

    monkeypatch.setattr("sidecar.app.admin_audit_chain.append_admin_audit_entry", _down)
    if late_file == "down":
        blocker = as2.tmp / "not-a-dir"
        blocker.write_text("x")
        monkeypatch.setattr(config_mod, "BACKUP_DIRECTORY", str(blocker))
    app = FastAPI()
    app.include_router(retention_settings.router)
    app.dependency_overrides[get_admin_identity] = lambda: Identity(
        tenant_id=TENANT, user_id=SEED_SAM, claims={}, roles=["superadmin"]
    )
    with TestClient(app) as client:
        resp = client.put("/admin/settings/retention", json={"endpoint_activity": 14})
    assert resp.status_code == code, resp.text
    assert _leaks(resp.text) == []
    assert _as2_records(caplog, "retention_settings"), "no retention log line was captured: the check cannot verify"
    assert _leaks(_records_text(caplog)) == []


# ---------------------------------------------------------------- 3d. AS-2 metrics: fixed labels, no value


_AS2_METRIC_LABELS = frozenset({"result", "kind"})  # the only label names an AS-2 metric may carry
_METRIC_TYPES = frozenset({"Counter", "Gauge", "Histogram", "Summary", "Info", "Enum"})


def _metric_label_problems(source: str) -> tuple[int, list[str]]:
    """Every metric made in ``source``: ``(how many, problems)``. Labels must be literal names from
    ``_AS2_METRIC_LABELS``; anything the code cannot show at a glance is a problem."""
    found, bad = 0, []
    for node in ast.walk(ast.parse(source)):
        if not isinstance(node, ast.Call):
            continue
        name = node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, "id", "")
        if name not in _METRIC_TYPES:
            continue
        found += 1
        labels = node.args[2] if len(node.args) > 2 else next(
            (kw.value for kw in node.keywords if kw.arg == "labelnames"), None
        )
        if labels is None:
            continue
        if not isinstance(labels, (ast.List, ast.Tuple)):
            bad.append(f"line {node.lineno}: labels not a literal list")
            continue
        for elt in labels.elts:
            if not (isinstance(elt, ast.Constant) and elt.value in _AS2_METRIC_LABELS):
                bad.append(f"line {node.lineno}: label {ast.unparse(elt)}")
    return found, bad


def test_as2_metrics_use_fixed_label_names_only() -> None:
    found, bad = 0, []
    for rel in AS2_LOG_FILES + ("endpoint_activity/policy.py", "endpoint_activity/routes.py", "endpoint_switches.py"):
        n, problems = _metric_label_problems((APP / rel).read_text())
        found += n
        bad += [f"{rel} {p}" for p in problems]
    assert bad == []
    assert found >= 1, "no AS-2 metric found: the check cannot verify"
    # The check sees what it is meant to refuse.
    for mutated in (
        "Counter('x', 'd', ['device_id'])\n",
        "Gauge('x', 'd', labelnames=('result', 'hostname'))\n",
        "Counter('x', 'd', LABELS)\n",
    ):
        assert _metric_label_problems(mutated)[1], mutated
    assert _metric_label_problems("Counter('x', 'd', ['result', 'kind'])\nCounter('y', 'd')\n") == (2, [])


def test_metrics_carry_no_activity_value_after_a_seeded_ingest(as2) -> None:
    from prometheus_client import REGISTRY, generate_latest

    F = as2.F
    with F.client() as c:
        resp = F.post(c, F.batch(_seeded_events(F)))
    assert resp.status_code == 200, resp.text
    assert resp.json()["accepted"] == 2  # one stored, one too old: the too-old counter moved
    families = list(REGISTRY.collect())
    ours = [f for f in families if "endpoint_activity" in f.name]
    assert ours, "no endpoint activity metric in the registry: the check cannot verify"
    for fam in families:
        for sample in fam.samples:
            assert _leaks(sample.name + " " + json.dumps(sample.labels, sort_keys=True)) == [], sample
    for fam in ours:
        for sample in fam.samples:
            assert set(sample.labels) <= _AS2_METRIC_LABELS, sample
    assert _leaks(generate_latest(REGISTRY).decode()) == []


# ---------------------------------------------------------------- 3e. who can read the activity store


_ACTIVITY_PKG = "sidecar.app.endpoint_activity"
_STORE_MOD = f"{_ACTIVITY_PKG}.store"
# The modules that may import the store, and every name of it each may use. Nothing else reaches it:
# the switch routes (endpoint_activity/routes.py) only through off_paths, the start-up through
# retention_settings -> off_paths.
_STORE_USERS = {
    "pilot/activity_routes.py": frozenset({"insert_rows", "box_times", "older_than_retention", "StoreUnavailable"}),
    "endpoint_activity/off_paths.py": frozenset({"delete_all", "delete_people", "apply_ttl", "StoreUnavailable"}),
    "retention_settings.py": frozenset({"count_older_than", "ttl_days_in_force", "apply_ttl"}),
}
# A store read that hands rows (or values) back. The store module makes none of them.
_ROW_READS = frozenset({
    "find", "find_one", "aggregate", "watch", "distinct", "find_raw_batches",
    "find_one_and_update", "find_one_and_delete", "find_one_and_replace",
})
_OPENERS = frozenset({"authenticated_collection", "get_collection", "collection"})
_IMPORTED = "<imports the store>"


def _module_of(rel: str) -> str:
    parts = ["sidecar", "app"] + rel.removesuffix(".py").split("/")
    return ".".join(parts[:-1] if parts[-1] == "__init__" else parts)


def _resolve(module: str, node: ast.ImportFrom, *, is_pkg: bool) -> str:
    if not node.level:
        return node.module or ""
    base = module.split(".")
    base = base if is_pkg else base[:-1]
    base = base[: len(base) - (node.level - 1)]
    return ".".join(base + ([node.module] if node.module else []))


def _store_access(rel: str, source: str) -> tuple[set[str], list[str]]:
    """``(names of the store this module uses, ways it opens the collection itself)``."""
    tree = ast.parse(source)
    module = _module_of(rel)
    is_pkg = rel.endswith("__init__.py")
    aliases: set[str] = set()
    used: set[str] = set()
    opens: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            target = _resolve(module, node, is_pkg=is_pkg)
            for alias in node.names:
                if target == _ACTIVITY_PKG and alias.name == "store":
                    aliases.add(alias.asname or alias.name)
                    used.add(_IMPORTED)  # an import alone reaches the store
                elif target == _STORE_MOD:
                    used |= {_IMPORTED, alias.name}
        elif isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == _STORE_MOD:
                    used |= {_IMPORTED, "*module*"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id in aliases:
            used.add(node.attr)
        if isinstance(node, ast.Attribute) and node.attr == "endpoint_activity" and not (
            # The retention body's own field (``RetentionPutBody.endpoint_activity``, a day count).
            rel == "retention_settings.py" and isinstance(node.value, ast.Name) and node.value.id == "body"
        ):
            opens.append(f"line {node.lineno}: .endpoint_activity")  # Motor: db.endpoint_activity
        if isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Constant) and node.slice.value == "endpoint_activity":
            opens.append(f"line {node.lineno}: [\"endpoint_activity\"]")
        if isinstance(node, ast.Call):
            fname = node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, "id", "")
            if fname in _OPENERS | {"getattr"} and any(
                isinstance(a, ast.Constant) and a.value == "endpoint_activity" for a in node.args
            ):
                opens.append(f"line {node.lineno}: {fname}(\"endpoint_activity\")")
    return used, opens


def _app_sources() -> dict[str, str]:
    return {p.relative_to(APP).as_posix(): p.read_text() for p in sorted(APP.rglob("*.py"))}


def test_only_the_ingest_the_off_paths_and_retention_reach_the_activity_store() -> None:
    sources = _app_sources()
    users: dict[str, set[str]] = {}
    opens: dict[str, list[str]] = {}
    for rel, source in sources.items():
        if rel == "endpoint_activity/store.py":
            continue
        used, opened = _store_access(rel, source)
        if used:
            users[rel] = used
        if opened:
            opens[rel] = opened
    assert set(users) == set(_STORE_USERS), users
    for rel, used in users.items():
        assert used <= _STORE_USERS[rel] | {_IMPORTED}, (rel, sorted(used - _STORE_USERS[rel] - {_IMPORTED}))
    # Outside the store, only database.init_mongo names the collection (indexes and the TTL, at start).
    assert set(opens) == {"database.py"}, opens
    db_tree = ast.parse(sources["database.py"])
    calls = {
        n.func.attr for n in ast.walk(db_tree)
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
        and isinstance(n.func.value, ast.Name) and n.func.value.id == "activity"
    }
    assert calls == {"create_index"}, calls
    # The check sees what it is meant to refuse.
    for rel, planted in (
        ("case/hydrate_x.py", 'rows = db["endpoint_activity"].find({})\n'),
        ("debug/dump.py", "rows = client.swg.endpoint_activity.find()\n"),
        ("debug/dump.py", 'c = database.authenticated_collection("endpoint_activity")\n'),
        ("debug/dump.py", "rows = body.endpoint_activity.find()\n"),
    ):
        assert _store_access(rel, planted)[1], planted
    assert _store_access("correlation/x.py", "from ..endpoint_activity import store as s\ns.delete_all\n")[0] == {
        _IMPORTED, "delete_all"
    }
    assert _store_access("endpoint_activity/x.py", "from . import store\nstore.insert_rows\n")[0] == {_IMPORTED, "insert_rows"}
    assert _store_access("case/x.py", "from ..endpoint_activity import store as _rows  # noqa\n")[0] == {_IMPORTED}


def test_the_activity_store_hands_no_row_back() -> None:
    from sidecar.app.endpoint_activity import store

    assert store.COLLECTION == "endpoint_activity"
    tree = ast.parse((APP / "endpoint_activity" / "store.py").read_text())
    called = {n.func.attr for n in ast.walk(tree) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)}
    assert not called & _ROW_READS, sorted(called & _ROW_READS)
    assert {"bulk_write", "delete_many", "count_documents", "list_indexes"} <= called, "the check cannot verify"


def test_the_routes_that_reach_the_activity_store() -> None:
    """POST /pilot/activity/events writes rows; GET/PUT /admin/settings/retention read a count and the
    TTL index only; the switch routes reach it through off_paths (deletions); nothing else."""
    from sidecar.app import retention_settings
    from sidecar.app.endpoint_activity import off_paths
    from sidecar.app.pilot import activity_routes

    def _routes(router) -> set[tuple[str, str]]:
        return {(m, r.path) for r in router.routes for m in getattr(r, "methods", ())}

    assert _routes(activity_routes.router) == {("POST", "/pilot/activity/events")}
    assert _routes(retention_settings.router) == {
        ("GET", "/admin/settings/retention"), ("PUT", "/admin/settings/retention")
    }
    assert not hasattr(off_paths, "router")
