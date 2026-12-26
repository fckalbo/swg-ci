"""W7 AS-2a round 2 (grok P2): endpoint activity is never in a configuration backup.

Design ``reports/w7-endpoint-activity-plan.md`` §3.10: not in backups (a backup would outlive the retention).
``backup_api.create_backup`` (``backup_api.py:751-888``) writes Redis policies, a fixed config list, recent
admin trail rows and the AI Guard policy. These tests build a real backup while every activity store holds
seeded values, and pin by source that the module names no activity store.

Admin trail rows are in the backup by design (``admin_audit_export``), and AS-1's switch-change rows are
admin trail rows. Like the SIEM path (CTO ruling, kept), they are not activity records and are not seeded
here.

Kept apart from ``test_endpoint_activity_never_exported.py`` because both suites define a ``trail``
fixture.
"""

from __future__ import annotations

import ast
import asyncio
import json
from pathlib import Path
from typing import Any

import pytest

from sidecar.app import backup_api
from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app.async_runtime import read_gzip_json_backup
from sidecar.app.directory_sync import store as dstore
from sidecar.tests.fake_directory_groups import FakeGroupsCollection
from sidecar.tests.test_endpoint_activity_never_exported import (
    ACTIVITY_STORES,
    SEED_CONTACT,
    SEED_GROUP,
    SEED_SID,
    TENANT,
    DocColl,
    _leaks,
    _RecordingMongo,
    _seed_activity_rows,
    _seed_directory,
    _seed_endpoint,
    _seed_switch_doc,
)
from sidecar.tests.test_restore_atomic import SUPER, _request, rds, trail  # noqa: F401 - rds, trail: fixtures

APP = Path(__file__).resolve().parents[2] / "sidecar" / "app"
BACKUP_API = APP / "backup_api.py"


class _Meta:
    def __init__(self) -> None:
        self.docs: list[dict[str, Any]] = []

    async def insert_one(self, doc: dict[str, Any]) -> None:
        self.docs.append(dict(doc))


@pytest.fixture
def seeded_box(rds, trail, tmp_path: Path, monkeypatch: pytest.MonkeyPatch):  # noqa: F811
    """Every activity store holds seeded values; every Mongo open by name is recorded."""
    dstore.reset_memory_store()
    monkeypatch.setattr(database_mod, "mongo_client", None)
    # W11 round 5: group member lists live in Mongo only (W11's Mongo fake); the snapshot stays in memory.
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
    monkeypatch.setattr(config_mod, "BACKUP_DIRECTORY", str(tmp_path))
    monkeypatch.setattr(database_mod, "backups_meta_collection", _Meta())
    yield colls, mongo, tmp_path
    dstore.reset_memory_store()


def test_backup_carries_no_activity_data(seeded_box) -> None:
    colls, mongo, tmp_path = seeded_box
    stored = json.dumps([c.docs for c in colls.values()])
    assert SEED_SID in stored and SEED_CONTACT in stored  # the seeds are really there
    out = asyncio.run(backup_api.create_backup(request=_request(), principal=SUPER))
    path = tmp_path / out["filename"]
    data = read_gzip_json_backup(path)
    assert data["bundle_kind"] == "configuration" and "admin_audit_export" in data  # a real backup was built
    text = json.dumps(data, default=str)
    assert _leaks(text) == []
    for store in ACTIVITY_STORES:
        assert store not in text, store
    opened = [name for name in mongo.opened if any(s in name.lower() for s in ACTIVITY_STORES)]
    assert opened == [], f"the backup opened an activity store: {opened}"


# The ``database.*`` names backup_api reads today. A new one (a collection, a client, a lookup) changes
# this set: it needs a W7 lead / CTO ruling first (activity data is never backed up).
BACKUP_DATABASE_NAMES_PINNED = frozenset(
    {"admin_audit_collection", "backups_meta_collection", "redis_client", "wildcard_bases_for"}
)
_DYNAMIC_MONGO = frozenset({"authenticated_collection", "authenticated_aggregate", "mongo_client", "get_collection"})


def _excluding_constants(tree: ast.Module) -> tuple[set[int], list[str]]:
    """RULING (CTO) W7 AS-2a x AS-10 PIN: the store's name may appear only where it excludes, never where it
    reads. The ids of the only string constants that may name it: (a) the plain string elements of the
    module-level ``NEVER_IN_BACKUP = frozenset({...})`` literal (plain or annotated assignment); (b) real
    docstrings, the first statement of the module, a class or a function. A computed element of that
    literal is refused outright. Any other string naming a store (a bare string statement included) is not
    exempt."""
    exempt: set[int] = set()
    bad: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Module | ast.ClassDef | ast.FunctionDef | ast.AsyncFunctionDef) and node.body:
            first = node.body[0]
            if isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant):
                if isinstance(first.value.value, str):
                    exempt.add(id(first.value))
    for stmt in tree.body:
        targets = stmt.targets if isinstance(stmt, ast.Assign) else []
        if isinstance(stmt, ast.AnnAssign):
            targets = [stmt.target]
        if not any(isinstance(t, ast.Name) and t.id == "NEVER_IN_BACKUP" for t in targets):
            continue
        value = stmt.value
        if (isinstance(value, ast.Call) and isinstance(value.func, ast.Name) and value.func.id == "frozenset"
                and len(value.args) == 1 and isinstance(value.args[0], ast.Set) and not value.keywords):
            for elt in value.args[0].elts:
                if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                    exempt.add(id(elt))
                else:
                    bad.append(f"line {elt.lineno}: NEVER_IN_BACKUP holds a computed element")
    return exempt, bad


def _backup_activity_reads(source: str) -> tuple[set[str], list[str]]:
    """(``database.*`` names read, every way the module could name an activity store or open a store by a
    name it computes). An empty list is the only pass. Only ``_excluding_constants`` may name a store."""
    tree = ast.parse(source)
    names: set[str] = set()
    exempt, bad = _excluding_constants(tree)
    for node in ast.walk(tree):
        where = f"line {getattr(node, 'lineno', '?')}"
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == "database":
            names.add(node.attr)
        if isinstance(node, ast.Import):
            mods = [a.name for a in node.names]
        elif isinstance(node, ast.ImportFrom):
            mods = [node.module or ""] + [a.name for a in node.names]
        else:
            mods = []
        if any(m.split(".")[-1] in ("endpoint_activity", "endpoint_switches") for m in mods):
            bad.append(f"{where}: imports an activity module")
        if isinstance(node, ast.Attribute | ast.Name):
            ident = node.attr if isinstance(node, ast.Attribute) else node.id
            if any(s in ident.lower() for s in ACTIVITY_STORES):
                bad.append(f"{where}: {ident}")
            if ident in _DYNAMIC_MONGO:
                bad.append(f"{where}: opens a store by name ({ident})")
        if isinstance(node, ast.Subscript) and isinstance(node.value, ast.Attribute) and node.value.attr == "database":
            bad.append(f"{where}: opens a store by name (.database[...])")
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in exempt:
            if any(s in node.value.lower() for s in ACTIVITY_STORES):
                bad.append(f"{where}: {node.value!r}")
    return names, bad


def test_backup_source_names_no_activity_store() -> None:
    """Mirrors the support-bundle pin: backup_api reads only its pinned ``database`` names, opens no store
    by a name, and names no activity store or module."""
    source = BACKUP_API.read_text()
    assert "async def create_backup" in source
    names, bad = _backup_activity_reads(source)
    assert bad == []
    assert names == BACKUP_DATABASE_NAMES_PINNED, (
        "backup_api reads a new database name: a W7 lead / CTO ruling first (activity data is never backed up)"
    )
    # The pin sees what it is meant to refuse.
    for mutated in (
        "rows = database.endpoint_activity_collection\n",
        "rows = database.authenticated_collection('endpoint_activity')\n",
        "from .endpoint_switches import read_document\n",
        "x = database.admin_audit_collection.database['endpoint_' + 'switches']\n",
        "NAME = 'activity_session_users'\n",
        # RULING (CTO) W7 AS-2a x AS-10 PIN: the name may appear only where it excludes, never where it reads.
        "NAME = 'endpoint_activity'\n",
        'NEVER_IN_BACKUP = frozenset({"endpoint_" + "activity"})\n',
        "def _later():\n    rows = []\n    'endpoint_activity'\n    return rows\n",
    ):
        assert _backup_activity_reads(source + mutated)[1], mutated
    assert _backup_activity_reads(source + "x = database.dlp_events_collection\n")[0] != BACKUP_DATABASE_NAMES_PINNED


def _never_in_backup_literals(tree: ast.Module) -> list[set[Any]]:
    """The element values of each module-level ``NEVER_IN_BACKUP = frozenset({...})`` (plain or annotated);
    a computed element reads as its ast dump, so it can never equal a plain string."""
    found: list[set[Any]] = []
    for stmt in tree.body:
        targets = stmt.targets if isinstance(stmt, ast.Assign) else []
        if isinstance(stmt, ast.AnnAssign):
            targets = [stmt.target]
        if not any(isinstance(t, ast.Name) and t.id == "NEVER_IN_BACKUP" for t in targets):
            continue
        value = stmt.value
        elts: set[Any] = {ast.dump(value)}
        if (isinstance(value, ast.Call) and isinstance(value.func, ast.Name) and value.func.id == "frozenset"
                and len(value.args) == 1 and isinstance(value.args[0], ast.Set) and not value.keywords):
            elts = {e.value if isinstance(e, ast.Constant) else ast.dump(e) for e in value.args[0].elts}
        found.append(elts)
    return found


def test_never_in_backup_is_exactly_the_activity_store() -> None:
    """AS-10's exclusion, read from the source (not imported): one module-level literal, exactly the store."""
    assert _never_in_backup_literals(ast.parse(BACKUP_API.read_text())) == [{"endpoint_activity"}]


def test_create_backup_calls_the_never_in_backup_refusal() -> None:
    tree = ast.parse(BACKUP_API.read_text())
    fns = [n for n in tree.body if isinstance(n, ast.AsyncFunctionDef) and n.name == "create_backup"]
    assert len(fns) == 1, "backup_api.create_backup not found: the check cannot verify"
    calls = [
        n for n in ast.walk(fns[0])
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == "refuse_never_in_backup"
    ]
    assert calls, "create_backup no longer calls refuse_never_in_backup: a payload holding the store would be written"
