"""Shared fakes for the W7 AS-2 endpoint activity tests (no real Mongo, Redis or network).

Synthetic data only: every SID, account, PC, path and hash here is made up.
"""

from __future__ import annotations

import asyncio
import copy
import json
import re
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from sidecar.app.directory_sync.models import DirectoryGroupRecord, InventoryRecord, InventorySnapshot
from sidecar.app.licensing.schema import LicenseContext, LicensePayload, LicenseStatus
from sidecar.tests.conftest import FakeRedis

REPO = Path(__file__).resolve().parents[2]
CONTRACT = json.loads((REPO / "pilot-connector/internal/activity/testdata/contract_v1.json").read_text())
EVENTS = CONTRACT["events"]

TENANT = "global"
GROUP_SID = "S-1-5-21-1000000001-1000000002-1000000003-1201"
OTHER_GROUP_SID = "S-1-5-21-1000000001-1000000002-1000000003-1202"
SID_ONE = "S-1-5-21-1000000001-1000000002-1000000003-1105"
SID_TWO = "S-1-5-21-1000000001-1000000002-1000000003-1106"
SID_THREE = "S-1-5-21-1000000001-1000000002-1000000003-1107"
SID_FOUR = "S-1-5-21-1000000001-1000000002-1000000003-1108"
ACCOUNT_ONE = "EXAMPLE\\user.one"
ACCOUNT_TWO = "EXAMPLE\\user.two"
ACCOUNT_THREE = "EXAMPLE\\user.three"
ACCOUNT_FOUR = "EXAMPLE\\user.four"
CHANGED_AT = "2027-01-12T08:00:00.000Z"
OFF = {"v": 1, "on": False}


# ---------------------------------------------------------------- query matching (the subset we use)


def _get(doc: Any, path: str) -> Any:
    cur = doc
    for part in path.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return None
        cur = cur[part]
    return cur


def _has(doc: Any, path: str) -> bool:
    cur = doc
    for part in path.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return False
        cur = cur[part]
    return True


def _set(doc: dict[str, Any], path: str, value: Any) -> None:
    parts = path.split(".")
    cur = doc
    for part in parts[:-1]:
        cur = cur.setdefault(part, {})
    cur[parts[-1]] = value


def _unset(doc: dict[str, Any], path: str) -> None:
    parts = path.split(".")
    cur: Any = doc
    for part in parts[:-1]:
        cur = cur.get(part) if isinstance(cur, dict) else None
        if cur is None:
            return
    if isinstance(cur, dict):
        cur.pop(parts[-1], None)


def match(doc: dict[str, Any], query: dict[str, Any]) -> bool:
    for key, want in (query or {}).items():
        if key == "$or":
            if not any(match(doc, sub) for sub in want):
                return False
            continue
        have = _get(doc, key)
        if isinstance(want, dict) and any(k.startswith("$") for k in want):
            for op, arg in want.items():
                if op == "$in" and have not in arg:
                    return False
                if op == "$ne" and have == arg:
                    return False
                if op == "$lt" and not (have is not None and have < arg):
                    return False
                if op == "$exists" and _has(doc, key) != bool(arg):
                    return False
                if op == "$regex" and not (isinstance(have, str) and re.search(arg, have)):
                    return False
        elif have != want:
            return False
    return True


def _project(doc: dict[str, Any], projection: dict[str, Any] | None) -> dict[str, Any]:
    if not projection:
        return copy.deepcopy(doc)
    if not any(v for k, v in projection.items() if k != "_id"):
        # Mongo: a projection of zeros only excludes those fields (W11 round 5 ``_ROWS_ONLY`` reads).
        return {k: copy.deepcopy(v) for k, v in doc.items() if k not in projection or projection[k]}
    include = [k for k, v in projection.items() if v and k != "_id"]
    out = {k: copy.deepcopy(doc[k]) for k in include if k in doc}
    if projection.get("_id", 1) and "_id" in doc:
        out["_id"] = doc["_id"]
    return out


class Cursor:
    def __init__(self, coll: "Coll", docs: list[dict[str, Any]]) -> None:
        self._coll = coll
        self._docs = docs
        self._lim: int | None = None

    def sort(self, key: str, direction: int) -> "Cursor":
        self._docs.sort(key=lambda d: str(d.get(key) or ""), reverse=direction == -1)
        return self

    def limit(self, n: int) -> "Cursor":
        self._lim = n
        return self

    def __aiter__(self):
        async def _gen():
            await self._coll._io()
            for doc in self._docs[: self._lim] if self._lim else self._docs:
                yield doc

        return _gen()


class Coll:
    """A Motor-style collection in memory. ``latency`` seconds per round trip; ``fail`` raises.

    ``unique``: field names of a unique index (a duplicate upsert insert counts as a duplicate)."""

    def __init__(self, name: str, docs: list[dict[str, Any]] | None = None, *, unique: tuple[str, ...] = (),
                 latency: float = 0.0) -> None:
        self.name = name
        self.docs = [copy.deepcopy(d) for d in docs or []]
        self.unique = unique
        self.latency = latency
        self.fail = False
        self.calls: list[str] = []
        self.indexes: list[dict[str, Any]] = [{"name": "_id_", "key": {"_id": 1}}]
        self.database = SimpleNamespace(command=self._command)

    async def _io(self) -> None:
        if self.fail:
            raise RuntimeError("store down")
        if self.latency:
            await asyncio.sleep(self.latency)

    async def _command(self, *args: Any, **kwargs: Any) -> dict[str, Any]:
        await self._io()
        self.calls.append("command")
        if args and args[0] == "collMod":
            spec = kwargs["index"]
            for idx in self.indexes:
                if idx["name"] == spec["name"]:
                    idx["expireAfterSeconds"] = int(spec["expireAfterSeconds"])
        return {"ok": 1}

    async def find_one(self, query: dict[str, Any] | None = None, projection: dict[str, Any] | None = None,
                       *_a: Any, **_k: Any) -> dict[str, Any] | None:
        await self._io()
        self.calls.append("find_one" if not projection else "find_one_projected")
        for doc in self.docs:
            if match(doc, query or {}):
                return _project(doc, projection)
        return None

    def find(self, query: dict[str, Any] | None = None, projection: dict[str, Any] | None = None, *_a: Any,
             **_k: Any) -> Cursor:
        if self.fail:
            raise RuntimeError("store down")
        self.calls.append("find")
        return Cursor(self, [_project(d, projection) for d in self.docs if match(d, query or {})])

    def _apply(self, doc: dict[str, Any], update: dict[str, Any], *, inserted: bool) -> None:
        if inserted:
            for path, value in (update.get("$setOnInsert") or {}).items():
                _set(doc, path, copy.deepcopy(value))
        for path, value in (update.get("$set") or {}).items():
            _set(doc, path, copy.deepcopy(value))
        for path in update.get("$unset") or {}:
            _unset(doc, path)
        for path, by in (update.get("$inc") or {}).items():
            _set(doc, path, int(_get(doc, path) or 0) + int(by))

    async def update_one(self, query: dict[str, Any], update: dict[str, Any], upsert: bool = False, **_k: Any):
        await self._io()
        self.calls.append("update_one")
        doc = next((d for d in self.docs if match(d, query)), None)
        if doc is None:
            if not upsert:
                return SimpleNamespace(modified_count=0, matched_count=0, upserted_id=None)
            doc = {k: copy.deepcopy(v) for k, v in query.items() if not k.startswith("$") and not isinstance(v, dict)}
            self._apply(doc, update, inserted=True)
            self.docs.append(doc)
            return SimpleNamespace(modified_count=0, matched_count=0, upserted_id=uuid.uuid4().hex)
        self._apply(doc, update, inserted=False)
        return SimpleNamespace(modified_count=1, matched_count=1, upserted_id=None)

    async def bulk_write(self, ops: list[Any], ordered: bool = True, **_k: Any):
        await self._io()
        self.calls.append("bulk_write")
        upserted = matched = 0
        for op in ops:
            filt, update, upsert = op._filter, op._doc, op._upsert
            doc = next((d for d in self.docs if match(d, filt)), None)
            if doc is not None:
                matched += 1
                self._apply(doc, update, inserted=False)
                continue
            new = {k: copy.deepcopy(v) for k, v in filt.items()}
            self._apply(new, update, inserted=True)
            if self.unique and any(all(d.get(f) == new.get(f) for f in self.unique) for d in self.docs):
                matched += 1
                continue
            if upsert:
                self.docs.append(new)
                upserted += 1
        return SimpleNamespace(upserted_count=upserted, matched_count=matched)

    async def delete_many(self, query: dict[str, Any]):
        await self._io()
        self.calls.append("delete_many")
        keep = [d for d in self.docs if not match(d, query)]
        deleted = len(self.docs) - len(keep)
        self.docs = keep
        return SimpleNamespace(deleted_count=deleted)

    async def count_documents(self, query: dict[str, Any]) -> int:
        await self._io()
        self.calls.append("count_documents")
        return sum(1 for d in self.docs if match(d, query))

    async def list_indexes(self):
        await self._io()
        for idx in list(self.indexes):
            yield dict(idx)

    async def create_index(self, keys: Any, **kwargs: Any) -> str:
        await self._io()
        key = dict(keys) if isinstance(keys, list) else {keys: 1}
        name = kwargs.get("name") or "_".join(f"{k}_{v}" for k, v in key.items())
        self.indexes = [i for i in self.indexes if i["name"] != name]
        idx = {"name": name, "key": key}
        if "expireAfterSeconds" in kwargs:
            idx["expireAfterSeconds"] = int(kwargs["expireAfterSeconds"])
        self.indexes.append(idx)
        return name

    async def drop_index(self, name: str) -> None:
        self.indexes = [i for i in self.indexes if i["name"] != name]

    def ttl_days(self) -> int | None:
        for idx in self.indexes:
            if idx.get("key") == {"occurred_at_box": 1} and "expireAfterSeconds" in idx:
                return int(idx["expireAfterSeconds"]) // 86400
        return None


class ActivityRedis(FakeRedis):
    """FakeRedis plus the fixed-window counter of the ingest limiter (INCRBY + TTL)."""

    def __init__(self) -> None:
        super().__init__()
        self.windows: dict[str, tuple[int, float]] = {}
        self.down = False

    async def eval(self, script, numkeys, *args):  # the Redis EVAL command, emulated; no code is run
        if self.down:
            raise ConnectionError("redis down")
        if "INCRBY" in str(script):
            key, by, window = args[0], int(args[1]), int(args[2])
            now = time.monotonic()
            count, expires = self.windows.get(key, (0, now + window))
            if expires <= now:
                count, expires = 0, now + window
            count += by
            self.windows[key] = (count, expires)
            return [count, max(1, int(round(expires - now)))]
        return await super().eval(script, numkeys, *args)

    async def get(self, key: str):
        if self.down:
            raise ConnectionError("redis down")
        return await super().get(key)


# ---------------------------------------------------------------- directory, switches, devices


def directory_docs(*, synced_at: str = "2027-01-12T07:00:00Z", disabled_four: bool = True) -> tuple[dict, list[dict]]:
    """Finance (GROUP_SID): user.one, user.three, user.four (disabled). Sales (OTHER_GROUP_SID): user.two."""
    users = [
        InventoryRecord(object_guid="g-one", kind="user", name="user.one", ou_dn="OU=Staff", last_seen="t", sid=SID_ONE),
        InventoryRecord(object_guid="g-two", kind="user", name="user.two", ou_dn="OU=Staff", last_seen="t", sid=SID_TWO),
        InventoryRecord(object_guid="g-three", kind="user", name="user.three", ou_dn="OU=Staff", last_seen="t",
                        sid=SID_THREE),
        InventoryRecord(object_guid="g-four", kind="user", name="user.four", ou_dn="OU=Staff", last_seen="t",
                        sid=SID_FOUR, disabled=disabled_four),
    ]
    snap = InventorySnapshot(users=users, synced_at=synced_at, selected_ou_dns=["OU=Staff"]).to_dict()
    snap["tenant_id"] = TENANT
    groups = [
        DirectoryGroupRecord(object_guid="grp-fin", sid=GROUP_SID, dn="CN=Finance,OU=Staff", cn="Finance",
                             member_user_guids=["g-one", "g-three", "g-four"], member_count=3),
        DirectoryGroupRecord(object_guid="grp-sales", sid=OTHER_GROUP_SID, dn="CN=Sales,OU=Staff", cn="Sales",
                             member_user_guids=["g-two"], member_count=1),
    ]
    group_docs = []
    for g in groups:
        d = g.to_dict()
        d["tenant_id"] = TENANT
        d["deleted_in_ad_at"] = None
        group_docs.append(d)
    return snap, group_docs


def switch_doc(*, box_on: bool = True, groups: dict[str, Any] | None = None, rev: int = 1) -> dict[str, Any]:
    return {
        "tenant_id": TENANT,
        "v": 1,
        "rev": rev,
        "activity": {
            "box": {"on": box_on, "changed_at": CHANGED_AT, "changed_by": "root.admin"},
            "groups": {GROUP_SID: {"on": True, "name": "Finance"}} if groups is None else groups,
            "notice": {"version": 3, "contact": "IT desk, extension 1234", "lang": "fr"},
            "changed_at": CHANGED_AT,
        },
    }


def device_doc(device_id: str, *, hostname: str = "PC-01", status: str = "active", token_gen: int = 0,
               users: list[tuple[str, str, int]] | None = None) -> dict[str, Any]:
    users = [(SID_ONE, ACCOUNT_ONE, 2), (SID_TWO, ACCOUNT_TWO, 3)] if users is None else users
    return {
        "device_id": device_id,
        "tenant_id": TENANT,
        "status": status,
        "token_gen": token_gen,
        "hostname": hostname,
        "activity_session_users": [{"sid": s, "account": a, "session_id": n} for s, a, n in users],
    }


def ctx(features: list[str] | None = None, status: LicenseStatus = LicenseStatus.ACTIVE) -> LicenseContext:
    feats = ["category_blocking", "endpoint_activity"] if features is None else features
    payload = LicensePayload(lic_id="lic-test", issued_at=0, expires_at=4102444800, enabled_features=feats)
    return LicenseContext(status=status, payload=payload if status != LicenseStatus.MISSING else None)


# ---------------------------------------------------------------- device tokens (real RS256 signatures)
# Throwaway keys made per test run, in the product's existing device-token form (RS256,
# ``jwt_tokens.issue_pilot_device_token``); nothing outside these tests ever sees them.

_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
PRIVATE_PEM = _KEY.private_bytes(
    serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
).decode()
PUBLIC_PEM = _KEY.public_key().public_bytes(
    serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
).decode()
_OTHER_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
OTHER_PRIVATE_PEM = _OTHER_KEY.private_bytes(
    serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
).decode()


def device_token(device_id: str = "dev-1", *, gen: int = 0, key: str = PRIVATE_PEM) -> str:
    from sidecar.app import config

    now = int(time.time())
    claims = {
        "sub": device_id,
        "device_id": device_id,
        "tenant_id": TENANT,
        "gen": gen,
        "typ": "pilot_device",
        "aud": config.JWT_AUDIENCE_PILOT,
        "iss": config.JWT_ISSUER,
        "iat": now,
        "exp": now + 3600,
    }
    return jwt.encode(claims, key, algorithm="RS256")


# ---------------------------------------------------------------- events


def iso(dt: datetime) -> str:
    dt = dt.astimezone(timezone.utc)
    return f"{dt:%Y-%m-%dT%H:%M:%S}.{dt.microsecond // 1000:03d}Z"


def batch(events: list[dict[str, Any]] | None = None, *, sent_at: datetime | None = None) -> dict[str, Any]:
    """The contract's example batch, with times moved to now (or ``sent_at``) and fresh event ids."""
    body = copy.deepcopy(EVENTS["example_batch"])
    sent = sent_at or datetime.now(timezone.utc)
    body["sent_at"] = iso(sent)
    if events is not None:
        body["events"] = events
    else:
        for i, ev in enumerate(body["events"]):
            ev["event_id"] = str(uuid.uuid4())
            ev["occurred_at"] = iso(sent - timedelta(minutes=10 - i))
            ev["last_at"] = iso(sent - timedelta(minutes=9 - i))
    return body


def event(*, kind: str = "program_start", sid: str = SID_ONE, account: str = ACCOUNT_ONE,
          occurred: datetime | None = None, event_id: str | None = None, session_id: int = 2) -> dict[str, Any]:
    examples = {e["kind"]: e for e in EVENTS["example_batch"]["events"]}
    base = copy.deepcopy(examples["program_start" if kind == "program_start" else "file_usb_write"])
    base["kind"] = kind
    if kind == "file_sync_write":
        base["file"]["dest_class"] = "sync_folder"
    when = occurred or (datetime.now(timezone.utc) - timedelta(minutes=5))
    base.update({
        "event_id": event_id or str(uuid.uuid4()),
        "occurred_at": iso(when),
        "last_at": iso(when + timedelta(seconds=30)),
        "user_sid": sid,
        "user_account": account,
        "session_id": session_id,
    })
    return base


def activity_row(*, tenant: str = TENANT, sid: str = SID_ONE, person: str = "example\\user.one",
                 device: str = "dev-1", days_ago: float = 1.0) -> dict[str, Any]:
    when = datetime.now(timezone.utc) - timedelta(days=days_ago)
    return {
        "tenant_id": tenant,
        "device_id": device,
        "event_id": str(uuid.uuid4()),
        "kind": "program_start",
        "person": person,
        "user_sid": sid,
        "occurred_at": when,
        "occurred_at_box": when,
        "received_at": when,
    }


# ---------------------------------------------------------------- one box, wired to the fakes


def make_env(monkeypatch, tmp_path: Path, *, latency: float = 0.0):
    """Install flag on, licence with the feature, box and Finance on, directory in Mongo, PCs, trail.

    Ports: data HTTP 8001, data TLS 8002 (``SIDECAR_PILOT_TLS_PORT``). Late trail rows go under
    ``tmp_path`` (``BACKUP_DIRECTORY``)."""
    from sidecar.app import config, database
    from sidecar.app.directory_sync import store as dstore
    from sidecar.app.endpoint_activity import cache, policy
    from sidecar.app.pilot import desired_state as ds
    from sidecar.app.pilot import routes as pilot_routes
    from sidecar.tests.test_audit_chain_verify_w2 import KEY, MemColl, MemMeta

    dstore.reset_memory_store()
    cache.clear()
    snap, groups = directory_docs()
    colls = {
        "endpoint_switches": Coll("endpoint_switches", [switch_doc()], latency=latency),
        "pilot_endpoints": Coll(
            "pilot_endpoints",
            [
                device_doc("dev-1"),
                device_doc("dev-2", hostname="PC-02", users=[(SID_THREE, ACCOUNT_THREE, 2)]),
                device_doc("dev-revoked", status="revoked"),
                device_doc("dev-gen2", token_gen=2),
            ],
            latency=latency,
        ),
        "endpoint_activity": Coll("endpoint_activity", unique=("tenant_id", "device_id", "event_id"), latency=latency),
        dstore.SNAPSHOT_COLLECTION: Coll(dstore.SNAPSHOT_COLLECTION, [snap], latency=latency),
        dstore.GROUPS_COLLECTION: Coll(dstore.GROUPS_COLLECTION, groups, latency=latency),
    }
    monkeypatch.setattr(database, "authenticated_collection", lambda name: colls.get(name))
    redis = ActivityRedis()
    monkeypatch.setattr(database, "redis_client", redis)
    monkeypatch.setattr(config, "AMASTAN_ACTIVITY_SENSOR_ALLOWED", True, raising=False)
    monkeypatch.setattr(config, "SIDECAR_DATA_PLANE_PORT", 8001)
    monkeypatch.setattr(config, "SIDECAR_PILOT_TLS_PORT", 8002)
    monkeypatch.setattr(config, "PILOT_HTTP_STRICT", True)
    monkeypatch.setattr(config, "PILOT_HTTP_VALVE_DEVICES", frozenset())
    monkeypatch.setattr(config, "BACKUP_DIRECTORY", str(tmp_path / "state"))
    monkeypatch.setattr(config, "AUDIT_CHAIN_SIGNING_KEY", KEY)
    monkeypatch.setattr(config, "TRUST_PROXY_CLIENT_IP", False)
    rows, meta = MemColl(), MemMeta()
    monkeypatch.setattr(database, "admin_audit_collection", rows)
    monkeypatch.setattr(database, "admin_audit_meta_collection", meta)
    monkeypatch.setattr(database, "background_leader", False)
    monkeypatch.setattr(pilot_routes, "_load_public_key", lambda: PUBLIC_PEM)
    lic = {"value": ctx()}

    async def _resolve() -> LicenseContext:
        return lic["value"]

    monkeypatch.setattr(policy, "resolve_license_context", _resolve)
    monkeypatch.setattr(ds, "resolve_license_context", _resolve)
    from unittest.mock import AsyncMock

    monkeypatch.setattr(ds.policy_mod, "get_policy", AsyncMock(return_value={"version": 1}))
    monkeypatch.setattr("sidecar.app.certificates.load_trust_material", lambda: {"ca_fingerprint": "", "ca_cert_pem": ""})
    monkeypatch.setattr(ds.config, "PILOT_DEFAULT_GATEWAY_HOST", "")
    return SimpleNamespace(colls=colls, redis=redis, lic=lic, rows=rows, meta=meta, tmp=tmp_path)


def save_retention(env, days: Any) -> None:
    """The saved Settings > Retention overlay, as another worker wrote it."""
    env.redis.kv["swg:retention_settings"] = json.dumps({"endpoint_activity": days})


def ingest_app():
    from fastapi import FastAPI

    from sidecar.app.pilot import activity_routes

    app = FastAPI()
    app.include_router(activity_routes.router)
    return app


def guarded_ingest_app():
    """The ingest router behind the same two guards as ``main.app`` (DataPlaneGuard outermost)."""
    from sidecar.app.data_plane_guard import DataPlaneGuard
    from sidecar.app.enrol_jwt_guard import EnrolJwtGuard

    return DataPlaneGuard(EnrolJwtGuard(ingest_app()))


def client(app=None, *, port: int = 8002):
    from fastapi.testclient import TestClient

    return TestClient(app or ingest_app(), base_url=f"http://127.0.0.1:{port}")


def auth(device_id: str = "dev-1", **kw: Any) -> dict[str, str]:
    return {"Authorization": f"Bearer {device_token(device_id, **kw)}"}


def post(c, body: Any, *, device_id: str = "dev-1", headers: dict[str, str] | None = None, **kw: Any):
    h = auth(device_id, **kw)
    h.update(headers or {})
    data = body if isinstance(body, (bytes, str)) else json.dumps(body)
    h.setdefault("content-type", "application/json")
    return c.post("/pilot/activity/events", content=data, headers=h)


def reset_limits(env) -> None:
    env.redis.windows.clear()
