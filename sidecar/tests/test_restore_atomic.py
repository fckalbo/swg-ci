"""W2-G / F-013, F-080: a policy restore either fully applies or changes nothing, and is audited.

The six tenant policy keys are built under temporary keys, counted against the backup manifest,
then swapped in one MULTI (RENAME per key) together with the ``swg:policy_generation`` bump, so no
verdict cached before the restore is served after it.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from fastapi import HTTPException, Request
from redis.exceptions import ConnectionError as RedisConnectionError
from redis.exceptions import ResponseError, WatchError

from sidecar.app import backup_api
from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app.async_runtime import read_gzip_json_backup, write_gzip_json_backup
from sidecar.app.auth import Identity
from sidecar.tests.test_audit_chain_verify_w2 import MemColl, MemMeta

T = "tenant:global:"
GEN = T + "swg:policy_generation"
LIVE = {
    T + "swg:whitelist": {"current-allow.example", "github.com"},
    T + "swg:blocklist": {"thepiratebay.org", "1337x.to", "bet365.com"},
    T + "swg:overrides": {"x.example": "allow"},
    T + "swg:active_wildcards": {"*.ads.example"},
    T + "swg:active_wildcard_bases": {"ads.example"},
    T + "swg:wildcard_meta": {"*.ads.example": '{"by":"karim"}'},
}
BACKUP_POLICIES = {
    "tenant_id": "global",
    "whitelist": ["microsoft.com", "office.com"],
    "blocklist": ["pokerstars.com", "thepiratebay.org"],
    "overrides": {"y.example": "block"},
    "active_wildcards": ["*.tracker.example"],
    "active_wildcard_bases": ["tracker.example"],
    "wildcard_meta": {"*.tracker.example": '{"by":"qa"}'},
}
COUNTS = {"whitelist": 2, "blocklist": 2, "overrides": 1, "active_wildcards": 1,
          "active_wildcard_bases": 1, "wildcard_meta": 1}


class _Pipe:
    """MULTI/EXEC with WATCH, as redis-py's asyncio pipeline runs it against one Redis."""

    def __init__(self, r: "RestoreRedis") -> None:
        self.r = r
        self.ops: list[tuple[str, tuple, dict]] = []
        self.watched: dict[str, int] = {}

    async def __aenter__(self) -> "_Pipe":
        return self

    async def __aexit__(self, *_exc: Any) -> None:
        self.ops.clear()
        self.watched.clear()

    async def watch(self, *keys: str) -> None:
        self.watched = {k: self.r.version.get(k, 0) for k in keys}

    def multi(self) -> None:
        return None

    def _q(self, name: str, *args: Any, **kw: Any) -> "_Pipe":
        self.ops.append((name, args, kw))
        return self

    def delete(self, *a: Any) -> "_Pipe":
        return self._q("delete", *a)

    def rename(self, *a: Any) -> "_Pipe":
        return self._q("rename", *a)

    def persist(self, *a: Any) -> "_Pipe":
        return self._q("persist", *a)

    def incr(self, *a: Any) -> "_Pipe":
        return self._q("incr", *a)

    async def execute(self, raise_on_error: bool = True) -> list[Any]:
        if self.r.fail_on_exec:
            raise RedisConnectionError("Redis went away at EXEC")
        if any(self.r.version.get(k, 0) != v for k, v in self.watched.items()):
            raise WatchError("watched key changed")
        out: list[Any] = []
        for name, args, kw in self.ops:  # Redis runs every queued command, even after one fails
            try:
                out.append(await getattr(self.r, name)(*args, **kw))
            except ResponseError as exc:
                out.append(exc)
        if raise_on_error:
            errors = [o for o in out if isinstance(o, ResponseError)]
            if errors:
                raise errors[0]
        return out


class RestoreRedis:
    """Sets, hashes, counters, TTLs and a failure switch: the next new key written fails."""

    def __init__(self) -> None:
        self.data: dict[str, Any] = {k: (set(v) if isinstance(v, set) else dict(v)) for k, v in LIVE.items()}
        self.ttl: dict[str, int] = {}
        self.version: dict[str, int] = {}
        self.fail_after_keys: int | None = None
        self.fail_on_exec = False
        self.fail_incr_with: ResponseError | None = None
        self.written: list[str] = []
        self.published: list[tuple[str, str]] = []
        self.deleted: list[str] = []
        # INFO memory: Lite REDIS_MAXMEMORY default; used_memory modeled from the data unless set.
        self.maxmemory = 192 * 1024 * 1024
        self.used_memory: int | None = None
        self.fail_info = False

    def _modeled_used_memory(self) -> int:
        # Costs measured on the pinned redis:8-alpine image (2026-12-16): set member length + ~20,
        # hash field key + value + ~35; 1 MiB for an empty server.
        used = 1024 * 1024
        for v in self.data.values():
            if isinstance(v, set):
                used += sum(len(m) + 20 for m in v)
            elif isinstance(v, dict):
                used += sum(len(k) + len(str(x)) + 35 for k, x in v.items())
            else:
                used += 64
        return used

    async def info(self, section: str | None = None) -> dict[str, Any]:
        if self.fail_info:
            raise RedisConnectionError("Redis went away")
        used = self.used_memory if self.used_memory is not None else self._modeled_used_memory()
        return {"used_memory": used, "maxmemory": self.maxmemory}

    def _touch(self, key: str) -> None:
        self.version[key] = self.version.get(key, 0) + 1

    def _write_gate(self, key: str) -> None:
        if key in self.written:
            return
        if self.fail_after_keys is not None and len(self.written) >= self.fail_after_keys:
            raise RedisConnectionError("Redis went away")
        self.written.append(key)

    async def sadd(self, key: str, *members: str) -> int:
        self._write_gate(key)
        cur = self.data.setdefault(key, set())
        before = len(cur)
        cur.update(members)
        self._touch(key)
        return len(cur) - before

    async def hset(self, key: str, field: str | None = None, value: str | None = None, mapping: dict | None = None) -> int:
        self._write_gate(key)
        cur = self.data.setdefault(key, {})
        items = dict(mapping or {})
        if field is not None:
            items[field] = value
        cur.update({str(k): str(v) for k, v in items.items()})
        self._touch(key)
        return len(items)

    async def scard(self, key: str) -> int:
        return len(self.data.get(key) or ())

    async def hlen(self, key: str) -> int:
        return len(self.data.get(key) or {})

    async def hgetall(self, key: str) -> dict[str, str]:
        return dict(self.data.get(key) or {})

    async def sscan(self, key: str, cursor: int = 0, count: int = 1000, **_k: Any) -> tuple[int, list[str]]:
        return 0, sorted(self.data.get(key) or ())

    async def exists(self, *keys: str) -> int:
        return sum(1 for k in keys if k in self.data)

    async def delete(self, *keys: str) -> int:
        n = 0
        for k in keys:
            self.deleted.append(k)
            if self.data.pop(k, None) is not None:
                n += 1
            self.ttl.pop(k, None)
            self._touch(k)
        return n

    async def expire(self, key: str, seconds: int) -> bool:
        if key not in self.data:
            return False
        self.ttl[key] = int(seconds)
        return True

    async def persist(self, key: str) -> bool:
        return self.ttl.pop(key, None) is not None

    async def rename(self, src: str, dst: str) -> bool:
        if src not in self.data:
            raise ResponseError("ERR no such key")
        self.data[dst] = self.data.pop(src)
        if src in self.ttl:
            self.ttl[dst] = self.ttl.pop(src)  # RENAME keeps the source's TTL
        else:
            self.ttl.pop(dst, None)
        self._touch(src)
        self._touch(dst)
        return True

    async def incr(self, key: str) -> int:
        if self.fail_incr_with is not None:
            raise self.fail_incr_with
        cur = self.data.get(key)
        if cur is None:
            self.data[key] = "1"
            self._touch(key)
            return 1
        try:
            n = int(cur) + 1
        except (TypeError, ValueError) as exc:
            raise ResponseError("ERR value is not an integer or out of range") from exc
        self.data[key] = str(n)
        self._touch(key)
        return n

    async def get(self, key: str) -> Any:
        return self.data.get(key)

    async def set(self, key: str, value: str) -> bool:
        self.data[key] = str(value)
        self._touch(key)
        return True

    async def type(self, key: str) -> str:
        if key not in self.data:
            return "none"
        cur = self.data[key]
        if isinstance(cur, set):
            return "set"
        if isinstance(cur, dict):
            return "hash"
        return "string"

    async def publish(self, channel: str, message: str) -> int:
        self.published.append((channel, message))
        return 1

    def pipeline(self, transaction: bool = True) -> _Pipe:
        assert transaction
        return _Pipe(self)

    def live(self) -> dict[str, Any]:
        return {k: self.data.get(k) for k in LIVE}

    def staged_keys(self) -> list[str]:
        return [k for k in self.data if ":restore:" in k]


SUPER = Identity(tenant_id="global", user_id="it-admin-karim", claims={}, roles=["superadmin"])


def _request() -> Request:
    return Request({"type": "http", "headers": [], "client": ("203.0.113.7", 50123)})


@pytest.fixture
def rds(monkeypatch: pytest.MonkeyPatch) -> RestoreRedis:
    r = RestoreRedis()
    monkeypatch.setattr(database_mod, "redis_client", r)
    monkeypatch.setattr(config_mod, "WHITELIST_LOCAL_ENABLED", False)
    monkeypatch.setattr(config_mod, "BLOCKLIST_LOCAL_ENABLED", False)
    return r


@pytest.fixture
def trail(monkeypatch: pytest.MonkeyPatch) -> MemColl:
    coll, meta = MemColl(), MemMeta()
    monkeypatch.setattr(database_mod, "admin_audit_collection", coll)
    monkeypatch.setattr(database_mod, "admin_audit_meta_collection", meta)
    return coll


def _backup_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, *, manifest: dict | None, policies: dict | None = None) -> str:
    monkeypatch.setattr(config_mod, "BACKUP_DIRECTORY", str(tmp_path))
    name = "swg-backup-20261130T081000Z-qaproof.json.gz"
    payload: dict[str, Any] = {"version": 1, "redis_policies": policies or BACKUP_POLICIES}
    if manifest is not None:
        payload["manifest"] = manifest
    write_gzip_json_backup(tmp_path / name, payload)
    return name


# ---------------------------------------------------------------- F-013: all or nothing


@pytest.mark.asyncio
@pytest.mark.parametrize("fail_after", [0, 1, 3, 5])
async def test_failure_after_some_keys_leaves_every_list_unchanged(rds: RestoreRedis, fail_after: int) -> None:
    """Kill Redis after 3 of 6 keys (and other points): the block list and the rest stay as they were."""
    before = rds.live()
    rds.fail_after_keys = fail_after
    with pytest.raises(Exception):
        await backup_api._restore_redis_policies(dict(BACKUP_POLICIES), principal=SUPER)
    rds.fail_after_keys = None
    assert rds.live() == before
    assert rds.data[T + "swg:blocklist"] == {"thepiratebay.org", "1337x.to", "bet365.com"}
    assert rds.staged_keys() == []
    assert GEN not in rds.data


@pytest.mark.asyncio
async def test_failure_at_the_swap_leaves_every_list_unchanged(rds: RestoreRedis) -> None:
    before = rds.live()
    rds.fail_on_exec = True
    with pytest.raises(Exception):
        await backup_api._restore_redis_policies(dict(BACKUP_POLICIES), principal=SUPER)
    rds.fail_on_exec = False
    assert rds.live() == before
    assert GEN not in rds.data


# ---------------------------------------------------------------- F-080: return value and counts


@pytest.mark.asyncio
async def test_restore_returns_the_tenant_and_counts_and_bumps_the_generation(rds: RestoreRedis) -> None:
    tid, counts = await backup_api._restore_redis_policies(dict(BACKUP_POLICIES), principal=SUPER)
    assert tid == "global"
    assert counts == COUNTS
    assert rds.data[T + "swg:blocklist"] == {"pokerstars.com", "thepiratebay.org"}
    assert rds.data[T + "swg:whitelist"] == {"microsoft.com", "office.com"}
    assert rds.data[T + "swg:overrides"] == {"y.example": "block"}
    assert rds.data[T + "swg:wildcard_meta"] == {"*.tracker.example": '{"by":"qa"}'}
    assert rds.staged_keys() == []
    assert not any(k in rds.ttl for k in LIVE), "a renamed key kept the staging TTL"
    assert rds.data[GEN] == "1"


@pytest.mark.asyncio
async def test_an_empty_list_in_the_backup_empties_the_live_key(rds: RestoreRedis) -> None:
    policies = {**BACKUP_POLICIES, "overrides": {}, "active_wildcards": []}
    _tid, counts = await backup_api._restore_redis_policies(policies, principal=SUPER)
    assert counts["overrides"] == 0 and counts["active_wildcards"] == 0
    assert T + "swg:overrides" not in rds.data
    assert T + "swg:active_wildcards" not in rds.data
    assert rds.data[T + "swg:blocklist"] == {"pokerstars.com", "thepiratebay.org"}


@pytest.mark.asyncio
async def test_manifest_mismatch_is_refused_before_anything_changes(rds: RestoreRedis) -> None:
    before = rds.live()
    with pytest.raises(backup_api.RestoreRefused):
        await backup_api._restore_redis_policies(
            dict(BACKUP_POLICIES), principal=SUPER, expected_counts={**COUNTS, "blocklist": 5}
        )
    assert rds.live() == before and rds.staged_keys() == [] and rds.written == []


@pytest.mark.asyncio
async def test_malformed_policy_values_are_refused_before_anything_changes(rds: RestoreRedis) -> None:
    before = rds.live()
    with pytest.raises(backup_api.RestoreRefused):
        await backup_api._restore_redis_policies({**BACKUP_POLICIES, "blocklist": "thepiratebay.org"}, principal=SUPER)
    assert rds.live() == before and rds.written == []


# ---------------------------------------------------------------- the route: shown error, counts, trail row


@pytest.mark.asyncio
async def test_route_shows_the_error_and_changes_nothing(rds, trail, tmp_path, monkeypatch) -> None:
    name = _backup_file(tmp_path, monkeypatch, manifest={"redis_policies": COUNTS})
    before = rds.live()
    rds.fail_after_keys = 3
    with pytest.raises(HTTPException) as exc:
        await backup_api.restore_backup(
            body=backup_api.RestoreBody(filename=name, confirm=True), request=_request(), principal=SUPER
        )
    assert exc.value.status_code == 503
    assert "nothing was changed" in str(exc.value.detail)
    assert rds.live() == before
    assert len(trail.rows) == 2
    assert trail.rows[0]["details"]["state"] == "started"
    assert trail.rows[1]["details"]["state"] == "failed"


@pytest.mark.asyncio
async def test_route_restores_with_counts_and_one_trail_row(rds, trail, tmp_path, monkeypatch) -> None:
    name = _backup_file(tmp_path, monkeypatch, manifest={"redis_policies": COUNTS})
    out = await backup_api.restore_backup(
        body=backup_api.RestoreBody(filename=name, confirm=True), request=_request(), principal=SUPER
    )
    assert out["status"] == "restored" and out["tenant_id"] == "global"
    assert out["counts"] == COUNTS
    assert out["manifest_check"] == "passed"
    assert out["warnings"] == [
        "This backup has no integrity.sha256 (made before r1.1.0 integrity): hash verify was skipped.",
        backup_api.NOT_IN_BACKUP_WARNING,
    ]
    assert [r["action"] for r in trail.rows] == ["backup_restore", "backup_restore"]
    row = trail.rows[1]
    assert row["user_id"] == "it-admin-karim"
    assert row["details"]["state"] == "completed"
    assert row["details"]["filename"] == name
    assert row["details"]["counts"] == COUNTS
    assert row["details"]["source_ip"] == "203.0.113.7"


@pytest.mark.asyncio
async def test_r1_0_backup_without_counts_is_restorable_with_a_warning(rds, trail, tmp_path, monkeypatch) -> None:
    name = _backup_file(tmp_path, monkeypatch, manifest=None)
    out = await backup_api.restore_backup(
        body=backup_api.RestoreBody(filename=name, confirm=True), request=_request(), principal=SUPER
    )
    assert out["status"] == "restored"
    assert out["manifest_check"] == "skipped"
    assert len(out["warnings"]) == 3
    assert out["warnings"][2] == backup_api.NOT_IN_BACKUP_WARNING
    assert out["warnings"][0].lower().startswith("this backup has no integrity.sha256")
    assert "count" in out["warnings"][1].lower()
    assert rds.data[T + "swg:blocklist"] == {"pokerstars.com", "thepiratebay.org"}


@pytest.mark.asyncio
async def test_route_refuses_a_backup_whose_lists_do_not_match_its_manifest(rds, trail, tmp_path, monkeypatch) -> None:
    name = _backup_file(tmp_path, monkeypatch, manifest={"redis_policies": {**COUNTS, "whitelist": 9}})
    before = rds.live()
    with pytest.raises(HTTPException) as exc:
        await backup_api.restore_backup(
            body=backup_api.RestoreBody(filename=name, confirm=True), request=_request(), principal=SUPER
        )
    assert exc.value.status_code == 400
    assert rds.live() == before
    assert len(trail.rows) == 2
    assert trail.rows[0]["details"]["state"] == "started"
    assert trail.rows[1]["details"]["state"] == "failed"


@pytest.mark.asyncio
async def test_restore_reloads_both_local_list_caches(rds, trail, tmp_path, monkeypatch) -> None:
    calls: list[str] = []

    def rec(tag: str):
        async def _f(tid: str) -> None:
            calls.append(f"{tag}:{tid}")
        return _f

    monkeypatch.setattr(config_mod, "WHITELIST_LOCAL_ENABLED", True)
    monkeypatch.setattr(config_mod, "BLOCKLIST_LOCAL_ENABLED", True)
    monkeypatch.setattr(backup_api.whitelist_local, "refresh_tenant_from_redis", rec("wl-refresh"))
    monkeypatch.setattr(backup_api.whitelist_local, "publish_reload", rec("wl-reload"))
    monkeypatch.setattr(backup_api.blocklist_local, "refresh_tenant_from_redis", rec("bl-refresh"))
    monkeypatch.setattr(backup_api.blocklist_local, "publish_reload", rec("bl-reload"))
    name = _backup_file(tmp_path, monkeypatch, manifest={"redis_policies": COUNTS})
    await backup_api.restore_backup(
        body=backup_api.RestoreBody(filename=name, confirm=True), request=_request(), principal=SUPER
    )
    assert sorted(calls) == ["bl-refresh:global", "bl-reload:global", "wl-refresh:global", "wl-reload:global"]


@pytest.mark.asyncio
async def test_new_backups_carry_the_count_manifest(rds, trail, tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(config_mod, "BACKUP_DIRECTORY", str(tmp_path))

    class _Meta:
        async def insert_one(self, doc: dict) -> None:
            return None

    monkeypatch.setattr(database_mod, "backups_meta_collection", _Meta())
    out = await backup_api.create_backup(request=_request(), principal=SUPER)
    data = read_gzip_json_backup(tmp_path / out["filename"])
    assert data["manifest"]["redis_policies"] == {
        "whitelist": 2, "blocklist": 3, "overrides": 1, "active_wildcards": 1,
        "active_wildcard_bases": 1, "wildcard_meta": 1,
    }


# ---------------------------------------------------------------- F-187: MULTI honesty (WATCH + EXEC)


@pytest.mark.asyncio
async def test_non_integer_generation_aborts_before_exec_lists_unchanged(rds: RestoreRedis) -> None:
    """R27 trap shape: SET on policy_generation must fail before EXEC, not after RENAME."""
    before = rds.live()
    await rds.set(GEN, "regress-r27-write-trap")
    with pytest.raises(backup_api.RestoreRefused, match="(?i)policy_generation|integer|type"):
        await backup_api._restore_redis_policies(dict(BACKUP_POLICIES), principal=SUPER)
    assert rds.live() == before
    assert rds.data[T + "swg:blocklist"] == {"thepiratebay.org", "1337x.to", "bet365.com"}
    assert rds.data[GEN] == "regress-r27-write-trap"
    assert rds.staged_keys() == []


@pytest.mark.asyncio
async def test_wrong_type_generation_aborts_before_exec(rds: RestoreRedis) -> None:
    """INCR needs a string/int key: a set at policy_generation must abort before EXEC."""
    before = rds.live()
    rds.data[GEN] = {"not-a-counter"}
    rds._touch(GEN)
    with pytest.raises(backup_api.RestoreRefused, match="(?i)policy_generation|type"):
        await backup_api._restore_redis_policies(dict(BACKUP_POLICIES), principal=SUPER)
    assert rds.live() == before
    assert rds.staged_keys() == []


@pytest.mark.asyncio
async def test_exec_command_error_reports_changed_keys_keeps_staging_raises_inbox(
    rds: RestoreRedis, trail, tmp_path, monkeypatch
) -> None:
    """Redis still runs every MULTI command after one errors: never claim lists were untouched."""
    from unittest.mock import AsyncMock

    from sidecar.app.notifications import inbox as inbox_mod

    fire = AsyncMock()
    monkeypatch.setattr(inbox_mod, "upsert_firing", fire)
    name = _backup_file(tmp_path, monkeypatch, manifest={"redis_policies": COUNTS})
    # Pre-check passes (generation missing/integer); INCR fails only at EXEC after RENAMES apply.
    rds.fail_incr_with = ResponseError("ERR value is not an integer or out of range")
    staged_before_cleanup_probe: list[str] = []

    real_delete = rds.delete

    async def _delete_probe(*keys: str) -> int:
        # Capture whether restore cleanup tries to wipe remaining :restore: keys after EXEC errors.
        staged_before_cleanup_probe.extend(k for k in keys if ":restore:" in k)
        return await real_delete(*keys)

    monkeypatch.setattr(rds, "delete", _delete_probe)

    with pytest.raises(HTTPException) as exc:
        await backup_api.restore_backup(
            body=backup_api.RestoreBody(filename=name, confirm=True), request=_request(), principal=SUPER
        )
    assert exc.value.status_code == 503
    detail = str(exc.value.detail)
    assert "nothing was changed" not in detail.lower()
    assert "blocklist" in detail or T + "swg:blocklist" in detail
    # RENAMES applied before the failed INCR (Redis contract mirrored at execute():91).
    assert rds.data[T + "swg:blocklist"] == {"pokerstars.com", "thepiratebay.org"}
    assert rds.data[T + "swg:whitelist"] == {"microsoft.com", "office.com"}
    assert GEN not in rds.data or rds.data.get(GEN) != "1"
    assert fire.await_count >= 1
    assert fire.await_args.kwargs.get("severity") == "critical"
    # Staging must not be wiped by the failure path (retry / forensics).
    assert staged_before_cleanup_probe == [], "EXEC error path must not delete :restore: staging keys"
    assert len(trail.rows) == 2
    assert trail.rows[1]["details"]["state"] == "failed"


@pytest.mark.asyncio
async def test_watch_covers_generation_and_live_targets(rds: RestoreRedis, monkeypatch) -> None:
    """Before MULTI the transaction must WATCH generation + live keys (not only staging)."""
    watched: list[tuple[str, ...]] = []
    real_watch = _Pipe.watch

    async def _watch(self: _Pipe, *keys: str) -> None:
        watched.append(tuple(keys))
        await real_watch(self, *keys)

    monkeypatch.setattr(_Pipe, "watch", _watch)
    await backup_api._restore_redis_policies(dict(BACKUP_POLICIES), principal=SUPER)
    assert watched, "restore must WATCH before MULTI"
    flat = {k for group in watched for k in group}
    assert GEN in flat
    for live_key in LIVE:
        assert live_key in flat
