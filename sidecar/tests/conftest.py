"""Shared fixtures for sidecar tests: Redis/Mongo/JWT/Triton/Goblin hop fakes."""

from __future__ import annotations

import importlib.util
import json
import struct
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import jwt
import pytest

_ROOT = Path(__file__).resolve().parents[2]
_SIDECAR = _ROOT / "sidecar"
sys.path.insert(0, str(_ROOT))


@pytest.fixture(scope="session", autouse=True)
def _w3s2_no_repo_box_private_key_leftover():
    """W3-S2-r2: fail the suite if any test left secrets/box-private.pem in the checkout."""
    leftover = _ROOT / "secrets" / "box-private.pem"
    yield
    assert not leftover.is_file(), (
        f"test suite left box private key at {leftover}; "
        "monkeypatch BOX_PRIVATE_KEY_PATH to pytest tmp_path (never the repo secrets/ tree)"
    )

# Single module object for circuit_breaker — prevents duplicate Prometheus registration when
# tests import both `circuit_breaker` (Docker layout) and `sidecar.circuit_breaker`.
if "sidecar.circuit_breaker" not in sys.modules:
    _cb_spec = importlib.util.spec_from_file_location(
        "sidecar.circuit_breaker", _SIDECAR / "circuit_breaker.py"
    )
    if _cb_spec and _cb_spec.loader:
        _cb_mod = importlib.util.module_from_spec(_cb_spec)
        sys.modules["sidecar.circuit_breaker"] = _cb_mod
        sys.modules["circuit_breaker"] = _cb_mod
        _cb_spec.loader.exec_module(_cb_mod)

# Mongo/redis singletons reset every test. redis_client gets a fresh FakeRedis (below);
# collections reset to None so await MagicMock() cannot leak across files.
_DB_COLLECTION_DEFAULTS = (
    "mongo_collection",
    "mongo_client",
    "admin_audit_collection",
    "admin_audit_meta_collection",
    "rbi_sessions_collection",
    "dlp_events_collection",
    "dlp_cases_collection",
    "dlp_custom_rules_collection",
    "investigation_cases_collection",
    "offline_heavy_actions_collection",
    "siem_dead_letter_collection",
    "acknowledged_logs_collection",
    "appeals_collection",
    "saas_posture_connectors_collection",
    "saas_posture_inventory_collection",
    "saas_posture_findings_collection",
)

_CONFIG_KEYS = (
    "SWG_SSO_ENABLED",
    "FAIL_OPEN",
    "FAIL_OPEN_DEGRADED",
    "DEV_MODE",
    "SWG_ML_DISABLED",
    "FF_SAAS_POSTURE",
    "FF_CORRELATOR_ENABLED",
    "FF_DLP_QUEUE",
    "DLP_ENABLED",
    "SWG_LICENSE_ENFORCE",
    "SWG_SIDECAR_ROLE",
    "JWT_PUBLIC_KEY_PATH",
    "JWT_PRIVATE_KEY_PATH",
    "JWT_AUDIENCE_ADMIN",
    "JWT_AUDIENCE_CLASSIFY",
    "BLOCKLIST_LOCAL_ENABLED",
    "WHITELIST_LOCAL_ENABLED",
)

_CONFIG_ORIGINS: dict[str, Any] = {}
_CLF_ORIGINS: dict[str, Any] = {}


def _ensure_config_origins() -> dict[str, Any]:
    global _CONFIG_ORIGINS
    cfg = sys.modules.get("sidecar.app.config")
    if cfg is None:
        return _CONFIG_ORIGINS
    if not _CONFIG_ORIGINS:
        _CONFIG_ORIGINS = {k: getattr(cfg, k) for k in _CONFIG_KEYS if hasattr(cfg, k)}
    return _CONFIG_ORIGINS


def _ensure_clf_origins() -> dict[str, Any]:
    """Capture real classifier helpers once (before any test leaves AsyncMock around)."""
    global _CLF_ORIGINS
    clf = sys.modules.get("sidecar.app.classifier")
    if clf is None:
        return _CLF_ORIGINS
    for name in ("is_blocklisted", "is_whitelisted", "get_override", "_redis_call", "call_triton"):
        if name in _CLF_ORIGINS:
            continue
        cur = getattr(clf, name, None)
        if cur is not None and not isinstance(cur, (AsyncMock, MagicMock)):
            _CLF_ORIGINS[name] = cur
    return _CLF_ORIGINS


_JWT_DIR = Path(__file__).resolve().parents[2] / "config" / "jwt"
# RSA PEM examples committed for tests; live `private.pem` / `public.pem` may be EC and are gitignored.
RSA_PRIVATE_KEY_PATH = _JWT_DIR / "private.pem.example"
RSA_PUBLIC_KEY_PATH = _JWT_DIR / "public.pem.example"


class FakeRedisPipeline:
    """Minimal async pipeline stub for repository batch tests.

    Also models redis-py WATCH / MULTI / EXEC: after ``watch`` commands run at once (immediate
    mode); after ``multi`` they are queued; ``execute`` raises ``WatchError`` when a watched key
    changed since ``watch`` (compared by value snapshot) and applies nothing.
    """

    def __init__(self, parent: FakeRedis) -> None:
        self._parent = parent
        self._ops: list[tuple[str, tuple[Any, ...]]] = []
        self._watched: dict[str, Any] | None = None
        self._immediate = False

    async def __aenter__(self) -> "FakeRedisPipeline":
        return self

    async def __aexit__(self, *_exc: Any) -> None:
        await self.reset()

    async def reset(self) -> None:
        self._ops = []
        self._watched = None
        self._immediate = False

    async def watch(self, *keys: str) -> None:
        self._watched = {k: self._parent._snapshot_key(k) for k in keys}
        self._immediate = True

    async def unwatch(self) -> None:
        self._watched = None
        self._immediate = False

    def multi(self) -> None:
        self._immediate = False

    def _cmd(self, op: str, *args: Any):
        if self._immediate:
            return getattr(self._parent, op)(*args)
        self._ops.append((op, args))
        return self

    def exists(self, key: str):
        return self._cmd("exists", key)

    def sismember(self, key: str, member: str):
        return self._cmd("sismember", key, member)

    def hget(self, key: str, field: str):
        return self._cmd("hget", key, field)

    def smembers(self, key: str):
        return self._cmd("smembers", key)

    def sadd(self, key: str, *members: str):
        return self._cmd("sadd", key, *members)

    def srem(self, key: str, *members: str):
        return self._cmd("srem", key, *members)

    def delete(self, *keys: str):
        return self._cmd("delete", *keys)

    def hdel(self, key: str, *fields: str):
        return self._cmd("hdel", key, *fields)

    def incr(self, key: str):
        return self._cmd("incr", key)

    async def execute(self, raise_on_error: bool = True) -> list[Any]:
        _ = raise_on_error
        if self._watched is not None:
            changed = [k for k, snap in self._watched.items() if self._parent._snapshot_key(k) != snap]
            if changed:
                self._ops = []
                self._watched = None
                from redis.exceptions import WatchError

                raise WatchError(f"watched keys changed: {changed}")
        out: list[Any] = []
        for op, args in self._ops:
            fn = getattr(self._parent, op)
            out.append(await fn(*args))
        self._ops = []
        self._watched = None
        return out


class FakeRedis:
    """Async Redis stub with in-memory kv, set nx, and eval noop."""

    def __init__(self) -> None:
        self.kv: dict[str, str | bytes] = {}
        self.sets: dict[str, set[str]] = {}
        self.hashes: dict[str, dict[str, str]] = {}
        self.streams: dict[str, list[tuple[str, dict[str, str]]]] = {}
        self.lists: dict[str, list[str]] = {}

    async def get(self, key: str):
        return self.kv.get(key)

    async def getdel(self, key: str):
        """Redis GETDEL: return the value and delete the key in one step."""
        return self.kv.pop(key, None)

    async def hscan(self, key: str, cursor: int = 0, count: int = 10, match: str | None = None):
        _ = (cursor, count, match)
        return 0, dict(self.hashes.get(key, {}))

    async def hlen(self, key: str) -> int:
        return len(self.hashes.get(key, {}))

    async def scan_iter(self, match: str | None = None, count: int | None = None):
        """Async iterator over every key the fake holds (glob ``match`` like Redis)."""
        import fnmatch

        _ = count
        for key in [*self.kv, *self.sets, *self.hashes, *self.lists]:
            if match is None or fnmatch.fnmatchcase(key, match):
                yield key

    async def lpush(self, key: str, *values: str) -> int:
        lst = self.lists.setdefault(key, [])
        for v in values:
            lst.insert(0, v)
        return len(lst)

    async def lrange(self, key: str, start: int, end: int) -> list[str]:
        lst = self.lists.get(key, [])
        return lst[start:] if end == -1 else lst[start : end + 1]

    async def ltrim(self, key: str, start: int, end: int) -> bool:
        lst = self.lists.get(key, [])
        self.lists[key] = lst[start:] if end == -1 else lst[start : end + 1]
        return True

    async def set(self, key: str, value: str, ex=None, nx=False):
        if nx and key in self.kv:
            return False
        self.kv[key] = value
        return True

    async def delete(self, *keys: str):
        # Match Redis: return how many keys actually existed (learner trigger uses bool(deleted)).
        n = 0
        for key in keys:
            if key in self.kv or key in self.sets or key in self.hashes or key in self.lists:
                self.kv.pop(key, None)
                self.sets.pop(key, None)
                self.hashes.pop(key, None)
                self.lists.pop(key, None)
                n += 1
        return n

    async def expire(self, key: str, seconds: int):
        return True

    async def ping(self):
        return True

    async def aclose(self):
        return None

    async def sismember(self, key: str, member: str):
        return member in self.sets.get(key, set())

    async def exists(self, key: str):
        return 1 if key in self.kv else 0

    async def hget(self, key: str, field: str):
        return self.hashes.get(key, {}).get(field)

    async def hmget(self, key: str, fields, *more: str) -> list:
        # W11 s05b round 2: the sidecar reads every expiry an allow may rest on in one HMGET.
        names = [fields, *more] if isinstance(fields, str) else [*fields, *more]
        bucket = self.hashes.get(key, {})
        return [bucket.get(f) for f in names]

    async def hgetall(self, key: str) -> dict[str, str]:
        # W2-PF21: edge snapshot build always reads swg:overrides via HGETALL.
        return dict(self.hashes.get(key, {}))

    async def smembers(self, key: str):
        return set(self.sets.get(key, set()))

    async def hset(self, key: str, field: str, value: str):
        self.hashes.setdefault(key, {})[field] = value

    async def append(self, key: str, value: bytes | str) -> int:
        cur = self.kv.get(key, b"")
        if isinstance(cur, str):
            cur = cur.encode("latin-1", errors="surrogateescape")
        chunk = value if isinstance(value, bytes) else str(value).encode("utf-8")
        merged = cur + chunk
        self.kv[key] = merged
        return len(merged)

    async def xadd(self, name, fields, maxlen=None, approximate=None):
        _ = (maxlen, approximate)
        stream = self.streams.setdefault(name, [])
        msg_id = f"{len(stream) + 1}-0"
        normalized = {
            (k.decode() if isinstance(k, bytes) else str(k)): (
                v.decode() if isinstance(v, bytes) else str(v)
            )
            for k, v in fields.items()
        }
        stream.append((msg_id, normalized))
        return msg_id

    async def xreadgroup(self, group, consumer, streams=None, count=1, block=0):
        _ = (group, consumer, block)
        name = next(iter(streams or {}), None)
        if not name:
            return []
        msgs = self.streams.get(name) or []
        if not msgs:
            return []
        take_n = max(int(count or 1), 1)
        take = msgs[:take_n]
        self.streams[name] = msgs[take_n:]
        return [[name, take]]

    async def xack(self, name, group, *ids):
        _ = (name, group)
        return len(ids)

    async def xgroup_create(self, name, group, id="0", mkstream=False):
        _ = (group, id)
        if mkstream:
            self.streams.setdefault(name, [])
        return True

    async def xlen(self, name: str) -> int:
        return len(self.streams.get(name, []))

    async def hincrby(self, key: str, field: str, amount: int = 1) -> int:
        bucket = self.hashes.setdefault(key, {})
        cur = int(bucket.get(field, "0"))
        cur += amount
        bucket[field] = str(cur)
        return cur

    async def hdel(self, key: str, *fields: str) -> int:
        bucket = self.hashes.get(key, {})
        removed = 0
        for field in fields:
            if field in bucket:
                del bucket[field]
                removed += 1
        return removed

    async def setex(self, key: str, _ttl: int, value):
        self.kv[key] = str(value)
        return True

    async def eval(self, script, numkeys, *args):
        """Emulate common Lua scripts used in tests (rate limit, leader lock, GPU slot)."""
        script_str = script if isinstance(script, str) else str(script)
        if numkeys < 1 or not args:
            return 1
        key = args[0]
        # F-121 client-gateway placeholder CAS (KEYS: profile, desired-state, updated_at).
        if "gateway_host" in script_str and "127.0.0.1" in script_str and numkeys >= 3:
            import json as _json
            import re as _re

            raw = self.kv.get(key)
            host = ""
            if raw:
                m = _re.search(r'"gateway_host"\s*:\s*"([^"]*)"', str(raw))
                if m:
                    host = m.group(1)
            host = (host or "").strip().lower()
            if host and host not in {"127.0.0.1", "localhost", "::1"}:
                return 0
            payload = args[numkeys]
            now = args[numkeys + 1] if len(args) > numkeys + 1 else ""
            self.kv[args[0]] = payload
            self.kv[args[1]] = payload
            self.kv[args[2]] = now
            # Keep parsed shape valid for later GETs.
            try:
                _json.loads(str(payload))
            except _json.JSONDecodeError:
                pass
            return 1
        if "INCR" in script_str:
            window = int(args[1]) if len(args) > 1 else 0
            current = await self.incr(key)
            if current == 1 and window:
                await self.expire(key, window)
            return current
        if "get" in script_str and "del" in script_str:
            expected = args[1] if len(args) > 1 else None
            current = await self.get(key)
            if current is not None and str(current) == str(expected):
                await self.delete(key)
                return 1
            return 0
        if "get" in script_str and "expire" in script_str:
            expected = args[1] if len(args) > 1 else None
            ttl = int(args[2]) if len(args) > 2 else 0
            current = await self.get(key)
            if current is not None and str(current) == str(expected):
                await self.expire(key, ttl)
                return 1
            return 0
        return 1

    async def scard(self, key: str) -> int:
        return len(self.sets.get(key, set()))

    async def incr(self, key: str) -> int:
        cur = int(self.kv.get(key, "0"))
        cur += 1
        self.kv[key] = str(cur)
        return cur

    async def sadd(self, key: str, *members: str) -> int:
        s = self.sets.setdefault(key, set())
        n = 0
        for m in members:
            if m not in s:
                s.add(m)
                n += 1
        return n

    async def srem(self, key: str, *members: str) -> int:
        s = self.sets.setdefault(key, set())
        c = 0
        for m in members:
            if m in s:
                s.remove(m)
                c += 1
        return c

    async def sscan(self, key: str, cursor: int = 0, count: int = 10, match: str | None = None):
        members = sorted(self.sets.get(key, set()))
        if match:
            import fnmatch

            members = [m for m in members if fnmatch.fnmatch(m, match)]
        start = int(cursor or 0)
        end = min(start + int(count), len(members))
        next_cursor = 0 if end >= len(members) else end
        return next_cursor, members[start:end]

    async def publish(self, channel: str, message: str) -> int:
        _ = (channel, message)
        return 1

    def _snapshot_key(self, key: str) -> Any:
        """Value copy of ``key`` for the fake pipeline's WATCH check."""
        if key in self.sets:
            return ("set", frozenset(self.sets[key]))
        if key in self.hashes:
            return ("hash", tuple(sorted(self.hashes[key].items())))
        if key in self.kv:
            return ("kv", self.kv[key])
        if key in self.lists:
            return ("list", tuple(self.lists[key]))
        return None

    def pipeline(self, transaction: bool = False) -> FakeRedisPipeline:
        return FakeRedisPipeline(self)


@pytest.fixture(autouse=True)
def _clear_fastapi_dependency_overrides_and_db_singletons():
    """Prevent leftover FastAPI dependency_overrides and module singletons from leaking.

    Several modules set ``app.dependency_overrides[get_admin_identity|get_current_identity]``
    or assign ``database.redis_client = MagicMock()`` without monkeypatch; that turns security
    assertions (401/403) into false 200s and makes ``await MagicMock()`` explode in later tests.
    Install a fresh empty FakeRedis each test (not None — real policy paths call sismember).
    Never xfail those security tests.
    """
    main_mod = sys.modules.get("sidecar.app.main")
    if main_mod is not None and getattr(main_mod, "app", None) is not None:
        main_mod.app.dependency_overrides.clear()

    db_mod = sys.modules.get("sidecar.app.database")
    if db_mod is not None:
        setattr(db_mod, "redis_client", FakeRedis())
        for name in _DB_COLLECTION_DEFAULTS:
            if hasattr(db_mod, name):
                setattr(db_mod, name, None)

    origins = _ensure_config_origins()
    cfg = sys.modules.get("sidecar.app.config")
    if cfg is not None and origins:
        for k, v in origins.items():
            setattr(cfg, k, v)

    auth_mod = sys.modules.get("sidecar.app.auth")
    if auth_mod is not None:
        if hasattr(auth_mod, "_read_jwt_public_pem"):
            auth_mod._read_jwt_public_pem.cache_clear()
        # Prior tests call set_identity_context("tenant-x", ...); get_tenant_key() without
        # an explicit tenant then writes/reads the wrong Redis namespace.
        if hasattr(auth_mod, "set_identity_context"):
            auth_mod.set_identity_context("global", "anonymous")
        elif hasattr(auth_mod, "current_tenant_id"):
            auth_mod.current_tenant_id.set("global")
            if hasattr(auth_mod, "current_user_id"):
                auth_mod.current_user_id.set("anonymous")
    jwt_mod = sys.modules.get("sidecar.app.jwt_tokens")
    if jwt_mod is not None and hasattr(jwt_mod, "_load_jwt_private_key"):
        jwt_mod._load_jwt_private_key.cache_clear()

    clf = sys.modules.get("sidecar.app.classifier")
    _ensure_clf_origins()
    if clf is not None:
        # Always re-bind real helpers so leftover AsyncMocks cannot trip
        # ``_legacy_policy_lookup_mocks`` into skipping Redis (breaks repository tests).
        try:
            from sidecar.app.policy import repository as repo_mod
            from sidecar.app import classifier_io as io_mod

            for name, real in (
                ("is_blocklisted", repo_mod.is_blocklisted),
                ("is_whitelisted", repo_mod.is_whitelisted),
                ("get_override", repo_mod.get_override),
                ("_redis_call", io_mod._redis_call),
            ):
                setattr(clf, name, real)
                _CLF_ORIGINS[name] = real
        except Exception:
            for name, real in _CLF_ORIGINS.items():
                setattr(clf, name, real)

    yield

    if main_mod is not None and getattr(main_mod, "app", None) is not None:
        main_mod.app.dependency_overrides.clear()
    if db_mod is not None:
        setattr(db_mod, "redis_client", None)
        for name in _DB_COLLECTION_DEFAULTS:
            if hasattr(db_mod, name):
                setattr(db_mod, name, None)
    if cfg is not None and origins:
        for k, v in origins.items():
            setattr(cfg, k, v)


class _EmptyIdentityRulesCursor:
    async def to_list(self, length: int | None = None) -> list:
        return []


class _EmptyIdentityRulesStore:
    """A readable, empty ``identity_rules`` / ``identity_rules_rev`` (an appliance with no person or group rule).

    No ``name``: a test of ``init_mongo``'s binding must still see its own collection, never this one.
    """

    def find(self, *_a: Any, **_k: Any) -> _EmptyIdentityRulesCursor:
        return _EmptyIdentityRulesCursor()

    async def find_one(self, *_a: Any, **_k: Any) -> None:
        return None


@pytest.fixture(autouse=True)
def _w11_identity_rules_store_readable_and_empty(
    _clear_fastapi_dependency_overrides_and_db_singletons, monkeypatch: pytest.MonkeyPatch
):
    """W11 M6: every edge build reads the person and group rules (``edge_policy/scoped_set.py``), and a store that
    is not there is unreadable, so the build is skipped. As with Redis above (a fresh empty FakeRedis, not None),
    a test starts with a readable, empty store; a test that needs rules, an outage or no store sets its own."""
    db_mod = sys.modules.get("sidecar.app.database")
    if db_mod is not None:
        monkeypatch.setattr(db_mod, "identity_rules_collection", _EmptyIdentityRulesStore(), raising=False)
        monkeypatch.setattr(db_mod, "identity_rules_rev_collection", _EmptyIdentityRulesStore(), raising=False)
    # W11 M6 part B: the app start installs the directory adapter in the person-groups seam (a module global); a
    # test starts with the seam unwired whatever an earlier test's app start left there.
    seam = sys.modules.get("sidecar.app.identity.person_groups")
    if seam is not None and hasattr(seam, "_unwired"):
        monkeypatch.setattr(seam, "_reader", seam._unwired)
    yield


@pytest.fixture(autouse=True)
def _legacy_policy_lookup_mocks(monkeypatch: pytest.MonkeyPatch):
    """Classify policy reads Redis in one pipelined batch (PolicyRedisBatch.load). Older tests describe
    lookups by mocking classifier.is_blocklisted / is_whitelisted / get_override: when (and only when)
    a test has done that, build the batch from those mocks. Otherwise the real load runs.
    Acts only if the modules are already imported (no import cost for unrelated tests)."""
    repo = sys.modules.get("sidecar.app.policy.repository")
    clf = sys.modules.get("sidecar.app.classifier")
    if repo is None or clf is None:
        yield
        return
    orig = repo.PolicyRedisBatch.load

    async def _val(name: str, default):
        fn = getattr(clf, name, None)
        return await fn() if isinstance(fn, AsyncMock) else default

    async def _load(cls, url, *, tenant_id=None, include_whitelist=True, redis_errors=None):
        if not any(
            isinstance(getattr(clf, n, None), AsyncMock)
            for n in ("is_blocklisted", "is_whitelisted", "get_override")
        ):
            return await orig(
                url,
                tenant_id=tenant_id,
                include_whitelist=include_whitelist,
                redis_errors=redis_errors,
            )
        return repo.PolicyRedisBatch(
            domain_blocklisted=await _val("is_blocklisted", False),
            domain_whitelisted=await _val("is_whitelisted", False) if include_whitelist else False,
            override=await _val("get_override", None),
        )

    monkeypatch.setattr(repo.PolicyRedisBatch, "load", classmethod(_load))
    yield


@pytest.fixture(autouse=True)
def _jwt_audience_claims_for_tests(monkeypatch: pytest.MonkeyPatch) -> None:
    """Enforce audience separation in unit tests (B7)."""
    from sidecar.app import config as config_mod

    monkeypatch.setattr(config_mod, "JWT_REQUIRE_AUDIENCE", True)
    monkeypatch.setattr(config_mod, "JWT_AUDIENCE_ADMIN", "swg-admin-api")
    monkeypatch.setattr(config_mod, "JWT_AUDIENCE_CLASSIFY", "swg-classify")
    monkeypatch.setattr(config_mod, "JWT_ISSUER", "swg-sidecar")


@pytest.fixture(autouse=True)
def _seed_admin_users_for_console_jwt_binding(monkeypatch: pytest.MonkeyPatch) -> None:
    """Install FakeUsers with the standard console JWT subjects for every test.

    Console bearer binding fails closed when ``admin_users_collection`` is missing or
    not a real account store. Most of the suite mints a console JWT for a fixed subject
    (alice, root, …) without setting up Mongo; this fixture seeds those accounts so the
    binding check can run for real. Tests that need a different store, an empty store,
    or ``None`` (fail-closed probes) monkeypatch ``admin_users_collection`` themselves.
    """
    from sidecar.app import database as database_mod
    from sidecar.tests.fake_admin_users import seeded_fake_users

    monkeypatch.setattr(database_mod, "admin_users_collection", seeded_fake_users())


@pytest.fixture(autouse=True)
def _no_real_oidc_jwks_fetch(monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep JWT verification off the network in unit tests.

    ``OIDC_JWKS_URL`` defaults to ``http://keycloak:8080/...``, so any bad or wrong-audience
    Bearer token fell through to a real JWKS fetch (DNS for ``keycloak`` + 5 s urlopen, twice).
    When that outlived the 8 s ``wait_for`` in ``admin_identity`` the test got 503 instead of 401.

    Default: OIDC off and JWKS cache empty. Tests that need OIDC set both URLs themselves and
    stub ``_fetch_oidc_jwks`` / ``urlopen``; if one forgets, the fetch fails at once (like an
    unreachable IdP) rather than touching the network. Production code is unchanged.
    """
    from types import SimpleNamespace
    from urllib.error import URLError

    from sidecar.app import auth as auth_mod
    from sidecar.app import config as config_mod

    def _offline_urlopen(*_args: Any, **_kwargs: Any):
        raise URLError("network disabled in sidecar unit tests (conftest._no_real_oidc_jwks_fetch)")

    monkeypatch.setattr(config_mod, "OIDC_ISSUER_URL", "")
    monkeypatch.setattr(config_mod, "OIDC_JWKS_URL", "")
    monkeypatch.setattr(auth_mod, "_oidc_jwks_cache", {"keys": None, "fetched_at": 0.0})
    # Patch auth's own reference only; urllib.request stays real for every other module.
    monkeypatch.setattr(
        auth_mod,
        "urlrequest",
        SimpleNamespace(Request=auth_mod.urlrequest.Request, urlopen=_offline_urlopen),
    )


@pytest.fixture(scope="session")
def _container_route_tables(tmp_path_factory: pytest.TempPathFactory) -> tuple[str, str]:
    """A sender container's routes: default via swg-network (docker-compose.yml:49), its link, fe80::/64."""
    d = tmp_path_factory.mktemp("container-routes")
    v4, v6 = d / "route", d / "ipv6_route"

    def _hex(ip: str) -> str:  # /proc/net/route: the network-order bytes printed as a host integer
        return "%08X" % struct.unpack("=I", bytes(int(o) for o in ip.split(".")))[0]

    v4.write_text(
        "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"
        f"eth0\t{_hex('0.0.0.0')}\t{_hex('10.213.80.1')}\t0003\t0\t0\t0\t{_hex('0.0.0.0')}\t0\t0\t0\n"
        f"eth0\t{_hex('10.213.80.0')}\t{_hex('0.0.0.0')}\t0001\t0\t0\t0\t{_hex('255.255.255.0')}\t0\t0\t0\n",
        encoding="ascii",
    )
    v6.write_text(
        "fe800000000000000000000000000000 40 00000000000000000000000000000000 00 "
        "00000000000000000000000000000000 00000100 00000001 00000000 00000001     eth0\n",
        encoding="ascii",
    )
    return str(v4), str(v6)


@pytest.fixture(autouse=True)
def _sender_routes_are_a_containers(monkeypatch: pytest.MonkeyPatch, _container_route_tables: tuple[str, str]) -> None:
    """Ruling W9-5 Q15: the shared address rule reads the sender's routes. Unit tests read a fixed
    container table, never the test host's (its LAN and Docker links would refuse test addresses).
    Tests of the rule point it at their own tables."""
    from sidecar.app.workers import siem_forwarder

    monkeypatch.setattr(siem_forwarder, "_ROUTES_V4", _container_route_tables[0])
    monkeypatch.setattr(siem_forwarder, "_ROUTES_V6", _container_route_tables[1])


@pytest.fixture(autouse=True)
def _disable_edge_policy_in_tests(monkeypatch: pytest.MonkeyPatch) -> None:
    """Avoid debounced snapshot rebuild tasks during unit tests."""
    from sidecar.app import config as config_mod

    monkeypatch.setattr(config_mod, "EDGE_POLICY_ENABLED", False)


_RSS_GUARD_LIMIT_MB = 500


def _rss_mb() -> float:
    try:
        with open("/proc/self/status", encoding="utf-8") as fh:
            for line in fh:
                if line.startswith("VmRSS:"):
                    return int(line.split()[1]) / 1024.0
    except OSError:
        return 0.0
    return 0.0


@pytest.fixture(autouse=True)
def _pytest_rss_growth_guard(request: pytest.FixtureRequest):
    """Fail tests that grow RSS without bound (e.g. async mock spin loops)."""
    if "no_rss_guard" in request.keywords:
        yield
        return
    before = _rss_mb()
    yield
    after = _rss_mb()
    delta = after - before
    if delta > _RSS_GUARD_LIMIT_MB:
        pytest.fail(f"RSS grew by {delta:.0f} MB (limit {_RSS_GUARD_LIMIT_MB} MB)")


@pytest.fixture(autouse=True)
def _fresh_triton_breaker(monkeypatch: pytest.MonkeyPatch) -> None:
    """Triton circuit breaker is per-process state; never let one test's failures open it for the next."""
    from sidecar.app import classifier_ml

    monkeypatch.setattr(classifier_ml, "_triton_breaker", classifier_ml._TritonBreaker())


@pytest.fixture(autouse=True)
def _disable_whitelist_background_tasks(monkeypatch: pytest.MonkeyPatch) -> None:
    """Prevent TestClient lifespan from opening real Redis pub/sub during unit tests."""
    from sidecar.app import whitelist_local

    monkeypatch.setattr(whitelist_local, "start_background_tasks", lambda: None)
    monkeypatch.setattr(whitelist_local, "shutdown_background_tasks", AsyncMock())
    monkeypatch.setattr(whitelist_local, "bootstrap_from_config", AsyncMock())


@pytest.fixture(autouse=True)
def _no_live_upstream_probe(monkeypatch: pytest.MonkeyPatch) -> None:
    """W6F LABA-05: a TestClient lifespan must not probe the internet from unit tests
    (test_w6f_upstream_probe.py drives the probe with loopback sockets and fakes)."""
    try:
        from sidecar.app import upstream_probe
    except ImportError:
        return
    monkeypatch.setattr(upstream_probe, "start_background_task", lambda: None)


@pytest.fixture(autouse=True)
def _alerts_notify_path_non_lite_default(monkeypatch: pytest.MonkeyPatch) -> None:
    """W9-5b part 4 round 2 (ruling R6): unit tests run as sidecar-a of a non-Lite box with the
    management egress off: the PagerDuty volume is in mountinfo, the module's marker says ``off`` and
    both receiver flags are empty, so the ``alerts_notify_path`` row is ``not_configured``
    (``egress_not_used``) and never asks the host agent. An ambient value from the shell that runs
    pytest never decides a test. test_w9_5b_notify_path.py sets each input explicitly."""
    try:
        from sidecar.app.mail import pagerduty as _pd
        from sidecar.app.notifications import notify_path as _np
    except ImportError:
        return
    line = f"1203 1180 0:52 /volumes/pd/_data {_pd.KEY_DIR} rw,relatime - ext4 /dev/vda1 rw\n"
    monkeypatch.setattr(_np, "_read_mountinfo", lambda: line)
    monkeypatch.setenv("SWG_AM_MGMT_EGRESS", "off")
    monkeypatch.setenv("SWG_AM_SLACK_SET", "")
    monkeypatch.setenv("SWG_AM_WEBHOOK_SET", "")


@pytest.fixture(autouse=True)
def _endpoint_activity_signals_fresh():
    """W7 rule 7: the endpoint activity state is per process (the failure counters in ``signals``, the pending
    deletions in ``off_paths``). A test that fails a deletion, a trail row or a retention, or starts the app with
    the install flag 0 and no store (its retry task dies with the test's loop), must not colour the Service status
    row of the next one (test_w7_activity_rule7.py ``test_state_leak_probe_*``)."""
    try:
        from sidecar.app.endpoint_activity import off_paths as _op
        from sidecar.app.endpoint_activity import signals as _sig
    except ImportError:
        yield
        return

    def _fresh() -> None:
        _sig.reset()
        _op._pending_tenants.clear()
        _op._pending_since.clear()
        _op._install_wipe_pending = False
        _op._install_wipe_since = 0.0
        if _op._retry_task is not None and _op._retry_task.done():  # a live task (shared loop) is left running
            _op._retry_task = None

    _fresh()
    yield
    _fresh()


@pytest.fixture(autouse=True)
def _siem_export_in_process_for_tests(monkeypatch: pytest.MonkeyPatch) -> None:
    """W9-1 R2: the code default of SIEM_EXPORT_IN_PROCESS is 0 (only the exporter sends).
    Unit tests that drive the forwarder in this process opt in here; the W9-1e tests override it.

    W9-1 R4 item 5: the egress gate binds whenever SWG_MGMT_IP is set, so an ambient value from the
    shell that runs pytest (a lab host exports it) must not decide a test. It is cleared here, with
    the other W9-1e process switches; the W9 fixtures set each one explicitly."""
    monkeypatch.setenv("SIEM_EXPORT_IN_PROCESS", "1")
    # W9-1 round 2: SIEM secrets at rest are sealed with a key derived from the JWT private key.
    # Tests that save a destination without pointing JWT_PRIVATE_KEY_PATH at a file get the repo's
    # test RSA key for that derivation only (a configured, existing path is used as it is).
    from sidecar.app.integrations import log_export as _log_export

    _real_key_path = _log_export._jwt_key_path

    def _siem_key_path():
        path = _real_key_path()
        return path if path.is_file() else RSA_PRIVATE_KEY_PATH

    _siem_key_path.product = _real_key_path  # test_w9_1_seal_key_missing_fails.py restores it
    monkeypatch.setattr(_log_export, "_jwt_key_path", _siem_key_path)
    for name in (
        "SWG_MGMT_IP",
        "SWG_SIEM_EXPORTER",
        "SWG_MGMT_EGRESS",
        "SWG_MGMT_EGRESS_SUBNET",
        "SIEM_MGMT_EGRESS_STATE",
        "BOX_PUBLIC_PEM_PATH",
    ):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def fake_redis() -> FakeRedis:
    return FakeRedis()


@pytest.fixture
def jwt_keys(tmp_path: Path) -> tuple[Path, Path]:
    pub = tmp_path / "public.pem"
    priv = tmp_path / "private.pem"
    pub.write_text(RSA_PUBLIC_KEY_PATH.read_text())
    priv.write_text(RSA_PRIVATE_KEY_PATH.read_text())
    return pub, priv


def mint_rs256_token(
    *,
    pub_path: Path | None = None,
    roles: list[str] | None = None,
    tenant_id: str = "t-acme",
    sub: str = "alice",
    exp_delta_seconds: int = 3600,
    audience: str | None = None,
    extra_claims: dict[str, Any] | None = None,
) -> str:
    """Build a JWT signed with repo test private key (must match pub_path content)."""
    from sidecar.app import config as config_mod

    now = datetime.now(UTC)
    payload: dict[str, Any] = {
        "sub": sub,
        "tenant_id": tenant_id,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(seconds=exp_delta_seconds)).timestamp()),
        "aud": audience or config_mod.JWT_AUDIENCE_ADMIN,
    }
    if config_mod.JWT_ISSUER:
        payload["iss"] = config_mod.JWT_ISSUER
    if roles is not None:
        payload["roles"] = roles
    if extra_claims:
        payload.update(extra_claims)
    token = jwt.encode(payload, RSA_PRIVATE_KEY_PATH.read_text(), algorithm="RS256")
    if isinstance(token, bytes):
        token = token.decode("utf-8")
    _ = pub_path
    return token


def mint_classify_token(**kwargs: Any) -> str:
    """JWT with classify audience for POST /classify tests."""
    from sidecar.app import config as config_mod

    aud = kwargs.pop("audience", None) or config_mod.JWT_AUDIENCE_CLASSIFY
    return mint_rs256_token(audience=aud, **kwargs)


def mint_expired_token() -> str:
    from sidecar.app import config as config_mod

    now = datetime.now(UTC)
    payload = {
        "sub": "bob",
        "tenant_id": "t1",
        "iat": int((now - timedelta(hours=2)).timestamp()),
        "exp": int((now - timedelta(hours=1)).timestamp()),
        "roles": ["auditor"],
        "aud": config_mod.JWT_AUDIENCE_CLASSIFY,
    }
    if config_mod.JWT_ISSUER:
        payload["iss"] = config_mod.JWT_ISSUER
    token = jwt.encode(payload, RSA_PRIVATE_KEY_PATH.read_text(), algorithm="RS256")
    return token.decode("utf-8") if isinstance(token, bytes) else token


class _FakeStreamResponse:
    def __init__(self, body: bytes, *, status_code: int = 200, headers: dict | None = None) -> None:
        self._body = body
        self.status_code = status_code
        self.headers = headers or {}

    @property
    def is_redirect(self) -> bool:
        return 300 <= int(self.status_code) < 400

    async def aiter_bytes(self):
        yield self._body


class _FakeStreamContext:
    def __init__(self, body: bytes, *, status_code: int = 200, headers: dict | None = None) -> None:
        self._body = body
        self._status_code = status_code
        self._headers = headers

    async def __aenter__(self):
        return _FakeStreamResponse(self._body, status_code=self._status_code, headers=self._headers)

    async def __aexit__(self, *_args):
        return None


class FakeHttpClient:
    """Minimal httpx.AsyncClient stand-in for classifier + logs tests."""

    def __init__(
        self,
        get_text: str = "<html><body>hi</body></html>",
        post_json: dict | None = None,
        *,
        redirects: dict[str, str] | None = None,
    ):
        self.get_text = get_text
        self.post_json = post_json or {"outputs": [{"data": [0.25]}]}
        self.last_post: tuple[str, dict] | None = None
        self.redirects = redirects or {}

    def stream(self, method: str, url: str, **_kwargs):
        if method.upper() != "GET":
            raise ValueError(f"FakeHttpClient.stream only supports GET, got {method}")
        loc = self.redirects.get(url)
        if loc:
            return _FakeStreamContext(b"", status_code=301, headers={"location": loc})
        return _FakeStreamContext(self.get_text.encode("utf-8"))

    async def get(self, url: str, **_kwargs):
        class R:
            status_code = 200
            text = self.get_text

        return R()

    async def post(self, url: str, json=None, **_kwargs):
        self.last_post = (url, json or {})
        r = MagicMock()
        r.status_code = 200
        r.json = MagicMock(return_value=dict(self.post_json))

        async def _aclose():
            return None

        r.aclose = _aclose
        return r

    async def head(self, url: str, timeout=None):
        r = MagicMock()
        r.status_code = 200

        async def _aclose():
            return None

        r.aclose = _aclose
        return r


@pytest.fixture
def fake_http_client() -> FakeHttpClient:
    return FakeHttpClient()


@pytest.fixture(autouse=True)
def _selftest_paths_tmp(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    """Keep selftest file paths off production defaults in test_selftest_* modules."""
    if not request.node.fspath.basename.startswith("test_selftest_"):
        return
    from sidecar.app import config as config_mod

    monkeypatch.setattr(config_mod, "SELFTEST_LAST_JSON", str(tmp_path / "last.json"))
    monkeypatch.setattr(config_mod, "SELFTEST_REQUEST_PATH", str(tmp_path / "selftest.request"))


@pytest.fixture
def tmp_jwt_files(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Point JWT key paths at temp copies (avoids mutating repo keys)."""
    from sidecar.app import config as config_mod

    pub = tmp_path / "public.pem"
    priv = tmp_path / "private.pem"
    pub.write_text(RSA_PUBLIC_KEY_PATH.read_text())
    priv.write_text(RSA_PRIVATE_KEY_PATH.read_text())
    monkeypatch.setattr(config_mod, "JWT_PUBLIC_KEY_PATH", str(pub))
    monkeypatch.setattr(config_mod, "JWT_PRIVATE_KEY_PATH", str(priv))
    return pub, priv


def patch_empty_policy_batch(monkeypatch: pytest.MonkeyPatch) -> None:
    """Classify does its threat/block/whitelist/override lookups in one pipelined Redis batch
    (``PolicyRedisBatch.load``); tests that mock the old per-key helpers also need an empty batch."""
    from sidecar.app.policy.repository import PolicyRedisBatch

    async def _empty_batch(cls, *_a, **_k):
        return PolicyRedisBatch()

    monkeypatch.setattr(PolicyRedisBatch, "load", classmethod(_empty_batch))


def patch_local_policy_lifespan(monkeypatch: pytest.MonkeyPatch) -> None:
    """Mock whitelist/blocklist local replicas so TestClient lifespan skips Redis pub/sub."""
    from sidecar.app import blocklist_local, whitelist_local

    monkeypatch.setattr(whitelist_local, "bootstrap_from_config", AsyncMock())
    monkeypatch.setattr(whitelist_local, "start_background_tasks", MagicMock())
    monkeypatch.setattr(whitelist_local, "shutdown_background_tasks", AsyncMock())
    monkeypatch.setattr(blocklist_local, "bootstrap_from_config", AsyncMock())
    monkeypatch.setattr(blocklist_local, "start_background_tasks", MagicMock())
    monkeypatch.setattr(blocklist_local, "shutdown_background_tasks", AsyncMock())
    # W8 slice 3: the member-index poll and pub/sub start on every worker; their start is pinned by
    # test_w8_s3_member_index (source check) and their behaviour by refresh / handle_event tests there.
    from sidecar.app.identity import member_index

    monkeypatch.setattr(member_index, "load_at_start", AsyncMock())  # like the replica bootstrap loads above
    monkeypatch.setattr(member_index, "start_background_tasks", MagicMock())
    monkeypatch.setattr(member_index, "shutdown_background_tasks", AsyncMock())
    # W6F-LABA-ALERTS: the MongoDB / Keycloak reachability loop would make real HTTP calls from every
    # TestClient start-up (and land in tests that record outbound requests). Its start is pinned by
    # test_w6f_laba_alerts (source check) and its behaviour by the probe_once tests there.
    from sidecar.app import dependency_probe

    monkeypatch.setattr(dependency_probe, "dependency_probe_loop", AsyncMock())


@pytest.fixture
def jwt_key_paths(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    """Point JWT signing paths at committed RSA example keys."""
    from sidecar.app import auth as auth_mod
    from sidecar.app import config as config_mod
    from sidecar.app import jwt_tokens as jwt_tokens_mod

    priv = tmp_path / "private.pem"
    pub = tmp_path / "public.pem"
    priv.write_text(RSA_PRIVATE_KEY_PATH.read_text(encoding="utf-8"), encoding="utf-8")
    pub.write_text(RSA_PUBLIC_KEY_PATH.read_text(encoding="utf-8"), encoding="utf-8")
    monkeypatch.setattr(config_mod, "JWT_PRIVATE_KEY_PATH", str(priv))
    monkeypatch.setattr(config_mod, "JWT_PUBLIC_KEY_PATH", str(pub))
    auth_mod._read_jwt_public_pem.cache_clear()
    jwt_tokens_mod._load_jwt_private_key.cache_clear()
    return priv, pub


def pytest_sessionfinish(session: pytest.Session, exitstatus: int) -> None:
    """Attach pytest exit status to V2 harness JSON report when present."""
    report_path = Path(__file__).resolve().parents[2] / "validation_output" / "v2_harness_report.json"
    if not report_path.is_file():
        return
    try:
        data = json.loads(report_path.read_text(encoding="utf-8"))
        data["exitstatus"] = exitstatus
        report_path.write_text(json.dumps(data, indent=2), encoding="utf-8")
    except Exception:
        pass


@pytest.fixture(autouse=True)
def _default_sso_enabled_for_oidc_unit_tests(monkeypatch):
    """W2-L: product default is off; unit tests that exercise OIDC assume the host switch is on."""
    import sidecar.app.config as cfg
    if not hasattr(cfg, "SWG_SSO_ENABLED"):
        return
    # Do not override an explicit False set earlier in the same test's fixture chain.
    # Tests that need SSO off set SWG_SSO_ENABLED False themselves after this runs... actually
    # autouse runs before test body, so test body monkeypatch wins. Good.
    monkeypatch.setattr(cfg, "SWG_SSO_ENABLED", True, raising=False)


# W8 console switch (SWG_CONSOLE_W8, off by default): the W8 tests describe the console as shipped with
# the switch on, so they run with it on and keep their assertions unchanged. The switch's own behaviour,
# off and on, is test_w8_console_switch.py (it sets the variable itself). Literal list on purpose.
_W8_CONSOLE_ON_MODULES = frozenset({
    "test_w8c_dashboard_layout",
    "test_w8c_dashboard_registry",
    "test_w8c_honest_metrics",
    "test_w8c_inbox_item",
    "test_w8c_registry_round2",
    "test_w8c_trends",
    "test_w8c_ui_api_paths_mounted",
})


@pytest.fixture(autouse=True)
def _w8_console_on_for_w8_tests(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> None:
    module = getattr(request, "module", None)
    name = (getattr(module, "__name__", "") or "").rsplit(".", 1)[-1]
    if name in _W8_CONSOLE_ON_MODULES:
        monkeypatch.setenv("SWG_CONSOLE_W8", "1")
        # W8 slice 2: the switch is a runtime setting in Redis that fails closed when Redis cannot be
        # read. These tests have no Redis: say "readable, nothing stored", so the environment default
        # above applies (the runtime setting itself is test_w8_switch_runtime.py).
        from sidecar.app import console_switch

        async def _none() -> None:
            return None

        monkeypatch.setattr(console_switch, "_get_stored", _none)
