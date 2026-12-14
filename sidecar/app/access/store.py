"""Mongo persistence for access_groups and access_grants."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

from .. import config, database
from .models import AccessGrant, AccessGroup, new_id, now_iso


def validate_valid_until(value: str | None) -> str | None:
    """A0.1: when set, valid_until must parse and be ≤ now+ACCESS_VALID_UNTIL_MAX_DAYS."""
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None
    normalized = text.replace("Z", "+00:00")
    try:
        until = datetime.fromisoformat(normalized)
    except ValueError as exc:
        raise ValueError("valid_until must be ISO-8601") from exc
    if until.tzinfo is None:
        until = until.replace(tzinfo=UTC)
    max_days = max(1, int(getattr(config, "ACCESS_VALID_UNTIL_MAX_DAYS", 30) or 30))
    horizon = datetime.now(UTC) + timedelta(days=max_days)
    if until > horizon:
        raise ValueError(f"valid_until must be within {max_days} days")
    return until.astimezone(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")

_FORBIDDEN = frozenset({"access_systems", "systems_cache", "casb_cache", "directory_cache"})


def assert_no_forbidden_collections() -> None:
    """Startup/CI guard — reject Pattern-Z cache collections if present."""
    client = database.mongo_client
    if client is None:
        return
    try:
        names = set(client["swg"].list_collection_names())
    except Exception:
        return
    bad = names & _FORBIDDEN
    if bad:
        raise RuntimeError(f"forbidden access cache collections present: {sorted(bad)}")


def _groups_coll():
    coll = getattr(database, "access_groups_collection", None)
    if coll is not None:
        return coll
    return database.authenticated_collection("access_groups")


def _grants_coll():
    coll = getattr(database, "access_grants_collection", None)
    if coll is not None:
        return coll
    return database.authenticated_collection("access_grants")


async def list_local_groups(tenant: str, *, limit: int = 200) -> list[AccessGroup]:
    coll = _groups_coll()
    if coll is None:
        return []
    tid = (tenant or "global").strip() or "global"
    out: list[AccessGroup] = []
    cur = coll.find({"tenant_id": tid}).sort("name", 1).limit(max(1, min(limit, 500)))
    async for doc in cur:
        out.append(AccessGroup.from_dict(doc))
    return out


async def get_local_group(tenant: str, group_id: str) -> AccessGroup | None:
    coll = _groups_coll()
    if coll is None:
        return None
    tid = (tenant or "global").strip() or "global"
    doc = await coll.find_one({"tenant_id": tid, "group_id": (group_id or "").strip()})
    return AccessGroup.from_dict(doc) if doc else None


async def upsert_local_group(
    tenant: str,
    *,
    name: str,
    description: str = "",
    members_users: list[str] | None = None,
    member_group_refs: list[dict[str, str]] | None = None,
    group_id: str | None = None,
    actor: str = "",
) -> AccessGroup:
    coll = _groups_coll()
    if coll is None:
        raise RuntimeError("mongo_unavailable")
    tid = (tenant or "global").strip() or "global"
    now = now_iso()
    gid = (group_id or "").strip() or new_id("lg_")
    existing = await get_local_group(tid, gid)
    members = [u.strip() for u in (members_users or []) if u and u.strip()][:5000]
    refs = [r for r in (member_group_refs or []) if isinstance(r, dict) and r.get("id")][:64]
    doc = AccessGroup(
        group_id=gid,
        name=(name or gid).strip()[:128],
        tenant_id=tid,
        namespace="local",
        description=(description or "")[:512],
        members_users=members,
        member_group_refs=refs,
        truncated=len(members) >= 5000,
        created_at=existing.created_at if existing else now,
        updated_at=now,
        created_by=existing.created_by if existing else actor,
        updated_by=actor,
    )
    await coll.update_one(
        {"tenant_id": tid, "group_id": gid},
        {"$set": doc.to_dict()},
        upsert=True,
    )
    return doc


async def delete_local_group(tenant: str, group_id: str) -> bool:
    coll = _groups_coll()
    if coll is None:
        return False
    tid = (tenant or "global").strip() or "global"
    res = await coll.delete_one({"tenant_id": tid, "group_id": (group_id or "").strip()})
    return bool(res.deleted_count)


async def list_grants(tenant: str, *, limit: int = 500) -> list[AccessGrant]:
    coll = _grants_coll()
    if coll is None:
        return []
    tid = (tenant or "global").strip() or "global"
    out: list[AccessGrant] = []
    cur = coll.find({"tenant_id": tid}).sort("updated_at", -1).limit(max(1, min(limit, 2000)))
    async for doc in cur:
        out.append(AccessGrant.from_dict(doc))
    return out


async def get_grant(
    tenant: str, grant_id: str, *, session: Any | None = None
) -> AccessGrant | None:
    coll = _grants_coll()
    if coll is None:
        return None
    tid = (tenant or "global").strip() or "global"
    kwargs: dict[str, Any] = {}
    if session is not None:
        kwargs["session"] = session
    doc = await coll.find_one(
        {"tenant_id": tid, "grant_id": (grant_id or "").strip()}, **kwargs
    )
    return AccessGrant.from_dict(doc) if doc else None


async def upsert_grant(
    tenant: str,
    *,
    group_ref: dict[str, str],
    system_ref: dict[str, str],
    system_name: str = "",
    effect: str = "allow",
    enabled: bool = True,
    source: str = "admin",
    valid_until: str | None = None,
    notes: str = "",
    grant_id: str | None = None,
    actor: str = "",
    session: Any | None = None,
) -> AccessGrant:
    coll = _grants_coll()
    if coll is None:
        raise RuntimeError("mongo_unavailable")
    eff = (effect or "allow").strip().lower()
    if eff not in ("allow", "block"):
        raise ValueError("effect must be allow or block")
    tid = (tenant or "global").strip() or "global"
    now = now_iso()
    gid = (grant_id or "").strip() or new_id("gr_")
    existing = await get_grant(tid, gid, session=session)
    try:
        vu = validate_valid_until(valid_until)
    except ValueError:
        raise
    grant = AccessGrant.from_dict(
        {
            "grant_id": gid,
            "group_ref": group_ref,
            "system_ref": system_ref,
            "tenant_id": tid,
            "system_name": system_name,
            "effect": eff,
            "enabled": enabled,
            "source": source or "admin",
            "valid_until": vu,
            "posture_predicate": None,
            "notes": (notes or "")[:1024],
            "compiled_at": existing.compiled_at if existing else None,
            "compiled_hash": existing.compiled_hash if existing else None,
            "created_at": existing.created_at if existing else now,
            "updated_at": now,
            "created_by": existing.created_by if existing else actor,
            "updated_by": actor,
        }
    )
    if not grant.group_ref.id or not grant.system_ref.id:
        raise ValueError("group_ref.id and system_ref.id required")
    kwargs: dict[str, Any] = {}
    if session is not None:
        kwargs["session"] = session
    await coll.update_one(
        {"tenant_id": tid, "grant_id": gid},
        {"$set": grant.to_dict()},
        upsert=True,
        **kwargs,
    )
    return grant


async def delete_grant(
    tenant: str, grant_id: str, *, session: Any | None = None
) -> bool:
    coll = _grants_coll()
    if coll is None:
        return False
    tid = (tenant or "global").strip() or "global"
    kwargs: dict[str, Any] = {}
    if session is not None:
        kwargs["session"] = session
    res = await coll.delete_one(
        {"tenant_id": tid, "grant_id": (grant_id or "").strip()}, **kwargs
    )
    return bool(res.deleted_count)


async def _run_grant_mutations(
    tenant: str,
    *,
    revokes: list[str],
    grants: list[dict[str, Any]],
    actor: str = "",
    session: Any | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any] | None]:
    """Execute revokes then upserts. Returns (applied, failed)."""
    applied: list[dict[str, Any]] = []
    for grant_id in revokes or []:
        gid = str(grant_id or "").strip()
        if not gid:
            continue
        ok = await delete_grant(tenant, gid, session=session)
        if not ok:
            return applied, {"op": "revoke", "grant_id": gid, "error": "grant_not_found"}
        applied.append({"op": "revoke", "grant_id": gid})

    for raw in grants or []:
        if not isinstance(raw, dict):
            return applied, {"op": "grant", "error": "invalid_body"}
        try:
            grant = await upsert_grant(
                tenant,
                group_ref=raw.get("group_ref") or {},
                system_ref=raw.get("system_ref") or {},
                system_name=str(raw.get("system_name") or ""),
                effect=str(raw.get("effect") or "allow"),
                enabled=bool(raw.get("enabled", True)),
                source=str(raw.get("source") or "admin"),
                valid_until=raw.get("valid_until"),
                notes=str(raw.get("notes") or ""),
                grant_id=raw.get("grant_id"),
                actor=actor,
                session=session,
            )
            applied.append(
                {"op": "grant", "grant_id": grant.grant_id, "effect": grant.effect}
            )
        except ValueError as exc:
            return applied, {"op": "grant", "error": str(exc), "body": raw}
    return applied, None


async def apply_grant_batch(
    tenant: str,
    *,
    revokes: list[str],
    grants: list[dict[str, Any]],
    actor: str = "",
) -> dict[str, Any]:
    """Revoke-then-upsert. Prefer a Mongo multi-doc transaction (all-or-nothing).

    Falls back to sequential stop-on-first when transactions are unavailable
    (e.g. standalone Mongo). ``transactional`` reports which path ran.
    """
    tid = (tenant or "global").strip() or "global"
    client = database.mongo_client
    if client is None or _grants_coll() is None:
        raise RuntimeError("mongo_unavailable")

    # Empty plan
    if not (revokes or grants):
        return {
            "applied": [],
            "failed": None,
            "transactional": False,
            "status": "noop",
        }

    # Try replica-set transaction first
    try:
        async with await client.start_session() as session:
            async with session.start_transaction():
                applied, failed = await _run_grant_mutations(
                    tid,
                    revokes=revokes,
                    grants=grants,
                    actor=actor,
                    session=session,
                )
                if failed is not None:
                    # Abort: raise so Motor aborts the transaction (no partial writes).
                    raise RuntimeError(f"batch_aborted:{failed.get('op')}:{failed.get('error')}")
        return {
            "applied": applied,
            "failed": None,
            "transactional": True,
            "status": "ok",
        }
    except RuntimeError as exc:
        msg = str(exc)
        if msg.startswith("batch_aborted:"):
            # Transaction aborted — nothing committed
            parts = msg.split(":", 2)
            return {
                "applied": [],
                "failed": {
                    "op": parts[1] if len(parts) > 1 else "batch",
                    "error": parts[2] if len(parts) > 2 else msg,
                },
                "transactional": True,
                "status": "aborted",
            }
        raise
    except Exception as txn_exc:
        # Transactions unsupported / transient — sequential fallback (partial possible)
        err_name = type(txn_exc).__name__
        if err_name not in (
            "OperationFailure",
            "InvalidOperation",
            "ConfigurationError",
            "IllegalOperation",
        ) and "transaction" not in str(txn_exc).lower() and "replica" not in str(txn_exc).lower():
            # Unexpected — still try fallback for lab resilience
            pass
        applied, failed = await _run_grant_mutations(
            tid, revokes=revokes, grants=grants, actor=actor, session=None
        )
        status = "noop" if not applied and failed is None else ("partial" if failed else "ok")
        return {
            "applied": applied,
            "failed": failed,
            "transactional": False,
            "transaction_error": f"{err_name}:{txn_exc}"[:200],
            "status": status,
        }


async def mark_grants_compiled(
    tenant: str,
    grant_ids: list[str],
    *,
    compiled_at: str,
    compiled_hash: str,
) -> None:
    coll = _grants_coll()
    if coll is None or not grant_ids:
        return
    tid = (tenant or "global").strip() or "global"
    await coll.update_many(
        {"tenant_id": tid, "grant_id": {"$in": list(grant_ids)}},
        {"$set": {"compiled_at": compiled_at, "compiled_hash": compiled_hash}},
    )


_memory_compile_status: dict[str, dict[str, Any]] = {}


async def save_compile_status(tenant: str, status: dict[str, Any]) -> None:
    tid = (tenant or "global").strip() or "global"
    _memory_compile_status[tid] = dict(status)
    if database.redis_client is not None:
        import json

        from ..redis_call import redis_call_or_none

        await redis_call_or_none(
            database.redis_client.set,
            f"swg:access:compile_status:{tid}",
            json.dumps(status),
        )


async def load_compile_status(tenant: str) -> dict[str, Any]:
    tid = (tenant or "global").strip() or "global"
    if database.redis_client is not None:
        import json

        from ..redis_call import redis_call_or_none

        raw = await redis_call_or_none(database.redis_client.get, f"swg:access:compile_status:{tid}")
        if raw:
            if isinstance(raw, (bytes, bytearray)):
                raw = raw.decode("utf-8", errors="replace")
            try:
                data = json.loads(raw)
                if isinstance(data, dict):
                    return data
            except (TypeError, ValueError):
                pass
    return dict(_memory_compile_status.get(tid) or {})
