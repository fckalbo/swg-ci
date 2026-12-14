"""MSP fleet Redis key namespacing (license + tenant isolation)."""

from __future__ import annotations

from .store import get_active_lic_id


def get_licensed_tenant_key(
    *parts: str,
    tenant_id: str,
    lic_id: str | None = None,
) -> str:
    """Build ``swg:license:{lic_id}:tenant:{tenant_id}:{suffix}`` Redis keys.

    When ``lic_id`` is omitted, callers should pass the resolved id from
    ``await get_active_lic_id()``; unlicensed deployments fall back to ``open-core``.
    """
    tid = (tenant_id or "global").strip() or "global"
    lid = (lic_id or "open-core").strip() or "open-core"
    filtered = [part.strip(":") for part in parts if part]
    suffix = ":".join(filtered)
    if suffix:
        return f"swg:license:{lid}:tenant:{tid}:{suffix}"
    return f"swg:license:{lid}:tenant:{tid}"


async def get_licensed_tenant_key_async(*parts: str, tenant_id: str) -> str:
    """Resolve active license id from Redis then build the namespaced key."""
    lic_id = await get_active_lic_id()
    return get_licensed_tenant_key(*parts, tenant_id=tenant_id, lic_id=lic_id)


def category_block_key(cat_id: str, *, tenant_id: str, lic_id: str | None = None) -> str:
    return get_licensed_tenant_key(
        "swg:category:block",
        cat_id.strip().lower(),
        tenant_id=tenant_id,
        lic_id=lic_id,
    )


def category_index_key(*, tenant_id: str, lic_id: str | None = None) -> str:
    return get_licensed_tenant_key("swg:category:index", tenant_id=tenant_id, lic_id=lic_id)


def category_domain_index_key(*, tenant_id: str, lic_id: str | None = None) -> str:
    """Fast-path SET: all category-blocked domains for O(1) SISMEMBER checks."""
    return get_licensed_tenant_key("swg:category:domain_index", tenant_id=tenant_id, lic_id=lic_id)


def shadow_ledger_key(*, tenant_id: str, lic_id: str | None = None) -> str:
    return get_licensed_tenant_key("swg:shadow:ledger", tenant_id=tenant_id, lic_id=lic_id)
