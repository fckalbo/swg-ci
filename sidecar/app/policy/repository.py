"""Redis and local-replica policy lookups (repository layer)."""

from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass

try:
    from ...circuit_breaker import CIRCUIT_OPEN
except ImportError:
    from circuit_breaker import CIRCUIT_OPEN

from ..auth import get_tenant_id, get_tenant_key
from .. import blocklist_local, config, database, whitelist_local
from ..classifier_metrics import swg_redis_errors_total
from ..classifier_utils import (
    extract_hostname,
    normalize_threat_feed_url,
    sanitize_url_for_logging,
    threat_feed_hash,
    wildcard_parent_domains,
    www_alias_hosts,
)

logger = logging.getLogger(__name__)


def _resolve_tenant_id(tenant_id: str | None = None) -> str:
    """Explicit tenant for Redis keys (never rely on ambient context alone)."""
    return (tenant_id or get_tenant_id() or "global").strip() or "global"


def _facade():
    """Classifier facade so tests can monkeypatch ``classifier._redis_call``."""
    from .. import classifier

    return classifier


async def _sismember_any(key: str, hosts: list[str]):
    """SISMEMBER until a hit; propagate ``CIRCUIT_OPEN``."""
    for host in hosts:
        result = await _facade()._redis_call(
            database.redis_client.sismember,
            key,
            host,
        )
        if result is CIRCUIT_OPEN:
            return CIRCUIT_OPEN
        if result:
            return True
    return False


async def is_threat_feed_blocklisted(url: str, *, tenant_id: str | None = None):
    """Return True when URL hash exists in tenant threat-feed keys; ``CIRCUIT_OPEN`` when Redis is open."""
    tid = _resolve_tenant_id(tenant_id)
    normalized_url = normalize_threat_feed_url(url)
    if not normalized_url:
        return False
    key = get_tenant_key(f"threat:{threat_feed_hash(normalized_url)}", tenant_id=tid)
    try:
        result = await _facade()._redis_call(database.redis_client.exists, key)
        if result is CIRCUIT_OPEN:
            return CIRCUIT_OPEN
        return bool(result)
    except (asyncio.TimeoutError, OSError) as exc:
        swg_redis_errors_total.inc()
        logger.warning("Threat feed blocklist timeout/OS error for %s: %s", sanitize_url_for_logging(url), exc)
        return False
    except Exception as exc:
        swg_redis_errors_total.inc()
        logger.warning(
            "Error checking threat feed blocklist for %s: %s",
            sanitize_url_for_logging(url),
            exc,
            exc_info=True,
        )
        return False


async def is_whitelisted(url: str, *, tenant_id: str | None = None):
    """Check local/Redis whitelist and active wildcard bases; may return ``CIRCUIT_OPEN``.

    W3-X r2: expired allows / wildcards (``swg:rule_expiry``) are treated as absent
    even when the Redis set still holds them (sweep is cleanup only).
    """
    from .. import rule_expiry

    tid = _resolve_tenant_id(tenant_id)
    try:
        domain = extract_hostname(url)
        if not domain:
            return False
        hosts = www_alias_hosts(domain)
        if config.WHITELIST_LOCAL_ENABLED:
            await whitelist_local.ensure_tenant_loaded(tid)
            if whitelist_local.is_domain_whitelisted(tid, domain):
                return True
        else:
            result = await _sismember_any(
                get_tenant_key("swg:whitelist", tenant_id=tid),
                hosts,
            )
            if result is CIRCUIT_OPEN:
                return CIRCUIT_OPEN
            if result:
                # Decision-time expiry: refuse if past expires_at (any host alias).
                active = False
                for host in hosts:
                    if await rule_expiry.is_rule_active(tid, "allow", host):
                        active = True
                        break
                if active:
                    return True
        for parent_domain in wildcard_parent_domains(domain):
            result = await _facade()._redis_call(
                database.redis_client.sismember,
                get_tenant_key("swg:active_wildcard_bases", tenant_id=tid),
                parent_domain,
            )
            if result is CIRCUIT_OPEN:
                return CIRCUIT_OPEN
            if result:
                pattern = f"*.{parent_domain}"
                if await rule_expiry.is_rule_active(tid, "wildcard", pattern):
                    return True
    except (asyncio.TimeoutError, OSError) as exc:
        swg_redis_errors_total.inc()
        logger.warning("Whitelist check timeout/OS error for %s: %s", sanitize_url_for_logging(url), exc)
    except Exception as exc:
        swg_redis_errors_total.inc()
        logger.warning(
            "Error checking whitelist for %s: %s",
            sanitize_url_for_logging(url),
            exc,
            exc_info=True,
        )
    return False


async def _domain_block_active(tid: str, hosts: list[str]) -> bool:
    """True when at least one host alias is on the block list and not past expires_at."""
    from .. import rule_expiry

    for host in hosts:
        if await rule_expiry.is_rule_active(tid, "block", host):
            return True
    return False


async def is_blocklisted(url: str, *, tenant_id: str | None = None):
    """Threat feed, offline URL key, and domain blocklist; may return ``CIRCUIT_OPEN``.

    W3-X r2: expired block exceptions are treated as absent until the sweep removes them.
    """
    tid = _resolve_tenant_id(tenant_id)
    try:
        result = await is_threat_feed_blocklisted(url, tenant_id=tid)
        if result is CIRCUIT_OPEN:
            return CIRCUIT_OPEN
        if result:
            return True
        result = await _facade()._redis_call(
            database.redis_client.exists,
            get_tenant_key(f"swg:blocklist:offline:{url}", tenant_id=tid),
        )
        if result is CIRCUIT_OPEN:
            return CIRCUIT_OPEN
        if result:
            return True
        domain = extract_hostname(url)
        if domain:
            hosts = www_alias_hosts(domain)
            block_key = get_tenant_key("swg:blocklist", tenant_id=tid)
            if config.BLOCKLIST_LOCAL_ENABLED:
                await blocklist_local.ensure_tenant_loaded(tid)
                if blocklist_local.requires_live_redis(tid):
                    result = await _sismember_any(block_key, hosts)
                    if result is CIRCUIT_OPEN:
                        return CIRCUIT_OPEN
                    if result and await _domain_block_active(tid, hosts):
                        return True
                elif blocklist_local.is_domain_blocklisted(tid, domain):
                    return True
                # Multi-worker gunicorn: overlay is per-process; confirm via Redis.
                result = await _sismember_any(block_key, hosts)
                if result is CIRCUIT_OPEN:
                    return CIRCUIT_OPEN
                if result and await _domain_block_active(tid, hosts):
                    return True
            else:
                result = await _sismember_any(block_key, hosts)
                if result is CIRCUIT_OPEN:
                    return CIRCUIT_OPEN
                if result and await _domain_block_active(tid, hosts):
                    return True
    except (asyncio.TimeoutError, OSError) as exc:
        swg_redis_errors_total.inc()
        logger.warning("Blocklist check timeout/OS error for %s: %s", sanitize_url_for_logging(url), exc)
    except Exception as exc:
        swg_redis_errors_total.inc()
        logger.warning("Error checking blocklist for %s: %s", sanitize_url_for_logging(url), exc, exc_info=True)
    return False


async def is_blocklist_domain_live(tenant_id: str, domain: str) -> bool:
    """Live Redis SISMEMBER for stale per-worker local blocklist replicas."""
    tid = _resolve_tenant_id(tenant_id)
    hosts = www_alias_hosts(domain)
    if not hosts:
        return False
    result = await _sismember_any(
        get_tenant_key("swg:blocklist", tenant_id=tid),
        hosts,
    )
    if result is CIRCUIT_OPEN:
        return False
    if result:
        # Heal local replica with the readable generation; None → unknown stamp
        # (kept until Redis SSCAN shows the host — never stamp 0).
        blocklist_local.note_local_add(
            tid,
            hosts[0],
            generation=await blocklist_local._current_policy_generation(tid),
        )
        return True
    return False


async def get_override(url: str, *, tenant_id: str | None = None):
    """Per-domain manual override verdict from Redis hash, or ``CIRCUIT_OPEN``.

    W3-X r2: an override past ``expires_at`` is treated as absent.
    """
    from urllib.parse import urlparse

    from .. import rule_expiry

    tid = _resolve_tenant_id(tenant_id)
    domain = urlparse(url).netloc.split(":")[0].lower()
    result = await _facade()._redis_call(
        database.redis_client.hget,
        get_tenant_key("swg:overrides", tenant_id=tid),
        domain,
    )
    if result is CIRCUIT_OPEN:
        return CIRCUIT_OPEN
    if result and not await rule_expiry.is_rule_active(tid, "override", domain):
        return None
    return result


async def _redis_pipeline_execute(pipe) -> list:
    """Execute a Redis pipeline through the circuit breaker."""
    return await _facade()._redis_call(pipe.execute)


@dataclass(slots=True)
class PolicyRedisBatch:
    """Results from one pipelined Redis round-trip for classify policy keys."""

    threat_blocklisted: bool | object = False
    offline_blocklisted: bool | object = False
    domain_blocklisted: bool | object = False
    domain_whitelisted: bool | object = False
    wildcard_parent_hit: bool | object = False
    override: str | None | object = None

    @property
    def circuit_open(self) -> bool:
        fields = (
            self.threat_blocklisted,
            self.offline_blocklisted,
            self.domain_blocklisted,
            self.domain_whitelisted,
            self.wildcard_parent_hit,
            self.override,
        )
        return any(v is CIRCUIT_OPEN for v in fields)

    @classmethod
    async def load(
        cls,
        url: str,
        *,
        tenant_id: str | None = None,
        include_whitelist: bool = True,
        redis_errors=None,
    ) -> PolicyRedisBatch:
        """Batch threat/offline/block/whitelist/override lookups in one Redis RTT.

        ``redis_errors`` (optional): counter-like with ``.inc()`` — dry-run callers pass a
        no-op so ``swg_redis_errors_total`` stays quiet.
        """
        err_counter = redis_errors if redis_errors is not None else swg_redis_errors_total
        tid = _resolve_tenant_id(tenant_id)
        domain = extract_hostname(url) or ""
        normalized_url = normalize_threat_feed_url(url)

        pipe = database.redis_client.pipeline(transaction=False)
        keys: list[tuple[str, str]] = []

        if normalized_url:
            threat_key = get_tenant_key(f"threat:{threat_feed_hash(normalized_url)}", tenant_id=tid)
            pipe.exists(threat_key)
            keys.append(("threat", threat_key))

        pipe.exists(get_tenant_key(f"swg:blocklist:offline:{url}", tenant_id=tid))
        keys.append(("offline", url))

        hosts = www_alias_hosts(domain) if domain else []
        blocklist_key = get_tenant_key("swg:blocklist", tenant_id=tid)
        for host in hosts:
            pipe.sismember(blocklist_key, host)
            keys.append(("block", host))

        whitelist_key = get_tenant_key("swg:whitelist", tenant_id=tid)
        wildcard_key = get_tenant_key("swg:active_wildcard_bases", tenant_id=tid)
        parents = wildcard_parent_domains(domain) if include_whitelist and domain else []
        domain_whitelisted_local = False
        if include_whitelist and domain:
            if config.WHITELIST_LOCAL_ENABLED:
                await whitelist_local.ensure_tenant_loaded(tid)
                domain_whitelisted_local = whitelist_local.is_domain_whitelisted(tid, domain)
            if not domain_whitelisted_local:
                for host in hosts:
                    pipe.sismember(whitelist_key, host)
                    keys.append(("whitelist", host))
            for parent in parents:
                pipe.sismember(wildcard_key, parent)
                keys.append(("wildcard", parent))

        if hosts:
            for host in hosts:
                pipe.hget(get_tenant_key("swg:overrides", tenant_id=tid), host)
                keys.append(("override", host))

        if not keys:
            out = cls()
            if domain_whitelisted_local:
                out.domain_whitelisted = True
            return out

        try:
            raw = await _redis_pipeline_execute(pipe)
        except (asyncio.TimeoutError, OSError) as exc:
            err_counter.inc()
            logger.warning("Policy Redis pipeline timeout/OS error for %s: %s", sanitize_url_for_logging(url), exc)
            return cls(
                threat_blocklisted=CIRCUIT_OPEN,
                offline_blocklisted=CIRCUIT_OPEN,
                domain_blocklisted=CIRCUIT_OPEN,
                domain_whitelisted=CIRCUIT_OPEN,
                wildcard_parent_hit=CIRCUIT_OPEN,
                override=CIRCUIT_OPEN,
            )
        except Exception as exc:
            err_counter.inc()
            logger.warning(
                "Policy Redis pipeline failed for %s: %s",
                sanitize_url_for_logging(url),
                exc,
                exc_info=True,
            )
            return cls(
                threat_blocklisted=CIRCUIT_OPEN,
                offline_blocklisted=CIRCUIT_OPEN,
                domain_blocklisted=CIRCUIT_OPEN,
                domain_whitelisted=CIRCUIT_OPEN,
                wildcard_parent_hit=CIRCUIT_OPEN,
                override=CIRCUIT_OPEN,
            )

        out = cls()
        idx = 0
        for kind, _label in keys:
            val = raw[idx]
            idx += 1
            if val is CIRCUIT_OPEN:
                setattr(out, _field_for_kind(kind), CIRCUIT_OPEN)
                continue
            if kind == "threat":
                out.threat_blocklisted = bool(val)
            elif kind == "offline":
                out.offline_blocklisted = bool(val)
            elif kind == "block":
                if bool(val):
                    out.domain_blocklisted = True
            elif kind == "whitelist":
                if bool(val):
                    out.domain_whitelisted = True
            elif kind == "wildcard":
                if bool(val):
                    out.wildcard_parent_hit = True
            elif kind == "override":
                if out.override is None and val:
                    out.override = val
        if domain_whitelisted_local:
            out.domain_whitelisted = True
        # W3-X r2: drop expired exceptions here so PolicyService's early override
        # path (reads batch.override directly) and batch flags stay honest without
        # depending on the leader sweep.
        if domain:
            from .. import rule_expiry

            if out.domain_whitelisted is True and not await rule_expiry.is_rule_active(
                tid, "allow", domain
            ):
                out.domain_whitelisted = False
            if out.domain_blocklisted is True and not await rule_expiry.is_rule_active(
                tid, "block", domain
            ):
                out.domain_blocklisted = False
            if (
                out.override
                and out.override is not CIRCUIT_OPEN
                and not await rule_expiry.is_rule_active(tid, "override", domain)
            ):
                out.override = None
            # wildcard_parent_hit: expiry is applied in whitelist_from_batch / is_whitelisted
            # against the parent that is actually a set member (not every parent of the host).
        return out


def _field_for_kind(kind: str) -> str:
    return {
        "threat": "threat_blocklisted",
        "offline": "offline_blocklisted",
        "block": "domain_blocklisted",
        "whitelist": "domain_whitelisted",
        "wildcard": "wildcard_parent_hit",
        "override": "override",
    }[kind]


async def blocklist_from_batch(batch: PolicyRedisBatch, url: str, *, tenant_id: str | None = None) -> bool | object:
    """Interpret batch block signals with local overlay semantics.

    W3-X r2: domain-list hits honour ``expires_at`` without re-entering the full
    ``is_blocklisted`` path (tests mock ``classifier.is_blocklisted``; batch flags
    must stay authoritative aside from expiry).
    """
    from .. import rule_expiry

    if batch.threat_blocklisted is CIRCUIT_OPEN or batch.offline_blocklisted is CIRCUIT_OPEN:
        return CIRCUIT_OPEN
    if batch.threat_blocklisted or batch.offline_blocklisted:
        return True
    tid = _resolve_tenant_id(tenant_id)
    domain = extract_hostname(url) or ""
    if not domain:
        return False
    if config.BLOCKLIST_LOCAL_ENABLED:
        await blocklist_local.ensure_tenant_loaded(tid)
        if blocklist_local.is_domain_blocklisted(tid, domain):
            return True
        if batch.domain_blocklisted is CIRCUIT_OPEN:
            return CIRCUIT_OPEN
        if batch.domain_blocklisted:
            return await rule_expiry.is_rule_active(tid, "block", domain)
        if blocklist_local.requires_live_redis(tid):
            return batch.domain_blocklisted
        result = await _sismember_any(
            get_tenant_key("swg:blocklist", tenant_id=tid),
            www_alias_hosts(domain),
        )
        if result is CIRCUIT_OPEN:
            return CIRCUIT_OPEN
        if result:
            return await rule_expiry.is_rule_active(tid, "block", domain)
        return False
    if batch.domain_blocklisted is CIRCUIT_OPEN:
        return CIRCUIT_OPEN
    if batch.domain_blocklisted:
        return await rule_expiry.is_rule_active(tid, "block", domain)
    return False


async def whitelist_from_batch(batch: PolicyRedisBatch, url: str, *, tenant_id: str | None = None) -> bool | object:
    """Interpret batch whitelist signals including local replica.

    W3-X r2: honour ``expires_at`` on batch hits without re-entering
    ``is_whitelisted`` (keeps classifier mocks and batch flags authoritative).
    """
    from .. import rule_expiry

    tid = _resolve_tenant_id(tenant_id)
    domain = extract_hostname(url) or ""
    if not domain:
        return False
    if config.WHITELIST_LOCAL_ENABLED:
        await whitelist_local.ensure_tenant_loaded(tid)
        if whitelist_local.is_domain_whitelisted(tid, domain):
            return True
    if batch.domain_whitelisted is CIRCUIT_OPEN or batch.wildcard_parent_hit is CIRCUIT_OPEN:
        return CIRCUIT_OPEN
    if batch.domain_whitelisted:
        if await rule_expiry.is_rule_active(tid, "allow", domain):
            return True
    if batch.wildcard_parent_hit:
        # Only parents that are set members count; a sibling parent without expiry
        # must not keep an expired wildcard alive. When no member can be confirmed
        # (mocked batches), trust the batch flag.
        saw_member = False
        for parent in wildcard_parent_domains(domain):
            if database.redis_client is None:
                break
            member = await _facade()._redis_call(
                database.redis_client.sismember,
                get_tenant_key("swg:active_wildcard_bases", tenant_id=tid),
                parent,
            )
            if member is CIRCUIT_OPEN:
                return CIRCUIT_OPEN
            if not member:
                continue
            saw_member = True
            if await rule_expiry.is_rule_active(tid, "wildcard", f"*.{parent}"):
                return True
        if saw_member:
            return False
        return True
    if batch.domain_whitelisted:
        return False
    if config.WHITELIST_LOCAL_ENABLED:
        return False
    return await is_whitelisted(url, tenant_id=tid)
