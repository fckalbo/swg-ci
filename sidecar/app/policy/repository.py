"""Redis and local-replica policy lookups (repository layer)."""

from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass
from datetime import datetime, timezone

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

from ..util.timezone import parse_iso_utc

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


def _stored_end_text(raw) -> str | None:
    """The text of a stored ``swg:rule_expiry`` value, or None when it holds no end time: absent, empty, or one of
    the write parser's no-end words (``rule_expiry.NO_END_WORDS``, W11 s07a round 3b)."""
    from .. import rule_expiry

    if raw in (None, b"", ""):
        return None
    text = raw.decode("utf-8", errors="replace") if isinstance(raw, (bytes, bytearray)) else str(raw)
    return None if rule_expiry.is_no_end_text(text) else text


async def allow_rests_on_timed_rule(domain: str, *, tenant_id: str | None, kinds: tuple[str, ...]) -> bool:
    """True when an allow for ``domain`` may rest on a rule with an end time, or when that cannot be read.

    W11 s05b round 2: such an answer carries ``cacheable: false``, which keeps it out of the Wasm filter's verdict
    cache (lib.rs ``cache_verdict_from_body`` → ``l2_cache_verdict_for``), so the host is asked about on every
    request and the allow ends when the rule does, even when the edge bundle left its ``allow_expires`` entry out.
    One HMGET of ``swg:rule_expiry`` through the Redis breaker. ``kinds``: ``allow`` and ``override`` read the host
    and its www sibling (as ``rule_expiry.is_rule_active``), ``wildcard`` reads ``*.parent`` and ``parent`` for
    every parent domain (as the snapshot builder's tenant suffix rules).
    """
    from .. import rule_expiry

    host = (domain or "").strip().lower().rstrip(".")
    if not host:
        return False
    fields: list[str] = []
    for kind in kinds:
        if kind == "wildcard":
            for parent in wildcard_parent_domains(host):
                fields += [rule_expiry._field("wildcard", f"*.{parent}"), rule_expiry._field("wildcard", parent)]
        else:
            fields += [rule_expiry._field(kind, h) for h in www_alias_hosts(host)]
    fields = list(dict.fromkeys(fields))
    if not fields:
        return False
    tid = _resolve_tenant_id(tenant_id)
    if database.redis_client is None:
        bucket = rule_expiry._local_expiry.get(tid) or {}
        return any(f in bucket for f in fields)
    try:
        values = await _facade()._redis_call(database.redis_client.hmget, rule_expiry._meta_key(tid), fields)
    except Exception as exc:
        swg_redis_errors_total.inc()
        logger.warning(
            "Rule end times unreadable for %s (%s); its allow answer is per request", host, type(exc).__name__
        )
        return True
    if values is CIRCUIT_OPEN or not isinstance(values, (list, tuple)) or len(values) != len(fields):
        return True
    return any(_stored_end_text(v) is not None for v in values)


async def tenant_suffix_allow_state(domain: str, base: str, *, tenant_id: str | None) -> tuple[bool, bool]:
    """``(active, timed)`` for a suffix allow of ``domain`` that rests on the tenant wildcard base ``base``.

    W11 s07a round 2: the sidecar's suffix table is the one the last publish left; until the next build it still
    holds a base whose wildcard has ended. ``active``: ``wildcard:*.<base>`` and ``wildcard:<base>`` are both
    active, each read as ``rule_expiry.is_rule_active`` reads one (no value: permanent; an end at or before now:
    ended), so the earlier end wins, as at the edge. ``timed``: what
    ``allow_rests_on_timed_rule(kinds=("wildcard",))`` answers (``cacheable: false``). Both from one HMGET of
    ``swg:rule_expiry`` through the Redis breaker: the fields that call reads, plus the base's own. Unreadable:
    ``(False, True)``, a wildcard does not apply when its end time cannot be read (``_FAIL_CLOSED_KINDS``).

    W11 s07a round 3: a value among those fields (the base's own or a parent's) that is there but does not parse is
    read as unreadable, ``(False, True)``, never as permanent; each one is counted and logged
    (``rule_expiry._note_unparseable``). Round 3b: a no-end word (``rule_expiry.NO_END_WORDS``) is no end time.
    """
    from .. import rule_expiry

    host = (domain or "").strip().lower().rstrip(".")
    base = (base or "").strip().lower().rstrip(".")
    if not host or not base:
        return False, True
    own = [rule_expiry._field("wildcard", f"*.{base}"), rule_expiry._field("wildcard", base)]
    fields = list(own)
    for parent in wildcard_parent_domains(host):
        fields += [rule_expiry._field("wildcard", f"*.{parent}"), rule_expiry._field("wildcard", parent)]
    fields = list(dict.fromkeys(fields))
    tid = _resolve_tenant_id(tenant_id)
    ends: dict[str, datetime | None] = {}
    if database.redis_client is None:
        bucket = rule_expiry._local_expiry.get(tid) or {}
        if any(bucket.get(f) is rule_expiry.UNPARSEABLE_END for f in fields):
            return False, True
        timed = any(f in bucket for f in fields)
        ends = {f: bucket.get(f) for f in own}
    else:
        try:
            values = await _facade()._redis_call(database.redis_client.hmget, rule_expiry._meta_key(tid), fields)
        except Exception as exc:
            swg_redis_errors_total.inc()
            logger.warning(
                "Wildcard end time unreadable for %s (base %s, %s); its suffix allow does not apply",
                host,
                base,
                type(exc).__name__,
            )
            return False, True
        if values is CIRCUIT_OPEN or not isinstance(values, (list, tuple)) or len(values) != len(fields):
            logger.warning("Wildcard end time unreadable for %s (base %s); its suffix allow does not apply", host, base)
            return False, True
        texts = [_stored_end_text(v) for v in values]
        timed = any(text is not None for text in texts)
        unparseable = False
        for field, text in zip(fields, texts):
            if text is None:
                continue
            end = parse_iso_utc(text)
            if end is None:
                rule_expiry._note_unparseable("wildcard", field)
                unparseable = True
            elif field in own:
                ends[field] = end
        if unparseable:
            return False, True
    now = rule_expiry.utc_now()
    now = now.replace(tzinfo=timezone.utc) if now.tzinfo is None else now.astimezone(timezone.utc)
    active = True
    for end in ends.values():
        if end is not None and (end.replace(tzinfo=timezone.utc) if end.tzinfo is None else end) <= now:
            active = False
    return active, timed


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
    # W11 s07a round 3b: the verdict just read decides whether the override may stay on an end that cannot be read.
    if result and not await rule_expiry.is_rule_active(tid, "override", domain, verdict=result):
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
                # W11 s07a round 3b: the verdict from this batch's HGET of swg:overrides.
                and not await rule_expiry.is_rule_active(tid, "override", domain, verdict=out.override)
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
