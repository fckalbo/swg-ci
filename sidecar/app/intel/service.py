"""Threat-fetcher orchestration: online + air-gap → Redis ioc:* + intel:meta:*."""

from __future__ import annotations

import asyncio
import json
import logging
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from .. import config, database
from ..auth import get_tenant_key
from ..classifier_utils import threat_feed_hash
from ..redis_call import redis_call_or_none
from ..workers import threat_feed as threat_feed_worker
from . import mirror
from .metrics import (
    amastan_intel_airgap,
    amastan_intel_ioc_total,
    set_last_sync_epoch,
    set_sync_age_from_epoch,
)

logger = logging.getLogger(__name__)

_META_LAST_SYNC = "intel:meta:last_sync"
_META_STATUS = "intel:meta:status"
_META_COUNTS = "intel:meta:counts"
_META_ATTACKER = "intel:meta:attacker_feeds"
_refresh_lock = asyncio.Lock()

# R28-B: freshness SLO (seconds). Stale badge when age > SLO.
_FRESHNESS_SLO_SEC = int(getattr(config, "INTEL_FRESHNESS_SLO_SECONDS", 0) or 86_400)
_FRESHNESS_HONESTY = (
    "Threat-fetcher freshness — per-feed last-sync age and stale badges. "
    "Air-gap mirror path is visible when used. "
    "Not 'AI catches all new threats'. Not ML protection. Not fake freshness."
)

# R27-D: lab attacker-site seed when feeds empty (not APT / not laptop AV).
_LAB_ATTACKER_SEED = (
    "attacker-r27d.example.lab",
    "c2-r27d.example.lab",
    "phish-attacker.example.lab",
)


def _domain_from_url(url: str) -> str | None:
    try:
        host = (urlparse(url).hostname or "").strip().lower().rstrip(".")
        return host or None
    except Exception:
        return None


async def _write_ioc_keys(urls: list[str]) -> dict[str, int]:
    """Write ioc:url:* and ioc:domain:* (+ legacy threat keys via caller)."""
    ttl = int(config.THREAT_FEED_BLOCK_TTL_SECONDS)
    url_count = 0
    domains: set[str] = set()
    if database.redis_client is None:
        return {"urls": 0, "domains": 0}
    for url in urls:
        h = threat_feed_hash(url)
        await redis_call_or_none(database.redis_client.setex, f"ioc:url:{h}", ttl, url)
        url_count += 1
        d = _domain_from_url(url)
        if d:
            domains.add(d)
            await redis_call_or_none(database.redis_client.setex, f"ioc:domain:{d}", ttl, "1")
    return {"urls": url_count, "domains": len(domains)}


async def _write_attacker_domain_keys(domains: set[str] | list[str]) -> int:
    """R27-D: ioc:domain:attacker:* for trap warn + Blocky coverage (not sandbox/APT)."""
    ttl = int(config.THREAT_FEED_BLOCK_TTL_SECONDS)
    if database.redis_client is None:
        return 0
    n = 0
    for d in domains:
        host = (d or "").strip().lower().rstrip(".")
        if not host:
            continue
        await redis_call_or_none(
            database.redis_client.setex, f"ioc:domain:attacker:{host}", ttl, "1"
        )
        # Also expand local intel domain hit used by trap warn.
        await redis_call_or_none(database.redis_client.setex, f"ioc:domain:{host}", ttl, "attacker")
        n += 1
    return n


async def _write_blocky_intel_list(urls: list[str]) -> int:
    """Optionally rewrite data/blocky/intel-ioc.txt from URL hostnames."""
    if not config.INTEL_PUSH_BLOCKY:
        return 0
    path = Path(config.INTEL_BLOCKY_LIST_PATH)
    domains = sorted({d for u in urls if (d := _domain_from_url(u))})
    cap = int(config.INTEL_BLOCKY_DOMAIN_CAP)
    domains = domains[:cap]

    def _rewrite() -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        body = "# intel IOC domains — managed by POST /intel/refresh\n"
        body += "".join(f"{d}\n" for d in domains)
        path.write_text(body, encoding="utf-8")

    await asyncio.to_thread(_rewrite)
    try:
        from ..dns import store as dns_store

        active = await dns_store.dns_blocking_active()
    except Exception:
        active = bool(config.FF_DNS_BLOCKING_ENABLED)
    if active or config.FF_DNS_BLOCKING_ENABLED:
        try:
            from ..dns import blocky_client

            await blocky_client.refresh_lists()
        except Exception as exc:
            logger.warning("intel → blocky refresh failed: %s", exc)
    return len(domains)


async def _stored_last_sync_epoch() -> float | None:
    """Time of the last sync that brought lists, as stored in Redis (None = never / unreadable)."""
    if database.redis_client is None:
        return None
    raw = await redis_call_or_none(database.redis_client.get, _META_LAST_SYNC)
    try:
        value = float(raw.decode() if isinstance(raw, bytes) else raw) if raw else None
    except (TypeError, ValueError):
        return None
    return value or None


async def publish_last_sync_from_store() -> float | None:
    """After a restart the gauge starts empty: publish the stored last sync time (OPS-06)."""
    epoch = await _stored_last_sync_epoch()
    set_last_sync_epoch(epoch)
    return epoch


async def _set_meta(
    *,
    synced_at: float,
    counts: dict[str, int],
    airgap: bool,
    airgap_inhibit: bool,
    errors: list[str],
    mode: str,
    fetched: bool = True,
) -> None:
    """Record a sync attempt. ``synced_at`` moves only when the sync brought lists (``fetched``).

    OPS-06: an attempt that fetched nothing (all feeds down, empty mirror) must not look fresh, or
    the stale badge and IntelFeedsStale never show while the lists run out (48 h TTL).
    """
    if database.redis_client is None:
        return
    last_good = synced_at if fetched else await _stored_last_sync_epoch()
    status = {
        "synced_at": datetime.fromtimestamp(last_good, tz=timezone.utc).isoformat() if last_good else None,
        "synced_at_epoch": last_good,
        "last_attempt_at": datetime.fromtimestamp(synced_at, tz=timezone.utc).isoformat(),
        "airgap": airgap,
        "airgap_inhibit_stale": airgap_inhibit,
        "mode": mode,
        "errors": errors[:20],
        "ff_intel_enabled": bool(config.FF_INTEL_ENABLED),
    }
    if fetched:
        await redis_call_or_none(database.redis_client.set, _META_LAST_SYNC, str(synced_at))
    await redis_call_or_none(
        database.redis_client.set, _META_STATUS, json.dumps(status, separators=(",", ":"))
    )
    await redis_call_or_none(
        database.redis_client.set, _META_COUNTS, json.dumps(counts, separators=(",", ":"))
    )
    set_sync_age_from_epoch(last_good)
    set_last_sync_epoch(last_good)
    amastan_intel_airgap.set(1 if airgap else 0)
    amastan_intel_ioc_total.labels(kind="url").set(counts.get("urls", 0))
    amastan_intel_ioc_total.labels(kind="domain").set(counts.get("domains", 0))
    amastan_intel_ioc_total.labels(kind="blocky_domains").set(counts.get("blocky_domains", 0))


async def get_status() -> dict[str, Any]:
    """Build GET /api/v1/intel/status payload."""
    out: dict[str, Any] = {
        "ff_intel_enabled": bool(config.FF_INTEL_ENABLED),
        "threat_feed_enabled": bool(config.THREAT_FEED_ENABLED),
        "airgap_mode": bool(config.INTEL_AIRGAP_MODE),
        "mirror_dir": config.INTEL_MIRROR_DIR,
        "mirror_available": mirror.mirror_available(),
        "synced_at": None,
        "sync_age_seconds": None,
        "airgap": False,
        "airgap_inhibit_stale": False,
        "counts": {"urls": 0, "domains": 0, "blocky_domains": 0, "attacker_domains": 0},
        "attacker_feeds": {
            "count": 0,
            "last_sync": None,
            "honesty": (
                "Attacker-site IOC feeds for local intel + trap warn. "
                "Not laptop AV. Not APT. Sandbox = 2nd-box later. "
                "Not every risky browse (url.vet/Rspamd on-box HOLD)."
            ),
        },
        "mode": None,
        "errors": [],
        "claims": {
            "laptop_av": False,
            "apt": False,
            "on_box_sandbox": False,
            "every_risky_browse": False,
            "url_vet_on_box": False,
            "rspamd_on_box": False,
            "ai_catches_all": False,
            "ml_protection": False,
        },
        "freshness": {
            "slo_seconds": _FRESHNESS_SLO_SEC,
            "honesty": _FRESHNESS_HONESTY,
            "feeds": [],
            "airgap_mirror": {
                "configured": bool(config.INTEL_AIRGAP_MODE) or bool(config.INTEL_FALLBACK_MIRROR),
                "available": mirror.mirror_available(),
                "path": config.INTEL_MIRROR_DIR,
            },
        },
    }
    if database.redis_client is None:
        out["error"] = "redis_unavailable"
        return out
    raw_status = await redis_call_or_none(database.redis_client.get, _META_STATUS)
    raw_counts = await redis_call_or_none(database.redis_client.get, _META_COUNTS)
    raw_epoch = await redis_call_or_none(database.redis_client.get, _META_LAST_SYNC)
    if raw_status:
        try:
            if isinstance(raw_status, bytes):
                raw_status = raw_status.decode("utf-8")
            st = json.loads(raw_status)
            if isinstance(st, dict):
                out.update({k: st.get(k) for k in ("synced_at", "airgap", "airgap_inhibit_stale", "mode", "errors") if k in st})
                epoch = st.get("synced_at_epoch")
                if epoch:
                    out["sync_age_seconds"] = max(0.0, time.time() - float(epoch))
                    set_sync_age_from_epoch(float(epoch))
                    set_last_sync_epoch(float(epoch))
        except (TypeError, ValueError, json.JSONDecodeError):
            pass
    elif raw_epoch:
        try:
            epoch = float(raw_epoch if not isinstance(raw_epoch, bytes) else raw_epoch.decode())
            out["synced_at"] = datetime.fromtimestamp(epoch, tz=timezone.utc).isoformat()
            out["sync_age_seconds"] = max(0.0, time.time() - epoch)
            set_sync_age_from_epoch(epoch)
            set_last_sync_epoch(epoch)
        except (TypeError, ValueError):
            pass
    if raw_counts:
        try:
            if isinstance(raw_counts, bytes):
                raw_counts = raw_counts.decode("utf-8")
            c = json.loads(raw_counts)
            if isinstance(c, dict):
                out["counts"] = c
        except (TypeError, ValueError, json.JSONDecodeError):
            pass
    raw_att = await redis_call_or_none(database.redis_client.get, _META_ATTACKER)
    if raw_att:
        try:
            if isinstance(raw_att, bytes):
                raw_att = raw_att.decode("utf-8")
            att = json.loads(raw_att)
            if isinstance(att, dict):
                feeds = out.get("attacker_feeds") or {}
                feeds.update(
                    {
                        "count": int(att.get("count") or 0),
                        "last_sync": att.get("last_sync"),
                    }
                )
                out["attacker_feeds"] = feeds
        except (TypeError, ValueError, json.JSONDecodeError):
            pass
    # R28-B: per-feed freshness lines (primary threat feed + attacker feeds).
    age = out.get("sync_age_seconds")
    stale = False
    if isinstance(age, (int, float)):
        stale = float(age) > float(_FRESHNESS_SLO_SEC)
    primary_status = "not_configured"
    if out.get("ff_intel_enabled") or out.get("threat_feed_enabled"):
        if out.get("synced_at") or age is not None:
            primary_status = "stale" if stale else "ok"
        else:
            primary_status = "empty"
    feeds_list: list[dict[str, Any]] = [
        {
            "name": "threat_feed",
            "last_sync": out.get("synced_at"),
            "last_sync_age": age,
            "slo_seconds": _FRESHNESS_SLO_SEC,
            "stale": stale if primary_status in ("ok", "stale") else False,
            "status": primary_status,
            "badge": "stale" if stale and primary_status == "stale" else primary_status,
        }
    ]
    att = out.get("attacker_feeds") or {}
    att_last = att.get("last_sync")
    att_age = None
    att_stale = False
    if att_last:
        try:
            ts = datetime.fromisoformat(str(att_last).replace("Z", "+00:00")).timestamp()
            att_age = max(0.0, time.time() - ts)
            att_stale = att_age > float(_FRESHNESS_SLO_SEC)
        except (TypeError, ValueError):
            att_age = None
    att_status = "not_configured"
    if out.get("ff_intel_enabled") or out.get("threat_feed_enabled"):
        if int(att.get("count") or 0) > 0 or att_last:
            att_status = "stale" if att_stale else "ok"
        else:
            att_status = "empty"
    feeds_list.append(
        {
            "name": "attacker_ioc",
            "last_sync": att_last,
            "last_sync_age": att_age,
            "slo_seconds": _FRESHNESS_SLO_SEC,
            "stale": att_stale if att_status in ("ok", "stale") else False,
            "status": att_status,
            "badge": "stale" if att_stale and att_status == "stale" else att_status,
            "count": int(att.get("count") or 0),
        }
    )
    out["freshness"]["feeds"] = feeds_list
    out["freshness"]["any_stale"] = any(bool(f.get("stale")) for f in feeds_list)
    return out


async def refresh(*, force_airgap: bool = False) -> dict[str, Any]:
    """Run one threat-fetcher cycle. Online by default; air-gap when forced/configured/fallback."""
    if not config.FF_INTEL_ENABLED and not config.THREAT_FEED_ENABLED:
        return {"ok": False, "reason": "intel_disabled"}

    async with _refresh_lock:
        use_airgap = bool(force_airgap or config.INTEL_AIRGAP_MODE)
        errors: list[str] = []
        urls: list[str] = []
        mode = "online"
        airgap_inhibit = False

        if use_airgap:
            mode = "airgap"
            urls, m_err, empty = mirror.read_mirror_urls()
            errors.extend(m_err)
            airgap_inhibit = empty
        else:
            # Prefer existing online worker path (also writes legacy threat:* keys).
            try:
                await threat_feed_worker.run_threat_feed_ingestion_once()
            except Exception as exc:
                logger.warning("online threat feed failed: %s", exc)
                errors.append(f"online: {exc}")
            # Collect URLs again for ioc:* (re-fetch sources / mirror fallback)
            from ..workers.threat_feed import fetch_threat_feed_urls

            for source, feed_url in config.THREAT_FEED_SOURCES.items():
                try:
                    source_urls, source_errors = await fetch_threat_feed_urls(source, feed_url)
                    errors.extend(source_errors)
                    urls.extend(source_urls)
                except Exception as exc:
                    errors.append(f"{source}: {exc}")
            if not urls and (mirror.mirror_available() or config.INTEL_FALLBACK_MIRROR):
                mode = "airgap_fallback"
                m_urls, m_err, empty = mirror.read_mirror_urls()
                errors.extend(m_err)
                urls.extend(m_urls)
                airgap_inhibit = empty
                use_airgap = True

        # Cap
        max_urls = int(config.THREAT_FEED_MAX_URLS)
        seen: set[str] = set()
        unique: list[str] = []
        for u in urls:
            if u in seen:
                continue
            seen.add(u)
            unique.append(u)
            if len(unique) >= max_urls:
                break

        # If online path already wrote threat:* via worker, still write ioc:* from unique list.
        # When air-gap only, also write legacy threat:* for classify compatibility.
        if use_airgap or mode == "airgap_fallback":
            tenant_id = "global"
            ttl = int(config.THREAT_FEED_BLOCK_TTL_SECONDS)
            if database.redis_client is not None:
                for url in unique:
                    h = threat_feed_hash(url)
                    key = get_tenant_key(f"threat:{h}", tenant_id=tenant_id)
                    await redis_call_or_none(database.redis_client.setex, key, ttl, url)
                    await redis_call_or_none(
                        database.redis_client.sadd, get_tenant_key("threat:index", tenant_id=tenant_id), h
                    )
                await threat_feed_worker.cleanup_threat_feed_index_and_update_gauge()

        counts = await _write_ioc_keys(unique)
        blocky_n = await _write_blocky_intel_list(unique)
        counts["blocky_domains"] = blocky_n

        # R27-D attacker-site feeds (from URL hosts + lab seed when empty).
        attacker_domains = {d for u in unique if (d := _domain_from_url(u))}
        if not attacker_domains:
            attacker_domains = set(_LAB_ATTACKER_SEED)
            # Ensure seed hosts also land in Blocky intel list file when push enabled.
            seed_urls = [f"https://{h}/" for h in sorted(attacker_domains)]
            extra_blocky = await _write_blocky_intel_list(seed_urls)
            counts["blocky_domains"] = max(counts.get("blocky_domains", 0), extra_blocky)
        attacker_n = await _write_attacker_domain_keys(attacker_domains)
        counts["attacker_domains"] = attacker_n
        # Refresh Blocky when operator DNS mode or FF is active (R27-B).
        try:
            from ..dns import store as dns_store

            if await dns_store.dns_blocking_active():
                from ..dns import blocky_client

                await blocky_client.refresh_lists()
        except Exception as exc:
            logger.warning("attacker feed → blocky refresh skipped: %s", exc)

        now = time.time()
        await _set_meta(
            synced_at=now,
            counts=counts,
            airgap=use_airgap or mode.startswith("airgap"),
            airgap_inhibit=airgap_inhibit,
            errors=errors,
            mode=mode,
            fetched=bool(unique),
        )
        if database.redis_client is not None:
            await redis_call_or_none(
                database.redis_client.set,
                _META_ATTACKER,
                json.dumps(
                    {
                        "count": attacker_n,
                        "last_sync": datetime.fromtimestamp(now, tz=timezone.utc).isoformat(),
                    },
                    separators=(",", ":"),
                ),
            )
        return {
            "ok": True,
            "mode": mode,
            "domains": counts.get("domains", 0),
            "hashes": counts.get("urls", 0),
            "urls": counts.get("urls", 0),
            "blocky_domains": blocky_n,
            "attacker_domains": attacker_n,
            "synced_at": datetime.fromtimestamp(now, tz=timezone.utc).isoformat(),
            "airgap": use_airgap or mode.startswith("airgap"),
            "airgap_inhibit_stale": airgap_inhibit,
            "errors": errors[:20],
            "honesty": (
                "Attacker-site IOC feeds synced to local intel. "
                "Not laptop AV. Not APT. Sandbox = 2nd-box later. "
                "Trap warn covers local intel + attacker feeds — not every risky browse."
            ),
            "claims": {
                "laptop_av": False,
                "apt": False,
                "on_box_sandbox": False,
                "every_risky_browse": False,
            },
        }
