"""Trap-page warn: local intel IOC + demo hosts. Warn-only — never block-by-default."""

from __future__ import annotations

import html
import logging
from typing import Any

from .. import config, database
from ..classifier_utils import extract_hostname, threat_feed_hash
from ..redis_call import RedisUnavailableError, redis_call, redis_call_or_none

logger = logging.getLogger(__name__)

PHISH_HONESTY = (
    "Warn on local intel + attacker feeds — not Safe Browsing; not every risky browse. "
    "Warn-only — not block-by-default. Not Google Safe Browsing. "
    "Does not claim Fully secure coverage."
)

# Lab / verify defaults (override with PHISH_WARN_DEMO_HOSTS).
_DEFAULT_DEMO_HOSTS = ("trap.example", "phish.test.lab")

# R-LC-C: expanded local pattern set (hosts + path substrings). Not new IOC feeds.
_LOCAL_HOST_PATTERNS = (
    ("demo:trap.example", "trap.example"),
    ("demo:phish.test.lab", "phish.test.lab"),
    ("local:credential-harvest.lab", "credential-harvest.lab"),
    ("local:malware-bait.lab", "malware-bait.lab"),
)
_LOCAL_PATH_PATTERNS = (
    ("path:login-phish", "/login-phish"),
    ("path:credential-steal", "/credential-steal"),
)
_HITS_KEY = "phish:pattern:hits:{pid}"


def _ff_enabled() -> bool:
    return bool(getattr(config, "FF_PHISH_WARN_ENABLED", False))


def demo_hosts() -> set[str]:
    raw = (getattr(config, "PHISH_WARN_DEMO_HOSTS", None) or "").strip()
    if raw:
        parts = [p.strip().lower().rstrip(".") for p in raw.split(",") if p.strip()]
        return {p for p in parts if p}
    # Include expanded local host patterns in the demo/local set.
    hosts = {h.lower() for h in _DEFAULT_DEMO_HOSTS}
    for _pid, host in _LOCAL_HOST_PATTERNS:
        hosts.add(host.lower())
    return hosts


def local_patterns() -> list[dict[str, Any]]:
    """Catalog of local warn patterns (hosts + path substrings)."""
    out: list[dict[str, Any]] = []
    for pid, host in _LOCAL_HOST_PATTERNS:
        out.append({"id": pid, "kind": "host", "value": host, "mode": "warn_only"})
    for pid, path in _LOCAL_PATH_PATTERNS:
        out.append({"id": pid, "kind": "path", "value": path, "mode": "warn_only"})
    return out


async def _bump_hit(pattern_id: str) -> None:
    if database.redis_client is None or not pattern_id:
        return
    try:
        key = _HITS_KEY.format(pid=pattern_id)
        await redis_call_or_none(database.redis_client.incr, key)
    except Exception:
        logger.debug("phish hit bump skipped", exc_info=True)


async def _hit_counts() -> dict[str, int]:
    counts: dict[str, int] = {}
    if database.redis_client is None:
        return counts
    for pat in local_patterns():
        pid = pat["id"]
        try:
            raw = await redis_call_or_none(database.redis_client.get, _HITS_KEY.format(pid=pid))
            counts[pid] = int(raw or 0)
        except Exception:
            counts[pid] = 0
    return counts


def normalize_url(url: str) -> str:
    u = (url or "").strip()
    if not u:
        return ""
    if "://" not in u:
        u = "https://" + u
    return u


def _host_variants(host: str) -> list[str]:
    h = (host or "").strip().lower().rstrip(".")
    if not h:
        return []
    out = [h]
    if h.startswith("www.") and len(h) > 4:
        out.append(h[4:])
    else:
        out.append(f"www.{h}")
    # dedupe preserve order
    seen: set[str] = set()
    uniq: list[str] = []
    for x in out:
        if x not in seen:
            seen.add(x)
            uniq.append(x)
    return uniq


async def _ioc_domain_hit(host: str, *, strict: bool = False) -> str | None:
    """The host (or its www sibling) on the threat-feed host index, else None.

    ``strict`` (W11 D3 save check, ``policy/security_floor.py``): a store that cannot be read raises
    (``RedisUnavailableError``, ``RedisCircuitOpenError``, a Redis error) instead of reading as no hit.
    """
    if database.redis_client is None:
        if strict:
            raise RedisUnavailableError("Redis client not initialized")
        return None
    call = redis_call if strict else redis_call_or_none
    for h in _host_variants(host):
        # R27-D: attacker-site feeds first, then general local intel.
        for key in (f"ioc:domain:attacker:{h}", f"ioc:domain:{h}"):
            val = await call(database.redis_client.get, key)
            if val:
                return h
    return None


async def _ioc_url_hit(url: str) -> bool:
    if database.redis_client is None:
        return False
    h = threat_feed_hash(url)
    val = await redis_call_or_none(database.redis_client.get, f"ioc:url:{h}")
    return bool(val)


def build_warn_html(url: str, reasons: list[str]) -> str:
    """Amber interstitial — warn, not block; honesty in footer."""
    esc = lambda s: html.escape(s or "", quote=True)
    esc_body = lambda s: html.escape(s or "", quote=False)
    reason_li = "".join(f"<li>{esc_body(r)}</li>" for r in reasons) or "<li>local reputation hint</li>"
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8"/>
  <meta name="viewport" content="width=device-width, initial-scale=1"/>
  <title>Warning — possible trap page</title>
  <style>
    body {{ font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; margin: 0; padding: 2rem;
      background: #1c1408; color: #fef3c7; line-height: 1.5; }}
    .card {{ max-width: 40rem; margin: 0 auto; background: linear-gradient(145deg, #2a1f0c, #3d2a10);
      border: 1px solid #b45309; border-radius: 14px; padding: 1.75rem 2rem; box-shadow: 0 16px 48px rgba(0,0,0,.45); }}
    .badge {{ display: inline-block; font-size: 0.7rem; font-weight: 700; letter-spacing: 0.08em; text-transform: uppercase;
      color: #fbbf24; border: 1px solid #d97706; border-radius: 999px; padding: 0.2rem 0.65rem; margin-bottom: 0.75rem; }}
    h1 {{ font-size: 1.2rem; margin: 0 0 0.75rem; font-weight: 600; color: #fffbeb; }}
    .url {{ word-break: break-all; font-size: 0.9rem; color: #fde68a; margin-bottom: 1rem; }}
    ul {{ margin: 0.5rem 0 1rem; padding-left: 1.2rem; color: #fde68a; }}
    .actions {{ display: flex; flex-wrap: wrap; gap: 0.75rem; margin-top: 1.25rem; }}
    a.btn {{ display: inline-block; text-decoration: none; padding: 0.55rem 1.1rem; border-radius: 8px; font-weight: 600; font-size: 0.95rem; }}
    a.continue {{ background: transparent; border: 1px solid #fbbf24; color: #fde68a; }}
    a.back {{ background: #b45309; color: #fffbeb; border: 1px solid #b45309; }}
    .honesty {{ font-size: 0.78rem; color: #a8a29e; margin-top: 1.25rem; border-top: 1px solid #78350f; padding-top: 0.85rem; }}
  </style>
</head>
<body>
  <div class="card">
    <div class="badge">Warning</div>
    <h1>This page may be a trap</h1>
    <p class="url">{esc_body(url)}</p>
    <p>Local reputation hints suggest phishing or malware bait. This is a <strong>warning</strong> — the site is not blocked by this sensor.</p>
    <ul>{reason_li}</ul>
    <div class="actions">
      <a class="btn back" href="javascript:history.back()">Go back</a>
      <a class="btn continue" href="{esc(url)}"
         onclick="document.cookie='amastan_trap_proceed=1; path=/; max-age=3600; SameSite=Lax'; return true;">Continue anyway</a>
    </div>
    <p class="honesty">{esc_body(PHISH_HONESTY)}</p>
  </div>
</body>
</html>
"""


async def check_url(url: str, *, include_html: bool = True, require_ff: bool = True) -> dict[str, Any]:
    """Return warn|miss. Never returns block (warn-only contract).

    ``require_ff=False`` is for the mail-link check: it uses the same local patterns
    and threat-intel IOCs whether or not the browsing warn page (FF_PHISH_WARN_ENABLED)
    is switched on.
    """
    enabled = _ff_enabled() or not require_ff
    raw = normalize_url(url)
    host = extract_hostname(raw) if raw else ""
    reasons: list[str] = []
    score = 0.0
    source = "none"

    if not enabled:
        return {
            "ok": True,
            "verdict": "miss",
            "score": 0.0,
            "reasons": ["phish_warn_disabled"],
            "url": raw or url,
            "host": host,
            "mode": "warn_only",
            "ff_phish_warn_enabled": False,
            "honesty": PHISH_HONESTY,
            "claims": {
                "fully_secure": False,
                "safe_browsing": False,
                "block_by_default": False,
            },
        }

    if not raw or not host:
        return {
            "ok": False,
            "verdict": "miss",
            "score": 0.0,
            "reasons": ["invalid_url"],
            "url": url,
            "host": "",
            "mode": "warn_only",
            "ff_phish_warn_enabled": True,
            "honesty": PHISH_HONESTY,
            "claims": {
                "fully_secure": False,
                "safe_browsing": False,
                "block_by_default": False,
            },
        }

    demos = demo_hosts()
    matched_patterns: list[str] = []
    variants = _host_variants(host)
    for h in variants:
        if h in demos:
            reasons.append(f"demo_host:{h}")
            score = max(score, 0.85)
            source = "demo_host"
            break
    # Local host patterns (expanded set — independent of PHISH_WARN_DEMO_HOSTS override)
    for pid, phost in _LOCAL_HOST_PATTERNS:
        if phost.lower() in variants or any(v.endswith("." + phost.lower()) for v in variants):
            if f"demo_host:{phost.lower()}" not in reasons and f"local_host:{phost}" not in reasons:
                # Avoid duplicate reason if already counted as demo_host
                if not any(r.startswith("demo_host:") and phost.lower() in r for r in reasons):
                    reasons.append(f"local_host:{phost}")
                    score = max(score, 0.85)
                    source = "local_host" if source == "none" else source
            matched_patterns.append(pid)

    # Path substring patterns (local set deepen)
    path_l = ""
    try:
        from urllib.parse import urlparse

        path_l = (urlparse(raw).path or "").lower()
    except Exception:
        path_l = ""
    for pid, needle in _LOCAL_PATH_PATTERNS:
        if needle.lower() in path_l:
            reasons.append(f"local_path:{needle}")
            score = max(score, 0.8)
            source = "local_path" if source == "none" else source
            matched_patterns.append(pid)

    hit_domain = await _ioc_domain_hit(host)
    if hit_domain:
        reasons.append(f"ioc_domain:{hit_domain}")
        score = max(score, 0.9)
        source = "ioc_domain" if source == "none" else source

    if await _ioc_url_hit(raw):
        reasons.append("ioc_url")
        score = max(score, 0.95)
        source = "ioc_url" if source == "none" else source

    # Also check bare hostname as url hash of https://host/
    if not any(r.startswith("ioc_url") for r in reasons):
        alt = f"https://{host}/"
        if await _ioc_url_hit(alt):
            reasons.append("ioc_url_apex")
            score = max(score, 0.9)
            source = "ioc_url" if source == "none" else source

    warn = bool(reasons)
    verdict = "warn" if warn else "miss"
    if warn:
        for pid in dict.fromkeys(matched_patterns):
            await _bump_hit(pid)
    out: dict[str, Any] = {
        "ok": True,
        "verdict": verdict,
        "score": float(score if warn else 0.0),
        "reasons": reasons if warn else ["no_local_ioc"],
        "url": raw,
        "host": host,
        "source": source if warn else "none",
        "matched_patterns": matched_patterns if warn else [],
        "mode": "warn_only",
        "ff_phish_warn_enabled": True,
        "honesty": PHISH_HONESTY,
        "claims": {
            "fully_secure": False,
            "safe_browsing": False,
            "block_by_default": False,
            "every_risky_browse": False,
        },
    }
    if include_html and warn:
        out["warn_html"] = build_warn_html(raw, reasons)
    return out


def intercept_enabled() -> bool:
    """PR17d: Envoy Lua warn intercept (separate from Admin/CLI probe FF)."""
    return bool(getattr(config, "FF_TRAP_WARN_INTERCEPT", False))


async def record_proceed(*, url: str, host: str = "", source: str = "cookie") -> dict[str, Any]:
    """Record operator/user proceed — warn-only; never upgrades to block."""
    from datetime import datetime, timezone
    import json

    entry = {
        "url": (url or "")[:4096],
        "host": (host or extract_hostname(url) or "")[:253],
        "source": (source or "cookie")[:64],
        "at": datetime.now(timezone.utc).isoformat(),
        "honesty": PHISH_HONESTY,
    }
    if database.redis_client is not None:
        try:
            await redis_call_or_none(
                database.redis_client.lpush,
                "phish:proceed",
                json.dumps(entry, sort_keys=True),
            )
            await redis_call_or_none(database.redis_client.ltrim, "phish:proceed", 0, 199)
        except Exception:
            logger.debug("phish proceed record skipped", exc_info=True)
    return {"recorded": True, "entry": entry, "mode": "warn_only", "claims": {
        "fully_secure": False,
        "safe_browsing": False,
        "block_by_default": False,
    }}


async def get_status() -> dict[str, Any]:
    """Admin /security/phish/status payload (includes local patterns + hit counts)."""
    enabled = _ff_enabled()
    intercept = intercept_enabled()
    demos = sorted(demo_hosts())
    patterns = local_patterns()
    hits = await _hit_counts()
    claims = {
        "fully_secure": False,
        "safe_browsing": False,
        "block_by_default": False,
        "every_risky_browse": False,
    }
    base = {
        "assembly": "v1-lc-c",
        "engine": "intel_ioc_local",
        "mode": "warn_only",
        "ff_phish_warn_enabled": enabled,
        "ff_trap_warn_intercept": intercept,
        "demo_hosts": demos,
        "patterns": patterns,
        "hit_counts": hits,
        "honesty": PHISH_HONESTY,
        "claims": claims,
    }
    if not enabled:
        return {
            **base,
            "configured": False,
            "status": "disabled",
            "envoy_intercept": "off" if not intercept else "ff_on_but_phish_disabled",
        }
    return {
        **base,
        "configured": True,
        "status": "warn_ready",
        "envoy_intercept": "on" if intercept else "off",
        "honesty": (
            PHISH_HONESTY
            + (
                " Envoy browse-path warn intercept is ON (FF_TRAP_WARN_INTERCEPT)."
                if intercept
                else " Envoy browse-path warn intercept is OFF (Admin/CLI probe only)."
            )
        ),
    }


async def get_patterns() -> dict[str, Any]:
    """CLI/Admin: list local patterns + hit counts (warn-only)."""
    status = await get_status()
    return {
        "assembly": status.get("assembly"),
        "patterns": status.get("patterns") or [],
        "hit_counts": status.get("hit_counts") or {},
        "mode": "warn_only",
        "honesty": PHISH_HONESTY,
        "claims": status.get("claims") or {},
    }
