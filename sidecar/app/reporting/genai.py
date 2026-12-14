"""X7: gen-AI usage report (licensed add-on ``genai_usage_report``).

Who used which gen-AI app, how often, and what the gateway did (allow / block / open safely),
plus DLP detections whose destination was a gen-AI app. Source: the appliance's own decision
log (Mongo ``requests``) and ``dlp_events``. Counts decisions the gateway logged — not prompts,
not completions, not time spent in the app.
"""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from typing import Any

from .. import config, database
from ..ai_pack import without_preview_or_exception
from ..analytics.shadow_catalog import SHADOW_CATEGORY
from .catalog import HONESTY_SPINE
from .generators import _iso, _render, _window_bounds

TOP_USERS = 25
MAX_DLP_SCAN = 5000
# Plain web search on bing.com would swamp the numbers; Copilot has its own host.
EXCLUDED_HOSTS = frozenset({"bing.com"})

GENAI_HONESTY = (
    " Counts gateway decisions for gen-AI sites (one row per logged request), not prompts or"
    " answers, not time spent. Traffic that skipped the gateway (bypass, other network) is not seen."
    " bing.com is excluded (mostly web search)."
)


def genai_hosts() -> list[str]:
    hosts = set(config.CASB_AI_SAFE_HOSTS) | {h for h, c in SHADOW_CATEGORY.items() if c == "gen_ai"}
    return sorted(h for h in hosts if h and h not in EXCLUDED_HOSTS)


def _host_of(url: str) -> str:
    raw = (url or "").strip().lower()
    raw = re.sub(r"^[a-z][a-z0-9+.-]*://", "", raw)
    return raw.split("/")[0].split("?")[0].split(":")[0].rstrip(".")


def app_for_host(host: str, apps: list[str]) -> str | None:
    """Longest matching gen-AI base domain for ``host`` (exact or subdomain)."""
    h = (host or "").lower().rstrip(".")
    best = None
    for app in apps:
        if (h == app or h.endswith("." + app)) and (best is None or len(app) > len(best)):
            best = app
    return best


def _url_regex(apps: list[str]) -> str:
    alts = "|".join(re.escape(a) for a in apps)
    return rf"^([a-z][a-z0-9+.-]*://)?([^/?#]*\.)?({alts})(:[0-9]+)?([/?#]|$)"


def _verdict_bucket(verdict: str) -> str:
    v = (verdict or "").lower()
    if v.startswith("block"):
        return "block"
    if v in ("allow", "rbi"):
        return v
    return "other"


async def genai_query(tenant: str, from_ts: float, to_ts: float) -> dict[str, Any]:
    apps = genai_hosts()
    coll = getattr(database, "mongo_collection", None)
    if coll is None:
        return {"status": "not_configured", "available": False, "error": "visit_collection_unavailable"}
    q = {
        "tenant_id": tenant,
        "timestamp": _window_bounds(from_ts, to_ts),
        "url": {"$regex": _url_regex(apps), "$options": "i"},
    }
    per_app: dict[str, Counter[str]] = defaultdict(Counter)
    app_users: dict[str, set[str]] = defaultdict(set)
    users: Counter[str] = Counter()
    user_apps: dict[str, set[str]] = defaultdict(set)
    try:
        pipeline = [
            {"$match": q},
            {"$group": {"_id": {"url": "$url", "user": "$user_id", "verdict": "$verdict"}, "n": {"$sum": 1}}},
        ]
        async for doc in coll.aggregate(pipeline):
            key = doc.get("_id") or {}
            app = app_for_host(_host_of(str(key.get("url") or "")), apps)
            if app is None:
                continue
            n = int(doc.get("n") or 0)
            user = str(key.get("user") or "anonymous")
            per_app[app][_verdict_bucket(str(key.get("verdict") or ""))] += n
            per_app[app]["total"] += n
            app_users[app].add(user)
            users[user] += n
            user_apps[user].add(app)
    except Exception as exc:
        return {"status": "failed", "available": False, "error": str(exc)[:160]}

    dlp: Counter[str] = Counter()
    dlp_error = None
    dcoll = getattr(database, "dlp_events_collection", None)
    if dcoll is not None:
        win = _window_bounds(from_ts, to_ts)
        try:
            cursor = dcoll.find(
                # AI preview and exception rows are not detections.
                {"tenant_id": tenant, "$or": [{"timestamp": win}, {"created_at": win}],
                 **without_preview_or_exception()},
                {"dest_host": 1},
            ).limit(MAX_DLP_SCAN)
            async for ev in cursor:
                app = app_for_host(_host_of(str(ev.get("dest_host") or "")), apps)
                if app:
                    dlp[app] += 1
        except Exception as exc:
            dlp_error = str(exc)[:160]
    else:
        dlp_error = "dlp_events_collection_unavailable"

    total = sum(c["total"] for c in per_app.values())
    return {
        "status": "ok" if total or dlp else "empty",
        "available": True,
        "apps_watched": apps,
        "per_app": {
            app: {**dict(c), "users": len(app_users[app]), "dlp": dlp.get(app, 0)}
            for app, c in per_app.items()
        },
        "dlp_only": {app: n for app, n in dlp.items() if app not in per_app},
        "dlp_error": dlp_error,
        "top_users": [(u, n, sorted(user_apps[u])) for u, n in users.most_common(TOP_USERS)],
        "distinct_users": len(users),
        "total": total,
    }


async def generate_genai_usage(
    *, tenant_id: str, from_ts: float, to_ts: float, fmt: str, manifest_note: str
) -> tuple[bytes, str]:
    data = await genai_query(tenant_id, from_ts, to_ts)
    status = data.get("status") or "failed"
    rows: list[list[Any]] = [
        ["section_status", status],
        ["tenant_scope", tenant_id],
        ["window_from", _iso(from_ts)],
        ["window_to", _iso(to_ts)],
        ["window_bound", "[from,to)"],
    ]
    banner = None
    extra: list[tuple[str, list[str], list[list[Any]]]] = []
    if not data.get("available"):
        rows += [["available", False], ["error", data.get("error") or "query_failed"]]
        banner = (
            "NOT CONFIGURED: decision log unavailable"
            if status == "not_configured"
            else f"FAILED: {data.get('error') or 'query failed'} — not a clean zero"
        )
    else:
        rows += [
            ["requests_to_genai_apps", data["total"]],
            ["distinct_users", data["distinct_users"]],
            ["apps_watched", ", ".join(data["apps_watched"])],
        ]
        if data.get("dlp_error"):
            rows.append(["dlp_lookup", f"failed: {data['dlp_error']}"])
        if status == "empty":
            banner = "EMPTY: 0 gen-AI requests in window (source OK)"
        app_rows = [
            [app, c.get("total", 0), c.get("users", 0), c.get("allow", 0), c.get("block", 0),
             c.get("rbi", 0), c.get("other", 0), c.get("dlp", 0)]
            for app, c in sorted(data["per_app"].items(), key=lambda kv: -kv[1].get("total", 0))
        ]
        app_rows += [[app, 0, 0, 0, 0, 0, 0, n] for app, n in sorted(data["dlp_only"].items())]
        extra.append((
            "By app",
            ["app", "requests", "users", "allow", "block", "open_safely_rbi", "other", "dlp_detections"],
            app_rows or [["none", 0, 0, 0, 0, 0, 0, 0]],
        ))
        extra.append((
            f"Top users (max {TOP_USERS})",
            ["user", "requests", "apps"],
            [[u, n, ", ".join(a)] for u, n, a in data["top_users"]] or [["none", 0, ""]],
        ))
    return _render(
        title="Gen-AI usage",
        fmt=fmt,
        headers=["metric", "value"],
        rows=rows,
        footer=f"{HONESTY_SPINE}{GENAI_HONESTY} {manifest_note}",
        extra_sections=extra,
        banner=banner,
    )
