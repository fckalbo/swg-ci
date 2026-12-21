"""CSV/HTML/PDF generators — 106 SHIP-WITH-FIXES honesty (S-2..S-5, S-9, S-10)."""

from __future__ import annotations

import csv
import html
import io
from collections import Counter
from datetime import UTC, datetime
from typing import Any

from .. import config, database
from ..csv_safe import csv_safe_row
from ..ai_pack import without_preview_or_exception
from ..classifier_utils import canonical_scan_path
from .catalog import HONESTY_SPINE
from .pdf_util import build_simple_pdf

FORMATS = ("csv", "html", "pdf")
STALE_SECONDS = 1800
KNOWN_SCAN_PATHS = frozenset(
    {
        "tap_stream",
        "tap",
        "sync",
        "async",
        "partner",
        "endpoint",
        "endpoint_justify",
        "engine_endpoint",
        "rbi_isolation",
        "rbi_overflow_degraded",
        "rbi_capacity_full",
    }
)


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(float(ts), tz=UTC).isoformat()


def _csv_rows(headers: list[str], rows: list[list[Any]]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["csv_schema_version", "1"])
    w.writerow(csv_safe_row(headers))
    for row in rows:
        w.writerow(csv_safe_row(row))
    return buf.getvalue()


def _html_table(
    title: str,
    headers: list[str],
    rows: list[list[Any]],
    footer: str,
    *,
    banner: str | None = None,
) -> str:
    th = "".join(f"<th>{html.escape(str(h))}</th>" for h in headers)
    body = []
    for row in rows:
        tds = "".join(f"<td>{html.escape(str(c))}</td>" for c in row)
        body.append(f"<tr>{tds}</tr>")
    note = f"<p><strong>{html.escape(banner)}</strong></p>" if banner else ""
    return (
        f"<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>"
        f"<title>{html.escape(title)}</title></head>"
        f"<body><h1>{html.escape(title)}</h1>{note}"
        f"<table border='1' cellpadding='4'><thead><tr>{th}</tr></thead>"
        f"<tbody>{''.join(body)}</tbody></table>"
        f"<p><small>{html.escape(footer)}</small></p></body></html>"
    )


def _render(
    *,
    title: str,
    fmt: str,
    headers: list[str],
    rows: list[list[Any]],
    footer: str,
    extra_sections: list[tuple[str, list[str], list[list[Any]]]] | None = None,
    banner: str | None = None,
) -> tuple[bytes, str]:
    fmt_l = (fmt or "csv").strip().lower()
    if fmt_l not in FORMATS:
        raise ValueError(f"invalid_format:{fmt_l}")
    sections: list[tuple[str, list[str], list[list[Any]]]] = [(title, headers, rows)]
    if extra_sections:
        sections.extend(extra_sections)
    if fmt_l == "html":
        body = _html_table(title, headers, rows, footer, banner=banner)
        if extra_sections:
            extra_html = []
            for st, hh, rr in extra_sections:
                th = "".join(f"<th>{html.escape(str(h))}</th>" for h in hh)
                trs = [
                    "<tr>" + "".join(f"<td>{html.escape(str(c))}</td>" for c in r) + "</tr>"
                    for r in rr
                ]
                extra_html.append(
                    f"<h2>{html.escape(st)}</h2>"
                    f"<table border='1' cellpadding='4'><thead><tr>{th}</tr></thead>"
                    f"<tbody>{''.join(trs) or '<tr><td>0 rows</td></tr>'}</tbody></table>"
                )
            body = body.replace("</body>", "".join(extra_html) + "</body>")
        return body.encode("utf-8"), "text/html"
    if fmt_l == "pdf":
        return (
            build_simple_pdf(title=title, sections=sections, footer=footer),
            "application/pdf",
        )
    if extra_sections:
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["csv_schema_version", "1"])
        if banner:
            w.writerow(csv_safe_row(["banner", banner]))
        for st, hh, rr in sections:
            w.writerow(csv_safe_row(["section", st]))
            w.writerow(csv_safe_row(hh))
            for r in rr:
                w.writerow(csv_safe_row(r))
            w.writerow([])
        return buf.getvalue().encode("utf-8"), "text/csv"
    return _csv_rows(headers, rows).encode("utf-8"), "text/csv"


def _window_bounds(from_ts: float, to_ts: float) -> dict[str, datetime]:
    # Half-open [from, to) to avoid double-count at boundaries (S-11)
    return {
        "$gte": datetime.fromtimestamp(from_ts, tz=UTC),
        "$lt": datetime.fromtimestamp(to_ts, tz=UTC),
    }


async def _visit_query(tenant: str, from_ts: float, to_ts: float) -> dict[str, Any]:
    coll = getattr(database, "mongo_collection", None)
    if coll is None:
        return {
            "status": "not_configured",
            "available": False,
            "error": "visit_collection_unavailable",
            "counts": {},
            "top_blocked": [],
        }
    q: dict[str, Any] = {
        "tenant_id": tenant,
        "timestamp": _window_bounds(from_ts, to_ts),
    }
    try:
        allow = int(await coll.count_documents({**q, "verdict": "allow"}))
        block = int(await coll.count_documents({**q, "verdict": {"$regex": "^block"}}))
        rbi = int(await coll.count_documents({**q, "verdict": "rbi"}))
        total = int(await coll.count_documents(q))
        other = max(0, total - allow - block - rbi)
        hosts: Counter[str] = Counter()
        # Prefer aggregation when available; fall back to capped cursor
        truncated = False
        try:
            pipeline = [
                {"$match": {**q, "verdict": {"$regex": "^block"}}},
                {
                    "$group": {
                        "_id": {
                            "$toLower": {
                                "$arrayElemAt": [
                                    {"$split": [{"$ifNull": ["$destination", "$url"]}, "/"]},
                                    0,
                                ]
                            }
                        },
                        "n": {"$sum": 1},
                    }
                },
                {"$sort": {"n": -1}},
                {"$limit": 25},
            ]
            async for doc in coll.aggregate(pipeline):
                host = str(doc.get("_id") or "").split(":")[0]
                if host.startswith("http"):
                    continue
                if host:
                    hosts[host] = int(doc.get("n") or 0)
        except Exception:
            cursor = coll.find({**q, "verdict": {"$regex": "^block"}}).limit(2000)
            n = 0
            async for doc in cursor:
                n += 1
                raw = str(doc.get("destination") or doc.get("url") or "")
                host = raw.replace("https://", "").replace("http://", "").split("/")[0].split(":")[0]
                if host:
                    hosts[host.lower()] += 1
            truncated = n >= 2000
        earliest = None
        try:
            first = await coll.find_one({"tenant_id": tenant}, sort=[("timestamp", 1)])
            if first and first.get("timestamp"):
                earliest = first["timestamp"]
                if isinstance(earliest, datetime):
                    earliest = earliest.astimezone(UTC).isoformat()
        except Exception:
            earliest = None
        status = "ok" if total else "empty"
        return {
            "status": status,
            "available": True,
            "counts": {
                "total": total,
                "allow": allow,
                "block": block,
                "rbi": rbi,
                "other": other,
            },
            "top_blocked": hosts.most_common(25),
            "truncated": truncated,
            "showing_top": min(25, len(hosts)),
            "cap_top": 25,
            "earliest_record_ts": earliest,
            "tenant_scope": tenant,
        }
    except Exception as exc:
        return {
            "status": "failed",
            "available": False,
            "error": str(exc)[:160],
            "counts": {},
            "top_blocked": [],
            "tenant_scope": tenant,
        }


async def generate_web_activity(
    *, tenant_id: str, from_ts: float, to_ts: float, fmt: str, manifest_note: str
) -> tuple[bytes, str]:
    data = await _visit_query(tenant_id, from_ts, to_ts)
    status = data.get("status") or ("ok" if data.get("available") else "failed")
    counts = data.get("counts") or {}
    top = data.get("top_blocked") or []
    headers = ["metric", "value"]
    rows: list[list[Any]] = [
        ["section_status", status],
        ["tenant_scope", data.get("tenant_scope") or tenant_id],
        ["window_from", _iso(from_ts)],
        ["window_to", _iso(to_ts)],
        ["window_bound", "[from,to)"],
    ]
    banner = None
    if status == "failed":
        rows.extend(
            [
                ["available", False],
                ["error", data.get("error") or "query_failed"],
                ["note", "LOOKUP FAILED — not a clean zero"],
            ]
        )
        banner = f"FAILED: {data.get('error') or 'visit query failed'}"
    elif status == "not_configured":
        rows.append(["error", data.get("error") or "not_configured"])
        banner = "NOT CONFIGURED: visit collection unavailable"
    else:
        rows.extend(
            [
                ["total", counts.get("total", 0)],
                ["allow", counts.get("allow", 0)],
                ["block", counts.get("block", 0)],
                ["rbi", counts.get("rbi", 0)],
                ["other", counts.get("other", 0)],
                ["truncated", bool(data.get("truncated"))],
                ["showing_top", data.get("showing_top")],
                ["cap_top", data.get("cap_top")],
                ["earliest_record_ts", data.get("earliest_record_ts") or ""],
            ]
        )
        if status == "empty":
            rows.append(["note", "empty: source reachable, 0 events in window"])
            banner = "EMPTY: 0 events in window (source OK)"
        for host, n in top:
            rows.append([f"top_blocked:{host}", n])
    footer = f"{HONESTY_SPINE} {manifest_note}"
    return _render(
        title="Web activity summary",
        fmt=fmt,
        headers=headers,
        rows=rows,
        footer=footer,
        banner=banner,
    )


async def generate_dlp(
    *, tenant_id: str, from_ts: float, to_ts: float, fmt: str, manifest_note: str
) -> tuple[bytes, str]:
    coll = getattr(database, "dlp_events_collection", None)
    if coll is None:
        return _render(
            title="DLP detections",
            fmt=fmt,
            headers=["metric", "value"],
            rows=[
                ["section_status", "not_configured"],
                ["error", "dlp_events_collection_unavailable"],
            ],
            footer=f"{HONESTY_SPINE} {manifest_note}",
            banner="NOT CONFIGURED: dlp_events unavailable",
        )

    win = _window_bounds(from_ts, to_ts)
    # S-3: $or timestamp|created_at — missing field does not raise
    q = {
        "tenant_id": tenant_id,
        "$or": [
            {"timestamp": win},
            {"created_at": win},
        ],
        # AI preview and exception rows are not detections (a preview hit changed nothing; an exception
        # is an admin's explicit allow).
        **without_preview_or_exception(),
    }
    channels: Counter[str] = Counter()
    by_path: Counter[str] = Counter()
    by_action: Counter[str] = Counter()
    by_rule: Counter[str] = Counter()
    isolation = 0
    total = 0
    truncated = False
    error: str | None = None
    try:
        cursor = coll.find(q).limit(5000)
        async for doc in cursor:
            total += 1
            if total >= 5000:
                truncated = True
            ch = doc.get("channel") or doc.get("source")
            channels[str(ch).lower() if ch else "unknown"] += 1
            sp = canonical_scan_path(str(doc.get("scan_path") or "unknown").strip() or "unknown")
            by_path[sp] += 1
            if sp.startswith("rbi_"):
                isolation += 1
            ra = str(doc.get("risk_action") or doc.get("action") or "unknown")
            by_action[ra] += 1
            rule = str(doc.get("triggered_rule") or doc.get("rule_id") or "unknown")
            by_rule[rule] += 1
    except Exception as exc:
        error = str(exc)[:160]

    if error:
        return _render(
            title="DLP detections",
            fmt=fmt,
            headers=["metric", "value"],
            rows=[
                ["section_status", "failed"],
                ["error", error],
                ["note", "LOOKUP FAILED — not a clean zero"],
            ],
            footer=f"{HONESTY_SPINE} {manifest_note}",
            banner=f"FAILED: {error}",
        )

    # S-9: footer from per-event scan_path mix
    path_sentences: list[str] = []
    for sp, n in by_path.most_common():
        if sp == "tap_stream":
            path_sentences.append(f"{sp}×{n}: detect-and-alert, never prevented")
        elif sp.startswith("rbi_"):
            path_sentences.append(f"{sp}×{n}: isolation path (not inline DLP prevent)")
        elif sp in KNOWN_SCAN_PATHS or sp == "unknown":
            path_sentences.append(f"{sp}×{n}: action_per_event (not a prevent claim)")
        else:
            path_sentences.append(f"{sp}×{n}: recorded path")
    honesty = (
        "Per-event scan_path breakdown. "
        + ("; ".join(path_sentences) if path_sentences else "No events.")
    )

    status = "empty" if total == 0 else "ok"
    rows: list[list[Any]] = [
        ["section_status", status],
        ["tenant_scope", tenant_id],
        ["window_from", _iso(from_ts)],
        ["window_to", _iso(to_ts)],
        ["total_events", total],
        ["truncated", truncated],
        ["cap", 5000],
        ["isolation_rbi_events", isolation],
    ]
    for sp, n in by_path.most_common():
        rows.append([f"scan_path:{sp}", n])
    for ra, n in by_action.most_common(15):
        rows.append([f"risk_action:{ra}", n])
    for rule, n in by_rule.most_common(15):
        rows.append([f"triggered_rule:{rule}", n])
    for ch, n in channels.most_common():
        rows.append([f"channel:{ch}", n])
    if status == "empty":
        rows.append(["note", "empty: source reachable, 0 events in window"])
    banner = "EMPTY: 0 DLP events in window" if status == "empty" else None
    footer = f"{HONESTY_SPINE} {honesty} {manifest_note}"
    return _render(
        title="DLP detections",
        fmt=fmt,
        headers=["metric", "value"],
        rows=rows,
        footer=footer,
        banner=banner,
    )


def _as_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


async def generate_fleet(
    *, tenant_id: str, from_ts: float, to_ts: float, fmt: str, manifest_note: str
) -> tuple[bytes, str]:
    """Point-in-time snapshot — period recorded for schedule identity only."""
    _ = (from_ts, to_ts)
    snap_at = datetime.now(UTC).isoformat()
    items: list[dict[str, Any]] = []
    fetch_error: str | None = None
    try:
        from ..pilot import store as pilot_store

        items = await pilot_store.list_endpoints(tenant_id=tenant_id, status="live")
    except Exception as exc:
        fetch_error = str(exc)[:160]
        items = []

    if fetch_error:
        return _render(
            title="Fleet readiness",
            fmt=fmt,
            headers=["metric", "value"],
            rows=[
                ["section_status", "failed"],
                ["error", fetch_error],
                ["note", "LOOKUP FAILED — not a clean zero"],
            ],
            footer=f"{HONESTY_SPINE} Point-in-time fleet snapshot. {manifest_note}",
            banner=f"FAILED: {fetch_error}",
        )

    now = datetime.now(UTC)
    headers = [
        "device_id",
        "hostname",
        "status",
        "last_heartbeat",
        "stale",
        "stale_threshold_s",
        "agent_version_reported",
        "ca_trusted_reported",
        "ca_fingerprint_reported",
        "proxy_mode_reported",
        "agent_version_desired",
        "ca_fingerprint_desired",
        "proxy_mode_desired",
    ]
    rows: list[list[Any]] = []
    stale_count = 0
    never_seen = 0
    for row in items:
        hb = row.get("last_heartbeat")
        stale = False
        hb_s = ""
        if isinstance(hb, datetime):
            age = (now - _as_utc(hb)).total_seconds()
            stale = age > STALE_SECONDS
            hb_s = _as_utc(hb).isoformat()
        elif hb:
            # try parse ISO string
            try:
                parsed = datetime.fromisoformat(str(hb).replace("Z", "+00:00"))
                age = (now - _as_utc(parsed)).total_seconds()
                stale = age > STALE_SECONDS
                hb_s = _as_utc(parsed).isoformat()
            except Exception:
                hb_s = str(hb)
                stale = True
                never_seen += 1
        else:
            stale = True
            never_seen += 1
        if stale:
            stale_count += 1
        desired = row.get("desired") if isinstance(row.get("desired"), dict) else {}
        heartbeat = row.get("heartbeat") if isinstance(row.get("heartbeat"), dict) else {}
        reported = heartbeat or row
        ca_trusted = reported.get("ca_trusted")
        if ca_trusted is None:
            ca_trusted = row.get("ca_trusted")
        # S-4: never mask False with or-chain to fingerprint
        ca_fp = reported.get("ca_fingerprint") or row.get("ca_fingerprint") or ""
        rows.append(
            [
                row.get("device_id") or row.get("_id") or "",
                row.get("hostname") or "",
                row.get("status") or "live",
                hb_s,
                stale,
                STALE_SECONDS,
                reported.get("agent_version") or row.get("agent_version") or row.get("version") or "",
                ca_trusted if ca_trusted is not None else "",
                ca_fp,
                reported.get("proxy_mode") or row.get("proxy_mode") or "",
                desired.get("agent_version") or "",
                desired.get("ca_fingerprint") or "",
                desired.get("proxy_mode") or "",
            ]
        )

    status = "empty" if not items else "ok"
    summary_rows: list[list[Any]] = [
        ["section_status", status],
        ["snapshot_at", snap_at],
        ["enrolled_live", len(items)],
        ["stale_heartbeats", stale_count],
        ["never_seen_or_unparsed_hb", never_seen],
        ["stale_threshold_s", STALE_SECONDS],
        ["point_in_time", True],
        ["note", f"State at {snap_at} — not a DEM time series; period does not filter devices"],
    ]
    if status == "empty":
        summary_rows.append(["note2", "empty: registry reachable, 0 live endpoints"])
    footer = f"{HONESTY_SPINE} Point-in-time fleet snapshot. {manifest_note}"
    device_rows = rows or [["(none)", "", "", "", "", "", "", "", "", "", "", "", ""]]
    return _render(
        title="Fleet readiness",
        fmt=fmt,
        headers=["metric", "value"],
        rows=summary_rows,
        footer=footer,
        banner="EMPTY: 0 live endpoints" if status == "empty" else None,
        extra_sections=[("Devices", headers, device_rows)],
    )


async def generate_ops_brief(
    *,
    tenant_id: str,
    from_ts: float,
    to_ts: float,
    fmt: str,
    manifest_note: str,
    retention_days: int | None = None,
) -> tuple[bytes, str]:
    """Compose Ops brief from reusable sections (106 merge) — HTML/PDF only."""
    from .sections import OPS_BRIEF_SECTIONS_V1, run_sections

    if retention_days is None:
        from ..retention_settings import activity_days_for_reads

        retention_days = await activity_days_for_reads()
    retention = int(retention_days)
    blocks = await run_sections(
        OPS_BRIEF_SECTIONS_V1,
        tenant_id=tenant_id,
        from_ts=from_ts,
        to_ts=to_ts,
        retention_days=retention,
    )
    # S-2: any failed section → banner; do not look like a clean pack
    failed = [b for b in blocks if b.get("status") == "failed"]
    banner = None
    if failed:
        banner = (
            "FAILED SECTIONS: "
            + ", ".join(f"{b.get('section_id')}({b.get('reason')})" for b in failed)
        )
    manifest_rows = [
        ["section_id", "title", "status", "reason"],
        *[
            [
                b.get("section_id"),
                b.get("title"),
                b.get("status"),
                b.get("reason") or "",
            ]
            for b in blocks
        ],
    ]
    extra: list[tuple[str, list[str], list[list[Any]]]] = [
        ("Section manifest", manifest_rows[0], manifest_rows[1:]),
    ]
    for b in blocks:
        title = f"{b.get('title')} [{b.get('status')}]"
        headers = list(b.get("headers") or ["metric", "value"])
        rows = list(b.get("rows") or [])
        if b.get("honesty"):
            rows = rows + [["honesty", b["honesty"]]]
        if b.get("capped"):
            rows = rows + [
                ["capped", True],
                ["showing", b.get("showing")],
                ["cap", b.get("cap")],
            ]
        extra.append((title, headers, rows))
        if b.get("extra_rows"):
            extra.append(
                (
                    f"{b.get('title')} — events",
                    list(b.get("extra_headers") or ["col"]),
                    list(b["extra_rows"]),
                )
            )
    footer = (
        f"{HONESTY_SPINE} Ops brief — product-area coverage with per-section status. "
        f"{manifest_note}"
    )
    return _render(
        title="Amastan Ops brief",
        fmt=fmt,
        headers=["metric", "value"],
        rows=[
            ["report_id", "ops_brief"],
            ["sections", len(blocks)],
            ["failed_sections", len(failed)],
            [
                "cover",
                "Summary for people. Auditor ZIP = Audit evidence. Machine feed = Log export.",
            ],
        ],
        footer=footer,
        extra_sections=extra,
        banner=banner,
    )
