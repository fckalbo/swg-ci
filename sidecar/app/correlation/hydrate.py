"""PR18+PR21+R27-A: hydrate investigation case detail with DLP/RBI/email links (read-only).

Does not create a second case store. Does not claim CRM/EDR/mail gateway.
Road_27 slice A: per-source status is populated|empty|not_configured (no new joins).
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlparse

from .. import config, database
from ..dlp import cases as dlp_cases
from ..rbi_service import serialize_rbi_session
from . import email_pack, store

# Road_27 / merge-87 honesty vocabulary (primary status on each source row).
SOURCE_STATUS_POPULATED = "populated"
SOURCE_STATUS_EMPTY = "empty"
SOURCE_STATUS_NOT_CONFIGURED = "not_configured"
SOURCE_STATUS_DEGRADED = "degraded"  # SaaS Data Posture only (113)
ALLOWED_SOURCE_STATUSES = frozenset(
    {
        SOURCE_STATUS_POPULATED,
        SOURCE_STATUS_EMPTY,
        SOURCE_STATUS_NOT_CONFIGURED,
        SOURCE_STATUS_DEGRADED,
    }
)


def _host_from_url(url: str | None) -> str | None:
    if not url:
        return None
    raw = str(url).strip()
    if not raw:
        return None
    if "://" not in raw:
        raw = "https://" + raw
    try:
        h = (urlparse(raw).hostname or "").strip().lower().rstrip(".")
    except Exception:
        return None
    return h or None


def _evidence_mode(entries: list[Any], *, joined: bool = False) -> str | None:
    """Preserve live|seed|joined detail under primary populated status."""
    if not entries and not joined:
        return None
    types = {str(e.get("source_type") or "") for e in entries if isinstance(e, dict)}
    if "live" in types:
        return "live"
    if "seed" in types:
        return "seed"
    if joined or entries:
        return "joined"
    return None


def _primary_source_status(
    entries: list[Any],
    *,
    joined: bool = False,
    pack_configured: bool,
) -> str:
    """populated | empty | not_configured — fail closed to not_configured when pack off."""
    if entries or joined:
        return SOURCE_STATUS_POPULATED
    if pack_configured:
        return SOURCE_STATUS_EMPTY
    return SOURCE_STATUS_NOT_CONFIGURED


def _dlp_pack_configured() -> bool:
    """DLP soft-join path ready when DLP is enabled on this appliance (tap or worker)."""
    return bool(getattr(config, "DLP_ENABLED", False))


def _rbi_pack_configured() -> bool:
    """RBI soft-join ready when Goblin hop is configured."""
    from ..rbi import engine as rbi_engine

    return rbi_engine.hop_client() is not None


def _cross_source_links(
    *,
    hosts: set[str],
    qnames: set[str],
    proxy_n: int,
    dns_n: int,
    dlp_n: int,
    rbi_n: int,
    email_n: int,
    email_hosts: set[str],
) -> list[dict[str, Any]]:
    """Read-only chips — no new joins; overlap of already-hydrated hosts/qnames."""
    chips: list[dict[str, Any]] = []
    shared = hosts & qnames
    if proxy_n and dns_n and shared:
        chips.append(
            {
                "id": "proxy-dns",
                "label": "Proxy ↔ DNS",
                "hosts": sorted(shared)[:5],
                "detail": "Same host appears in proxy and DNS timeline for this trace_id.",
            }
        )
    if email_n and email_hosts and (email_hosts & hosts or email_hosts & qnames):
        chips.append(
            {
                "id": "email-browse",
                "label": "Email ↔ browse",
                "hosts": sorted(email_hosts & (hosts | qnames))[:5],
                "detail": "Email link host overlaps case hosts/qnames (correlator join).",
            }
        )
    if dlp_n and proxy_n:
        chips.append(
            {
                "id": "proxy-dlp",
                "label": "Proxy ↔ DLP",
                "detail": "DLP soft-join or timeline present alongside proxy events.",
            }
        )
    if rbi_n and (proxy_n or hosts):
        chips.append(
            {
                "id": "proxy-rbi",
                "label": "Proxy ↔ RBI",
                "detail": "Goblin hop RBI soft-joined by host — safety net, not SaaS CASB.",
            }
        )
    return chips


async def hydrate_case_detail(doc: dict[str, Any]) -> dict[str, Any]:
    """Return serialize_case(doc) plus dlp_workflow + rbi_sessions soft joins."""
    base = store.serialize_case(doc) or {}
    tenant = str(doc.get("tenant_id") or "global").strip() or "global"
    trace_id = str(doc.get("trace_id") or "").strip()
    person = (doc.get("person") or "").strip() or None
    hosts = {str(h).strip().lower().rstrip(".") for h in (doc.get("hosts") or []) if h}
    qnames = {str(q).strip().lower().rstrip(".") for q in (doc.get("qnames") or []) if q}
    # Also collect hosts from timeline (RBI markers may already be there)
    for e in doc.get("timeline") or []:
        if e.get("host"):
            hosts.add(str(e.get("host")).strip().lower().rstrip("."))
        if e.get("qname"):
            qnames.add(str(e.get("qname")).strip().lower().rstrip("."))
        if e.get("kasm_id") or (isinstance(e.get("extra"), dict) and e["extra"].get("kasm_id")):
            pass

    # --- DLP workflow (dlp_cases by correlation_id = trace_id and dlp_event_ids) ---
    workflows: list[dict[str, Any]] = []
    seen_corr: set[str] = set()
    corr_keys = [trace_id] if trace_id else []
    for eid in doc.get("dlp_event_ids") or []:
        # correlation often equals investigation trace when poll used correlation_id
        if eid and str(eid) not in corr_keys:
            corr_keys.append(str(eid))
    for corr in corr_keys:
        if not corr or corr in seen_corr:
            continue
        seen_corr.add(corr)
        raw = await dlp_cases.get_case_for_correlation(tenant, corr)
        if raw:
            workflows.append(dlp_cases.serialize_case(raw))
    # If no workflow rows, still expose honesty placeholder when dlp timeline exists
    dlp_timeline = (base.get("timeline_by_source") or {}).get("dlp") or []
    base["dlp_workflow"] = workflows
    base["dlp_workflow_honesty"] = (
        "DLP Compliance workflow (dlp_cases) linked by correlation_id — "
        "read-only hydrate. Distinct from this investigation case; not a CRM."
        if workflows or dlp_timeline
        else (
            "No dlp_cases workflow row linked yet — DLP ledger may still appear "
            "in the DLP timeline tab via correlator poll."
        )
    )

    # --- RBI sessions soft join by host (+ optional person) within 7d ---
    rbi_out: list[dict[str, Any]] = []
    coll = getattr(database, "rbi_sessions_collection", None)
    if coll is not None and hosts:
        since = datetime.now(UTC) - timedelta(days=7)
        cursor = coll.find({"tenant_id": tenant, "created_at": {"$gte": since}}).sort(
            "created_at", -1
        ).limit(50)
        async for row in cursor:
            th = _host_from_url(row.get("target_url"))
            if not th:
                continue
            matched = th in hosts or any(th.endswith("." + h) or h.endswith("." + th) for h in hosts)
            if not matched:
                continue
            req = (row.get("requester_user_id") or "").strip()
            if person and req and person.lower() not in req.lower() and req.lower() not in person.lower():
                # soft: still include host-only matches but mark
                ser = serialize_rbi_session(row)
                ser["join"] = "host_only"
            else:
                ser = serialize_rbi_session(row)
                ser["join"] = "host_person" if person else "host"
            rbi_out.append(ser)
            if len(rbi_out) >= 10:
                break

    # Also surface RBI markers already on timeline
    timeline_rbi = [
        e
        for e in (base.get("timeline") or [])
        if str(e.get("kind") or "").startswith("proxy.rbi") or e.get("kasm_id")
    ]
    base["rbi_sessions"] = rbi_out
    base["rbi_timeline"] = timeline_rbi
    base["rbi_honesty"] = (
        "Goblin hop RBI sessions soft-joined by host (and person when known). "
        "Goblin hop is the safety net — not full SaaS API CASB; not laptop AV/EDR."
        if rbi_out or timeline_rbi
        else "No RBI sessions soft-joined for this case hosts yet."
    )

    # --- PR21 email_refs (correlator join) + mail-pack honesty ---
    refs = list(base.get("email_refs") or [])
    email_timeline = (base.get("timeline_by_source") or {}).get("email") or []
    pack = await email_pack.mail_pack_status()
    emitter = (pack.get("emitter") or {}) if isinstance(pack.get("emitter"), dict) else {}
    # Prefer emitter counters when present (PR25 honesty: received N, correlated M).
    received = int(emitter.get("event_count_received") or emitter.get("event_count") or 0)
    correlated = int(emitter.get("event_count_correlated") or 0)
    # Re-read full emitter payload for accurate counters (mail_pack embeds a subset).
    try:
        from ..integrations import email_emitter as _ee

        em_full = await _ee.status_payload()
        received = int(em_full.get("event_count_received") or em_full.get("event_count") or received)
        correlated = int(em_full.get("event_count_correlated") or correlated)
        emitter = {
            "status": em_full.get("status"),
            "detail": em_full.get("detail"),
            "last_event_at": em_full.get("last_event_at"),
            "event_count": em_full.get("event_count"),
            "event_count_received": received,
            "event_count_correlated": correlated,
            "source_label": em_full.get("source_label"),
            "configured": em_full.get("configured"),
            "accepted": em_full.get("accepted"),
        }
    except Exception:
        pass

    base["email_refs"] = refs
    base["email_timeline"] = email_timeline
    base["email_pack"] = pack
    base["email_honesty"] = pack.get("honesty") or store.EMAIL_HONESTY
    email_hosts: set[str] = set()
    for ref in refs:
        if isinstance(ref, dict):
            h = _host_from_url(ref.get("link_url"))
            if h:
                email_hosts.add(h)
    for e in email_timeline:
        if isinstance(e, dict):
            if e.get("host"):
                email_hosts.add(str(e.get("host")).strip().lower().rstrip("."))
            h = _host_from_url(e.get("link_url"))
            if h:
                email_hosts.add(h)

    # One Story email strip readiness = PR25 external emitter (not mail-pack knobs alone).
    # Knobs-only without an accepted emitter stays not_configured on the source row.
    email_emitter_on = bool(emitter.get("configured"))

    if refs or email_timeline:
        base["email_status"] = "populated"
        base["email_detail"] = (
            f"{len(refs)} email_ref(s) on this case"
            + (
                "; external emitter still not_configured (seed/join path only)."
                if not email_emitter_on
                else "."
            )
        )
    elif not email_emitter_on:
        base["email_status"] = "not_configured"
        base["email_detail"] = (
            (emitter.get("detail") if isinstance(emitter, dict) else None)
            or pack.get("detail")
            or "Email emitter not_configured — accept an external mailer source."
        )
    else:
        # Emitter accepted — empty for this case; never say "no email" when received>0.
        base["email_status"] = "empty"
        base["email_detail"] = (
            f"Email source accepted — received={received}, correlated={correlated} "
            f"(this case has 0 joined refs). Not a mail gateway."
        )

    # --- R27-A one-screen source strip (no new joins — status from existing fields) ---
    proxy_e = list((base.get("timeline_by_source") or {}).get("proxy") or [])
    dns_e = list((base.get("timeline_by_source") or {}).get("dns") or [])
    av_e = list((base.get("timeline_by_source") or {}).get("av") or [])
    dlp_e = list((base.get("timeline_by_source") or {}).get("dlp") or [])
    email_e = list(email_timeline)
    rbi_e = list(base.get("rbi_timeline") or [])

    # Gateway-native sources are always "configured" when correlator is on.
    gateway_on = bool(getattr(config, "FF_CORRELATOR_ENABLED", False))
    dlp_on = _dlp_pack_configured()
    rbi_on = _rbi_pack_configured()
    email_on = email_emitter_on

    def _row(
        sid: str,
        label: str,
        entries: list[Any],
        *,
        joined: bool = False,
        pack_configured: bool,
        count: int | None = None,
        extra: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        status = _primary_source_status(entries, joined=joined, pack_configured=pack_configured)
        mode = _evidence_mode(entries, joined=joined)
        row: dict[str, Any] = {
            "id": sid,
            "label": label,
            "status": status,
            "count": count if count is not None else len(entries),
            "pack_configured": pack_configured,
        }
        if mode:
            row["evidence"] = mode  # live|seed|joined under populated
        if extra:
            row.update(extra)
        return row

    # --- SaaS Data Posture soft-join by person UPN (read-only; never casb decide) ---
    saas_findings: list[dict[str, Any]] = []
    saas_on = bool(getattr(config, "FF_SAAS_POSTURE", False))
    saas_state = "not_configured"
    if saas_on and person:
        try:
            from ..saas_posture import connector as saas_conn
            from ..saas_posture import store as saas_store

            st = await saas_conn.status_payload(tenant)
            saas_state = str(st.get("state") or "not_configured")
            if saas_state in ("connected", "degraded"):
                saas_findings = await saas_store.list_findings(
                    tenant, status="open", owner_upn=person.lower(), limit=20
                )
        except Exception:
            saas_findings = []
            saas_state = "degraded"
    elif saas_on:
        try:
            from ..saas_posture import connector as saas_conn

            st = await saas_conn.status_payload(tenant)
            saas_state = str(st.get("state") or "not_configured")
        except Exception:
            saas_state = "degraded"

    base["saas_posture_findings"] = saas_findings
    base["saas_posture_honesty"] = (
        "SaaS Data Posture soft-joined by owner UPN — read-only Graph findings. "
        "Not CASB-lite, not full SaaS API CASB, not Purview, not remediation."
    )

    sources = [
        _row("proxy", "Proxy", proxy_e, pack_configured=gateway_on),
        _row("dns", "DNS", dns_e, pack_configured=gateway_on),
        _row("av", "AV", av_e, pack_configured=gateway_on),
        _row(
            "dlp",
            "DLP",
            dlp_e,
            joined=bool(workflows),
            pack_configured=dlp_on,
            count=len(dlp_e) + len(workflows),
        ),
        _row(
            "rbi",
            "RBI",
            rbi_e,
            joined=bool(rbi_out),
            pack_configured=rbi_on,
            count=len(rbi_out) + len(timeline_rbi),
        ),
        _row(
            "email",
            "Email",
            email_e,
            joined=bool(refs),
            pack_configured=email_on,
            count=len(refs),
            extra={
                "detail": base.get("email_detail"),
                "received": received,
                "correlated": correlated,
            },
        ),
    ]

    # Posture source: allow degraded when connector unhealthy but FF on
    if not saas_on:
        saas_row = {
            "id": "saas_posture",
            "label": "SaaS Data Posture",
            "status": SOURCE_STATUS_NOT_CONFIGURED,
            "count": 0,
            "pack_configured": False,
            "detail": "FF_SAAS_POSTURE off",
        }
    elif saas_state in ("error", "degraded"):
        saas_row = {
            "id": "saas_posture",
            "label": "SaaS Data Posture",
            "status": SOURCE_STATUS_DEGRADED,
            "count": len(saas_findings),
            "pack_configured": True,
            "detail": f"connector state={saas_state}",
        }
    elif saas_findings:
        saas_row = {
            "id": "saas_posture",
            "label": "SaaS Data Posture",
            "status": SOURCE_STATUS_POPULATED,
            "count": len(saas_findings),
            "pack_configured": True,
            "evidence": "joined",
        }
    elif saas_state == "connected":
        saas_row = {
            "id": "saas_posture",
            "label": "SaaS Data Posture",
            "status": SOURCE_STATUS_EMPTY,
            "count": 0,
            "pack_configured": True,
            "detail": "No open findings for this person UPN",
        }
    else:
        saas_row = {
            "id": "saas_posture",
            "label": "SaaS Data Posture",
            "status": SOURCE_STATUS_NOT_CONFIGURED,
            "count": 0,
            "pack_configured": False,
            "detail": f"connector state={saas_state}",
        }
    sources.append(saas_row)

    links = _cross_source_links(
        hosts=hosts,
        qnames=qnames,
        proxy_n=len(proxy_e),
        dns_n=len(dns_e),
        dlp_n=len(dlp_e) + len(workflows),
        rbi_n=len(rbi_out) + len(timeline_rbi),
        email_n=len(refs) + len(email_e),
        email_hosts=email_hosts,
    )

    source_status = {s["id"]: s["status"] for s in sources}
    # Lab-completable polish (R-LC-A): fixed honesty banner + source page hrefs (UI chips).
    honesty_banner = (
        "Gateway event correlation by trace_id — not EDR, not SIEM, not CRM."
    )
    source_hrefs = {
        "proxy": "/traffic",
        "dns": "/security/dns",
        "av": "/security/antivirus",
        "dlp": "/compliance/dlp",
        "rbi": "/tools/rbi",
        "email": "/integrations/email",
        "saas_posture": "/security/saas-posture",
    }
    for s in sources:
        if isinstance(s, dict) and s.get("id") in source_hrefs:
            s["href"] = source_hrefs[s["id"]]
    base["source_status"] = source_status
    base["one_screen"] = {
        "title": "One Story incident view",
        "honesty": honesty_banner,
        "honesty_detail": (
            "Each source is populated, empty, or not_configured. "
            "Does not replace endpoint EDR or central SIEM. Not a complete SOC. "
            "Not a single pane of glass."
        ),
        "sources": sources,
        "links": links,
        "source_status": source_status,
        "source_hrefs": source_hrefs,
    }

    # Keep lab polish assembly id; auto-open metadata rides on the case doc (107 #5).
    base["assembly"] = doc.get("assembly") or "v1-lc-a"
    if base.get("auto_opened"):
        honesty_banner = (
            honesty_banner
            + f" Auto-opened for principal ({base.get('person_principal') or base.get('person') or 'unknown'})"
            + (f" on {base.get('auto_open_reason')}." if base.get("auto_open_reason") else ".")
        )
        base["one_screen"]["honesty"] = honesty_banner
    base["honesty"] = honesty_banner
    base["claims"] = {
        "crm": False,
        "edr": False,
        "siem": False,
        "complete_soc": False,
        "single_pane_of_glass": False,
        "mail_gateway": False,
        "on_box_mail_server": False,
        "full_saas_api_casb": False,
        "purview_replacement": False,
    }
    return base
