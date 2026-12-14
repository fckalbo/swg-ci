"""Read-only honesty catalog + Readiness Doctor sensor matrix (PR10/PR12)."""

from __future__ import annotations

import json
import time
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends

from .. import config
from ..auth import Identity, require_role

router = APIRouter(prefix="/api/v1", tags=["honesty-pr10"])


def _pilot_http_detail() -> str:
    """True for the running PILOT_HTTP_STRICT and valve list. Never claims device control is TLS-only (Q5)."""
    unverified = " The agent does not yet verify the :8010 answer (F-002, agent side)."
    if config.PILOT_HTTP_STRICT:
        text = (
            "Agent control plane is HTTPS DATA :8443. Plain HTTP :8010 stays for enrolment and "
            "serves enrolment, /health and a bootstrap answer only (PILOT_HTTP_STRICT on, the default)"
        )
        valves = len(getattr(config, "PILOT_HTTP_VALVE_DEVICES", ()) or ())
        if valves:
            text += f"; {valves} device(s) on PILOT_HTTP_VALVE_DEVICES still use the full device API on :8010"
        return text + "." + unverified
    return (
        "Agent control plane is HTTPS DATA :8443. PILOT_HTTP_STRICT is off (break-glass): plain "
        "HTTP :8010 also accepts device calls (heartbeat, desired state, DLP, software), and serves "
        "enrolment and /health." + unverified
    )


def _locks() -> list[dict[str, Any]]:
    return [
        {
            "id": "scan_fail_mode",
            "ok": (config.SCAN_FAIL_MODE or "").lower() != "block",
            "detail": f"SCAN_FAIL_MODE={config.SCAN_FAIL_MODE!r} (Community must not default block)",
        },
        {
            "id": "no_8010_tls_claim",
            "ok": True,
            "detail": _pilot_http_detail(),
        },
        {
            "id": "no_headscale",
            "ok": True,
            "detail": "Headscale / WireGuard not in this pack — later gated agent PR",
        },
        {
            "id": "tray_notify_deferred",
            "ok": True,
            "detail": "Optional tray notify.event is a separate gated agent PR — not shipped in PR10",
        },
        {
            "id": "ready_independent_of_sensors",
            "ok": True,
            "detail": "/ready does not gate on ClamAV, Blocky, Pomerium, or OPA",
        },
        {
            "id": "windows_frozen_baseline",
            "ok": True,
            "detail": "No PAC / labDirectProxy; proxy_mode=direct; tray IPC only; no :8010 TLS",
        },
        {
            "id": "flags",
            "ok": True,
            "detail": {
                "FF_FILE_SCAN_ENABLED": bool(config.FF_FILE_SCAN_ENABLED),
                "FF_DNS_BLOCKING_ENABLED": bool(config.FF_DNS_BLOCKING_ENABLED),
                "FF_CORRELATOR_ENABLED": bool(config.FF_CORRELATOR_ENABLED),
                "FF_ZTNA_ENABLED": bool(config.FF_ZTNA_ENABLED),
                "FF_OPA_ENABLED": bool(config.FF_OPA_ENABLED),
                "FF_CASB_ENABLED": bool(config.FF_CASB_ENABLED),
                "FF_CASB_AI_SAFE": bool(config.FF_CASB_AI_SAFE),
                "FF_SAAS_POSTURE": bool(getattr(config, "FF_SAAS_POSTURE", False)),
                "FF_DLP_QUEUE": bool(getattr(config, "FF_DLP_QUEUE", False)),
                "FF_PHISH_WARN_ENABLED": bool(getattr(config, "FF_PHISH_WARN_ENABLED", False)),
            },
        },
    ]


def _sensor_row(
    *,
    sensor_id: str,
    status: str,
    detail: str,
    ff_enabled: bool | None = None,
) -> dict[str, Any]:
    return {
        "id": sensor_id,
        "status": status,
        "detail": detail,
        **({"ff_enabled": ff_enabled} if ff_enabled is not None else {}),
    }


ISOLATION_MAX_AGE_S = 1800  # 2 x the guard's 900 s self-check interval
ISOLATION_MAX_FUTURE_S = 300


def _now() -> float:
    return time.time()


def _beat_counts(beat: dict[str, Any]) -> tuple[int, int] | None:
    """(workers, serving) from a heartbeat, or None when they are missing or cannot be true."""
    workers, serving = beat.get("workers"), beat.get("serving")
    if type(workers) is not int or type(serving) is not int:  # bool is not a count
        return None
    if not 1 <= workers <= 64 or not 0 <= serving <= workers:
        return None
    return workers, serving


AI_GUARD_CATALOGUE_DOWN = (
    "AI guard is off: the AI tool catalogue could not be loaded. AI tools are not being checked."
)


async def _read_beat() -> dict[str, Any] | None:
    """The guard heartbeat when it is present and believable, else None. Never raises."""
    try:
        from .. import database
        from ..ai_pack.internal_routes import HEARTBEAT_KEY
        from ..redis_call import redis_call

        raw = await redis_call(database.redis_client.get, HEARTBEAT_KEY)
        if raw:
            if isinstance(raw, bytes):
                raw = raw.decode("utf-8")
            data = json.loads(raw)
            if (
                isinstance(data, dict)
                and isinstance(data.get("isolation"), dict)
                and _beat_counts(data) is not None
            ):
                return data
    except Exception:  # noqa: BLE001
        pass
    return None


async def _ai_guard_rows() -> list[dict[str, Any]]:
    """The AI guard rows: health and isolation from the heartbeat, then Envoy's view, the policy, the leak drill,
    the event record and the fail-open gap. Absent unless the AI guard is available. Never raises."""
    from ..ai_pack import gate

    try:
        if not gate.ai_guard_available():
            return []
    except Exception:  # noqa: BLE001
        return []
    rows = await _ai_guard_beat_rows()
    try:
        rows.extend(await _ai_guard_more_rows())
    except Exception:  # noqa: BLE001 - the extra rows never take the doctor down
        pass
    return rows


async def _ai_guard_beat_rows() -> list[dict[str, Any]]:
    """Two rows from the guard heartbeat; absent unless the AI guard is available. Never raises.

    With the module on but the catalogue unloadable, the Envoy render leaves the guard off the path
    (stack-prepare, R51): the health row is then down whatever the heartbeat says (M1)."""
    from ..ai_pack import catalogue, gate

    try:
        if not gate.ai_guard_available():
            return []
    except Exception:  # noqa: BLE001
        return []

    try:
        catalogue.load_catalogue()
        catalogue_ok = True
    except Exception:  # noqa: BLE001
        catalogue_ok = False
    catalogue_down = _sensor_row(sensor_id="ai_guard_health", status="down", detail=AI_GUARD_CATALOGUE_DOWN)

    beat = await _read_beat()

    if beat is None:
        return [
            catalogue_down if not catalogue_ok else _sensor_row(
                sensor_id="ai_guard_health",
                status="down",
                detail="AI guard is not running. AI tools are not being checked.",
            ),
            _sensor_row(
                sensor_id="ai_guard_isolation",
                status="unknown",
                detail="AI guard isolation is unknown: no heartbeat.",
            ),
        ]

    workers, serving = _beat_counts(beat)
    if serving == workers:
        health = _sensor_row(sensor_id="ai_guard_health", status="ok", detail="AI guard is running.")
    elif serving > 0:
        health = _sensor_row(
            sensor_id="ai_guard_health",
            status="degraded",
            detail=f"AI guard is running with {serving} of {workers} workers.",
        )
    else:
        health = _sensor_row(
            sensor_id="ai_guard_health",
            status="down",
            detail="AI guard is not running. AI tools are not being checked.",
        )
    iso = beat["isolation"]
    try:
        checked_at = float(iso.get("checked_at") or 0)
        failures = [str(f)[:256] for f in (iso.get("failures") or [])]
        ok = iso.get("ok") is True
        now = _now()
        if checked_at <= 0 or failures == ["not_checked"]:
            row = _sensor_row(
                sensor_id="ai_guard_isolation",
                status="unknown",
                detail="AI guard isolation not checked yet.",
            )
        elif now - checked_at > ISOLATION_MAX_AGE_S or checked_at - now > ISOLATION_MAX_FUTURE_S:
            row = _sensor_row(
                sensor_id="ai_guard_isolation",
                status="unknown",
                detail="AI guard isolation check is out of date.",
            )
        elif ok and not failures:
            when = datetime.fromtimestamp(checked_at, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            row = _sensor_row(
                sensor_id="ai_guard_isolation",
                status="ok",
                detail=f"AI guard cannot reach the internet: verified at {when}.",
            )
        else:
            row = _sensor_row(
                sensor_id="ai_guard_isolation",
                status="fail",
                detail=f"AI guard isolation check failed: {', '.join(failures) or 'unspecified'}.",
            )
    except Exception:  # noqa: BLE001
        row = _sensor_row(
            sensor_id="ai_guard_isolation",
            status="unknown",
            detail="AI guard isolation is unknown: unreadable heartbeat.",
        )
    return [health if catalogue_ok else catalogue_down, row]


POLICY_GRACE_S = 120
DRILL_MAX_AGE_S = 7200
CHAIN_MAX_AGE_S = 26 * 3600
GAP_READ_MAX_AGE_S = 300
GAP_UNKNOWN = "AI request counters are unavailable."
DRILL_ERROR_COPY = {
    "drill_key_missing": (
        "Leak drill could not run at {t}: the drill key is missing. Run Setup again on the appliance console to create it."
    ),
    "drill_key_invalid": "Leak drill could not run at {t}: the drill key is not valid.",
    "drill_path_unverified": (
        "Leak drill failed at {t}: test prompts did not reach the drill check point, so the path could not be checked."
    ),
}
NOTHING_SENT_COPY = "Leak drill at {t} sent nothing: no AI tool is set to check or block."
NOTHING_INSPECTED_COPY = "Leak drill at {t} sent nothing: no AI tool set to check has its sites inspected."
DRILL_PASSED_COPY = ("Leak drill passed at {t}: {caught} of {sensitive} sensitive test prompts caught; {controls} "
                     "harmless checks reached the drill check point.")


def _when(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _num(v: Any) -> float | None:
    return float(v) if isinstance(v, (int, float)) and not isinstance(v, bool) else None


async def _redis_text(key: str) -> str | None:
    from .. import database
    from ..redis_call import redis_call

    raw = await redis_call(database.redis_client.get, key)
    return raw.decode("utf-8") if isinstance(raw, bytes) else raw


async def _cluster_row() -> dict[str, Any]:
    from ..ai_pack import envoy_admin

    hosts = await envoy_admin.guard_cluster_hosts()
    if hosts is None:
        return _sensor_row(sensor_id="ai_guard_cluster", status="unknown",
                           detail="Envoy's view of the AI guard is unavailable.")
    healthy, total = hosts
    if total > 0 and healthy == total:
        return _sensor_row(sensor_id="ai_guard_cluster", status="ok",
                           detail=f"Envoy reaches every AI guard worker ({healthy} of {total}).")
    if healthy > 0:
        return _sensor_row(sensor_id="ai_guard_cluster", status="degraded",
                           detail=f"Envoy reaches {healthy} of {total} AI guard workers.")
    return _sensor_row(sensor_id="ai_guard_cluster", status="down",
                       detail="Envoy cannot reach the AI guard. AI tools follow their fail mode.")


async def _policy_row() -> dict[str, Any]:
    beat = await _read_beat()
    if beat is None:
        return _sensor_row(sensor_id="ai_guard_policy", status="unknown",
                           detail="The AI guard policy is unknown: no heartbeat.")
    running = str(beat.get("policy_version") or "")
    if running in ("file", "none", "off"):
        return _sensor_row(sensor_id="ai_guard_policy", status="down",
                           detail="The AI guard has no policy from the appliance: admin rules are not applied.")
    current = await _redis_text("ai:policy:version")
    if not current:
        return _sensor_row(sensor_id="ai_guard_policy", status="unknown",
                           detail="The current AI guard policy version is unavailable.")
    if running == current:
        return _sensor_row(sensor_id="ai_guard_policy", status="ok",
                           detail=f"The AI guard runs the current policy ({running}).")
    try:
        changed: float | None = float(await _redis_text("ai:policy:changed_at") or "")
    except ValueError:
        changed = None
    # No grace without a timestamp: a mismatch that cannot be dated must not read ok.
    if changed is not None and _now() - changed <= POLICY_GRACE_S:
        return _sensor_row(sensor_id="ai_guard_policy", status="ok",
                           detail=f"The AI guard is switching to the new policy ({current}).")
    return _sensor_row(sensor_id="ai_guard_policy", status="degraded",
                       detail=f"The AI guard runs an older policy ({running}); the current one is {current}.")


async def _drill_row() -> dict[str, Any]:
    from ..ai_pack import drill

    last = await drill.last_run()
    finished = _num(last.get("finished_at")) if last else None
    if last is None or finished is None:
        return _sensor_row(sensor_id="ai_guard_drill", status="unknown", detail="No leak drill yet.")
    if _now() - finished > DRILL_MAX_AGE_S:
        return _sensor_row(sensor_id="ai_guard_drill", status="unknown",
                           detail="The last leak drill is older than 2 hours.")
    t = _when(finished)
    summary = last.get("summary") if isinstance(last.get("summary"), dict) else {}
    if last.get("error") in DRILL_ERROR_COPY:
        return _sensor_row(sensor_id="ai_guard_drill", status="fail", detail=DRILL_ERROR_COPY[last["error"]].format(t=t))
    if last.get("error"):
        return _sensor_row(sensor_id="ai_guard_drill", status="fail",
                           detail=f"Leak drill failed at {t}: {str(last['error'])[:64]}.")
    if summary.get("reason") == "nothing_sent":
        return _sensor_row(sensor_id="ai_guard_drill", status="fail", detail=NOTHING_SENT_COPY.format(t=t))
    if summary.get("reason") == "nothing_inspected":
        return _sensor_row(sensor_id="ai_guard_drill", status="fail", detail=NOTHING_INSPECTED_COPY.format(t=t))
    caught, sensitive = int(summary.get("caught") or 0), int(summary.get("sensitive") or 0)
    controls = int(summary.get("controls") or 0)
    leaked, failures = int(summary.get("leaked") or 0), int(summary.get("route_failures") or 0)
    if summary.get("ok") is True and not last.get("error"):
        return _sensor_row(sensor_id="ai_guard_drill", status="ok", detail=DRILL_PASSED_COPY.format(
            t=t, caught=caught, sensitive=sensitive, controls=controls))
    return _sensor_row(sensor_id="ai_guard_drill", status="fail",
                       detail=f"Leak drill failed at {t}: {leaked} test prompts got through, {failures} route checks failed.")


async def _chain_row() -> dict[str, Any]:
    from ..ai_pack import tasks
    from ..ai_pack.internal_routes import REFUSED_KEY, REFUSED_SINCE_KEY

    # Refused batches come first: the record must never look healthy while it is not being written.
    refused = await _redis_text(REFUSED_KEY)
    if refused and refused.isdigit() and int(refused) > 0:
        try:
            when = _when(float(await _redis_text(REFUSED_SINCE_KEY) or ""))
        except ValueError:
            when = "an unknown time"
        return _sensor_row(sensor_id="ai_guard_chain", status="fail",
                           detail=f"AI events are not being recorded: {int(refused)} event batches were refused since {when}.")
    raw = await _redis_text(tasks.STATUS_KEY)
    st = json.loads(raw) if raw else None
    ran_at = _num(st.get("ran_at")) if isinstance(st, dict) else None
    if ran_at is None:
        return _sensor_row(sensor_id="ai_guard_chain", status="unknown", detail="AI event record not verified yet.")
    if _now() - ran_at > CHAIN_MAX_AGE_S:
        return _sensor_row(sensor_id="ai_guard_chain", status="unknown",
                           detail="The last AI event record check is older than a day.")
    t = _when(ran_at)
    if st.get("ok") is True:
        return _sensor_row(sensor_id="ai_guard_chain", status="ok",
                           detail=f"AI event record verified at {t} ({int(st.get('rows') or 0)} events).")
    issues = st.get("issues") if isinstance(st.get("issues"), list) else []
    first = issues[0] if issues and isinstance(issues[0], dict) else {}
    reason = str(first.get("reason") or st.get("error") or "check_failed")[:64]
    seq = first.get("seq")
    at = f" at {seq}" if isinstance(seq, int) and not isinstance(seq, bool) else ""
    return _sensor_row(sensor_id="ai_guard_chain", status="fail",
                       detail=f"AI event record check failed at {t}: {reason}{at}.")


async def _gap_row() -> dict[str, Any]:
    from .. import database

    coll = database.authenticated_collection("ai_usage_daily")
    if coll is None:
        raise RuntimeError("store unavailable")
    now = _now()
    # The usage row only means something while the counters are being read: no recent read, no claim.
    try:
        read_at = float(await _redis_text("ai:gap:read_at") or "")
    except ValueError:
        read_at = None
    if read_at is None or now - read_at > GAP_READ_MAX_AGE_S or read_at - now > GAP_READ_MAX_AGE_S:
        return _sensor_row(sensor_id="ai_guard_gap", status="unknown", detail=GAP_UNKNOWN)
    day = datetime.fromtimestamp(now, tz=timezone.utc).strftime("%Y-%m-%d")
    doc = await coll.find_one({"day": day, "app": "_envoy"}, {"passed_unchecked": 1}) or {}
    n = int(doc.get("passed_unchecked") or 0)
    if n > 0:
        return _sensor_row(sensor_id="ai_guard_gap", status="degraded",
                           detail=f"{n} AI requests passed unchecked today while the AI guard was not answering (fail-open).")
    return _sensor_row(sensor_id="ai_guard_gap", status="ok", detail="No AI request passed unchecked today.")


async def _ai_guard_more_rows() -> list[dict[str, Any]]:
    unknown = {
        "ai_guard_cluster": "Envoy's view of the AI guard is unavailable.",
        "ai_guard_policy": "The AI guard policy is unknown.",
        "ai_guard_drill": "The last leak drill cannot be read right now.",
        "ai_guard_chain": "The AI event record status cannot be read right now.",
        "ai_guard_gap": GAP_UNKNOWN,
    }
    out = []
    for sid, fn in (("ai_guard_cluster", _cluster_row), ("ai_guard_policy", _policy_row), ("ai_guard_drill", _drill_row),
                    ("ai_guard_chain", _chain_row), ("ai_guard_gap", _gap_row)):
        try:
            out.append(await fn())
        except Exception:  # noqa: BLE001 - one unreadable store is one unknown row
            out.append(_sensor_row(sensor_id=sid, status="unknown", detail=unknown[sid]))
    return out


async def _probe_sensors() -> list[dict[str, Any]]:
    """Live sensor matrix — never gates /ready; never claims Fully secure."""
    out: list[dict[str, Any]] = []

    # ClamAV
    if not config.FF_FILE_SCAN_ENABLED:
        out.append(
            _sensor_row(
                sensor_id="clamav",
                status="not_configured",
                detail="FF_FILE_SCAN_ENABLED is false",
                ff_enabled=False,
            )
        )
    else:
        try:
            from ..scan.clamd import ping_clamav

            ok = await ping_clamav(timeout=2.0)
            out.append(
                _sensor_row(
                    sensor_id="clamav",
                    status="ok" if ok else "degraded",
                    detail="reachable" if ok else "clamav_unavailable",
                    ff_enabled=True,
                )
            )
        except Exception as exc:
            out.append(
                _sensor_row(
                    sensor_id="clamav",
                    status="degraded",
                    detail=str(exc)[:200],
                    ff_enabled=True,
                )
            )

    # Blocky
    if not config.FF_DNS_BLOCKING_ENABLED:
        out.append(
            _sensor_row(
                sensor_id="blocky",
                status="not_configured",
                detail="FF_DNS_BLOCKING_ENABLED is false",
                ff_enabled=False,
            )
        )
    else:
        try:
            from ..dns.blocky_client import ping_blocky

            ok = await ping_blocky(timeout=2.0)
            out.append(
                _sensor_row(
                    sensor_id="blocky",
                    status="ok" if ok else "degraded",
                    detail="reachable" if ok else "blocky_unavailable",
                    ff_enabled=True,
                )
            )
        except Exception as exc:
            out.append(
                _sensor_row(
                    sensor_id="blocky",
                    status="degraded",
                    detail=str(exc)[:200],
                    ff_enabled=True,
                )
            )

    # OPA
    if not config.FF_OPA_ENABLED:
        out.append(
            _sensor_row(
                sensor_id="opa",
                status="not_configured",
                detail="FF_OPA_ENABLED is false",
                ff_enabled=False,
            )
        )
    else:
        try:
            from ..m3.opa_client import ping_opa

            ok = await ping_opa(timeout=2.0)
            out.append(
                _sensor_row(
                    sensor_id="opa",
                    status="ok" if ok else "degraded",
                    detail="reachable" if ok else "opa_unavailable",
                    ff_enabled=True,
                )
            )
        except Exception as exc:
            out.append(
                _sensor_row(
                    sensor_id="opa",
                    status="degraded",
                    detail=str(exc)[:200],
                    ff_enabled=True,
                )
            )

    # Pomerium
    if not config.FF_ZTNA_ENABLED:
        out.append(
            _sensor_row(
                sensor_id="pomerium",
                status="not_configured",
                detail="FF_ZTNA_ENABLED is false",
                ff_enabled=False,
            )
        )
    else:
        try:
            from ..ztna.pomerium_client import ping_pomerium

            ok = await ping_pomerium(timeout=2.0)
            out.append(
                _sensor_row(
                    sensor_id="pomerium",
                    status="ok" if ok else "degraded",
                    detail="reachable" if ok else "pomerium_unavailable",
                    ff_enabled=True,
                )
            )
        except Exception as exc:
            out.append(
                _sensor_row(
                    sensor_id="pomerium",
                    status="degraded",
                    detail=str(exc)[:200],
                    ff_enabled=True,
                )
            )

    # Correlator — flag only (no fake worker-up claim)
    if not config.FF_CORRELATOR_ENABLED:
        out.append(
            _sensor_row(
                sensor_id="correlator",
                status="not_configured",
                detail="FF_CORRELATOR_ENABLED is false",
                ff_enabled=False,
            )
        )
    else:
        out.append(
            _sensor_row(
                sensor_id="correlator",
                status="ok",
                detail="flag enabled (worker lag not probed)",
                ff_enabled=True,
            )
        )

    # PR17 CASB AI-safe (Licensed overlay — not full SaaS API CASB)
    if not config.FF_CASB_AI_SAFE:
        out.append(
            _sensor_row(
                sensor_id="casb_ai_safe",
                status="not_configured",
                detail="FF_CASB_AI_SAFE is false — detect/log only for gen-AI hosts",
                ff_enabled=False,
            )
        )
    else:
        hosts = sorted(getattr(config, "CASB_AI_SAFE_HOSTS", None) or [])
        out.append(
            _sensor_row(
                sensor_id="casb_ai_safe",
                status="ok",
                detail=(
                    f"allow_view/block_upload for {len(hosts)} gen-AI host(s) — "
                    "not full SaaS API CASB"
                ),
                ff_enabled=True,
            )
        )

    # SaaS Data Posture (M365 Graph) — separate from CASB-lite
    if not getattr(config, "FF_SAAS_POSTURE", False):
        out.append(
            _sensor_row(
                sensor_id="saas_data_posture",
                status="not_configured",
                detail="FF_SAAS_POSTURE is false — read-only M365 findings off",
                ff_enabled=False,
            )
        )
    else:
        out.append(
            _sensor_row(
                sensor_id="saas_data_posture",
                status="ok",
                detail="SaaS Data Posture enabled — not full SaaS API CASB / not Purview",
                ff_enabled=True,
            )
        )

    out.extend(await _ai_guard_rows())

    return out


@router.get("/honesty/status")
async def honesty_status(principal: Identity = Depends(require_role("auditor"))):
    """Operator-facing lock catalog + sensor matrix — never claims Protected / Fully secure."""
    _ = principal
    locks = _locks()
    failed_locks = [x for x in locks if x.get("id") != "flags" and not x.get("ok")]
    sensors = await _probe_sensors()
    degraded_sensors = [s["id"] for s in sensors if s.get("status") in ("degraded", "down", "fail")]
    status = "ok"
    if failed_locks or degraded_sensors:
        status = "degraded"
    return {
        "status": status,
        "pack": "pr10",
        "readiness": "doctor_v1",
        "honesty": (
            "Honesty gates catalog — sensors may be off or degraded; "
            "this page never means the estate is fully protected."
        ),
        "tray_notify": {
            "shipped": False,
            "reason": "separate_gated_agent_pr",
        },
        "windows_cli_heartbeat": {
            "honesty": (
                "SWG-Agent-CLI heartbeat may print ERROR: not enrolled when run as an "
                "interactive user (token decrypt / ACL). Service pipe heartbeat "
                "(status heartbeat_source=pipe) is the live control-plane signal — "
                "do not treat CLI HB alone as enroll failure. No agent binary change in P0."
            ),
        },
        "locks": locks,
        "failed": [x["id"] for x in failed_locks],
        "sensors": sensors,
        "degraded_sensors": degraded_sensors,
    }
