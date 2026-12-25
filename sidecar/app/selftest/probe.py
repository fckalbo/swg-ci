"""Phase E self-test — checks that need the application (doc 24 §7).

Run inside the sidecar container: ``python -m app.selftest.probe --json``. The ``amastan selftest``
command on the host merges these with box-level checks (services, planes, disk, clock).

Every check returns ``{"id", "title", "status", "detail", "fix"}`` with status pass | warn | fail |
skip. A check that cannot run says ``skip`` with the reason — never a pass it did not prove.
Read-only: nothing is written to Redis, Mongo, Milvus or disk.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Awaitable, Callable

import httpx

from .. import config, database

PASS, WARN, FAIL, SKIP = "pass", "warn", "fail", "skip"
CHECK_TIMEOUT_S = 8.0

# Certificate thresholds — F-148 / CTO r3: same lifetime bands as cert_bands / ca_store.
# Leaf: renewal overdue (auto_renew_warn_below_days). CA: 30% of CA lifetime.
# Critical / FAIL floor stays 3 days for both (matches auto-renew critical).
CERT_FAIL_DAYS = 3

_probe_operator_logger: logging.Logger | None = None


def _probe_stderr_logger() -> logging.Logger:
    """Operator JSON logs go to stderr so ``--json`` stdout stays a single JSON document."""
    global _probe_operator_logger
    if _probe_operator_logger is None:
        lg = logging.getLogger("sidecar.selftest.probe.operator")
        lg.handlers.clear()
        handler = logging.StreamHandler(sys.stderr)
        handler.setFormatter(logging.Formatter("%(message)s"))
        lg.addHandler(handler)
        lg.setLevel(logging.INFO)
        lg.propagate = False
        _probe_operator_logger = lg
    return _probe_operator_logger


def result(cid: str, title: str, status: str, detail: str = "", fix: str = "", *, ams_code: str | None = None) -> dict[str, Any]:
    from ..error_codes.logging import log_operator_error

    out: dict[str, Any] = {"id": cid, "title": title, "status": status, "detail": detail, "fix": fix}
    if ams_code and status in (FAIL, WARN):
        out["ams_code"] = ams_code
        log_operator_error(
            _probe_stderr_logger(),
            ams_code,
            detail=detail or title,
            level=logging.ERROR if status == FAIL else logging.WARNING,
        )
    return out


# ---------- ST-07 stores ----------
async def check_stores() -> dict[str, Any]:
    title = "Database and cache reachable"
    problems = []
    try:
        if database.redis_client is None:
            await database.init_redis()
        await database.redis_client.ping()
    except Exception as exc:
        problems.append(f"Redis: {type(exc).__name__}")
    try:
        if database.mongo_client is None:
            await database.init_mongo()
        hello = await database.mongo_client.admin.command("hello")
        if hello.get("setName") and not hello.get("isWritablePrimary", hello.get("ismaster")):
            problems.append("Mongo: no writable primary")
    except Exception as exc:
        problems.append(f"Mongo: {type(exc).__name__}")
    if problems:
        return result(
            "ST-07",
            title,
            FAIL,
            "; ".join(problems),
            "amastan status · docker compose restart sidecar-a",
            ams_code="AMS-7002",
        )
    return result("ST-07", title, PASS, "Redis and Mongo answer; Mongo has a writable primary")


# ---------- ST-09 licence + clock guard ----------
def _licence_for_edition(title: str, status: str, pack: str, detail: str) -> dict[str, Any] | None:
    """Edition rules (plan WP1): Lite needs no licence; Community must run the shipped
    Community Standard licence (rc10/rc11 said "missing" and DLP, mail and Shadow IT
    stayed locked). ``None`` when the edition is unknown: the generic mapping applies.
    """
    from ..licensing.entitlements import is_community_standard_pack, normalize_pack_type
    from ..modules.registry_loader import current_pack

    edition = current_pack()
    if edition == "lite":
        if status == "missing":
            return result("ST-09", title, PASS, "Amastan Lite: no licence needed (built-in Lite feature set)")
        return None
    if edition == "community":
        if status != "active":
            if status in ("grace", "unverified"):
                return None
            return result(
                "ST-09",
                title,
                FAIL,
                f"Amastan Community needs its Community Standard licence; licence is {status}",
                "amastan licence show · the image ships it in /etc/amastan/swg-license.key",
                ams_code="AMS-6003" if status == "missing" else "AMS-6005",
            )
        norm = normalize_pack_type(pack)
        if not (is_community_standard_pack(pack) or norm in ("business", "company", "commercial")):
            return result(
                "ST-09",
                title,
                FAIL,
                f"licence pack '{pack or 'none'}' does not cover Amastan Community",
                "amastan licence show",
                ams_code="AMS-6005",
            )
    return None


async def check_licence() -> dict[str, Any]:
    title = "Licence valid"
    from ..licensing.clock_guard import clock_state, human_duration
    from ..licensing.store import resolve_license_context

    ctx = await resolve_license_context(force_refresh=True)
    status = str(getattr(ctx.status, "value", ctx.status)).lower()
    clock = await clock_state()
    pack = getattr(ctx.payload, "pack_type", "") if ctx.payload else ""
    seats = getattr(ctx.payload, "max_users", None) if ctx.payload else None
    detail = f"{status}" + (f" · {pack} · {seats} seats" if ctx.payload else "")
    edition_result = _licence_for_edition(title, status, pack, detail)
    if edition_result is not None:
        return edition_result
    if status in ("active",) and clock.get("rolled_back"):
        # W6F LABA-12: the licence is still valid (dates count on the licence clock): warn, do not fail.
        return result(
            "ST-09",
            title,
            WARN,
            f"{detail} — appliance clock is {human_duration(int(clock.get('behind_seconds') or 0))} "
            "behind the licence clock; licensed features stay on",
            "Check time sync (NTP) and who can change the time. If time sync corrected a clock that ran "
            "ahead, a superadmin gives the time back on System › Settings › Licence and billing with Reset licence clock, or "
            "swg-admin license clock-reset --reason \"...\" --confirm (audited)",
            ams_code="AMS-6004",
        )
    if status in ("active",):
        return result("ST-09", title, PASS, detail)
    if status == "grace":
        return result(
            "ST-09",
            title,
            WARN,
            detail or status,
            "Paste a licence: amastan licence activate <file>",
            ams_code="AMS-6002",
        )
    if status == "missing":
        return result(
            "ST-09",
            title,
            WARN,
            detail or status,
            "Paste a licence: amastan licence activate <file> (missing = Community limits)",
            ams_code="AMS-6003",
        )
    if status == "expired":
        return result(
            "ST-09",
            title,
            FAIL,
            f"{detail} — {ctx.message}"[:300],
            "amastan licence show",
            ams_code="AMS-6001",
        )
    if status == "invalid":
        return result(
            "ST-09",
            title,
            FAIL,
            f"{detail} — {ctx.message}"[:300],
            "amastan licence show",
            ams_code="AMS-6005",
        )
    if status == "unverified":
        return result(
            "ST-09",
            title,
            FAIL,
            f"{detail} — {ctx.message}"[:300],
            "Check System › Service status (database, licence store). If every copy of the licence clock was "
            "wiped: swg-admin license clock-reset --reason \"...\" --confirm (audited, announced)",
            ams_code="AMS-6006",
        )
    return result("ST-09", title, FAIL, f"{detail} — {ctx.message}"[:300], "amastan licence show")


# ---------- ST-06 AI ----------
# Plan WP3: a warning, not a failure. Rules keep deciding while the AI is down.
_AI_DOWN_EFFECT = "rules still apply; sites the rules do not know are not classified"
async def check_ai() -> dict[str, Any]:
    title = "AI service ready"
    if getattr(config, "SWG_ML_DISABLED", False):
        return result("ST-06", title, SKIP, "AI is switched off on this box (SWG_ML_DISABLED)")
    base = (os.getenv("TRITON_URL") or getattr(config, "TRITON_URL", "") or "").rstrip("/")
    if not base:
        return result("ST-06", title, SKIP, "no AI service configured for this layout")
    try:
        async with httpx.AsyncClient(timeout=CHECK_TIMEOUT_S) as c:
            r = await c.get(f"{base}/v2/health/ready")
        if r.status_code == 200:
            return result("ST-06", title, PASS, "AI service ready")
        return result(
            "ST-06",
            title,
            WARN,
            f"AI service not ready (HTTP {r.status_code}); {_AI_DOWN_EFFECT}",
            "amastan status · docker compose restart triton",
        )
    except Exception as exc:
        return result(
            "ST-06",
            title,
            WARN,
            f"AI service unreachable: {type(exc).__name__}; {_AI_DOWN_EFFECT}",
            "amastan status · docker compose restart triton",
        )


# ---------- ST-10 certificates ----------
def _cert_days_and_lifetime(path) -> tuple[float, float] | None:
    """Return (days_left, lifetime_days) for the first PEM cert, or None if unreadable."""
    from cryptography import x509

    from ..certificates import first_pem_cert_block

    pem = first_pem_cert_block(path.read_text(encoding="utf-8", errors="ignore"))
    if not pem:
        return None
    cert = x509.load_pem_x509_certificate(pem.encode())
    end = cert.not_valid_after_utc
    start = cert.not_valid_before_utc
    now = datetime.now(timezone.utc)
    days_left = (end - now).total_seconds() / 86400
    lifetime = max(1.0, (end - start).total_seconds() / 86400)
    return days_left, lifetime


async def check_certificates() -> dict[str, Any]:
    title = "Certificates not expiring"
    from ..cert_bands import auto_renew_warn_below_days, lifetime_band_thresholds
    from ..certificates import _ca_path, _leaf_path

    found, notes = 0, []
    any_fail = False
    any_warn = False
    for label, path in (("CA", _ca_path()), ("leaf", _leaf_path())):
        try:
            if not path.is_file():
                continue
            parsed = _cert_days_and_lifetime(path)
        except Exception as exc:
            notes.append(f"{label}: unreadable ({type(exc).__name__})")
            continue
        if parsed is None:
            notes.append(f"{label}: unreadable (not PEM)")
            continue
        days, lifetime = parsed
        found += 1
        notes.append(f"{label} {int(days)} d")
        if days < CERT_FAIL_DAYS:
            any_fail = True
            continue
        if label == "CA":
            warn_days, _crit = lifetime_band_thresholds(lifetime)
            if days <= warn_days:
                any_warn = True
        else:
            # Leaf: same overdue floor as ca_store / cert_bands (auto-renewed).
            if days < auto_renew_warn_below_days():
                any_warn = True
    if not found:
        if any("unreadable" in n for n in notes):
            return result(
                "ST-10",
                title,
                FAIL,
                "; ".join(notes),
                "amastan cert show · check PEM paths and cert-rotator",
                ams_code="AMS-2003",
            )
        return result("ST-10", title, SKIP, "no certificate file visible to the sidecar" + (f" ({'; '.join(notes)})" if notes else ""))
    detail = ", ".join(notes)
    if any_fail:
        return result("ST-10", title, FAIL, detail, "amastan cert show · rotate now", ams_code="AMS-2002")
    if any_warn:
        return result("ST-10", title, WARN, detail, "amastan cert show · plan a rotation", ams_code="AMS-2001")
    return result("ST-10", title, PASS, detail)


# ---------- ST-14 alert delivery (incl. the 2026-11-02 reboot bug) ----------
async def _alertmanager_receivers(client: httpx.AsyncClient) -> list[str] | None:
    """Names of Alertmanager receivers that have at least one delivery target (webhook, email, …)."""
    import yaml

    base = (os.getenv("ALERTMANAGER_URL") or "http://alertmanager:9093").rstrip("/")
    r = await client.get(f"{base}/api/v2/status")
    if r.status_code != 200:
        return None
    original = ((r.json() or {}).get("config") or {}).get("original") or ""
    cfg = yaml.safe_load(original) or {}
    out = []
    for rec in cfg.get("receivers") or []:
        if any(k.endswith("_configs") and v for k, v in (rec or {}).items()):
            out.append(str(rec.get("name") or "?"))
    return out


def _mail_module_on() -> bool:
    """False on editions without mail (Lite): no mail engine is expected there."""
    try:
        from ..modules import module_enabled

        return module_enabled("mail")
    except Exception:
        return True


async def check_alert_delivery() -> dict[str, Any]:
    title = "Alert notification path configured"
    from ..mail import client as mail_client

    problems, warns = [], []
    async with httpx.AsyncClient(timeout=CHECK_TIMEOUT_S) as c:
        mail_running = False
        try:
            r = await c.get("http://mail-engine:8000/health")
            mail_running = r.status_code == 200
        except Exception:
            mail_running = False
        if mail_running and not mail_client.enabled():
            problems.append("mail engine is running but this sidecar has no MAIL_ENGINE_URL")
        elif not mail_running and _mail_module_on():
            warns.append("mail engine not running (notification mail off)")
        # Default alert path (plan D8): the Admin UI Notifications inbox pulls firing
        # alerts from Alertmanager, so a reachable Alertmanager is enough; an external
        # receiver (webhook, Slack, mail) is optional and only noted.
        external = None
        try:
            receivers = await _alertmanager_receivers(c)
            if receivers is None:
                warns.append("Alertmanager status unavailable (alerts do not reach the Admin UI)")
            else:
                external = bool(receivers)
        except Exception as exc:
            warns.append(f"Alertmanager unreachable ({type(exc).__name__}): alerts do not reach the Admin UI")
    if problems:
        return result(
            "ST-14",
            title,
            FAIL,
            "; ".join(problems + warns),
            "amastan status · redeploy with saved runtime settings (stack restart)",
            ams_code="AMS-5001",
        )
    if warns:
        return result("ST-14", title, WARN, "; ".join(warns), "amastan setup alerts", ams_code="AMS-5002")
    detail = "alerts show in the Admin UI (System › Alerts)"
    detail += "; external receiver configured" if external else "; no external receiver (optional)"
    if mail_running:
        detail += "; mail engine connected"
    return result("ST-14", title, PASS, detail)


# ---------- ST-16 no default or lab secrets ----------
async def check_secrets() -> dict[str, Any]:
    title = "No default or lab secrets"
    problems = []
    if os.getenv("ADMIN_DEV_PASSWORD"):
        problems.append("ADMIN_DEV_PASSWORD is set (development login)")
    jwt_pub = getattr(config, "JWT_PUBLIC_KEY_PATH", "") or ""
    if jwt_pub.endswith(".example"):
        problems.append("JWT keys are the public example keys")
    lic_dir = os.path.dirname(getattr(config, "SWG_LICENSE_PUBLIC_KEY_PATH", "") or "")
    if lic_dir and os.path.exists(os.path.join(lic_dir, "vendor_ed25519.pem")):
        problems.append("the licence SIGNING key is mounted on this box")
    if str(getattr(config, "DEV_MODE", "")).lower() in ("1", "true", "yes"):
        problems.append("DEV_MODE is on")
    if problems:
        return result(
            "ST-16",
            title,
            FAIL,
            "; ".join(problems),
            "Remove from .env and redeploy; never ship lab secrets",
            ams_code="AMS-7003",
        )
    return result("ST-16", title, PASS, "no development login, example keys or signing key found")


@dataclass(frozen=True)
class RegisteredCheck:
    id: str
    title: str
    fn: Callable[[], Awaitable[dict[str, Any]]]


# Golden list: appliance-cli/internal/selftest/sidecar_probe_catalog.json (parity-tested).
CHECKS: list[RegisteredCheck] = [
    RegisteredCheck("ST-07", "Database and cache reachable", check_stores),
    RegisteredCheck("ST-09", "Licence valid", check_licence),
    RegisteredCheck("ST-06", "AI service ready", check_ai),
    RegisteredCheck("ST-10", "Certificates not expiring", check_certificates),
    RegisteredCheck("ST-14", "Alert notification path configured", check_alert_delivery),
    RegisteredCheck("ST-16", "No default or lab secrets", check_secrets),
]


def declared_probe_catalog() -> list[tuple[str, str]]:
    """Return (id, title) for parity with the Go golden catalog."""
    return [(c.id, c.title) for c in CHECKS]


async def _guarded(reg: RegisteredCheck) -> dict[str, Any]:
    try:
        return await asyncio.wait_for(reg.fn(), timeout=CHECK_TIMEOUT_S * 2)
    except asyncio.TimeoutError:
        return result(
            reg.id,
            reg.title,
            FAIL,
            "check timed out",
            "amastan status · docker compose restart sidecar-a",
            ams_code="AMS-7001",
        )
    except Exception as exc:  # a broken check must show up, not crash the whole self-test
        return result(
            reg.id,
            reg.title,
            FAIL,
            f"check crashed: {type(exc).__name__}: {str(exc)[:160]}",
            "amastan status",
            ams_code="AMS-7001",
        )


async def run_all() -> list[dict[str, Any]]:
    return list(await asyncio.gather(*(_guarded(reg) for reg in CHECKS)))


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m app.selftest.probe")
    ap.add_argument("--json", action="store_true", help="print JSON (default: one line per check)")
    args = ap.parse_args(argv)
    checks = asyncio.run(run_all())
    if args.json:
        print(json.dumps({"version": 1, "source": "sidecar", "checks": checks}))
    else:
        for c in checks:
            print(f"{c['status'].upper():5} {c['id']:6} {c['title']}: {c['detail']}")
    return 1 if any(c["status"] == FAIL for c in checks) else 0


if __name__ == "__main__":
    sys.exit(main())
