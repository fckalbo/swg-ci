"""W9-5 (CTO Q2, Q7): the PagerDuty key Alertmanager reads, and what Alertmanager says about it.

PagerDuty is sent by Alertmanager only (``routing_key_file`` in alertmanager.pagerduty.yml.tpl), so
there is one path and never a double page. The console writes the key into the shared volume
(sidecar-a read-write, Alertmanager read-only; compose/modules/alertmanager-pagerduty.yml) and never
answers, logs or audits it. The init container makes the directory 10005:65534 2750, so the file
(0640) is readable by Alertmanager's group and no one else.

Region (CTO Q11): ``us`` (default) or ``eu``, written next to the key; render-config.sh maps it to
PagerDuty's Events API v2 endpoint. No free-form URL.

Alertmanager chooses its receiver and endpoint when it starts (render-config.sh); the console never
restarts or reloads it (CTO Q12). Measured on the pinned v0.27.0 (design §6.3): it reads
``routing_key_file`` on every notification, so a new key is used by the next page once the receiver
is loaded. The status says "active" only when Alertmanager reports the PagerDuty receiver loaded with
the saved region's endpoint; until then "saved, waiting for the alert service". Alertmanager exposes
PagerDuty counters (since it started), not a last result.
"""

from __future__ import annotations

import os
import re
import tempfile
from pathlib import Path
from typing import Any

import httpx
import yaml

from ..notifications.query import _alertmanager_url

KEY_DIR = Path("/var/lib/swg/alertmanager-pagerduty")
KEY_NAME = "routing.key"
REGION_NAME = "region"
# PagerDuty's documented Events API v2 endpoints per service region (same table as render-config.sh).
REGIONS = {"us": "https://events.pagerduty.com/v2/enqueue", "eu": "https://events.eu.pagerduty.com/v2/enqueue"}
MESSAGES = {
    "not_available": "PagerDuty through the alert service is not available on this layout",
    "not_configured": "no PagerDuty key saved",
    "saved_waiting_for_alert_service": "saved, waiting for the alert service: "
                                       "applies when the alert service restarts",
    "active": "the alert service sends to PagerDuty",
    "removed_waiting_for_alert_service": "removed, waiting for the alert service: "
                                         "applies when the alert service restarts",
    "alert_service_unreachable": "the alert service is not answering",
}
AM_TIMEOUT_S = 3.0
# PagerDuty Events API v2 integration (routing) keys are 32 characters; accept a sane band only.
_KEY_RX = re.compile(r"[A-Za-z0-9]{20,64}")
_COUNTER_RX = re.compile(
    r'^alertmanager_notifications(_failed)?_total\{([^}]*)\}\s+([0-9.eE+]+)\s*$', re.M)
LAST_RESULT_NOTE = ("Alertmanager keeps counts of PagerDuty sends since it started, not the result "
                    "of the last one")
# Ruling W9-5B R-B: a page Alertmanager could not deliver is never silent.
FAILED_PAGES_NOTE = ("PagerDuty pages Alertmanager could not deliver since it started "
                     "(alertmanager_notifications_failed_total{integration=\"pagerduty\"})")
_REASON_RX = re.compile(r'(?:^|,)\s*reason="([^"]*)"')


class NotAvailable(RuntimeError):
    """This layout has no PagerDuty key volume (Lite)."""


def _key_file() -> Path:
    return KEY_DIR / KEY_NAME


def check_key(key: Any) -> str:
    if not isinstance(key, str) or not _KEY_RX.fullmatch(key):
        raise ValueError("refused (not_valid): this is not a PagerDuty integration key "
                         "(Events API v2, letters and digits)")
    return key


def _write(name: str, text: str) -> None:
    """Atomic write, 0640, in the shared directory."""
    fd, tmp = tempfile.mkstemp(prefix=f".{name}.", dir=KEY_DIR)
    try:
        with os.fdopen(fd, "w", encoding="ascii") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, 0o640)
        os.replace(tmp, KEY_DIR / name)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def save_key(key: str, region: str = "us") -> None:
    """The region first, then the key (both checked before anything is written). Never logs the key."""
    check_key(key)
    if region not in REGIONS:
        raise ValueError("refused (not_valid): the PagerDuty region is us or eu")
    if not KEY_DIR.is_dir():
        raise NotAvailable(MESSAGES["not_available"])
    _write(REGION_NAME, region)
    _write(KEY_NAME, key)


def remove_key() -> bool:
    if not KEY_DIR.is_dir():
        raise NotAvailable("PagerDuty through the alert service is not available on this layout")
    (KEY_DIR / REGION_NAME).unlink(missing_ok=True)
    try:
        _key_file().unlink()
    except FileNotFoundError:
        return False
    return True


def saved_region() -> str:
    """us when no region file was written (an older save); anything else is shown as it is not."""
    try:
        text = (KEY_DIR / REGION_NAME).read_text(encoding="ascii").strip()
    except FileNotFoundError:
        return "us"
    except (OSError, UnicodeError):
        return "unreadable"
    return text if text in REGIONS else "not_valid"


def key_saved() -> bool:
    try:
        return _key_file().stat().st_size > 0
    except OSError:
        return False


def _client() -> httpx.AsyncClient:
    return httpx.AsyncClient(timeout=AM_TIMEOUT_S)


def _loaded_pagerduty(original: str) -> tuple[bool, str | None]:
    """Whether Alertmanager's loaded configuration has a PagerDuty receiver, and its region."""
    try:
        doc = yaml.safe_load(original or "") or {}
    except yaml.YAMLError:
        return False, None
    receivers = doc.get("receivers") if isinstance(doc, dict) else None
    configs = [c for r in receivers or [] if isinstance(r, dict) for c in r.get("pagerduty_configs") or []
               if isinstance(c, dict)]
    if not configs:
        return False, None
    by_url = {u: name for name, u in REGIONS.items()}
    regions = {by_url.get(str(c.get("url") or ""), "other") for c in configs}
    return True, regions.pop() if len(regions) == 1 else "other"


def _failed_by_reason(text: str) -> dict[str, int]:
    out: dict[str, int] = {}
    for failed, labels, value in _COUNTER_RX.findall(text or ""):
        if not failed or 'integration="pagerduty"' not in labels or not int(float(value)):
            continue
        m = _REASON_RX.search(labels)
        reason = m.group(1) if m else "unknown"
        out[reason] = out.get(reason, 0) + int(float(value))
    return out


def _counters(text: str) -> dict[str, int]:
    out = {"attempted": 0, "failed": 0}
    for failed, labels, value in _COUNTER_RX.findall(text or ""):
        if 'integration="pagerduty"' not in labels:
            continue
        out["failed" if failed else "attempted"] += int(float(value))
    return out


# CTO Q12: the console never restarts the alert service. A new key is read on the next page (measured,
# design §6.3); a region change or an added / removed receiver is rendered only when the Alertmanager
# container starts (render-config.sh is its entrypoint). The box's own path: the support action
# "restart <container>" (docs/ops/breakglass.md). restart-stack runs compose up -d, which leaves an
# unchanged Alertmanager container running, so it does not apply the change.
APPLY = {
    "how": "restart the Alertmanager container with the support action: restart <container>",
    "support_action": "restart",
    "container": "the alertmanager service container (support action 'containers' lists it)",
    "not": "restart-stack: compose up -d leaves an unchanged Alertmanager running",
    "doc": "docs/ops/breakglass.md",
}
_WAITING = frozenset({"saved_waiting_for_alert_service", "removed_waiting_for_alert_service"})


def _answer(state: str, **fields: Any) -> dict[str, Any]:
    out = {"state": state, "message": MESSAGES[state], "active": state == "active",
           "apply": dict(APPLY) if state in _WAITING else None,
           "last_result": None, "last_result_note": LAST_RESULT_NOTE,
           "failed_pages": None, "failed_pages_by_reason": None, "failed_pages_note": FAILED_PAGES_NOTE}
    out.update(fields)
    return out


async def status() -> dict[str, Any]:
    if not KEY_DIR.is_dir():
        return _answer("not_available", key_saved=False, region=None, region_loaded=None,
                       alert_service=None, receiver_loaded=None, notifications=None)
    saved, region = key_saved(), saved_region()
    base = _alertmanager_url()
    try:
        async with _client() as client:
            st = await client.get(f"{base}/api/v2/status")
            st.raise_for_status()
            original = str(((st.json() or {}).get("config") or {}).get("original") or "")
            metrics = await client.get(f"{base}/metrics")
            metrics.raise_for_status()
    except (httpx.HTTPError, ValueError) as exc:
        out = _answer("alert_service_unreachable", key_saved=saved, region=region if saved else None,
                      region_loaded=None, alert_service="unreachable", receiver_loaded=None,
                      notifications=None, error=type(exc).__name__)
        out["active"] = None
        return out
    loaded, region_loaded = _loaded_pagerduty(original)
    if saved:
        state = "active" if loaded and region_loaded == region else "saved_waiting_for_alert_service"
    else:
        state = "removed_waiting_for_alert_service" if loaded else "not_configured"
    counts = _counters(metrics.text) if loaded else None
    return _answer(state, key_saved=saved, region=region if saved else None, region_loaded=region_loaded,
                   alert_service="reachable", receiver_loaded=loaded, notifications=counts,
                   failed_pages=counts["failed"] if counts else None,
                   failed_pages_by_reason=_failed_by_reason(metrics.text) if counts else None)
