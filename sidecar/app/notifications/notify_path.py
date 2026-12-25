"""W9-5b part 4 round 2 (FINDING W9-AM-NOTIFY-SILENT-DROP): are Alertmanager's outside notices held
by a closed management egress on this box?

Part 4 puts Alertmanager on W9-1e's management egress where it pages
(compose/overlays/mgmt-egress-alertmanager.yml). While the egress is not ready the host firewall
drops what it sends outside (PagerDuty, Slack, a webhook), so the console says so on Health
(metrics_api ``_alerts_notify_path_rows``) and in the inbox (``inbox.sync_alerts_notify_path``).
Rulings: team/briefs/w9-5b-notify-signal.md, "Step 0 rulings".

Everything is read in this process. Never Alertmanager's API, never its outbound path:

- Membership (R1), never the pack or the edition: ``SWG_AM_MGMT_EGRESS`` (the PagerDuty module sets
  ``off``; Alertmanager's egress file, appended after it, sets ``on``) and whether the PagerDuty
  volume, which only the module mounts, is in /proc/self/mountinfo. No volume and no marker: the
  overlay needs the module, so Alertmanager cannot be on the egress (the Lite pack, lab layout
  lite, a sidecar other than sidecar-a): ``None``, no row. Anything else that does not fit: cannot tell.
- Receivers (R2): what scripts/render-alertmanager-config.sh picks, in its order: PagerDuty (key
  not empty; region us or eu, or no region file), else Slack, else the webhook. Slack and the
  webhook are presence flags only (``SWG_AM_SLACK_SET`` / ``SWG_AM_WEBHOOK_SET``, the same compose
  interpolation as Alertmanager's env), and every webhook counts as outbound. direct-chat, the mail
  engine on the compose network, is internal and never counts. A flag that is not in the env, or
  is not ``""`` or ``"1"``, cannot be tied to Alertmanager's env: cannot tell.
- Egress: the host agent's ``GET /v1/net/mgmt-egress`` (as directory_sync/reachability.py), which
  gives ready, degraded or not_ready, and no start time (so no countdown, R8).

Alertmanager v0.27.0 retries a failed notify for one group interval (5 minutes on every outside
route here), then again at each later flush while the problem fires; a problem that clears before
the egress reopens is never sent (step 0 report §3: notify/notify.go:796-797, dispatch/dispatch.go:435).
"""

from __future__ import annotations

import logging
import os
import stat as _stat_mod
from pathlib import Path
from typing import Any

import httpx

from .. import host_agent_client
from ..mail import pagerduty

logger = logging.getLogger(__name__)

MOUNTINFO = Path("/proc/self/mountinfo")
MARKER_ENV = "SWG_AM_MGMT_EGRESS"
SLACK_ENV = "SWG_AM_SLACK_SET"
WEBHOOK_ENV = "SWG_AM_WEBHOOK_SET"
EGRESS_STATE_PATH = "/v1/net/mgmt-egress"
EGRESS_TIMEOUT_SECONDS = 3.0
_EGRESS_STATES = {"ready": True, "degraded": True, "not_ready": False}
_REGIONS = (b"us", b"eu")
# The words of the Health row and the inbox notice (rulings R4, R5; the degraded text as ruled).
DETAIL = {
    "egress_not_used": "Alertmanager does not use the management egress on this box: notices leave by the default route.",
    "no_outbound_receiver": "No outside receiver (PagerDuty, Slack or a webhook) is set up: nothing waits on the management egress.",
    "ready": "Alert notices leave by the management address.",
    "degraded": "The management egress is failing; notices still leave and stop if it does not recover.",
    "not_ready": (
        "The management egress is closed: alert notices to PagerDuty, Slack or your webhook are held and "
        "retried every 5 minutes; a notice for a problem that clears before the egress reopens is never sent."
    ),
    "cannot_tell:receivers": "The appliance cannot tell which alert receivers are set up, so it cannot tell whether notices leave.",
    "cannot_tell:egress": "The appliance cannot tell whether Alertmanager's management egress is open, so it cannot tell whether notices leave.",
}


class CannotTell(Exception):
    """An input this check needs cannot be read or does not fit what the render reads."""


def volume_target() -> str:
    """Where the PagerDuty module mounts its volume on sidecar-a (compose/modules/alertmanager-pagerduty.yml)."""
    return str(pagerduty.KEY_DIR)


def _read_mountinfo() -> str:
    return MOUNTINFO.read_text(encoding="utf-8", errors="replace")


def _stat(path: Path) -> os.stat_result:
    return os.stat(path)


def _read_bytes(path: Path) -> bytes:
    return Path(path).read_bytes()


def _volume_mounted() -> bool | None:
    """True / False from this process's mount table (field 5 is the mount point); None when unreadable."""
    try:
        text = _read_mountinfo()
    except OSError as exc:
        logger.warning("alert notices path: mountinfo not readable (%s)", type(exc).__name__)
        return None
    target = volume_target()
    for line in text.splitlines():
        fields = line.split(" ")
        if len(fields) > 4 and fields[4] == target:
            return True
    return False


def membership() -> str:
    """``on`` | ``off`` | ``absent`` (Alertmanager cannot be on the egress here) | ``cannot_tell``."""
    mounted = _volume_mounted()
    marker = os.environ.get(MARKER_ENV)
    if mounted is None:
        return "cannot_tell"
    if not mounted:
        return "absent" if marker is None else "cannot_tell"
    if marker in ("on", "off"):
        return marker
    return "cannot_tell"


def applies() -> bool:
    """Whether this process judges the path (the inbox step and the bell's check list use it)."""
    return membership() != "absent"


def _flag(name: str) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        raise CannotTell(f"{name} is not set")
    if raw == "":
        return False
    if raw == "1":
        return True
    raise CannotTell(f"{name} is not a presence flag")


def _pagerduty_rendered() -> bool:
    """render-alertmanager-config.sh: ``[ -s routing.key ]``, and a region file (``[ -f ]``) that is
    us or eu once its newlines are removed; no region file is us."""
    key = pagerduty.KEY_DIR / pagerduty.KEY_NAME
    try:
        size = _stat(key).st_size
    except FileNotFoundError:
        return False
    except OSError as exc:
        raise CannotTell(f"routing key: {type(exc).__name__}") from exc
    if size <= 0:
        return False
    region = pagerduty.KEY_DIR / pagerduty.REGION_NAME
    try:
        if not _stat_mod.S_ISREG(_stat(region).st_mode):
            return True
        raw = _read_bytes(region)
    except FileNotFoundError:
        return True
    except OSError as exc:
        raise CannotTell(f"region: {type(exc).__name__}") from exc
    return raw.replace(b"\n", b"") in _REGIONS


def outbound_receiver() -> str | None:
    """``pagerduty`` | ``slack`` | ``webhook``: the outside receiver the render picks; None: none.
    Raises CannotTell when an input cannot be read (all three are read, in every case)."""
    pd = _pagerduty_rendered()
    slack = _flag(SLACK_ENV)
    webhook = _flag(WEBHOOK_ENV)
    if pd:
        return "pagerduty"
    if slack:
        return "slack"
    if webhook:
        return "webhook"
    return None


async def egress_state() -> tuple[str, str]:
    """(``ready`` | ``degraded`` | ``not_ready``, reason) from the host agent; CannotTell otherwise."""
    try:
        doc = await host_agent_client.host_agent_request("GET", EGRESS_STATE_PATH, timeout=EGRESS_TIMEOUT_SECONDS)
    except (httpx.HTTPError, OSError, ValueError) as exc:
        raise CannotTell(f"host agent: {type(exc).__name__}") from exc
    if not isinstance(doc, dict):
        raise CannotTell("host agent: not an object")
    state = doc.get("state")
    if state not in _EGRESS_STATES or doc.get("ready") is not _EGRESS_STATES[state]:
        raise CannotTell("host agent: no usable egress state")
    return str(state), str(doc.get("reason") or "")[:200]


async def view() -> dict[str, Any] | None:
    """None where Alertmanager cannot be on the egress (no row). Else ``state`` (``egress_not_used`` |
    ``no_outbound_receiver`` | ``ready`` | ``degraded`` | ``not_ready`` | ``cannot_tell``), ``reason``
    and ``receiver``. Never raises for a missing or bad input: that is ``cannot_tell``."""
    member = membership()
    if member == "absent":
        return None
    if member == "cannot_tell":
        return {"state": "cannot_tell", "reason": "cannot_tell:egress", "receiver": None}
    if member == "off":
        return {"state": "egress_not_used", "reason": "egress_not_used", "receiver": None}
    try:
        receiver = outbound_receiver()
    except CannotTell as exc:
        logger.warning("alert notices path: receivers cannot be told (%s)", exc)
        return {"state": "cannot_tell", "reason": "cannot_tell:receivers", "receiver": None}
    if receiver is None:
        return {"state": "no_outbound_receiver", "reason": "no_outbound_receiver", "receiver": None}
    try:
        state, why = await egress_state()
    except CannotTell as exc:
        logger.warning("alert notices path: egress cannot be told (%s)", exc)
        return {"state": "cannot_tell", "reason": "cannot_tell:egress", "receiver": receiver}
    if state == "ready":
        return {"state": "ready", "reason": None, "receiver": receiver}
    return {"state": state, "reason": f"egress_{state}:{why or 'unknown'}", "receiver": receiver}
