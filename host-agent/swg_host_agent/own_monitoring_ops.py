"""W9-6 §5.2: "Use my monitoring" on the HA lab host. The Go ``amastan-agent`` does the same on built images.

``apply(body)`` takes ``{"own_monitoring": true|false}`` and runs ``apply-own-monitoring.sh on|off``
(a fixed path; no environment override, ruling W9-1 TEST-OVERRIDES) with a fixed clean environment
(``CHILD_ENV``, ruling W9-6 P3-FOLD). The script and the module
resolver decide what stops or starts; the body never names a service. The reply is the script's
last stdout line, checked: ``{"state", "stopped", "started"}``, never Prometheus or Alertmanager.

Exit 3 from the script is ruling Q3: the operator's module list names ``obs_full`` while the switch
would be on. That is refused with fixed words (``CONFLICT``), the same in the sidecar and the Go agent.
"""

from __future__ import annotations

import json
import logging
import re
import subprocess
from typing import Any

logger = logging.getLogger(__name__)

APPLY_CMD = "/home/swg/swg-project/scripts/appliance/apply-own-monitoring.sh"
# Below the sidecar's 120 s call timeout, so the sidecar hears this agent's answer.
APPLY_TIMEOUT_S = 110.0
BODY_KEYS = frozenset({"own_monitoring"})
NEVER = frozenset({"prometheus_ha", "alertmanager"})
CONFLICT_EXIT = 3
CONFLICT = (
    "Use my monitoring (SWG_OWN_MONITORING) cannot be on while the operator's module list "
    "(--modules or /etc/amastan/modules.yaml) names obs_full. Remove obs_full from that list first, "
    "or leave Use my monitoring off. Nothing changed."
)
_NAME = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,62}$")
# Ruling W9-6 P3-FOLD: the script gets this fixed environment, never the agent's own (no PYTHON*,
# LD_*, proxy or token variable reaches it); the same set as the Go priv path's priv.CleanExecEnv.
CHILD_ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8", "HOME": "/root", "USER": "root"}


class Conflict(Exception):
    """Ruling W9-6 Q3: the switch and the operator's module list disagree; nothing changed."""


def _check(body: Any) -> bool:
    if not isinstance(body, dict) or set(body) != BODY_KEYS or not isinstance(body.get("own_monitoring"), bool):
        raise ValueError("body: {own_monitoring: true|false}")
    return body["own_monitoring"]


def _reply(stdout: str, on: bool) -> dict[str, Any]:
    lines = [ln for ln in (stdout or "").splitlines() if ln.strip()]
    try:
        out = json.loads(lines[-1]) if lines else None
    except ValueError:
        out = None
    if not isinstance(out, dict) or set(out) != {"state", "stopped", "started"}:
        raise RuntimeError("own monitoring: unexpected reply from the apply script")
    if out["state"] != ("on" if on else "off"):
        raise RuntimeError("own monitoring: the apply script reports another state")
    for key in ("stopped", "started"):
        names = out[key]
        if not isinstance(names, list) or not all(isinstance(n, str) and _NAME.fullmatch(n) for n in names):
            raise RuntimeError("own monitoring: unexpected service list from the apply script")
        if NEVER & set(names):
            logger.error("own monitoring: the apply script reported a never-switchable service")
            raise RuntimeError("own monitoring: the apply script named Prometheus or Alertmanager")
    return {"state": out["state"], "stopped": list(out["stopped"]), "started": list(out["started"])}


def apply(body: Any) -> dict[str, Any]:
    """Raises ValueError (refused body), Conflict (Q3, nothing changed) or RuntimeError (failed)."""
    on = _check(body)
    cmd = [APPLY_CMD, "on" if on else "off"]
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, check=False, timeout=APPLY_TIMEOUT_S, env=dict(CHILD_ENV)
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise RuntimeError("own monitoring: the apply script did not run") from exc
    if proc.returncode == CONFLICT_EXIT:
        logger.info("own monitoring: refused, the operator's module list names obs_full")
        raise Conflict(CONFLICT)
    if proc.returncode != 0:
        logger.warning("own monitoring: apply-own-monitoring.sh %s exited %s", cmd[1], proc.returncode)
        raise RuntimeError("own monitoring change failed")
    out = _reply(proc.stdout, on)
    logger.info("own monitoring: %s (stopped %d, started %d)", out["state"], len(out["stopped"]), len(out["started"]))
    return out
