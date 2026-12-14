"""Network provisioning state persistence."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from .models import NetworkDesiredDocument, NetworkState

STATE_DIR = Path("/var/lib/ai-swg/network")
STATE_FILE = STATE_DIR / "state"
DESIRED_FILE = STATE_DIR / "desired.json"
APPLIED_FILE = STATE_DIR / "applied.json"
TRIAL_FILE = STATE_DIR / "trial.json"

STAGING_NETPLAN = Path("/etc/netplan/90-appliance-staging.yaml")
PRODUCTION_NETPLAN = Path("/etc/netplan/99-ai-swg-appliance.yaml")


def ensure_state_dir() -> None:
    STATE_DIR.mkdir(parents=True, exist_ok=True)


def read_state() -> NetworkState:
    ensure_state_dir()
    if not STATE_FILE.is_file():
        return "FACTORY"
    raw = STATE_FILE.read_text(encoding="utf-8").strip().upper()
    if raw in ("FACTORY", "BOOTSTRAP", "PROVISIONING", "CONFIGURED", "LOCKED"):
        return raw  # type: ignore[return-value]
    return "FACTORY"


def write_state(state: NetworkState) -> None:
    ensure_state_dir()
    STATE_FILE.write_text(f"{state}\n", encoding="utf-8")


def read_desired() -> NetworkDesiredDocument | None:
    if not DESIRED_FILE.is_file():
        return None
    data = json.loads(DESIRED_FILE.read_text(encoding="utf-8"))
    return NetworkDesiredDocument.model_validate(data)


def write_desired(doc: NetworkDesiredDocument) -> None:
    ensure_state_dir()
    DESIRED_FILE.write_text(
        json.dumps(doc.model_dump(mode="json"), indent=2) + "\n",
        encoding="utf-8",
    )


def read_applied() -> NetworkDesiredDocument | None:
    if not APPLIED_FILE.is_file():
        return None
    data = json.loads(APPLIED_FILE.read_text(encoding="utf-8"))
    return NetworkDesiredDocument.model_validate(data)


def write_applied(doc: NetworkDesiredDocument) -> None:
    ensure_state_dir()
    APPLIED_FILE.write_text(
        json.dumps(doc.model_dump(mode="json"), indent=2) + "\n",
        encoding="utf-8",
    )


def write_trial(timeout_seconds: int) -> None:
    ensure_state_dir()
    TRIAL_FILE.write_text(
        json.dumps(
            {
                "started_at": datetime.now(timezone.utc).isoformat(),
                "timeout_seconds": timeout_seconds,
            }
        )
        + "\n",
        encoding="utf-8",
    )


def read_trial() -> dict | None:
    if not TRIAL_FILE.is_file():
        return None
    return json.loads(TRIAL_FILE.read_text(encoding="utf-8"))


def clear_trial() -> None:
    TRIAL_FILE.unlink(missing_ok=True)
