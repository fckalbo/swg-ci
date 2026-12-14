"""Load config/modules/registry.yaml from the appliance or repo checkout."""

from __future__ import annotations

import logging
import os
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

logger = logging.getLogger(__name__)


def _candidate_paths() -> list[Path]:
    out: list[Path] = []
    env = (os.getenv("SWG_MODULES_REGISTRY_PATH") or "").strip()
    if env:
        out.append(Path(env))
    out.append(Path("/config/modules/registry.yaml"))
    out.append(Path("/swg-repo/config/modules/registry.yaml"))
    repo = Path(__file__).resolve().parents[3]
    out.append(repo / "config/modules/registry.yaml")
    return out


@lru_cache(maxsize=1)
def load_registry_raw() -> dict[str, Any]:
    for path in _candidate_paths():
        if path.is_file():
            return yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    logger.error(
        "Module registry not found (checked SWG_MODULES_REGISTRY_PATH and well-known paths)"
    )
    return {}


def load_registry() -> dict[str, Any]:
    data = load_registry_raw()
    mods = data.get("modules") or {}
    return {str(k): (v or {}) for k, v in mods.items()}


def load_pack_defaults() -> dict[str, dict[str, Any]]:
    data = load_registry_raw()
    pd = data.get("pack_defaults") or {}
    return {str(k): (v or {}) for k, v in pd.items() if isinstance(v, dict)}


# One cache (the parsed file). Callers and tests that reset the registry with
# load_registry.cache_clear() must also drop the pack defaults, so all three share it.
load_registry.cache_clear = load_registry_raw.cache_clear  # type: ignore[attr-defined]
load_pack_defaults.cache_clear = load_registry_raw.cache_clear  # type: ignore[attr-defined]


def registry_available() -> bool:
    return bool(load_registry())


def current_layout() -> str:
    layout = (os.getenv("SWG_LAYOUT") or "ha").strip().lower()
    if layout not in ("lite", "standard", "ha"):
        return "ha"
    return layout


def current_pack() -> str | None:
    pack = (os.getenv("SWG_PACK") or "").strip().lower()
    if pack in ("lite", "community"):
        return pack
    layout = current_layout()
    if layout == "lite":
        return "lite"
    return None


def enabled_ids_from_env() -> set[str] | None:
    """Explicit deploy selection from ``--modules``.

    Unset or empty string → layout defaults (+ S8 ``FF_*`` overlay in effective.py).
    Non-empty CSV → authoritative module list (includes ``core`` when deploy set it).
    """
    if "SWG_MODULES_ENABLED" not in os.environ:
        return None
    raw = (os.environ.get("SWG_MODULES_ENABLED") or "").strip()
    if not raw:
        return None
    return {p.strip() for p in raw.split(",") if p.strip()}
