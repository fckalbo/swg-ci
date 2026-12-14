"""Load pilot SaaS whitelist seed file for first-boot Redis seeding."""

from __future__ import annotations

import logging
import os
from pathlib import Path

logger = logging.getLogger(__name__)

_DEFAULT_SEED_PATH = Path(__file__).resolve().parents[2] / "config" / "pilot-saas-whitelist-seed.txt"


def pilot_saas_seed_path() -> Path:
    raw = (os.getenv("PILOT_SAAS_WHITELIST_SEED_PATH") or "").strip()
    return Path(raw) if raw else _DEFAULT_SEED_PATH


def load_pilot_saas_seed_domains() -> list[str]:
    """Return lowercased hostnames from the pilot seed file (comments/blanks skipped)."""
    path = pilot_saas_seed_path()
    if not path.is_file():
        logger.warning("pilot SaaS whitelist seed file missing: %s", path)
        return []
    domains: list[str] = []
    seen: set[str] = set()
    try:
        for line in path.read_text(encoding="utf-8").splitlines():
            raw = line.split("#", 1)[0].strip().lower()
            if not raw or raw in seen:
                continue
            seen.add(raw)
            domains.append(raw)
    except OSError:
        logger.warning("pilot SaaS whitelist seed read failed: %s", path, exc_info=True)
        return []
    return domains
