"""Air-gap mirror readers for threat intel feeds."""

from __future__ import annotations

import logging
from pathlib import Path

from .. import config
from ..classifier_utils import normalize_threat_feed_url

logger = logging.getLogger(__name__)


def mirror_dir() -> Path:
    return Path(config.INTEL_MIRROR_DIR)


def mirror_available() -> bool:
    """True when mirror dir exists and has at least one non-empty feed file."""
    d = mirror_dir()
    if not d.is_dir():
        return False
    for p in d.iterdir():
        if p.is_file() and p.stat().st_size > 0 and not p.name.startswith("."):
            return True
    return False


def list_mirror_feeds() -> list[tuple[str, Path]]:
    """Return (source_name, path) for files under the mirror directory."""
    d = mirror_dir()
    if not d.is_dir():
        return []
    out: list[tuple[str, Path]] = []
    for p in sorted(d.iterdir()):
        if not p.is_file() or p.name.startswith(".") or p.stat().st_size == 0:
            continue
        # stem becomes source name, e.g. urlhaus.txt → urlhaus
        out.append((p.stem, p))
    return out


def parse_feed_text(text: str) -> list[str]:
    """Parse line-oriented URL feed (same rules as online threat_feed)."""
    urls: list[str] = []
    for raw_line in text.splitlines():
        line = normalize_threat_feed_url(raw_line)
        if not line or line.startswith("#"):
            continue
        if line.startswith("http://") or line.startswith("https://"):
            urls.append(line)
    return urls


def read_mirror_urls() -> tuple[list[str], list[str], bool]:
    """Load URLs from mirror files.

    Returns:
        (urls, errors, empty_mirror)
        empty_mirror True when dir missing or all files empty — inhibit stale alert.
    """
    feeds = list_mirror_feeds()
    if not feeds:
        return [], ["mirror_empty_or_missing"], True
    urls: list[str] = []
    errors: list[str] = []
    for source, path in feeds:
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
            parsed = parse_feed_text(text)
            urls.extend(parsed)
            logger.info("intel mirror source=%s urls=%s path=%s", source, len(parsed), path)
        except OSError as exc:
            errors.append(f"{source}: {exc}")
    return urls, errors, False
