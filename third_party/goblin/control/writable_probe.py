"""Startup check: every declared writable directory is usable by this uid."""

from __future__ import annotations

import logging
import os
from collections.abc import Sequence
from pathlib import Path

logger = logging.getLogger(__name__)


def assert_writable_directories(dirs: Sequence[Path]) -> None:
    uid = os.getuid()
    seen: set[str] = set()
    for raw in dirs:
        d = Path(raw).resolve()
        key = str(d)
        if key in seen:
            continue
        seen.add(key)
        try:
            d.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            logger.error("cannot write %s as uid=%s: %s", d, uid, exc)
            raise SystemExit(1) from exc
        probe = d / f".goblin-write-probe-{os.getpid()}"
        try:
            probe.write_text("ok", encoding="utf-8")
            probe.unlink(missing_ok=True)
        except OSError as exc:
            logger.error("cannot write %s as uid=%s: %s", d, uid, exc)
            raise SystemExit(1) from exc