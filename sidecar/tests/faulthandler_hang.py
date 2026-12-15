"""W4-T1: arm Python faulthandler dumps when a hang-prone test stalls.

Uses the same mechanism as pytest's built-in ``faulthandler_timeout`` ini/CLI option
(``faulthandler.dump_traceback_later``). Prefer this over adding ``pytest-timeout`` to
the sidecar venv unless a future report justifies pinning that plugin.
"""

from __future__ import annotations

import faulthandler
import sys
from contextlib import contextmanager
from collections.abc import Iterator


@contextmanager
def armed(timeout_sec: float, *, file=None) -> Iterator[None]:
    """Dump all-thread stacks if the enclosing test/block exceeds ``timeout_sec``."""
    if timeout_sec <= 0:
        yield
        return
    out = sys.stderr if file is None else file
    faulthandler.enable(file=out, all_threads=True)
    faulthandler.dump_traceback_later(timeout_sec, repeat=False, file=out)
    try:
        yield
    finally:
        faulthandler.cancel_dump_traceback_later()
