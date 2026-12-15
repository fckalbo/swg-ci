"""W4-HW-d: run amastan-priv grow-root (Use new disk space)."""

from __future__ import annotations

import os
import subprocess
from typing import Any

_PRIV_BIN = os.environ.get("AMASTAN_PRIV_BIN", "/usr/local/sbin/amastan-priv")


def run_grow_root(*, timeout: float = 120.0) -> dict[str, Any]:
    try:
        proc = subprocess.run(
            [_PRIV_BIN, "grow-root"],
            capture_output=True,
            text=True,
            check=False,
            timeout=timeout,
        )
    except FileNotFoundError as exc:
        raise RuntimeError(f"amastan-priv not found at {_PRIV_BIN}") from exc
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError("grow-root timed out") from exc
    out = (proc.stdout or "").strip()
    err = (proc.stderr or "").strip()
    if proc.returncode != 0:
        raise RuntimeError(err or out or f"grow-root exited {proc.returncode}")
    return {"ok": True, "stdout": out, "stderr": err}
