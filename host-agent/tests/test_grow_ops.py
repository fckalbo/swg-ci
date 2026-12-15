"""W4-HW-d grow-root host-agent helper."""

from __future__ import annotations

import os
from pathlib import Path

from swg_host_agent import grow_ops


def test_run_grow_root_ok(tmp_path: Path, monkeypatch):
    script = tmp_path / "priv"
    script.write_text("#!/bin/sh\necho grew\nexit 0\n", encoding="utf-8")
    script.chmod(0o755)
    monkeypatch.setenv("AMASTAN_PRIV_BIN", str(script))
    # Reload path used at call time
    monkeypatch.setattr(grow_ops, "_PRIV_BIN", str(script))
    out = grow_ops.run_grow_root()
    assert out["ok"] is True
    assert "grew" in out["stdout"]


def test_run_grow_root_fails(tmp_path: Path, monkeypatch):
    script = tmp_path / "priv"
    script.write_text("#!/bin/sh\necho nothing to grow >&2\nexit 1\n", encoding="utf-8")
    script.chmod(0o755)
    monkeypatch.setattr(grow_ops, "_PRIV_BIN", str(script))
    try:
        grow_ops.run_grow_root()
        raise AssertionError("expected RuntimeError")
    except RuntimeError as exc:
        assert "nothing to grow" in str(exc)
