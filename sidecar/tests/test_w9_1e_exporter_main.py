"""W9-1e §12.1: the ``siem-exporter`` entry point (``sidecar/siem_exporter_main.py``).

- the healthcheck needs no listener: it reads the age of the alive file;
- the process refuses to start without ``SWG_SIEM_EXPORTER=1`` (fail closed: a sidecar image
  started with the wrong env never becomes a second sender);
- its leader lock is its own key, never the sidecar's background leader;
- one tick touches the alive file and, as leader, writes the heartbeat and serves the Test queue;
- nothing in the file opens a listening socket.
"""

from __future__ import annotations

import asyncio
import importlib.util
import os
import re
import time
from pathlib import Path

import pytest

MAIN = Path(__file__).resolve().parents[1] / "siem_exporter_main.py"


def _load():
    spec = importlib.util.spec_from_file_location("siem_exporter_main", MAIN)
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


def test_the_entry_point_exists_and_opens_no_listener() -> None:
    src = MAIN.read_text(encoding="utf-8")
    for pat in (r"\.bind\(", r"\blisten\(", r"start_server", r"uvicorn", r"gunicorn", r"0\.0\.0\.0", r"HTTPServer"):
        assert not re.search(pat, src), pat
    assert "swg:siem:exporter:leader" in src


def test_the_healthcheck_reads_the_alive_file(tmp_path: Path) -> None:
    mod = _load()
    alive = tmp_path / "alive"
    assert mod.healthcheck(alive) == 1, "no file is unhealthy"
    alive.write_text("")
    assert mod.healthcheck(alive) == 0
    old = time.time() - 61
    os.utime(alive, (old, old))
    assert mod.healthcheck(alive) == 1, "older than 60 s is unhealthy"


def test_it_refuses_to_start_without_the_exporter_flag(monkeypatch: pytest.MonkeyPatch) -> None:
    mod = _load()
    monkeypatch.delenv("SWG_SIEM_EXPORTER", raising=False)
    assert mod.main([]) == 2
    monkeypatch.setenv("SWG_SIEM_EXPORTER", "0")
    assert mod.main([]) == 2


def test_its_leader_lock_is_not_the_sidecar_lock() -> None:
    mod = _load()
    from sidecar.app import config as config_mod

    assert mod.LEADER_KEY == "swg:siem:exporter:leader"
    assert mod.LEADER_KEY != "swg:sidecar:background_leader"
    assert config_mod.BACKGROUND_LEADER_LOCK_KEY == "swg:sidecar:background_leader", "loading must not move it"


def test_one_tick_touches_alive_and_serves_as_leader(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    mod = _load()
    calls: list[str] = []

    async def _beat():
        calls.append("beat")

    async def _test_once():
        calls.append("test")
        return False

    monkeypatch.setattr(mod, "_heartbeat", _beat)
    monkeypatch.setattr(mod, "_test_once", _test_once)
    alive = tmp_path / "alive"
    monkeypatch.setattr(mod, "_is_leader", lambda: False)
    asyncio.run(mod.tick(alive))
    assert alive.is_file() and calls == [], "not leader: alive only"
    monkeypatch.setattr(mod, "_is_leader", lambda: True)
    asyncio.run(mod.tick(alive))
    assert calls == ["beat", "test"]


def test_a_failing_heartbeat_does_not_stop_the_tick(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    mod = _load()
    seen: list[str] = []

    async def _beat():
        raise ConnectionError("redis down")

    async def _test_once():
        seen.append("test")
        return False

    monkeypatch.setattr(mod, "_heartbeat", _beat)
    monkeypatch.setattr(mod, "_test_once", _test_once)
    monkeypatch.setattr(mod, "_is_leader", lambda: True)
    asyncio.run(mod.tick(tmp_path / "alive"))
    assert seen == ["test"]
