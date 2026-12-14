"""W3-P r2/r3: sidecar exports redis_memory_* for RedisMemoryHigh (no fake 0 on error).

r3: under Gunicorn multiprocess, Gauge.remove() is a no-op, so gate the alert on
redis_memory_scrape_ok (set every refresh) instead of relying on series absence alone.
"""

from __future__ import annotations

import os
import subprocess
import sys
import textwrap
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest
from prometheus_client import generate_latest

ROOT = Path(__file__).resolve().parents[2]
ALERT_RULES = ROOT / "monitoring" / "prometheus" / "alert-rules-w3p-redis.yml"


def _samples_for(metric_name: str) -> list[str]:
    """Return exposition lines that carry a sample for metric_name (not HELP/TYPE)."""
    lines = generate_latest().decode("utf-8").splitlines()
    return [ln for ln in lines if ln.startswith(metric_name + "{") or ln.startswith(metric_name + " ")]


@pytest.mark.asyncio
async def test_redis_memory_gauges_set_from_info_memory(monkeypatch: pytest.MonkeyPatch) -> None:
    from sidecar.app import classifier_metrics as cm
    from sidecar.app import database as database_mod

    client = MagicMock()
    client.info = AsyncMock(
        return_value={
            "used_memory": 900,
            "maxmemory": 1000,
        }
    )
    monkeypatch.setattr(database_mod, "redis_client", client)

    # Start from a clean slate (absent memory series; scrape_ok forced to 0).
    if hasattr(cm, "clear_redis_memory_gauges"):
        cm.clear_redis_memory_gauges()
    assert _samples_for("redis_memory_used_bytes") == []
    assert _samples_for("redis_memory_max_bytes") == []

    await cm.refresh_redis_memory_gauges()

    used = _samples_for("redis_memory_used_bytes")
    maxb = _samples_for("redis_memory_max_bytes")
    assert used, "redis_memory_used_bytes must be exported after a successful INFO memory"
    assert maxb, "redis_memory_max_bytes must be exported after a successful INFO memory"
    assert any("900" in ln for ln in used)
    assert any("1000" in ln for ln in maxb)
    scrape_ok = _samples_for("redis_memory_scrape_ok")
    assert scrape_ok, "redis_memory_scrape_ok must be set every refresh"
    assert any(ln.endswith(" 1.0") or ln.endswith(" 1") for ln in scrape_ok), scrape_ok
    client.info.assert_awaited_with("memory")


@pytest.mark.asyncio
async def test_redis_memory_gauges_absent_on_error_never_fake_zero(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from sidecar.app import classifier_metrics as cm
    from sidecar.app import database as database_mod

    client = MagicMock()
    client.info = AsyncMock(return_value={"used_memory": 400, "maxmemory": 1000})
    monkeypatch.setattr(database_mod, "redis_client", client)
    await cm.refresh_redis_memory_gauges()
    assert _samples_for("redis_memory_used_bytes")
    assert _samples_for("redis_memory_max_bytes")
    assert any(ln.endswith(" 1.0") or ln.endswith(" 1") for ln in _samples_for("redis_memory_scrape_ok"))

    # INFO failure must drop the series in single-process (never leave a fake 0) and
    # always set scrape_ok=0 (the multiproc-safe signal).
    client.info = AsyncMock(side_effect=RuntimeError("redis down"))
    await cm.refresh_redis_memory_gauges()
    assert _samples_for("redis_memory_used_bytes") == [], "must be absent on error (not 0)"
    assert _samples_for("redis_memory_max_bytes") == [], "must be absent on error (not 0)"
    scrape_ok = _samples_for("redis_memory_scrape_ok")
    assert scrape_ok, "scrape_ok must remain present (0) after a failed scrape"
    assert any(ln.endswith(" 0.0") or ln.endswith(" 0") for ln in scrape_ok), scrape_ok

    monkeypatch.setattr(database_mod, "redis_client", None)
    await cm.refresh_redis_memory_gauges()
    assert _samples_for("redis_memory_used_bytes") == []
    assert _samples_for("redis_memory_max_bytes") == []
    scrape_ok = _samples_for("redis_memory_scrape_ok")
    assert any(ln.endswith(" 0.0") or ln.endswith(" 0") for ln in scrape_ok), scrape_ok


def test_metrics_handler_refreshes_redis_memory_gauges() -> None:
    """GET /metrics must refresh Redis memory gauges (same scrape hook as DLP backpressure)."""
    from pathlib import Path

    text = (Path(__file__).resolve().parents[1] / "app" / "main.py").read_text(encoding="utf-8")
    assert "refresh_redis_memory_gauges" in text, (
        "main.py /metrics must await refresh_redis_memory_gauges so Prometheus scrapes live series"
    )


def test_classifier_metrics_defines_redis_exporter_compatible_names() -> None:
    from sidecar.app import classifier_metrics as cm

    assert hasattr(cm, "redis_memory_used_bytes")
    assert hasattr(cm, "redis_memory_max_bytes")
    assert hasattr(cm, "redis_memory_scrape_ok")
    assert hasattr(cm, "refresh_redis_memory_gauges")
    assert cm.redis_memory_used_bytes._name == "redis_memory_used_bytes"
    assert cm.redis_memory_max_bytes._name == "redis_memory_max_bytes"
    assert cm.redis_memory_scrape_ok._name == "redis_memory_scrape_ok"
    # Multiproc: max/livesum family (livemax matches sibling redis_memory_* gauges).
    mode = getattr(cm.redis_memory_scrape_ok, "_multiprocess_mode", None)
    assert mode in ("livemax", "max", "livesum"), mode


def test_redis_memory_high_alert_gated_on_scrape_ok() -> None:
    """RedisMemoryHigh must require scrape_ok so stale multiproc samples cannot fire alone."""
    text = ALERT_RULES.read_text(encoding="utf-8")
    assert "RedisMemoryHigh" in text
    assert "redis_memory_scrape_ok" in text, "alert must gate on redis_memory_scrape_ok"
    # Compact the expr block for a stable substring check.
    compact = " ".join(text.split())
    assert "redis_memory_scrape_ok" in compact
    assert "== 1" in compact or "max(redis_memory_scrape_ok)" in compact


def test_redis_memory_scrape_ok_under_multiprocess(tmp_path: Path) -> None:
    """PROMETHEUS_MULTIPROC_DIR before Gauge build: remove() leaves used_bytes; scrape_ok=0.

    Mirrors sidecar/tests/test_module_gauges_alerts_w2j.py (fresh interpreter).
    """
    script = textwrap.dedent(
        f"""
        import asyncio
        import os
        import sys
        from pathlib import Path
        from unittest.mock import AsyncMock, MagicMock

        os.environ["PROMETHEUS_MULTIPROC_DIR"] = {str(tmp_path)!r}
        # Repo root on path so "sidecar.app" imports resolve.
        sys.path.insert(0, {str(ROOT)!r})

        from prometheus_client import CollectorRegistry, generate_latest
        from prometheus_client import multiprocess as mp

        # Import AFTER multiproc dir is set so Gauge construction is multiproc-aware.
        from sidecar.app import classifier_metrics as cm
        from sidecar.app import database as database_mod

        def samples(name: str) -> list[str]:
            registry = CollectorRegistry()
            mp.MultiProcessCollector(registry)
            lines = generate_latest(registry).decode().splitlines()
            return [ln for ln in lines if ln.startswith(name + "{{") or ln.startswith(name + " ")]

        async def main() -> None:
            client = MagicMock()
            client.info = AsyncMock(return_value={{"used_memory": 900, "maxmemory": 1000}})
            database_mod.redis_client = client
            await cm.refresh_redis_memory_gauges()
            assert samples("redis_memory_used_bytes"), samples("redis_memory_used_bytes")
            assert any(ln.endswith(" 1.0") or ln.endswith(" 1") for ln in samples("redis_memory_scrape_ok"))

            client.info = AsyncMock(side_effect=RuntimeError("redis down"))
            await cm.refresh_redis_memory_gauges()

            # Multiproc: remove() is a no-op — used_bytes may still be present.
            used = samples("redis_memory_used_bytes")
            assert used, "expected stale used_bytes under multiproc after remove(); got empty"
            scrape_ok = samples("redis_memory_scrape_ok")
            assert scrape_ok, scrape_ok
            assert any(ln.endswith(" 0.0") or ln.endswith(" 0") for ln in scrape_ok), scrape_ok
            print("OK")

        asyncio.run(main())
        """
    )
    env = {k: v for k, v in os.environ.items() if k != "PROMETHEUS_MULTIPROC_DIR"}
    env["PROMETHEUS_MULTIPROC_DIR"] = str(tmp_path)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    proc = subprocess.run(
        [sys.executable, "-c", script],
        capture_output=True,
        text=True,
        check=False,
        env=env,
        cwd=str(ROOT),
    )
    assert proc.returncode == 0, proc.stderr or proc.stdout
    assert "OK" in proc.stdout
