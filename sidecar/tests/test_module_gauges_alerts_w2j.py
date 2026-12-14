"""W2-J: module gauges + gated down alerts (never on absent module gauge)."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest

from sidecar.app import classifier_metrics
from sidecar.app import config as config_mod
from sidecar.app import metrics_api as metrics_mod
from sidecar.app.modules import registry_loader

ROOT = Path(__file__).resolve().parents[2]
ALERT_RULES = ROOT / "monitoring" / "prometheus" / "alert-rules.yml"


def _alert_expr(name: str) -> str:
    text = ALERT_RULES.read_text(encoding="utf-8")
    lines = text.splitlines()
    start = None
    for i, line in enumerate(lines):
        if line.strip() == f"- alert: {name}":
            start = i
            break
    assert start is not None, name
    expr_lines: list[str] = []
    in_expr = False
    for line in lines[start + 1 :]:
        if line.startswith("      - alert:") or line.startswith("  - name:"):
            break
        stripped = line.strip()
        if stripped.startswith("expr:"):
            rest = stripped[len("expr:") :].strip()
            if rest == "|":
                in_expr = True
                continue
            return rest
        if in_expr:
            if stripped.startswith("for:") or stripped.startswith("labels:"):
                break
            expr_lines.append(stripped)
    assert expr_lines, name
    return " ".join(expr_lines)


def test_clamav_down_only_when_module_gauge_is_one() -> None:
    expr = _alert_expr("ClamAVDown")
    assert "amastan_filescan_module_enabled" in expr
    assert "max(amastan_filescan_module_enabled)==1" in expr.replace(" ", "")
    # Absent *up* series is noisy while the module is on; absent module gauge is not.
    assert "absent(amastan_clamav_up)" in expr
    assert "absent(amastan_filescan_module_enabled)" not in expr


def test_ai_classification_down_only_when_module_gauge_is_one() -> None:
    expr = _alert_expr("AiClassificationDown")
    assert "amastan_ai_module_enabled" in expr
    assert "max(amastan_ai_module_enabled)==1" in expr.replace(" ", "")
    assert "absent(swg_ai_available)" in expr
    assert "absent(amastan_ai_module_enabled)" not in expr


def test_module_edition_gauges_absent_is_separate_warning() -> None:
    expr = _alert_expr("ModuleEditionGaugesAbsent")
    assert "absent(amastan_ai_module_enabled)" in expr
    assert "absent(amastan_filescan_module_enabled)" in expr
    text = ALERT_RULES.read_text(encoding="utf-8")
    assert "Appliance is not reporting which modules it has" in text


@pytest.mark.asyncio
async def test_module_gauges_set_without_opening_health(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SWG_LAYOUT", "standard")
    monkeypatch.setenv("SWG_PACK", "community")
    monkeypatch.delenv("SWG_MODULES_ENABLED", raising=False)
    registry_loader.load_registry_raw.cache_clear()

    metrics_mod.refresh_edition_module_gauges()
    assert metrics_mod.amastan_filescan_module_enabled._value.get() == 1.0
    assert metrics_mod.amastan_ai_module_enabled._value.get() == 1.0

    monkeypatch.setenv("SWG_LAYOUT", "lite")
    monkeypatch.setenv("SWG_PACK", "lite")
    registry_loader.load_registry_raw.cache_clear()
    metrics_mod.refresh_edition_module_gauges()
    assert metrics_mod.amastan_filescan_module_enabled._value.get() == 0.0
    assert metrics_mod.amastan_ai_module_enabled._value.get() == 0.0


@pytest.mark.asyncio
async def test_swg_ai_available_not_forced_one_when_ai_off(monkeypatch: pytest.MonkeyPatch) -> None:
    """Lite / AI not in edition: never set swg_ai_available to 1."""
    from fastapi.testclient import TestClient

    from sidecar.app import classifier as classifier_mod
    from sidecar.app import database as database_mod
    from sidecar.app import main as app_main
    from sidecar.tests.test_main_lifespan_edges import _FakeRedis, _patch_lifespan_deps

    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(config_mod, "DEV_MODE", False)
    monkeypatch.setattr(config_mod, "SWG_ML_DISABLED", False)
    monkeypatch.setenv("SWG_LAYOUT", "lite")
    monkeypatch.setenv("SWG_PACK", "lite")
    monkeypatch.delenv("SWG_MODULES_ENABLED", raising=False)
    registry_loader.load_registry_raw.cache_clear()
    monkeypatch.setattr(database_mod, "redis_client", _FakeRedis())
    monkeypatch.setattr(database_mod, "ensure_bootstrap_admin_user", AsyncMock())
    classifier_metrics.swg_ai_available.set(0)
    get_mock = AsyncMock(side_effect=AssertionError("must not probe Triton"))
    with TestClient(app_main.app) as client:
        monkeypatch.setattr(classifier_mod, "http_client", MagicMock(get=get_mock))
        r = client.get("/health")
    assert r.status_code == 200
    assert r.json()["ai"] == "off"
    assert classifier_metrics.swg_ai_available._value.get() == 0.0
    get_mock.assert_not_called()


def test_module_gauges_use_livemax_multiprocess_mode() -> None:
    assert getattr(metrics_mod.amastan_filescan_module_enabled, "_multiprocess_mode", None) == "livemax"
    assert getattr(metrics_mod.amastan_ai_module_enabled, "_multiprocess_mode", None) == "livemax"


def test_module_gauge_livemax_ignores_dead_worker_file(tmp_path: Path) -> None:
    """Two workers; dead leaves stale 0, live has 1 → scrape returns the live value.

    PROMETHEUS_MULTIPROC_DIR must be set before prometheus_client is imported, so
    the whole scenario runs in a fresh interpreter.
    """
    import subprocess
    import sys

    script = f"""
import os, sys
os.environ["PROMETHEUS_MULTIPROC_DIR"] = {str(tmp_path)!r}
from prometheus_client import CollectorRegistry, Gauge, generate_latest
from prometheus_client import multiprocess as mp

# Worker A (dies): writes 0
g = Gauge("amastan_w2j_mod_enabled", "t", multiprocess_mode="livemax", registry=CollectorRegistry())
g.set(0.0)
dead_pid = os.getpid()
# Spawn live worker as child that writes 1 and stays briefly
import multiprocessing as mproc

def live_worker(path):
    os.environ["PROMETHEUS_MULTIPROC_DIR"] = path
    # Child already inherited imports; set 1
    from prometheus_client import CollectorRegistry, Gauge
    g2 = Gauge("amastan_w2j_mod_enabled", "t", multiprocess_mode="livemax", registry=CollectorRegistry())
    g2.set(1.0)
    import time; time.sleep(2)

p = mproc.Process(target=live_worker, args=({str(tmp_path)!r},))
p.start()
import time; time.sleep(0.5)
mp.mark_process_dead(dead_pid)
registry = CollectorRegistry()
mp.MultiProcessCollector(registry)
text = generate_latest(registry).decode()
p.join(timeout=5)
matched = [ln for ln in text.splitlines() if ln.startswith("amastan_w2j_mod_enabled ")]
assert matched, text
assert matched[0].endswith(" 1.0"), matched
print("OK")
"""
    proc = subprocess.run(
        [sys.executable, "-c", script],
        capture_output=True,
        text=True,
        check=False,
        env={**dict(**{k: v for k, v in __import__("os").environ.items() if k != "PROMETHEUS_MULTIPROC_DIR"}), "PROMETHEUS_MULTIPROC_DIR": str(tmp_path)},
    )
    assert proc.returncode == 0, proc.stderr or proc.stdout
    assert "OK" in proc.stdout


def test_promtool_rule_file_exists_for_ci() -> None:
    assert ALERT_RULES.is_file()
    for name in ("ClamAVDown", "AiClassificationDown", "ModuleEditionGaugesAbsent"):
        assert name in ALERT_RULES.read_text(encoding="utf-8")
