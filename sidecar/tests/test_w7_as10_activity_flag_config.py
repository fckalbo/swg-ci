"""W7 AS-10 P4 (build plan §14): the install flag ``AMASTAN_ACTIVITY_SENSOR_ALLOWED`` reads off by default.

``sidecar/app/config.py`` reads it with default 0 when the line is absent, and what the compose module
``compose/modules/activity-sensor-env.yml`` hands each sidecar (``${AMASTAN_ACTIVITY_SENSOR_ALLOWED:-0}``)
reads off both when the stack ``.env`` has no line and when the line holds the module's default. ``1`` reads
on, so the probe is not off by construction. config.py is loaded as a fresh copy per case; the live module is
not reloaded, so no other test's patch moves.
"""

from __future__ import annotations

import importlib.util
import re
from pathlib import Path
from types import ModuleType

import pytest
import yaml

REPO = Path(__file__).resolve().parents[2]
FLAG = "AMASTAN_ACTIVITY_SENSOR_ALLOWED"
MODULE = REPO / "compose/modules/activity-sensor-env.yml"
SIDECARS = ("sidecar-a", "sidecar-b", "sidecar-c", "sidecar-d")
_LINE = re.compile(r"^%s=\$\{%s:-([^}]*)\}$" % (FLAG, FLAG))


def _fresh_config(monkeypatch: pytest.MonkeyPatch, value: str | None) -> ModuleType:
    if value is None:
        monkeypatch.delenv(FLAG, raising=False)
    else:
        monkeypatch.setenv(FLAG, value)
    spec = importlib.util.spec_from_file_location("sidecar.app._cfg_flag_probe", REPO / "sidecar/app/config.py")
    probe = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(probe)
    return probe


def _module_defaults() -> dict[str, str]:
    """The ``:-`` default the compose module gives each sidecar for the flag (the one line it sets)."""
    doc = yaml.safe_load(MODULE.read_text(encoding="utf-8"))
    out: dict[str, str] = {}
    for name, svc in (doc.get("services") or {}).items():
        lines = [ln for ln in (svc or {}).get("environment") or [] if str(ln).startswith(FLAG + "=")]
        assert len(lines) == 1, f"{name}: expected one {FLAG} line, found {lines}"
        m = _LINE.match(str(lines[0]))
        assert m, f"{name}: {lines[0]!r} is not {FLAG}=${{{FLAG}:-<default>}}"
        out[name] = m.group(1)
    return out


def test_config_reads_the_flag_off_when_the_line_is_absent(monkeypatch: pytest.MonkeyPatch) -> None:
    assert _fresh_config(monkeypatch, None).AMASTAN_ACTIVITY_SENSOR_ALLOWED is False
    assert _fresh_config(monkeypatch, "1").AMASTAN_ACTIVITY_SENSOR_ALLOWED is True


def test_the_compose_modules_default_and_an_absent_line_both_read_off(monkeypatch: pytest.MonkeyPatch) -> None:
    defaults = _module_defaults()
    assert sorted(defaults) == sorted(SIDECARS), defaults
    assert set(defaults.values()) == {"0"}, defaults
    # No line in the stack .env: compose substitutes the module default, the sidecar gets "0".
    for name, default in defaults.items():
        assert _fresh_config(monkeypatch, default).AMASTAN_ACTIVITY_SENSOR_ALLOWED is False, name
    # A layout without the module (Lite): no variable at all.
    assert _fresh_config(monkeypatch, None).AMASTAN_ACTIVITY_SENSOR_ALLOWED is False
    assert _fresh_config(monkeypatch, "1").AMASTAN_ACTIVITY_SENSOR_ALLOWED is True
