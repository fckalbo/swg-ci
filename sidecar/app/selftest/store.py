"""Read-only access to ``amastan selftest`` last report and request-file trigger (doc 24 §7)."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any


def classify_last_report(path: str) -> tuple[dict[str, Any] | None, str | None]:
    """Return ``(report, reason)``. ``reason`` is set only when ``report`` is None."""
    p = Path(path)
    if not p.parent.is_dir():
        return None, "state_dir_missing"
    if not p.is_file():
        return None, "no_report"
    report = _load_report_file(p)
    if report is None:
        return None, "no_report"
    return report, None


def read_last_report(path: str) -> dict[str, Any] | None:
    """Load ``last.json`` if present and valid. Never raises."""
    p = Path(path)
    if not p.is_file():
        return None
    return _load_report_file(p)


def _load_report_file(p: Path) -> dict[str, Any] | None:
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError):
        return None
    return data if isinstance(data, dict) else None




def report_failure_count(report: dict[str, Any]) -> int:
    """Return the fail count from a self-test report summary."""
    summary = report.get("summary")
    if not isinstance(summary, dict):
        return 0
    try:
        return max(0, int(summary.get("fail", 0)))
    except (TypeError, ValueError):
        return 0


def report_has_failures(report: dict[str, Any]) -> bool:
    return report_failure_count(report) > 0


def write_run_request(path: str) -> None:
    """Touch ``selftest.request`` so ``amastan-selftest.path`` starts a run on the host."""
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(datetime.now(UTC).isoformat(), encoding="utf-8")
