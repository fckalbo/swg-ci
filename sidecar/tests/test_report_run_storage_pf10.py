"""W2-PF10 (persona Samira, finding 22): "Run now" on a Web activity report answered "Internal server error".

On the proof image the sidecar runs as uid 10005; ``/data`` is root's and no product layout mounts
``/data/report-artifacts`` (only the HA lab does), so ``artifact_store._root()`` failed to create it with
"Permission denied", outside the runner's ``try``: a bare 500. A report that cannot be saved now says so
(503 ``report_storage_unavailable`` with the directory and the reason); the image and the product layouts
give the sidecar a writable report directory (tests/scripts/test_report_artifact_dirs_static.py).
"""

from __future__ import annotations

import os
from pathlib import Path
from unittest.mock import AsyncMock

import pytest
from fastapi import HTTPException

from sidecar.app import config, database
from sidecar.app.auth import Identity
from sidecar.app.reporting import generators, routes, runner


@pytest.fixture
def report_env(monkeypatch):
    monkeypatch.setattr(generators, "generate_web_activity", AsyncMock(return_value=(b"<html>ok</html>", "text/html")))
    monkeypatch.setattr(database, "mongo_collection", None)
    monkeypatch.setattr(database, "report_artifacts_collection", None, raising=False)


@pytest.mark.asyncio
async def test_a_report_that_cannot_be_saved_says_why(report_env, monkeypatch, tmp_path: Path) -> None:
    locked = tmp_path / "data"
    locked.mkdir()
    os.chmod(locked, 0o555)
    try:
        monkeypatch.setattr(config, "REPORT_ARTIFACT_DIR", str(locked / "report-artifacts"))
        out = await runner.run_report_job(report_id="web_activity_summary", period="daily", fmt="html")
        assert out["ok"] is False and out["status"] == 503, out
        assert out["error"] == "report_storage_unavailable"
        assert str(locked / "report-artifacts") in out["honesty"] and "not writable" in out["honesty"], out

        with pytest.raises(HTTPException) as e:
            await routes.create_job(routes.JobBody(report_id="web_activity_summary", period="daily", format="html"),
                                    Identity(user_id="samira", tenant_id="global", claims={}, roles=["admin"]))
        assert e.value.status_code == 503 and e.value.detail["error"] == "report_storage_unavailable"
    finally:
        os.chmod(locked, 0o755)


@pytest.mark.asyncio
async def test_a_report_runs_when_its_directory_is_writable(report_env, monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setattr(config, "REPORT_ARTIFACT_DIR", str(tmp_path / "report-artifacts"))
    out = await runner.run_report_job(report_id="web_activity_summary", period="daily", fmt="html")
    assert out["ok"] is True, out
    saved = list((tmp_path / "report-artifacts").rglob("*.html"))
    assert len(saved) == 1 and saved[0].read_bytes() == b"<html>ok</html>"
