"""Unit tests for sidecar/app/selftest/store.py."""

from __future__ import annotations

import json
from pathlib import Path

from sidecar.app.selftest import store


def test_read_last_report_missing(tmp_path: Path) -> None:
    assert store.read_last_report(str(tmp_path / "missing.json")) is None


def test_classify_state_dir_missing(tmp_path: Path) -> None:
    path = tmp_path / "nested" / "last.json"
    report, reason = store.classify_last_report(str(path))
    assert report is None and reason == "state_dir_missing"


def test_classify_no_report(tmp_path: Path) -> None:
    path = tmp_path / "last.json"
    report, reason = store.classify_last_report(str(path))
    assert report is None and reason == "no_report"


def test_read_last_report_valid(tmp_path: Path) -> None:
    path = tmp_path / "last.json"
    payload = {"version": 1, "summary": {"fail": 0, "pass": 3}}
    path.write_text(json.dumps(payload), encoding="utf-8")
    assert store.read_last_report(str(path)) == payload


def test_report_has_failures() -> None:
    assert store.report_has_failures({"summary": {"fail": 1}}) is True
    assert store.report_has_failures({"summary": {"fail": 0}}) is False
    assert store.report_has_failures({}) is False


def test_write_run_request(tmp_path: Path) -> None:
    req = tmp_path / "sub" / "selftest.request"
    store.write_run_request(str(req))
    assert req.is_file()
    assert req.read_text(encoding="utf-8")
