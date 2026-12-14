#!/usr/bin/env python3
"""Unit tests for W3-PF30 R36: Lite/edition without a running dlp-engine.

Founder-approved (2026-12-12): when no RUNNING dlp-engine exists, R36 keeps R36A
(docker ps -a + DOCKER_RC=0) and decides from auditor GET /admin/effective-config
(modules.dlp state). Never PASS on a read failure. Running-container HIT/MISS path
is unchanged.

No appliance, no Docker, no public DNS. Fake ``ctx.box`` / ``ctx.admin`` only.
Run: python3 -m pytest -q -p no:cacheprovider -o addopts= \\
  tests/productization/vm/test_audit_regressions_pf25_r36.py
"""
from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import audit_regressions as ar  # noqa: E402


def _resp(status: int, body=None) -> ar.Response:
    if body is None:
        raw = b""
    elif isinstance(body, (bytes, bytearray)):
        raw = bytes(body)
    else:
        raw = json.dumps(body).encode()
    return ar.Response(status, {}, raw)


def _eff(*, state: str = "not_in_layout", reason: str = "default_off_lite",
         registry_state: str = "ok", include_dlp: bool = True) -> dict:
    modules: dict = {"core": {"state": "on", "reason": "core"}}
    if include_dlp:
        modules["dlp"] = {
            "state": state,
            "reason": reason,
            "pack_needed": "Business / Company (dlp_scanning)",
            "ram_mib": 512,
        }
    return {
        "layout": "lite",
        "registry_state": registry_state,
        "modules": modules,
    }


class FakeR36Ctx:
    """Duck-typed Ctx for R36: ``on_box`` + queued ``box()`` / optional ``admin`` answers."""

    def __init__(
        self,
        answers: list[list[str]] | None = None,
        *,
        admin_responses: list | None = None,
    ):
        self.on_box = ["true"]
        self._queue: list[list[str]] = [list(a) for a in (answers or [])]
        self.calls: list[tuple[str, str]] = []
        self.admin_calls: list[tuple[str, str]] = []
        self._admin_queue: list = list(admin_responses or [])

    def box(self, rid: str, script: str, timeout=None):
        self.calls.append((rid, script))
        if not self._queue:
            raise AssertionError(f"box queue empty on {rid}: {script[:120]}")
        return list(self._queue.pop(0)), 0

    def session(self, role: str) -> dict[str, str]:
        return {"Cookie": f"swg_admin_session={role}"}

    def admin(self, method: str, path: str, body=None, auth=None):
        self.admin_calls.append((method, path))
        if not self._admin_queue:
            raise AssertionError(f"admin queue empty on {method} {path}")
        ans = self._admin_queue.pop(0)
        if isinstance(ans, BaseException):
            raise ans
        if isinstance(ans, ar.Response):
            return ans
        if isinstance(ans, tuple) and len(ans) == 2:
            status, body = ans
            return _resp(status, body)
        return _resp(200, ans)


def _miss_lines() -> list[str]:
    return ["CID deadbeef"] + [f"MISS {k}" for k in ar.F131_KEYS]


def _hit_lines(*keys: str) -> list[str]:
    hits = set(keys) if keys else {ar.F131_KEYS[0]}
    lines = ["CID deadbeef"]
    for k in ar.F131_KEYS:
        lines.append(f"HIT {k}" if k in hits else f"MISS {k}")
    return lines


def _nodlp_clean() -> list[list[str]]:
    """R36 NODLP then R36A success with no any-state dlp-engine container."""
    return [["NODLP"], ["DOCKER_RC=0"]]


class R36NeedsBoxTests(unittest.TestCase):
    def test_needs_box_without_on_box(self):
        ctx = FakeR36Ctx()
        ctx.on_box = None
        with self.assertRaises(ar.NeedsBox):
            ar.r36(ctx)
        self.assertEqual(ctx.calls, [])
        self.assertEqual(ctx.admin_calls, [])


class R36RunningUnchangedTests(unittest.TestCase):
    def test_running_no_keys_passes(self):
        ctx = FakeR36Ctx([_miss_lines()])
        res = ar.r36(ctx)
        self.assertEqual(res.status, "PASS", res.detail)
        self.assertIn("holds none of the five keys", res.detail)
        self.assertEqual(len(ctx.calls), 1)
        self.assertEqual(ctx.calls[0][0], "R36")
        self.assertEqual(ctx.admin_calls, [])

    def test_running_hit_fails(self):
        ctx = FakeR36Ctx([_hit_lines("AI_DRILL_KEY")])
        res = ar.r36(ctx)
        self.assertEqual(res.status, "FAIL", res.detail)
        self.assertIn("AI_DRILL_KEY", res.detail)
        self.assertIn("holds", res.detail)
        self.assertEqual(len(ctx.calls), 1)
        self.assertEqual(ctx.admin_calls, [])


class R36AbsentEditionTests(unittest.TestCase):
    """No RUNNING dlp-engine: R36A then modules.dlp via GET /admin/effective-config."""

    def test_lite_absent_not_in_layout_passes(self):
        ctx = FakeR36Ctx(
            _nodlp_clean(),
            admin_responses=[_eff(state="not_in_layout", reason="default_off_lite")],
        )
        res = ar.r36(ctx)
        self.assertEqual(res.status, "PASS", res.detail)
        self.assertIn("dlp-engine is not part of this edition", res.detail)
        self.assertIn("module dlp not_in_layout, default_off_lite", res.detail)
        self.assertIn("no dlp-engine container", res.detail)
        self.assertNotIn("this check is for Community", res.detail)
        self.assertEqual([rid for rid, _ in ctx.calls], ["R36", "R36A"])
        self.assertEqual(ctx.admin_calls, [("GET", "/admin/effective-config")])

    def test_dlp_off_passes(self):
        ctx = FakeR36Ctx(
            _nodlp_clean(),
            admin_responses=[_eff(state="off", reason="operator_or_deploy_off")],
        )
        res = ar.r36(ctx)
        self.assertEqual(res.status, "PASS", res.detail)
        self.assertIn("module dlp off, operator_or_deploy_off", res.detail)

    def test_dlp_not_licensed_passes(self):
        ctx = FakeR36Ctx(
            _nodlp_clean(),
            admin_responses=[_eff(state="not_licensed", reason="licence_dlp_scanning")],
        )
        res = ar.r36(ctx)
        self.assertEqual(res.status, "PASS", res.detail)
        self.assertIn("module dlp not_licensed, licence_dlp_scanning", res.detail)

    def test_dlp_on_fails(self):
        ctx = FakeR36Ctx(
            _nodlp_clean(),
            admin_responses=[_eff(state="on", reason="enabled")],
        )
        res = ar.r36(ctx)
        self.assertEqual(res.status, "FAIL", res.detail)
        self.assertEqual(res.detail, "dlp module is on but no dlp-engine is running")

    def test_dlp_preview_fails(self):
        ctx = FakeR36Ctx(
            _nodlp_clean(),
            admin_responses=[_eff(state="preview", reason="preview_module")],
        )
        res = ar.r36(ctx)
        self.assertEqual(res.status, "FAIL", res.detail)
        self.assertEqual(res.detail, "dlp module is preview but no dlp-engine is running")

    def test_stopped_container_fails(self):
        ctx = FakeR36Ctx(
            [
                ["NODLP"],
                ["deadbeef exited dlp-engine", "DOCKER_RC=0"],
            ],
            admin_responses=[_eff()],  # must not be consulted
        )
        res = ar.r36(ctx)
        self.assertEqual(res.status, "FAIL", res.detail)
        self.assertIn("dlp-engine container present but not running (exited)", res.detail)
        self.assertEqual(ctx.admin_calls, [])

    def test_r36a_docker_read_failure_cannot_decide(self):
        """Empty/failed R36A must not continue to effective-config → PASS."""
        ctx = FakeR36Ctx(
            [
                ["NODLP"],
                [],  # R36A: no DOCKER_RC success marker
            ],
            admin_responses=[_eff()],
        )
        res = ar.r36(ctx)
        self.assertEqual(res.status, "FAIL", res.detail)
        self.assertIn("cannot decide", res.detail)
        self.assertNotIn("not part of this edition", res.detail)
        self.assertEqual([rid for rid, _ in ctx.calls], ["R36", "R36A"])
        self.assertEqual(ctx.admin_calls, [])

    def test_r36a_docker_error_line_cannot_decide(self):
        """A docker stderr line must not become 'present but not running'."""
        ctx = FakeR36Ctx(
            [
                ["NODLP"],
                [
                    "Cannot connect to the Docker daemon at unix:///var/run/docker.sock. "
                    "Is the docker daemon running?",
                    "DOCKER_RC=1",
                ],
            ],
        )
        res = ar.r36(ctx)
        self.assertEqual(res.status, "FAIL", res.detail)
        self.assertIn("cannot decide", res.detail)
        self.assertNotIn("present but not running", res.detail)
        self.assertEqual(ctx.admin_calls, [])

    def test_r36a_error_line_with_success_rc_ignored(self):
        """Even with DOCKER_RC=0, stderr-shaped lines are not containers; module status decides."""
        ctx = FakeR36Ctx(
            [
                ["NODLP"],
                [
                    "Cannot connect to the Docker daemon at unix:///var/run/docker.sock. "
                    "Is the docker daemon running?",
                    "DOCKER_RC=0",
                ],
            ],
            admin_responses=[_eff(state="not_in_layout", reason="default_off_lite")],
        )
        res = ar.r36(ctx)
        self.assertEqual(res.status, "PASS", res.detail)
        self.assertIn("not part of this edition", res.detail)
        self.assertEqual(ctx.admin_calls, [("GET", "/admin/effective-config")])

    def test_api_500_cannot_decide(self):
        ctx = FakeR36Ctx(_nodlp_clean(), admin_responses=[_resp(500, {"detail": "boom"})])
        res = ar.r36(ctx)
        self.assertEqual(res.status, "FAIL", res.detail)
        self.assertIn("cannot decide", res.detail)
        self.assertIn("500", res.detail)

    def test_bad_json_cannot_decide(self):
        ctx = FakeR36Ctx(_nodlp_clean(), admin_responses=[_resp(200, b"not-json{")])
        res = ar.r36(ctx)
        self.assertEqual(res.status, "FAIL", res.detail)
        self.assertIn("cannot decide", res.detail)

    def test_registry_state_missing_cannot_decide(self):
        body = _eff()
        del body["registry_state"]
        ctx = FakeR36Ctx(_nodlp_clean(), admin_responses=[body])
        res = ar.r36(ctx)
        self.assertEqual(res.status, "FAIL", res.detail)
        self.assertIn("cannot decide", res.detail)

    def test_registry_state_not_ok_cannot_decide(self):
        ctx = FakeR36Ctx(
            _nodlp_clean(),
            admin_responses=[_eff(registry_state="registry_missing")],
        )
        res = ar.r36(ctx)
        self.assertEqual(res.status, "FAIL", res.detail)
        self.assertIn("cannot decide", res.detail)
        self.assertIn("registry_state", res.detail)

    def test_modules_dlp_missing_cannot_decide(self):
        ctx = FakeR36Ctx(
            _nodlp_clean(),
            admin_responses=[_eff(include_dlp=False)],
        )
        res = ar.r36(ctx)
        self.assertEqual(res.status, "FAIL", res.detail)
        self.assertIn("cannot decide", res.detail)
        self.assertIn("modules.dlp", res.detail)


if __name__ == "__main__":
    unittest.main()
