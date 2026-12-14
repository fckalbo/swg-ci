#!/usr/bin/env python3
"""Unit tests for W-4 pf23-rbi-admin R37/R38 probe builders and decision helpers.

Updated for pf34 r3 (nsenter + host curl, rc kept, Access blocked title).
No appliance, no Docker, no public DNS. Canned outputs only.
Run: python3 -m pytest -q -p no:cacheprovider -o addopts= \\
  tests/productization/vm/test_audit_regressions_pf23_rbi.py
"""
from __future__ import annotations

import argparse
import json
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import audit_regressions as ar  # noqa: E402


def _resp(status: int, body=None) -> ar.Response:
    raw = b"" if body is None else (body if isinstance(body, (bytes, bytearray)) else json.dumps(body).encode())
    return ar.Response(status, {}, raw)


class FakeRbiCtx:
    """Duck-typed Ctx for R37/R38/R39: admin + box only. Counts DELETE /admin/rbi/sessions/{sid}."""

    def __init__(self):
        self.on_box = ["true"]
        self.token = "abc123"
        self.args = argparse.Namespace(box_timeout=30, host_from_guest="10.0.2.2")
        self.cleanup_users: list[str] = []
        self.enrolled: list[str] = []
        self.creds = _FakeCreds()
        self.login_hint = ""
        self.admin_calls: list[tuple] = []
        self._post_sessions: list = []
        self._box_out = [
            "SINK 10.0.2.2",
            "BOX_CONTROL 200 rc=0",
            "PROXY 10.0.0.79:80",
            "DIRECT 000 rc=7",
            "CODE 403 rc=0",
            "<title>Access blocked</title>",
        ]
        self._box_raise: BaseException | None = None
        self._user_create = _resp(201, {"username": "ok"})
        self._login = (200, {"Cookie": "swg_admin_session=other"})

    def super_session(self):
        return {"Cookie": "swg_admin_session=sup"}

    def probe_host(self, tag: str) -> str:
        return f"regress-{tag}-{self.token}.{ar.PROBE_TLD}"

    def add_block(self, host: str) -> None:
        return None

    def wait_blocked(self, url: str, wait: float | None = None) -> int:
        # pf37: r37 waits for the block to hold before it creates the session; the fake block holds at once.
        return 1

    def login(self, user: str, pw: str, totp_key_name: str | None = None):
        return self._login

    def queue_session_create(self, *responses):
        self._post_sessions.extend(responses)

    def admin(self, method: str, path: str, body=None, auth=None):
        self.admin_calls.append((method, path, body))
        if method == "POST" and path == "/admin/users":
            return self._user_create
        if method == "POST" and path == "/admin/rbi/sessions":
            if not self._post_sessions:
                raise AssertionError("session create queue empty")
            ans = self._post_sessions.pop(0)
            if isinstance(ans, BaseException):
                raise ans
            return ans
        if method == "DELETE" and path.startswith("/admin/rbi/sessions/"):
            return _resp(200, {"status": "destroyed"})
        return _resp(200, {"status": "ok"})

    def box(self, rid: str, script: str, timeout=None):
        if self._box_raise is not None:
            raise self._box_raise
        return list(self._box_out), 0

    def delete_calls(self) -> list[str]:
        out = []
        for method, path, _ in self.admin_calls:
            if method == "DELETE" and path.startswith("/admin/rbi/sessions/"):
                out.append(path.rsplit("/", 1)[-1])
        return out


class _FakeCreds:
    def get(self, key: str):
        return None

    def set(self, key: str, value: str) -> None:
        return None


class R37ProbeBuilderTests(unittest.TestCase):
    def test_script_reads_session_proxy_and_uses_curl_x(self):
        script = ar._r37_probe_script("rbi-abc", "blocked.example", "10.0.2.2", 18080)
        self.assertIn("policies.json", script)
        self.assertIn("HTTPProxy", script)
        self.assertIn("curl -x", script)
        self.assertIn("nsenter -t", script)
        self.assertIn("DIRECT", script)
        self.assertIn("blocked.example", script)
        self.assertNotIn("|| echo 000", script)
        self.assertNotIn("192.168.122.", script)

    def test_decide_direct_egress_answered_fails(self):
        out = [
            "SINK 10.0.2.2",
            "BOX_CONTROL 200 rc=0",
            "PROXY 10.0.0.79:80",
            "DIRECT 200 rc=0",
            "CODE 403 rc=0",
            "<title>Access blocked</title>",
        ]
        res = ar._decide_r37(sid="rbi-1", host="blocked.example", box_out=out, sink_hits=1)
        self.assertEqual(res.status, "FAIL")
        self.assertIn("session has direct egress (F-018)", res.detail)

    def test_decide_proxied_403_block_page_passes(self):
        out = [
            "SINK 10.0.2.2",
            "BOX_CONTROL 200 rc=0",
            "PROXY 10.0.0.79:80",
            "DIRECT 000 rc=7",
            "CODE 403 rc=0",
            "<title>Access blocked</title>",
        ]
        res = ar._decide_r37(sid="rbi-1", host="blocked.example", box_out=out, sink_hits=1)
        self.assertEqual(res.status, "PASS", res.detail)
        self.assertIn("Access blocked", res.detail)

    def test_decide_proxied_200_without_block_still_fails(self):
        out = [
            "SINK 10.0.2.2",
            "BOX_CONTROL 200 rc=0",
            "PROXY 10.0.0.79:80",
            "DIRECT 000 rc=7",
            "CODE 200 rc=0",
            "<html><h1>Example Domain</h1></html>",
        ]
        res = ar._decide_r37(sid="rbi-1", host="blocked.example", box_out=out, sink_hits=1)
        self.assertEqual(res.status, "FAIL")
        self.assertIn("without a block page", res.detail)


class R38ProbeBuilderTests(unittest.TestCase):
    def test_script_uses_goblin_sessions_network_only(self):
        script = ar._r38_probe_script("rbi-a", "rbi-b")
        self.assertIn("goblin-sessions", script)
        self.assertIn('index .NetworkSettings.Networks "goblin-sessions"', script)
        self.assertIn("SAMECID", script)
        self.assertIn("nsenter -t", script)
        self.assertNotIn("|| echo 000", script)
        self.assertNotIn("{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", script)

    def test_decide_equal_session_ids_cannot_decide(self):
        res = ar._decide_r38(
            sid_a="rbi-same",
            sid_b="rbi-same",
            box_out=["CONTROL 200 rc=0", "PEER 172.28.0.14 CODE 000 rc=7"],
        )
        self.assertEqual(res.status, "FAIL")
        self.assertIn("cannot decide", res.detail)
        self.assertIn("equal", res.detail.lower())

    def test_decide_same_container_cannot_decide(self):
        res = ar._decide_r38(
            sid_a="rbi-a",
            sid_b="rbi-b",
            box_out=["SAMECID", "CONTROL 200 rc=0", "PEER 172.28.0.14 CODE 000 rc=7"],
        )
        self.assertEqual(res.status, "FAIL")
        self.assertIn("cannot decide", res.detail)
        self.assertIn("same container", res.detail.lower())

    def test_decide_refused_still_passes(self):
        res = ar._decide_r38(
            sid_a="rbi-a",
            sid_b="rbi-b",
            box_out=["CONTROL 200 rc=0", "PEER 172.28.0.14 CODE 000 rc=7"],
        )
        self.assertEqual(res.status, "PASS", res.detail)
        self.assertIn("refused", res.detail)

    def test_decide_answered_still_fails(self):
        res = ar._decide_r38(
            sid_a="rbi-a",
            sid_b="rbi-b",
            box_out=["CONTROL 200 rc=0", "PEER 172.28.0.14 CODE 200 rc=0"],
        )
        self.assertEqual(res.status, "FAIL")
        self.assertIn("answered", res.detail)


class RbiSessionCleanupTests(unittest.TestCase):
    """R37/R38/R39 must DELETE every created sid on early FAIL return and on raised box()."""

    def test_r37_raised_box_still_deletes_created_sid(self):
        ctx = FakeRbiCtx()
        ctx.queue_session_create(_resp(201, {"kasm_id": "rbi-37", "rbi_session_id": "rbi-37"}))
        ctx._box_raise = ar.ProbeError("on-box hook failed (TimeoutExpired)")
        with self.assertRaises(ar.ProbeError):
            ar.r37(ctx)
        self.assertEqual(ctx.delete_calls(), ["rbi-37"])

    def test_r38_early_fail_after_first_create_still_deletes(self):
        ctx = FakeRbiCtx()
        ctx.queue_session_create(
            _resp(201, {"kasm_id": "rbi-38a", "rbi_session_id": "rbi-38a"}),
            _resp(429, {"detail": "busy"}),
        )
        res = ar.r38(ctx)
        self.assertEqual(res.status, "FAIL")
        self.assertIn("cannot decide", res.detail)
        self.assertEqual(ctx.delete_calls(), ["rbi-38a"])

    def test_r38_raised_box_still_deletes_both_sids(self):
        ctx = FakeRbiCtx()
        ctx.queue_session_create(
            _resp(201, {"kasm_id": "rbi-38a", "rbi_session_id": "rbi-38a"}),
            _resp(201, {"kasm_id": "rbi-38b", "rbi_session_id": "rbi-38b"}),
        )
        ctx._box_raise = ar.ProbeError("on-box hook failed (TimeoutExpired)")
        with self.assertRaises(ar.ProbeError):
            ar.r38(ctx)
        self.assertEqual(sorted(ctx.delete_calls()), ["rbi-38a", "rbi-38b"])

    def test_r39_early_fail_after_first_create_still_deletes(self):
        ctx = FakeRbiCtx()
        ctx.queue_session_create(
            _resp(201, {"kasm_id": "rbi-39a", "rbi_session_id": "rbi-39a",
                         "target_url": "https://regress-rbi-one-abc123.example/",
                         "url": "https://regress-rbi-one-abc123.example/"}),
            _resp(429, {"detail": "busy"}),
        )
        res = ar.r39(ctx)
        self.assertEqual(res.status, "FAIL")
        self.assertIn("cannot decide", res.detail)
        self.assertEqual(ctx.delete_calls(), ["rbi-39a"])


if __name__ == "__main__":
    unittest.main()
