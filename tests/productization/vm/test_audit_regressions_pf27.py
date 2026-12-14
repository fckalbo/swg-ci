#!/usr/bin/env python3
"""Unit tests for W2-PF27 (proof attempt 10: N20 block-hold control, N21 cleanup after Redis).

Round 3 (CTO): no automatic reclaim; a host listed in the owned-blocks file (any earlier
run or target key) is a harness leftover that blocks R07/R08/R15/R29 as cannot-decide.

Fakes the Admin API and the proxy only. No appliance, no public DNS, no Docker.
Run: python3 -m pytest -q -p no:cacheprovider -o addopts= tests/productization/vm/test_audit_regressions_pf27.py
"""
from __future__ import annotations

import argparse
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import audit_regressions as ar  # noqa: E402


def _resp(status: int, body=None, headers=None) -> ar.Response:
    raw = b"" if body is None else (body if isinstance(body, (bytes, bytearray)) else json.dumps(body).encode())
    return ar.Response(status, {k.lower(): v for k, v in (headers or {}).items()}, raw)


class FakeHarness:
    """Duck-typed stand-in for Ctx: admin API + proxy only."""

    def __init__(
        self,
        *,
        block_wait: float = 12.0,
        signin_wait: float = 8.0,
        owned_path: Path | None = None,
        admin_url: str = "https://fake-admin.test",
        box_id: str = "",
    ):
        self.args = argparse.Namespace(
            block_wait=block_wait,
            cleanup_wait=3.0,
            signin_wait=signin_wait,
            owned_blocks_file=str(owned_path) if owned_path else "",
            admin_url=admin_url,
        )
        self.admin_base = admin_url.rstrip("/")
        self.box_id = box_id
        self.block_host = "example.com"
        self.block_preexisting = False
        self.block_added = False
        self.block_ready = None
        self.block_error = ""
        self.cleanup_users: list[str] = []
        self.extra_blocks: list[str] = []
        self.extra_allows: list[str] = []
        self.redis_stopped: list[str] = []
        self.redis_touched = False
        self.redis_back_at: float | None = None
        self.sessions: dict = {}
        self.super_error = ""
        self.last_login_status: int | None = None
        self.login_hint = ""
        self.heal_backup = ""
        self.ports_restore = None
        self.crafted_backups: list[str] = []
        self.on_box = None
        self.notes: list[str] = []
        self._proxy_answers: list = []
        self._admin_answers: dict[str, list] = {}
        self.proxy_calls: list[str] = []
        self.admin_calls: list[tuple] = []

    def super_session(self):
        return {"Cookie": "swg_admin_session=fake"}

    def queue_proxy(self, *statuses_or_responses):
        for x in statuses_or_responses:
            if isinstance(x, ar.Response):
                self._proxy_answers.append(x)
            elif isinstance(x, Exception):
                self._proxy_answers.append(x)
            else:
                st = int(x)
                if st == 403:
                    self._proxy_answers.append(_resp(403))
                elif st == 200:
                    self._proxy_answers.append(_resp(200, headers={ar.UPSTREAM_HEADER: "1"}))
                else:
                    self._proxy_answers.append(_resp(st, headers={ar.UPSTREAM_HEADER: "1"}))

    def queue_admin(self, path: str, *responses):
        self._admin_answers.setdefault(path, []).extend(responses)

    def proxy_get(self, url: str, headers=None, timeout=None):
        self.proxy_calls.append(url)
        if not self._proxy_answers:
            raise ar.ProbeError("proxy queue empty")
        ans = self._proxy_answers.pop(0)
        if isinstance(ans, Exception):
            raise ans
        return ans

    def admin(self, method: str, path: str, body=None, auth=None):
        self.admin_calls.append((method, path, body))
        q = self._admin_answers.get(path, [])
        if not q:
            return _resp(200, {"status": "ok"})
        ans = q.pop(0)
        if isinstance(ans, Exception):
            raise ans
        return ans

    def remove_block(self, host: str, *, retry: bool = False) -> int:
        if retry:
            r = ar.admin_write_retry(self, "POST", "/admin/blocklist/remove", {"domain": host})
        else:
            r = self.admin("POST", "/admin/blocklist/remove", {"domain": host}, auth=self.super_session())
        if r.status == 200:
            if host in self.extra_blocks:
                self.extra_blocks.remove(host)
            ar.forget_owned_block(self, host)
        return r.status


class TestN20BlockHold(unittest.TestCase):
    def setUp(self):
        self.clock = [1000.0]

        def mono():
            return self.clock[0]

        def sleep(s):
            self.clock[0] += float(s)

        self.patches = [
            mock.patch.object(ar.time, "monotonic", side_effect=mono),
            mock.patch.object(ar.time, "sleep", side_effect=sleep),
        ]
        for p in self.patches:
            p.start()
            self.addCleanup(p.stop)

    def _add_ok(self, h: FakeHarness, status: str = "added"):
        h.queue_admin("/admin/blocklist/add", _resp(200, {"status": status, "domain": h.block_host}))

    def test_403_then_200_does_not_report_ready(self):
        """N20: one 403 then an upstream 200 means the block does not yet hold across workers."""
        h = FakeHarness(block_wait=10.0)
        self._add_ok(h)
        # First control is 403 (worker A), then 200 (worker B still on the old snapshot), then 200s.
        h.queue_proxy(403, 200, 200, 200, 200, 200, 200, 200, 200, 200, 200)
        with self.assertRaises(ar.SetupError) as cm:
            ar.ensure_block(h)
        self.assertIn("cannot decide", str(cm.exception))
        self.assertIs(h.block_ready, False)
        # Must not have stopped after the first 403.
        self.assertGreater(len(h.proxy_calls), 1)

    def test_steady_403_for_hold_reports_ready(self):
        """N20: consecutive 403s spanning at least 5 s mark the control ready."""
        h = FakeHarness(block_wait=30.0)
        self._add_ok(h)
        h.queue_proxy(*([403] * 20))
        ar.ensure_block(h)
        self.assertIs(h.block_ready, True)
        self.assertTrue(h.block_added)
        self.assertFalse(h.block_preexisting)
        # The hold window itself is at least BLOCK_HOLD_S of wall time under the fake clock.
        self.assertGreaterEqual(self.clock[0] - 1000.0, ar.BLOCK_HOLD_S - 0.01)

    def test_block_never_holds_cannot_decide(self):
        """N20: never seeing a held block is cannot-decide, never PASS."""
        h = FakeHarness(block_wait=6.0)
        self._add_ok(h)
        h.queue_proxy(*([200] * 20))
        with self.assertRaises(ar.SetupError) as cm:
            ar.ensure_block(h)
        self.assertIn("cannot decide", str(cm.exception))
        self.assertIs(h.block_ready, False)


class TestN21CleanupAndLeftovers(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="pf27-"))
        self.owned = self.tmp / "owned-blocks"
        self.clock = [5000.0]
        self._locks: list = []

        def mono():
            return self.clock[0]

        def sleep(s):
            self.clock[0] += float(s)

        self.patches = [
            mock.patch.object(ar.time, "monotonic", side_effect=mono),
            mock.patch.object(ar.time, "sleep", side_effect=sleep),
        ]
        for p in self.patches:
            p.start()
            self.addCleanup(p.stop)

    def tearDown(self):
        for h in self._locks:
            ar.release_owned_blocks_lock(h)
        for p in self.tmp.glob("*"):
            p.unlink(missing_ok=True)
        self.tmp.rmdir()

    def _lock(self, h: FakeHarness) -> FakeHarness:
        self.assertTrue(ar.acquire_owned_blocks_lock(h))
        self._locks.append(h)
        return h

    def test_503_then_200_remove_is_retried_and_cleaned(self):
        """N21: cleanup retries block-list remove on 5xx until it works."""
        h = self._lock(FakeHarness(owned_path=self.owned, signin_wait=10.0))
        h.block_added = True
        h.redis_touched = True
        h.redis_back_at = self.clock[0]
        h.queue_admin(
            "/admin/blocklist/remove",
            _resp(503, {"detail": "redis"}),
            _resp(503, {"detail": "redis"}),
            _resp(200, {"status": "removed", "domain": h.block_host}),
        )
        # After removal, proxy no longer blocks.
        h.queue_proxy(200)
        notes = ar.cleanup(h)
        joined = "\n".join(notes)
        self.assertIn("block-list entry removed", joined)
        self.assertNotIn("by hand", joined)
        removes = [c for c in h.admin_calls if c[1] == "/admin/blocklist/remove"]
        self.assertGreaterEqual(len(removes), 3)

    def test_operator_preexisting_is_loud_and_not_removed(self):
        """N21: an entry the operator added (not in our owned file) stays; summary says checks were not on a new block."""
        h = self._lock(FakeHarness(owned_path=self.owned, block_wait=30.0))
        h.queue_admin("/admin/blocklist/add", _resp(200, {"status": "already_present", "domain": "example.com"}))
        h.queue_proxy(*([403] * 20))
        ar.ensure_block(h)
        self.assertTrue(h.block_preexisting)
        self.assertFalse(h.block_added)
        self.assertIs(h.block_ready, True)
        notes = ar.cleanup(h)
        joined = "\n".join(notes)
        self.assertIn("not tested on a newly blocked host", joined)
        self.assertIn("example.com", joined)
        # Never issued a remove for an entry we did not add.
        removes = [c for c in h.admin_calls if c[1] == "/admin/blocklist/remove"]
        self.assertEqual(removes, [])

    def test_failed_cleanup_records_leftover_note(self):
        """N21: after retries still 5xx → NOTE names each leftover and records it for the next run."""
        h = self._lock(FakeHarness(owned_path=self.owned, signin_wait=3.0))
        h.block_added = True
        h.extra_blocks = ["regress-why-aaaaaa.example"]
        h.redis_touched = True
        h.redis_back_at = self.clock[0]
        # Primary host remove always 503; extra_blocks remove always 503.
        h.queue_admin(
            "/admin/blocklist/remove",
            *([_resp(503, {"detail": "down"})] * 30),
        )
        notes = ar.cleanup(h)
        joined = "\n".join(notes)
        self.assertIn("example.com", joined)
        self.assertTrue("NOTE" in joined or "leftover" in joined.lower() or "by hand" in joined)
        owned = self.owned.read_text(encoding="utf-8") if self.owned.is_file() else ""
        self.assertIn("example.com", owned)
        # Next run must not be told to reclaim — operator removes by hand.
        self.assertNotIn("reclaim", joined.lower())


class TestPf27Round3NoReclaimLeftovers(unittest.TestCase):
    """CTO r3: reclaim is gone; listed leftovers (any target/URL) make R07 cannot-decide and are never removed."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="pf27-r3-"))
        self.owned = self.tmp / "owned-blocks"
        self.clock = [7000.0]
        self._locks: list = []

        def mono():
            return self.clock[0]

        def sleep(s):
            self.clock[0] += float(s)

        self.patches = [
            mock.patch.object(ar.time, "monotonic", side_effect=mono),
            mock.patch.object(ar.time, "sleep", side_effect=sleep),
        ]
        for p in self.patches:
            p.start()
            self.addCleanup(p.stop)

    def tearDown(self):
        for h in self._locks:
            ar.release_owned_blocks_lock(h)
        for p in self.tmp.glob("*"):
            p.unlink(missing_ok=True)
        self.tmp.rmdir()

    def _lock(self, h: FakeHarness) -> FakeHarness:
        self.assertTrue(ar.acquire_owned_blocks_lock(h))
        self._locks.append(h)
        return h

    def _write_v1_other_target(self, host: str, target: str = "https://other-admin.test|box-other") -> None:
        self.owned.write_text(
            f"{ar.OWNED_BLOCKS_MAGIC}\n# target {target}\n{host}\n",
            encoding="utf-8",
        )

    def test_reclaim_owned_blocks_is_removed(self):
        """Automatic reclaim (and its API) must not exist."""
        self.assertFalse(
            hasattr(ar, "reclaim_owned_blocks"),
            "reclaim_owned_blocks must be removed entirely; leftovers block checks instead",
        )

    def test_listed_leftover_from_other_target_is_cannot_decide_and_not_removed(self):
        """P3 r2 regression: leftover under another target key is never preexisting PASS; never removed."""
        self._write_v1_other_target("example.com")
        h = self._lock(FakeHarness(owned_path=self.owned, admin_url="https://fake-admin.test", box_id="box-here", block_wait=30.0))
        h.queue_admin("/admin/blocklist/add", _resp(200, {"status": "already_present", "domain": "example.com"}))
        with self.assertRaises(ar.SetupError) as cm:
            ar.ensure_block(h)
        msg = str(cm.exception)
        self.assertIn("cannot decide", msg.lower())
        self.assertIn("example.com", msg)
        self.assertIn(str(self.owned), msg)
        self.assertTrue("by hand" in msg.lower() or "delete" in msg.lower())
        self.assertFalse(h.block_preexisting)
        self.assertIs(h.block_ready, False)
        removes = [c for c in h.admin_calls if c[1] == "/admin/blocklist/remove"]
        self.assertEqual(removes, [])
        self.assertIn("example.com", self.owned.read_text(encoding="utf-8"))

    def test_listed_leftover_from_other_url_form_is_cannot_decide(self):
        """Leftover recorded under a different admin URL form still blocks R07 as cannot-decide."""
        self._write_v1_other_target(
            "example.com",
            target="https://127.0.0.1:19843|box1",
        )
        h = self._lock(
            FakeHarness(
                owned_path=self.owned,
                admin_url="https://localhost:19843",
                box_id="box1",
                block_wait=30.0,
            )
        )
        h.queue_admin("/admin/blocklist/add", _resp(200, {"status": "already_present", "domain": "example.com"}))
        with self.assertRaises(ar.SetupError) as cm:
            ar.ensure_block(h)
        msg = str(cm.exception).lower()
        self.assertIn("cannot decide", msg)
        self.assertIn("example.com", msg)
        self.assertFalse(h.block_preexisting)
        self.assertEqual([c for c in h.admin_calls if c[1] == "/admin/blocklist/remove"], [])

    def test_listed_leftover_is_never_sent_a_remove_at_run_start(self):
        """No remove is issued for a listed leftover during setup (reclaim gone; ensure_block does not remove)."""
        self._write_v1_other_target("example.com")
        h = self._lock(FakeHarness(owned_path=self.owned, block_wait=30.0, signin_wait=5.0))
        # Run-start equivalent: flock acquired, no reclaim call exists, ensure_block must not remove.
        self.assertFalse(hasattr(ar, "reclaim_owned_blocks"))
        h.queue_admin("/admin/blocklist/add", _resp(200, {"status": "already_present", "domain": "example.com"}))
        with self.assertRaises(ar.SetupError):
            ar.ensure_block(h)
        removes = [c for c in h.admin_calls if c[1] == "/admin/blocklist/remove"]
        self.assertEqual(removes, [])
        self.assertIn("example.com", self.owned.read_text(encoding="utf-8"))

    def test_contended_flock_listed_host_cannot_decide(self):
        """Second concurrent run: flock NOTE path; listed leftover → cannot-decide, no remove."""
        h1 = FakeHarness(owned_path=self.owned, admin_url="https://fake-admin.test")
        self.assertTrue(ar.acquire_owned_blocks_lock(h1))
        self._locks.append(h1)
        ar.remember_owned_block(h1, "example.com")

        h2 = FakeHarness(owned_path=self.owned, admin_url="https://fake-admin.test", block_wait=30.0)
        held = ar.acquire_owned_blocks_lock(h2)
        self.assertFalse(held)
        h2.queue_admin("/admin/blocklist/add", _resp(200, {"status": "already_present", "domain": "example.com"}))
        with self.assertRaises(ar.SetupError) as cm:
            ar.ensure_block(h2)
        msg = str(cm.exception).lower()
        self.assertIn("cannot decide", msg)
        self.assertIn("example.com", msg)
        self.assertFalse(h2.block_preexisting)
        self.assertIs(h2.block_ready, False)
        removes = [c for c in h2.admin_calls if c[1] == "/admin/blocklist/remove"]
        self.assertEqual(removes, [])
        self.assertIn("example.com", self.owned.read_text(encoding="utf-8"))

    def test_same_target_listed_leftover_cannot_decide_without_remove(self):
        """Same-host leftover listed in the owned file: cannot-decide; never refresh-remove."""
        h = self._lock(FakeHarness(owned_path=self.owned, block_wait=30.0, signin_wait=3.0))
        ar.remember_owned_block(h, h.block_host)
        h.queue_admin("/admin/blocklist/add", _resp(200, {"status": "already_present", "domain": h.block_host}))
        with self.assertRaises(ar.SetupError) as cm:
            ar.ensure_block(h)
        msg = str(cm.exception).lower()
        self.assertIn("cannot decide", msg)
        self.assertIn(h.block_host, str(cm.exception))
        self.assertIn("by hand", msg)
        self.assertFalse(h.block_preexisting)
        self.assertIs(h.block_ready, False)
        removes = [c for c in h.admin_calls if c[1] == "/admin/blocklist/remove"]
        self.assertEqual(removes, [])

    def test_add_block_listed_leftover_cannot_decide_without_remove(self):
        """R29 path: harness leftover sink → cannot-decide; never remove."""
        h = self._lock(FakeHarness(owned_path=self.owned, signin_wait=3.0))
        host = "sink.example"
        ar.remember_owned_block(h, host)
        h.queue_admin("/admin/blocklist/add", _resp(200, {"status": "already_present", "domain": host}))
        with self.assertRaises(ar.SetupError) as cm:
            ar.Ctx.add_block(h, host)
        self.assertIn("cannot decide", str(cm.exception).lower())
        self.assertIn(host, str(cm.exception))
        self.assertNotIn(host, h.extra_blocks)
        removes = [c for c in h.admin_calls if c[1] == "/admin/blocklist/remove"]
        self.assertEqual(removes, [])

    def test_cleanup_removes_owned_line_when_this_run_clears_its_host(self):
        """When this run's cleanup successfully removes a host it added, its line leaves the file."""
        h = self._lock(FakeHarness(owned_path=self.owned, signin_wait=5.0))
        h.block_added = True
        ar.remember_owned_block(h, h.block_host)
        self.assertIn(h.block_host, self.owned.read_text(encoding="utf-8"))
        h.queue_admin("/admin/blocklist/remove", _resp(200, {"status": "removed", "domain": h.block_host}))
        h.queue_proxy(200)
        ar.cleanup(h)
        left = self.owned.read_text(encoding="utf-8") if self.owned.is_file() else ""
        self.assertNotIn(h.block_host, left)


class TestPf27Round2RestoreOnce(unittest.TestCase):
    """Review P3: POST /api/backup/restore is sent once; 5xx is a NOTE, not a retry."""

    def setUp(self):
        self.clock = [8000.0]

        def mono():
            return self.clock[0]

        def sleep(s):
            self.clock[0] += float(s)

        self.patches = [
            mock.patch.object(ar.time, "monotonic", side_effect=mono),
            mock.patch.object(ar.time, "sleep", side_effect=sleep),
        ]
        for p in self.patches:
            p.start()
            self.addCleanup(p.stop)

    def test_heal_restore_is_not_wrapped_in_admin_write_retry(self):
        h = FakeHarness(signin_wait=10.0)
        h.heal_backup = "swg-backup-pf27-test.json.gz"
        h.queue_admin(
            "/api/backup/restore",
            _resp(503, {"detail": "redis"}),
            _resp(200, {"status": "ok"}),
        )
        notes = ar.cleanup_wave2(h)
        restores = [c for c in h.admin_calls if c[1] == "/api/backup/restore"]
        self.assertEqual(len(restores), 1, f"restore must be sent once, got {restores!r}")
        joined = "\n".join(notes)
        self.assertIn("NOTE", joined)
        self.assertIn(h.heal_backup, joined)


class TestPf27Round2AddBlockOwnership(unittest.TestCase):
    """Review P3: add_block remembers / extra_blocks only when status == added."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="pf27-r2-add-"))
        self.owned = self.tmp / "owned-blocks"

    def tearDown(self):
        for p in self.tmp.glob("*"):
            p.unlink(missing_ok=True)
        self.tmp.rmdir()

    def test_add_block_already_present_does_not_claim_ownership(self):
        h = FakeHarness(owned_path=self.owned)
        self.assertTrue(ar.acquire_owned_blocks_lock(h))
        try:
            host = "sink.example"
            h.queue_admin("/admin/blocklist/add", _resp(200, {"status": "already_present", "domain": host}))
            # Ctx.add_block is the method under test; FakeHarness mirrors enough of Ctx.
            ar.Ctx.add_block(h, host)
            self.assertNotIn(host, h.extra_blocks)
            owned = self.owned.read_text(encoding="utf-8") if self.owned.is_file() else ""
            self.assertNotIn(host, owned)
        finally:
            ar.release_owned_blocks_lock(h)

    def test_add_block_added_claims_ownership(self):
        h = FakeHarness(owned_path=self.owned)
        self.assertTrue(ar.acquire_owned_blocks_lock(h))
        try:
            host = "sink.example"
            h.queue_admin("/admin/blocklist/add", _resp(200, {"status": "added", "domain": host}))
            ar.Ctx.add_block(h, host)
            self.assertIn(host, h.extra_blocks)
            owned = self.owned.read_text(encoding="utf-8")
            self.assertIn(host, owned)
        finally:
            ar.release_owned_blocks_lock(h)


class TestPf27Round2OwnedFileMode(unittest.TestCase):
    """Review P4: owned-blocks file is created 0600 atomically; write failures are reported."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="pf27-r2-mode-"))
        self.owned = self.tmp / "owned-blocks"

    def tearDown(self):
        for p in self.tmp.glob("*"):
            p.unlink(missing_ok=True)
        self.tmp.rmdir()

    def test_save_owned_blocks_creates_mode_0600(self):
        h = FakeHarness(owned_path=self.owned)
        self.assertTrue(ar.acquire_owned_blocks_lock(h))
        try:
            ar.save_owned_blocks(h, ["example.com"])
            mode = self.owned.stat().st_mode & 0o777
            self.assertEqual(mode, 0o600)
        finally:
            ar.release_owned_blocks_lock(h)

    def test_save_owned_blocks_reports_write_failure(self):
        h = FakeHarness(owned_path=self.owned)
        self.assertTrue(ar.acquire_owned_blocks_lock(h))
        try:
            with mock.patch("os.write", side_effect=OSError("disk full")):
                with self.assertRaises((OSError, ar.SetupError)) as cm:
                    ar.save_owned_blocks(h, ["example.com"])
            self.assertTrue(str(cm.exception))
        finally:
            ar.release_owned_blocks_lock(h)


if __name__ == "__main__":
    unittest.main()
