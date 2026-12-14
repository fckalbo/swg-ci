"""pf36 (CTO, proof 28): R38 waits a bounded time for the peer's neko before the isolation probe.

Proof 28 failed R38 on both editions with ``CONTROL 000 rc=7``: the probe ran straight after
``POST /admin/rbi/sessions`` returned, before neko listened on :8080. These tests run the real probe
script under ``sh`` with stub ``docker`` / ``nsenter`` / ``curl`` binaries, so the retry loop itself is
exercised, and feed its output to ``_decide_r38``. The control still decides: a peer that never
listens stays cannot-decide, and a peer the other session can reach still fails (F-046).
"""
from __future__ import annotations

import os
import pathlib
import subprocess
import sys
import tempfile
import textwrap
import unittest
from unittest import mock

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import audit_regressions as ar  # noqa: E402

PEER_PID, OTHER_PID, PEER_IP = "222", "111", "10.213.0.9"

DOCKER = textwrap.dedent(f"""\
    #!/bin/sh
    case "$1" in
      ps) printf 'cidA goblin-session-sa\\ncidB goblin-session-sb\\n' ;;
      inspect)
        fmt="$3"; cid="$4"
        case "$fmt" in
          *State.Pid*) [ "$cid" = cidA ] && echo {OTHER_PID} || echo {PEER_PID} ;;
          *goblin-sessions*) echo {PEER_IP} ;;
        esac ;;
    esac
    """)

# nsenter -t PID -n CMD...: run CMD with the target pid exported so the curl stub knows which netns it is in.
NSENTER = textwrap.dedent("""\
    #!/bin/sh
    pid="$2"; shift 3
    STUB_NETNS_PID="$pid" exec "$@"
    """)

# Peer's own netns: refused until READY_AFTER calls have been made, then 404 (neko up).
# Other session's netns: CROSS=refuse -> rc 7, CROSS=open -> 200 (F-046 hole).
CURL = textwrap.dedent(f"""\
    #!/bin/sh
    log="$STUB_DIR/calls.$STUB_NETNS_PID"
    echo x >> "$log"
    n=$(wc -l < "$log")
    if [ "$STUB_NETNS_PID" = {PEER_PID} ]; then
      if [ "$n" -le "$READY_AFTER" ]; then printf 000; exit 7; fi
      printf 404; exit 0
    fi
    if [ "$CROSS" = open ]; then printf 200; exit 0; fi
    printf 000; exit 7
    """)


class R38ControlWaitBehaviour(unittest.TestCase):
    def _run(self, *, ready_after: int, cross: str, wait_s: int = 60) -> tuple[list[str], pathlib.Path]:
        d = pathlib.Path(tempfile.mkdtemp(prefix="pf36-"))
        self.addCleanup(lambda: subprocess.run(["rm", "-rf", str(d)], check=False))
        for name, body in (("docker", DOCKER), ("nsenter", NSENTER), ("curl", CURL)):
            p = d / name
            p.write_text(body)
            p.chmod(0o755)
        with mock.patch.object(ar, "R38_CONTROL_WAIT_S", wait_s):
            script = ar._r38_probe_script("sa", "sb")
        env = dict(os.environ, PATH=f"{d}:{os.environ['PATH']}", STUB_DIR=str(d),
                   READY_AFTER=str(ready_after), CROSS=cross)
        p = subprocess.run(["sh", "-c", f"( {script} ) 2>&1"], capture_output=True, text=True,
                           env=env, timeout=wait_s + 30, check=False)
        return p.stdout.splitlines(), d

    @staticmethod
    def _calls(d: pathlib.Path, pid: str) -> int:
        f = d / f"calls.{pid}"
        return len(f.read_text().splitlines()) if f.exists() else 0

    def test_peer_listening_late_passes_after_retries(self):
        out, d = self._run(ready_after=2, cross="refuse")
        self.assertIn("CONTROL_TRIES 3", out)
        self.assertIn("CONTROL 404 rc=0", out)
        self.assertIn(f"PEER {PEER_IP} CODE 000 rc=7", out)
        self.assertEqual(self._calls(d, OTHER_PID), 1, "cross-session probe must run once, after the wait")
        self.assertLess(out.index("CONTROL 404 rc=0"), out.index(f"PEER {PEER_IP} CODE 000 rc=7"))
        res = ar._decide_r38(sid_a="sa", sid_b="sb", box_out=out)
        self.assertEqual(res.status, "PASS", res.detail)

    def test_peer_never_listening_stays_cannot_decide(self):
        out, d = self._run(ready_after=10_000, cross="refuse", wait_s=3)
        self.assertGreaterEqual(self._calls(d, PEER_PID), 2, "control must be retried before giving up")
        self.assertIn("CONTROL 000 rc=7", out)
        res = ar._decide_r38(sid_a="sa", sid_b="sb", box_out=out)
        self.assertEqual(res.status, "FAIL", res.detail)
        self.assertIn("cannot decide", res.detail)

    def test_reachable_peer_after_wait_still_fails_f046(self):
        out, _ = self._run(ready_after=1, cross="open")
        res = ar._decide_r38(sid_a="sa", sid_b="sb", box_out=out)
        self.assertEqual(res.status, "FAIL", res.detail)
        self.assertIn("F-046", res.detail)

    def test_ready_first_try_no_sleep(self):
        out, d = self._run(ready_after=0, cross="refuse")
        self.assertIn("CONTROL_TRIES 1", out)
        self.assertEqual(self._calls(d, PEER_PID), 1)


class R38WaitBudget(unittest.TestCase):
    def test_wait_fits_inside_r38_box_timeout(self):
        # R38 calls ctx.box(..., timeout=max(box_timeout, 120)); the wait, a last control try started at the
        # deadline, and the cross-session curl (each --max-time 3) plus 3 s slack must fit.
        self.assertLessEqual(ar.R38_CONTROL_WAIT_S + 3 + 3 + 3, 120)
        src = (HERE / "audit_regressions.py").read_text()
        self.assertIn('ctx.box("R38", _r38_probe_script(sids[0], sids[1]), timeout=max(ctx.args.box_timeout, 120))', src)


if __name__ == "__main__":
    unittest.main()
