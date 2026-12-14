"""__main__: worker supervisor, --healthcheck, heartbeat; and one real run of `python -m ai_guard`."""
import asyncio
import os
import re
import signal
import socket
import stat
import subprocess
import sys
import threading
import time

import grpc
import pytest
from _support import CARD_BODY, CATALOGUE, POL, REPO, FakeSidecar, ShortDir

from ai_guard.__main__ import Heartbeat, Supervisor, env_workers, healthcheck, probe_state, socket_paths
from ai_guard.events import NOT_CHECKED
from ai_guard.limits import Limits
from ai_guard.server import GuardServer
from ai_guard.sidecar_client import SidecarClient

TOKEN = "t" * 40


class StaticPolicy:
    def current(self):
        return POL


class NullSink:
    def add(self, *a, **k):
        pass


# ---- supervisor (fake processes, fake clock)

class FakeProc:
    n = 0

    def __init__(self, index, path):
        FakeProc.n += 1
        self.index, self.path, self.pid, self.alive, self.exitcode = index, path, 1000 + FakeProc.n, True, None
        self.terminated = False

    def is_alive(self):
        return self.alive

    def die(self, code=1):
        self.alive, self.exitcode = False, code

    def terminate(self):
        self.terminated = True
        self.die(-15)

    def kill(self):
        self.die(-9)

    def join(self, timeout=None):
        pass


class Clock:
    def __init__(self):
        self.t = 100.0

    def __call__(self):
        return self.t


def _sup(n=2):
    spawned, clock = [], Clock()

    def spawn(index, path):
        p = FakeProc(index, path)
        spawned.append(p)
        return p
    return Supervisor(n, "/run/ai-guard", spawn=spawn, clock=clock), spawned, clock


def test_supervisor_starts_one_worker_per_socket():
    sup, spawned, _ = _sup(2)
    sup.start()
    assert [(p.index, p.path) for p in spawned] == [(0, "/run/ai-guard/guard-0.sock"), (1, "/run/ai-guard/guard-1.sock")]


def test_a_worker_that_exits_is_restarted():
    sup, spawned, clock = _sup(2)
    sup.start()
    clock.t += 60                         # it ran for a minute: restart at once
    spawned[1].die()
    assert sup.check() == [1]
    assert len(spawned) == 3 and spawned[2].index == 1 and spawned[2].path.endswith("guard-1.sock")


def test_a_crash_loop_backs_off():
    sup, spawned, clock = _sup(1)
    sup.start()
    delays = []
    for _ in range(7):
        clock.t += 0.5
        spawned[-1].die()
        before = len(spawned)
        assert sup.check() == []          # died young: wait first
        t0 = clock.t
        while len(spawned) == before:
            clock.t += 0.25
            sup.check()
        delays.append(round(clock.t - t0))
    assert delays == [1, 2, 4, 8, 16, 30, 30]


def test_stop_terminates_every_worker():
    sup, spawned, _ = _sup(2)
    sup.start()
    sup.stop()
    assert all(p.terminated for p in spawned)
    assert sup.check() == []              # a stopped supervisor restarts nothing


def test_env_workers(monkeypatch):
    for raw, n in (("3", 3), ("0", 1), ("abc", 2), ("100", 64), ("", 2)):
        monkeypatch.setenv("AI_GUARD_WORKERS", raw)
        assert env_workers() == n
    monkeypatch.delenv("AI_GUARD_WORKERS")
    assert env_workers() == 2


def test_socket_paths():
    assert socket_paths("/run/ai-guard", 2) == ["/run/ai-guard/guard-0.sock", "/run/ai-guard/guard-1.sock"]


# ---- healthcheck

async def test_healthcheck(tmp_path):
    d = ShortDir(tmp_path)
    srv = GuardServer(str(d.path / "guard-0.sock"), policy_store=StaticPolicy(), sink=NullSink(), limits=Limits())
    await srv.start()
    try:
        assert await asyncio.to_thread(healthcheck, str(d.path), 1) == 0
        t0 = time.monotonic()
        assert await asyncio.to_thread(healthcheck, str(d.path), 2) == 1      # guard-1.sock is missing
        s = socket.socket(socket.AF_UNIX)
        s.bind(str(d.path / "guard-1.sock"))                                   # a socket nobody serves
        s.close()
        assert await asyncio.to_thread(healthcheck, str(d.path), 2) == 1
        assert time.monotonic() - t0 < 4
    finally:
        await srv.stop(None)
        d.cleanup()


# ---- heartbeat

def test_heartbeat_posts_the_payload():
    side = FakeSidecar()
    try:
        hb = Heartbeat(SidecarClient(side.url, TOKEN), StaticPolicy(), 2, serving=lambda: 2)
        assert hb.beat() is True
        assert side.posted["/internal/ai-guard/heartbeat"] == {
            "workers": 2, "serving": 2, "policy_version": "v1", "isolation": NOT_CHECKED}
        side.status["/internal/ai-guard/heartbeat"] = 503
        assert hb.beat() is False
    finally:
        side.close()


def test_heartbeat_reports_how_many_workers_answer():
    side = FakeSidecar()
    answers = iter([1, 0])
    try:
        hb = Heartbeat(SidecarClient(side.url, TOKEN), StaticPolicy(), 2, serving=lambda: next(answers))
        hb.beat()
        assert side.posted["/internal/ai-guard/heartbeat"]["serving"] == 1
        hb.beat()
        assert side.posted["/internal/ai-guard/heartbeat"]["serving"] == 0
    finally:
        side.close()


def test_heartbeat_reports_zero_serving_when_the_check_itself_fails():
    side = FakeSidecar()

    def boom():
        raise RuntimeError("probe crashed")
    try:
        hb = Heartbeat(SidecarClient(side.url, TOKEN), StaticPolicy(), 2, serving=boom)
        assert hb.beat() is True
        assert side.posted["/internal/ai-guard/heartbeat"]["serving"] == 0
    finally:
        side.close()


def test_first_heartbeat_goes_out_as_soon_as_every_worker_answers():
    side = FakeSidecar()
    calls = []

    def ready():
        calls.append(time.monotonic())
        return len(calls) >= 3                          # the workers answer on the third look
    hb = Heartbeat(SidecarClient(side.url, TOKEN), StaticPolicy(), 2, serving=lambda: 2, ready=ready,
                   ready_poll=0.02, interval=60)
    try:
        t0 = time.monotonic()
        hb.start()
        assert _wait(lambda: "/internal/ai-guard/heartbeat" in side.posted, 5)
        assert time.monotonic() - t0 < 2                # not a full interval
        assert len(calls) == 3 and side.posted["/internal/ai-guard/heartbeat"]["serving"] == 2
    finally:
        hb.close()
        side.close()


def test_first_heartbeat_still_goes_out_after_one_interval_if_workers_never_answer():
    side = FakeSidecar()
    hb = Heartbeat(SidecarClient(side.url, TOKEN), StaticPolicy(), 2, serving=lambda: 0, ready=lambda: False,
                   ready_poll=0.02, interval=0.4)
    try:
        t0 = time.monotonic()
        hb.start()
        assert _wait(lambda: "/internal/ai-guard/heartbeat" in side.posted, 5)
        assert time.monotonic() - t0 >= 0.35
        assert side.posted["/internal/ai-guard/heartbeat"]["serving"] == 0     # honest: down
    finally:
        hb.close()
        side.close()


class _StopAfter:
    """Stands in for the heartbeat's stop event: records every wait, asks to stop after n of them."""

    def __init__(self, n):
        self.n, self.waits = n, []

    def wait(self, timeout):
        self.waits.append(timeout)
        return len(self.waits) >= self.n

    def set(self):
        pass


def test_a_failed_heartbeat_is_retried_after_5s_doubling_to_the_interval():
    """R47d: after a failed post the next try is 5 s later, then 10, 20, 40, and never more than the
    60 s interval; the first heartbeat that gets through puts it back on the 60 s rhythm."""
    hb = Heartbeat(SidecarClient("http://127.0.0.1:9", TOKEN), StaticPolicy(), 2, serving=lambda: 2)
    results = iter([False] * 6 + [True, False, True])
    hb.beat = lambda: next(results)
    hb._stop = _StopAfter(9)
    hb._loop()
    assert hb._stop.waits == [5, 10, 20, 40, 60, 60, 60, 5, 60]


def test_a_failed_first_heartbeat_is_retried_quickly():
    """The sidecar restarts while the guard starts (VM test, R47): the doctor must not wait 60 s."""
    side = FakeSidecar()
    side.status["/internal/ai-guard/heartbeat"] = 503
    hb = Heartbeat(SidecarClient(side.url, TOKEN), StaticPolicy(), 2, serving=lambda: 2, interval=60, retry=0.05)
    beats = lambda: sum(c[1] == "/internal/ai-guard/heartbeat" for c in side.calls)   # noqa: E731
    try:
        hb.start()
        assert _wait(lambda: beats() >= 2, 5)               # retried long before the 60 s interval
        del side.status["/internal/ai-guard/heartbeat"]
        assert _wait(lambda: "/internal/ai-guard/heartbeat" in side.posted, 5)
        n = beats()
        time.sleep(0.5)
        assert beats() == n                                 # back on the 60 s rhythm once one got through
    finally:
        hb.close()
        side.close()


def test_the_readiness_look_never_counts_as_a_failed_check():
    sup, spawned, clock = _sup(1)
    sup.start()
    clock.t += 600
    never = lambda path, timeout: False                  # noqa: E731
    for _ in range(10):
        assert sup.all_serving(probe=never) is False
    assert spawned[0].alive                               # waiting for start-up kills nothing
    assert sup.all_serving(probe=lambda path, timeout: True) is True
    for _ in range(3):
        sup.health(probe=never)
    assert not spawned[0].alive                           # heartbeat-time checks still count


# ---- health at heartbeat time: a worker that stops answering is killed and restarted

def _hung_socket(path):
    """A socket that accepts connections into its backlog and never answers: a hung worker."""
    s = socket.socket(socket.AF_UNIX)
    s.bind(str(path))
    s.listen(8)
    return s


async def test_health_counts_serving_sockets_and_restarts_a_hung_worker(tmp_path):
    d = ShortDir(tmp_path)
    srv = GuardServer(str(d.path / "guard-0.sock"), policy_store=StaticPolicy(), sink=NullSink(), limits=Limits())
    await srv.start()
    hung = _hung_socket(d.path / "guard-1.sock")
    spawned, clock = [], Clock()

    def spawn(index, path):
        p = FakeProc(index, path)
        spawned.append(p)
        return p
    sup = Supervisor(2, str(d.path), spawn=spawn, clock=clock)
    try:
        sup.start()
        clock.t += 600                                   # both workers have been up for 10 minutes
        t0 = time.monotonic()
        assert await asyncio.to_thread(sup.health) == 1  # 1 of 2 answers SERVING
        assert time.monotonic() - t0 < 4                 # 1 s timeout per socket
        assert await asyncio.to_thread(sup.health) == 1
        assert spawned[1].alive and not spawned[0].terminated
        assert await asyncio.to_thread(sup.health) == 1  # third failure in a row: killed
        assert not spawned[1].alive and spawned[1].exitcode == -9
        assert spawned[0].alive
        assert sup.check() == [1]                        # restarted at once (it had run 10 minutes)
        assert len(spawned) == 3 and spawned[2].index == 1
    finally:
        hung.close()
        await srv.stop(None)
        d.cleanup()


def test_health_failures_must_be_in_a_row():
    sup, spawned, clock = _sup(1)
    sup.start()
    clock.t += 600
    answers = iter([False, False, True, False, False, True])
    for _ in range(6):
        sup.health(probe=lambda path, timeout: next(answers))
    assert spawned[0].alive and len(spawned) == 1


def test_a_restarted_worker_gets_three_fresh_checks():
    sup, spawned, clock = _sup(1)
    sup.start()
    clock.t += 600
    never = lambda path, timeout: False                  # noqa: E731
    for _ in range(3):
        sup.health(probe=never)
    assert not spawned[0].alive and sup.check() == [0]
    for _ in range(2):
        sup.health(probe=never)
    assert spawned[1].alive                              # only two failures since its restart
    sup.health(probe=never)
    assert not spawned[1].alive


def test_hung_workers_restart_with_the_existing_backoff():
    sup, spawned, clock = _sup(1)
    sup.start()
    never = lambda path, timeout: False                  # noqa: E731
    for _ in range(3):                                   # killed while still young (< 10 s up)
        sup.health(probe=never)
    assert not spawned[0].alive
    assert sup.check() == []                             # died young: back off first
    clock.t += 1.0
    assert sup.check() == [0]


def test_a_stopped_supervisor_kills_nothing():
    sup, spawned, clock = _sup(1)
    sup.start()
    sup.stop()
    spawned[0].alive = True                              # pretend it ignored terminate
    for _ in range(5):
        assert sup.health(probe=lambda path, timeout: False) == 0
    assert spawned[0].exitcode == -15


def test_a_not_serving_worker_is_not_killed_as_hung():
    sup, spawned, clock = _sup(1)
    sup.start()
    clock.t += 600
    for _ in range(5):
        assert sup.health(probe=lambda p, t: "not_serving") == 0
    assert spawned[0].alive
    for _ in range(3):
        sup.health(probe=lambda p, t: "down")
    assert not spawned[0].alive


def test_not_serving_breaks_a_run_of_down_checks():
    sup, spawned, clock = _sup(1)
    sup.start()
    clock.t += 600
    for state in ("down", "down", "not_serving", "down", "down"):
        sup.health(probe=lambda p, t, s=state: s)
    assert spawned[0].alive


def test_plain_bool_probes_still_mean_serving_or_down():
    sup, spawned, clock = _sup(1)
    sup.start()
    assert sup.health(probe=lambda p, t: True) == 1 and sup.all_serving(probe=lambda p, t: True)
    assert not sup.all_serving(probe=lambda p, t: "not_serving")


async def test_probe_state_tells_serving_not_serving_and_down(tmp_path):
    d = ShortDir(tmp_path)
    path = str(d.path / "guard-0.sock")
    srv = GuardServer(path, policy_store=StaticPolicy(), sink=NullSink(), limits=Limits())
    try:
        assert await asyncio.to_thread(probe_state, path, 1.0) == "down"      # no socket
        await srv.start()
        assert await asyncio.to_thread(probe_state, path, 1.0) == "serving"
        from grpc_health.v1 import health_pb2
        await srv.health.set("", health_pb2.HealthCheckResponse.NOT_SERVING)
        assert await asyncio.to_thread(probe_state, path, 1.0) == "not_serving"
    finally:
        await srv.stop(None)
        d.cleanup()


# ---- the real thing

def _shim(tmp):
    """dlp_patterns importable in the child processes, the way the image provides it."""
    shim = tmp / "shim"
    shim.mkdir()
    (shim / "dlp_patterns.py").symlink_to(REPO / "sidecar/app/dlp/patterns.py")
    return shim


def _env(d, shim, sidecar_url):
    env = {k: v for k, v in os.environ.items() if not k.startswith("AI_GUARD_")}
    env.update(PYTHONPATH=f"{REPO / 'ai-guard'}:{shim}", AI_GUARD_WORKERS="1", AI_GUARD_SOCKET_DIR=str(d),
               AI_GUARD_SIDECAR_URL=sidecar_url, AI_GUARD_INTERNAL_TOKEN=TOKEN,
               AI_GUARD_CATALOGUE_PATH=str(CATALOGUE), PYTHONDONTWRITEBYTECODE="1")
    return env


def _send_card(sock):
    from envoy.config.core.v3 import base_pb2
    from envoy.service.ext_proc.v3 import external_processor_pb2 as pb
    from envoy.service.ext_proc.v3 import external_processor_pb2_grpc as pbg

    hdrs = [(":method", "POST"), (":path", "/backend-api/conversation"), (":authority", "chatgpt.com"),
            ("content-type", "application/json"), ("x-amastan-ai-app", "chatgpt"), ("x-amastan-client-ip", "10.0.0.7")]
    reqs = [pb.ProcessingRequest(request_headers=pb.HttpHeaders(headers=base_pb2.HeaderMap(
                headers=[base_pb2.HeaderValue(key=k, raw_value=v.encode()) for k, v in hdrs]))),
            pb.ProcessingRequest(request_body=pb.HttpBody(body=CARD_BODY, end_of_stream=True))]
    with grpc.insecure_channel(f"unix:{sock}") as ch:
        return list(pbg.ExternalProcessorStub(ch).Process(iter(reqs), timeout=10))


def _wait(pred, timeout):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if pred():
            return True
        time.sleep(0.05)
    return False


def test_python_dash_m_ai_guard(tmp_path):
    d = ShortDir(tmp_path)
    shim = _shim(tmp_path)
    side = FakeSidecar()                    # no policy: the workers fall back to the catalogue file
    env = _env(d.path, shim, side.url)
    sock = d.path / "guard-0.sock"
    proc = subprocess.Popen([sys.executable, "-m", "ai_guard"], env=env, stdout=subprocess.DEVNULL,
                            stderr=subprocess.PIPE, text=True)
    lines: list[str] = []
    reader = threading.Thread(target=lambda: lines.extend(iter(proc.stderr.readline, "")), daemon=True)
    reader.start()

    def pids():
        return [int(m.group(1)) for ln in list(lines) for m in [re.search(r"worker 0 started pid=(\d+)", ln)] if m]

    def healthy():
        return subprocess.run([sys.executable, "-m", "ai_guard", "--healthcheck"], env=env, timeout=20).returncode == 0
    try:
        assert _wait(lambda: sock.exists() and pids(), 30), lines
        assert stat.S_IMODE(os.stat(sock).st_mode) == 0o660
        assert _wait(healthy, 20)
        replies = _send_card(sock)
        assert replies[-1].immediate_response.status.code == 403
        assert _wait(lambda: "/internal/ai-guard/events" in side.posted, 10)       # flushed within ~2 s
        ev = side.posted["/internal/ai-guard/events"]["events"][0]
        assert (ev["reason"], ev["client_ip"], ev["identity"]["source"]) == ("card_number", "10.0.0.7", "ip")
        blob = str(side.posted)
        assert "4111 1111 1111 1111" not in blob and "4111111111111111" not in blob
        assert ev["masked_samples"] == ["ma carte 4111********1111 exp 12/27"]
        assert _wait(lambda: "/internal/ai-guard/heartbeat" in side.posted, 10)
        assert side.posted["/internal/ai-guard/heartbeat"]["workers"] == 1
        assert side.posted["/internal/ai-guard/heartbeat"]["serving"] == 1      # sent once the worker answers
        assert all(h.get("x-swg-internal-token") == TOKEN for _, _, h in side.calls)
        first = pids()[0]
        os.kill(first, signal.SIGKILL)
        assert _wait(lambda: len(pids()) >= 2, 30), lines
        assert pids()[1] != first and _wait(healthy, 20)
        proc.send_signal(signal.SIGTERM)
        assert proc.wait(timeout=20) == 0
        reader.join(5)
        assert not sock.exists()
        text = "".join(lines)
        assert "Traceback" not in text and TOKEN not in text
        with pytest.raises(ProcessLookupError):
            os.kill(pids()[1], 0)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(10)
        proc.stderr.close()
        side.close()
        d.cleanup()
