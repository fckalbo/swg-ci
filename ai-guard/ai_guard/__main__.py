"""python -m ai_guard: the worker supervisor and the heartbeat.

Starts AI_GUARD_WORKERS (default 2) worker processes, each serving its own socket
<AI_GUARD_SOCKET_DIR>/guard-<n>.sock (default /run/ai-guard) with the gRPC health service, and
restarts a worker that exits (backing off when one keeps dying young). Posts
/internal/ai-guard/heartbeat every 60 s, the first one as soon as every worker answers (at most 60 s
after start); a post that fails is retried 5 s later, then 10, 20, 40, and at most every 60 s until
one gets through. Each heartbeat first health-checks every socket (1 s each) and reports how many
answer SERVING. A worker whose socket fails that check 3 heartbeats in a row
(hung, or alive without serving) is killed, and restarted like any worker that exits.

  --healthcheck   exit 0 if every expected socket answers the health check (SERVING) within 1 s, else 1.
  --selfcheck     run the isolation self-check once; print one line; exit 0 if isolated, else 1.

The isolation self-check also runs at start (in the background) and every 900 s; the latest result
goes into each heartbeat.
"""
from __future__ import annotations

import argparse
import logging
import multiprocessing
import os
import signal
import sys
import threading
import time

import grpc
from grpc_health.v1 import health_pb2, health_pb2_grpc

from .events import HEARTBEAT_PATH, NOT_CHECKED, heartbeat_payload
from . import selfcheck
from .policy import PolicyStore, redis_version_reader
from .sidecar_client import SidecarClient, SidecarError

logger = logging.getLogger("ai_guard.supervisor")

DEFAULT_WORKERS = 2
MAX_WORKERS = 64
DEFAULT_SOCKET_DIR = "/run/ai-guard"
HEARTBEAT_S = 60.0
HEARTBEAT_RETRY_S = 5.0    # first retry after a failed heartbeat; doubles up to HEARTBEAT_S
HEALTH_TIMEOUT_S = 1.0
MIN_UPTIME_S = 10.0
MAX_BACKOFF_S = 30.0
STOP_TIMEOUT_S = 8.0
HUNG_CHECKS = 3            # failed health checks in a row (one per heartbeat) before a worker is killed
READY_POLL_S = 0.5         # how often the first heartbeat looks whether every worker answers


def env_workers() -> int:
    try:
        n = int((os.environ.get("AI_GUARD_WORKERS") or "").strip())
    except ValueError:
        return DEFAULT_WORKERS
    return min(max(n, 1), MAX_WORKERS)


def env_socket_dir() -> str:
    return (os.environ.get("AI_GUARD_SOCKET_DIR") or "").strip() or DEFAULT_SOCKET_DIR


def socket_paths(socket_dir: str, workers: int) -> list[str]:
    return [os.path.join(socket_dir, f"guard-{i}.sock") for i in range(workers)]


# ------------------------------------------------------------------ --healthcheck

def probe_state(path: str, timeout: float) -> str:
    """"serving" | "not_serving" (answers, but has no policy yet) | "down" (no socket, no answer, anything else)."""
    if not os.path.exists(path):
        return "down"
    try:
        with grpc.insecure_channel("unix:" + path) as ch:
            reply = health_pb2_grpc.HealthStub(ch).Check(health_pb2.HealthCheckRequest(service=""), timeout=timeout)
    except grpc.RpcError:
        return "down"
    if reply.status == health_pb2.HealthCheckResponse.SERVING:
        return "serving"
    if reply.status == health_pb2.HealthCheckResponse.NOT_SERVING:
        return "not_serving"
    return "down"


def _serving(path: str, timeout: float) -> bool:
    return probe_state(path, timeout) == "serving"


def healthcheck(socket_dir: str, workers: int, timeout: float = HEALTH_TIMEOUT_S) -> int:
    return 0 if all(_serving(p, timeout) for p in socket_paths(socket_dir, workers)) else 1


# ------------------------------------------------------------------ isolation self-check

SELFCHECK_INTERVAL_S = 900.0
_latest: selfcheck.IsolationResult | None = None
_latest_lock = threading.Lock()
failed_checks = 0          # how many self-checks found a way out (a counter for logs/tests)


def isolation_status() -> dict:
    """What the heartbeat reports about network isolation: the latest self-check, or NOT_CHECKED."""
    with _latest_lock:
        res = _latest
    if res is None:
        return NOT_CHECKED
    return {"ok": res.ok, "checked_at": res.checked_at, "failures": list(res.failures)}


def run_selfcheck(check=selfcheck.check_isolation) -> selfcheck.IsolationResult:
    global _latest, failed_checks
    try:
        res = check()
    except Exception as exc:  # noqa: BLE001  (the check itself must never stop the guard)
        res = selfcheck.IsolationResult(False, time.time(), ("selfcheck_error",))
        logger.warning("isolation self-check crashed (%s)", type(exc).__name__)
    with _latest_lock:
        _latest = res
    if not res.ok:
        failed_checks += 1
        logger.error("isolation self-check FAILED: %s", ",".join(res.failures))
    return res


class SelfcheckLoop:
    def __init__(self, *, interval: float = SELFCHECK_INTERVAL_S, check=selfcheck.check_isolation):
        self._interval, self._check = interval, check
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def _loop(self) -> None:
        while True:
            run_selfcheck(self._check)
            if self._stop.wait(self._interval):
                return

    def start(self) -> None:
        if self._thread is None:
            self._thread = threading.Thread(target=self._loop, name="ai-guard-selfcheck", daemon=True)
            self._thread.start()

    def close(self, timeout: float = 1.0) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout)


# ------------------------------------------------------------------ supervisor

def _spawn_process(index: int, path: str):
    from .server import run_worker               # imported here: --healthcheck stays light

    ctx = multiprocessing.get_context("spawn")     # never fork a process that runs threads
    p = ctx.Process(target=run_worker, args=(index, path), name=f"ai-guard-worker-{index}", daemon=True)
    p.start()
    return p


def _state(answer) -> str:
    if answer is True:
        return "serving"
    if answer is False:
        return "down"
    return answer if answer in ("serving", "not_serving") else "down"


class Supervisor:
    def __init__(self, workers: int, socket_dir: str, *, spawn=None, clock=time.monotonic,
                 min_uptime: float = MIN_UPTIME_S, max_backoff: float = MAX_BACKOFF_S):
        self.paths = socket_paths(socket_dir, workers)
        self._spawn = spawn or _spawn_process
        self._clock = clock
        self._min_uptime = min_uptime
        self._max_backoff = max_backoff
        n = len(self.paths)
        self._procs: list = [None] * n
        self._started = [0.0] * n
        self._crashes = [0] * n
        self._restart_at: list[float | None] = [None] * n
        self._unhealthy = [0] * n
        self._stopped = False
        self._lock = threading.Lock()   # check() runs in the main loop, health() in the heartbeat thread

    def _launch(self, i: int) -> None:
        p = self._spawn(i, self.paths[i])
        self._procs[i], self._started[i], self._restart_at[i] = p, self._clock(), None
        self._unhealthy[i] = 0
        logger.info("worker %d started pid=%s", i, p.pid)

    def start(self) -> None:
        with self._lock:
            for i in range(len(self.paths)):
                self._launch(i)

    def health(self, probe=None, timeout: float = HEALTH_TIMEOUT_S, *, count: bool = True) -> int:
        """Health-check every socket once; return how many answer SERVING.

        ``probe`` returns a probe_state value (a plain bool still means serving / down). With count
        (heartbeat time): a worker whose socket is "down" for HUNG_CHECKS checks in a row while its
        process is alive is killed ("not_serving" is never a failure: the worker is waiting for a policy);
        check() then restarts it (with the usual backoff)."""
        probe = probe or probe_state
        serving = 0
        for i, path in enumerate(self.paths):
            state = _state(probe(path, timeout))  # outside the lock: up to `timeout` per socket
            serving += state == "serving"
            if not count:
                continue
            with self._lock:
                if self._stopped:
                    continue
                if state != "down":               # serving, or answering NOT_SERVING while it waits for a policy
                    self._unhealthy[i] = 0
                    continue
                self._unhealthy[i] += 1
                p = self._procs[i]
                if self._unhealthy[i] >= HUNG_CHECKS and p is not None and p.is_alive():
                    logger.error("worker %d failed %d health checks in a row; killing pid=%s",
                                 i, self._unhealthy[i], p.pid)
                    p.kill()
                    self._unhealthy[i] = 0
        return serving

    def all_serving(self, probe=None, timeout: float = HEALTH_TIMEOUT_S) -> bool:
        """True when every socket answers SERVING. A look while starting up: never counts a failure."""
        return self.health(probe, timeout, count=False) == len(self.paths)

    def check(self) -> list[int]:
        """Restart workers that exited. Returns the indexes restarted by this call."""
        with self._lock:
            return self._check_locked()

    def _check_locked(self) -> list[int]:
        if self._stopped:
            return []
        now, restarted = self._clock(), []
        for i, p in enumerate(self._procs):
            uptime = now - self._started[i]
            if p is not None and p.is_alive():
                if uptime >= self._min_uptime:
                    self._crashes[i] = 0
                continue
            if self._restart_at[i] is None:
                if uptime < self._min_uptime:
                    self._crashes[i] += 1
                    delay = min(self._max_backoff, 2.0 ** (self._crashes[i] - 1))
                else:
                    self._crashes[i], delay = 0, 0.0
                self._restart_at[i] = now + delay
                logger.warning("worker %d exited (code %s) after %.1f s; restart in %.0f s",
                               i, getattr(p, "exitcode", None), uptime, delay)
            if now >= self._restart_at[i]:
                self._launch(i)
                restarted.append(i)
        return restarted

    def stop(self, timeout: float = STOP_TIMEOUT_S) -> None:
        with self._lock:
            self._stopped = True
            live = [p for p in self._procs if p is not None and p.is_alive()]
        for p in live:
            p.terminate()
        end = time.monotonic() + timeout
        for p in live:
            p.join(max(end - time.monotonic(), 0.0))
            if p.is_alive():
                logger.warning("worker pid=%s did not stop, killing", p.pid)
                p.kill()
                p.join(1.0)


# ------------------------------------------------------------------ heartbeat

class Heartbeat:
    """``serving``: a callable that health-checks the worker sockets and returns how many answer
    (Supervisor.health in production). ``ready``: a callable that is True once every worker answers
    (Supervisor.all_serving); the first heartbeat waits for it, polling every ``ready_poll`` s, at
    most one interval, so the doctor does not show "not running" for a minute after every start.
    A failed post is retried ``retry`` s later, the wait doubling up to ``interval``; the first post
    that gets through puts it back on the interval (the sidecar may be restarting as the guard starts)."""

    def __init__(self, client: SidecarClient, policy_store, workers: int, *, serving, interval: float = HEARTBEAT_S,
                 isolation=isolation_status, ready=None, ready_poll: float = READY_POLL_S,
                 retry: float = HEARTBEAT_RETRY_S):
        self._client = client
        self._store = policy_store
        self._workers = workers
        self._serving = serving
        self._ready = ready
        self._ready_poll = ready_poll
        self._interval = interval
        self._retry = retry
        self._isolation = isolation
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def _serving_now(self) -> int:
        try:
            return int(self._serving())
        except Exception as exc:  # noqa: BLE001  (a failed check claims nothing: 0 serving)
            logger.warning("heartbeat: health check failed (%s)", type(exc).__name__)
            return 0

    def beat(self) -> bool:
        serving = self._serving_now()
        payload = heartbeat_payload(self._workers, self._store.current().version, self._isolation(), serving=serving)
        try:
            self._client.post_json(HEARTBEAT_PATH, payload)
        except SidecarError as exc:
            logger.warning("heartbeat: failed (%s)", exc.kind)
            return False
        except Exception as exc:  # noqa: BLE001
            logger.warning("heartbeat: failed (%s)", type(exc).__name__)
            return False
        return True

    def _wait_ready(self) -> bool:
        """Wait until every worker answers (or one interval passed). False when asked to stop."""
        if self._ready is None:
            return True
        end = time.monotonic() + self._interval
        while time.monotonic() < end:
            try:
                if self._ready():
                    return True
            except Exception as exc:  # noqa: BLE001  (a failed look just means "not yet")
                logger.debug("heartbeat: readiness look failed (%s)", type(exc).__name__)
            if self._stop.wait(min(self._ready_poll, max(end - time.monotonic(), 0.0))):
                return False
        return True

    def _loop(self) -> None:
        if not self._wait_ready():
            return
        retry = self._retry
        while True:
            if self.beat():
                wait, retry = self._interval, self._retry
            else:
                wait, retry = min(retry, self._interval), min(retry * 2, self._interval)
            if self._stop.wait(wait):
                return

    def start(self) -> None:
        if self._thread is None:
            self._thread = threading.Thread(target=self._loop, name="ai-guard-heartbeat", daemon=True)
            self._thread.start()

    def close(self, timeout: float = 5.0) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout)


# ------------------------------------------------------------------ main

def serve(workers: int, socket_dir: str) -> int:
    from .server import setup_logging

    setup_logging("supervisor")
    stop = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.set())
    sup = Supervisor(workers, socket_dir)
    sup.start()
    store = PolicyStore(SidecarClient(), version_reader=redis_version_reader())   # for the version the heartbeat reports
    store.start()
    iso = SelfcheckLoop()
    iso.start()
    hb = Heartbeat(SidecarClient(), store, workers, serving=sup.health, ready=sup.all_serving)
    hb.start()
    logger.info("supervising %d workers in %s", workers, socket_dir)
    try:
        while not stop.wait(0.5):
            sup.check()
    finally:
        sup.stop()
        hb.close()
        iso.close()
        store.close()
        logger.info("stopped")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m ai_guard")
    ap.add_argument("--healthcheck", action="store_true", help="exit 0 if every worker socket is SERVING")
    ap.add_argument("--selfcheck", action="store_true", help="run the isolation self-check once (exit 0 if isolated)")
    args = ap.parse_args(argv)
    if args.selfcheck:
        res = selfcheck.check_isolation()
        print("isolation ok" if res.ok else "isolation FAILED: " + ",".join(res.failures))
        return 0 if res.ok else 1
    workers, socket_dir = env_workers(), env_socket_dir()
    if args.healthcheck:
        return healthcheck(socket_dir, workers)
    return serve(workers, socket_dir)


if __name__ == "__main__":
    sys.exit(main())
