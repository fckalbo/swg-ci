"""The ext_proc server Envoy calls (ExternalProcessor.Process) and the gRPC health service.

Header values are read and written with raw_value (Envoy 1.30 leaves value empty, spike Q1).
request_headers: build RequestMeta; end_of_stream -> decide now, else an empty HeadersResponse.
request_body: decide on the body in the executor (end_of_stream=false means over cap).
allow / record -> empty BodyResponse (or HeadersResponse); block -> ImmediateResponse 403.
Identity is looked up (Redis, 50 ms) only when an event is written, in a background task, so it
never holds the answer. Nothing here logs a body, a header value or a masked excerpt.

Time is counted from the arrival of the message, not from when a check thread picks it up: the
job gets what is left of time_budget_ms, a job still queued when that is gone never runs, and
the answer is given at most ANSWER_TIMEOUT_S after arrival (under Envoy's 1 s message_timeout,
so a busy pool cannot turn into a fail-open pass). Out of time or overloaded -> cannot_check
(policy.cannot_check), with an event and a counter like any other decision.

No policy at all (the store's has_policy is False: no sidecar answer yet and no catalogue file): every stream
is refused with gRPC UNAVAILABLE before a message is read, so Envoy applies the route's failure mode (a
fail-closed app is refused, a fail-open app passes unchecked and Envoy counts it in failure_mode_allowed).
NOT_SERVING alone does not keep requests away: Envoy load-balances to unhealthy hosts in panic mode, and its
health view lags a restart (e2e check 32). Once a policy loads, the next stream is checked.
"""
from __future__ import annotations

import asyncio
import dataclasses
import logging
import os
import signal
import socket
import stat
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import grpc
from envoy.config.core.v3 import base_pb2
from envoy.service.ext_proc.v3 import external_processor_pb2 as pb
from envoy.service.ext_proc.v3 import external_processor_pb2_grpc as pbg
from envoy.type.v3 import http_status_pb2
from grpc_health.v1 import health, health_pb2, health_pb2_grpc

from .decide import Decision, block_body, decide, find_exception, loosenable
from .events import EVENTS_REFUSED_TOTAL, writes_event
from .identity import make_redis, resolve_identity
from .limits import CannotCheck, Limits
from .model import Outcome, RequestMeta
from .pipeline import _cannot_check_action, check_request, needs_check

logger = logging.getLogger(__name__)

SOCKET_UMASK = 0o117          # socket 0660 (spike Q6)
MAX_MESSAGE = 8 * 1024 * 1024  # Envoy sends ~1.22 MiB at most for a 1 MiB listener limit
CHECK_THREADS = 4
MAX_INFLIGHT = 64              # checks waiting or running per worker; more -> cannot_check at once
ANSWER_TIMEOUT_S = 0.9         # from arrival; Envoy's message_timeout is 1 s
MAX_PENDING_LOOKUPS = 1000
_BLOCK_HEADERS = (("content-type", b"application/json; charset=utf-8"), ("cache-control", b"no-store"))
_NO_HEADERS = RequestMeta(None, "", "", "", "", None, None, None)   # a body with no headers first: untagged


def _value(h) -> str:
    return h.raw_value.decode("utf-8", "replace") if h.raw_value else h.value


_WANTED = (":method", ":path", ":authority", "host", "content-type", "content-encoding", "accept-language",
           "x-amastan-ai-app", "x-amastan-client-ip", "x-amastan-drill")


def meta_from_headers(header_map) -> RequestMeta:
    h: dict[str, str] = {}
    for hv in header_map.headers:
        k = hv.key.lower()
        if k in _WANTED and k not in h:
            h[k] = _value(hv)
    app = (h.get("x-amastan-ai-app") or "").strip()
    return RequestMeta(
        app_id=app or None,
        client_ip=(h.get("x-amastan-client-ip") or "").strip(),
        method=h.get(":method", ""),
        authority=h.get(":authority") or h.get("host", ""),
        path=h.get(":path", ""),
        content_type=h.get("content-type") or None,
        content_encoding=h.get("content-encoding") or None,
        accept_language=h.get("accept-language") or None,
        # Only the Wasm filter can set it (it strips every client x-amastan-* header), and only to "ok" on a
        # verified leak-drill marker (Plan 5 Task 9). The request is checked like any other.
        drill=h.get("x-amastan-drill") == "ok",
    )


def immediate_403(reason: str, accept_language: str | None) -> pb.ProcessingResponse:
    headers = pb.HeaderMutation(set_headers=[
        base_pb2.HeaderValueOption(header=base_pb2.HeaderValue(key=k, raw_value=v)) for k, v in _BLOCK_HEADERS])
    return pb.ProcessingResponse(immediate_response=pb.ImmediateResponse(
        status=http_status_pb2.HttpStatus(code=http_status_pb2.Forbidden),
        headers=headers,
        body=block_body(reason, accept_language),
        details=f"amastan_ai_guard_{reason}",
    ))


def timed_check(meta: RequestMeta, body: bytes, complete: bool, policy, limits: Limits, arrived: float):
    """Runs in a check thread. None when the budget was spent waiting in the queue (nothing is read)."""
    remaining_ms = limits.time_budget_ms - (time.monotonic() - arrived) * 1000.0
    if remaining_ms <= 0:
        return None
    return check_request(meta, body, complete, policy, dataclasses.replace(limits, time_budget_ms=int(remaining_ms)))


def _out_of_time(meta: RequestMeta, body: bytes, policy) -> Outcome:
    app = policy.apps.get(meta.app_id) if meta.app_id is not None else None
    action = "record" if _cannot_check_action(app, policy) == "record" else "block"     # the app's, else the policy's
    return Outcome(Decision(action, "cannot_check", ()), "none", 0, 0, content_length=len(body),
                   app_class=app.app_class if app is not None else "chat", cannot_check="out_of_time")


_CONTINUE_HEADERS = pb.ProcessingResponse(request_headers=pb.HeadersResponse())
_CONTINUE_BODY = pb.ProcessingResponse(request_body=pb.BodyResponse())


class Processor(pbg.ExternalProcessorServicer):
    def __init__(self, policy_store, sink, limits: Limits, redis=None, executor=None, *,
                 max_inflight: int = MAX_INFLIGHT, answer_timeout: float = ANSWER_TIMEOUT_S):
        self._store = policy_store
        self._sink = sink
        self._limits = limits
        self._redis = redis
        self._executor = executor
        self._max_inflight = max_inflight
        self._answer_timeout = answer_timeout
        self._inflight = 0
        self._tasks: set[asyncio.Task] = set()
        self.timeouts = 0        # answered cannot_check: out of time (queued too long or too slow)
        self.overloaded = 0      # answered cannot_check: too many checks already waiting
        self.no_policy = 0       # streams refused (UNAVAILABLE) because there was no policy at all

    async def Process(self, request_iterator, context):
        if not getattr(self._store, "has_policy", True):
            # Nothing is read or decided: Envoy's failure mode for the route decides (closed: 5xx, open: passes).
            self.no_policy += 1
            await context.abort(grpc.StatusCode.UNAVAILABLE, "ai-guard has no policy")
        meta: RequestMeta | None = None
        decided = False
        async for req in request_iterator:
            kind = req.WhichOneof("request")
            if kind == "request_headers":
                meta = meta_from_headers(req.request_headers.headers)
                if req.request_headers.end_of_stream:
                    decided = True
                    yield await self._decide(meta, b"", True, _CONTINUE_HEADERS)
                else:
                    yield _CONTINUE_HEADERS
            elif kind == "request_body":
                if decided:                 # BUFFERED / BUFFERED_PARTIAL send one body message; any more pass
                    yield _CONTINUE_BODY
                    continue
                decided = True
                rb = req.request_body
                yield await self._decide(meta or _NO_HEADERS, rb.body, rb.end_of_stream, _CONTINUE_BODY)
            elif kind == "request_trailers":
                yield pb.ProcessingResponse(request_trailers=pb.TrailersResponse())
            elif kind == "response_headers":
                yield pb.ProcessingResponse(response_headers=pb.HeadersResponse())
            elif kind == "response_body":
                yield pb.ProcessingResponse(response_body=pb.BodyResponse())
            elif kind == "response_trailers":
                yield pb.ProcessingResponse(response_trailers=pb.TrailersResponse())

    async def _check(self, meta: RequestMeta, body: bytes, complete: bool, policy, arrived: float) -> Outcome:
        if not needs_check(meta, policy):          # rules 1-2: nothing to read, never queued behind real checks
            return check_request(meta, body, complete, policy, self._limits)
        if self._inflight >= self._max_inflight:
            self.overloaded += 1
            logger.debug("check: overloaded, cannot check")
            return _out_of_time(meta, body, policy)
        self._inflight += 1
        try:
            job = asyncio.get_running_loop().run_in_executor(
                self._executor, timed_check, meta, body, complete, policy, self._limits, arrived)
            # On timeout the future is cancelled: a job still queued never runs (timed_check also refuses
            # one whose budget is gone); a running one stops at its own deadline and its result is dropped.
            outcome = await asyncio.wait_for(job, max(self._answer_timeout - (time.monotonic() - arrived), 0.0))
        except TimeoutError:
            outcome = None
        except Exception as exc:  # noqa: BLE001 - the executor itself failed; check_request never raises
            logger.error("check: executor failed (%s)", type(exc).__name__)
            outcome = None
        finally:
            self._inflight -= 1
        if outcome is None:
            self.timeouts += 1
            logger.debug("check: out of time, cannot check")
            return _out_of_time(meta, body, policy)
        return outcome

    async def _decide(self, meta: RequestMeta, body: bytes, complete: bool, cont: pb.ProcessingResponse):
        arrived = time.monotonic()
        policy = self._store.current()
        outcome = await self._check(meta, body, complete, policy, arrived)
        outcome = dataclasses.replace(outcome, latency_ms=int((time.monotonic() - arrived) * 1000))   # from arrival
        ident = None
        reasons = (loosenable(outcome.decision, policy.apps.get(meta.app_id or ""), policy,
                              cannot_check=outcome.cannot_check) if self._redis is not None else frozenset())
        if reasons:
            # The one request that waits for the identity: an exception could turn a warn-level outcome into allow.
            ident = await resolve_identity(self._redis, meta.client_ip)       # 50 ms at most; the event reuses it
            outcome = self._apply_exception(meta, outcome, policy, ident, reasons)
        self._record(meta, outcome, ident)
        if outcome.decision.action == "block":
            return immediate_403(outcome.decision.reason or "cannot_check", meta.accept_language)
        return cont

    @staticmethod
    def _apply_exception(meta: RequestMeta, outcome: Outcome, policy, ident: dict, reasons: frozenset[str]) -> Outcome:
        """The same hits decided again with the reasons the agent's exception loosens (pure; never raises)."""
        try:
            app = policy.apps.get(meta.app_id or "")
            found = find_exception(policy, ident, reasons, time.time())
            if found is None:
                return outcome
            # The same incomplete check it started with (loosenable is already empty for one: defence in depth).
            cc = CannotCheck(outcome.cannot_check) if outcome.cannot_check else None
            d = decide(outcome.decision.hits, cannot_check=cc, cannot_check_action=_cannot_check_action(app, policy),
                       app=app, policy=policy, excepted=found.reasons, exception_id=found.id)
            if d.action == outcome.decision.action:
                # The answer stands: keep the decision as it was, so each keyword rule keeps its own outcome
                # (the preview counts per rule) and no exception is named for an answer it did not change.
                return outcome
            return dataclasses.replace(outcome, decision=d, hits=tuple(d.hits))
        except Exception as exc:  # noqa: BLE001 - an exception problem keeps the stricter answer
            logger.error("exceptions: not applied (%s)", type(exc).__name__)
            return outcome

    def _record(self, meta: RequestMeta, outcome: Outcome, ident: dict | None = None) -> None:
        try:
            if ident is not None:                                   # already looked up for the exception check
                if writes_event(outcome):
                    self._sink.add(meta, outcome, ident)
                else:
                    self._sink.add(meta, outcome)
                return
            if (not writes_event(outcome) or self._redis is None      # identity only for an event written
                    or len(self._tasks) >= MAX_PENDING_LOOKUPS):
                self._sink.add(meta, outcome)
                return
            task = asyncio.get_running_loop().create_task(self._add_with_identity(meta, outcome))
            self._tasks.add(task)
            task.add_done_callback(self._tasks.discard)
        except Exception as exc:  # noqa: BLE001 - an event problem never changes the answer
            logger.error("events: add failed (%s)", type(exc).__name__)

    async def _add_with_identity(self, meta: RequestMeta, outcome: Outcome) -> None:
        ident = await resolve_identity(self._redis, meta.client_ip)
        try:
            self._sink.add(meta, outcome, ident)
        except Exception as exc:  # noqa: BLE001
            logger.error("events: add failed (%s)", type(exc).__name__)

    async def drain(self) -> None:
        """Wait for pending identity lookups (tests, shutdown)."""
        while self._tasks:
            await asyncio.gather(*list(self._tasks), return_exceptions=True)


def _remove_stale(path: str) -> None:
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return
    if not stat.S_ISSOCK(st.st_mode):
        raise FileExistsError(f"{path} exists and is not a socket")
    os.unlink(path)


def metrics_socket_path(grpc_socket_path: str) -> str:
    """HTTP Prometheus exposition socket beside the worker's gRPC socket."""
    if grpc_socket_path.endswith(".sock"):
        return grpc_socket_path[:-5] + "-metrics.sock"
    return grpc_socket_path + "-metrics"


class _UnixMetricsServer(ThreadingHTTPServer):
    address_family = socket.AF_UNIX

    def server_bind(self) -> None:
        _remove_stale(self.server_address)
        super().server_bind()


def _metrics_handler() -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args) -> None:  # quiet scrape noise
            logger.debug("metrics: " + fmt, *args)

        def do_GET(self) -> None:  # noqa: N802
            if self.path.split("?", 1)[0] != "/metrics":
                self.send_error(404)
                return
            body = EVENTS_REFUSED_TOTAL.format_prometheus().encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    return Handler


class GuardServer:
    """One worker's gRPC server on its own unix socket: ExternalProcessor + grpc.health.v1 ("": SERVING once a
    policy is loaded, NOT_SERVING before; see sync_health)."""

    def __init__(self, socket_path: str, *, policy_store, sink, limits: Limits | None = None, redis=None,
                 executor: ThreadPoolExecutor | None = None, max_inflight: int = MAX_INFLIGHT,
                 answer_timeout: float = ANSWER_TIMEOUT_S):
        self.socket_path = socket_path
        self._own_executor = executor is None
        self._executor = executor or ThreadPoolExecutor(max_workers=CHECK_THREADS, thread_name_prefix="ai-guard-check")
        self._store = policy_store
        self.processor = Processor(policy_store, sink, limits or Limits(), redis, self._executor,
                                   max_inflight=max_inflight, answer_timeout=answer_timeout)
        self.health = health.aio.HealthServicer()
        self._server: grpc.aio.Server | None = None
        self._metrics_httpd: _UnixMetricsServer | None = None
        self._metrics_thread: threading.Thread | None = None
        self.metrics_url: str | None = None

    def _start_metrics(self) -> None:
        """Expose ``ai_guard_events_refused_total`` on a unix HTTP /metrics next to the gRPC socket."""
        path = metrics_socket_path(self.socket_path)
        old = os.umask(SOCKET_UMASK)
        try:
            httpd = _UnixMetricsServer(path, _metrics_handler())
        finally:
            os.umask(old)
        thread = threading.Thread(target=httpd.serve_forever, name="ai-guard-metrics", daemon=True)
        thread.start()
        self._metrics_httpd = httpd
        self._metrics_thread = thread
        self.metrics_url = "unix:" + path
        logger.info("Prometheus metrics listening on unix:%s (/metrics)", path)

    def _stop_metrics(self) -> None:
        httpd = self._metrics_httpd
        self._metrics_httpd = None
        self.metrics_url = None
        if httpd is not None:
            httpd.shutdown()
            httpd.server_close()
        thread = self._metrics_thread
        self._metrics_thread = None
        if thread is not None and thread.is_alive():
            thread.join(timeout=2.0)
        try:
            _remove_stale(metrics_socket_path(self.socket_path))
        except FileExistsError:
            pass

    async def start(self) -> None:
        _remove_stale(self.socket_path)
        server = grpc.aio.server(options=[("grpc.max_receive_message_length", MAX_MESSAGE),
                                          ("grpc.max_send_message_length", MAX_MESSAGE)])
        pbg.add_ExternalProcessorServicer_to_server(self.processor, server)
        health_pb2_grpc.add_HealthServicer_to_server(self.health, server)
        old = os.umask(SOCKET_UMASK)               # the socket file is created here: 0660
        try:
            server.add_insecure_port("unix:" + self.socket_path)
        finally:
            os.umask(old)
        await server.start()
        self._server = server
        self._start_metrics()
        await self.sync_health()

    async def sync_health(self) -> None:
        """SERVING when there is a policy to apply, NOT_SERVING while there is none (no sidecar answer and no
        catalogue file: the store's has_policy is False). The worker loop calls this every second. A stopped
        server stays NOT_SERVING."""
        if self._server is None:
            return
        ok = getattr(self._store, "has_policy", True)
        await self.health.set("", health_pb2.HealthCheckResponse.SERVING if ok
                              else health_pb2.HealthCheckResponse.NOT_SERVING)

    async def stop(self, grace: float | None = None) -> None:
        self._stop_metrics()
        if self._server is not None:
            await self.health.enter_graceful_shutdown()
            await self._server.stop(grace)
            self._server = None
        await self.processor.drain()
        if self._own_executor:
            self._executor.shutdown(wait=True, cancel_futures=True)


# ------------------------------------------------------------------ one worker process

def setup_logging(role: str) -> None:
    logging.basicConfig(level=logging.INFO, stream=sys.stderr,
                        format=f"%(asctime)s %(levelname)s ai-guard[{role}] %(name)s: %(message)s")


async def _serve_worker(index: int, socket_path: str) -> None:
    from .events import EventSink
    from .policy import PolicyStore, redis_version_reader
    from .sidecar_client import SidecarClient

    loop = asyncio.get_running_loop()
    stop = asyncio.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, stop.set)
    store = PolicyStore(SidecarClient(), version_reader=redis_version_reader())
    await loop.run_in_executor(None, store.start)      # first pull, then every 60 s and on a version change
    sink = EventSink(SidecarClient())
    sink.start()
    redis = make_redis()
    srv = GuardServer(socket_path, policy_store=store, sink=sink, limits=Limits(), redis=redis)
    await srv.start()
    logger.info("worker %d serving (policy %s)", index, store.current().version)
    parent = os.getppid()
    try:
        while not stop.is_set():
            try:
                await asyncio.wait_for(stop.wait(), 1.0)
            except TimeoutError:
                await srv.sync_health()
                if os.getppid() != parent:             # the supervisor is gone: do not linger
                    logger.warning("worker %d: supervisor gone, stopping", index)
                    break
    finally:
        await srv.stop(2.0)
        sink.close()
        store.close()
        if redis is not None:
            await redis.aclose()
        from .events import EVENTS_REFUSED_TOTAL

        refused = int(EVENTS_REFUSED_TOTAL.get())
        if refused:
            logger.warning(
                "worker %d: ai_guard_events_refused_total=%d (sidecar 4xx drops); alert when this counter moves",
                index,
                refused,
            )
        logger.info("worker %d stopped (events sent=%d dropped=%d rejected=%d; checks out of time=%d overloaded=%d; "
                    "streams refused for no policy=%d)",
                    index, sink.sent, sink.dropped, sink.rejected, srv.processor.timeouts, srv.processor.overloaded,
                    srv.processor.no_policy)


def run_worker(index: int, socket_path: str) -> None:
    """Process entry point (multiprocessing spawn target)."""
    setup_logging(f"worker-{index}")
    os.umask(SOCKET_UMASK)
    try:
        asyncio.run(_serve_worker(index, socket_path))
    except KeyboardInterrupt:
        pass
