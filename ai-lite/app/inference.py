"""ONNX Runtime sessions for edge_ai (DistilBERT URL) and heavy_ai (DeBERTa page)."""
from __future__ import annotations

import asyncio
import collections
import concurrent.futures
import logging
import math
import os
import threading
import time
from pathlib import Path

import numpy as np

logger = logging.getLogger(__name__)

WEIGHTS_ROOT = Path(os.environ.get("AI_LITE_WEIGHTS", "/models"))
# DistilBERT URL = 128; DeBERTa page fp32 = 256. Do not use one length for both.
# The image build refuses weights whose ONNX input length differs from these
# (ai-lite/scripts/check-onnx-input-length.py reads this literal; keep it a literal).
DEFAULT_MAX_LENGTH = {"edge_ai": 128, "heavy_ai": 256}
MAX_LENGTH_EDGE = int(
    os.environ.get("AI_LITE_MAX_LENGTH_EDGE", os.environ.get("AI_LITE_MAX_LENGTH", str(DEFAULT_MAX_LENGTH["edge_ai"])))
)
MAX_LENGTH_HEAVY = int(os.environ.get("AI_LITE_MAX_LENGTH_HEAVY", str(DEFAULT_MAX_LENGTH["heavy_ai"])))
_LENGTH_ENV = {"edge_ai": "AI_LITE_MAX_LENGTH_EDGE", "heavy_ai": "AI_LITE_MAX_LENGTH_HEAVY"}
ORT_THREADS = int(os.environ.get("AI_LITE_ORT_THREADS", "4"))


def _bound_env(name: str, default: str, parse, ok) -> float:
    """A bound ai-lite cannot honour stops it at start (ValueError on import), never a silent default."""
    raw = os.environ.get(name, default)
    try:
        value = parse(raw.strip())
    except ValueError:
        value = None
    if value is None or not ok(value):
        raise ValueError(f"{name}={raw!r} is not valid (want {'an integer >= 1' if parse is int else 'seconds > 0'})")
    return value


# AI-LITE-PAGE-CONCURRENCY (CTO ruling): fp32 page-model runs at once. 8 concurrent calls (the sidecar
# allows 8) peaked at 1541-1584 MiB under the then 1536m Community limit (now 2048m, founder ruling
# AI-LITE-MEM-LIMIT). Callers wait up to HEAVY_WAIT_SEC
# (below the sidecar's TRITON_INFER_TIMEOUT_SEC 5.5) for a slot, then get HeavyBusy (429: capacity, not a
# failure; the sidecar counts it as ai_busy). The URL model is not bounded. compose/layout/lite.yml passes
# AI_LITE_HEAVY_CONCURRENCY with the same default.
DEFAULT_HEAVY_CONCURRENCY = 2
HEAVY_CONCURRENCY = int(_bound_env("AI_LITE_HEAVY_CONCURRENCY", str(DEFAULT_HEAVY_CONCURRENCY), int, lambda v: v >= 1))
HEAVY_WAIT_SEC = _bound_env("AI_LITE_HEAVY_WAIT_SEC", "4", float, lambda v: math.isfinite(v) and v > 0)
# Wait for a page-model slot (seconds), every call incl. those that timed out; plus timeouts.
HEAVY_WAIT_BUCKETS = (0.005, 0.05, 0.25, 0.5, 1.0, 2.0, 4.0, 8.0)
_wait_lock = threading.Lock()
_wait_buckets = [0] * len(HEAVY_WAIT_BUCKETS)
_wait_stats = {"count": 0, "sum": 0.0, "timeouts": 0}


class HeavyBusy(RuntimeError):
    """No page-model slot within HEAVY_WAIT_SEC (answered 429; the sidecar stays fail-closed)."""


class _HeavyGate:
    """At most ``size`` page-model runs at once, first come first served.

    W6F AI-WEIGHTS R3: the infer endpoint waits here without a thread (``acquire``), so a burst of page
    calls cannot take the threadpool the URL model runs on; the start-up warm-up waits on its thread
    (``acquire_blocking``). Who owns a slot is decided under one lock: a waiter still queued when its
    wait ends gave up; one already taken off the queue was handed the slot and owns it.
    """

    class _Thread:
        def __init__(self) -> None:
            self.event = threading.Event()

        def grant(self) -> bool:
            self.event.set()
            return True

    class _Task:
        def __init__(self) -> None:
            self.loop = asyncio.get_running_loop()
            self.future = self.loop.create_future()

        def grant(self) -> bool:
            def _set() -> None:
                if not self.future.done():
                    self.future.set_result(True)

            try:
                self.loop.call_soon_threadsafe(_set)
            except RuntimeError:  # its event loop is closed: pass the slot on
                return False
            return True

    def __init__(self, size: int) -> None:
        self._lock = threading.Lock()
        self._free = size
        self._waiters: collections.deque = collections.deque()

    def _take_or_queue(self, waiter) -> bool:
        with self._lock:
            if self._free > 0 and not self._waiters:
                self._free -= 1
                return True
            self._waiters.append(waiter)
            return False

    def _gave_up(self, waiter) -> bool:
        """Drop a waiter whose wait ended; False when release() handed it the slot first."""
        with self._lock:
            try:
                self._waiters.remove(waiter)
            except ValueError:
                return False
            return True

    def acquire_blocking(self, timeout: float) -> bool:
        waiter = self._Thread()
        if self._take_or_queue(waiter):
            return True
        if waiter.event.wait(timeout):
            return True
        return not self._gave_up(waiter)

    async def acquire(self, timeout: float) -> bool:
        waiter = self._Task()
        if self._take_or_queue(waiter):
            return True
        try:
            await asyncio.wait_for(asyncio.shield(waiter.future), timeout)
            return True
        except asyncio.TimeoutError:
            return not self._gave_up(waiter)
        except asyncio.CancelledError:
            if not self._gave_up(waiter):
                self.release()
            raise

    def release(self) -> None:
        while True:
            with self._lock:
                if not self._waiters:
                    self._free += 1
                    return
                waiter = self._waiters.popleft()
            if waiter.grant():
                return


_heavy_gate = _HeavyGate(HEAVY_CONCURRENCY)
# W6F AI-WEIGHTS R3b: the fp32 page model runs only on these threads (warm-up and every call), made at
# start and never the default pool, so a fixed set of threads touches the session (fewer malloc arenas:
# R3 peaked at 1448.5 MiB with runs spread over up to 20 default-pool threads). The gate keeps it from
# queueing.
_heavy_pool = concurrent.futures.ThreadPoolExecutor(max_workers=HEAVY_CONCURRENCY, thread_name_prefix="ai-lite-heavy")


def _record_wait(seconds: float, timed_out: bool) -> None:
    with _wait_lock:
        for i, bound in enumerate(HEAVY_WAIT_BUCKETS):
            if seconds <= bound:
                _wait_buckets[i] += 1
        _wait_stats["count"] += 1
        _wait_stats["sum"] += seconds
        if timed_out:
            _wait_stats["timeouts"] += 1


def heavy_wait_metrics() -> list[str]:
    """Prometheus text lines for the page-model slot wait (main.py /metrics)."""
    with _wait_lock:
        buckets, stats = list(_wait_buckets), dict(_wait_stats)
    lines = [
        "# HELP ai_lite_heavy_wait_seconds Wait for a page-model (heavy_ai) slot",
        "# TYPE ai_lite_heavy_wait_seconds histogram",
    ]
    lines += [f'ai_lite_heavy_wait_seconds_bucket{{le="{b}"}} {n}' for b, n in zip(HEAVY_WAIT_BUCKETS, buckets)]
    lines += [
        f'ai_lite_heavy_wait_seconds_bucket{{le="+Inf"}} {stats["count"]}',
        f"ai_lite_heavy_wait_seconds_sum {stats['sum']:.6f}",
        f"ai_lite_heavy_wait_seconds_count {stats['count']}",
        "# HELP ai_lite_heavy_wait_timeouts_total Page-model calls answered 429 after waiting for a slot",
        "# TYPE ai_lite_heavy_wait_timeouts_total counter",
        f"ai_lite_heavy_wait_timeouts_total {stats['timeouts']}",
    ]
    return lines


_MAX_LENGTH = {"edge_ai": MAX_LENGTH_EDGE, "heavy_ai": MAX_LENGTH_HEAVY}

_MODELS = ("edge_ai", "heavy_ai")
_lock = threading.Lock()
_ready: dict[str, bool] = {m: False for m in _MODELS}
_status: dict[str, str] = {m: "UNAVAILABLE: not loaded yet" for m in _MODELS}
_sessions: dict[str, object] = {}
_tokenizers: dict[str, object] = {}


def _model_dir(name: str) -> Path:
    return WEIGHTS_ROOT / name


def _onnx_path(name: str) -> Path:
    d = _model_dir(name)
    for cand in (d / "model.onnx", d / f"{name}.onnx"):
        if cand.is_file():
            return cand
    raise FileNotFoundError(f"no ONNX under {d} (expected model.onnx)")


def _make_session(path: Path):
    import onnxruntime as ort

    so = ort.SessionOptions()
    so.intra_op_num_threads = ORT_THREADS
    so.inter_op_num_threads = 1
    so.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
    return ort.InferenceSession(str(path), so, providers=["CPUExecutionProvider"])


def _check_input_length(name: str, sess) -> None:
    """A fixed sequence dim must be the length ai-lite sends (W6F-AI-WEIGHTS: keep3 page model
    fixed at 128 while ai-lite sends 256). Never adapt the length to the model."""
    want = _MAX_LENGTH[name]
    for inp in sess.get_inputs():
        if inp.name not in ("input_ids", "attention_mask"):
            continue
        shape = list(inp.shape or [])
        seq = shape[1] if len(shape) > 1 else None
        if isinstance(seq, int) and seq != want:
            raise RuntimeError(
                f"{name} ONNX takes {seq} tokens ({inp.name} {shape}) but ai-lite sends {want} "
                f"({_LENGTH_ENV[name]}); stage the weights this ai-lite expects (ai-lite/scripts/stage-weights.sh)"
            )


def load_models() -> dict[str, str]:
    """Load both models and score once with each at its configured length. Returns status map.

    "READY" means the model answered a real inference at the length ai-lite sends, not only that
    its file loaded. A model that cannot is UNAVAILABLE with the reason (readiness answers 503).
    """
    from transformers import AutoTokenizer

    status: dict[str, str] = {}
    with _lock:
        for name in _MODELS:
            try:
                _ready[name] = False
                onnx = _onnx_path(name)
                tok_dir = _model_dir(name) / "tokenizer"
                if not tok_dir.is_dir():
                    raise FileNotFoundError(f"missing tokenizer at {tok_dir}")
                _sessions[name] = _make_session(onnx)
                _tokenizers[name] = AutoTokenizer.from_pretrained(str(tok_dir))
                _check_input_length(name, _sessions[name])
                try:
                    _infer(name, "warm-up example.com")
                except Exception as exc:  # noqa: BLE001 — any run failure means not ready
                    raise RuntimeError(
                        f"{name} warm-up inference at {_MAX_LENGTH[name]} tokens failed: {exc}"
                    ) from exc
                _ready[name] = True
                status[name] = "READY"
            except Exception as exc:  # noqa: BLE001 — surface path errors to health
                _ready[name] = False
                status[name] = f"UNAVAILABLE: {exc}"
                logger.error("ai-lite: %s is not ready: %s", name, exc)
            _status[name] = status[name]
    return status


def not_ready_reasons() -> dict[str, str]:
    """Model name -> why it is not ready (empty when all are ready)."""
    return {m: _status.get(m, "UNAVAILABLE") for m in _MODELS if not _ready.get(m)}


def model_ready(name: str) -> bool:
    return bool(_ready.get(name))


def all_ready() -> bool:
    return all(_ready.values())


def list_models() -> list[dict[str, str]]:
    return [{"name": m, "state": "READY" if _ready[m] else "UNAVAILABLE"} for m in _MODELS]


def _softmax_phish(logits: np.ndarray) -> float:
    x = np.asarray(logits, dtype=np.float64).reshape(-1)
    e = np.exp(x - x.max())
    return float((e / e.sum())[1])


def _busy() -> HeavyBusy:
    return HeavyBusy(
        f"heavy_ai busy: {HEAVY_CONCURRENCY} page-model calls already running "
        f"(AI_LITE_HEAVY_CONCURRENCY), no slot within {HEAVY_WAIT_SEC:g} s (AI_LITE_HEAVY_WAIT_SEC)"
    )


def _infer(name: str, text: str) -> float:
    """Score on the calling thread (start-up warm-up, ``score``)."""
    if name != "heavy_ai":
        return _run(name, text)
    started = time.monotonic()
    got = _heavy_gate.acquire_blocking(HEAVY_WAIT_SEC)
    _record_wait(time.monotonic() - started, timed_out=not got)
    if not got:
        raise _busy()
    try:
        return _heavy_pool.submit(_run, name, text).result()
    finally:
        _heavy_gate.release()


def _run(name: str, text: str) -> float:
    tok = _tokenizers[name]
    sess = _sessions[name]
    enc = tok(
        text,
        return_tensors="np",
        truncation=True,
        max_length=_MAX_LENGTH[name],
        padding="max_length",
    )
    feeds = {
        "input_ids": enc["input_ids"].astype(np.int64),
        "attention_mask": enc["attention_mask"].astype(np.int64),
    }
    logits = sess.run(None, feeds)[0][0]
    return _softmax_phish(logits)


def score(name: str, text: str) -> float:
    if not _ready.get(name):
        raise RuntimeError(f"model {name} not ready")
    return _infer(name, text)


async def score_async(name: str, text: str) -> float:
    """The infer endpoint's path: wait for a page-model slot without a thread, then run only the
    model in an executor (the page model: _heavy_pool). The slot is released when the run ends, even
    if the caller left first."""
    if not _ready.get(name):
        raise RuntimeError(f"model {name} not ready")
    loop = asyncio.get_running_loop()
    if name != "heavy_ai":
        return await loop.run_in_executor(None, _run, name, text)
    started = time.monotonic()
    got = await _heavy_gate.acquire(HEAVY_WAIT_SEC)
    _record_wait(time.monotonic() - started, timed_out=not got)
    if not got:
        raise _busy()
    try:
        run = loop.run_in_executor(_heavy_pool, _run, name, text)
    except BaseException:
        _heavy_gate.release()
        raise
    run.add_done_callback(lambda done: (_heavy_gate.release(), done.cancelled() or done.exception()))
    return await asyncio.shield(run)
