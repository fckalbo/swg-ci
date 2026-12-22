"""Unit tests for Triton v2 subset — mocked inference (no weights in CI)."""
from __future__ import annotations

import os
import re

import pytest
from fastapi.testclient import TestClient


@pytest.fixture()
def client(monkeypatch: pytest.MonkeyPatch):
    import app.main as main

    monkeypatch.setattr(main.inference, "load_models", lambda: {"edge_ai": "READY", "heavy_ai": "READY"})
    monkeypatch.setattr(main.inference, "all_ready", lambda: True)
    monkeypatch.setattr(main.inference, "model_ready", lambda n: n in ("edge_ai", "heavy_ai"))
    monkeypatch.setattr(
        main.inference,
        "list_models",
        lambda: [{"name": "edge_ai", "state": "READY"}, {"name": "heavy_ai", "state": "READY"}],
    )
    monkeypatch.setattr(main.inference, "score", lambda name, text: 0.42 if name == "edge_ai" else 0.77)

    async def _score_async(name, text):  # W6F AI-WEIGHTS R3: the infer endpoint is async
        return main.inference.score(name, text)

    monkeypatch.setattr(main.inference, "score_async", _score_async)

    with TestClient(main.app) as c:
        yield c


def test_health_ready(client: TestClient) -> None:
    assert client.get("/v2/health/ready").status_code == 200
    assert client.get("/v2/health/live").status_code == 200


def test_models_ready(client: TestClient) -> None:
    assert client.get("/v2/models/edge_ai/ready").status_code == 200
    assert client.get("/v2/models/heavy_ai/ready").status_code == 200
    assert client.get("/v2/models/nope/ready").status_code == 404


def test_infer_edge_matches_classifier_shape(client: TestClient) -> None:
    payload = {
        "inputs": [
            {
                "name": "input",
                "shape": [1, 1],
                "datatype": "BYTES",
                "data": [["https://example.com/"]],
            }
        ]
    }
    r = client.post("/v2/models/edge_ai/infer", json=payload)
    assert r.status_code == 200
    body = r.json()
    assert body["outputs"][0]["data"][0] == pytest.approx(0.42)


def test_infer_heavy(client: TestClient) -> None:
    payload = {
        "inputs": [
            {
                "name": "input",
                "shape": [1, 1],
                "datatype": "BYTES",
                "data": [["page text about login"]],
            }
        ]
    }
    r = client.post("/v2/models/heavy_ai/infer", json=payload)
    assert r.status_code == 200
    assert r.json()["outputs"][0]["data"][0] == pytest.approx(0.77)


def test_ready_503_when_not_loaded(monkeypatch: pytest.MonkeyPatch) -> None:
    import app.main as main

    monkeypatch.setattr(main.inference, "load_models", lambda: {})
    monkeypatch.setattr(main.inference, "all_ready", lambda: False)
    with TestClient(main.app) as c:
        assert c.get("/v2/health/ready").status_code == 503


# --- W6F-AI-WEIGHTS: "ready" means "can score at the length ai-lite sends" ----------------------
# Community images shipped the 2 Nov keep3 page model, fixed at [batch, 128] tokens, while ai-lite
# sends 256 (MAX_LENGTH_HEAVY). Both models loaded, /v2/health/ready said 200, and every page-model
# call returned 500. Fakes below stand in for onnxruntime and the tokenizer (no weights in CI).

import subprocess
import sys
import threading
import time
import types
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import numpy as np


class _FakeTokenizer:
    def __init__(self) -> None:
        self.lengths: list[int] = []

    def __call__(self, text, *, return_tensors, truncation, max_length, padding):
        assert padding == "max_length" and truncation
        self.lengths.append(max_length)
        ids = np.ones((1, max_length), dtype=np.int64)
        return {"input_ids": ids, "attention_mask": ids.copy()}


class _FakeSession:
    """ONNX session whose sequence dim is fixed (an int) or dynamic (a name)."""

    def __init__(self, seq_dim, run_error: str | None = None, delay: float = 0.0) -> None:
        self.seq_dim = seq_dim
        self.run_error = run_error
        self.delay = delay
        self.seen: list[tuple[int, ...]] = []
        self.active = 0
        self.max_active = 0
        self._lock = threading.Lock()
        self.threads: set[str] = set()

    def get_inputs(self):
        return [
            types.SimpleNamespace(name="input_ids", shape=["batch", self.seq_dim]),
            types.SimpleNamespace(name="attention_mask", shape=["batch", self.seq_dim]),
        ]

    def run(self, _outputs, feeds):
        shape = tuple(feeds["input_ids"].shape)
        self.seen.append(shape)
        self.threads.add(threading.current_thread().name)
        with self._lock:
            self.active += 1
            self.max_active = max(self.max_active, self.active)
        try:
            time.sleep(self.delay)
        finally:
            with self._lock:
                self.active -= 1
        if self.run_error:
            raise RuntimeError(self.run_error)
        if isinstance(self.seq_dim, int) and shape[1] != self.seq_dim:
            # The message onnxruntime 1.31 gives for the shipped keep3 heavy model.
            raise RuntimeError(
                "[ONNXRuntimeError] : 2 : INVALID_ARGUMENT : Got invalid dimensions for input: input_ids "
                f"for the following indices index: 1 Got: {shape[1]} Expected: {self.seq_dim}"
            )
        return [np.array([[0.1, 0.2]], dtype=np.float32)]


@pytest.fixture()
def fake_weights(monkeypatch: pytest.MonkeyPatch, tmp_path):
    """Weights dir with both models; returns a setter for each model's fake session."""
    import app.inference as inference

    for name in ("edge_ai", "heavy_ai"):
        (tmp_path / name / "tokenizer").mkdir(parents=True)
        (tmp_path / name / "model.onnx").write_bytes(b"fake")
    sessions: dict[str, _FakeSession] = {}
    tokenizers: dict[str, _FakeTokenizer] = {}

    class _AutoTokenizer:
        @staticmethod
        def from_pretrained(path: str):
            name = os.path.basename(os.path.dirname(path))
            tokenizers[name] = _FakeTokenizer()
            return tokenizers[name]

    monkeypatch.setitem(sys.modules, "transformers", types.SimpleNamespace(AutoTokenizer=_AutoTokenizer))
    monkeypatch.setattr(inference, "WEIGHTS_ROOT", tmp_path)
    monkeypatch.setattr(inference, "_MAX_LENGTH", {"edge_ai": 128, "heavy_ai": 256})
    monkeypatch.setattr(inference, "_ready", {"edge_ai": False, "heavy_ai": False})
    monkeypatch.setattr(inference, "_sessions", {})
    monkeypatch.setattr(inference, "_tokenizers", {})
    monkeypatch.setattr(inference, "_make_session", lambda path: sessions[path.parent.name])

    def _set(edge: _FakeSession, heavy: _FakeSession):
        sessions.update(edge_ai=edge, heavy_ai=heavy)
        return inference, tokenizers

    return _set


def test_keep3_page_model_fixed_at_128_is_not_ready_when_ai_lite_sends_256(fake_weights) -> None:
    """The shipped finding: heavy_ai takes [batch, 128], ai-lite sends 256."""
    inference, _tok = fake_weights(_FakeSession(128), _FakeSession(128))
    status = inference.load_models()
    assert inference.model_ready("edge_ai"), status
    assert not inference.model_ready("heavy_ai"), "a page model that cannot score at 256 tokens is not ready"
    reason = status["heavy_ai"]
    assert "heavy_ai" in reason and "128" in reason and "256" in reason, reason
    assert not inference.all_ready()


def test_health_names_the_model_and_the_length_mismatch(fake_weights) -> None:
    import app.main as main

    fake_weights(_FakeSession(128), _FakeSession(128))
    with TestClient(main.app) as c:
        r = c.get("/v2/health/ready")
        assert r.status_code == 503
        detail = r.json()["detail"]
        assert "heavy_ai" in detail and "128" in detail and "256" in detail, detail
        assert "edge_ai" not in detail, "edge scores at 128: only the page model is named"
        assert c.get("/v2/models/edge_ai/ready").status_code == 200
        h = c.get("/v2/models/heavy_ai/ready")
        assert h.status_code == 503 and "256" in h.json()["detail"]
        # Not ready answers 503 (the sidecar keeps its fail-closed verdict), never a 500 per call.
        payload = {"inputs": [{"name": "input", "shape": [1, 1], "datatype": "BYTES", "data": [["page"]]}]}
        assert c.post("/v2/models/heavy_ai/infer", json=payload).status_code == 503


def test_warm_up_runs_one_real_inference_per_model_at_its_configured_length(fake_weights) -> None:
    edge, heavy = _FakeSession(128), _FakeSession(256)
    inference, tok = fake_weights(edge, heavy)
    status = inference.load_models()
    assert status == {"edge_ai": "READY", "heavy_ai": "READY"}
    assert edge.seen == [(1, 128)] and heavy.seen == [(1, 256)]
    assert tok["edge_ai"].lengths == [128] and tok["heavy_ai"].lengths == [256]
    assert inference.all_ready()


def test_a_warm_up_that_fails_on_a_dynamic_model_is_not_ready(fake_weights) -> None:
    """A dynamic sequence dim passes the shape check; the real inference still has to work."""
    inference, _tok = fake_weights(_FakeSession("seq"), _FakeSession("seq", run_error="position ids out of range"))
    status = inference.load_models()
    assert inference.model_ready("edge_ai")
    assert not inference.model_ready("heavy_ai")
    assert "heavy_ai" in status["heavy_ai"] and "256" in status["heavy_ai"], status
    assert "position ids out of range" in status["heavy_ai"]


def test_no_fallback_shortens_the_input_to_fit_the_model(fake_weights) -> None:
    """Reading the length from the model would feed the untrained keep3 page model into decisions."""
    inference, tok = fake_weights(_FakeSession(128), _FakeSession(128))
    inference.load_models()
    with pytest.raises(RuntimeError, match="not ready"):
        inference.score("heavy_ai", "page text")
    assert 128 not in tok.get("heavy_ai", _FakeTokenizer()).lengths


# --- AI-LITE-PAGE-CONCURRENCY (CTO ruling, round 2) ---------------------------------------------
# The fp32 page model peaked at 1541-1584 MiB with 8 concurrent calls (the sidecar allows 8) under a
# 1536m limit (now 2048m). ai-lite bounds page-model inference in process: AI_LITE_HEAVY_CONCURRENCY (default 2)
# at a time, callers wait up to AI_LITE_HEAVY_WAIT_SEC (default 4, below the sidecar's 5.5 s), then
# 503 with a reason. Nothing is dropped silently. The URL model is not bounded.

AI_LITE = Path(__file__).resolve().parents[1]
_PAGE = {"inputs": [{"name": "input", "shape": [1, 1], "datatype": "BYTES", "data": [["page"]]}]}


def test_page_model_inference_runs_at_most_two_at_a_time_by_default(fake_weights) -> None:
    heavy = _FakeSession(256, delay=0.15)
    inference, _tok = fake_weights(_FakeSession(128), heavy)
    inference.load_models()
    heavy.max_active = 0
    with ThreadPoolExecutor(8) as ex:
        scores = list(ex.map(lambda _: inference.score("heavy_ai", "page"), range(16)))
    assert len(scores) == 16, "callers wait; none is dropped"
    assert heavy.max_active == 2, f"{heavy.max_active} page-model runs at once (cap 2)"
    assert getattr(inference, "HEAVY_CONCURRENCY", None) == 2


def test_the_url_model_is_not_bounded(fake_weights) -> None:
    edge = _FakeSession(128, delay=0.15)
    inference, _tok = fake_weights(edge, _FakeSession(256))
    inference.load_models()
    edge.max_active = 0
    with ThreadPoolExecutor(8) as ex:
        list(ex.map(lambda _: inference.score("edge_ai", "u"), range(8)))
    assert edge.max_active > 2, edge.max_active


def test_a_page_call_that_waits_too_long_answers_429_with_the_reason(fake_weights, monkeypatch: pytest.MonkeyPatch) -> None:
    """W6F AI-WEIGHTS R3: busy is capacity, not failure: 429 (the sidecar counts it as ai_busy, not as a
    failing AI check, and keeps its fail-closed verdict)."""
    import app.main as main

    heavy = _FakeSession(256)
    inference, _tok = fake_weights(_FakeSession(128), heavy)
    monkeypatch.setattr(inference, "HEAVY_WAIT_SEC", 0.2, raising=False)
    with TestClient(main.app) as c:
        before = c.get("/metrics").text
        heavy.delay = 1.0
        with ThreadPoolExecutor(3) as ex:
            busy = [ex.submit(inference.score, "heavy_ai", "page") for _ in range(2)]
            time.sleep(0.1)
            r = c.post("/v2/models/heavy_ai/infer", json=_PAGE)
            for f in busy:
                f.result()
        assert r.status_code == 429, (r.status_code, r.text)
        # R3e: the stable marker the sidecar needs to count this as capacity (any other 429 is a failure).
        assert r.json().get("reason") == "ai_busy" == main.BUSY_REASON, r.json()
        detail = r.json()["detail"]
        assert "heavy_ai" in detail and "AI_LITE_HEAVY_CONCURRENCY" in detail, detail
        heavy.delay = 0.0
        assert c.post("/v2/models/heavy_ai/infer", json=_PAGE).status_code == 200, "a free slot answers again"
        after = c.get("/metrics").text

    def _value(text: str, name: str) -> float:
        m = re.search(rf"^{name} ([0-9.e+-]+)$", text, re.M)
        return float(m.group(1)) if m else 0.0

    assert _value(after, "ai_lite_heavy_wait_timeouts_total") == _value(before, "ai_lite_heavy_wait_timeouts_total") + 1
    assert _value(after, "ai_lite_heavy_wait_seconds_count") > _value(before, "ai_lite_heavy_wait_seconds_count")
    assert "# TYPE ai_lite_heavy_wait_seconds histogram" in after


def test_the_warm_up_takes_a_page_model_slot_too(fake_weights) -> None:
    heavy = _FakeSession(256)
    inference, _tok = fake_weights(_FakeSession(128), heavy)
    inference.load_models()
    heavy.delay, heavy.max_active = 0.4, 0
    with ThreadPoolExecutor(2) as ex:
        busy = [ex.submit(inference.score, "heavy_ai", "page") for _ in range(2)]
        time.sleep(0.1)
        status = inference.load_models()  # warm-up waits for a free slot
        for f in busy:
            f.result()
    assert status["heavy_ai"] == "READY", status
    assert heavy.max_active == 2, f"warm-up ran beside 2 page calls: {heavy.max_active} at once"



# --- W6F AI-WEIGHTS R3: the page-call wait holds no thread ---------------------------------------
# A sync handler waited for a page-model slot on a threadpool thread (about 40). A burst of page
# calls could take every thread, so URL-model calls queued behind them until the sidecar timed out.

_URL = {"inputs": [{"name": "input", "shape": [1, 1], "datatype": "BYTES", "data": [["http://u.example/"]]}]}


def test_url_calls_are_not_delayed_behind_40_waiting_page_calls(fake_weights, monkeypatch: pytest.MonkeyPatch) -> None:
    import app.main as main

    heavy = _FakeSession(256)
    inference, _tok = fake_weights(_FakeSession(128), heavy)
    monkeypatch.setattr(inference, "HEAVY_WAIT_SEC", 1.5, raising=False)
    finished: list[float] = []

    def page(_i: int) -> int:
        code = c.post("/v2/models/heavy_ai/infer", json=_PAGE).status_code
        finished.append(time.monotonic())
        return code

    with TestClient(main.app) as c:
        heavy.delay = 1.0
        with ThreadPoolExecutor(44) as ex:
            pages = [ex.submit(page, i) for i in range(44)]
            time.sleep(0.3)  # 2 page calls run, 42 wait for a slot
            started = time.monotonic()
            r = c.post("/v2/models/edge_ai/infer", json=_URL)
            edge_done = time.monotonic()
            codes = [f.result() for f in pages]
        heavy.delay = 0.0
    assert r.status_code == 200, (r.status_code, r.text)
    assert edge_done - started < 0.5, f"the URL call waited {edge_done - started:.2f} s behind page calls"
    assert finished and min(finished) > edge_done, "the URL call answered while every page call was in flight"
    assert set(codes) <= {200, 429} and codes.count(429) >= 38, codes


def test_a_page_call_that_gives_up_keeps_its_slot_until_the_model_run_ends(fake_weights) -> None:
    """The model run goes on in its thread after the caller left; its slot is held until it ends."""
    import asyncio

    heavy = _FakeSession(256)
    inference, _tok = fake_weights(_FakeSession(128), heavy)
    inference.load_models()
    heavy.delay, heavy.max_active = 0.4, 0

    async def scenario() -> list[float]:
        first = [asyncio.ensure_future(inference.score_async("heavy_ai", "page")) for _ in range(2)]
        await asyncio.sleep(0.1)
        for task in first:
            task.cancel()
        return await asyncio.gather(*(inference.score_async("heavy_ai", "page") for _ in range(4)))

    assert len(asyncio.run(scenario())) == 4
    assert heavy.max_active == 2, f"{heavy.max_active} page-model runs at once after 2 callers gave up (cap 2)"



# --- W6F AI-WEIGHTS R3b: a fixed set of threads runs the fp32 page model -------------------------
# Spreading page-model runs over the default pool (up to 32 threads) left more malloc arenas behind;
# the R3 real-image peak reached 1448.5 MiB. The page model runs on its own pool of exactly
# AI_LITE_HEAVY_CONCURRENCY threads, made at start, for the warm-up and every call.


def test_the_page_model_pool_has_exactly_the_bound_of_threads(fake_weights) -> None:
    import concurrent.futures

    inference, _tok = fake_weights(_FakeSession(128), _FakeSession(256))
    pool = getattr(inference, "_heavy_pool", None)
    assert isinstance(pool, concurrent.futures.ThreadPoolExecutor), "a dedicated page-model pool made at start"
    assert pool._max_workers == inference.HEAVY_CONCURRENCY == 2


def test_only_the_page_model_pool_threads_run_the_page_model(fake_weights) -> None:
    import asyncio

    heavy = _FakeSession(256)
    inference, _tok = fake_weights(_FakeSession(128), heavy)
    inference.load_models()  # warm-up
    heavy.delay = 0.05

    async def burst() -> None:
        await asyncio.gather(*(inference.score_async("heavy_ai", "page") for _ in range(12)))

    asyncio.run(burst())
    with ThreadPoolExecutor(6) as ex:
        list(ex.map(lambda _: inference.score("heavy_ai", "page"), range(6)))
    heavy.delay = 0.0
    pool_threads = {t.name for t in getattr(inference._heavy_pool, "_threads", ())}
    assert heavy.threads and heavy.threads <= pool_threads, (heavy.threads, pool_threads)
    assert len(heavy.threads) <= inference.HEAVY_CONCURRENCY, heavy.threads


def test_the_page_model_pool_follows_the_bound_setting() -> None:
    r = subprocess.run(
        [sys.executable, "-c", "import app.inference as i; print(i._heavy_pool._max_workers)"],
        cwd=AI_LITE, env={**os.environ, "AI_LITE_HEAVY_CONCURRENCY": "3"}, capture_output=True, text=True, timeout=60,
    )
    assert r.returncode == 0, r.stderr[-400:]
    assert r.stdout.split() == ["3"]


@pytest.mark.parametrize(
    "env",
    [
        {"AI_LITE_HEAVY_CONCURRENCY": "0"},
        {"AI_LITE_HEAVY_CONCURRENCY": "-1"},
        {"AI_LITE_HEAVY_CONCURRENCY": "two"},
        {"AI_LITE_HEAVY_CONCURRENCY": "1.5"},
        {"AI_LITE_HEAVY_CONCURRENCY": ""},
        {"AI_LITE_HEAVY_WAIT_SEC": "0"},
        {"AI_LITE_HEAVY_WAIT_SEC": "soon"},
        {"AI_LITE_HEAVY_WAIT_SEC": "nan"},
    ],
    ids=lambda e: "=".join(next(iter(e.items()))) or "empty",
)
def test_a_bad_bound_setting_stops_ai_lite_at_start(env: dict[str, str]) -> None:
    """Never a silent default: the process does not start with a bound it cannot honour."""
    r = subprocess.run(
        [sys.executable, "-c", "import app.inference"],
        cwd=AI_LITE, env={**os.environ, **env}, capture_output=True, text=True, timeout=60,
    )
    name = next(iter(env))
    assert r.returncode != 0, f"{env} was accepted"
    assert name in r.stderr, r.stderr[-400:]


def test_a_good_bound_setting_starts() -> None:
    r = subprocess.run(
        [sys.executable, "-c", "import app.inference as i; print(i.HEAVY_CONCURRENCY, i.HEAVY_WAIT_SEC)"],
        cwd=AI_LITE, env={**os.environ, "AI_LITE_HEAVY_CONCURRENCY": "3", "AI_LITE_HEAVY_WAIT_SEC": "2.5"},
        capture_output=True, text=True, timeout=60,
    )
    assert r.returncode == 0, r.stderr[-400:]
    assert r.stdout.split() == ["3", "2.5"]
