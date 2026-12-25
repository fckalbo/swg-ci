"""W6F-AI-WEIGHTS (P1): the AI row was green while every page-model call failed.

lab1 run5: Community images shipped the 2 Nov keep3 page model (ONNX fixed at 128 tokens) while
ai-lite sends 256. ai-lite answered "ready" (both models loaded), every heavy_ai call returned HTTP
500, the sidecar counted ``swg_triton_unavailable_total{reason="http_500"}`` and blocked (fail-closed,
unchanged). Health stayed green and no alert read that counter.

- ai-lite now scores once per model at start (ai-lite/tests/test_v2_api.py): a page model that cannot
  score is not ready, so the Triton row goes red through the existing readiness probe.
- Failures that only show at run time: the Triton row reads the share of AI checks that failed from
  Prometheus (the same share as the new AiChecksFailing alert) and is not green while most fail.
- AiChecksFailing fires on that share (promtool: tests/prometheus/alert-rules-w6f-ai.test.yml).
"""

from __future__ import annotations

import re
from pathlib import Path

import httpx
import pytest
import yaml

from sidecar.app import config as config_mod
from sidecar.app import metrics_api as metrics_mod
from sidecar.app.notifications import inbox
from sidecar.app.notifications.preferences import category_for
from sidecar.tests.test_w6f_laba_alerts import _ComposeLoader, _compose_files, _health_env, _registry, _rules, _user  # noqa: F401

ROOT = Path(__file__).resolve().parents[2]
PROM = ROOT / "monitoring" / "prometheus"
RULES = PROM / "alert-rules.yml"
ALERT = "AiChecksFailing"


def _prometheus_answers(monkeypatch: pytest.MonkeyPatch, share, *, ready: int = 200, prom: str = "ok"):
    """Every probe answers 200 (Triton readiness: ``ready``); Prometheus answers ``share``."""

    class Resp:
        def __init__(self, code: int, body=None) -> None:
            self.status_code = code
            self.text = "ok"
            self._body = body

        def json(self):
            if self._body is None:
                raise ValueError("not JSON")
            return self._body

    class FakeClient:
        queries: list[str] = []

        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return None

        async def get(self, url, *_a, params=None, **_k):
            u = str(url)
            if "/api/v1/query" in u:
                FakeClient.queries.append(str((params or {}).get("query")))
                if prom == "down":
                    raise httpx.ConnectError("connection refused")
                if prom == "garbage":
                    return Resp(200)
                result = [] if share is None else [{"metric": {}, "value": [1766400000, str(share)]}]
                return Resp(200, {"status": "success", "data": {"resultType": "vector", "result": result}})
            if "v2/health/ready" in u:
                return Resp(ready)
            return Resp(200)

    monkeypatch.setattr(metrics_mod.httpx, "AsyncClient", lambda *a, **k: FakeClient())
    return FakeClient


def _community(monkeypatch: pytest.MonkeyPatch) -> None:
    _health_env(monkeypatch, layout="lite", pack="community", modules="core,ai-edge")
    monkeypatch.setattr(config_mod, "SWG_ML_DISABLED", False)
    monkeypatch.setattr(config_mod, "TRITON_SOFT_HEALTH", False)


async def _triton(monkeypatch) -> tuple[dict, dict]:
    body = await metrics_mod.dashboard_system_health(_user())
    return next(c for c in body["components"] if c["id"] == "triton"), body


# --- Health ------------------------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_the_ai_row_is_not_green_while_most_ai_checks_fail(monkeypatch: pytest.MonkeyPatch, _registry) -> None:
    """lab1: readiness 200, 89 of 114 AI-path classifies failed (78 %)."""
    _community(monkeypatch)
    client = _prometheus_answers(monkeypatch, 89 / 114)
    row, body = await _triton(monkeypatch)
    assert row["status"] == "unhealthy", row
    assert row.get("detail") == "ai_checks_failing", row
    assert body["models_ready"] is False
    assert body["models_state"] == "not_ready"
    assert any("swg_triton_unavailable_total" in q for q in client.queries), client.queries


@pytest.mark.asyncio
@pytest.mark.parametrize("share", [0.0, 0.2, None], ids=["none_failed", "some_failed", "no_series"])
async def test_the_ai_row_stays_green_while_ai_checks_mostly_work(monkeypatch: pytest.MonkeyPatch, _registry, share) -> None:
    _community(monkeypatch)
    _prometheus_answers(monkeypatch, share)
    row, body = await _triton(monkeypatch)
    assert row["status"] == "healthy", row
    assert row.get("detail") != "ai_checks_failing"
    assert body["models_ready"] is True


@pytest.mark.asyncio
@pytest.mark.parametrize("prom", ["down", "garbage"])
async def test_an_unanswered_share_never_breaks_health_and_says_it_was_not_measured(
    monkeypatch: pytest.MonkeyPatch, _registry, prom: str
) -> None:
    """Prometheus down: the share was not measured, so the row is "unknown" with that reason (R3: never
    green with a detail the console does not show). Readiness still answered, so the models flag holds."""
    _community(monkeypatch)
    _prometheus_answers(monkeypatch, None, prom=prom)
    row, body = await _triton(monkeypatch)
    assert row["status"] == "unknown", row
    # R3e: the models flag says "not measured" too (None, state not_measured), never "ready".
    assert body["models_ready"] is None and body["models_state"] == "not_measured", body["models_ready"]
    assert body["models_detail"] == "ai_checks_not_measured"
    assert row.get("detail") == "ai_checks_not_measured", row


@pytest.mark.asyncio
async def test_a_not_ready_ai_service_stays_red_without_asking_prometheus(monkeypatch: pytest.MonkeyPatch, _registry) -> None:
    """ai-lite now answers 503 when a model cannot score at start (the shipped keep3 page model)."""
    _community(monkeypatch)
    client = _prometheus_answers(monkeypatch, 0.0, ready=503)
    row, body = await _triton(monkeypatch)
    assert row["status"] == "unhealthy"
    assert body["models_ready"] is False and body["models_detail"] == "ai_service_unreachable"
    assert not any("swg_triton_unavailable_total" in q for q in client.queries)


@pytest.mark.asyncio
async def test_an_edition_without_ai_does_not_measure_ai_checks(monkeypatch: pytest.MonkeyPatch, _registry) -> None:
    _health_env(monkeypatch, layout="lite", pack="lite", modules="core")
    monkeypatch.setattr(config_mod, "SWG_ML_DISABLED", True)
    client = _prometheus_answers(monkeypatch, 1.0)
    row, _body = await _triton(monkeypatch)
    assert row["status"] == "not_in_edition", row
    assert not any("swg_triton_unavailable_total" in q for q in client.queries)


# --- the alert ---------------------------------------------------------------------------------------


def _selectors(expr: str) -> set[str]:
    return set(re.findall(r"[a-z_]+(?:\{[^}]*\})?\[5m\]", re.sub(r"\s+", "", expr)))


def test_the_alert_reads_the_unavailable_counter_on_ai_path_traffic_in_an_ai_edition() -> None:
    rule = _rules(RULES).get(ALERT)
    assert rule, f"{ALERT} missing from {RULES.relative_to(ROOT)}"
    expr = re.sub(r"\s+", "", str(rule["expr"]))
    assert 'swg_triton_unavailable_total{reason!~"no_gpu_slot|ai_busy"}[5m]' in expr, expr
    assert 'swg_classify_path_total{path="ml_path"}[5m]' in expr, expr
    assert "amastan_ai_module_enabled" in expr, "gated on the edition like AiClassificationDown"
    assert rule["labels"].get("severity") == "critical"
    assert rule["labels"].get("module") == "ai-edge"
    for_s = sum(int(n) * {"s": 1, "m": 60, "h": 3600}[u] for n, u in re.findall(r"(\d+)([smh])", rule["for"]))
    assert for_s >= 5 * 60, "a sustained rate, not one bad minute"


def test_health_and_the_alert_measure_the_same_share() -> None:
    alert = _selectors(_rules(RULES)[ALERT]["expr"])
    health = _selectors(metrics_mod._AI_CHECKS_FAILING_SHARE_EXPR)
    assert alert and alert == health, (alert, health)
    assert 0.10 < metrics_mod._AI_CHECKS_FAILING_HEALTH_SHARE <= 0.5, "red while most checks fail"


@pytest.mark.parametrize("name", ["prometheus.yml", "prometheus-standard.yml", "prometheus-ha.yml"])
def test_every_prometheus_config_loads_the_rule_file(name: str) -> None:
    cfg = yaml.safe_load((PROM / name).read_text(encoding="utf-8"))
    assert "/etc/prometheus/alert-rules.yml" in (cfg.get("rule_files") or []), name


def test_every_prometheus_service_mounts_the_rule_file() -> None:
    checked, missing = 0, []
    for path in _compose_files():
        doc = yaml.load(path.read_text(encoding="utf-8"), Loader=_ComposeLoader) or {}
        for svc_name, svc in (doc.get("services") or {}).items():
            vols = [str(v) for v in (svc or {}).get("volumes") or []]
            if not any(re.search(r"prometheus[a-z-]*\.yml:/etc/prometheus/prometheus\.yml", v) for v in vols):
                continue
            checked += 1
            if not any(v.startswith("./monitoring/prometheus/alert-rules.yml:/etc/prometheus/alert-rules.yml") for v in vols):
                missing.append(f"{path.relative_to(ROOT)} service {svc_name}")
    assert checked >= 3, "expected obs-lite, HA (docker-compose.yml) and standard (compose/layout/standard.yml)"
    assert not missing, missing


def test_the_bell_explains_it_as_a_system_alert_of_the_ai_module() -> None:
    title, todo = inbox.GUIDANCE[ALERT]
    assert title and todo
    assert "blocked" in todo.lower(), "say what people see: unknown sites are blocked"
    assert "System › Service status" in todo  # the page by its new name (RULING (CTO) W8 SWEEP EXTENSION)
    assert category_for(ALERT, "critical") == "system"
    assert inbox.alert_module_id(ALERT, {}) == "ai-edge"


# --- the container gate and the token lengths ---------------------------------------------------------


def _lite_triton() -> dict:
    doc = yaml.load((ROOT / "compose/layout/lite.yml").read_text(encoding="utf-8"), Loader=_ComposeLoader)
    return doc["services"]["triton"]


def test_a_page_model_that_cannot_score_does_not_stop_the_gateway_from_starting() -> None:
    """sidecar-a waits for triton service_healthy (compose/layout/standard.yml). With ai-lite's new
    warm-up, /v2/health/ready is 503 while the page model cannot score; gating the container on it
    would keep the whole gateway down at boot instead of failing closed on the grey band only. The
    container gates on the URL model (as before); Health and alerts read /v2/health/ready."""
    test = " ".join(_lite_triton()["healthcheck"]["test"])
    assert "/v2/models/edge_ai/ready" in test, test
    assert "/v2/health/ready" not in test, test
    assert "heavy_ai" not in test, test


def test_no_layout_changes_the_token_lengths_ai_lite_sends() -> None:
    """The image build guard checks the weights against ai-lite's code defaults, so nothing that
    ships may set other lengths at run time."""
    import ast

    src = (ROOT / "ai-lite/app/inference.py").read_text(encoding="utf-8")
    defaults = next(
        ast.literal_eval(node.value)
        for node in ast.parse(src).body
        if isinstance(node, ast.Assign) and any(getattr(t, "id", "") == "DEFAULT_MAX_LENGTH" for t in node.targets)
    )
    assert defaults == {"edge_ai": 128, "heavy_ai": 256}
    docker = (ROOT / "ai-lite/Dockerfile").read_text(encoding="utf-8")
    m = re.search(r"AI_LITE_MAX_LENGTH=(\d+)", docker)
    assert m and int(m.group(1)) == defaults["edge_ai"], "the Dockerfile's AI_LITE_MAX_LENGTH is the edge length"
    assert "AI_LITE_MAX_LENGTH_HEAVY" not in docker and "AI_LITE_MAX_LENGTH_EDGE" not in docker
    for path in _compose_files():
        assert "AI_LITE_MAX_LENGTH" not in path.read_text(encoding="utf-8"), path.relative_to(ROOT)


def test_community_bounds_page_model_inference_in_ai_lite() -> None:
    """AI-LITE-PAGE-CONCURRENCY (CTO ruling): 8 concurrent fp32 page-model calls peaked above the
    then 1536m limit (now 2048m, founder ruling AI-LITE-MEM-LIMIT); lite.yml passes the bound (default 2),
    and it is the same default as ai-lite's."""
    import ast

    env = [str(e) for e in _lite_triton()["environment"]]
    assert "AI_LITE_HEAVY_CONCURRENCY=${AI_LITE_HEAVY_CONCURRENCY:-2}" in env, env
    src = (ROOT / "ai-lite/app/inference.py").read_text(encoding="utf-8")
    default = next(
        ast.literal_eval(node.value)
        for node in ast.parse(src).body
        if isinstance(node, ast.Assign) and any(getattr(t, "id", "") == "DEFAULT_HEAVY_CONCURRENCY" for t in node.targets)
    )
    assert default == 2
    assert "${SWG_TRITON_MEM_LIMIT:-2048m}" in str(_lite_triton()["mem_limit"]), "founder ruling AI-LITE-MEM-LIMIT: 2048m"


# --- W6F AI-WEIGHTS R3: busy is capacity, not failure ------------------------------------------------
# ai-lite answers 429 when no page-model slot frees in time (AI_LITE_HEAVY_WAIT_SEC). The sidecar keeps
# its fail-closed verdict, counts the call as reason="ai_busy", does not open its breaker on it, and
# AiChecksFailing / Health leave it out (like no_gpu_slot). AiPageModelBusy (warning) shows capacity.

from unittest.mock import AsyncMock, MagicMock  # noqa: E402

from fastapi.testclient import TestClient  # noqa: E402

from sidecar.app import auth as auth_mod  # noqa: E402
from sidecar.app import classifier, classifier_ml  # noqa: E402
from sidecar.app import main as app_main  # noqa: E402
from sidecar.app.classifier_metrics import swg_triton_unavailable_total  # noqa: E402
from sidecar.tests.test_resilience import _patch_resilience_lifespan, _resilience_identity  # noqa: E402

BUSY = "AiPageModelBusy"
AM_FILES = [
    ROOT / "monitoring/alertmanager/alertmanager.yml",
    ROOT / "monitoring/alertmanager/alertmanager.slack.yml.tpl",
    ROOT / "monitoring/alertmanager/alertmanager.webhook.yml.tpl",
]


class _AiLite:
    """Answers every infer call with ``code``. ai-lite's busy answer is 429 with its detail and the marker
    ``reason: ai_busy`` (R3e); ``body`` replaces the whole 429 body (another 429, not ai-lite's)."""

    def __init__(self, code: int, body: dict | None = None) -> None:
        self.code = code
        self.body = body
        self.posts = 0

    async def post(self, url, json=None, **_kw):
        self.posts += 1
        r = MagicMock()
        r.status_code = self.code
        if self.code == 200:
            r.json = MagicMock(return_value={"outputs": [{"data": [0.12]}]})
        elif self.body is not None:
            r.json = MagicMock(return_value=self.body)
        else:
            r.json = MagicMock(return_value={"detail": "heavy_ai busy: 2 page-model calls already running",
                                             "reason": "ai_busy"})

        async def _aclose():
            return None

        r.aclose = _aclose
        return r


@pytest.fixture()
def _no_slot_limits(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(classifier.tracing, "get_tracer", lambda: None)
    monkeypatch.setattr(classifier_ml, "acquire_distributed_gpu_slot", AsyncMock(return_value=(0, "t")))
    monkeypatch.setattr(classifier_ml, "release_distributed_gpu_slot", AsyncMock(return_value=None))


def _count(reason: str) -> float:
    return swg_triton_unavailable_total.labels(reason=reason)._value.get()


@pytest.mark.asyncio
async def test_a_busy_ai_service_is_counted_as_ai_busy(monkeypatch: pytest.MonkeyPatch, _no_slot_limits) -> None:
    monkeypatch.setattr(classifier, "http_client", _AiLite(429))
    before = _count("ai_busy")
    with pytest.raises(classifier_ml.TritonUnavailableError) as exc:
        await classifier.call_triton("http://z.example", classifier.TRITON_URL_HEAVY, input_text="page")
    assert exc.value.reason == "ai_busy"
    assert isinstance(exc.value, classifier_ml.TritonTimeoutError), "the degraded verdict handlers catch it"
    assert _count("ai_busy") == before + 1


@pytest.mark.asyncio
async def test_busy_answers_never_open_the_breaker(monkeypatch: pytest.MonkeyPatch, _no_slot_limits) -> None:
    """Opening the breaker on capacity would fail every AI check (URL model too) for the breaker window."""
    monkeypatch.setattr(config_mod, "TRITON_BREAKER_FAILURES", 3)
    client = _AiLite(429)
    monkeypatch.setattr(classifier, "http_client", client)
    for _ in range(10):
        with pytest.raises(classifier_ml.TritonUnavailableError) as exc:
            await classifier.call_triton("http://z.example", classifier.TRITON_URL_HEAVY, input_text="page")
        assert exc.value.reason == "ai_busy"
    assert client.posts == 10, "every call still reached the AI service"
    assert classifier_ml._triton_breaker.open_until == 0.0
    client.code = 200
    assert await classifier.call_triton("http://z.example", classifier.TRITON_URL_EDGE) == 0.12


@pytest.mark.asyncio
async def test_http_500_answers_still_open_the_breaker(monkeypatch: pytest.MonkeyPatch, _no_slot_limits) -> None:
    monkeypatch.setattr(config_mod, "TRITON_BREAKER_FAILURES", 3)
    client = _AiLite(500)
    monkeypatch.setattr(classifier, "http_client", client)
    for _ in range(3):
        with pytest.raises(classifier_ml.TritonUnavailableError) as exc:
            await classifier.call_triton("http://z.example", classifier.TRITON_URL_HEAVY, input_text="page")
        assert exc.value.reason == "http_500"
    with pytest.raises(classifier_ml.TritonUnavailableError) as exc:
        await classifier.call_triton("http://z.example", classifier.TRITON_URL_HEAVY, input_text="page")
    assert exc.value.reason == "circuit_open"
    assert client.posts == 3


def test_a_busy_ai_service_keeps_the_fail_closed_verdict(monkeypatch: pytest.MonkeyPatch) -> None:
    async def busy(*_a, **_k):
        raise classifier_ml.TritonUnavailableError("ai_busy")

    _patch_resilience_lifespan(monkeypatch)
    monkeypatch.setattr(config_mod, "FAIL_OPEN", False)
    monkeypatch.setattr(config_mod, "fail_open_on_degraded", lambda **_k: False)
    for name in ("is_blocklisted", "is_whitelisted"):
        monkeypatch.setattr(classifier, name, AsyncMock(return_value=False))
    monkeypatch.setattr(classifier, "get_override", AsyncMock(return_value=None))
    monkeypatch.setattr(classifier, "_redis_call", AsyncMock(return_value=None))
    monkeypatch.setattr(classifier, "call_triton", busy)
    app_main.app.dependency_overrides[auth_mod.get_current_identity] = _resilience_identity
    try:
        with TestClient(app_main.app) as client:
            r = client.post("/classify", json={"url": "http://unknown.example", "method": "GET"})
    finally:
        app_main.app.dependency_overrides.pop(auth_mod.get_current_identity, None)
    body = r.json()
    assert body["verdict"] == "block" and body.get("fail_closed") is True, body
    assert body.get("triton_reason") == "ai_busy", body


def test_the_failing_alert_and_health_leave_busy_out() -> None:
    expr = re.sub(r"\s+", "", str(_rules(RULES)[ALERT]["expr"]))
    assert 'reason!~"no_gpu_slot|ai_busy"' in expr, expr
    assert 'reason!~"no_gpu_slot|ai_busy"' in metrics_mod._AI_CHECKS_FAILING_SHARE_EXPR


@pytest.mark.asyncio
async def test_health_asks_prometheus_for_the_share_without_busy(monkeypatch: pytest.MonkeyPatch, _registry) -> None:
    _community(monkeypatch)
    client = _prometheus_answers(monkeypatch, 0.0)
    await _triton(monkeypatch)
    asked = [q for q in client.queries if "swg_triton_unavailable_total" in q]
    assert asked and all('reason!~"no_gpu_slot|ai_busy"' in q for q in asked), asked


def test_a_busy_page_model_has_its_own_warning() -> None:
    rule = _rules(RULES).get(BUSY)
    assert rule, f"{BUSY} missing from {RULES.relative_to(ROOT)}"
    expr = re.sub(r"\s+", "", str(rule["expr"]))
    assert 'swg_triton_unavailable_total{reason="ai_busy"}[5m]' in expr, expr
    assert 'swg_classify_path_total{path="ml_path"}[5m]' in expr, expr
    assert ">0.10" in expr, "busy share above 10 %"
    assert "amastan_ai_module_enabled" in expr
    assert rule["labels"].get("severity") == "warning"
    assert rule["labels"].get("module") == "ai-edge"
    for_s = sum(int(n) * {"s": 1, "m": 60, "h": 3600}[u] for n, u in re.findall(r"(\d+)([smh])", rule["for"]))
    assert for_s == 10 * 60


@pytest.mark.parametrize("path", AM_FILES, ids=lambda p: p.name)
def test_the_busy_warning_is_held_with_the_other_rate_alerts(path: Path) -> None:
    text = path.read_text(encoding="utf-8")
    assert re.search(rf"\|{ALERT}\|", text), path.name
    assert re.search(rf"\|{BUSY}\|", text), f"{BUSY} missing from the clock hold list in {path.name}"


def test_the_bell_explains_busy_as_a_system_warning_of_the_ai_module() -> None:
    title, todo = inbox.GUIDANCE[BUSY]
    assert title and todo
    assert "blocked" in todo.lower()
    assert category_for(BUSY, "warning") == "system"
    assert inbox.alert_module_id(BUSY, {}) == "ai-edge"


# --- W6F AI-WEIGHTS R3b: fewer malloc arenas in ai-lite ---------------------------------------------
# With the page model on its own pool of 2 threads, 5 real-image passes still peaked at 1377-1477 MiB
# under the 1536m limit (bar: 1420). glibc keeps one arena per thread that touched malloc; ai-lite
# sets MALLOC_ARENA_MAX=2 in the image and in the Community layout.


def test_ai_lite_caps_malloc_arenas_in_the_layout_and_the_image() -> None:
    env = [str(e) for e in _lite_triton()["environment"]]
    assert "MALLOC_ARENA_MAX=2" in env, env
    docker = (ROOT / "ai-lite/Dockerfile").read_text(encoding="utf-8")
    env_block = re.search(r"^ENV (?:[^\n]*\\\n)*[^\n]*$", docker, re.M)
    assert env_block and re.search(r"\bMALLOC_ARENA_MAX=2\b", env_block.group(0)), "Dockerfile ENV sets MALLOC_ARENA_MAX=2"



# --- W6F AI-WEIGHTS R3e ------------------------------------------------------------------------------
# 1. Health Triton row unknown (ai_checks_not_measured) -> the Overview strip's models flag is not "ready"
#    (API above: test_an_unanswered_share_never_breaks_health_and_says_it_was_not_measured).
# 2. Only ai-lite's own busy answer (429 with reason "ai_busy") is capacity. Any other 429 (real Triton, a
#    proxy) is a failure: breaker, AiChecksFailing.


def _ai_lite_busy_reason() -> str:
    import ast

    src = (ROOT / "ai-lite/app/main.py").read_text(encoding="utf-8")
    return next(
        ast.literal_eval(node.value)
        for node in ast.parse(src).body
        if isinstance(node, ast.Assign) and any(getattr(t, "id", "") == "BUSY_REASON" for t in node.targets)
    )


def test_the_sidecar_reads_the_marker_ai_lite_sends() -> None:
    assert _ai_lite_busy_reason() == classifier_ml.AI_BUSY == "ai_busy"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "body",
    [{"detail": "Too Many Requests"}, {"reason": "rate_limited"}, {"detail": "heavy_ai busy", "reason": "other"}, None],
    ids=["proxy-text", "other-reason", "wrong-marker", "not-json"],
)
async def test_another_429_is_a_failing_check_and_opens_the_breaker(
    monkeypatch: pytest.MonkeyPatch, _no_slot_limits, body
) -> None:
    monkeypatch.setattr(config_mod, "TRITON_BREAKER_FAILURES", 3)
    client = _AiLite(429, body=body if body is not None else {})
    if body is None:
        orig = client.post

        async def post(url, json=None, **kw):
            r = await orig(url, json=json, **kw)
            r.json = MagicMock(side_effect=ValueError("not JSON"))
            return r

        client.post = post
    monkeypatch.setattr(classifier, "http_client", client)
    before = _count("http_429")
    for _ in range(3):
        with pytest.raises(classifier_ml.TritonUnavailableError) as exc:
            await classifier.call_triton("http://z.example", classifier.TRITON_URL_HEAVY, input_text="page")
        assert exc.value.reason == "http_429", "not ai-lite's busy answer: a failure, never ai_busy"
    assert _count("http_429") == before + 3
    with pytest.raises(classifier_ml.TritonUnavailableError) as exc:
        await classifier.call_triton("http://z.example", classifier.TRITON_URL_HEAVY, input_text="page")
    assert exc.value.reason == "circuit_open"
