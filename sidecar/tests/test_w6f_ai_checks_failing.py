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
    """Prometheus down: the readiness probe (one real inference per model at start) still decides,
    and the row says the share was not measured instead of claiming it is fine."""
    _community(monkeypatch)
    _prometheus_answers(monkeypatch, None, prom=prom)
    row, _body = await _triton(monkeypatch)
    assert row["status"] == "healthy", row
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
    assert 'swg_triton_unavailable_total{reason!="no_gpu_slot"}[5m]' in expr, expr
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
    assert "Health" in todo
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
    1536m limit; lite.yml passes the bound (default 2), and it is the same default as ai-lite's."""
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
    assert "${SWG_TRITON_MEM_LIMIT:-1536m}" in str(_lite_triton()["mem_limit"]), "the ruling keeps 1536m"
