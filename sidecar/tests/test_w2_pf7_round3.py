"""W2-PF7 round 3 (proof attempt 3, finding 17 and the inspection-leaf inbox text).

1. Health banner "Classification models are not loaded" showed on a healthy Lite box: the sidecar's
   ``models_ready`` ignored the edition (Lite sets SWG_ML_DISABLED=1 because it has no AI module).
   W2-J rule: not in the edition = no warning; edition unresolved = unknown (still checked); an
   edition with AI and no models still warns.
2. The notifications view read a missing/unreadable inspection leaf (swg_cert_days_to_expiry = -1)
   as "TLS leaf certificate expiry critical (-1 days)". It gets its own plain text, and the
   Prometheus rule InspectionCertificateUnreadable maps to it.
"""

from __future__ import annotations

from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest

from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import metrics_api as metrics_mod
from sidecar.app.auth import Identity
from sidecar.app.modules import registry_loader
from sidecar.app.notifications import inbox, preferences
from sidecar.app.notifications import query as query_mod

ROOT = Path(__file__).resolve().parents[2]


def _user() -> Identity:
    return Identity(tenant_id="global", user_id="alice", claims={}, roles=["auditor"])


@pytest.fixture(autouse=True)
def _clear_registry_cache():
    registry_loader.load_registry_raw.cache_clear()
    yield
    registry_loader.load_registry_raw.cache_clear()


def _health_env(
    monkeypatch: pytest.MonkeyPatch,
    *,
    layout: str,
    pack: str,
    modules: str | None,
    ai_checks_answer: dict | None = None,
) -> None:
    """Every GET answers 200 "ok". ``ai_checks_answer``: a Prometheus /api/v1/query JSON body returned
    for the AI-checks failing-share query only (W6F R3f); without it that query cannot be parsed and the
    page-model AI reads as not measured."""
    monkeypatch.setenv("SWG_LAYOUT", layout)
    monkeypatch.setenv("SWG_PACK", pack)
    if modules is None:
        monkeypatch.delenv("SWG_MODULES_ENABLED", raising=False)
    else:
        monkeypatch.setenv("SWG_MODULES_ENABLED", modules)
    monkeypatch.setattr(config_mod, "DEV_MODE", False)
    monkeypatch.setattr(config_mod, "TRITON_URL", "http://triton:8001")
    for flag in (
        "FF_FILE_SCAN_ENABLED", "DLP_ENABLED", "DLP_WORKER_EXTERNAL", "DLP_ENGINE_CLASSIFY",
        "FF_DNS_BLOCKING_ENABLED", "FF_OPA_ENABLED", "FF_ZTNA_ENABLED", "FF_MAIL_PACK", "FF_URLVET_PACK",
    ):
        monkeypatch.setattr(config_mod, flag, False)

    class Resp:
        status_code = 200
        text = "ok"

    class PromResp:
        status_code = 200
        text = ""

        def __init__(self, body: dict) -> None:
            self._body = body

        def json(self) -> dict:
            return self._body

    class FakeClient:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return None

        async def get(self, url, *_a, params=None, **_k):
            if (
                ai_checks_answer is not None
                and str(url).endswith("/api/v1/query")
                and (params or {}).get("query") == metrics_mod._AI_CHECKS_FAILING_SHARE_EXPR
            ):
                return PromResp(ai_checks_answer)
            return Resp()

    monkeypatch.setattr(metrics_mod.httpx, "AsyncClient", lambda *a, **k: FakeClient())
    monkeypatch.setattr(database_mod, "redis_client", MagicMock(ping=AsyncMock()))
    monkeypatch.setattr(database_mod, "mongo_client", MagicMock(admin=MagicMock(command=AsyncMock())))
    monkeypatch.setattr(metrics_mod, "_milvus_healthy", AsyncMock(return_value=(True, "ok")))
    monkeypatch.setattr(
        metrics_mod, "_system_health_probe_goblin_hop", AsyncMock(return_value=("healthy", 1.0, "https"))
    )
    monkeypatch.setattr(
        metrics_mod, "_system_health_probe_host_agent", AsyncMock(return_value=("healthy", 1.0, "uds"))
    )


# --- 1. models banner follows the edition ---------------------------------------------------------


@pytest.mark.asyncio
async def test_lite_without_ai_raises_no_models_banner(monkeypatch: pytest.MonkeyPatch) -> None:
    """The proof box: Lite pack, SWG_ML_DISABLED=1, no AI module."""
    _health_env(monkeypatch, layout="lite", pack="lite", modules=None)
    monkeypatch.setattr(config_mod, "SWG_ML_DISABLED", True)
    body = await metrics_mod.dashboard_system_health(_user())
    # HealthPage shows the banner on models_ready === false.
    assert body["models_ready"] is not False, body.get("models_detail")
    assert body["models_state"] == "not_in_edition"


@pytest.mark.asyncio
async def test_edition_with_ai_and_no_models_still_warns(monkeypatch: pytest.MonkeyPatch) -> None:
    _health_env(monkeypatch, layout="standard", pack="community", modules="core,ai-edge")
    monkeypatch.setattr(config_mod, "SWG_ML_DISABLED", True)
    body = await metrics_mod.dashboard_system_health(_user())
    assert body["models_ready"] is False
    assert body["models_state"] == "not_ready"
    assert body["models_detail"] == "SWG_ML_DISABLED"


# W6F R3f: a measured healthy AI. Prometheus answers the AI-checks failing-share query with 0 (no check
# failing) and Triton answers ready (200); only then is the page-model AI "ready".
_AI_CHECKS_HEALTHY = {
    "status": "success",
    "data": {"resultType": "vector", "result": [{"metric": {}, "value": [1766400000.0, "0"]}]},
}


@pytest.mark.asyncio
async def test_edition_with_ai_and_models_ready_is_quiet(monkeypatch: pytest.MonkeyPatch) -> None:
    _health_env(
        monkeypatch, layout="standard", pack="community", modules="core,ai-edge", ai_checks_answer=_AI_CHECKS_HEALTHY
    )
    monkeypatch.setattr(config_mod, "SWG_ML_DISABLED", False)
    monkeypatch.setattr(config_mod, "TRITON_SOFT_HEALTH", False)
    body = await metrics_mod.dashboard_system_health(_user())
    triton = next(c for c in body["components"] if c.get("id") == "triton")
    assert triton["status"] == "healthy", triton
    assert body["models_ready"] is True
    assert body["models_state"] == "ready"


@pytest.mark.asyncio
async def test_edition_with_ai_and_ai_checks_unmeasured_is_not_measured(monkeypatch: pytest.MonkeyPatch) -> None:
    """W6F R3f: same box, but Prometheus gives no parsable answer (plain "ok"): not measured, never green."""
    _health_env(monkeypatch, layout="standard", pack="community", modules="core,ai-edge")
    monkeypatch.setattr(config_mod, "SWG_ML_DISABLED", False)
    monkeypatch.setattr(config_mod, "TRITON_SOFT_HEALTH", False)
    body = await metrics_mod.dashboard_system_health(_user())
    triton = next(c for c in body["components"] if c.get("id") == "triton")
    assert triton["status"] == "unknown", triton
    assert triton.get("detail") == "ai_checks_not_measured", triton
    assert body["models_ready"] is None
    assert body["models_state"] == "not_measured"
    assert body["models_detail"] == "ai_checks_not_measured"


@pytest.mark.asyncio
async def test_edition_unresolved_still_checks_models(monkeypatch: pytest.MonkeyPatch) -> None:
    """W2-J: a resolution failure is unknown, never 'not in edition' (which would hide a real gap)."""
    _health_env(monkeypatch, layout="standard", pack="community", modules=None)
    monkeypatch.setattr(config_mod, "SWG_ML_DISABLED", True)

    def _boom(_mod: str) -> bool:
        raise RuntimeError("registry unreadable")

    monkeypatch.setattr(metrics_mod, "_module_in_edition", _boom)
    body = await metrics_mod.dashboard_system_health(_user())
    assert body["models_ready"] is False
    assert body["models_state"] == "unknown"


# --- 2. missing / unreadable inspection leaf has its own text ------------------------------------


def _patch_collect(monkeypatch: pytest.MonkeyPatch, gauges: dict[str, float | None], am: list) -> None:
    async def _gauge(_client, query: str):
        return gauges.get(query)

    monkeypatch.setattr(query_mod, "_prom_gauge", _gauge)
    monkeypatch.setattr(query_mod, "_am_firing", AsyncMock(return_value=(True, am)))
    monkeypatch.setattr(query_mod, "_http_ok", AsyncMock(return_value=True))
    monkeypatch.setattr(query_mod, "_read_banner", AsyncMock(return_value=None))
    monkeypatch.setattr(query_mod, "_read_ldap_last_test", AsyncMock(return_value=None))
    from sidecar.app import certificates as certificates_mod
    from sidecar.app import classifier_io

    monkeypatch.setattr(certificates_mod, "_ca_path", lambda: ROOT / "does-not-exist" / "ca.crt")
    monkeypatch.setattr(classifier_io, "is_rbi_available", AsyncMock(return_value=True))


@pytest.mark.asyncio
async def test_unreadable_inspection_leaf_is_not_called_expiring(monkeypatch: pytest.MonkeyPatch) -> None:
    _patch_collect(monkeypatch, {"swg_cert_days_to_expiry": -1.0}, [])
    body = await query_mod.collect_notifications()
    ids = {i["event_id"]: i for i in body["items"]}
    assert "cert.leaf_critical" not in ids and "cert.leaf_expiring" not in ids, ids
    item = ids["cert.leaf_unreadable"]
    assert item["severity"] == "critical"
    assert "missing or unreadable" in item["summary"]
    assert "expir" not in item["summary"].lower()


@pytest.mark.asyncio
async def test_expiring_inspection_leaf_is_still_critical(monkeypatch: pytest.MonkeyPatch) -> None:
    _patch_collect(monkeypatch, {"swg_cert_days_to_expiry": 2.0}, [])
    body = await query_mod.collect_notifications()
    ids = {i["event_id"] for i in body["items"]}
    assert "cert.leaf_critical" in ids
    assert "cert.leaf_unreadable" not in ids


@pytest.mark.asyncio
async def test_inspection_rule_maps_to_the_unreadable_text(monkeypatch: pytest.MonkeyPatch) -> None:
    am = [
        query_mod._am_alert_row(
            {
                "labels": {"alertname": "InspectionCertificateUnreadable", "severity": "critical"},
                "annotations": {"summary": "Inspection TLS certificate missing or unreadable"},
                "status": {"state": "active"},
            }
        )
    ]
    _patch_collect(monkeypatch, {"swg_cert_days_to_expiry": -1.0}, am)
    body = await query_mod.collect_notifications()
    ids = {i["event_id"]: i for i in body["items"]}
    assert "cert.leaf_critical" not in ids
    assert ids["cert.leaf_unreadable"]["firing"] is True


def test_inbox_texts_for_the_unreadable_leaf_are_plain() -> None:
    for name in ("InspectionCertificateUnreadable", "cert.leaf_unreadable"):
        title, todo = inbox.guidance(name)
        assert "missing or unreadable" in title.lower(), (name, title)
        assert "expire" not in title.lower(), (name, title)
        assert todo, name
        assert preferences.category_for(name, "critical") == "system"


def test_removed_mongo_metrics_rule_leaves_no_dead_entries() -> None:
    """W2-PF7 round 2 removed MongoReplicaSetMetricsMissing from alert-rules.yml."""
    rules = (ROOT / "monitoring/prometheus/alert-rules.yml").read_text(encoding="utf-8")
    assert "- alert: MongoReplicaSetMetricsMissing" not in rules
    assert "MongoReplicaSetMetricsMissing" not in inbox.GUIDANCE
    assert "MongoReplicaSetMetricsMissing" not in preferences._NAME_CATEGORY
