"""tracing.init_tracing happy path with OTel pieces mocked."""

from __future__ import annotations

from unittest.mock import MagicMock, patch

from sidecar.app import config as config_mod
from sidecar.app import tracing as tracing_mod


def test_init_tracing_enables_with_mocks(monkeypatch) -> None:
    """Verify init tracing enables with mocks."""
    monkeypatch.setattr(tracing_mod, "tracing_tracer", None)
    monkeypatch.setattr(config_mod, "TRACING_ENABLED", True)
    fake_tracer = MagicMock()
    with (
        patch.object(tracing_mod.Resource, "create", MagicMock(return_value=MagicMock())),
        patch.object(tracing_mod, "TracerProvider", MagicMock(return_value=MagicMock())),
        patch.object(tracing_mod, "OTLPSpanExporter", MagicMock(return_value=MagicMock())),
        patch.object(tracing_mod, "BatchSpanProcessor", MagicMock(return_value=MagicMock())),
        patch.object(tracing_mod.trace, "set_tracer_provider"),
        patch.object(tracing_mod.trace, "get_tracer", return_value=fake_tracer),
        patch.object(tracing_mod.FastAPIInstrumentor, "instrument_app", MagicMock()) as inst,
    ):
        app = MagicMock()
        tracing_mod.init_tracing(app)
    inst.assert_called_once_with(app)
    assert tracing_mod.get_tracer() is fake_tracer
