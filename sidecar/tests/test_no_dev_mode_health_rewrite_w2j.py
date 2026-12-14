"""W2-J: no health status is rewritten to healthy under DEV_MODE."""

from __future__ import annotations

import inspect

from sidecar.app import metrics_api as metrics_mod


def test_metrics_api_has_no_dev_mode_triton_healthy_rewrite() -> None:
    src = inspect.getsource(metrics_mod)
    assert "skipped_dev_mode" not in src
    # The readiness probe path must not force triton healthy when DEV_MODE is on.
    assert "DEV_MODE and out.get(\"triton\"" not in src.replace(" ", "")
    assert 'st, detail = "healthy", "skipped_dev_mode"' not in src
