"""URL classification facade: re-exports submodules for tests and admin APIs."""

from __future__ import annotations

from . import classifier_io as _io
from . import classifier_metrics as _metrics
from . import classifier_ml as _ml
from . import classifier_policy as _policy
from . import classifier_utils as _utils
from . import tracing  # noqa: F401 — tests monkeypatch classifier.tracing
from .classifier_routes import router, classify  # noqa: F401


def _reexport(module) -> None:
    """Expose module names on this facade (including leading-underscore helpers used in tests)."""
    for name in vars(module):
        if name.startswith("__"):
            continue
        globals()[name] = getattr(module, name)


_reexport(_metrics)
_reexport(_utils)
_reexport(_io)
_reexport(_policy)
_reexport(_ml)


def set_http_client(client) -> None:
    """Inject shared httpx client; keep facade ``http_client`` in sync with ``classifier_io``."""
    _io.set_http_client(client)
    globals()["http_client"] = client
