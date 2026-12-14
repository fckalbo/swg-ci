"""AMS-xxxx operator error catalog for sidecar logs and Admin UI."""

from .catalog import ERROR_CATALOG, get_code_entry
from .enrich import enrich_log_row, enrich_log_rows, extract_ams_code
from .logging import log_operator_error, maybe_log_notification
from .routes import router

__all__ = [
    "ERROR_CATALOG",
    "enrich_log_row",
    "enrich_log_rows",
    "extract_ams_code",
    "get_code_entry",
    "log_operator_error",
    "maybe_log_notification",
    "router",
]
