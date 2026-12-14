"""ff_4 slim: static YAML runbook catalog + audit log (not a second CLI / not shell)."""

from .service import list_runs, run_runbook, catalog_status

__all__ = ["list_runs", "run_runbook", "catalog_status"]
