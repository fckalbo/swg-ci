"""On-appliance Reports spine — human summaries; Audit ZIP stays separate.

Import ``routes.router`` and ``scheduler.report_scheduler_task`` from their modules
(see ``app.main``) so light modules like ``time_window`` stay importable without Redis.
"""

__all__ = ["routes", "scheduler", "catalog", "time_window", "runner"]
