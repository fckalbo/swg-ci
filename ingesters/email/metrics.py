"""Prometheus counters for the email ingester (message-level outcomes)."""

from __future__ import annotations

from prometheus_client import Counter, start_http_server

messages_total = Counter(
    "swg_email_messages_total",
    "EML messages completed by outcome",
    ["outcome"],
)
urls_classified_total = Counter(
    "swg_email_urls_classified_total",
    "URLs submitted to sidecar /classify from email bodies",
)
enqueued_total = Counter(
    "swg_email_enqueued_total",
    "EML files enqueued to the Redis ingest stream",
)
duplicates_skipped_total = Counter(
    "swg_email_duplicates_skipped_total",
    "Duplicate EML files skipped by dedupe",
)


def start_metrics_server(port: int) -> None:
    """Expose ``/metrics`` on ``port`` (background thread)."""
    start_http_server(port)


def record_outcome(outcome: str) -> None:
    """Increment message counter for ``delivered|quarantined|bypassed|dead_letter|held``."""
    messages_total.labels(outcome=outcome).inc()


def record_url_classified() -> None:
    urls_classified_total.inc()


def record_enqueued() -> None:
    enqueued_total.inc()


def record_duplicate_skipped() -> None:
    duplicates_skipped_total.inc()
