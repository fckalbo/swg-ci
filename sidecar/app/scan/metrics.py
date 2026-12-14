"""Prometheus metrics for file AV scan (M1 PR1 contract names)."""

from __future__ import annotations

from prometheus_client import Counter, Gauge, Histogram

amastan_file_scan_total = Counter(
    "amastan_file_scan_total",
    "File scan requests by verdict and cache/fail-open labels",
    labelnames=("verdict", "cached", "fail_open"),
)

amastan_scan_duration_seconds = Histogram(
    "amastan_scan_duration_seconds",
    "Wall-clock duration of file scan path in seconds",
    buckets=(0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.0, 5.0, 10.0, 30.0, 60.0),
)

amastan_clamav_up = Gauge(
    "amastan_clamav_up",
    "1 if last ClamAV ping succeeded, else 0",
)

amastan_scan_fail_open_total = Counter(
    "amastan_scan_fail_open_total",
    "File scans that returned fail-open skipped verdicts",
    labelnames=("reason",),
)

# PR15 — Envoy response-body interceptor (ext_proc-shaped) skip/scan counters
amastan_ext_proc_scan_skipped_total = Counter(
    "amastan_ext_proc_scan_skipped_total",
    "Response bodies skipped before /scan/file (MIME / size / FF / direction)",
    labelnames=("reason",),
)

amastan_ext_proc_scan_total = Counter(
    "amastan_ext_proc_scan_total",
    "Response bodies forwarded to /scan/file by PR15 interceptor",
    labelnames=("result",),
)

amastan_ext_proc_upload_hold_total = Counter(
    "amastan_ext_proc_upload_hold_total",
    "Upload/request-body scan attempts rejected (PR15 HOLD)",
    labelnames=("reason",),
)


def record_scan(*, verdict: str, cached: bool, fail_open: bool, duration_s: float) -> None:
    """Increment counters and observe duration for one scan response."""
    amastan_file_scan_total.labels(
        verdict=verdict,
        cached="true" if cached else "false",
        fail_open="true" if fail_open else "false",
    ).inc()
    amastan_scan_duration_seconds.observe(max(0.0, duration_s))
    if fail_open:
        # reason label filled by caller via bump_fail_open when known
        pass


def bump_fail_open(reason: str) -> None:
    """Count a fail-open / skipped path by reason."""
    amastan_scan_fail_open_total.labels(reason=reason or "unknown").inc()


def bump_ext_proc_skip(reason: str) -> None:
    amastan_ext_proc_scan_skipped_total.labels(reason=(reason or "unknown")[:64]).inc()


def bump_ext_proc_scan(result: str) -> None:
    amastan_ext_proc_scan_total.labels(result=(result or "unknown")[:64]).inc()


def bump_ext_proc_upload_hold(reason: str) -> None:
    amastan_ext_proc_upload_hold_total.labels(reason=(reason or "unknown")[:64]).inc()


def set_clamav_up(ok: bool) -> None:
    """Update clamav liveness gauge."""
    amastan_clamav_up.set(1 if ok else 0)
