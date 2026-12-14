"""Canned report definitions — honesty strings and defaults."""

from __future__ import annotations

from typing import Any

PERIODS = ("hourly", "daily", "weekly", "monthly", "yearly")

# Max artifacts kept per report_id per period bucket
RETENTION_CAPS: dict[str, int] = {
    "hourly": 48,
    "daily": 90,
    "weekly": 52,
    "monthly": 24,
    "yearly": 5,
}

PERIOD_SECONDS: dict[str, int] = {
    "hourly": 3600,
    "daily": 86400,
    "weekly": 7 * 86400,
    "monthly": 30 * 86400,
    "yearly": 365 * 86400,
}

HONESTY_SPINE = (
    "Generated on this appliance. Operational summary for people — not an auditor ZIP, "
    "not HSM/WORM, not a SIEM replacement."
)

REPORTS: dict[str, dict[str, Any]] = {
    "ops_brief": {
        "report_id": "ops_brief",
        "title": "Ops brief",
        "description": (
            "Weekly operational brief across traffic, DLP, and fleet — full product coverage "
            "with per-section status. Not every raw log line; not an auditor ZIP."
        ),
        "allowed_periods": list(PERIODS),
        "default_schedule_cadence": "weekly",
        "honesty": HONESTY_SPINE
        + " Product copy: Ops brief (never “reports everything” / “full view”).",
        "formats": ["html", "pdf"],
        "hourly_email_allowed": False,
    },
    "web_activity_summary": {
        "report_id": "web_activity_summary",
        "title": "Web activity summary",
        "description": "Allow / block / RBI counts and top blocked hosts for the period.",
        "allowed_periods": list(PERIODS),
        "default_schedule_cadence": "daily",
        "honesty": HONESTY_SPINE,
        "formats": ["csv", "html", "pdf"],
    },
    "dlp_detections": {
        "report_id": "dlp_detections",
        "title": "DLP detections",
        "description": (
            "DLP events by channel. Detect-and-alert wording when scan_path is tap_stream — "
            "never claims prevented."
        ),
        "allowed_periods": list(PERIODS),
        "default_schedule_cadence": "daily",
        "honesty": HONESTY_SPINE
        + " DLP path may be detect-only; footer follows scan_path.",
        "formats": ["csv", "html", "pdf"],
    },
    "genai_usage": {
        "report_id": "genai_usage",
        "title": "Gen-AI usage",
        "description": (
            "Who used ChatGPT, Copilot, Claude, Gemini and similar apps, how often, what the "
            "gateway did, and DLP detections sent to them. Licensed add-on."
        ),
        "allowed_periods": list(PERIODS),
        "default_schedule_cadence": "weekly",
        "licensed_feature": "genai_usage_report",
        "honesty": HONESTY_SPINE
        + " Counts logged gateway decisions — not prompts, answers, or time in the app.",
        "formats": ["csv", "html", "pdf"],
    },
    "fleet_readiness": {
        "report_id": "fleet_readiness",
        "title": "Fleet readiness",
        "description": (
            "Point-in-time endpoint registry snapshot: enrolled, stale heartbeats, "
            "agent version, CA trust when present."
        ),
        "allowed_periods": list(PERIODS),
        "default_schedule_cadence": "weekly",
        "honesty": HONESTY_SPINE
        + " Snapshot at run time — not a time-series DEM product.",
        "formats": ["csv", "html", "pdf"],
    },
}


def list_catalog() -> list[dict[str, Any]]:
    return [dict(v) for v in REPORTS.values()]


def get_report(report_id: str) -> dict[str, Any] | None:
    return REPORTS.get((report_id or "").strip())
