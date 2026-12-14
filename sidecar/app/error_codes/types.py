"""Frozen types for the AMS operator error-code catalog."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class ErrorCodeEntry:
    code: str
    area: str
    severity: str
    message_en: str
    message_fr: str
    what_to_check_en: str
    what_to_check_fr: str
    support_detail_en: str
    support_detail_fr: str
    notification_event_id: str | None = None
    selftest_id: str | None = None
    emitted: bool = True

    def as_dict(self) -> dict:
        return {
            "code": self.code,
            "area": self.area,
            "severity": self.severity,
            "message_en": self.message_en,
            "message_fr": self.message_fr,
            "what_to_check_en": self.what_to_check_en,
            "what_to_check_fr": self.what_to_check_fr,
            "support_detail_en": self.support_detail_en,
            "support_detail_fr": self.support_detail_fr,
            "notification_event_id": self.notification_event_id,
            "selftest_id": self.selftest_id,
            "emitted": self.emitted,
        }

    def operator_view(self) -> dict:
        """Fields safe for the Ksar Logs UI (L01–L05); omit long support-only text."""
        return {
            "code": self.code,
            "area": self.area,
            "severity": self.severity,
            "message_en": self.message_en,
            "message_fr": self.message_fr,
            "what_to_check_en": self.what_to_check_en,
            "what_to_check_fr": self.what_to_check_fr,
        }
