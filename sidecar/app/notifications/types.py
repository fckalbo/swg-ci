"""Frozen notification types. Severity and channels stay small on purpose."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any


class Severity(str, Enum):
    INFO = "info"
    WARNING = "warning"
    CRITICAL = "critical"


class Domain(str, Enum):
    CERTIFICATES = "certificates"
    DATAPLANE = "dataplane"
    IDENTITY = "identity"
    RBI = "rbi"
    ENDPOINTS = "endpoints"
    SYSTEM = "system"


class ChannelId(str, Enum):
    PROMETHEUS = "prometheus"
    ADMIN_BANNER = "admin_banner"
    WEBHOOK = "webhook"


BANNER_REDIS_KEY = "swg:notifications:banner"
LDAP_LAST_TEST_REDIS_KEY = "swg:ldap:last_test"


@dataclass(frozen=True)
class Event:
    """Immutable notification event passed to channels."""

    event_id: str
    domain: Domain
    severity: Severity
    summary: str
    fields: dict[str, Any] = field(default_factory=dict)
    active: bool = True
    emitted_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )


@dataclass(frozen=True)
class DeliveryResult:
    channel: ChannelId
    ok: bool
    skipped: bool = False
    detail: str = ""
