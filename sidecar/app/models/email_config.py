"""Pydantic contracts for email filtering admin configuration."""

from __future__ import annotations

import ipaddress
import re
from typing import Annotated

from pydantic import BaseModel, Field, field_validator

_HOSTNAME_OR_IP_PATTERN = re.compile(
    r"^[a-zA-Z0-9](?:[a-zA-Z0-9.-]{0,62}[a-zA-Z0-9])?$|^[a-zA-Z0-9._-]{2,253}$"
)
_PATH_PATTERN = re.compile(r"^[a-zA-Z0-9/_.-]+$")


def _validate_host_or_empty(value: str) -> str:
    host = value.strip()
    if not host:
        return ""
    if any(ch in host for ch in (";", "&", "|", "$", "`", "(", ")", "<", ">", "\n", "\r", " ")):
        raise ValueError("host contains disallowed characters")
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass
    if host in ("0.0.0.0", "::"):
        return host
    if not _HOSTNAME_OR_IP_PATTERN.match(host):
        raise ValueError("host must be a valid IPv4/IPv6 address or hostname")
    return host


def _validate_abs_path(value: str) -> str:
    path = value.strip()
    if not path:
        raise ValueError("path required")
    if not path.startswith("/"):
        raise ValueError("path must be absolute")
    if ".." in path.split("/"):
        raise ValueError("path must not contain ..")
    if not _PATH_PATTERN.match(path):
        raise ValueError("path contains disallowed characters")
    return path


class EmailConfigPutRequest(BaseModel):
    """Operator email ingester configuration (journal, watcher, cloud stubs)."""

    journal_host: str = ""
    journal_port: Annotated[int, Field(default=2525, ge=1, le=65535)]
    watch_dir: str = "/data/eml-inbox"
    quarantine_dir: str = "/var/lib/ai-swg/quarantine"
    smtp_enabled: bool = False
    m365_tenant_id: str = ""
    m365_endpoint: str = "https://graph.microsoft.com"
    google_tenant_id: str = ""
    google_endpoint: str = "https://www.googleapis.com"

    @field_validator("journal_host")
    @classmethod
    def validate_journal_host(cls, value: str) -> str:
        return _validate_host_or_empty(value)

    @field_validator("watch_dir", "quarantine_dir")
    @classmethod
    def validate_paths(cls, value: str) -> str:
        return _validate_abs_path(value)

    @field_validator("m365_endpoint", "google_endpoint")
    @classmethod
    def validate_endpoints(cls, value: str) -> str:
        url = value.strip()
        if not url:
            return ""
        if not url.startswith("https://"):
            raise ValueError("endpoint must use https://")
        if any(ch in url for ch in (";", "&", "|", "$", "`", "\n", "\r")):
            raise ValueError("endpoint contains disallowed characters")
        return url


class EmailConfigResponse(EmailConfigPutRequest):
    """Persisted email configuration from Redis."""

    updated_at: str | None = None
