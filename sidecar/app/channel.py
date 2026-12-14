"""Multi-channel classify tags (web, email, api) and per-channel fail policy."""

from __future__ import annotations

from typing import Literal

from . import config

Channel = Literal["web", "email", "api"]

VALID_CHANNELS: frozenset[str] = frozenset({"web", "email", "api"})


def normalize_channel(value: str | None) -> str:
    """Return a valid channel name; unknown values default to ``web``."""
    ch = (value or "web").strip().lower()
    return ch if ch in VALID_CHANNELS else "web"


def channel_fail_open(channel: str | None) -> bool:
    """Whether classify degradation should allow traffic for this channel."""
    ch = normalize_channel(channel)
    return config.fail_open_on_degraded(channel=ch)
