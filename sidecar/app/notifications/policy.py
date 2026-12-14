"""Load config/notifications/routing.yaml. Policy chooses sidecar channels only.

Alertmanager severity/grouping stays in monitoring/prometheus/alert-rules.yml.
"""

from __future__ import annotations

import logging
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .types import ChannelId, Domain

logger = logging.getLogger(__name__)

_VALID_CHANNELS = {c.value for c in ChannelId}
_VALID_DOMAINS = {d.value for d in Domain}

DEFAULT_POLICY_DICT: dict[str, Any] = {
    "version": 1,
    "defaults": {"channels": [ChannelId.PROMETHEUS.value]},
    "domains": {
        Domain.CERTIFICATES.value: {
            "channels": [ChannelId.PROMETHEUS.value, ChannelId.ADMIN_BANNER.value],
        },
        Domain.DATAPLANE.value: {"channels": [ChannelId.PROMETHEUS.value]},
        Domain.IDENTITY.value: {
            "channels": [ChannelId.PROMETHEUS.value, ChannelId.ADMIN_BANNER.value],
        },
        Domain.RBI.value: {
            "channels": [ChannelId.PROMETHEUS.value, ChannelId.ADMIN_BANNER.value],
        },
        Domain.ENDPOINTS.value: {
            "channels": [ChannelId.PROMETHEUS.value, ChannelId.ADMIN_BANNER.value],
        },
        Domain.SYSTEM.value: {
            "channels": [ChannelId.PROMETHEUS.value, ChannelId.ADMIN_BANNER.value],
        },
    },
    "mute": [],
}


@dataclass(frozen=True)
class RoutingPolicy:
    version: int
    defaults: tuple[ChannelId, ...]
    domains: dict[Domain, tuple[ChannelId, ...]]
    mute: tuple[str, ...]
    source_path: str = ""

    def channels_for(self, domain: Domain, event_id: str) -> tuple[ChannelId, ...]:
        chosen = self.domains.get(domain, self.defaults)
        if event_id in self.mute:
            return tuple(c for c in chosen if c is not ChannelId.ADMIN_BANNER)
        return chosen

    def as_dict(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "defaults": {"channels": [c.value for c in self.defaults]},
            "domains": {
                domain.value: {"channels": [c.value for c in channels]}
                for domain, channels in self.domains.items()
            },
            "mute": list(self.mute),
            "source_path": self.source_path,
        }


def routing_search_paths() -> list[Path]:
    env = (os.getenv("NOTIFICATIONS_ROUTING_PATH") or "").strip()
    paths: list[Path] = []
    if env:
        paths.append(Path(env))
    paths.extend(
        [
            Path("/config/notifications/routing.yaml"),
            Path("/swg-repo/config/notifications/routing.yaml"),
            Path(__file__).resolve().parents[3] / "config" / "notifications" / "routing.yaml",
        ]
    )
    seen: set[str] = set()
    out: list[Path] = []
    for path in paths:
        key = str(path)
        if key in seen:
            continue
        seen.add(key)
        out.append(path)
    return out


def load_routing_policy(path: Path | None = None) -> RoutingPolicy:
    """Parse routing YAML. Missing/invalid file falls back to built-in defaults."""
    candidates = [path] if path is not None else routing_search_paths()
    for candidate in candidates:
        if candidate is None or not candidate.is_file():
            continue
        try:
            text = candidate.read_text(encoding="utf-8")
            data = parse_routing_yaml(text)
            return policy_from_dict(data, source_path=str(candidate))
        except Exception:
            logger.warning("notification routing.yaml unreadable at %s", candidate, exc_info=True)
    return policy_from_dict(DEFAULT_POLICY_DICT, source_path="builtin")


def policy_from_dict(data: dict[str, Any], *, source_path: str = "") -> RoutingPolicy:
    if not isinstance(data, dict):
        raise ValueError("routing policy must be a mapping")
    version = int(data.get("version") or 1)
    defaults = _coerce_channels((data.get("defaults") or {}).get("channels"))
    if not defaults:
        defaults = (ChannelId.PROMETHEUS,)
    domains: dict[Domain, tuple[ChannelId, ...]] = {}
    raw_domains = data.get("domains") or {}
    if not isinstance(raw_domains, dict):
        raise ValueError("domains must be a mapping")
    for name, body in raw_domains.items():
        if name not in _VALID_DOMAINS:
            continue
        if not isinstance(body, dict):
            raise ValueError(f"domain {name} must be a mapping")
        channels = _coerce_channels(body.get("channels"))
        if channels:
            domains[Domain(name)] = channels
    mute_raw = data.get("mute") or []
    if not isinstance(mute_raw, list):
        raise ValueError("mute must be a list of event_id strings")
    mute = tuple(str(item).strip() for item in mute_raw if str(item).strip())
    return RoutingPolicy(
        version=version,
        defaults=defaults,
        domains=domains,
        mute=mute,
        source_path=source_path,
    )


def parse_routing_yaml(text: str) -> dict[str, Any]:
    """Load routing YAML. Prefer PyYAML when present; otherwise parse this schema only."""
    try:
        import yaml  # type: ignore

        loaded = yaml.safe_load(text)
        if isinstance(loaded, dict):
            return loaded
        raise ValueError("routing YAML root must be a mapping")
    except ImportError:
        return _parse_simple_routing_yaml(text)


_FLOW_LIST = re.compile(r"^\[(.*)\]$")


def _parse_simple_routing_yaml(text: str) -> dict[str, Any]:
    """Minimal loader for the skill's routing.yaml subset (no PyYAML required)."""
    lines: list[tuple[int, str]] = []
    for raw in text.splitlines():
        stripped = raw.split("#", 1)[0].rstrip()
        if not stripped.strip():
            continue
        indent = len(stripped) - len(stripped.lstrip(" "))
        lines.append((indent, stripped.strip()))

    root: dict[str, Any] = {}
    stack: list[tuple[int, dict[str, Any]]] = [(-1, root)]
    list_owner: tuple[dict[str, Any], str] | None = None

    for indent, content in lines:
        while len(stack) > 1 and indent <= stack[-1][0]:
            stack.pop()
        parent = stack[-1][1]

        if content.startswith("- "):
            if list_owner is None:
                raise ValueError(f"list item without key: {content}")
            owner, key = list_owner
            placeholder = owner.get(key)
            if not isinstance(placeholder, list):
                owner[key] = []
                if stack[-1][1] is placeholder:
                    stack.pop()
            owner[key].append(_parse_scalar(content[2:].strip()))
            continue

        if ":" not in content:
            raise ValueError(f"unsupported routing.yaml line: {content}")
        key, rest = content.split(":", 1)
        key = key.strip()
        rest = rest.strip()
        if rest:
            value = _parse_scalar(rest)
            parent[key] = value
            list_owner = (parent, key) if isinstance(value, list) else None
            continue

        block: dict[str, Any] = {}
        parent[key] = block
        stack.append((indent, block))
        list_owner = (parent, key)

    if root.get("mute") is None:
        root["mute"] = []
    return root


def _parse_scalar(raw: str) -> Any:
    text = raw.strip()
    if text in {"[]", ""}:
        return []
    match = _FLOW_LIST.match(text)
    if match:
        inner = match.group(1).strip()
        if not inner:
            return []
        return [part.strip().strip("'\"") for part in inner.split(",") if part.strip()]
    if text.lower() in {"null", "none", "~"}:
        return None
    if re.fullmatch(r"-?\d+", text):
        return int(text)
    return text.strip("\"'")


def _coerce_channels(raw: Any) -> tuple[ChannelId, ...]:
    if raw is None:
        return ()
    if isinstance(raw, str):
        raw = [raw]
    if not isinstance(raw, list):
        raise ValueError("channels must be a list")
    out: list[ChannelId] = []
    seen: set[ChannelId] = set()
    for item in raw:
        name = str(item).strip()
        if name not in _VALID_CHANNELS:
            raise ValueError(f"unknown notification channel: {name}")
        channel = ChannelId(name)
        if channel in seen:
            continue
        seen.add(channel)
        out.append(channel)
    return tuple(out)
