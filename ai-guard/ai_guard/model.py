"""Plain data passed between the server, the pipeline and the event sink.

No heavy imports here (no re2, grpc or brotli): the sidecar's contract test imports this module
from the sidecar venv.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import TYPE_CHECKING

from .defaults import BUILTIN_ACTIONS

if TYPE_CHECKING:  # pragma: no cover
    from .decide import Decision
    from .detect import Hit

_NO_CELLS: Mapping[str, str] = MappingProxyType({})


@dataclass(frozen=True)
class RequestMeta:
    app_id: str | None          # x-amastan-ai-app (None: missing or empty)
    client_ip: str              # x-amastan-client-ip, as sent ("" when missing)
    method: str
    authority: str
    path: str                   # :path, path and query, still URL-encoded
    content_type: str | None
    content_encoding: str | None
    accept_language: str | None
    drill: bool = False         # x-amastan-drill == "ok": the Wasm filter verified a leak-drill marker


@dataclass(frozen=True)
class AppPolicy:
    id: str
    app_class: str              # chat | api | coding | mcp
    mode: str                   # allow | account_only | check | remote_browser | block
    fail_mode: str              # open | closed
    warn_level: str = "record"  # record | block: what a warn-level outcome does for this app
    cannot_check: str | None = None     # block | record; None: the policy's
    actions: Mapping[str, str] = field(default_factory=lambda: _NO_CELLS)   # per-app overrides of Policy.actions[class]


@dataclass(frozen=True)
class KeywordRule:
    id: str
    phrases: tuple[str, ...]    # already folded by the sidecar
    action: str                 # warn | block
    mode: str                   # preview | enforce


@dataclass(frozen=True)
class ExceptionRule:
    id: str
    users: frozenset[str]       # casefolded
    pcs: frozenset[str]         # casefolded
    reasons: frozenset[str]
    expires_at: float


@dataclass(frozen=True)
class Policy:
    version: str
    cannot_check: str           # block | record
    body_cap_bytes: int
    apps: Mapping[str, AppPolicy]
    actions: Mapping[str, Mapping[str, str]] = field(default_factory=lambda: BUILTIN_ACTIONS)
    keywords: tuple[KeywordRule, ...] = ()
    exceptions: tuple[ExceptionRule, ...] = ()
    source: str = "sidecar"    # sidecar | file | none | off


@dataclass(frozen=True)
class Outcome:
    decision: Decision
    level: str                  # universal | raw | none (none: decided without reading a body)
    uploads_skipped: int
    latency_ms: int
    hits: tuple[Hit, ...] = ()  # the de-duplicated hits the decision was made on (== decision.hits)
    content_length: int = 0     # bytes received from Envoy
    app_class: str = "chat"
    reader_version: str = "none"
    checked: bool = True        # False: the app is not in check mode, nothing was looked at
    # Detectors that had more than 50 near_certain hits in one text: only 50 were built (detect._MAX_SURE)
    capped: frozenset[str] = frozenset()
    # Why the check was incomplete (CannotCheck.reason: over_cap, time_budget, undecodable, ...), else None. An
    # incomplete check is never loosened by an exception, whatever reason decide gave it (R28 keeps a data reason).
    cannot_check: str | None = None
