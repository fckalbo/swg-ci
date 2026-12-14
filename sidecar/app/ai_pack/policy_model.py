"""The stored AI policy (§11): what an admin may set, and only values this release can carry out.

No prompt text lives here. Keyword phrases are admin-typed terms, folded once at write time so the
guard compares them byte for byte.
"""

from __future__ import annotations

import re
import secrets
import unicodedata
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

DATA_TYPES = ("card_number", "bank_account", "national_id", "secret_key", "password", "business_id", "classification")
EXCEPTION_TYPES = DATA_TYPES + ("custom_rule",)
CLASSES = ("chat", "api", "coding", "mcp")
_SURE = ("card_number", "bank_account", "national_id", "secret_key", "password")
ACTIONS_FOR: dict[str, tuple[str, ...]] = {
    **{t: ("allow", "warn", "block") for t in _SURE},
    "business_id": ("allow", "warn"),
    "classification": ("allow", "warn"),
}
# Not carried out by this release: refused at write time rather than stored and ignored.
LATER_ACTIONS = ("redact", "mask")
LATER_MODES = ("account_only", "remote_browser")
BUILTIN_ACTIONS: dict[str, dict[str, str]] = {
    c: {**{t: "block" for t in _SURE}, "business_id": "warn", "classification": "warn"} for c in CLASSES
}
PREVIEW_DAYS = 7
MAX_KEYWORD_RULES = 200
MAX_PHRASES = 20
PHRASE_MIN, PHRASE_MAX = 2, 64
MAX_EXCEPTIONS = 500
EXCEPTION_MAX_DAYS = 90

_WS = re.compile(r"\s+")
_DROP = {0x0640, *range(0x064B, 0x0660)}


def fold_phrase(s: str) -> str:
    s = unicodedata.normalize("NFKC", s).casefold()
    s = "".join(ch for ch in s if ord(ch) not in _DROP)
    return _WS.sub(" ", s).strip()


def login_of(os_user: str) -> str:
    return os_user.rsplit("\\", 1)[-1].strip().casefold()


def _check_actions(actions: dict[str, str]) -> dict[str, str]:
    for t, a in actions.items():
        if t not in ACTIONS_FOR:
            raise ValueError(f"unknown data type {t!r}")
        if a not in ACTIONS_FOR[t]:
            raise ValueError(f"action {a!r} is not available for {t}")
    return actions


class AppSetting(BaseModel):
    model_config = ConfigDict(extra="forbid")
    mode: Literal["allow", "check", "block"] | None = None
    fail_mode: Literal["open", "closed"] | None = None
    warn_level: Literal["record", "block"] = "record"
    cannot_check: Literal["block", "record"] = "block"
    actions: dict[str, str] = {}

    @field_validator("actions")
    @classmethod
    def _actions(cls, v):
        return _check_actions(v)


class KeywordRule(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str = Field(pattern=r"^kw_[0-9a-f]{8}$")
    name: str = Field(min_length=1, max_length=64)
    phrases: list[str] = Field(min_length=1, max_length=MAX_PHRASES)
    action: Literal["warn", "block"]
    state: Literal["preview", "enforce"] = "preview"
    created_at: float
    created_by: str
    enforced_at: float | None = None
    # When the rule last entered preview (create, new phrases, a stricter action). Rules stored before this
    # field existed have none: `preview_start` falls back to `created_at` for them.
    preview_since: float | None = None

    @property
    def preview_start(self) -> float:
        return self.preview_since if self.preview_since is not None else self.created_at

    @field_validator("phrases")
    @classmethod
    def _phrases(cls, v):
        out = [fold_phrase(p) for p in v]
        for p in out:
            if not PHRASE_MIN <= len(p) <= PHRASE_MAX:
                raise ValueError(f"a phrase must be {PHRASE_MIN}..{PHRASE_MAX} characters")
        if len(set(out)) != len(out):
            raise ValueError("phrases must be unique")
        return out

    @classmethod
    def new(cls, *, name, phrases, action, user, now) -> "KeywordRule":
        return cls(id="kw_" + secrets.token_hex(4), name=name, phrases=phrases, action=action,
                   created_at=now, created_by=user, preview_since=now)


class ExceptionRule(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str = Field(pattern=r"^ex_[0-9a-f]{8}$")
    kind: Literal["user", "pc", "group"]
    subject: str = Field(min_length=1, max_length=255)
    reasons: list[str] = Field(min_length=1)
    expires_at: float
    why: str = Field(min_length=1, max_length=200)
    created_at: float
    created_by: str

    @model_validator(mode="after")
    def _subject_not_empty(self):
        folded = login_of(self.subject) if self.kind == "user" else self.subject.strip().casefold()
        if self.kind != "group" and not folded:
            raise ValueError("subject is empty")
        return self

    @field_validator("reasons")
    @classmethod
    def _reasons(cls, v):
        if any(r not in EXCEPTION_TYPES for r in v):
            raise ValueError("unknown reason")
        return list(dict.fromkeys(v))


class StoredPolicy(BaseModel):
    model_config = ConfigDict(extra="forbid")
    revision: int = 0
    apps: dict[str, AppSetting] = {}
    actions: dict[str, dict[str, str]] = {}
    keywords: list[KeywordRule] = Field(default=[], max_length=MAX_KEYWORD_RULES)
    exceptions: list[ExceptionRule] = Field(default=[], max_length=MAX_EXCEPTIONS)
    updated_at: float = 0.0
    updated_by: str = ""

    @model_validator(mode="after")
    def _actions(self):
        for cls_, acts in self.actions.items():
            if cls_ not in CLASSES:
                raise ValueError(f"unknown class {cls_!r}")
            _check_actions(acts)
        return self
