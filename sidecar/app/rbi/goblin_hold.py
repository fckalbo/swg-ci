"""The Goblin hold amastan-stack-up recorded (W9 Goblin hold bell, RULINGS (CTO) W9 GOBLIN HOLD DESIGN NOTE).

When the stack start holds Goblin (the session bridge could not be made safe), it writes
``config/goblin/session-bridge-hold.json`` in the stack root; every sidecar already mounts that directory
read-only at ``/config/goblin``. A start that needs no hold removes it.

The file is advice for the admin, never a control: nothing here decides anything. Callers show it only
beside a failing RBI probe, and say "a hold was recorded at <since>", never that it is the cause now (a
file left from an earlier hold can meet a later, different failure). The read is strict: at most 4 KiB,
a regular file (no symlink), the exact keys, ``held`` true, a known reason, a UTC ``since``, plain text
without control characters, a known ``own_stop``. Anything else is ignored (the caller keeps today's text).
RULING (CTO) W9 HOLD-BELL OWN_STOP: when the hold could not stop this stack's own Goblin (``own_stop``
exactly stop_failed, list_failed or project_unknown) the old Goblin may still run and the probe pass, so
callers show it even with a passing probe (``own_stop_failed``).
FINDING W9-HOLD-STEPS-NO-SHELL / RULING 1: ``admin_steps`` is what a customer can do on a shipped box (no
shell); ``support_steps`` holds the commands, which callers show only after the support label
(``notifications.catalog.GOBLIN_HOLD_SUPPORT_LABEL``).

grok review (W9 HOLD-BELL; the CTO: one round):
* The cleared marker. When a start that needs no hold cannot remove the file, it overwrites it (the
  writer's rules: a temp file in the same directory, a rename, 0644) with exactly ``{"held":false}``
  (``CLEARED_MARKER``). It is no hold: ``goblin_hold_state`` says ``STATE_CLEARED`` (callers treat it
  as ``STATE_ABSENT``), ``read_goblin_hold`` returns None and logs nothing.
* Trust. ``config/goblin`` is the sidecar uid's (lib-stack-prepare.sh), so only a file owned by
  ``HOLD_OWNER_UID`` (root, the writer: amastan-stack.service runs amastan-stack-up as root) with no
  group or other write bit is read; anything else is unusable. No switch relaxes it (tests patch it).
* The customer step. A customer step naming docker, systemctl, journalctl or the stack (the writer's
  own rule) is replaced by ``SUPPORT_CUSTOMER_STEP``; the support steps stay.
* Control characters: C0, DEL and C1 (0x80-0x9f), as ``amastan status``.
"""

from __future__ import annotations

import json
import logging
import os
import re
import stat
from datetime import datetime
from typing import Any

logger = logging.getLogger(__name__)

HOLD_FILE = "/config/goblin/session-bridge-hold.json"
MAX_BYTES = 4096
CAUSE = "goblin_hold_recorded"
# The fixed set amastan-stack-up writes (goblin_hold_record).
REASONS = frozenset(
    {
        "bridge_in_use",
        "bridge_unknown",
        "bridge_stop_failed",
        "bridge_remove_failed",
        "bridge_remake_failed",
        "bridge_icc_still_on",
    }
)
# RULING (CTO) W9 HOLD-BELL OWN_STOP: what the hold's stop of this stack's own Goblin did. Exactly the three
# alarm values say the old Goblin may still run, so callers show them even while the probe passes.
OWN_STOPS = frozenset({"stopped", "none_running", "stop_failed", "list_failed", "project_unknown"})
ALARM_OWN_STOPS = frozenset({"stop_failed", "list_failed", "project_unknown"})
_KEYS = frozenset({"held", "reason", "detail", "since", "release", "admin_steps", "support_steps", "own_stop"})
_SINCE = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")
# The only owner a hold file is trusted from (root: the writer). Tests patch it; nothing else does.
HOLD_OWNER_UID = 0
# What a start that cannot remove a hold leaves instead (amastan-stack-up goblin_hold_clear).
CLEARED_MARKER = b'{"held":false}\n'
# goblin_hold_state(): no file; the cleared marker (no hold); not a usable file (logged); a valid hold.
STATE_ABSENT = "absent"
STATE_CLEARED = "cleared"
STATE_UNUSABLE = "unusable"
STATE_HELD = "held"
# The writer's rule for the customer step (FINDING W9-HOLD-STEPS-NO-SHELL), checked again on read.
_SHELL_WORDS = re.compile(r"docker|systemctl|journalctl|stack", re.I)
SUPPORT_CUSTOMER_STEP = "contact Amastan support; safe browsing stays off until Amastan support fixes it"


class _Unusable(ValueError):
    pass


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise _Unusable("duplicate key")
        out[key] = value
    return out


def _no_constant(_name: str) -> Any:
    raise _Unusable("NaN or Infinity")


def _text(doc: dict[str, Any], key: str) -> str:
    value = doc[key]
    if not isinstance(value, str) or _CONTROL.search(value):
        raise _Unusable(f"{key} is not plain text")
    return value


def _read_bounded(path: str) -> bytes:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise _Unusable("not a regular file")
        if info.st_uid != HOLD_OWNER_UID:
            raise _Unusable("not owned by root")
        if info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            raise _Unusable("writable by group or other")
        chunks: list[bytes] = []
        size = 0
        while size <= MAX_BYTES:
            chunk = os.read(fd, MAX_BYTES + 1 - size)
            if not chunk:
                break
            chunks.append(chunk)
            size += len(chunk)
    finally:
        os.close(fd)
    if size > MAX_BYTES:
        raise _Unusable("larger than 4 KiB")
    return b"".join(chunks)


def parse_goblin_hold(raw: bytes) -> dict[str, str] | None:
    """The hold fields of one file's bytes; None for the cleared marker (no hold); raises ValueError when
    they are neither."""
    if len(raw) > MAX_BYTES:
        raise _Unusable("larger than 4 KiB")
    doc = json.loads(raw.decode("utf-8"), object_pairs_hook=_no_duplicates, parse_constant=_no_constant)
    if isinstance(doc, dict) and set(doc) == {"held"} and doc["held"] is False:
        return None
    if not isinstance(doc, dict) or set(doc) != _KEYS:
        raise _Unusable("not the hold object")
    if doc["held"] is not True:
        raise _Unusable("held is not true")
    reason = _text(doc, "reason")
    if reason not in REASONS:
        raise _Unusable("unknown reason")
    since = _text(doc, "since")
    if not _SINCE.fullmatch(since):
        raise _Unusable("since is not UTC")
    datetime.strptime(since, "%Y-%m-%dT%H:%M:%SZ")  # a real date and time
    detail = _text(doc, "detail").strip()
    steps = _text(doc, "admin_steps").strip()
    support = _text(doc, "support_steps").strip()
    release = _text(doc, "release").strip()
    if not detail or not steps or not support:
        raise _Unusable("detail, admin_steps or support_steps is empty")
    own_stop = _text(doc, "own_stop")
    if own_stop not in OWN_STOPS:
        raise _Unusable("unknown own_stop")
    if _SHELL_WORDS.search(steps):
        steps = SUPPORT_CUSTOMER_STEP  # a shipped box gives the customer no shell
    return {
        "reason": reason,
        "since": since,
        "detail": detail,
        "admin_steps": steps,
        "support_steps": support,
        "release": release,
        "own_stop": own_stop,
    }


def own_stop_failed(hold: dict[str, str]) -> bool:
    """True only for the exact alarm values: the hold could not stop this stack's own Goblin."""
    return hold.get("own_stop") in ALARM_OWN_STOPS


def goblin_hold_state(path: str | None = None) -> tuple[str, dict[str, str] | None]:
    """(state, hold): STATE_ABSENT, STATE_CLEARED (the marker: no hold, map it like absent),
    STATE_UNUSABLE (logged; callers keep today's text) or STATE_HELD with the hold's fields."""
    target = path or HOLD_FILE
    try:
        hold = parse_goblin_hold(_read_bounded(target))
    except FileNotFoundError:
        return STATE_ABSENT, None
    except (OSError, ValueError) as exc:  # _Unusable, JSON, UTF-8 and date errors are ValueErrors
        why = str(exc) if isinstance(exc, _Unusable) else type(exc).__name__
        logger.warning("goblin_hold_file_ignored path=%s why=%s", target, why)
        return STATE_UNUSABLE, None
    if hold is None:
        return STATE_CLEARED, None
    return STATE_HELD, hold


def read_goblin_hold(path: str | None = None) -> dict[str, str] | None:
    """The recorded hold, or None (no file, the cleared marker, or a file that is not a valid hold)."""
    return goblin_hold_state(path)[1]
