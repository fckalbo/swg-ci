"""Console password rules (F-016): length, common-password blocklist, username substring.

One function decides whether a password is acceptable. Every path that sets a console
password must call ``validate_password`` / ``check_password_fields`` (create, admin reset,
forced change, own change, CLI). Unicode is NFKC-normalised before checks and hashing.
"""

from __future__ import annotations

import functools
import unicodedata
from pathlib import Path

# Inside the app package, so every image and layout that carries sidecar/app carries the list
# (W2-PF6: it lived in sidecar/data, which the image never copied, and every common password passed).
_DATA = Path(__file__).resolve().parent / "data" / "common_passwords.txt"
_MIN_LENGTH = 12
# bcrypt silently truncates after 72 bytes; refuse rather than accept a partial secret.
_MAX_BYTES = 72


class PasswordPolicyError(ValueError):
    """Human-readable refusal reason for API detail strings."""


class CommonPasswordListError(PasswordPolicyError):
    """The common-password list is missing, empty or unreadable: no console password may be set.

    Every path that sets a password refuses with this message: a subclass of ``PasswordPolicyError``
    so no caller can read it as "allowed". The sidecar still starts (a password file must not take
    the classify hop down): it logs one ERROR and the inbox carries a critical item
    (``common_password_list_problem``, ``notifications.inbox.sync_password_list``).
    """


def normalize_password(password: str) -> str:
    """NFKC-normalise a password (same form at check time and at hash time)."""
    return unicodedata.normalize("NFKC", password or "")


_LIST_IN_IMAGE = "app/data/common_passwords.txt in the sidecar image"


@functools.lru_cache(maxsize=1)
def _common_passwords() -> frozenset[str]:
    """The blocklist. Raises CommonPasswordListError; never an empty set (a failure is not cached)."""
    try:
        text = _DATA.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise CommonPasswordListError(
            f"The common-password list ({_LIST_IN_IMAGE}) is missing or unreadable "
            f"({type(exc).__name__}); password changes are refused until the sidecar image is reinstalled"
        ) from exc
    out: set[str] = set()
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        out.add(line.lower())
    if not out:
        raise CommonPasswordListError(
            f"The common-password list ({_LIST_IN_IMAGE}) is empty; "
            "password changes are refused until the sidecar image is reinstalled"
        )
    return frozenset(out)


def common_password_list_problem() -> str | None:
    """Why password checks cannot run (the plain refusal sentence), or None when the list loads."""
    try:
        _common_passwords()
    except CommonPasswordListError as exc:
        return str(exc)
    return None


def validate_password(password: str, username: str = "") -> str:
    """Raise PasswordPolicyError when the password does not meet console policy.

    Returns the NFKC-normalised password on success so callers hash the same bytes
    that were checked.
    """
    pw = normalize_password(password)
    if len(pw) < _MIN_LENGTH:
        raise PasswordPolicyError(f"Password must be at least {_MIN_LENGTH} characters")
    if len(pw.encode("utf-8")) > _MAX_BYTES:
        raise PasswordPolicyError(
            f"Password must be at most {_MAX_BYTES} bytes (bcrypt limit); shorten it"
        )
    low = pw.lower()
    if low in _common_passwords():
        raise PasswordPolicyError("Password is too common; choose a different one")
    uname = normalize_password(username).strip().lower()
    if uname and len(uname) >= 3 and uname in low:
        raise PasswordPolicyError("Password must not contain the username")
    return pw


def check_password_fields(password: str, username: str = "") -> str | None:
    """Return an API-safe detail string, or None when allowed."""
    try:
        validate_password(password, username)
    except PasswordPolicyError as exc:
        return str(exc)
    return None
