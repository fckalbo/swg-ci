"""Fast regex-based PII redaction for sidecar text processing."""

import logging
import re
from typing import Optional

logger = logging.getLogger(__name__)

DEFAULT_MASK = "[REDACTED]"
EMAIL_MASK = "[REDACTED_EMAIL]"
REDACTION_ERROR = "[REDACTION_ERROR]"
ENABLED = True

# Precompiled regexes for performance.
PASSWORD_QUERY_RE = re.compile(r"(?i)\b(password|pwd|pass|passwd)=([^&\s]+)")
JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*\b")
API_KEY_RE = re.compile(r"\b(?:sk|key)-[A-Za-z0-9_-]{10,}\b", re.IGNORECASE)
GENERIC_SECRET_RE = re.compile(r"\b(?:apikey|api_key|token|secret)[=:][A-Za-z0-9._\-]{8,}\b", re.IGNORECASE)
BEARER_RE = re.compile(r"\bBearer\s+[A-Za-z0-9._\-]{20,}\b", re.IGNORECASE)
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")
CARD_RE = re.compile(r"\b(?:\d[ -]*?){13,19}\b")
# Support-bundle / diagnostics shapes (W4-H): PEM, AWS keys, URLs with embedded credentials.
PEM_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.DOTALL,
)
AWS_KEY_RE = re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")
# User may be empty (redis://:pass@host); password must be non-empty.
URL_CREDENTIALS_RE = re.compile(
    r"(?i)\b((?:https?|ftp|mongodb|redis|amqp|postgres(?:ql)?|mysql)://)([^/\s:@]*):([^/\s@]+)@"
)


def set_config(enabled: bool = True, mask: str = DEFAULT_MASK):
    """Set runtime configuration for redaction behavior."""
    global ENABLED, DEFAULT_MASK
    ENABLED = enabled
    DEFAULT_MASK = mask or "[REDACTED]"


def _luhn_checksum(card_num: str) -> bool:
    """Return True when card_num passes Luhn validation."""
    digits = [int(d) for d in card_num]
    checksum = 0
    parity = len(digits) % 2
    for i, digit in enumerate(digits):
        if i % 2 == parity:
            digit *= 2
            if digit > 9:
                digit -= 9
        checksum += digit
    return checksum % 10 == 0


def _redact_credit_cards(text: str, mask: str) -> str:
    """Redact 13-19 digit credit-card candidates that pass Luhn check."""

    def replace_match(match: re.Match) -> str:
        candidate = match.group(0)
        digits_only = re.sub(r"[^\d]", "", candidate)
        if 13 <= len(digits_only) <= 19 and _luhn_checksum(digits_only):
            return mask
        return candidate

    return CARD_RE.sub(replace_match, text)


def redact_text(text: str, mask: Optional[str] = None) -> str:
    """Redact sensitive patterns from text; fail-closed on internal errors."""
    if not ENABLED or not text:
        return text

    chosen_mask = mask or DEFAULT_MASK
    try:
        text = PEM_RE.sub(chosen_mask, text)
        text = PASSWORD_QUERY_RE.sub(lambda m: f"{m.group(1)}={chosen_mask}", text)
        text = JWT_RE.sub(chosen_mask, text)
        text = API_KEY_RE.sub(chosen_mask, text)
        text = GENERIC_SECRET_RE.sub(chosen_mask, text)
        text = BEARER_RE.sub(f"Bearer {chosen_mask}", text)
        text = AWS_KEY_RE.sub(chosen_mask, text)
        text = URL_CREDENTIALS_RE.sub(rf"\1{chosen_mask}:{chosen_mask}@", text)
        text = EMAIL_RE.sub(EMAIL_MASK, text)
        text = _redact_credit_cards(text, chosen_mask)
        return text
    except Exception as exc:
        logger.error("PII redaction failed: %s", exc)
        return REDACTION_ERROR
