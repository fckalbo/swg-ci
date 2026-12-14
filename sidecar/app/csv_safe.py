"""Spreadsheet formula neutralisation for every CSV the appliance exports (CTO Wave 3 self-audit).

A cell that starts with ``= + - @`` (or a tab / CR), after any leading whitespace (ASCII or Unicode
spaces, zero-width, BOM), is run as a formula by Excel / LibreOffice. Exports carry text that people
outside the console control (directory usernames, visited sites, log lines, rule names), so such a
cell gets a leading ``'``. The Activity export introduced this rule (metrics_api ``_csv_escape``);
it is now one function for all exports.
"""

from __future__ import annotations

import re
from typing import Any

CSV_LEADING_JUNK = re.compile(
    r"^[\s\u00a0\u1680\u2000-\u200f\u2028\u2029\u202f\u205f\u3000\ufeff]+",
    re.UNICODE,
)
_FORMULA_START = ("=", "+", "-", "@", "\t", "\r")


def csv_formula_safe(value: Any) -> str:
    """Return ``value`` as text, prefixed with ``'`` when a spreadsheet would run it as a formula."""
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return str(value)  # a number is data, never a formula (keeps report deltas numeric)
    text = "" if value is None else str(value)
    cleaned = CSV_LEADING_JUNK.sub("", text)
    if cleaned and cleaned[0] in _FORMULA_START:
        return "'" + text
    return text


def csv_safe_row(row: list[Any]) -> list[str]:
    """``csv_formula_safe`` on every cell (for ``csv.writer.writerow``)."""
    return [csv_formula_safe(c) for c in row]
