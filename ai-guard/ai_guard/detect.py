"""Detectors. near_certain hits block; likely hits are only recorded.

Every near_certain verdict needs a second check besides the checksum. All regexes
are RE2 (no lookaround, no backreferences); boundaries are checked in code.

detect() never returns a partial result: when a work cap or the deadline is reached
it raises CannotCheck. Past 50 near_certain hits of one detector in a text, the rest are not built
(stats["sure_capped"] names the detector): one is enough to block, so that is no partial result.
"""
import hashlib
import os
import time
from bisect import bisect_left, bisect_right
from dataclasses import dataclass, field

import re2
from dlp_patterns import fr_nir_key_valid, iban_mod97, luhn_check

try:        # pyre2's compiled program and offset helper (see _spans); without them _spans uses finditer
    from re2 import _re2 as _re2c
    _UNANCHORED = re2._Anchor.UNANCHORED
    _BYTES_TO_CHARS, _CHARS_TO_BYTES = _re2c.BytesToCharLen, _re2c.CharLenToBytes
except (ImportError, AttributeError):  # pragma: no cover - another pyre2 build
    _re2c = None

from .keywords import KeywordSet, scan_keywords
from .library import _WINDOW, _WORD_RX, Words, _is_mark, dz_bban_detector, scan_library
from .limits import CannotCheck
from .normalise import Normalised

# De-duplication only. Never logged, never in masked.
_SALT = os.urandom(16)

_CTX = 30
_CARD_WINDOW = 40        # a card, NIR or ID word, or an expiry, counts this many characters around a number
_DETAIL_CODE_SPAN = 10   # a card detail word's code is read this far after its letters (_detail_follows)
_DETAIL_DATE_SPAN = 24   # ... and its date this far
_MAX_STARTS = 200_000    # digit-run start positions per text; the time budget is the real bound (R33)
_MAX_ITEMS = 20_000      # IBAN heads / key matches / password matches / words per text
_MAX_LIKELY = 20         # likely hits materialised per detector per text
_MAX_SURE = 50           # near_certain hits materialised per detector per text: the decision needs one (R28)


@dataclass(frozen=True)
class Hit:
    detector: str      # card | local_card | iban | fr_nir | dz_id | private_key | cloud_key | password
                       # | classification | keyword | the library formats (library.py): dz_rib | dz_rip | fr_rib
                       # | ma_rib | tn_rib | dz_ccp | siren | siret | ma_ice | ma_if | ma_rc | tn_mf
                       # | ma_cnss | ma_cin | tn_cin
    certainty: str     # near_certain | likely
    reason: str        # card_number | bank_account | national_id | secret_key | password | classification
                       # | business_id | custom_rule
    masked: str        # <= 120 chars; never the full value
    value_id: str = field(repr=False)   # salted hash, de-duplication only
    # Internal: what made a card near_certain: "grouped" (the card grouping alone, R33 (a)) or
    # "context" (a card word or expiry near it). "" otherwise. Never in events (events.py builds
    # events field by field); the pipeline uses it to tell a pasted card from a table (R36).
    via: str = field(default="", repr=False, compare=False)
    # A keyword hit's rule id (keywords.py), "" for every other hit. decide reads the rule's action and mode.
    rule: str = field(default="", repr=False, compare=False)


def _vid(value: str) -> str:
    return hashlib.sha256(_SALT + value.encode("utf-8")).hexdigest()[:16]


# ------------------------------------------------------------------ masking helpers

# Between two digits of one number: a run of up to three separators (space, NBSP, dot, dash), so
# "4111  1111" and "4 9 7 0 - 1 2" stay one number (spec 8.1). Longer runs end the number.
_SEP = r"[ \x{a0}.\-]{0,3}"
# The masked context: a digit is any Unicode decimal digit (\p{Nd}), not only 0-9. A hit found in the
# original text keeps the original's window, where another number may be written in Arabic-Indic or
# full-width digits (§12.1). One definition for every masking regex and for _stars: RE2's own \p{Nd}
# (its tables may be newer than Python's str.isdigit), read once into a translate table. Every Nd
# character is in planes 0 and 1 (test_every_unicode_decimal_digit_is_starred_in_the_context checks
# the whole range).
_ND_STAR = dict.fromkeys(map(ord, re2.compile(r"\p{Nd}").findall(
    "".join(map(chr, range(0xD800))) + "".join(map(chr, range(0xE000, 0x20000))))), "*")
_CTX_DIGITS = re2.compile(r"\p{Nd}(?:" + _SEP + r"\p{Nd}){3,}")
_CTX_TOKEN = re2.compile(r"[A-Za-z0-9_+/=\-]{20,}")
_WS = re2.compile(r"\s+")
_ADJ_LEFT = re2.compile(r"(?:\p{Nd}" + _SEP + r")+$")
_ADJ_RIGHT = re2.compile(r"^(?:" + _SEP + r"\p{Nd})+")
_TOK = re2.compile(r"\S{8,}")


def _stars(m) -> str:
    return m.group().translate(_ND_STAR)


def _classes(s: str) -> int:
    return (any(c.islower() for c in s) + any(c.isupper() for c in s)
            + any(c.isdigit() for c in s) + any(not c.isalnum() for c in s))


def _scrub_tok(m) -> str:
    return "[...]" if _classes(m.group()) >= 2 else m.group()


def _gap(s: str, scrub: bool, adj: str) -> str:
    """Context text that is not part of any detected span."""
    if adj == "left":
        s = _ADJ_LEFT.sub(_stars, s, count=1)
    elif adj == "right":
        s = _ADJ_RIGHT.sub(_stars, s, count=1)
    if scrub:
        s = _TOK.sub(_scrub_tok, s)
    s = _CTX_DIGITS.sub(_stars, s)
    s = _CTX_TOKEN.sub("[...]", s)
    return _WS.sub(" ", s)


def _mask_digits(digits: str, keep_end: int = 4) -> str:
    return digits[:4] + "*" * max(len(digits) - 4 - keep_end, 0) + digits[-keep_end:]


def _isdigit(c: str) -> bool:
    return "0" <= c <= "9"


_LINE_BREAK = re2.compile(r"[\n\r\x0b\x0c\x{85}\x{2028}\x{2029}]")


# ------------------------------------------------------------------ matching
#
# The passes over a whole text (digit runs, line breaks, IBAN heads, the library's formats and words)
# read only where each match starts and ends. pyre2's finditer on a str encodes the whole text to
# UTF-8 on every call and builds a match object for every match, its offsets mapped back to
# characters: about half the time of a 32 KB scan full of numbers. _spans runs the same compiled RE2
# program on the same UTF-8 bytes, encoded once per text, and maps each offset back the way pyre2
# does (BytesToCharLen from the previous offset), so it gives exactly finditer's spans
# (test_spans_are_finditer_spans checks every pattern it is used with).

class _Utf8:
    """A text and its UTF-8 bytes, encoded once."""
    __slots__ = ("text", "data", "ascii")

    def __init__(self, text: str) -> None:
        self.text = text
        self.data = text.encode("utf-8")
        self.ascii = len(self.data) == len(text)


def _spans(rx, u: _Utf8, start: int = 0, stop: int | None = None, bstart: int | None = None,
           bstop: int | None = None, groups: bool = False):
    """(start, end) in characters of each match of rx in u.text[start:stop], in order: [m.span() for m
    in rx.finditer(u.text, start, stop)], without a match object per match. groups: every group's span
    in place of the match's ([m.span(g) for g in 0..rx.groups], (-1, -1) for a group that took no part).
    bstart, bstop: the byte offsets of start and stop, when the caller has them (zone_spans)."""
    stop = len(u.text) if stop is None else stop
    regexp = getattr(rx, "_regexp", None)
    if _re2c is None or regexp is None:   # pragma: no cover - another pyre2 build
        for m in rx.finditer(u.text, start, stop):
            yield [m.span(g) for g in range(rx.groups + 1)] if groups else m.span()
        return
    match, data, ascii_only = regexp.Match, u.data, u.ascii
    if ascii_only:
        pos, end = start, stop
    else:
        pos = bstart if bstart is not None else _CHARS_TO_BYTES(data, 0, start)
        end = bstop if bstop is not None else pos + _CHARS_TO_BYTES(data, pos, stop - start)
    cb, cc = pos, start                    # a byte offset already mapped, and its character offset
    while True:
        found = match(_UNANCHORED, data, pos, end)
        s, e = found[0]
        if s < 0:
            return
        if ascii_only:
            yield found if groups else (s, e)
        else:
            cs = cc + _BYTES_TO_CHARS(data, cb, s)
            cc, cb = cs + _BYTES_TO_CHARS(data, s, e), e
            if groups:                     # a group lies inside the match: map it from the match's start
                yield [(cs, cc)] + [g if g[0] < 0 else (cs + _BYTES_TO_CHARS(data, s, g[0]),
                                                        cs + _BYTES_TO_CHARS(data, s, g[1])) for g in found[1:]]
            else:
                yield cs, cc
        if pos == end:
            return
        # An empty match moves on one character, as finditer does (none of the patterns used here makes one).
        pos = e if e > pos else pos + (1 if ascii_only else _CHARS_TO_BYTES(data, pos, 1))


# only_near's reach, built from the windows it must cover so the two cannot drift apart:
# - every context window around a value (detect's card, NIR and ID words, the library's account, CCP
#   and identifier words) is at most max(_CARD_WINDOW, library._WINDOW) characters, and the checks
#   at a window's or a number's edge look at most 3 characters further (_whole_number, _expiry_in).
#   Three windows leave room for both.
# - _detail_follows reads a date in the _DETAIL_DATE_SPAN characters after a word's letters, and two
#   more at its end; a code in the _DETAIL_CODE_SPAN characters, and one more.
_NEAR = 3 * max(_CARD_WINDOW, _WINDOW)
_DETAIL_REACH = max(_DETAIL_DATE_SPAN + 2, _DETAIL_CODE_SPAN + 1)
# Fewer characters than this per joint, and the zones would cover most of the joined view: read it whole.
_JOINT_SPACING = 2 * _NEAR


def _merged(ranges: list[tuple[int, int]]) -> list[tuple[int, int]]:
    """Sorted ranges, the overlapping or touching ones merged."""
    out: list[tuple[int, int]] = []
    for a, b in sorted(ranges):
        if out and a <= out[-1][1] + 1:
            out[-1] = (out[-1][0], max(out[-1][1], b))
        else:
            out.append((a, b))
    return out


class _TooFar(Exception):
    """only_near's walks used up their budget: the joined view is read whole."""


class _Steps:
    """The one budget of only_near's walks, linear in the text, and the scan's deadline tick on every
    step. A step is one character looked at, or one line, which counts its length."""
    __slots__ = ("left", "_sc")

    def __init__(self, budget: int, sc) -> None:
        self.left = budget
        self._sc = sc

    def __call__(self, cost: int = 1) -> None:
        self.left -= cost
        if self.left < 0:
            raise _TooFar
        self._sc.tick()


class _P:
    """A found value, before its masked text and value_id are built."""
    __slots__ = ("detector", "certainty", "reason", "a", "b", "mid", "val", "keep_end", "scrub", "left_only", "via",
                 "rule")

    def __init__(self, detector, certainty, reason, a, b, mid, val, keep_end, scrub, left_only, via, rule=""):
        self.detector, self.certainty, self.reason = detector, certainty, reason
        self.a, self.b, self.mid, self.val = a, b, mid, val
        self.keep_end, self.scrub, self.left_only = keep_end, scrub, left_only
        self.via, self.rule = via, rule


class _Scan:
    def __init__(self, text: str, deadline: float | None, preview_until: float | None = None):
        self.text = text
        self.deadline = deadline
        self.preview_until = preview_until   # monotonic: preview keyword work stops after this (detect)
        self._utf8: _Utf8 | None = None
        self.ticks = 0
        self.pend: list[_P] = []
        self.spans: list[tuple[int, int, str | None]] = []   # every value found, any certainty
        # Bank-account spans, kept merged into disjoint intervals sorted by start (starts, ends).
        self._claim_starts: list[int] = []
        self._claim_ends: list[int] = []
        self._words: Words | None = None
        self.starts: list[int] = []
        self.maxlen = 0
        self._newlines: list[int] | None = None
        self.shapes: set[str] = set()   # value ids of grouped-shaped runs, card or not (R40)
        # only_near: the character ranges the line-local passes read, and those whose hits are kept.
        self._zones: list[tuple[int, int]] | None = None
        self._core: list[tuple[int, int]] | None = None
        self._zone_bytes: list[tuple[int, int]] = []
        self.zoned_end = 0              # pend[:zoned_end] came from the line-local passes (_scan)
        self.capped: set[str] = set()   # detectors that stopped collecting in this text (keywords.scan_keywords)
        self.check_deadline()

    def newlines(self) -> list[int]:
        """Positions of every line break, found once per text (only when a table check needs them).
        \r, \v, \f, NEL, LINE and PARAGRAPH SEPARATOR count too (R36): a table with \r-only line
        ends is still a table. \r\n gives an empty line between, which the table check skips."""
        if self._newlines is None:
            self._newlines = [a for a, _ in self.match_spans(_LINE_BREAK)]
        return self._newlines

    def match_spans(self, rx):
        """(start, end) of each match of rx in the text, in order, as rx.finditer gives them (_spans)."""
        if self._utf8 is None:
            self._utf8 = _Utf8(self.text)
        return _spans(rx, self._utf8)

    def zone_spans(self, rx, groups: bool = False):
        """match_spans for a line-local pass: only inside the zones only_near set, if it set any. A zone
        is whole lines and no match crosses its edges, so these are the text's own matches there.
        groups: every group's span, as _spans gives them."""
        if self._utf8 is None:
            self._utf8 = _Utf8(self.text)
        if self._zones is None:
            return _spans(rx, self._utf8, groups=groups)
        return (found for (zs, ze), (bs, be) in zip(self._zones, self._zone_bytes)
                for found in _spans(rx, self._utf8, zs, ze, bs, be, groups))

    def line_range(self, k: int) -> tuple[int, int]:
        """Where line k starts and ends (its line break excluded)."""
        nl = self.newlines()
        return (nl[k - 1] + 1 if k > 0 else 0), (nl[k] if k < len(nl) else len(self.text))

    def only_near(self, joints) -> None:
        """For the reader's joined view, whose every string the pipeline has scanned on its own: the
        line-local passes (IBAN, library, digits) read only the lines around each joint (where one string
        meets the next), and only the hits on the core lines are kept. Everywhere else the joined text
        is a string already scanned, its lines and their context the same, so it holds the same hits.
        Every lookup (words, line breaks, neighbour lines, the text around a value) still reads the
        whole text. Core, per joint: the lines within _NEAR characters of it, its own lines and their
        nearest filled lines (a table row's neighbours), the lines around a letter run that ends near it
        (a card detail is read after a word's letters, _detail_follows) and around a run of Arabic marks
        that touches it (an Arabic word is whole when no letter touches it through marks). Margin: one
        filled line past each end of the core, read for its claims and failing layouts only (the table
        checks of the core lines). An edge where a layout's "clé RIB" key may run on across the line
        break moves out by a line.
        Nothing is set, and the joined view is read whole (linear, and the same hits), when:
        - no joint lies inside the text;
        - the joints are so close that the zones would cover most of it anyway;
        - a context word runs across a joint (the white space of a many-word label, a word glued across
          it): it changes the words of that kind beyond _NEAR;
        - the walks above (letter and mark runs, blank lines, "clé" line ends) pass their budget, an
          eighth of the text's length, so many joints in one long run cost little more than reading it
          whole."""
        text, n = self.text, len(self.text)
        joints = sorted({p for p in joints if 0 < p < n})
        if not joints or len(joints) * _JOINT_SPACING > n:
            return
        for rx in _WORD_RX.values():
            for s, e in self.match_spans(rx):
                self.tick()
                k = bisect_right(joints, s)
                if k < len(joints) and joints[k] < e:
                    return
        try:
            zones, core = self._near(joints, _Steps(n // 8 + 4096, self))
        except _TooFar:
            return
        self._zones, self._core = _merged(zones), _merged(core)
        u = self._utf8 if self._utf8 is not None else _Utf8(text)
        self._utf8 = u
        if u.ascii:
            self._zone_bytes = list(self._zones)
        else:                                  # byte offsets of each zone, one pass over the text
            self._zone_bytes, cb, cc = [], 0, 0
            for zs, ze in self._zones:
                bs = cb + _CHARS_TO_BYTES(u.data, cb, zs - cc)
                be = bs + _CHARS_TO_BYTES(u.data, bs, ze - zs)
                self._zone_bytes.append((bs, be))
                cb, cc = be, ze

    def _near(self, joints, step) -> tuple[list[tuple[int, int]], list[tuple[int, int]]]:
        """only_near's zones and core ranges, one of each per joint (not yet merged)."""
        text, n = self.text, len(self.text)
        last = len(self.newlines())
        zones: list[tuple[int, int]] = []
        core: list[tuple[int, int]] = []
        for p in joints:
            step()
            lo, hi = max(p - _NEAR, 0), min(p + _NEAR, n - 1)
            for k in range(max(p - _DETAIL_REACH - 1, 0), p):   # the leftmost letter run ending near p
                step()
                if text[k].isalpha():
                    while k > 0 and text[k - 1].isalpha():
                        step()
                        k -= 1
                    lo = min(lo, max(k - _NEAR, 0))
                    break
            k = p                              # Arabic marks touching p, on either side
            while k > 0 and _is_mark(text[k - 1]):
                step()
                k -= 1
            lo = min(lo, max(k - _NEAR, 0))
            k = p
            while k < n and _is_mark(text[k]):
                step()
                k += 1
            hi = max(hi, min(k + _NEAR, n - 1))
            top, bottom = self.line_of(lo), self.line_of(hi)
            up = self._filled(self.line_of(p - 1), -1, last, step)
            down = self._filled(self.line_of(p), 1, last, step)
            top = top if up is None else min(top, up)
            bottom = bottom if down is None else max(bottom, down)
            top, bottom = self._key_safe(top, bottom, last, step)
            core.append((self.line_range(top)[0], self.line_range(bottom)[1]))
            up = self._filled(top, -1, last, step)
            down = self._filled(bottom, 1, last, step)
            top, bottom = self._key_safe(top if up is None else up, bottom if down is None else down, last, step)
            zones.append((self.line_range(top)[0], self.line_range(bottom)[1]))
        return zones, core

    def _filled(self, k: int, d: int, last: int, step) -> int | None:
        """The nearest non-blank line from line k in direction d, None past the text: filled_neighbours,
        with a step per line."""
        text, nl = self.text, self.newlines()
        while True:
            k += d
            if k < 0 or k > last:
                return None
            a, b = (nl[k - 1] + 1 if k > 0 else 0), (nl[k] if k < last else len(text))
            step(b - a + 1)
            if text[a:b].strip():
                return k

    def _key_safe(self, top: int, bottom: int, last: int, step) -> tuple[int, int]:
        """Lines top..bottom, moved out while a layout's key separator ("clé", white space, "RIB") may run
        across the line break before top or after bottom: the only match of a line-local pass that can."""
        while top > 0 and self._key_word_before(self.line_range(top)[0], step):
            step()
            top -= 1
        while bottom < last and self._key_word_before(self.line_range(bottom + 1)[0], step):
            step()
            bottom += 1
        return top, bottom

    def _key_word_before(self, i: int, step) -> bool:
        """The text before i ends, but for white space, with "clé" or "cle" in any case: a layout's key
        separator (library.KEY_SEP, "clé" white space "RIB") may run across a line break there."""
        text, j = self.text, i - 1
        while j >= 0 and text[j].isspace():
            step()
            j -= 1
        return text[max(j - 2, 0):j + 1].lower() in ("cle", "clé")

    def in_core(self, a: int, b: int) -> bool:
        """[a, b) overlaps a core range of only_near."""
        k = bisect_left(self._core, (b,))
        return k > 0 and a < self._core[k - 1][1]

    def line_of(self, pos: int) -> int:
        """Index of the line holding text[pos] (line k is the text between newline k-1 and newline k)."""
        return bisect_left(self.newlines(), pos)

    def line(self, k: int) -> str:
        """The text of line k."""
        nl = self.newlines()
        return self.text[(nl[k - 1] + 1 if k > 0 else 0):(nl[k] if k < len(nl) else len(self.text))]

    def filled_neighbours(self, k: int) -> tuple[int | None, int | None]:
        """Indexes of the nearest non-blank lines above and below line k (None past either end of the
        text): the lines the table check compares a row with."""
        nl = self.newlines()
        up = _filled_line(self.text, nl, k, -1)
        down = _filled_line(self.text, nl, k, 1)
        return (up[0] if up else None, down[0] if down else None)

    def check_deadline(self):
        if self.deadline is not None and time.monotonic() > self.deadline:
            raise CannotCheck("time_budget")

    def preview_spent(self) -> bool:
        """Past the preview time reserve: preview keyword phrases are no longer looked for (keywords.scan_keywords)."""
        return self.preview_until is not None and time.monotonic() > self.preview_until

    def tick(self):
        self.ticks += 1
        if not self.ticks & 255:
            self.check_deadline()

    def add(self, detector, certainty, reason, a, b, mid=None, val=None, *,
            keep_end=4, scrub=False, left_only=False, via="", rule=""):
        self.pend.append(_P(detector, certainty, reason, a, b, mid, val, keep_end, scrub, left_only, via, rule))

    def span(self, a: int, b: int, repl: str | None):
        self.spans.append((a, b, repl))

    @property
    def words(self) -> Words:
        """The context words of this text (library.py), indexed on first use."""
        if self._words is None:
            self._words = Words(self.text, self.check_deadline, self.match_spans)
        return self._words

    def claim(self, a: int, b: int) -> None:
        """Merges [a, b) into the disjoint intervals in place: two bisects and one list splice, so
        scans that interleave claim() and in_claimed() (the library claims as it finds) stay cheap.
        Intervals that only touch stay apart."""
        starts, ends = self._claim_starts, self._claim_ends
        i = bisect_right(ends, a)          # intervals i..j-1 overlap [a, b)
        j = bisect_left(starts, b)
        if i < j:
            a, b = min(a, starts[i]), max(b, ends[j - 1])
        starts[i:j] = [a]
        ends[i:j] = [b]

    def in_claimed(self, a: int, b: int) -> bool:
        """Any overlap with a claimed span, in O(log n): one bisect finds the last interval starting
        before b."""
        k = bisect_left(self._claim_starts, b)
        return k > 0 and a < self._claim_ends[k - 1]

    # -- masked context, built from the text with every found value already replaced
    def finalize(self):
        self.spans.sort(key=lambda s: s[0])
        self.starts = [s[0] for s in self.spans]
        self.maxlen = max((s[1] - s[0] for s in self.spans), default=0)

    def view(self, lo: int, hi: int, side: str, scrub: bool) -> str:
        text = self.text
        lo, hi = max(lo, 0), min(hi, len(text))
        if lo >= hi:
            return ""
        pieces: list[tuple[bool, str]] = []     # (is_replacement, text)
        cur, emitted = lo, False
        i = bisect_left(self.starts, lo - self.maxlen)
        while i < len(self.spans) and self.spans[i][0] < hi:
            a, b, r = self.spans[i]
            i += 1
            if b <= cur:
                continue
            if a < cur and emitted:
                cur = b
                continue
            if a > cur:
                pieces.append((False, text[cur:a]))
            if r is None:
                r = text[a:b].translate(_ND_STAR)
            pieces.append((True, r))
            emitted = True
            cur = b
        if cur < hi:
            pieces.append((False, text[cur:hi]))
        out = []
        for k, (is_r, s) in enumerate(pieces):
            if is_r:
                out.append(s)
            else:
                adj = "left" if side == "left" and k == len(pieces) - 1 else \
                      "right" if side == "right" and k == 0 else ""
                out.append(_gap(s, scrub, adj))
        return "".join(out)

    def _past_the_cap(self, stats: dict | None) -> set[int]:
        """Indexes in pend of the near_certain hits past _MAX_SURE for their detector; the names of those
        detectors go in stats["sure_capped"]. A hit with a card word (via "context") is kept before one
        with only its grouping: a list of grouped cards is downgraded (R40, pipeline) and must not push
        out the card that still blocks. Text order otherwise. Keyword hits are not counted here: scan_keywords
        builds one per rule at most, and caps its own preview collection (past 20,000 preview hits or the preview
        time reserve: sc.capped gets "keyword"); each rule decides on its own."""
        sure: dict[str, list[int]] = {}
        for i, p in enumerate(self.pend):
            if p.certainty == "near_certain" and p.detector != "keyword":
                sure.setdefault(p.detector, []).append(i)
        past: set[int] = set()
        pend = self.pend
        for det, idx in sure.items():
            if len(idx) > _MAX_SURE:
                idx = [i for i in idx if pend[i].via != "grouped"] + [i for i in idx if pend[i].via == "grouped"]
                past.update(idx[_MAX_SURE:])
                if stats is not None:
                    stats.setdefault("sure_capped", set()).add(det)
        return past

    def materialise(self, level: str, stats: dict | None, sure_only: bool = False) -> list[Hit]:
        """Builds the masked hits. Not a partial result: past _MAX_SURE near_certain hits of one detector
        the rest only repeat what the decision already has (_past_the_cap). sure_only: a likely hit gets
        no masked context (detect drops it, after it has kept the hits in the order a full scan gives)."""
        self.check_deadline()
        self.finalize()
        if self._core is not None:         # only_near: the line-local hits on the core lines
            self.pend = [p for i, p in enumerate(self.pend) if i >= self.zoned_end or self.in_core(p.a, p.b)]
        past = self._past_the_cap(stats)
        if stats is not None and self.capped:
            stats.setdefault("sure_capped", set()).update(self.capped)
        hits: list[Hit] = []
        likely_seen: dict[str, int] = {}
        for i, p in enumerate(self.pend):
            if i in past:
                continue
            if p.certainty != "near_certain":
                n = likely_seen.get(p.detector, 0) + 1
                likely_seen[p.detector] = n
                if level == "raw" or n > _MAX_LIKELY:
                    if stats is not None and level != "raw" and not sure_only:
                        stats["likely_not_materialised"] = stats.get("likely_not_materialised", 0) + 1
                    continue
            val = p.val
            if val is None:
                val = "".join(c for c in self.text[p.a:p.b] if _isdigit(c))
            if sure_only and p.certainty != "near_certain":
                hits.append(Hit(p.detector, p.certainty, p.reason, "", _vid(val), via=p.via, rule=p.rule))
                continue
            mid = p.mid if p.mid is not None else _mask_digits(val, p.keep_end)
            left = self.view(p.a - _CTX, p.a, "left", p.scrub)
            right = "" if p.left_only else self.view(p.b, p.b + _CTX, "right", p.scrub)
            hits.append(Hit(p.detector, p.certainty, p.reason, (left + mid + right)[:120], _vid(val), via=p.via,
                            rule=p.rule))
        return hits


# ------------------------------------------------------------------ cards

_RUN = re2.compile(r"[0-9](?:" + _SEP + r"[0-9]){12,}")
# Group 2 words must start and end a word; "cardholder" before "cards?" (leftmost-first alternation).
# Group 3: بطاقة with an optional ال / و / ب / بال / وال in front, or the possessive stem بطاقت… (بطاقتي،
# بطاقته، بطاقتك), its Arabic letters included; it must start a word too (after the prefix).
_CARD_WORDS = re2.compile(
    r"(?i)(expir)|(cartes?|cardholder|cards?|visa|mastercard|cvv|cvc)"
    r"|((?:وال|بال|ال|و|ب)?بطاق(?:ة|ت[\x{0621}-\x{064A}]*))"
)
_EXPIRY = re2.compile(r"(0[1-9]|1[0-2])\s?[/-]\s?(20\d{2}|\d{2})")
_ID_WORDS = re2.compile(r"(?i)\b(?:nif|nin|cin)\b|carte\s+nationale|رقم\s+التعريف")
_GROUPINGS = ([4, 4, 4, 4], [4, 6, 5], [4, 6, 4], [4, 4, 4, 4, 3])


def _brand_ok(d: str) -> bool:
    n = len(d)
    p2, p3, p4 = int(d[:2]), int(d[:3]), int(d[:4])
    if d[0] == "4":
        return n in (13, 16, 19)                                    # Visa
    if 51 <= p2 <= 55 or 2221 <= p4 <= 2720:
        return n == 16                                              # Mastercard
    if p2 in (34, 37):
        return n == 15                                              # Amex
    if p4 == 6011 or p2 == 65 or 644 <= p3 <= 649:
        return n in (16, 19)                                        # Discover
    if 3528 <= p4 <= 3589:
        return 16 <= n <= 19                                        # JCB
    if p2 == 62:
        return 16 <= n <= 19                                        # UnionPay
    if 300 <= p3 <= 305 or p2 in (36, 38, 39):
        return 14 <= n <= 19                                        # Diners
    return False


def _expiry_in(text: str, lo: int, hi: int) -> bool:
    """An expiry date inside text[lo:hi] that is not part of a longer date or number."""
    n = len(text)
    for m in _EXPIRY.finditer(text[lo:hi]):
        s, e = m.start() + lo, m.end() + lo
        if s > 0:
            c = text[s - 1]
            if _isdigit(c) or (c in "-/." and s > 1 and _isdigit(text[s - 2])):
                continue
        if e < n:
            c = text[e]
            if _isdigit(c) or (c in "-/.:" and e + 1 < n and _isdigit(text[e + 1])):
                continue
        return True
    return False


_PLURAL_WORDS = ("cards", "cartes", "cardholder")


def _words_in(text: str, lo: int, hi: int) -> bool:
    """A context word that starts a word (and, except 'expir', ends one). The plural words and
    'cardholder' do not count as a URL path segment ("/cards/<id>" is a resource id, not a card)."""
    n = len(text)
    for m in _CARD_WORDS.finditer(text[lo:hi]):
        s, e = m.start() + lo, m.end() + lo
        if s > 0 and text[s - 1].isalpha():
            continue
        if (m.group(2) or m.group(3)) and e < n and text[e].isalpha():
            continue
        if (m.group(2) and m.group(2).lower() in _PLURAL_WORDS and s > 0 and text[s - 1] == "/"
                and e < n and text[e] == "/"):
            continue
        return True
    return False


def _card_words_near(text: str, a: int, b: int) -> bool:
    """A card word or an expiry date within 40 characters of text[a:b]."""
    lo, hi = max(0, a - _CARD_WINDOW), min(len(text), b + _CARD_WINDOW)
    return _words_in(text, lo, a) or _words_in(text, b, hi) or _expiry_in(text, lo, a) or _expiry_in(text, b, hi)


_DETAIL_DATE = re2.compile(r"(0[1-9]|1[0-2])[/.-](20\d{2}|\d{2})")
_DETAIL_CODE = re2.compile(r"[ \t:]{0,6}([0-9]{3,4})")


def _detail_follows(text: str, e: int, cvv: bool, limit: int) -> bool:
    """After a weak card word ending at e: a 3-4 digit code within 6 characters (cvv, cvc), or an
    expiry date MM/YY or MM/YYYY starting within 12 characters (exp, expiry). The detail must end
    at or before `limit` (the number's start, when the word comes before the number), so the
    number's own first group is never read as the code."""
    n = len(text)
    if cvv:
        m = _DETAIL_CODE.match(text, e, min(n, e + _DETAIL_CODE_SPAN))
        return (bool(m) and m.start(1) - e <= 6 and m.end(1) <= limit
                and not (m.end(1) < n and _isdigit(text[m.end(1)])))
    for m in _DETAIL_DATE.finditer(text[e:e + _DETAIL_DATE_SPAN]):
        s, t = m.start() + e, m.end() + e
        if s - e > 12 or t > limit:
            break
        if s > 0 and (_isdigit(text[s - 1]) or (text[s - 1] in "-/." and s > 1 and _isdigit(text[s - 2]))):
            continue
        if t < n and (_isdigit(text[t]) or (text[t] in "-/.:" and t + 1 < n and _isdigit(text[t + 1]))):
            continue
        return True
    return False


def _local_card_words_near(sc: _Scan, a: int, b: int) -> bool:
    """Strong bank-card words (CIB, Edahabia, carte bancaire...) near a-b, or a weak detail word
    (exp, expir..., cvv, cvc) with its date or code right after it and no non-payment card label
    (carte cadeau, gift card, carte SIM...) near."""
    w, text = sc.words, sc.text
    n_text = len(text)
    if w.near("local_card", a, b):
        return True
    if w.near("non_pay", a, b):
        return False
    lo, hi = max(0, a - _CARD_WINDOW), min(len(text), b + _CARD_WINDOW)
    for s, e in w.within("card_detail", lo, a) + w.within("card_detail", b, hi):
        while e < len(text) and text[e].isalpha():
            e += 1
        if _detail_follows(text, e, text[s].lower() == "c", a if s < a else n_text):
            return True
    return False


def _one_separator(text: str, pos, groups, gi: int, gj: int) -> bool:
    """Every gap between groups gi..gj is exactly one character, the same one throughout."""
    seen = None
    for g in range(gi + 1, gj + 1):
        prev_end = pos[groups[g - 1][0] + groups[g - 1][1] - 1]
        start = pos[groups[g][0]]
        if start - prev_end != 2:
            return False
        c = text[prev_end + 1]
        if seen is not None and c != seen:
            return False
        seen = c
    return True


def _card_shaped(lens: list[int]) -> bool:
    """Groups a person writes a card number in: one block, a card grouping, or blocks of 1 and 4 digits
    ("4 1 1 1-1111.1111 1111"). IPs, amounts, phones and dates (groups of 2 and 3) are not."""
    return len(lens) == 1 or lens in _GROUPINGS or all(n in (1, 4) for n in lens)


# Four 4-digit groups in a row, as a table column set looks (any short separator run between them).
_ROW_4X4 = re2.compile(r"(?:^|[^0-9])[0-9]{4}(?:[ \x{a0}.\-]{1,3}[0-9]{4}){3}(?:[^0-9]|$)")


def _filled_line(text: str, nl: list[int], k: int, step: int) -> tuple[int, int, str] | None:
    """The nearest non-blank line from line k going in direction step (line k is text between
    newline k-1 and newline k), as (index, start, text); None past either end of the text."""
    while True:
        k += step
        if k < 0 or k > len(nl):
            return None
        start = nl[k - 1] + 1 if k > 0 else 0
        line = text[start:(nl[k] if k < len(nl) else len(text))]
        if line.strip():
            return k, start, line


def _in_table(sc: _Scan, a: int, b: int) -> bool:
    """The nearest non-blank line above or below holds another four 4-digit groups (a table row).
    A row whose four groups sit inside a claimed bank-account span is an account, not a row."""
    nl = sc.newlines()
    k = bisect_left(nl, a)                 # text[a:b] is on line k (a digit run holds no newline)
    for step in (-1, 1):
        got = _filled_line(sc.text, nl, k, step)
        if got is None:
            continue
        _, off, line = got
        pos = 0
        while True:
            m = _ROW_4X4.search(line, pos)
            if m is None:
                break
            ms, me = m.start(), m.end()
            if not line[ms].isdigit():
                ms += 1
            if not line[me - 1].isdigit():
                me -= 1
            if not sc.in_claimed(off + ms, off + me):
                return True
            pos = me                       # the trailing delimiter may lead the next row
    return False


_NIR_WORDS = re2.compile(r"(?i)\bnir\b|s[ée]curit[ée]\s+sociale|num[ée]ro\s+de\s+s[ée]curit[ée]|n°\s?ss|num[ée]ro\s+ss|carte\s+vitale")


def _nir_shape_ok(text, a, b, pos, groups, gi, gj) -> bool:
    lens = [groups[g][1] for g in range(gi, gj + 1)]
    if lens == [15]:
        return True
    # one single-character separator, the same between every pair of groups (never a wide one)
    if lens == [1, 2, 2, 2, 3, 3, 2] and _one_separator(text, pos, groups, gi, gj):
        return True
    lo, hi = max(0, a - _CARD_WINDOW), min(len(text), b + _CARD_WINDOW)
    for lo2, hi2 in ((lo, a), (b, hi)):
        for m in _NIR_WORDS.finditer(text[lo2:hi2]):
            st = m.start() + lo2
            if not (st > 0 and text[st - 1].isalpha()):
                return True
    return False


def _scan_digits(sc: _Scan) -> None:
    text = sc.text
    n_text = len(text)
    starts = 0
    for s0, e0 in sc.zone_spans(_RUN):
        sc.tick()
        pos = [i for i in range(s0, e0) if _isdigit(text[i])]
        n = len(pos)
        d = [ord(text[i]) - 48 for i in pos]
        groups: list[tuple[int, int]] = []     # (first digit index, length)
        gs = 0
        for k in range(1, n + 1):
            if k == n or pos[k] != pos[k - 1] + 1:
                groups.append((gs, k - gs))
                gs = k
        pe, po = [0], [0]                      # Luhn prefix sums; doubling on even / odd indexes
        for t, x in enumerate(d):
            f = x * 2 if x < 5 else x * 2 - 9
            pe.append(pe[-1] + (f if t % 2 == 0 else x))
            po.append(po[-1] + (f if t % 2 == 1 else x))
        left_glued = s0 > 0 and text[s0 - 1].isalnum()
        ng = len(groups)
        for gi in range(ng):
            if gi == 0 and left_glued:
                continue
            starts += 1
            if starts > _MAX_STARTS:
                raise CannotCheck("over_cap")
            sc.tick()
            i, _ = groups[gi]
            cum = 0
            for gj in range(gi, ng):
                cs, cl = groups[gj]
                cum += cl
                if cum > 19:
                    break
                if cum < 13:
                    continue
                j = cs + cl
                a, b = pos[i], pos[j - 1] + 1
                if b < n_text and text[b].isalpha():
                    continue
                # fr_nir: 15 digits, key valid, first digit 1/2, month ranges. near_certain only
                # for a contiguous number, 13+2, the 1-2-2-2-3-3-2 layout, or with an NIR word near.
                if cum == 15 and d[i] in (1, 2):
                    month = d[i + 3] * 10 + d[i + 4]
                    if 1 <= month <= 12 or 20 <= month <= 42 or 50 <= month <= 99:
                        nd = "".join(map(str, d[i:j]))
                        if fr_nir_key_valid(nd) and not sc.in_claimed(a, b):
                            sc.add("fr_nir", "near_certain" if _nir_shape_ok(text, a, b, pos, groups, gi, gj) else "likely",
                                   "national_id", a, b, val=nd, keep_end=2)
                            sc.span(a, b, None)
                lens = [groups[g][1] for g in range(gi, gj + 1)]
                grouped_shape = (lens in _GROUPINGS
                                 and not (gi > 0 and groups[gi - 1][1] == 4)
                                 and not (gj + 1 < ng and groups[gj + 1][1] == 4)
                                 and _one_separator(text, pos, groups, gi, gj))
                if grouped_shape:
                    # Counted before Luhn and brand: two of these in one request make a table or a
                    # list, and grouping then counts as evidence for none of them (R40, pipeline).
                    if not sc.in_claimed(a, b):
                        sc.shapes.add(_vid("".join(map(str, d[i:j]))))
                # card: Luhn by prefix sums, then the real check
                pref = pe if j % 2 == 0 else po
                if (pref[j] - pref[i]) % 10:
                    continue
                digits = "".join(map(str, d[i:j]))
                if not luhn_check(digits) or sc.in_claimed(a, b):
                    continue
                # near_certain (R33): Luhn + brand AND (a) whole card groups split by one identical
                # single character, no 4-digit neighbour group, not a table row; or (b) a card word,
                # a strong bank-card word (CIB, Edahabia, carte bancaire...) or an expiry near a
                # window that is the whole digit run, in card-shaped groups. Wide or
                # mixed separators: (b) only.
                # via: "context" when (b) holds (checked first: a card word outranks the grouping),
                # else "grouped" when only (a) does — the pipeline downgrades a request with two or
                # more distinct grouped-only cards (a table or list, R36).
                via = ""
                if _brand_ok(digits):
                    if gi == 0 and gj == ng - 1 and _card_shaped(lens) and (
                            _card_words_near(text, a, b) or sc.words.near("local_card", a, b)):   # strong words only
                        via = "context"
                    elif grouped_shape and not _in_table(sc, a, b):
                        via = "grouped"
                elif (cum == 16 and gi == 0 and gj == ng - 1 and lens in ([16], [4, 4, 4, 4])
                      and _local_card_words_near(sc, a, b)):
                    # Algerian local card (CIB, Edahabia): Banque d'Algérie, Instruction n°05-2004,
                    # Annexe I §I.3.1 and Annexe IV (16-digit number, Luhn check digit at position 16),
                    # https://www.bank-of-algeria.dz/stoodroa/2021/03/instruction052004.pdf. No BIN list
                    # is published, so the second check is a bank-card word (or a card detail next to the number), never the grouping alone.
                    # via="context": a table or list never downgrades it (R36, R40).
                    sc.add("local_card", "near_certain", "card_number", a, b, val=digits, via="context")
                    sc.span(a, b, None)
                    continue
                sc.add("card", "near_certain" if via else "likely", "card_number", a, b, val=digits, via=via)
                sc.span(a, b, None)
        # dz_id: a whole 15- or 18-digit run with an ID word near it
        if n in (15, 18) and not left_glued and not (e0 < n_text and text[e0].isalpha()):
            a, b = s0, e0
            if ((_ID_WORDS.search(text[max(0, a - _CARD_WINDOW):a]) or _ID_WORDS.search(text[b:b + _CARD_WINDOW]))
                    and not sc.in_claimed(a, b)):
                sc.add("dz_id", "likely", "national_id", a, b, val="".join(map(str, d)), keep_end=2)
                sc.span(a, b, None)


# ------------------------------------------------------------------ IBAN

# Lengths from the SWIFT IBAN Registry (ISO 13616) for countries that are in it:
# FR 27, TN 24, DE 22, ES 24, IT 27, GB 22, BE 16, NL 18, CH 21, LU 20, PT 25,
# AE 23, SA 24. DZ and MA are not in the official registry: they stay "likely"
# until an official source is added (Plan 4).
_IBAN_LEN = {"FR": 27, "TN": 24, "DE": 22, "ES": 24, "IT": 27, "GB": 22,
             "BE": 16, "NL": 18, "CH": 21, "LU": 20, "PT": 25, "AE": 23, "SA": 24}

# Lengths tried first when parsing a DZ or MA IBAN, before 15-34 (unofficial lengths, see
# docs/product/ai-guard-data-library-sources.md): a grouped IBAN is not cut short where a prefix
# passes mod 97 by chance. Parsing only: certainty stays with _IBAN_LEN, the claim with _IBAN_CLAIM_LEN.
_IBAN_PARSE_LEN = {"DZ": 24, "MA": 28}
_IBAN_PARSE_ORDER = {cc: (n, *(k for k in range(15, 35) if k != n)) for cc, n in _IBAN_PARSE_LEN.items()}

# Claim table: which IBANs hide their digits from the card, NIR, table and grouped-shape rules.
# Source: SWIFT IBAN Registry (ISO 13616), exact length per country code. DZ 24 and MA 28 are not in
# the registry (unofficial lengths, see docs/product/ai-guard-data-library-sources.md). Used ONLY
# for the claim decision: it never changes which IBANs block (that is _IBAN_LEN).
_IBAN_CLAIM_LEN = {
    "AD": 24, "AE": 23, "AL": 28, "AT": 20, "AZ": 28, "BA": 20, "BE": 16, "BG": 22, "BH": 22,
    "BI": 27, "BR": 29, "BY": 28, "CH": 21, "CR": 22, "CY": 28, "CZ": 24, "DE": 22, "DJ": 27,
    "DK": 18, "DO": 28, "EE": 20, "EG": 29, "ES": 24, "FI": 18, "FK": 18, "FO": 18, "FR": 27,
    "GB": 22, "GE": 22, "GI": 23, "GL": 18, "GR": 27, "GT": 28, "HR": 21, "HU": 28, "IE": 22,
    "IL": 23, "IQ": 23, "IS": 26, "IT": 27, "JO": 30, "KW": 30, "KZ": 20, "LB": 28, "LC": 32,
    "LI": 21, "LT": 20, "LU": 20, "LV": 21, "LY": 25, "MC": 27, "MD": 24, "ME": 22, "MK": 19,
    "MN": 20, "MR": 27, "MT": 31, "MU": 30, "NI": 28, "NL": 18, "NO": 15, "OM": 23, "PK": 24,
    "PL": 28, "PS": 29, "PT": 25, "QA": 29, "RO": 24, "RS": 22, "RU": 33, "SA": 24, "SC": 31,
    "SD": 18, "SE": 24, "SI": 19, "SK": 24, "SM": 27, "SO": 23, "ST": 25, "SV": 28, "TL": 23,
    "TN": 24, "TR": 26, "UA": 29, "VA": 22, "VG": 24, "XK": 20, "YE": 30,
    "DZ": 24, "MA": 28,
}
_IBAN_HEAD = re2.compile(r"[A-Za-z]{2}[0-9]{2}")


def _iban_chars(text: str, a: int) -> list[tuple[int, str]]:
    """Up to 34 alphanumerics from a, allowing a single space between groups."""
    out: list[tuple[int, str]] = []
    i, n = a, len(text)
    while i < n and len(out) < 34:
        c = text[i]
        if c.isascii() and c.isalnum():
            out.append((i, c))
        elif c == " " and out and i + 1 < n and text[i + 1].isascii() and text[i + 1].isalnum():
            pass
        else:
            break
        i += 1
    return out


def _scan_iban(sc: _Scan) -> None:
    text = sc.text
    items = 0
    for a, _ in sc.zone_spans(_IBAN_HEAD):
        cc = text[a:a + 2].upper()
        claim_len = _IBAN_CLAIM_LEN.get(cc)
        # A letter glued before the head is looked at only for the glued claim below, and only for a
        # registry country (so a hex or base64 run costs nothing more than before).
        left_glued = a > 0 and text[a - 1].isalnum()
        if left_glued and not (claim_len and text[a - 1].isalpha()):
            continue
        items += 1
        if items > _MAX_ITEMS:
            raise CannotCheck("over_cap")
        sc.tick()
        chars = _iban_chars(text, a)
        want = _IBAN_LEN.get(cc)
        for n in ([claim_len] if left_glued else [want] if want else _IBAN_PARSE_ORDER.get(cc, range(15, 35))):
            if n > len(chars):
                continue
            end = chars[n - 1][0] + 1
            nxt = text[end] if end < len(text) else ""
            if nxt.isalnum() and not nxt.isalpha():
                continue                                       # a digit glued on: longer token
            if left_glued or nxt.isalpha():
                # A letter glued to an end. The reader's joined view does this ("...30 00" + "auto"). A
                # registry IBAN at its exact claim length whose check passes is claimed with no hit,
                # so the card, NIR, table and grouped-shape rules never read its digits (I2). Any
                # other glued token stays a longer token, as before.
                if n == claim_len and iban_mod97("".join(c for _, c in chars[:n]).upper()):
                    sc.claim(a, end)
                    break
                continue
            raw = "".join(c for _, c in chars[:n]).upper()
            if not iban_mod97(raw):
                continue
            mask = raw[:4] + "****" + raw[-4:]
            if _IBAN_CLAIM_LEN.get(raw[:2]) == n:
                sc.claim(a, end)
            sc.span(a, end, mask)
            sc.add("iban", "near_certain" if want else "likely", "bank_account", a, end, mid=mask, val=raw)
            if raw[:2] == "DZ" and n == 24:
                # The body of a DZ IBAN is the written RIB (Call 4). When it passes the Bank of Algeria
                # key, the IBAN around it is the second check; the iban hit stays likely. Sources:
                # - Banque d'Algérie, Instruction n°06-2004 portant identification bancaire, 02 Aug 2004,
                #   arts. 3-5 (20 digits = bank 3, agency 5, account 10, key 2; "la méthode Modulo 97"):
                #   https://www.bank-of-algeria.dz/stoodroa/2021/03/instruction062004.pdf
                # - Banque d'Algérie, Instruction n°62-94 portant « identification bancaire », 28 Sep
                #   1994, Appendice I-a (the Modulo 97 method; the bank code is not in the key):
                #   https://www.bank-of-algeria.dz/stoodroa/2021/03/instruction6294.pdf
                det = dz_bban_detector(raw[4:])
                if det:
                    sc.add(det, "near_certain", "bank_account", a, end, mid=mask, val=raw[4:])
            break


# ------------------------------------------------------------------ secrets

_PEM = re2.compile(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----")
_B64_BODY = re2.compile(r"[A-Za-z0-9+/=]{40,}")
_B64_REGION = re2.compile(r"[A-Za-z0-9+/=\s]+")
_CLOUD = re2.compile(
    r"gh[pousr]_[A-Za-z0-9]{36}"
    r"|github_pat_[A-Za-z0-9_]{82}"
    r"|glpat-[A-Za-z0-9_\-]{20}"
    r"|xox[baprs]-[A-Za-z0-9\-]{10,}"
    r"|AIza[0-9A-Za-z_\-]{35}"
    r"|AccountKey=[A-Za-z0-9+/=]{86,88}"
)
_AKIA = re2.compile(r"AKIA[0-9A-Z]{16}")
_B64_RUN = re2.compile(r"[A-Za-z0-9/+]+")


def _aws_secret_near(text: str, a: int, b: int):
    """A 40-character secret within 200 characters. It must mix upper case, lower case
    and digits, so a 40-hex git hash next to an id does not count. '=' and quotes are
    not part of the token, so KEY=value forms work."""
    lo, hi = max(0, a - 200), min(len(text), b + 200)
    for m in _B64_RUN.finditer(text[lo:hi]):
        s, e = m.start() + lo, m.end() + lo
        if e - s != 40 or (s == lo and lo > 0) or (e == hi and hi < len(text)):
            continue
        v = m.group()
        if any(c.islower() for c in v) and any(c.isupper() for c in v) and any(c.isdigit() for c in v):
            return s, e
    return None


def _scan_keys(sc: _Scan) -> None:
    text = sc.text
    items = 0
    for m in _PEM.finditer(text):
        items += 1
        if items > _MAX_ITEMS:
            raise CannotCheck("over_cap")
        sc.tick()
        body = _B64_BODY.search(text[m.end():m.end() + 600])
        if body:
            cs = m.end() + body.start()
            region = _B64_REGION.match(text, cs, cs + 8192)
            ce = region.end() if region else cs + len(body.group())
            sc.span(cs, ce, "[secret_key]")
            sc.add("private_key", "near_certain", "secret_key", m.start(), m.start(),
                   mid="[secret_key]", val=body.group(), scrub=True, left_only=True)
    for m in _CLOUD.finditer(text):
        items += 1
        if items > _MAX_ITEMS:
            raise CannotCheck("over_cap")
        sc.tick()
        sc.span(m.start(), m.end(), "[secret_key]")
        sc.add("cloud_key", "near_certain", "secret_key", m.start(), m.end(),
               mid="[secret_key]", val=m.group(), scrub=True)
    for m in _AKIA.finditer(text):
        a, b = m.start(), m.end()
        if (a > 0 and text[a - 1].isalnum()) or (b < len(text) and text[b].isalnum()):
            continue
        items += 1
        if items > _MAX_ITEMS:
            raise CannotCheck("over_cap")
        sc.tick()
        sec = _aws_secret_near(text, a, b)
        sc.span(a, b, "[secret_key]")
        if sec:
            sc.span(sec[0], sec[1], "[secret_key]")
        sc.add("cloud_key", "near_certain" if sec else "likely", "secret_key", a, b,
               mid="[secret_key]", val=m.group(), scrub=True)


# The user may be empty: redis://:secret@host (Redis has no user before 6, and URLs often omit it).
_CONN = re2.compile(r"(?i)(postgres|postgresql|mysql|mongodb(?:\+srv)?|redis|amqp)://([^\s:/@]*):([^\s/]+)@")
_PWD = re2.compile(r"(?i)(password|passwd|pwd|mot de passe|mdp|كلمة السر)([\"']?)[ \t]*(==|!=|<=|>=|=|:)[ \t]*")
_UNQUOTED = re2.compile(r"[^\s,;\"'\x{60}&]{0,512}")
_DOTTED = re2.compile(r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+")
_ENVNAME = re2.compile(r"[A-Z][A-Z0-9_]*")
_SIMPLE_VAR = re2.compile(r"\$[A-Za-z_]\w*")
_WINPATH = re2.compile(r"[A-Za-z]:\\.*")
_HOST = re2.compile(r"\[[0-9a-fA-F:]+\]|[^\s/:?#]+")
_WEAK_CONN = ("postgres", "root", "admin", "pass", "secret", "test", "example", "guest")


_DOC_WORDS = ("your_", "_here", "example", "sample", "dummy", "placeholder", "changeme")
_WORD_PLUS_DIGITS = re2.compile(r"(?i)(?:password|secret)[0-9_]*")


def _placeholder(v: str) -> bool:
    lo = v.lower()
    return (not v or set(v) == {"*"}
            or (lo.startswith("<") and lo.endswith(">"))
            or (lo.startswith("${") and lo.endswith("}"))
            or (lo.startswith("{") and lo.endswith("}"))
            or (lo.startswith("%(") and lo.endswith(")s"))
            or bool(_SIMPLE_VAR.fullmatch(v))
            or lo.startswith("xxx") or any(w in lo for w in _DOC_WORDS)
            or bool(_WORD_PLUS_DIGITS.fullmatch(v)))


def _not_a_literal(v: str) -> bool:
    """A value that looks like code, a path, a variable name or plain prose."""
    if any(c in v for c in "([{") or v[0] in "$%@+.":
        return True
    if _DOTTED.fullmatch(v) or _ENVNAME.fullmatch(v) or _WINPATH.fullmatch(v):
        return True
    return v[0] == "/" or v.startswith(("~/", "./", "../"))


def _is_literal(v: str) -> bool:
    """One test for every password value: quoted, unquoted or from a connection string."""
    if len(v) < 8 or any(c.isspace() or c in "\"'`" for c in v):
        return False
    if not any(c.isdigit() for c in v):
        return False
    if (any(c.islower() for c in v) + any(c.isupper() for c in v) + 1) < 2:
        return False
    return not _not_a_literal(v)


_WEAK_HOSTS = ("localhost", "127.0.0.1", "::1", "[::1]", "db", "database", "postgres", "mysql", "redis", "example.com")


def _weak_host(text: str, i: int) -> bool:
    m = _HOST.match(text, i)
    h = (m.group() if m else "").lower()
    return h in _WEAK_HOSTS or h.startswith("example.") or ".example." in h or h.endswith(".example")


def _ends_identifier(text: str, a: int, kend: int) -> bool:
    """The keyword text[a:kend], glued to a letter or digit before it, is the end of one identifier:
    after an upper-case run (PGPASSWORD, SMTP2PASSWORD, DB_ADMINPASSWD) or as a camelCase suffix
    (dbPassword, adminPwd, db2Passwd). A lower-case run-on word (superpassword) is not."""
    kw, prev = text[a:kend], text[a - 1]
    if kw in ("PASSWORD", "PASSWD"):
        i = a
        while i > 0 and (text[i - 1].isalnum() or text[i - 1] == "_"):
            i -= 1
        return all(("A" <= c <= "Z") or _isdigit(c) or c == "_" for c in text[i:a])
    return kw in ("Password", "Pwd", "Passwd") and (("a" <= prev <= "z") or _isdigit(prev))


def _scan_passwords(sc: _Scan) -> None:
    text = sc.text
    n = len(text)
    items = 0
    for m in _CONN.finditer(text):
        items += 1
        if items > _MAX_ITEMS:
            raise CannotCheck("over_cap")
        sc.tick()
        user, pw = m.group(2), m.group(3)
        if _placeholder(pw):
            continue
        weak = (pw == user or pw.lower() in _WEAK_CONN or not _is_literal(pw)
                or _weak_host(text, m.end()))
        sc.span(m.start(3), m.end(3), "[password]")
        sc.add("password", "likely" if weak else "near_certain", "password", m.start(), m.end(),
               mid=m.group(1) + "://[password]@", val=pw, scrub=True)
    for m in _PWD.finditer(text):
        a = m.start()
        if a > 0 and text[a - 1].isalnum() and not _ends_identifier(text, a, m.end(1)):
            continue
        items += 1
        if items > _MAX_ITEMS:
            raise CannotCheck("over_cap")
        sc.tick()
        i = m.end()
        quoted = False
        if i < n and text[i] in "\"'":
            close = text.find(text[i], i + 1, i + 1 + 200)
            if close != -1:
                quoted, vs, ve = True, i + 1, close
        if not quoted:
            u = _UNQUOTED.match(text, i)
            vs, ve = i, i + (u.end() - u.start() if u else 0)
        val = text[vs:ve]
        if not quoted:
            if _placeholder(val):
                continue
            val = val.rstrip(")]}")          # closing bracket of an enclosing expression
            ve = vs + len(val)
        if len(val) < 8 or _placeholder(val):
            continue
        near = m.group(3) in ("=", ":") and _is_literal(val)
        sc.span(vs, ve, "[password]")
        sc.add("password", "near_certain" if near else "likely", "password", a, ve,
               mid=text[a:vs] + "[password]", val=val, scrub=True)


# ------------------------------------------------------------------ classification

_CLASS = re2.compile(
    r"(?i)diffusion\s+restreinte|secret\s+d[ée]fense|confidentiel|confidential|internal\s+only"
    r"|سري\s+للغاية|سري"
)


def _scan_classification(sc: _Scan) -> None:
    text = sc.text
    items = 0
    for m in _CLASS.finditer(text):
        a, b = m.start(), m.end()
        if (a > 0 and text[a - 1].isalnum()) or (b < len(text) and text[b].isalnum()):
            continue
        items += 1
        if items > _MAX_ITEMS:
            raise CannotCheck("over_cap")
        sc.tick()
        word = _WS.sub(" ", m.group())
        sc.add("classification", "likely", "classification", a, b, mid=word, val=word.lower())


# ------------------------------------------------------------------ entry point

def _scan(text: str, level: str, deadline: float | None, stats: dict | None, sure_only: bool = False,
          joints=(), keywords: KeywordSet | None = None, preview_until: float | None = None) -> list[Hit]:
    sc = _Scan(text, deadline, preview_until)
    if joints:
        sc.only_near(joints)
    if len(text) >= 15:
        _scan_iban(sc)
    scan_library(sc, sure_only)
    if len(text) >= 13:
        _scan_digits(sc)
    sc.zoned_end = len(sc.pend)
    _scan_keys(sc)
    _scan_passwords(sc)
    if not sure_only:                      # likely hits only, and no claim
        _scan_classification(sc)
    if keywords is not None:               # near_certain: the joined view keeps them (a phrase cut across strings)
        scan_keywords(sc, keywords)
    if stats is not None:
        stats.setdefault("grouped_shapes", set()).update(sc.shapes)
    return sc.materialise(level, stats, sure_only)


def _stronger(new: Hit, kept: Hit) -> bool:
    """near_certain beats likely; for the same card, a card word beats the grouping alone."""
    if new.certainty != kept.certainty:
        return new.certainty == "near_certain"
    return new.certainty == "near_certain" and kept.via == "grouped" and new.via == "context"


def detect(norm: Normalised, *, level: str, deadline: float | None = None,
           stats: dict | None = None, sure_only: bool = False, joints=(),
           keywords: KeywordSet | None = None, preview_until: float | None = None) -> list[Hit]:
    """deadline is a time.monotonic() value. Raises CannotCheck("over_cap" | "time_budget").
    stats, when given, gets "grouped_shapes" (R40) and "sure_capped" (the detectors past _MAX_SURE).
    sure_only: only near_certain hits are wanted (the reader's joined view). The passes that find only
    likely hits and whose claims never change a near_certain hit are skipped (library.scan_library,
    classification), and no likely hit is built: the near_certain hits are the same.
    joints (with sure_only): the offsets in norm.original where the joined view's strings meet. Its
    line-local passes then read only the lines around them (_Scan.only_near): elsewhere it is one of
    those strings, which the pipeline has scanned already. The other texts are scanned whole.
    keywords: the policy's compiled keyword rules (keywords.compile_keywords), scanned last in every text.
    preview_until: a time.monotonic() value (the pipeline's preview time reserve) after which preview keyword
    phrases are no longer looked for; the keyword detector is then marked capped (preview never changes a
    request, §11, so preview work must never be what runs a request out of time)."""
    texts = [norm.original]
    if norm.clean != norm.original:
        texts.append(norm.clean)
    texts += [t for t in norm.decoded if t not in texts]
    seen: dict[tuple[str, str], int] = {}
    result: list[Hit] = []
    for k, t in enumerate(texts):
        for h in _scan(t, level, deadline, stats, sure_only, joints if sure_only and k == 0 else (), keywords,
                       preview_until):
            if level == "raw" and h.certainty != "near_certain":
                continue
            key = (h.detector, h.value_id)
            i = seen.get(key)
            if i is None:
                seen[key] = len(result)
                result.append(h)
            elif _stronger(h, result[i]):
                result[i] = h                      # same value, stronger evidence in another form
    if sure_only:
        result = [h for h in result if h.certainty == "near_certain"]
    return result
