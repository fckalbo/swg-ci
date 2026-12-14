"""Customer keyword rules: fold a text as the sidecar folds a phrase, and find the phrases as whole words.

The sidecar stores each phrase folded once (sidecar/app/ai_pack/policy_model.fold_phrase: NFKC, casefold,
tatweel and the Arabic harakat U+064B..U+065F dropped, every run of white space one space, no space at
either end). The guard folds each text the same way and compares; it never imports sidecar code
(sidecar/tests/test_ai_guard_contract.py runs both folds over the same samples).

A phrase hits when it is in the folded text with no isalnum() character on either side. Matching does
not use one regex alternation of every phrase: RE2's DFA for 4,000 phrases runs out of memory on text
made of the phrases' own words and falls back to its NFA (over a second per 32 KB of Arabic). Instead
compile_keywords indexes each phrase by its longest word; a text's folded words (one pass of bytes and
str methods) say which phrases can be there, and only those are looked for (str.find), so the cost is
the same with 1 or 4,000 phrases unless the text holds their words. The work on those candidates is
bounded by the deadline ticks.

The 20,000 cap counts whole-word hits, each phrase's own (Plan 4's ruling for word caps). Only the hits
of enforced rules can make the text "over_cap": a preview rule never changes the request (§11). Past
20,000 preview hits the scan stops collecting preview rules and says so (stats["sure_capped"] gets
"keyword"), so would and the preview counts are a lower bound there. The same happens once less than a
quarter of the guard's time budget is left (the preview time reserve, pipeline.PREVIEW_RESERVE): preview
work never runs a request out of time, so it never turns one into cannot_check.

A hit's masked text shows the phrase as it was typed in the text (the admin's own term), not a value.
Nothing here logs a phrase or a text. No heavy import is needed for fold(): the sidecar's contract test
imports this module from a venv without re2.
"""
from __future__ import annotations

import logging
import unicodedata
from bisect import bisect_right
from collections.abc import Sequence
from dataclasses import dataclass, field

from .limits import CannotCheck
from .model import KeywordRule

try:        # the guard image has it; the sidecar venv (contract test) does not, and fold() works without it
    import re2
except ImportError:  # pragma: no cover - exercised by the sidecar's contract test
    re2 = None

logger = logging.getLogger(__name__)

_DROP_CHARS = tuple(map(chr, (0x0640, *range(0x064B, 0x0660))))   # = policy_model._DROP
_DROP_TABLE = dict.fromkeys(map(ord, _DROP_CHARS))
_MAX_MATCHES = 20_000       # whole-word hits per text: enforced more -> over_cap; preview more -> capped
_MIN_PHRASE = 2             # policy_model.PHRASE_MIN: a shorter phrase cannot come from the sidecar
# ASCII bytes that are not isalnum() become spaces; bytes of a multi-byte UTF-8 character are all >= 0x80.
_ASCII_SEP = bytes.maketrans(bytes(b for b in range(128) if not chr(b).isalnum()),
                             b" " * sum(1 for b in range(128) if not chr(b).isalnum()))
# Every str.isspace() character (str.split() and the sidecar's \s): none is above U+3000.
_SPACES = "".join(c for c in map(chr, range(0x3001)) if c.isspace())
_WS_RUN = re2.compile("[" + "".join(f"\\x{{{ord(c):x}}}" for c in _SPACES) + "]{2,}") if re2 is not None else None


# ------------------------------------------------------------------ folding

def _fold1(text: str) -> str:
    """fold_phrase before its white-space step: NFKC, casefold, the dropped marks removed (whole-string C calls)."""
    if text.isascii():
        return text.lower()                    # NFKC leaves ASCII alone; casefold of ASCII is lower()
    s = unicodedata.normalize("NFKC", text).casefold()
    for c in _DROP_CHARS:
        if c in s:
            s = s.replace(c, "")
    return s


def _piece(s: str) -> str:
    return unicodedata.normalize("NFKC", s).casefold().translate(_DROP_TABLE)


_BACKWARD: frozenset[str] | None = None


def _backward() -> frozenset[str]:
    """Characters that compose with the character before them (the second of a canonical pair, Hangul V and T)."""
    global _BACKWARD
    if _BACKWARD is None:
        out = set(map(chr, range(0x1161, 0x1176))) | set(map(chr, range(0x11A8, 0x11C3)))
        for cp in range(0x30000):              # every canonical decomposition is below U+2FA1E
            d = unicodedata.decomposition(chr(cp))
            if d and d[0] != "<":
                parts = d.split()
                if len(parts) == 2:
                    a, b = chr(int(parts[0], 16)), chr(int(parts[1], 16))
                    if unicodedata.normalize("NFC", a + b) == chr(cp):
                        out.add(b)
        _BACKWARD = frozenset(out)
    return _BACKWARD


_INFO: dict[str, tuple[str, bool]] = {}
_INFO_MAX = 65_536


def _info(c: str) -> tuple[str, bool]:
    """(c folded alone, True when no normalisation joins c to the character before it). NFKC of a text is the
    NFKC of its pieces cut before every such character (UAX #15), and casefold and the drop go character by
    character, so the text folds piece by piece."""
    v = _INFO.get(c)
    if v is None:
        d = unicodedata.normalize("NFKD", c)
        v = (_piece(c), unicodedata.combining(d[0]) == 0 and d[0] not in _backward())
        if len(_INFO) < _INFO_MAX:
            _INFO[c] = v
    return v


class _Mapper:
    """Positions in the folded text -> positions in the original (fold(), and one piece of a text with a hit)."""

    def __init__(self, text: str, s1: str):
        # folded -> s1 (the text before the white-space step): a run of 2+ spaces is one, the leading run goes
        lead = len(s1) - len(s1.lstrip())
        self._from, self._shift = [0], [lead]
        end = len(s1.rstrip())
        for s, e in _ws_runs(s1):
            if s <= lead or e > end:          # the leading or trailing run: not in the folded text
                continue
            removed = self._shift[-1]
            self._from.append(s - removed + 1)
            self._shift.append(removed + e - s - 1)
        # s1 -> original: the characters that do not fold to exactly one character alone, in pieces
        self._f1s: list[int] = []
        self._units: list[tuple[int, int, int, int]] = []       # (s1 start, s1 end, original start, original end)
        infos = {c: _info(c) for c in set(text)}
        odd = [c for c, (f, b) in infos.items() if not b or len(f) != 1]
        if not odd:
            return
        spans: list[list[int]] = []
        for i in sorted(i for c in odd for i in _positions(text, c)):
            if infos[text[i]][1]:
                spans.append([i, i + 1])
            elif spans and spans[-1][1] == i:
                spans[-1][1] = i + 1
            else:                              # joins the character before it, a plain one
                spans.append([max(i - 1, 0), i + 1])
        shift = 0
        for a, b in spans:
            n = len(infos[text[a]][0] if b - a == 1 else _piece(text[a:b]))
            self._f1s.append(a + shift)
            self._units.append((a + shift, a + shift + n, a, b))
            shift += n - (b - a)

    def span(self, p: int) -> tuple[int, int]:
        """Where folded character p came from: [start, end) in the original."""
        q = p + self._shift[bisect_right(self._from, p) - 1]
        k = bisect_right(self._f1s, q) - 1
        if k < 0:
            return q, q + 1
        f1s, f1e, a, b = self._units[k]
        if q < f1e:
            return a, b
        o = q - f1e + b
        return o, o + 1


def _positions(text: str, c: str):
    i = text.find(c)
    while i >= 0:
        yield i
        i = text.find(c, i + 1)


def _ws_runs(s1: str) -> list[tuple[int, int]]:
    """Runs of two or more white-space characters in s1 (with re2), else found character by character."""
    if re2 is not None:
        return [m.span() for m in _WS_RUN.finditer(s1)]
    out, i, n = [], 0, len(s1)
    while i < n:
        if s1[i].isspace():
            j = i
            while j < n and s1[j].isspace():
                j += 1
            if j - i >= 2:
                out.append((i, j))
            i = j
        else:
            i += 1
    return out


_PIECE = 2048


class _Pieces:
    """Where in the folded text each ~2 KB piece of a text starts, so a hit is mapped back with a _Mapper over its
    own piece or two, not over the whole text. Pieces are cut before a character that nothing joins to the one
    before it (_info), so the text folds piece by piece; folded words cut by a piece end are joined back."""

    def __init__(self, text: str):
        n = len(text)
        self._text = text
        self._cuts = [0]
        i = _PIECE
        while i < n:
            while i < n and not _info(text[i])[1]:
                i += 1
            if i >= n:
                break
            self._cuts.append(i)
            i += _PIECE
        self._cuts.append(n)
        self._mappers: dict[tuple[int, int], _Mapper] = {}
        self._fstart: list[int] = []          # folded index of each piece's first folded character
        self._piece: list[int] = []           # ... and that piece's number
        fpos, open_word = 0, False            # folded length so far; it ends inside a word
        for k in range(len(self._cuts) - 1):
            s1 = _fold1(text[self._cuts[k]:self._cuts[k + 1]])
            if not s1:
                continue                      # only dropped marks
            words = s1.split()
            if not words:
                open_word = False
                continue
            start = fpos if (open_word and not s1[0].isspace()) or fpos == 0 else fpos + 1
            self._fstart.append(start)
            self._piece.append(k)
            fpos = start + sum(map(len, words)) + len(words) - 1
            open_word = not s1[-1].isspace()

    def span(self, fs: int, fe: int) -> tuple[int, int]:
        """The original [start, end) of folded [fs, fe), where folded[fs] and folded[fe - 1] are no space (a phrase
        neither starts nor ends with one; a space between two pieces' words belongs to neither)."""
        j1 = bisect_right(self._fstart, fs) - 1
        j2 = bisect_right(self._fstart, fe - 1) - 1
        m = self._mappers.get((j1, j2))
        if m is None:                         # several hits in one piece share its mapper
            part = self._text[self._cuts[self._piece[j1]]:self._cuts[self._piece[j2] + 1]]
            m = self._mappers[(j1, j2)] = _Mapper(part, _fold1(part))
        a0, f0 = self._cuts[self._piece[j1]], self._fstart[j1]
        return a0 + m.span(fs - f0)[0], a0 + m.span(fe - 1 - f0)[1]


def fold(text: str) -> tuple[str, list[int]]:
    """fold_phrase(text), and for each folded character the index in text it came from."""
    s1 = _fold1(text)
    folded = " ".join(s1.split())
    m = _Mapper(text, s1)
    return folded, [m.span(p)[0] for p in range(len(folded))]


# ------------------------------------------------------------------ the compiled rules

def _words(s: str) -> list[str]:
    """The maximal runs of isalnum() characters of s."""
    out, cur = [], []
    for c in s:
        if c.isalnum():
            cur.append(c)
        elif cur:
            out.append("".join(cur))
            cur = []
    if cur:
        out.append("".join(cur))
    return out


@dataclass(frozen=True)
class _Phrase:
    text: str
    words: tuple[bytes, ...]       # UTF-8, as _text_words gives them
    rules: tuple[str, ...]         # ids of the rules holding it, policy order
    enforced: bool                 # a rule holding it is enforced: its hits count toward over_cap


@dataclass(frozen=True)
class KeywordSet:
    """One policy version's keyword rules, indexed (compile_keywords)."""
    rules: tuple[KeywordRule, ...]
    by_word: dict[bytes, tuple[_Phrase, ...]] = field(repr=False, compare=False)    # longest word -> phrases
    no_word: tuple[_Phrase, ...] = field(default=(), repr=False, compare=False)      # punctuation only
    words: frozenset[bytes] = field(default=frozenset(), repr=False, compare=False)  # by_word's keys
    has_enforced: bool = field(default=False, compare=False)                           # any enforced phrase


def compile_keywords(rules: Sequence[KeywordRule]) -> KeywordSet | None:
    """The index scan_keywords reads, built once per policy version; None when no rule has a usable phrase.
    Phrases come folded from the sidecar; a phrase shorter than 2 characters is skipped (never sent by it)."""
    owners: dict[str, list[str]] = {}
    enforced: set[str] = set()
    skipped = 0
    for r in rules:
        for p in r.phrases:
            p = p.strip(" ") if isinstance(p, str) else ""
            if len(p) < _MIN_PHRASE:
                skipped += 1
                continue
            ids = owners.setdefault(p, [])
            if r.id not in ids:
                ids.append(r.id)
            if r.mode != "preview":
                enforced.add(p)
    if skipped:
        logger.warning("keywords: %d phrases skipped (shorter than %d characters)", skipped, _MIN_PHRASE)
    if not owners:
        return None
    by_word: dict[bytes, list[_Phrase]] = {}
    no_word: list[_Phrase] = []
    for p, ids in owners.items():
        ws = tuple(dict.fromkeys(w.encode("utf-8") for w in _words(p)))
        ph = _Phrase(p, ws, tuple(ids), p in enforced)
        if ws:
            by_word.setdefault(max(ws, key=len), []).append(ph)
        else:
            no_word.append(ph)
    _backward()                                # once, here, rather than in the first request with a hit
    return KeywordSet(tuple(rules), {w: tuple(v) for w, v in by_word.items()}, tuple(no_word), frozenset(by_word),
                      bool(enforced))


# ------------------------------------------------------------------ the scan

def _text_words(folded: str, sc) -> set[bytes]:
    """The words (maximal isalnum() runs) of a folded text, UTF-8: bytes calls for ASCII, str calls per token."""
    toks = set(folded.encode("utf-8").translate(_ASCII_SEP).split())
    if folded.isascii():
        return toks
    words: set[bytes] = set()
    for t in toks:
        if t.isascii():
            words.add(t)
            continue
        sc.tick()
        s = t.decode("utf-8")
        if s.isalnum():
            words.add(t)
        else:
            words.update(w.encode("utf-8") for w in _words(s))
    return words


class _PreviewSpent(Exception):
    """The preview time reserve is reached inside a preview phrase's search."""


def _whole(folded: str, p: str, sc, preview: bool = False):
    """Every place p stands as whole words in folded (no isalnum() neighbour), in order. Every occurrence looked
    at ticks the deadline, a whole word or not; for a preview phrase every 256th also checks the preview time
    reserve (raises _PreviewSpent)."""
    n, k = len(folded), len(p)
    i = folded.find(p)
    looked = 0
    while i >= 0:
        e = i + k
        if (i == 0 or not folded[i - 1].isalnum()) and (e == n or not folded[e].isalnum()):
            yield i
        sc.tick()
        looked += 1
        if preview and not looked & 255 and sc.preview_spent():
            raise _PreviewSpent
        i = folded.find(p, i + 1)


def scan_keywords(sc, ks: KeywordSet) -> None:
    """Adds one near_certain "custom_rule" hit per rule found in sc.text (its first place in the text). Each phrase
    whose words are all in the text is looked for, the enforced ones first, and its whole-word hits are counted:
    past 20,000 hits of enforced rules -> CannotCheck("over_cap"); past 20,000 hits of preview rules the remaining
    preview phrases are not looked for and sc.capped gets "keyword". A hit's masked text is the phrase as written
    there, its value id rule id + phrase.
    Past the preview time reserve (sc.preview_spent(): less than a quarter of the guard's budget left) the
    remaining preview phrases are not looked for either, and sc.capped gets "keyword": a preview rule never
    changes the request (§11), so its work must never be what makes the request cannot_check."""
    text = sc.text
    if not ks.has_enforced and sc.preview_spent():
        sc.capped.add("keyword")                       # preview rules only, and no time left for them
        return
    s1 = _fold1(text)
    folded = " ".join(s1.split())
    if len(folded) < _MIN_PHRASE:
        return
    words = _text_words(folded, sc)
    cands = list(ks.no_word)
    for w in words & ks.words:
        cands.extend(ph for ph in ks.by_word[w] if all(x in words for x in ph.words))
    if not cands:
        return
    cands.sort(key=lambda ph: not ph.enforced)       # enforced first: only their hits can stop the request
    counted = {True: 0, False: 0}                      # whole-word hits of enforced / preview phrases
    first: dict[str, tuple[int, int, str]] = {}        # rule id -> (start, -length, phrase), the earliest
    for ph in cands:
        sc.check_deadline()
        # only preview phrases are left once one is reached (enforced first)
        if not ph.enforced and (counted[False] > _MAX_MATCHES or sc.preview_spent()):
            sc.capped.add("keyword")
            break
        try:
            for n, i in enumerate(_whole(folded, ph.text, sc, preview=not ph.enforced)):
                if n == 0:
                    key = (i, -len(ph.text), ph.text)
                    for rid in ph.rules:
                        if rid not in first or key < first[rid]:
                            first[rid] = key
                counted[ph.enforced] += 1
                if counted[ph.enforced] > _MAX_MATCHES:
                    if ph.enforced:
                        raise CannotCheck("over_cap")
                    sc.capped.add("keyword")
                    break
        except _PreviewSpent:
            sc.capped.add("keyword")
            break
    if not first:
        return
    pieces = _Pieces(text)
    for rid, (i, neg, p) in sorted(first.items(), key=lambda kv: kv[1]):
        sc.tick()
        a, b = pieces.span(i, i - neg)
        sc.add("keyword", "near_certain", "custom_rule", a, b, mid=" ".join(text[a:b].split()), val=rid + p, rule=rid)
