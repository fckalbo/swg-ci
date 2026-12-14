"""The data library: Maghreb and French bank and identifier formats, their context words and their scan.

Official-source rule: a format is near_certain (it blocks) only when its check key comes from an
official text AND a second check holds besides the key (for example the written layout, an account
label or a known fixed code), because a two-digit key alone lets about 1 random number in 100 through. The
comment of every near_certain format writes out the document, the section and the URL, and says
when a second check rests on observed rather than published evidence. A format with no official key
text is at most likely (recorded), and nothing here claims a key check for it. Every format, its
status, its sources and what would upgrade it: docs/product/ai-guard-data-library-sources.md.

All regexes are RE2 (no lookaround): word and number boundaries are checked in code. Caps raise
CannotCheck("over_cap"); there is never a partial result. This module imports neither detect nor
pipeline: scan_library() gets the detect._Scan of one text and adds hits, spans and claims to it.
"""
from bisect import bisect_left, bisect_right

import re2
from dlp_patterns import dz_rib_key_valid, fr_rib_key_valid, siren_valid, siret_valid

from .limits import CannotCheck

_WINDOW = 40                 # a context word counts when it lies wholly within this many characters
_MAX_WORDS = 20_000          # whole-word matches of one word kind per text
_MAX_CANDIDATES = 200_000    # number candidates per text; the time budget is the real bound

# ------------------------------------------------------------------ context words

# Latin entries are RE2 fragments, case-insensitive; a space matches \s+ and ' matches ' or ’.
# Arabic entries are plain words, built by _ar_word(). Later formats add kinds to this table.
_WORDS: dict[str, tuple[str, ...]] = {
    "account": (
        "rib", "rip", r"relev[ée]s? d'identit[ée]", "comptes?", "ccp", "iban", r"coordonn[ée]es bancaires",
        "account", "acct", "bank details",
        "حساب",
    ),
    # The dz_ccp rule only; "ccp" also stays in "account" above, the two kinds are independent.
    "ccp": (
        "ccp", r"compte courant postal", r"compte postal",
        "postal account",
        "الحساب البريدي", "الحساب الجاري البريدي", "بريد الجزائر",
    ),
    # Identifier words (Task 7). A kind may also list case-sensitive Latin entries in _WORDS_CS.
    "company": (
        "siren", "siret", "rcs", "immatriculation",
        "company number", "company registration",
    ),
    "ice": (r"identifiant commun de l'entreprise", "التعريف الموحد للمقاولة", "المعرف الموحد"),
    "if": ("identifiant fiscal", "التعريف الضريبي", "المعرف الضريبي"),
    "rc": (r"registre d[eu] commerce", "commercial register", "السجل التجاري"),
    "mf": ("matricule fiscal", "identifiant fiscal", "tax id", "المعرف الجبائي", "الرقم الجبائي"),
    "cnss": ("cnss", r"caisse nationale de s[ée]curit[ée] sociale", "الضمان الاجتماعي"),
    "cin": (
        "cin", "cnie", r"c\.i\.n", "carte nationale", r"carte d'identit[ée]",
        "national id", "id card", "identity card",
        "البطاقة الوطنية", "بطاقة التعريف",
    ),
    # Task 8, strong bank-card words of the Algerian local cards: enough on their own. Generic carte,
    # card and بطاقة are not here: a loyalty, SIM or gift card is not a payment card.
    "local_card": (
        "cib", "e?dd?ahabiy?a", "cartes? bancaires?", "carte de paiement", "carte interbancaire",
        "bank card", "debit card", "payment card",
        "البطاقة الذهبية", "بطاقة ذهبية", "بطاقة بنكية", "البطاقة البنكية", "بطاقة مصرفية", "بطاقة الدفع",
    ),
    # Weak card-detail words: they count only when the detail itself follows (an expiry date or a
    # 3-4 digit code, see detect._local_card_words_near and _detail_follows). "expir" may continue (expiry), see _OPEN_RIGHT.
    "card_detail": ("exp", "expir", "cvv", "cvc"),
    # Non-payment card labels: a weak detail word does not count when one of these is near.
    "non_pay": (
        r"cartes? (?:de )?fid[ée]lit[ée]", r"cartes?(?:-|\s)cadeaux?", "cartes? sim", "gift cards?", "loyalty cards?",
        "بطاقة الوفاء", "بطاقة هدية", "بطاقة الولاء",
    ),
    "other": (
        "commandes?", "factures?", r"r[ée]f[ée]rences?", r"r[ée]f", "suivi", "colis", "transactions?",
        "tickets?", "contrats?",
        "orders?", "invoices?", "tracking", "parcels?", "shipments?", "contracts?",
        "طلب", "طلبية", "فاتورة", "مرجع", "تتبع", "طرد", "معاملة",
    ),
}

# Case-sensitive Latin words (RE2 fragments, matched as written): "IF" is a word, "if" is not.
_WORDS_CS: dict[str, tuple[str, ...]] = {"ice": ("ICE",), "if": ("IF",), "rc": ("RC",), "mf": ("MF",)}

_MARKS = r"[\x{0640}\x{064B}-\x{0652}]*"     # tatweel and harakat, allowed between Arabic letters
_AR_PREFIX = ("وال", "بال", "فال", "لل", "ال", "و", "ف", "ب", "ل")
_AR_SUFFIX = ("ي", "ك", "ه", "ها", "نا", "كم", "هم")


def _ar(word: str) -> str:
    """An Arabic word whose letters may carry tatweel or harakat between them."""
    return _MARKS.join(word)


def _any(words) -> str:
    return "(?:" + "|".join(_ar(w) for w in words) + ")"


def _ar_word(word: str) -> str:
    """One Arabic word with an optional prefix (وال، بال، فال، لل، ال، و، ف، ب، ل), an optional plural
    ات and an optional possessive (ي، ك، ه، ها، نا، كم، هم). A phrase takes the prefix on its first word
    only (بالبطاقة الذهبية) and no other affix."""
    prefix = f"(?:{_any(_AR_PREFIX)}{_MARKS})?"
    if " " in word:
        return prefix + r"\s+".join(_ar(w) for w in word.split())
    return (f"{prefix}{_ar(word)}"
            f"(?:{_MARKS}{_ar('ات')})?(?:{_MARKS}{_any(_AR_SUFFIX)})?")


def _is_arabic(s: str) -> bool:
    return any("\u0600" <= c <= "\u06ff" for c in s)


def _latin(entry: str) -> str:
    return "(?i:" + entry.replace(" ", r"\s+").replace("'", "['’]") + ")"


def _compile(entries, cs=()):
    # Leftmost-longest: "طلبية" is not cut to "طلب", nor "حسابها" to "حسابه", whatever the list order.
    opts = re2.Options()
    opts.longest_match = True
    parts = [_ar_word(e) if _is_arabic(e) else _latin(e) for e in entries] + list(cs)
    return re2.compile("|".join(parts), opts)


_WORD_RX = {kind: _compile(entries, _WORDS_CS.get(kind, ())) for kind, entries in _WORDS.items()}


def _is_mark(c: str) -> bool:
    return c == "\u0640" or "\u064b" <= c <= "\u0652"


def _is_ar_letter(c: str) -> bool:
    return "\u0621" <= c <= "\u064a"


_OPEN_RIGHT = {"card_detail": "expir"}     # a kind's word that may run on into more letters (expiry)


def _whole_word(text: str, s: int, e: int, open_right: bool = False) -> bool:
    """A Latin word touches no letter on either side (open_right: none on the left only, for "expir",
    which may run on into expire, expiry). An Arabic word touches no other Arabic letter
    (U+0621-U+064A), looking through tatweel and harakat: كحساب and حسابية are not حساب."""
    n = len(text)
    if not _is_arabic(text[s]):
        return not ((s > 0 and text[s - 1].isalpha()) or (not open_right and e < n and text[e].isalpha()))
    i = s - 1
    while i >= 0 and _is_mark(text[i]):
        i -= 1
    j = e
    while j < n and _is_mark(text[j]):
        j += 1
    return not ((i >= 0 and _is_ar_letter(text[i])) or (j < n and _is_ar_letter(text[j])))


# On a tie the order or reference word wins: a nearer one always beats an account word (Call 1).
_LABEL_KINDS = ("other", "account")


class Words:
    """The context words of one text. Each kind is matched once, on first use; lookups bisect.
    check_deadline: the scan's deadline check (detect._Scan.check_deadline), called every 256 matches.
    spans: the scan's match spans (detect._Scan.match_spans), the same as finditer's; finditer when None."""

    def __init__(self, text: str, check_deadline=None, spans=None) -> None:
        self.text = text
        self._check_deadline = check_deadline
        self._spans = spans if spans is not None else (lambda rx: (m.span() for m in rx.finditer(text)))
        self._found: dict[str, tuple[list[int], list[int]]] = {}

    def _of(self, kind: str) -> tuple[list[int], list[int]]:
        """(starts, ends) of the whole words of `kind`. One finditer gives non-overlapping matches in
        order, so both lists are sorted. The cap counts whole words only, as Plan 1's caps count what
        passed their boundary check: "expect(" or "SERVICE" repeated over a log is no "exp" or "ICE"
        (M1). The deadline bounds the matches the whole-word rule rejects."""
        got = self._found.get(kind)
        if got is None:
            starts: list[int] = []
            ends: list[int] = []
            check = self._check_deadline
            for count, (s, e) in enumerate(self._spans(_WORD_RX[kind]), 1):
                if check is not None and not count & 255:
                    check()
                if _whole_word(self.text, s, e, self.text[s:e].lower() == _OPEN_RIGHT.get(kind)):
                    if len(starts) >= _MAX_WORDS:
                        raise CannotCheck("over_cap")
                    starts.append(s)
                    ends.append(e)
            got = self._found[kind] = (starts, ends)
        return got

    def _before(self, kind: str, a: int) -> int | None:
        """End of the word of `kind` ending nearest a, if it lies wholly within the window before a."""
        starts, ends = self._of(kind)
        i = bisect_right(ends, a) - 1
        return ends[i] if i >= 0 and starts[i] >= a - _WINDOW else None

    def _after(self, kind: str, b: int) -> int | None:
        """Start of the word of `kind` starting nearest b, if it lies wholly within the window after b."""
        starts, ends = self._of(kind)
        i = bisect_left(starts, b)
        return starts[i] if i < len(starts) and ends[i] <= b + _WINDOW else None

    def has(self, kind: str) -> bool:
        """The kind occurs at all in the text (whole word)."""
        return bool(self._of(kind)[0])

    def near(self, kind: str, a: int, b: int) -> bool:
        """A whole word of `kind` within the 40 characters before a or after b."""
        return self._before(kind, a) is not None or self._after(kind, b) is not None

    def within(self, kind: str, lo: int, hi: int) -> list[tuple[int, int]]:
        """The (start, end) of the whole words of `kind` lying wholly within text[lo:hi]."""
        starts, ends = self._of(kind)
        out = []
        for i in range(bisect_left(starts, lo), len(starts)):
            if ends[i] > hi:
                if starts[i] >= hi:
                    break
                continue
            out.append((starts[i], ends[i]))
        return out

    def account_label(self, a: int, b: int) -> bool:
        """The nearest-label rule (Call 1): among account and other words lying wholly within the 40
        characters before a, the one ending nearest a decides; if there is none, the one starting
        nearest b within the 40 after decides. True when that word is an account word."""
        best, kind = -1, None
        for k in _LABEL_KINDS:
            end = self._before(k, a)
            if end is not None and end > best:
                best, kind = end, k
        if kind is None:
            best = len(self.text) + 1
            for k in _LABEL_KINDS:
                start = self._after(k, b)
                if start is not None and start < best:
                    best, kind = start, k
        return kind == "account"


# ------------------------------------------------------------------ numbers

LAYOUT_SEP = r"[ \t\x{a0}.\-/|;]{1,16}"       # between RIB groups, on one line
KEY_SEP = r"(?:" + LAYOUT_SEP + r"|[ \t\x{a0}]*(?i:cl[ée](?:\s+rib)?|key|مفتاح)[ \t\x{a0}]*:?[ \t\x{a0}]*)"   # before the key

_GAP = " \xa0.-"       # separators inside one number, as in detect (up to three between two digits)


def _whole_number(text: str, a: int, b: int) -> bool:
    """text[a:b] is the whole number: no digit within 3 separator characters (space, NBSP, '.', '-')
    on either side, and no letter glued to either end."""
    n = len(text)
    if (a > 0 and text[a - 1].isalpha()) or (b < n and text[b].isalpha()):
        return False
    i = a - 1
    while i >= a - 3 and i >= 0 and text[i] in _GAP:
        i -= 1
    j = b
    while j < b + 3 and j < n and text[j] in _GAP:
        j += 1
    return not ((i >= 0 and text[i].isdigit()) or (j < n and text[j].isdigit()))


def _glued_only(text: str, a: int, b: int) -> bool:
    """text[a:b] fails the whole-number rule only because a letter is glued to an end (no digit within
    3 separator characters on either side). The reader's joined view does this to a value that ends
    one string ("...38" + "auto") or starts the next. The digit walk repeats _whole_number's, which
    stays inline because it runs on every candidate."""
    n = len(text)
    if not ((a > 0 and text[a - 1].isalpha()) or (b < n and text[b].isalpha())):
        return False
    i = a - 1
    while i >= a - 3 and i >= 0 and text[i] in _GAP:
        i -= 1
    j = b
    while j < b + 3 and j < n and text[j] in _GAP:
        j += 1
    return not ((i >= 0 and text[i].isdigit()) or (j < n and text[j].isdigit()))


def _ascii_digits(s: str) -> str:
    return "".join(c for c in s if "0" <= c <= "9")


# ------------------------------------------------------------------ Algeria: RIB and Algérie Poste RIP
#
# 20 digits: bank 3, agency 5, account 10, key 2. The key is 97 - ((agency || account) x 100 mod 97);
# the bank code is not in the key (dz_rib_key_valid in the shared patterns module). Sources:
# - Banque d'Algérie, Instruction n°06-2004 portant identification bancaire, 02 Aug 2004, arts. 3-5
#   (20 digits = bank 3, agency 5, account 10, key 2; key by "la méthode Modulo 97"):
#   https://www.bank-of-algeria.dz/stoodroa/2021/03/instruction062004.pdf
# - Banque d'Algérie, Instruction n°62-94 portant « identification bancaire », 28 Sep 1994,
#   Appendice I-a (the Modulo 97 method; the bank code is not in the key):
#   https://www.bank-of-algeria.dz/stoodroa/2021/03/instruction6294.pdf
# The 2004 annex is not in the published PDF, so the 1994 method is applied to the 2004 layout.
# Second check, besides the key: the written layout (3-5-10-2) when it is not a row of a table of other
# numbers, an account label (nearest-label rule), the Algérie Poste prefix 00799999 (bank 007, agency
# 99999; ruling R54, a fixed code observed consistently, not published by Algérie Poste), or the DZ
# IBAN around it (detect._scan_iban). A zero bank code (000) or agency code (00000) is never read as a RIB.

_DZ_LAYOUT = re2.compile(r"[0-9]{3}" + LAYOUT_SEP + r"[0-9]{5}" + LAYOUT_SEP + r"[0-9]{10}" + KEY_SEP + r"[0-9]{2}")
# One block of 20 digits, or 20 digits in groups of 4 (Call 2: never phone or amount groupings).
_DZ_BLOCK = re2.compile(r"[0-9]{4}(?:[ \x{a0}.\-]{0,3}[0-9]{4}){4}")
_RIP_PREFIX = "00799999"


def dz_bban_detector(bban: str) -> str | None:
    """The detector name ("dz_rip" or "dz_rib") when the 20 digits pass the key and hold no zero bank or
    agency code, else None. detect also calls it on the body of a 24-character DZ IBAN."""
    if bban[:3] == "000" or bban[3:8] == "00000" or not dz_rib_key_valid(bban):
        return None
    return "dz_rip" if bban.startswith(_RIP_PREFIX) else "dz_rib"


def _dz_value(m) -> tuple[str, str | None]:
    v = _ascii_digits(m.group())
    return v, dz_bban_detector(v)


def _fr_value(m) -> tuple[str, str | None]:
    """The 23 characters of a French RIB match (upper-cased) and "fr_rib" when the key holds. A layout
    match is read from its four groups (the key text between the last two is dropped); a block or a
    run of groups of 4 holds only the value and its separators."""
    if m.lastindex:
        v = "".join(m.groups()).upper()
    else:
        v = "".join(c for c in m.group() if c.isalnum()).upper()
    if sum(c.isalpha() for c in v[10:21]) > 2:
        # Precision rule, from observed account formats, not from a published text: an account group
        # holds at most 2 letters (the SWIFT example 0500013M026 has one). Without it any 11-letter
        # word, a town in a commune table, reads as an account and passes the key about 1 time in 97.
        return v, None
    return v, "fr_rib" if fr_rib_key_valid(v) else None


def _matches(sc, rx, seen: list[int], value=_dz_value, glued_claim: bool = False):
    """(a, b, value, detector or None) for each whole-number match of rx that overlaps no claimed
    span. seen[0] counts the candidates of every pass against the cap. glued_claim (the DZ and FR
    passes, which check a key): a match whose key holds and whose only flaw is a letter glued to an end
    is claimed with no hit, so the card, NIR, table and grouped-shape rules never read its digits (I2).
    value reads the match's text (_Span), or its text and groups (_Groups) for a pattern with groups."""
    text = sc.text
    found = ((g[0][0], g[0][1], _Groups(text, g)) for g in sc.zone_spans(rx, groups=True)) if rx.groups else \
        ((a, b, None) for a, b in sc.zone_spans(rx))
    for a, b, m in found:
        seen[0] += 1
        if seen[0] > _MAX_CANDIDATES:
            raise CannotCheck("over_cap")
        sc.tick()
        if _whole_number(text, a, b):
            if not sc.in_claimed(a, b):
                yield (a, b, *value(m if m is not None else _Span(text, a, b)))
        elif (glued_claim and _glued_only(text, a, b) and not sc.in_claimed(a, b)
              and value(m if m is not None else _Span(text, a, b))[1] is not None):
            sc.claim(a, b)


# A row of a table of other numbers: an id (1-4 digits), a postcode (4-6), a phone (9-11) and a
# quantity (1-3), as a customer table holds them. The DZ layout is the 3-5-10-2 case of it, so a table
# whose first and last columns vary in width still has neighbours of this shape where few are layouts.
_TABLE_ROW = re2.compile(r"[0-9]{1,4}" + LAYOUT_SEP + r"[0-9]{4,6}" + LAYOUT_SEP + r"[0-9]{9,11}" + LAYOUT_SEP + r"[0-9]{1,3}")


def _holds_a_table_row(line: str) -> bool:
    """The line holds a whole-number _TABLE_ROW that is not a DZ RIB layout passing its key."""
    for m in _TABLE_ROW.finditer(line):
        if not _whole_number(line, m.start(), m.end()):
            continue
        if _DZ_LAYOUT.fullmatch(m.group()) and dz_bban_detector(_ascii_digits(m.group())):
            continue                                   # a real RIB row: a column of RIBs is no table
        return True
    return False


def _in_a_table(sc, layouts) -> list[bool]:
    """layouts: the matches of ONE format's layout (the DZ or the FR layout), each (a, b, value,
    detector or None). For each passing one: the nearest non-blank line above or below holds a layout
    of that same format that fails (key, DZ bank 000 or agency 00000), or a row of other numbers
    (_TABLE_ROW, not a passing DZ RIB). The rows are then a table of other numbers (an id, a postcode,
    a phone...), and the layout is no second check (controller rulings on Task 4 and the final review,
    as R36 for cards). A column of real RIBs passes on every row. Lines come from detect's newline
    index, the same lookup as its table check; each line is looked at once. One tick per layout: a
    column of tens of thousands of real RIBs stops at the deadline here too."""
    flags = [False] * len(layouts)
    failing = {sc.line_of(p) for a, b, _, det in layouts if det is None for p in (a, b - 1)}
    near: dict[int, tuple[int | None, int | None]] = {}
    row: dict[int, bool] = {}

    def table_row(k: int | None) -> bool:
        if k is None:
            return False
        got = row.get(k)
        if got is None:
            got = row[k] = k in failing or _holds_a_table_row(sc.line(k))
        return got

    for i, (a, b, _, det) in enumerate(layouts):
        sc.tick()
        if det is None:
            continue
        top, bottom = sc.line_of(a), sc.line_of(b - 1)
        for k in (top, bottom):
            if k not in near:
                near[k] = sc.filled_neighbours(k)
        flags[i] = table_row(near[top][0]) or table_row(near[bottom][1])
    return flags


# ------------------------------------------------------------------ France: RIB
#
# 23 characters: bank 5, branch 5, account 11 ([0-9A-Za-z], upper-cased for the key; at most 2 letters,
# an observed limit, see _fr_value), key 2 (5-5-11-2).
# The key is 97 - ((bank || branch || account, letters mapped by table) x 100 mod 97)
# (fr_rib_key_valid in the shared patterns module). Sources:
# - DGFiP, Cahier des Charges TIPSEPA et Talon 2 lignes, v1.4 of 19/11/2019, section C.3 "Modalité de
#   calcul des clés", p.32/67, CLE 4 (clé RIB):
#   http://web.archive.org/web/20250917083928/https://www.collectivites-locales.gouv.fr/files/migration/vd_cc_tip_sepa_et_talon_v1.4_.pdf
# - CFONB, « Le nouveau Relevé d'Identité Bancaire », March 2001, section 1 Le RIB (5-5-11-2):
#   http://web.archive.org/web/20221207222322/https://www.cfonb.org/fichiers/20140124103020_8_4_RIB_Le_nouveau_Releve_d_Identite_Bancaire_2001_03.pdf
# No free official list of bank codes exists, so the key alone is not enough. Second check, besides
# the key: the written layout (5-5-11-2) when it is not a row of a table of other numbers, an account
# label (nearest-label rule), or the FR IBAN around it (detect._scan_iban). A bare block or a run of
# groups of 4 with the key but no label is likely (recorded).

_FR_LAYOUT = re2.compile(r"([0-9]{5})" + LAYOUT_SEP + r"([0-9]{5})" + LAYOUT_SEP + r"([0-9A-Za-z]{11})" + KEY_SEP + r"([0-9]{2})")
# One block of 23 characters, or 23 digits in groups of 4.
_FR_BLOCK = re2.compile(r"[0-9]{10}[0-9A-Za-z]{11}[0-9]{2}|[0-9]{4}(?:[ \x{a0}.\-]{0,3}[0-9]{4}){4}[ \x{a0}.\-]{0,3}[0-9]{3}")


# ------------------------------------------------------------------ Morocco RIB, Tunisia RIB, Algérie Poste CCP
#
# Warn-only (likely, never near_certain): none of the three checks a key. Morocco's RIB key is S8 and
# names Circ. 8/G/92, which we do not have; there is no BCT text for the Tunisian RIB key and no Algérie
# Poste text for the CCP key. So each needs its layout or a block and an account word (CCP: its own
# word), and is only recorded. Sources and what would upgrade them:
# docs/product/ai-guard-data-library-sources.md. Because they are never near_certain, the table-neighbour
# rule does not apply to them.

_MA_LAYOUT = re2.compile(r"[0-9]{3}" + LAYOUT_SEP + r"[0-9]{3}" + LAYOUT_SEP + r"[0-9]{16}" + KEY_SEP + r"[0-9]{2}")
_MA_BLOCK = re2.compile(r"[0-9]{4}(?:[ \x{a0}.\-]{0,3}[0-9]{4}){5}")        # one block of 24, or groups of 4
_TN_LAYOUT = re2.compile(r"[0-9]{2}" + LAYOUT_SEP + r"[0-9]{3}" + LAYOUT_SEP + r"[0-9]{13}" + KEY_SEP + r"[0-9]{2}")
_CCP = re2.compile(                    # key word or one space: 1-10 digits; "/" or "-": at least 4, so dd/mm and dd-mm dates never match
    r"[0-9]{1,10}(?:[ \t\x{a0}]*(?i:cl[ée]|key|مفتاح)[ \t\x{a0}]*:?[ \t\x{a0}]*| )[0-9]{2}|[0-9]{4,10}[/\-][0-9]{2}")


def _digits_value(det: str):
    def value(m) -> tuple[str, str | None]:
        return _ascii_digits(m.group()), det
    return value


def _tn_block_value(m) -> tuple[str, str | None]:
    """A 20-digit block or groups of 4 whose DZ key fails (a valid DZ key stays dz_rib/dz_rip)."""
    v = _ascii_digits(m.group())
    return v, None if dz_rib_key_valid(v) else "tn_rib"


def _ccp_glued(text: str, a: int, b: int) -> bool:
    """The candidate sits in a longer d/d or d-d chain (a date, a fraction): "/" or "-" directly beside it,
    with a digit on its far side."""
    n = len(text)
    return ((b + 1 < n and text[b] in "/-" and text[b + 1].isdigit())
            or (a >= 2 and text[a - 1] in "/-" and text[a - 2].isdigit()))


def _ccp_value(m) -> tuple[str, str | None]:
    """The account left-padded to 10 digits, then the 2-digit key."""
    t = m.group()
    key = _ascii_digits(t[-2:])
    acc = _ascii_digits(t[:-2])
    return acc.zfill(10) + key, "dz_ccp"


# Mask: the first `head` and last `tail` characters only.
_MASK_DZ = (3, 4)
_MASK_FR = (5, 4)
_MASK_MA = (3, 4)
_MASK_TN = (2, 4)
_MASK_CCP = (2, 2)


def _found(sc, det: str, near: bool, a: int, b: int, v: str, mask_len: tuple[int, int]) -> None:
    head, tail = mask_len
    mask = v[:head] + "****" + v[-tail:]
    sc.span(a, b, mask)
    sc.claim(a, b)
    sc.add(det, "near_certain" if near else "likely", "bank_account", a, b, mid=mask, val=v)


def scan_library(sc, sure_only: bool = False) -> None:
    """sc is detect._Scan. Every value found gets a span (its mask) and a claim, so its digits never
    feed the card, NIR, table or grouped-shape rules. Candidates overlapping a claimed span (an IBAN
    found first, or an earlier value) are skipped. The layout pass is collected first: whether a row
    is in a table depends on the rows around it.
    sure_only (detect's joined view, which keeps only near_certain hits) skips the passes that find
    only likely hits and whose claims never change a near_certain one. The CCP pass: a CCP is a whole
    number of at most 10 digits and a 2-digit key, so its claim never overlaps a 13-digit card window,
    a 15-digit NIR, a row of four 4-digit groups or a 14-digit SIRET. The identifiers but SIRET, the
    only one that claims (a 14-digit SIRET may also read as a Diners card)."""
    seen = [0]
    if len(sc.text) >= 20:               # the 20- to 24-digit formats cannot fit in less; the CCP pass can
        _scan_long(sc, seen)
    if not sure_only:
        for a, b, v, det in _matches(sc, _CCP, seen, _ccp_value):
            if not _ccp_glued(sc.text, a, b) and sc.words.near("ccp", a, b):
                _found(sc, det, False, a, b, v, _MASK_CCP)
    _scan_ids(sc, seen, claiming_only=sure_only)


def _scan_long(sc, seen: list[int]) -> None:
    layouts = list(_matches(sc, _DZ_LAYOUT, seen, glued_claim=True))
    for (a, b, v, det), table in zip(layouts, _in_a_table(sc, layouts)):
        sc.tick()                        # one per layout, as in _in_a_table
        if det is not None:
            _found(sc, det, not table or det == "dz_rip" or sc.words.account_label(a, b), a, b, v, _MASK_DZ)
    for a, b, v, det in _matches(sc, _DZ_BLOCK, seen, glued_claim=True):
        if det is not None:
            _found(sc, det, det == "dz_rip" or sc.words.account_label(a, b), a, b, v, _MASK_DZ)
    layouts = list(_matches(sc, _FR_LAYOUT, seen, _fr_value, glued_claim=True))
    for (a, b, v, det), table in zip(layouts, _in_a_table(sc, layouts)):
        sc.tick()
        if det is not None:
            _found(sc, det, not table or sc.words.account_label(a, b), a, b, v, _MASK_FR)
    for a, b, v, det in _matches(sc, _FR_BLOCK, seen, _fr_value, glued_claim=True):
        if det is not None:
            _found(sc, det, sc.words.account_label(a, b), a, b, v, _MASK_FR)
    ma = _digits_value("ma_rib")
    for rx in (_MA_LAYOUT, _MA_BLOCK):
        for a, b, v, det in _matches(sc, rx, seen, ma):
            if sc.words.account_label(a, b):
                _found(sc, det, False, a, b, v, _MASK_MA)
    tn = _digits_value("tn_rib")
    for a, b, v, det in _matches(sc, _TN_LAYOUT, seen, tn):
        if sc.words.account_label(a, b):
            _found(sc, det, False, a, b, v, _MASK_TN)
    for a, b, v, det in _matches(sc, _DZ_BLOCK, seen, _tn_block_value):
        if det is not None and sc.words.account_label(a, b):
            _found(sc, det, False, a, b, v, _MASK_TN)


# ------------------------------------------------------------------ identifiers (recorded, never blocked)
#
# SIREN and SIRET: 9 and 14 digits, Luhn (siren_valid, siret_valid; INSEE, see the patterns module).
# Never near_certain (R49): a Luhn check passes 1 random number in 10. The other formats have NO check
# here: ICE, IF, RC, CNSS and the Tunisian CIN are a length and a context word only, and the Moroccan
# CIN is a letter prefix and a length (no DGSN text). tn_mf (7 digits, 3 letters, 3 digits): the key
# letter is unpublished (S10), so it is its shape and the word only. Sources and what would upgrade
# each: docs/product/ai-guard-data-library-sources.md. A run of digits is examined for a format only
# when that format's word kind occurs in the text at all.

_MF_SEP = r"[ \x{a0}./\-]?"
_TN_MF = re2.compile(r"[0-9]{7}" + _MF_SEP + r"[A-Za-z]" + _MF_SEP + r"[A-Za-z]" + _MF_SEP + r"[A-Za-z]" + _MF_SEP + r"[0-9]{3}")
_MA_CIN = re2.compile(r"[A-Z]{1,3}[0-9]{4,7}")


def _plain(det, ok=None):
    def value(m) -> tuple[str, str | None]:
        v = "".join(c for c in m.group() if c.isalnum()).upper()
        return v, det if ok is None or ok(v) else None
    return value


_RUN = re2.compile(r"[0-9]+")
_ISEP = " \xa0.-"                       # the one separator between SIREN and SIRET groups
_SIREN_SHAPES = ((9,), (3, 3, 3))
_SIRET_SHAPES = ((14,), (3, 3, 3, 5), (9, 5))
# (detector, word kind, shapes of digit groups, or a regex, value, reason, claims its digits)
_IDS = (
    ("siret", "company", _SIRET_SHAPES, _plain("siret", siret_valid), "business_id", True),
    ("siren", "company", _SIREN_SHAPES, _plain("siren", siren_valid), "business_id", False),
    ("ma_ice", "ice", ((15,),), _plain("ma_ice"), "business_id", False),
    ("ma_if", "if", ((7,), (8,)), _plain("ma_if"), "business_id", False),
    ("ma_rc", "rc", ((4,), (5,), (6,), (7,)), _plain("ma_rc"), "business_id", False),
    ("tn_mf", "mf", _TN_MF, _plain("tn_mf"), "business_id", False),
    ("ma_cnss", "cnss", ((7,), (8,), (9,)), _plain("ma_cnss"), "national_id", False),
    ("ma_cin", "cin", _MA_CIN, _plain("ma_cin"), "national_id", False),
    ("tn_cin", "cin", ((8,),), _plain("tn_cin"), "national_id", False),
)


class _Runs:
    """The maximal digit runs of 3 to 15 digits of one text, found once. A plain-digit format is one
    whole run (or a few runs one separator apart), so it needs no regex of its own: a regex would also
    yield every piece of a longer run."""

    def __init__(self, sc, seen: list[int]) -> None:
        self.spans: list[tuple[int, int]] = []
        self.by_len: dict[int, list[int]] = {}
        for a, b in sc.zone_spans(_RUN):
            n = b - a
            if 3 <= n <= 15:
                seen[0] += 1
                if seen[0] > _MAX_CANDIDATES:
                    raise CannotCheck("over_cap")
                sc.tick()
                self.by_len.setdefault(n, []).append(len(self.spans))
                self.spans.append((a, b))

    def shaped(self, text: str, shape: tuple[int, ...]):
        """(a, b) of each series of runs with these lengths, one separator character apart."""
        spans = self.spans
        for i in self.by_len.get(shape[0], ()):
            if i + len(shape) > len(spans):
                continue
            ok = True
            for k in range(1, len(shape)):
                (_, e), (s, f) = spans[i + k - 1], spans[i + k]
                if f - s != shape[k] or s - e != 1 or text[e] not in _ISEP:
                    ok = False
                    break
            if ok:
                yield spans[i][0], spans[i + len(shape) - 1][1]


def _scan_ids(sc, seen: list[int], claiming_only: bool = False) -> None:
    runs: list[_Runs] = []
    text = sc.text
    for det, kind, how, value, reason, claims in _IDS:
        if (claiming_only and not claims) or not sc.words.has(kind):
            continue
        if isinstance(how, tuple):
            if not runs:
                runs.append(_Runs(sc, seen))
            cands = ((a, b, *value(_Span(text, a, b))) for shape in how for a, b in runs[0].shaped(text, shape)
                     if _whole_number(text, a, b) and not sc.in_claimed(a, b))
        else:
            cands = _matches(sc, how, seen, value)
        for a, b, v, d in cands:
            if d is None or not sc.words.near(kind, a, b):
                continue
            h = 2 if len(v) >= 10 else 1
            mask = v[:h] + "****" + v[-h:]
            sc.span(a, b, mask)
            if claims:
                sc.claim(a, b)
            sc.add(det, "likely", reason, a, b, mid=mask, val=v)


class _Span:
    """What a value function reads of a match with no groups: its text."""
    __slots__ = ("_t",)
    lastindex = None

    def __init__(self, text: str, a: int, b: int) -> None:
        self._t = text[a:b]

    def group(self) -> str:
        return self._t


class _Groups:
    """What a value function reads of a match with groups (the FR layout), from its spans (detect._spans):
    group(), groups() and lastindex, as a pyre2 match gives them."""
    __slots__ = ("_text", "_spans")

    def __init__(self, text: str, spans) -> None:
        self._text = text
        self._spans = spans

    def group(self) -> str:
        a, b = self._spans[0]
        return self._text[a:b]

    def groups(self) -> tuple[str | None, ...]:
        return tuple(None if a < 0 else self._text[a:b] for a, b in self._spans[1:])

    @property
    def lastindex(self) -> int | None:
        """The group whose end is rightmost, the outer one on a tie; None if none took part."""
        best, end = None, -1
        for g, (_, b) in enumerate(self._spans[1:], 1):
            if end < b:
                best, end = g, b
        return best
