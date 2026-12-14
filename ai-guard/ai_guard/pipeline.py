"""The per-request check: the URL, then the body, then the decision.

Rules, in order (plan Task 9; plan 5 Task 5 for the app's mode and the policy's actions):
1. no app tag -> block, reason untagged.
2. app in block mode -> block, reason app_blocked, nothing read; not in the policy, or another mode than
   check -> allow.
3. the path (unquote) and the query (unquote_plus) are always scanned as one text.
4. no body -> decided on the URL alone.
5. an upload is never "cannot check": multipart is read with truncated=not body_complete (text
   fields checked, file parts counted); any other upload type gets the raw scan when complete,
   else (or when it cannot be decoded or scanned in time) it passes with uploads_skipped = 1.
6. a text body that is not complete -> CannotCheck("over_cap").
7. decode_body -> to_text -> read_universal (read_raw when it returns None) -> normalise -> detect
   -> decide. An empty universal result for a non-empty text body is scanned as one text.
8. the deadline (time_budget_ms) is checked after every stage -> CannotCheck("time_budget").
9. any other exception -> CannotCheck("undecodable"). check_request never raises.
10. decide follows the policy: the app's and the class's actions, its warn_level, the keyword rules
   (compiled once per policy version, scanned in every text), and the app's cannot_check (else the
   policy's). A block found before a CannotCheck still blocks (R28).

Hits are de-duplicated across every text and the URL by (detector, value_id); the first copy is
kept unless a later copy is near_certain and the kept one is not. value_id stays in here. The
reader's joined entries (every string glued with no separator) add only near_certain hits, and
their grouped shapes do not count for R40. A text is scanned once per level (_Run.scan). Past 50 near_certain
hits of one detector in a text only 50 are built; Outcome.capped names those detectors.
Nothing in this module logs a body, a header value or a hit.
"""
from __future__ import annotations

import dataclasses
import logging
import time
from email.message import Message
from urllib.parse import unquote, unquote_plus

from .decide import Decision, decide
from .detect import Hit, _stronger, detect
from .keywords import KeywordSet, compile_keywords
from .limits import CannotCheck, Limits
from .model import AppPolicy, Outcome, Policy, RequestMeta
from .normalise import decode_body, normalise, to_text
from .readers import ReadResult, body_kind, read_raw, read_universal

__all__ = ["AppPolicy", "Outcome", "Policy", "RequestMeta", "check_request", "needs_check", "url_text"]

logger = logging.getLogger(__name__)


def _now_ms() -> float:
    return time.monotonic() * 1000.0


# The preview time reserve: once less than this share of the budget is left, preview keyword phrases are no longer
# looked for (keywords.scan_keywords marks the keyword detector capped). A preview rule never changes the request
# (§11), so preview work must never be what runs a request out of time.
PREVIEW_RESERVE = 0.25


def needs_check(meta: RequestMeta, policy: Policy) -> bool:
    """False when rules 1-2 decide without reading anything (untagged, or app not in check mode: block too)."""
    try:
        if meta.app_id is None:
            return False
        app = policy.apps.get(meta.app_id)
        return app is not None and app.mode == "check"
    except Exception:  # noqa: BLE001 - when in doubt, do the full check
        return True


def url_text(path: str | None) -> str:
    p, sep, q = (path or "").partition("?")
    text = unquote(p)
    if sep:
        text += "?" + unquote_plus(q)
    return text


# One policy version's compiled keyword rules, found by the identity of policy.keywords (the store hands out the
# same Policy until the next pull), else by its content: a new pull with the same rules compiles nothing.
_ks_last: tuple[object, KeywordSet | None] | None = None
_ks_cache: dict[tuple, KeywordSet | None] = {}
_KS_CACHE_MAX = 4


def _keywords_for(policy: Policy) -> KeywordSet | None:
    global _ks_last
    rules = policy.keywords
    if not rules:
        return None
    last = _ks_last
    if last is not None and last[0] is rules:
        return last[1]
    if rules in _ks_cache:
        ks = _ks_cache[rules]
    else:
        ks = compile_keywords(rules)
        if len(_ks_cache) >= _KS_CACHE_MAX:
            _ks_cache.clear()
        _ks_cache[rules] = ks
    _ks_last = (rules, ks)
    return ks


def _cannot_check_action(app: AppPolicy | None, policy: Policy) -> str:
    """The app's cannot_check when it has one, else the policy's."""
    own = app.cannot_check if app is not None else None
    return own if own in ("block", "record") else policy.cannot_check


class _Run:
    def __init__(self, limits: Limits):
        self.start = _now_ms()
        self.deadline_ms = self.start + limits.time_budget_ms
        self.preview_until = (self.start + limits.time_budget_ms * (1.0 - PREVIEW_RESERVE)) / 1000.0   # monotonic s
        self.limits = limits
        self.hits: list[Hit] = []
        self._seen: dict[tuple[str, str], int] = {}
        self.level = "none"
        self.reader_version = "none"
        self.uploads = 0
        self.content_length = 0
        self.app_class = "chat"
        self.app: AppPolicy | None = None
        self.keywords: KeywordSet | None = None
        self.stats: dict = {}          # detect() adds "grouped_shapes": value ids across every text (R40),
                                       # and "sure_capped": detectors past detect._MAX_SURE in a text
        self._scanned: set[tuple[str, str]] = set()          # (level, text) scanned in full
        self._scanned_joined: set[tuple[str, str]] = set()   # (level, text) scanned only as a joined view

    def check_deadline(self) -> None:
        if _now_ms() > self.deadline_ms:
            raise CannotCheck("time_budget")

    def _remaining_ms(self) -> float:
        return max(self.deadline_ms - _now_ms(), 0.0)

    def reader(self, rr: ReadResult) -> None:
        self.level, self.reader_version = rr.level, rr.reader_version
        self.uploads += rr.uploads_skipped

    def scan(self, text: str, level: str, joined: bool = False, joints: tuple[int, ...] = ()) -> None:
        """joined: the reader's joined view (ReadResult.joined). Only its near_certain hits are kept, and
        its grouped shapes stay out of R40: gluing two strings with no separator makes numbers and
        windows nobody wrote ("...38" + "auto"). A near_certain value cut across two strings is still
        found there (G8).
        A text already scanned at this level in this run is skipped: the URL, a string seen twice, a
        joined view equal to one string. A text scanned only as a joined view is scanned again when it
        comes as a string, which keeps its likely hits and shapes.
        joints: where the joined view's strings meet in it (_joints). Every one of them has been scanned
        before it, so detect reads the joined view only around them (detect.detect, joints)."""
        key = (level, text)
        if key in self._scanned or (joined and key in self._scanned_joined):
            return
        (self._scanned_joined if joined else self._scanned).add(key)
        self.check_deadline()
        norm = normalise(text, dataclasses.replace(self.limits, time_budget_ms=int(self._remaining_ms())))
        self.check_deadline()
        stats = {} if joined else self.stats
        for h in detect(norm, level=level, deadline=time.monotonic() + self._remaining_ms() / 1000.0,
                        stats=stats, sure_only=joined, joints=joints if joined else (), keywords=self.keywords,
                        preview_until=self.preview_until):
            if not joined or h.certainty == "near_certain":
                self._add(h)
        if joined and stats.get("sure_capped"):
            self.stats.setdefault("sure_capped", set()).update(stats["sure_capped"])
        self.check_deadline()

    def scan_read(self, rr: ReadResult) -> None:
        for i, t in enumerate(rr.texts):
            joined = i in rr.joined
            self.scan(t, rr.level, joined=joined, joints=_joints(rr.texts, i) if joined else ())

    def _add(self, h: Hit) -> None:
        key = (h.detector, h.value_id)
        i = self._seen.get(key)
        if i is None:
            self._seen[key] = len(self.hits)
            self.hits.append(h)
        elif _stronger(h, self.hits[i]):
            self.hits[i] = h

    def final_hits(self) -> list[Hit]:
        # A grouped card kept from the joined view is itself one of the request's grouped numbers (its
        # shape was left out with the rest of that view's).
        shapes = self.stats.get("grouped_shapes", set()) | {
            h.value_id for h in self.hits if h.detector == "card" and h.via == "grouped"}
        return _tables_are_not_cards(self.hits, len(shapes))

    def outcome(self, decision: Decision, checked: bool = True) -> Outcome:
        return Outcome(decision=decision, level=self.level, uploads_skipped=self.uploads,
                       latency_ms=int(max(_now_ms() - self.start, 0.0)), hits=tuple(decision.hits),
                       content_length=self.content_length, app_class=self.app_class,
                       reader_version=self.reader_version, checked=checked,
                       capped=frozenset(self.stats.get("sure_capped", ())))


def _joints(texts: tuple[str, ...], i: int) -> tuple[int, ...]:
    """Where the strings of the joined entry texts[i] meet in it. Its strings are the entries right before
    it whose lengths add up to its own, checked by joining them; () (scan it whole) if they do not."""
    joined, k, total = texts[i], i, 0
    while k > 0 and total < len(joined):
        k -= 1
        total += len(texts[k])
    if total != len(joined) or "".join(texts[k:i]) != joined:
        return ()
    out, at = [], 0
    for t in texts[k:i - 1]:
        at += len(t)
        out.append(at)
    return tuple(out)


def _tables_are_not_cards(hits: list[Hit], grouped_shapes: int = 0) -> list[Hit]:
    """R36/R40: a request that holds two or more distinct grouped-shaped digit runs (card groupings,
    whether or not they pass Luhn and brand, counted across all its texts) is a table or a list of
    numbers, not a pasted card: grouping alone is evidence for none of them, so every card that was
    near_certain only through its grouping becomes likely (recorded, not blocked). A card with a
    card word or expiry is never downgraded."""
    grouped = {h.value_id for h in hits if h.detector == "card" and h.certainty == "near_certain" and h.via == "grouped"}
    if not grouped or (len(grouped) < 2 and grouped_shapes < 2):
        return hits
    return [dataclasses.replace(h, certainty="likely") if h.value_id in grouped and h.detector == "card"
            and h.via == "grouped" else h for h in hits]


def _is_multipart(content_type: str | None) -> bool:
    # multipart parts are read one by one (a binary part without a file name is counted, not decoded)
    return (content_type or "").split(";", 1)[0].strip().lower() == "multipart/form-data"


def _scan_lenient(run: _Run, meta: RequestMeta, data: bytes) -> None:
    """The declared charset cannot decode the body: still scan it as a receiver reads it (UTF-8, errors="replace"). A hit
    stays in the run (a near_certain one blocks through _cannot); no hit keeps the cannot-check outcome."""
    m = Message()
    m["content-type"] = meta.content_type or "text/plain"
    m.set_param("charset", "iso-8859-1")           # never fails; alt_texts adds the UTF-8 view
    ct = m["content-type"]
    try:
        rr = read_universal(data, ct, meta.app_id, run.limits)
        if rr is not None:
            run.reader(rr)
            run.scan_read(rr)
    except CannotCheck:
        pass


def _read_body(run: _Run, meta: RequestMeta, body: bytes, complete: bool) -> None:
    ct = meta.content_type
    if body_kind(ct, b"") == "upload":            # pdf, zip, octet-stream, image/*, audio/*, video/*
        if not complete:
            run.uploads += 1
            return
        try:
            data = decode_body(body, meta.content_encoding, run.limits)
            run.check_deadline()
            rr = read_raw(data, meta.app_id, run.limits)
            run.check_deadline()
            run.reader(rr)
            run.scan_read(rr)
        except CannotCheck:
            # An upload is never "cannot check" (rule 5): one that cannot be opened or scanned in time is
            # counted as unchecked; a near_certain hit found before that still decides.
            run.uploads += 1
        return

    # A partial body is never decompressed (a cut stream cannot be decoded); as text it is over cap anyway.
    data = decode_body(body, meta.content_encoding, run.limits) if complete else body
    run.check_deadline()
    kind = body_kind(ct, data)
    run.check_deadline()
    if kind == "upload":                           # multipart with a file part
        rr = read_universal(data, ct, meta.app_id, run.limits, truncated=not complete)
    else:
        if not complete:
            raise CannotCheck("over_cap")
        try:
            rr = read_universal(data, ct, meta.app_id, run.limits)
        except CannotCheck as exc:
            if exc.reason == "undecodable":
                _scan_lenient(run, meta, data)     # R42: the declared decode failed; a receiver may not fail
            raise
        if rr is None:
            rr = read_raw(data, meta.app_id, run.limits)
    run.check_deadline()
    run.reader(rr)
    if not rr.texts and rr.level == "universal" and kind == "text" and not _is_multipart(ct) and data.strip():
        run.scan(to_text(data, ct), rr.level)      # belt and braces: nothing was found, scan it whole
    else:
        run.scan_read(rr)


def _check(run: _Run, meta: RequestMeta, body: bytes, complete: bool, policy: Policy) -> Outcome:
    run.content_length = len(body)
    if meta.app_id is None:
        return run.outcome(Decision("block", "untagged", ()))
    app = policy.apps.get(meta.app_id)
    if app is not None:
        run.app_class = app.app_class
        run.app = app
    if app is not None and app.mode == "block":    # the whole tool is refused; nothing is read, so not "checked"
        return run.outcome(Decision("block", "app_blocked", ()), checked=False)
    if app is None or app.mode != "check":
        return run.outcome(Decision("allow", None, ()), checked=False)
    run.keywords = _keywords_for(policy)

    cap = policy.body_cap_bytes
    run.limits = dataclasses.replace(run.limits, body_cap=cap)
    if len(body) > cap:                            # Envoy may deliver up to ~1.22 MiB for a 1 MiB limit
        body, complete = body[:cap], False
    run.scan(url_text(meta.path), "universal")
    if body or not complete:
        _read_body(run, meta, body if isinstance(body, bytes) else bytes(body), complete)
    return run.outcome(decide(run.final_hits(), cannot_check=None,
                              cannot_check_action=_cannot_check_action(app, policy), app=app, policy=policy))


def _cannot(run: _Run | None, exc: CannotCheck, policy: Policy) -> Outcome:
    hits = run.final_hits() if run is not None else []
    app = run.app if run is not None else None
    # decide runs the policy first: a block found before the cap or the deadline still blocks (R28); anything
    # else is cannot_check, keeping the keyword rules that hit and what preview rules would do.
    d = decide(hits, cannot_check=exc, cannot_check_action=_cannot_check_action(app, policy), app=app, policy=policy)
    logger.debug("check: cannot check (%s)", exc.reason)
    if run is None:
        return Outcome(d, "none", 0, 0, cannot_check=exc.reason)
    return dataclasses.replace(run.outcome(d), cannot_check=exc.reason)


def _last_resort(policy) -> Outcome:
    try:
        action = "record" if policy.cannot_check == "record" else "block"
    except Exception:  # noqa: BLE001
        action = "block"
    return Outcome(Decision(action, "cannot_check", ()), "none", 0, 0)


def check_request(meta: RequestMeta, body: bytes, body_complete: bool, policy: Policy, limits: Limits) -> Outcome:
    """Never raises."""
    try:
        run = None
        try:
            run = _Run(limits)
            return _check(run, meta, body, body_complete, policy)
        except CannotCheck as exc:
            return _cannot(run, exc, policy)
        except Exception as exc:  # noqa: BLE001 - rule 9
            logger.warning("check: unexpected %s, treated as cannot check", type(exc).__name__)
            return _cannot(run, CannotCheck("undecodable"), policy)
    except Exception as exc:  # noqa: BLE001 - even the fallback failed
        logger.error("check: fallback failed (%s)", type(exc).__name__)
        return _last_resort(policy)
