"""The decision, and the body of the 403.

decide follows the policy (plan 5, "How a hit is decided"). Each hit gets an outcome:
- a keyword hit takes its rule's action; a rule in preview changes only `would`, never the request;
- any other hit takes its data type's action: the app's own cell, else the policy's for the app's class,
  else the built-in one (defaults.BUILTIN_ACTIONS);
- allow drops the hit; block blocks a near_certain hit (never a warn-only type); anything else is
  warn-level: recorded, or blocked when the app's warn_level is block (never a business_id, R49);
- an excepted reason (Task 6's lookup) loosens a warn-level outcome to allow, and only that. A preview rule's hit
  is never excepted into an exception event: preview changes nothing, so nothing is loosened.
action is the strongest outcome of the hits not in preview (block > record > allow); would the strongest of
all of them when a preview rule hit, else None. rules_block / rules_record: what each keyword rule that hit
would do on its own (its outcome above, warn_level included). With no app this is the built-in table and
warn_level record: Plan 1's decision.
"""
import json
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass

import re2

from .defaults import BUILTIN_ACTIONS, NEVER_ESCALATE, WARN_ONLY
from .detect import Hit
from .identity import fold_host, login_of    # defined there: pure Python, so the sidecar's contract test can import it
from .limits import CannotCheck
from .messages import message
from .model import AppPolicy, ExceptionRule, Policy

# events._REASON_ORDER starts with the same names (test_events checks it).
_REASON_ORDER = ("secret_key", "password", "card_number", "bank_account", "national_id", "custom_rule",
                 "classification", "business_id")
_RANK = {"allow": 0, "record": 1, "block": 2}


@dataclass(frozen=True)
class Decision:
    action: str               # "allow" | "block" | "record"
    reason: str | None
    hits: tuple[Hit, ...]
    mode: str = "enforce"     # "preview": only preview rules hit; action is what happened ("allow")
    would: str | None = None  # the action if every preview rule were enforced; None when no preview hit
    rules: tuple[str, ...] = ()           # keyword rule ids that hit
    exception: str | None = None          # the exception that changed an outcome (Task 6)
    # Each rule's own outcome, preview or not (the admin's preview counts per rule): a rule in neither was
    # loosened to allow by an exception. Both are in rules' order.
    rules_block: tuple[str, ...] = ()
    rules_record: tuple[str, ...] = ()


def _outcome(h: Hit, app: AppPolicy | None, policy: Policy | None, rules: dict, excepted: frozenset[str]):
    """("block" | "record" | "allow", exceptable, preview, outcome without an exception) for one hit, or None when
    the hit is dropped."""
    if h.rule:
        rule = rules.get(h.rule)
        if rule is None:                  # a rule the policy no longer has
            return None
        act, preview = rule.action, rule.mode == "preview"
    else:
        cls = app.app_class if app is not None else "chat"
        own = app.actions.get(h.reason) if app is not None else None
        row = policy.actions.get(cls, {}) if app is not None and policy is not None else {}
        act = own or row.get(h.reason) or BUILTIN_ACTIONS.get(cls, BUILTIN_ACTIONS["chat"]).get(h.reason) or "block"
        preview = False
    if act == "allow":
        return None
    if act == "block" and h.certainty == "near_certain" and h.reason not in WARN_ONLY:
        return "block", False, preview, "block"
    warn_level = app.warn_level if app is not None else "record"
    out = "block" if warn_level == "block" and h.reason not in NEVER_ESCALATE else "record"
    return ("allow" if h.reason in excepted else out), True, preview, out


def _strongest(acts) -> str:
    return max(acts, key=_RANK.__getitem__, default="allow")


def decide(hits: Sequence[Hit], *, cannot_check: CannotCheck | None, cannot_check_action: str,
           app: AppPolicy | None = None, policy: Policy | None = None,
           excepted: frozenset[str] = frozenset(), exception_id: str | None = None) -> Decision:
    """cannot_check: the request could not be checked in full. A block found before that still blocks (R28);
    anything else is cannot_check (cannot_check_action), keeping rules and would."""
    hits = tuple(hits)
    rules = {r.id: r for r in policy.keywords} if policy is not None and any(h.rule for h in hits) else {}
    kept: list[Hit] = []
    enforced: list[tuple[str, str]] = []          # (outcome, reason) of the hits not in preview
    unexcepted: list[str] = []                    # the same outcomes without any exception
    every: list[str] = []
    own: dict[str, str] = {}                      # keyword rule id -> its own outcome
    preview_hit = False
    for h in hits:
        o = _outcome(h, app, policy, rules, excepted)
        if o is None:
            continue
        act, _, preview, base = o
        kept.append(h)
        every.append(act)
        if h.rule:
            own[h.rule] = _strongest((own.get(h.rule, "allow"), act))
        if preview:
            preview_hit = True
        else:
            enforced.append((act, h.reason))
            unexcepted.append(base)
    action = _strongest(a for a, _ in enforced)
    # The exception is named only when it changed the answer: never for a preview hit, never on a block that
    # stands without it.
    changed = _strongest(unexcepted) != action
    would = _strongest(every) if preview_hit else None
    would = None if would == "allow" else would
    reason = None
    if action == "block":
        found = {r for a, r in enforced if a == "block"}
        reason = next((r for r in _REASON_ORDER if r in found), None) or sorted(found)[0]
    rule_ids = tuple(own)
    d = Decision(action, reason, tuple(kept), "preview" if action == "allow" and would is not None else "enforce",
                 would, rule_ids, exception_id if changed else None,
                 tuple(r for r in rule_ids if own[r] == "block"), tuple(r for r in rule_ids if own[r] == "record"))
    if cannot_check is None or d.action == "block":
        return d
    return Decision("record" if cannot_check_action == "record" else "block", "cannot_check", d.hits,
                    would=d.would, rules=d.rules, rules_block=d.rules_block, rules_record=d.rules_record)


def find_exception(policy: Policy, identity: Mapping, reasons: frozenset[str], now: float) -> ExceptionRule | None:
    """The first live exception (by id) for this agent that lists one of `reasons`, else None.
    Fails closed: never for an IP-only identity, a shared address, an agent that reports no name, or an
    exception that has expired (live means expires_at > now). An identity must say it is not shared
    (``shared`` is False, as resolve_identity writes it): a missing or unreadable mark counts as shared."""
    if identity.get("source") != "agent" or identity.get("shared") is not False:
        return None
    host = fold_host(str(identity.get("hostname") or ""))
    login = login_of(str(identity.get("os_user") or ""))
    if not (host or login):
        return None
    for e in sorted(policy.exceptions, key=lambda x: x.id):
        if e.expires_at > now and (e.reasons & reasons) and ((host and host in e.pcs) or (login and login in e.users)):
            return e
    return None


def loosenable(decision: Decision, app: AppPolicy | None, policy: Policy, now: float | None = None, *,
               cannot_check: str | None = None) -> frozenset[str]:
    """The reasons of the warn-level, non-preview outcomes in `decision` that some live exception lists.
    Empty means no identity lookup on the request path, and it is empty when the answer cannot change:
    - the check was incomplete (`cannot_check`: Outcome.cannot_check; R28 may give such a request a data reason,
      so decision.reason alone is not enough) or the answer is cannot_check;
    - a sure block (near_certain on a blocking reason) is among the outcomes that are not in preview."""
    if not policy.exceptions or cannot_check or decision.reason == "cannot_check" or not decision.hits:
        return frozenset()
    now = time.time() if now is None else now
    live: set[str] = set()
    for e in policy.exceptions:
        if e.expires_at > now:
            live |= e.reasons
    if not live:
        return frozenset()
    rules = {r.id: r for r in policy.keywords} if any(h.rule for h in decision.hits) else {}
    out: set[str] = set()
    for h in decision.hits:
        o = _outcome(h, app, policy, rules, frozenset())
        if o is None or o[2]:
            continue
        if not o[1] and o[0] == "block":
            return frozenset()
        if o[1] and o[0] != "allow" and h.reason in live:
            out.add(h.reason)
    return frozenset(out)


_LANG_TAG = re2.compile(r"^[A-Za-z]{1,8}")


def _pick_language(accept_language: str | None) -> str:
    if not accept_language:
        return "en"
    ranked: list[tuple[float, int, str]] = []
    for idx, part in enumerate(accept_language.split(",")[:20]):
        bits = part.strip().split(";")
        m = _LANG_TAG.match(bits[0].strip())
        if not m:
            continue
        q = 1.0
        for b in bits[1:]:
            k, _, v = b.strip().partition("=")
            if k.strip().lower() == "q":
                try:
                    q = float(v)
                except ValueError:
                    q = 0.0
        if q > 0:
            ranked.append((-q, idx, m.group().lower()))
    for _, _, lang in sorted(ranked):
        if lang in ("fr", "ar", "en"):
            return lang
    return "en"


def block_body(reason: str, accept_language: str | None) -> bytes:
    lang = _pick_language(accept_language)
    body = {"error": {"type": "amastan_blocked", "code": reason, "message": message(reason, lang)}}
    return json.dumps(body, ensure_ascii=False).encode("utf-8")
