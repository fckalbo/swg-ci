import json

from ai_guard.decide import Decision, block_body, decide
from ai_guard.detect import detect
from ai_guard.limits import CannotCheck, Limits
from ai_guard.normalise import normalise


def one(text, detector):
    return next(h for h in detect(normalise(text, Limits()), level="universal") if h.detector == detector)


def test_decide():
    card = one("ma carte 4111 1111 1111 1111 exp 12/27", "card"); word = one("Document confidentiel", "classification")
    assert decide([card, word], cannot_check=None, cannot_check_action="block") == Decision("block", "card_number", (card, word))
    assert decide([word], cannot_check=None, cannot_check_action="block").action == "record"
    assert decide([], cannot_check=None, cannot_check_action="block") == Decision("allow", None, ())
    assert decide([], cannot_check=CannotCheck("over_cap"), cannot_check_action="block") == Decision("block", "cannot_check", ())
    assert decide([], cannot_check=CannotCheck("over_cap"), cannot_check_action="record").action == "record"


def test_reason_order():
    card = one("carte 4111111111111111", "card")
    iban = one("IBAN FR76 3000 6000 0112 3456 7890 189", "iban")
    pw = one("password=Abcdef123456", "password")
    key = one("ghp_" + "a" * 36, "cloud_key")
    assert decide([iban, card], cannot_check=None, cannot_check_action="block").reason == "card_number"
    assert decide([card, pw], cannot_check=None, cannot_check_action="block").reason == "password"
    assert decide([pw, key, card], cannot_check=None, cannot_check_action="block").reason == "secret_key"
    assert decide([iban], cannot_check=None, cannot_check_action="block").reason == "bank_account"


def test_block_body_languages():
    assert json.loads(block_body("card_number", "fr-FR,fr;q=0.9"))["error"] == {"type": "amastan_blocked", "code": "card_number", "message": "Amastan a arrêté ce message : il contient un numéro de carte."}
    assert "card number" in json.loads(block_body("card_number", None))["error"]["message"]


def test_block_body_arabic_is_utf8_unescaped():
    raw = block_body("password", "ar;q=0.9, en;q=0.5")
    assert "كلمة سر".encode() in raw
    assert json.loads(raw)["error"]["message"] == "أوقف أمستان هذه الرسالة: تحتوي على كلمة سر."


def test_language_by_q_order():
    assert "mot de passe" in json.loads(block_body("password", "en;q=0.3, fr;q=0.8"))["error"]["message"]
    assert "a password" in json.loads(block_body("password", "de, es;q=0.5"))["error"]["message"]


def test_cannot_check_and_untagged_texts():
    assert json.loads(block_body("cannot_check", "fr"))["error"]["message"] == "Amastan a arrêté ce message : il n'a pas pu être vérifié."
    assert json.loads(block_body("untagged", None))["error"]["message"] == "Amastan stopped this message: it could not be checked."
    assert json.loads(block_body("cannot_check", "ar"))["error"]["message"] == "أوقف أمستان هذه الرسالة: تعذّر فحصها."


def test_business_id_texts():
    assert json.loads(block_body("business_id", "fr"))["error"]["message"] == "Amastan a arrêté ce message : il contient un numéro d'entreprise."
    assert json.loads(block_body("business_id", "ar"))["error"]["message"] == "أوقف أمستان هذه الرسالة: تحتوي على رقم تسجيل شركة."


# ---- Plan 5 Task 5: decide by the policy (synthetic hits; every phrase and id made up)
import pytest  # noqa: E402

from ai_guard import events  # noqa: E402
from ai_guard import decide as decide_module  # noqa: E402
from ai_guard.detect import Hit  # noqa: E402
from ai_guard.model import AppPolicy, KeywordRule, Policy  # noqa: E402

CHAT_APP = AppPolicy("chatgpt", "chat", "check", "open")
DEFAULT_POL = Policy("v1", "block", 1_048_576, {"chatgpt": CHAT_APP})


def hit(reason, certainty="near_certain"):
    return Hit("x_" + reason, certainty, reason, f"[{reason}]", reason + certainty)


def ar(x):                  # (action, reason): the brief's slice asserts, without making Decision a sequence
    return (x.action, x.reason)


def kw_hit(rule_id):
    return Hit("keyword", "near_certain", "custom_rule", "projet atlas", "vid" + rule_id, rule=rule_id)


def d(hs, *, actions=None, warn_level="record", keywords=(), cannot_check=None, cannot_check_action="block",
      excepted=frozenset(), exception_id=None, class_actions=None):
    app = AppPolicy("chatgpt", "chat", "check", "open", warn_level, None, actions or {})
    rules = tuple(KeywordRule(i, ("projet atlas",), a, m) for i, a, m in keywords)
    pol = Policy("v1", "block", 1_048_576, {"chatgpt": app}, keywords=rules,
                 **({"actions": {"chat": class_actions}} if class_actions else {}))
    return decide(hs, cannot_check=cannot_check, cannot_check_action=cannot_check_action, app=app, policy=pol,
                  excepted=excepted, exception_id=exception_id)


@pytest.mark.parametrize("reason", ["card_number", "bank_account", "national_id", "secret_key", "password", "business_id", "classification"])
@pytest.mark.parametrize("certainty", ["near_certain", "likely"])
def test_builtin_defaults_reproduce_plan_1(reason, certainty):
    hs = [hit(reason, certainty)]
    old, new = decide(hs, cannot_check=None, cannot_check_action="block"), decide(hs, cannot_check=None, cannot_check_action="block", app=CHAT_APP, policy=DEFAULT_POL)
    assert (new.action, new.reason, new.mode, new.would) == (old.action, old.reason, "enforce", None)
def test_warn_on_a_sure_hit_records():          assert d([hit("card_number")], actions={"card_number": "warn"}).action == "record"
def test_allow_drops_the_hit():                 assert d([hit("classification", "likely")], actions={"classification": "allow"}) == Decision("allow", None, ())
def test_warn_level_block_blocks_unsure_hits_but_never_business_ids():
    assert ar(d([hit("classification", "likely")], warn_level="block")) == ("block", "classification")
    assert d([hit("business_id", "likely")], warn_level="block").action == "record"
def test_a_preview_keyword_only_says_what_it_would_do():
    x = d([kw_hit("kw_0a1b2c3d")], keywords=[("kw_0a1b2c3d", "block", "preview")])
    assert (x.action, x.mode, x.would, x.rules) == ("allow", "preview", "block", ("kw_0a1b2c3d",))
def test_an_enforced_keyword_blocks():          assert ar(d([kw_hit("kw_0a1b2c3d")], keywords=[("kw_0a1b2c3d", "block", "enforce")])) == ("block", "custom_rule")
def test_enforce_and_preview_together():
    x = d([hit("card_number"), kw_hit("kw_0a1b2c3d")], keywords=[("kw_0a1b2c3d", "warn", "preview")])
    assert (x.action, x.reason, x.mode, x.would) == ("block", "card_number", "enforce", "block")


# ---- rulings and edges

def test_plan_1_decisions_are_unchanged_on_real_hits():
    card = one("ma carte 4111 1111 1111 1111 exp 12/27", "card"); word = one("Document confidentiel", "classification")
    for hs, want in (([card, word], ("block", "card_number")), ([word], ("record", None)), ([], ("allow", None))):
        for x in (decide(hs, cannot_check=None, cannot_check_action="block"),
                  decide(hs, cannot_check=None, cannot_check_action="block", app=CHAT_APP, policy=DEFAULT_POL)):
            assert (x.action, x.reason, x.mode, x.would, x.rules, x.exception) == (*want, "enforce", None, (), None)
            assert x.hits == tuple(hs)


def test_app_none_is_the_builtin_defaults_even_with_a_policy():
    pol = Policy("v1", "block", 1, {}, actions={"chat": {"card_number": "allow"}})
    assert decide([hit("card_number")], cannot_check=None, cannot_check_action="block", policy=pol).action == "block"


def test_per_app_actions_override_the_class_actions():
    assert d([hit("card_number")], class_actions={"card_number": "warn"}).action == "record"
    assert d([hit("card_number")], class_actions={"card_number": "warn"}, actions={"card_number": "block"}).action == "block"
    assert d([hit("password")], class_actions={"password": "allow"}) == Decision("allow", None, ())


def test_an_unsure_hit_with_action_block_is_warn_level():
    assert d([hit("card_number", "likely")]).action == "record"
    assert ar(d([hit("card_number", "likely")], warn_level="block")) == ("block", "card_number")


def test_a_warn_keyword_follows_the_warn_level():
    rule = [("kw_0a1b2c3d", "warn", "enforce")]
    assert ar(d([kw_hit("kw_0a1b2c3d")], keywords=rule)) == ("record", None)
    assert ar(d([kw_hit("kw_0a1b2c3d")], keywords=rule, warn_level="block")) == ("block", "custom_rule")


def test_a_stale_keyword_hit_is_dropped():
    assert d([kw_hit("kw_ffffffff")], keywords=[("kw_0a1b2c3d", "block", "enforce")]) == Decision("allow", None, ())
    assert decide([kw_hit("kw_0a1b2c3d")], cannot_check=None, cannot_check_action="block") == Decision("allow", None, ())


def test_would_is_the_strongest_outcome_and_rules_are_listed_once():
    x = d([hit("classification", "likely"), kw_hit("kw_0a1b2c3d"), kw_hit("kw_0a1b2c3d"), kw_hit("kw_11111111")],
          keywords=[("kw_0a1b2c3d", "warn", "preview"), ("kw_11111111", "block", "preview")])
    assert (x.action, x.reason, x.mode, x.would, x.rules) == ("record", None, "enforce", "block", ("kw_0a1b2c3d", "kw_11111111"))
    x = d([kw_hit("kw_0a1b2c3d")], keywords=[("kw_0a1b2c3d", "warn", "preview")])
    assert (x.action, x.mode, x.would) == ("allow", "preview", "record") and len(x.hits) == 1


def test_the_reason_comes_from_the_enforced_blocks_only():
    x = d([hit("national_id"), kw_hit("kw_0a1b2c3d")], keywords=[("kw_0a1b2c3d", "block", "preview")])
    assert (x.action, x.reason) == ("block", "national_id")
    x = d([hit("classification", "likely"), kw_hit("kw_0a1b2c3d")], keywords=[("kw_0a1b2c3d", "block", "enforce")], warn_level="block")
    assert ar(x) == ("block", "custom_rule")


def test_an_exception_loosens_only_warn_level_outcomes():   # Task 6 builds the lookup; decide takes its answer
    x = d([hit("classification", "likely")], excepted=frozenset({"classification"}), exception_id="ex_0a1b2c3d")
    assert (x.action, x.exception, len(x.hits)) == ("allow", "ex_0a1b2c3d", 1)
    x = d([hit("card_number")], excepted=frozenset({"card_number"}), exception_id="ex_0a1b2c3d")
    assert (x.action, x.exception) == ("block", None)
    x = d([hit("classification", "likely")], excepted=frozenset({"password"}), exception_id="ex_0a1b2c3d")
    assert (x.action, x.exception) == ("record", None)


def test_cannot_check_keeps_a_block_and_otherwise_keeps_rules_and_would():   # R28 with a policy
    cc = CannotCheck("over_cap")
    assert ar(d([hit("card_number")], cannot_check=cc)) == ("block", "card_number")
    assert ar(d([kw_hit("kw_0a1b2c3d")], keywords=[("kw_0a1b2c3d", "block", "enforce")], cannot_check=cc)) == ("block", "custom_rule")
    x = d([hit("card_number"), kw_hit("kw_0a1b2c3d")], actions={"card_number": "warn"}, keywords=[("kw_0a1b2c3d", "block", "preview")],
          cannot_check=cc, cannot_check_action="record")
    assert (x.action, x.reason, x.mode, x.would, x.rules) == ("record", "cannot_check", "enforce", "block", ("kw_0a1b2c3d",))


def test_reason_order_keeps_custom_rule_after_national_id():
    assert decide_module._REASON_ORDER == ("secret_key", "password", "card_number", "bank_account", "national_id",
                                           "custom_rule", "classification", "business_id")
    assert events._REASON_ORDER[:len(decide_module._REASON_ORDER)] == decide_module._REASON_ORDER


def test_new_block_texts():
    def msg(reason, lang):
        return json.loads(block_body(reason, lang))["error"]["message"]
    assert msg("app_blocked", None) == "Amastan blocks this AI tool on the company network."
    assert msg("app_blocked", "fr") == "Amastan bloque cet outil d'IA sur le réseau de l'entreprise."
    assert msg("app_blocked", "ar") == "يحظر أمستان أداة الذكاء الاصطناعي هذه على شبكة الشركة."
    assert msg("custom_rule", "en") == "Amastan stopped this message: it contains a phrase your company protects."
    assert msg("custom_rule", "fr") == "Amastan a arrêté ce message : il contient une expression protégée par votre entreprise."
    assert msg("custom_rule", "ar") == "أوقف أمستان هذه الرسالة: تحتوي على عبارة تحميها شركتك."
    assert msg("classification", "en") == "Amastan stopped this message: it contains a confidentiality marking."
    assert msg("classification", "fr") == "Amastan a arrêté ce message : il contient une mention de confidentialité."
    assert msg("classification", "ar") == "أوقف أمستان هذه الرسالة: تحتوي على علامة سرية."
    assert json.loads(block_body("app_blocked", None))["error"]["code"] == "app_blocked"


def test_each_rule_says_its_own_outcome():          # pre-review change: per-rule preview counts
    rules = [("kw_aaaaaaaa", "warn", "preview"), ("kw_bbbbbbbb", "block", "preview"), ("kw_cccccccc", "warn", "enforce")]
    hs = [kw_hit("kw_aaaaaaaa"), kw_hit("kw_bbbbbbbb"), kw_hit("kw_cccccccc"), kw_hit("kw_aaaaaaaa")]
    x = d(hs, keywords=rules)
    assert (x.action, x.would, x.rules) == ("record", "block", ("kw_aaaaaaaa", "kw_bbbbbbbb", "kw_cccccccc"))
    assert (x.rules_block, x.rules_record) == (("kw_bbbbbbbb",), ("kw_aaaaaaaa", "kw_cccccccc"))
    x = d(hs, keywords=rules, warn_level="block")
    assert (x.rules_block, x.rules_record) == (("kw_aaaaaaaa", "kw_bbbbbbbb", "kw_cccccccc"), ())
    x = d(hs, keywords=rules, excepted=frozenset({"custom_rule"}), exception_id="ex_0a1b2c3d")
    assert (x.rules_block, x.rules_record, x.exception) == (("kw_bbbbbbbb",), (), "ex_0a1b2c3d")   # loosened: neither
    x = d(hs, keywords=rules, cannot_check=CannotCheck("over_cap"))
    assert (x.reason, x.rules_block, x.rules_record) == ("cannot_check", ("kw_bbbbbbbb",), ("kw_aaaaaaaa", "kw_cccccccc"))
    assert ar(d([hit("card_number")])) == ("block", "card_number") and d([hit("card_number")]).rules_block == ()


# ---- Plan 5 Task 6: exceptions (synthetic names; fail closed)
from ai_guard.decide import find_exception, login_of, loosenable  # noqa: E402
from ai_guard.model import ExceptionRule  # noqa: E402

AGENT_IT = {"source": "agent", "hostname": "PC-IT-01", "os_user": "CORP\\It.Admin", "device_id": "dev-1",
            "shared": False}


def ex(users=(), pcs=(), reasons=("classification",), expires_at=1e12, id="ex_0a1b2c3d"):
    return ExceptionRule(id, frozenset(users), frozenset(pcs), frozenset(reasons), float(expires_at))


def policy(exceptions=(), keywords=()):
    return Policy("v1", "block", 1_048_576, {"chatgpt": CHAT_APP}, keywords=tuple(keywords), exceptions=tuple(exceptions))


def app_(warn_level="record"):
    return AppPolicy("chatgpt", "chat", "check", "open", warn_level)


def _dec(hs, app, pol, **kw):
    return decide(hs, cannot_check=None, cannot_check_action="block", app=app, policy=pol, **kw)


def test_an_exception_loosens_warn_level_only():
    pol = policy(exceptions=[ex(users={"it.admin"}, reasons={"classification", "card_number"})])
    app = app_(warn_level="block")
    assert _dec([hit("card_number"), hit("classification", "likely")], app, pol,
                excepted=frozenset({"classification", "card_number"}), exception_id="ex_0a1b2c3d").action == "block"
    x = _dec([hit("classification", "likely")], app, pol, excepted=frozenset({"classification"}), exception_id="ex_0a1b2c3d")
    assert (x.action, x.exception) == ("allow", "ex_0a1b2c3d")


@pytest.mark.parametrize("ident", [{"source": "ip", "hostname": "", "os_user": "", "device_id": ""},
                                   {"source": "ip"},
                                   {"source": "agent", "hostname": "PC-IT-01", "os_user": "it.admin", "shared": True}])
def test_shared_or_ip_only_identity_never_matches(ident):
    assert find_exception(policy(exceptions=[ex(users={"it.admin"}, pcs={"pc-it-01"})]), ident,
                          frozenset({"classification"}), 100.0) is None


@pytest.mark.parametrize("shared", [None, "no", 0, "False"])
def test_an_identity_that_does_not_say_it_is_unshared_never_matches(shared):
    """Row 21 (M3): only shared is False passes; a missing or odd mark fails closed by construction."""
    ident = {k: v for k, v in AGENT_IT.items() if k != "shared"}
    if shared is not None:
        ident["shared"] = shared
    assert find_exception(policy(exceptions=[ex(users={"it.admin"}, pcs={"pc-it-01"})]), ident,
                          frozenset({"classification"}), 100.0) is None
    assert find_exception(policy(exceptions=[ex(users={"it.admin"}, pcs={"pc-it-01"})]), AGENT_IT,
                          frozenset({"classification"}), 100.0) is not None


def test_an_agent_with_no_name_never_matches():
    e = ex(users={"it.admin"}, pcs={"pc-it-01"})
    assert find_exception(policy(exceptions=[e]), {"source": "agent", "hostname": " ", "os_user": "CORP\\ "},
                          frozenset({"classification"}), 1.0) is None


def test_expired_exception_never_matches():
    assert find_exception(policy(exceptions=[ex(users={"it.admin"}, expires_at=99.0)]), AGENT_IT,
                          frozenset({"classification"}), 100.0) is None
    assert find_exception(policy(exceptions=[ex(users={"it.admin"}, expires_at=100.0)]), AGENT_IT,
                          frozenset({"classification"}), 100.0) is None      # live means expires_at > now


def test_user_match_ignores_domain_and_case():
    assert find_exception(policy(exceptions=[ex(users={"k.amrani"})]),
                          {"source": "agent", "hostname": "PC-7", "os_user": "CORP\\K.Amrani", "shared": False},
                          frozenset({"classification"}), 1.0)


def test_a_pc_match_ignores_case_and_spaces():
    e = ex(pcs={"pc-it-01"})
    assert find_exception(policy(exceptions=[e]), {"source": "agent", "hostname": " PC-IT-01 ", "os_user": "", "shared": False},
                          frozenset({"classification"}), 1.0) is e


def test_the_exception_must_list_a_reason_and_the_first_by_id_wins():
    a, b = ex(users={"it.admin"}, reasons={"password"}, id="ex_0000000b"), ex(users={"it.admin"}, id="ex_0000000a")
    c = ex(users={"it.admin"}, id="ex_0000000c")
    got = find_exception(policy(exceptions=[c, a, b]), AGENT_IT, frozenset({"classification"}), 1.0)
    assert got is b
    assert find_exception(policy(exceptions=[b]), AGENT_IT, frozenset({"card_number"}), 1.0) is None


def test_login_of_takes_the_part_after_the_last_backslash():
    assert login_of("CORP\\K.Amrani") == "k.amrani" and login_of("A\\B\\User") == "user"
    assert login_of("  K.Amrani ") == "k.amrani" and login_of("") == "" and login_of("CORP\\") == ""


def test_loosenable_lists_warn_level_reasons_a_live_exception_holds():
    pol = policy(exceptions=[ex(users={"it.admin"}, reasons={"classification", "card_number"})])
    x = _dec([hit("classification", "likely"), hit("password", "likely")], app_(), pol)
    assert loosenable(x, app_(), pol, now=1.0) == frozenset({"classification"})      # only reasons a live exception holds
    x = _dec([hit("classification", "likely"), hit("card_number")], app_(), pol)
    assert loosenable(x, app_(), pol, now=1.0) == frozenset()                        # a sure card blocks: nothing to loosen
    x = _dec([hit("classification", "likely")], app_(), pol)
    assert loosenable(x, app_(), policy(), now=1.0) == frozenset()                   # no exception: no lookup
    assert loosenable(x, app_(), policy(exceptions=[ex(users={"a"}, expires_at=5.0)]), now=9.0) == frozenset()
    assert loosenable(x, app_(), policy(exceptions=[ex(users={"a"}, reasons={"password"})]), now=1.0) == frozenset()


def test_loosenable_ignores_a_sure_block_and_a_cannot_check_answer():
    pol = policy(exceptions=[ex(users={"it.admin"}, reasons={"card_number", "classification"})])
    assert loosenable(_dec([hit("card_number")], app_(), pol), app_(), pol, now=1.0) == frozenset()
    cc = decide([hit("classification", "likely")], cannot_check=CannotCheck("over_cap"), cannot_check_action="record",
                app=app_(), policy=pol)
    assert loosenable(cc, app_(), pol, now=1.0) == frozenset()


def test_loosenable_never_counts_a_preview_hit():
    rule = KeywordRule("kw_0a1b2c3d", ("projet atlas",), "warn", "preview")
    pol = policy(exceptions=[ex(users={"it.admin"}, reasons={"custom_rule"})], keywords=[rule])
    assert loosenable(_dec([kw_hit("kw_0a1b2c3d")], app_(), pol), app_(), pol, now=1.0) == frozenset()


def test_an_excepted_preview_hit_alone_is_a_plain_allow_with_no_event():
    rule = KeywordRule("kw_0a1b2c3d", ("projet atlas",), "warn", "preview")
    pol = policy(exceptions=[ex(users={"it.admin"}, reasons={"custom_rule"})], keywords=[rule])
    x = _dec([kw_hit("kw_0a1b2c3d")], app_(), pol, excepted=frozenset({"custom_rule"}), exception_id="ex_0a1b2c3d")
    assert (x.action, x.mode, x.would, x.exception) == ("allow", "enforce", None, None)
    assert (x.rules_block, x.rules_record) == ((), ())
    assert not events.writes_event(type("O", (), {"decision": x})())


def test_an_enforced_hit_and_a_preview_hit_both_excepted():
    rule = KeywordRule("kw_0a1b2c3d", ("projet atlas",), "warn", "preview")
    pol = policy(exceptions=[ex(users={"it.admin"}, reasons={"custom_rule", "classification"})], keywords=[rule])
    x = _dec([hit("classification", "likely"), kw_hit("kw_0a1b2c3d")], app_(), pol,
             excepted=frozenset({"custom_rule", "classification"}), exception_id="ex_0a1b2c3d")
    assert (x.action, x.mode, x.would, x.exception) == ("allow", "enforce", None, "ex_0a1b2c3d")
    assert (x.rules_block, x.rules_record) == ((), ())
    assert events.writes_event(type("O", (), {"decision": x})())


# ---- Task 6 fix round 1
from ai_guard.limits import Limits  # noqa: E402
from ai_guard.pipeline import check_request  # noqa: E402
from _support import meta as _meta  # noqa: E402


@pytest.mark.parametrize("why", ["over_cap", "time_budget", "undecodable"])
def test_an_incomplete_check_is_never_loosened_on_a_warn_level_block_app(why):
    app = app_(warn_level="block")
    pol = policy(exceptions=[ex(users={"it.admin"})])
    x = decide([hit("classification", "likely")], cannot_check=CannotCheck(why), cannot_check_action="block",
               app=app, policy=pol)
    assert ar(x) == ("block", "classification")             # R28: a block found before the stop keeps its reason
    assert loosenable(x, app, pol, now=1.0) != frozenset()  # by reason alone it would look loosenable ...
    assert loosenable(x, app, pol, now=1.0, cannot_check=why) == frozenset()      # ... but the check was incomplete


def test_an_undecodable_charset_through_check_request_is_not_loosenable():
    app = app_(warn_level="block")
    pol = policy(exceptions=[ex(users={"it.admin"})])
    pol = Policy(pol.version, "block", pol.body_cap_bytes, {"chatgpt": app}, exceptions=pol.exceptions)
    body = '{"p":"Document confidentiel été"}'.encode()
    o = check_request(_meta(content_type="text/plain; charset=us-ascii"), body, True, pol, Limits())
    assert o.cannot_check and o.decision.action == "block"
    assert loosenable(o.decision, app, pol, now=1.0, cannot_check=o.cannot_check) == frozenset()


def test_a_sure_block_means_nothing_is_loosenable_and_no_exception_is_named():
    app = app_(warn_level="block")
    pol = policy(exceptions=[ex(users={"it.admin"}, reasons={"classification", "card_number"})])
    hs = [hit("card_number"), hit("classification", "likely")]
    x = _dec(hs, app, pol)
    assert loosenable(x, app, pol, now=1.0) == frozenset()
    y = _dec(hs, app, pol, excepted=frozenset({"classification", "card_number"}), exception_id="ex_0a1b2c3d")
    assert (y.action, y.reason, y.exception) == ("block", "card_number", None)


def test_the_exception_is_named_only_when_it_changes_the_final_answer():
    app = app_(warn_level="block")
    pol = policy()
    both = [hit("classification", "likely"), hit("password", "likely")]
    x = _dec(both, app, pol, excepted=frozenset({"classification"}), exception_id="ex_0a1b2c3d")
    assert (x.action, x.exception) == ("block", None)         # the password still blocks: nothing changed
    y = _dec(both, app, pol, excepted=frozenset({"classification", "password"}), exception_id="ex_0a1b2c3d")
    assert (y.action, y.exception) == ("allow", "ex_0a1b2c3d")
