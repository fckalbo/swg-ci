"""Plan 5 Task 5: customer keyword rules. The text is folded as the sidecar folds a phrase
(policy_model.fold_phrase), and a phrase hits only as whole words. Every phrase here is made up."""
import json
import random
import unicodedata

import pytest
from _support import POL, best_p95_ms, dense_32kb, meta

from ai_guard import keywords as kw_module
from ai_guard import pipeline
from ai_guard.detect import detect
from ai_guard.keywords import KeywordSet, compile_keywords, fold
from ai_guard.limits import CannotCheck, Limits
from ai_guard.model import KeywordRule, Policy
from ai_guard.normalise import normalise
from ai_guard.pipeline import check_request

RID = "kw_0a1b2c3d"


def keyword_hits(text, phrases=("projet atlas",), rule_id=RID, mode="preview", stats=None):
    ks = compile_keywords([KeywordRule(rule_id, tuple(phrases), "warn", mode)])
    return [h for h in detect(normalise(text, Limits()), level="universal", stats=stats, keywords=ks) if h.rule]


def _fold_phrase(s):        # sidecar/app/ai_pack/policy_model.fold_phrase, restated (the guard never imports it)
    s = unicodedata.normalize("NFKC", s).casefold()
    s = "".join(ch for ch in s if ord(ch) not in {0x0640, *range(0x064B, 0x0660)})
    return " ".join(s.split())


# ---- the brief's tests

@pytest.mark.parametrize("text,hit", [("le Projet ATLAS avance", True), ("projet atlas", True), ("ＰＲＯＪＥＴ atlas", True),
    ("مشـروع الأطلس", True), ("projetatlas", False), ("projet atlasien", False), ("xprojet atlas", False)])
def test_keyword_matching_follows_the_normaliser(text, hit):                       # Review Focus 5
    ks = compile_keywords([KeywordRule("kw_0a1b2c3d", ("projet atlas", "مشروع الأطلس"), "warn", "preview")])
    assert bool([h for h in detect(normalise(text, Limits()), level="universal", keywords=ks) if h.rule]) is hit


def test_the_excerpt_shows_the_original_phrase():
    h = keyword_hits("note: le Projet ATLAS avance bien")[0]; assert "Projet ATLAS" in h.masked and len(h.masked) <= 120


def test_too_many_keyword_matches_is_over_cap():   # fix round 1 ruling: an enforced rule's hits (the brief's test)
    with pytest.raises(CannotCheck, match="over_cap"): keyword_hits("atlas " * 20_001, phrases=("atlas",), mode="enforce")


_SYL = ("ka", "lo", "mi", "ra", "tu", "ne", "so", "vi", "za", "pe", "dor", "lin", "mar", "tes", "qua", "بر", "سل", "نو")


def _rules_200(rng):
    """200 rules of 20 made-up phrases (one to three made-up words). Rule 7 also holds "carte cib" and rule 9
    "compte", which dense_32kb() is full of: the scan finds, counts and maps them on every run."""
    rules = []
    for r in range(200):
        phrases = {" ".join("".join(rng.choice(_SYL) for _ in range(rng.randint(2, 4))) for _ in range(rng.randint(1, 3)))
                   for _ in range(40)}
        phrases = sorted(phrases)[:19] + [{7: "carte cib", 9: "compte"}.get(r, f"zz{r:03d} projet")]
        rules.append(KeywordRule(f"kw_{r:08x}", tuple(phrases), "warn" if r % 2 else "block", "preview" if r % 3 else "enforce"))
    return tuple(rules)


def test_200_rules_keep_the_32kb_budget():   # 200 rules x 20 phrases through run(): p95 of 40 ≤ 50 ms on dense_32kb()
    pol = Policy("v1", "block", 1_048_576, POL.apps, keywords=_rules_200(random.Random(1305)))
    body = json.dumps({"messages": [{"role": "user", "content": dense_32kb()}]}).encode()
    o = check_request(meta(), body, True, pol, Limits())                # the first run compiles the rules
    assert {"kw_00000007", "kw_00000009"} <= set(o.decision.rules)
    p95s = best_p95_ms(lambda: check_request(meta(), body, True, pol, Limits()))
    print(f"200 rules x 20 phrases, dense 32 KB: p95 {', '.join(f'{v:.1f}' for v in p95s)} ms")
    assert min(p95s) <= 50.0, p95s                  # p95 of 40 runs, the best of up to 3 (_support.best_p95_ms)


# ---- folding

@pytest.mark.parametrize("text", ["Projet ATLAS", "ＰＲＯＪＥＴ  Atlas ", " projet  atlas\n", "مَشْـرُوع الأطلس",
                                  "Écran", "أين", "Straße", "ﬁn", "각", "ｶﾞ", "İstanbul", "ـً", ""])
def test_fold_is_the_sidecar_fold(text):
    folded, offsets = fold(text)
    assert folded == _fold_phrase(text) and len(offsets) == len(folded)
    assert offsets == sorted(offsets) and all(0 <= i < len(text) for i in offsets)


def test_fold_maps_each_folded_character_to_where_it_came_from():
    text = "  Ａbـ  Éc ß"
    folded, offsets = fold(text)
    assert folded == "ab éc ss"
    assert offsets == [2, 3, 5, 7, 9, 10, 11, 11]          # tatweel dropped; é is E + its accent (7..8); ß folds to ss


_TRICKY = ("a", "B", " ", " ", "\n", " ", "\x1c", "é", "e", "́", "̣", "̈", "ß", "ﬁ", "Ⅻ", "ｶ", "ﾞ",
           "ᄀ", "ᅡ", "ᆨ", "ㄱ", "ㅐ", "ا", "ٓ", "ٔ", "ٕ", "ـ", "َ", "ّ",
           "ﹰ", "ﷺ", "İ", "Σ", "ς", "େ", "ା", "ཱི", "x", "1", "١", "-", ".", "​")


def test_fold_is_the_sidecar_fold_on_random_tricky_text():
    rng = random.Random(1306)
    for _ in range(3000):
        text = "".join(rng.choice(_TRICKY) for _ in range(rng.randint(0, 24)))
        folded, offsets = fold(text)
        assert folded == _fold_phrase(text), ascii(text)
        assert offsets == sorted(offsets) and all(0 <= i < len(text) for i in offsets), ascii(text)


def test_the_mapping_without_re2_is_the_same(monkeypatch):
    rng = random.Random(1307)
    texts = ["".join(rng.choice(_TRICKY) for _ in range(rng.randint(0, 40))) for _ in range(300)]
    with_re2 = [fold(t) for t in texts]
    monkeypatch.setattr(kw_module, "re2", None)
    assert [fold(t) for t in texts] == with_re2


# ---- matching

def test_arabic_with_harakat_and_a_decomposed_accent_match():
    assert keyword_hits("هذا مَشْرُوع الأطلس", phrases=("مشروع الأطلس",))
    h = keyword_hits("voir l'Écran bleu", phrases=("écran bleu",))[0]
    assert "Écran bleu" in h.masked


def test_a_phrase_in_punctuation_or_across_white_space_is_a_whole_word():
    assert keyword_hits("(Projet\n\n  Atlas), merci")
    assert keyword_hits("«projet atlas»") and keyword_hits("projet atlas!")
    assert not keyword_hits("projet atlas2") and not keyword_hits("2projet atlas") and not keyword_hits("projet-atlas")


def test_phrases_of_two_rules_that_overlap_both_hit():
    ks = compile_keywords([KeywordRule("kw_aaaaaaaa", ("projet",), "block", "enforce"),
                           KeywordRule("kw_bbbbbbbb", ("projet atlas",), "warn", "preview"),
                           KeywordRule("kw_cccccccc", ("atlas nord",), "warn", "preview")])
    hits = [h for h in detect(normalise("le projet atlas nord", Limits()), level="universal", keywords=ks) if h.rule]
    assert sorted(h.rule for h in hits) == ["kw_aaaaaaaa", "kw_bbbbbbbb", "kw_cccccccc"]


def test_one_hit_per_rule_and_text_and_the_same_value_id_everywhere():
    hits = keyword_hits("projet atlas, projet atlas et encore projet atlas")
    assert len(hits) == 1 and hits[0].detector == "keyword" and hits[0].certainty == "near_certain"
    assert hits[0].reason == "custom_rule" and hits[0].rule == RID
    assert keyword_hits("x projet atlas")[0].value_id == hits[0].value_id
    assert keyword_hits("x projet atlas", rule_id="kw_ffffffff")[0].value_id != hits[0].value_id


def test_keyword_hits_are_not_capped_at_50_per_detector():   # each rule decides on its own: _MAX_SURE does not apply
    rules = [KeywordRule(f"kw_{i:08x}", (f"nom{i}",), "warn", "preview") for i in range(60)]
    stats = {}
    hits = detect(normalise(" ".join(f"nom{i}" for i in range(60)), Limits()), level="universal",
                  stats=stats, keywords=compile_keywords(rules))
    assert len([h for h in hits if h.rule]) == 60 and "keyword" not in stats.get("sure_capped", set())


def test_keyword_hits_are_not_grouped_shapes():               # R40 counts digit shapes only
    stats = {}
    detect(normalise("projet 4111 atlas", Limits()), level="universal", stats=stats,
           keywords=compile_keywords([KeywordRule(RID, ("projet 4111 atlas",), "warn", "preview")]))
    assert stats.get("grouped_shapes", set()) == set()


def test_a_phrase_hidden_in_a_url_encoding_or_an_invisible_character_is_found():   # the normaliser's clean view
    assert keyword_hits("voir projet%20atlas") and keyword_hits("le pro​jet atlas")


def test_the_joined_view_finds_a_phrase_split_across_two_strings():   # the G8 ruling, for keyword phrases too
    pol = Policy("v1", "block", 1_048_576, POL.apps, keywords=(KeywordRule(RID, ("projet atlas",), "block", "enforce"),))
    o = check_request(meta(), json.dumps({"a": "le projet ", "b": "atlas avance"}).encode(), True, pol, Limits())
    assert (o.decision.action, o.decision.reason, o.decision.rules) == ("block", "custom_rule", (RID,))
    o = check_request(meta(), json.dumps({"a": "le projet", "b": "atlas avance"}).encode(), True, pol, Limits())
    assert o.decision.action == "allow"                       # glued with no space: "projetatlas" is no phrase


def test_compile_keeps_the_rules_and_skips_unusable_phrases():
    rules = [KeywordRule(RID, ("projet atlas", "x", " "), "warn", "preview")]
    ks = compile_keywords(rules)
    assert isinstance(ks, KeywordSet) and ks.rules == tuple(rules)
    assert compile_keywords([]) is None and compile_keywords([KeywordRule(RID, ("x",), "warn", "preview")]) is None
    assert not keyword_hits("x y", phrases=("x",))


def test_a_phrase_of_punctuation_only_still_matches():
    assert keyword_hits("a §§ b", phrases=("§§",)) and not keyword_hits("a§§ b", phrases=("§§",))


def test_keywords_are_compiled_once_per_version(monkeypatch):
    calls = []
    real = pipeline.compile_keywords
    monkeypatch.setattr(pipeline, "_ks_cache", {})
    monkeypatch.setattr(pipeline, "_ks_last", None)
    monkeypatch.setattr(pipeline, "compile_keywords", lambda rules: calls.append(1) or real(rules))
    rules = (KeywordRule(RID, ("projet atlas",), "warn", "preview"),)
    a = Policy("v7", "block", 1_048_576, POL.apps, keywords=rules)
    b = Policy("v7", "block", 1_048_576, POL.apps, keywords=tuple(KeywordRule(r.id, r.phrases, r.action, r.mode) for r in rules))
    for pol in (a, a, b, a):
        assert check_request(meta(), b'{"p":"projet atlas"}', True, pol, Limits()).decision.rules == (RID,)
    assert len(calls) == 1
    c = Policy("v8", "block", 1_048_576, POL.apps, keywords=(KeywordRule(RID, ("projet nord",), "warn", "preview"),))
    assert check_request(meta(), b'{"p":"projet atlas"}', True, c, Limits()).decision.rules == ()
    assert len(calls) == 2


def test_no_phrase_is_logged(caplog):
    with caplog.at_level("DEBUG"):
        pol = Policy("v1", "block", 1_048_576, POL.apps, keywords=(KeywordRule(RID, ("projet atlas", "z"), "block", "enforce"),))
        check_request(meta(), b'{"p":"le projet atlas"}', True, pol, Limits())
    assert "atlas" not in caplog.text


@pytest.mark.parametrize("piece", [1, 3, 7, 2048])
def test_a_hit_is_mapped_back_from_its_own_piece_as_from_the_whole_text(monkeypatch, piece):
    monkeypatch.setattr(kw_module, "_PIECE", piece)          # small pieces: cuts inside words and marks
    rng = random.Random(1308 + piece)
    for _ in range(400):
        text = "".join(rng.choice(_TRICKY + ("projet", " ", "atlas")) for _ in range(rng.randint(1, 60)))
        folded, _ = fold(text)
        if not folded:
            continue
        whole = kw_module._Mapper(text, kw_module._fold1(text))
        pieces = kw_module._Pieces(text)
        ends = [i for i, c in enumerate(folded) if c != " "]  # a phrase neither starts nor ends with a space
        for _ in range(5):
            fs = rng.choice(ends)
            fe = rng.choice([i for i in ends if i >= fs]) + 1
            assert pieces.span(fs, fe) == (whole.span(fs)[0], whole.span(fe - 1)[1]), (ascii(text), fs, fe)


def test_a_hit_deep_in_a_long_text_shows_its_own_words():
    from _support import prose_32kb
    text = prose_32kb()[:20_000] + " voir le Projet  ATLAS ici " + prose_32kb()[:9_000]
    assert "Projet ATLAS" in keyword_hits(text)[0].masked



# ---- fix round 1 (I1): the cap counts whole-word hits, and only enforced rules' hits can stop a request.
# A preview rule never changes the request (§11): past the cap it stops collecting and says "capped".
# These run with the production budget (Limits(): 800 ms), as on the box.


def _decided(body, pol):
    o = check_request(meta(), body, True, pol, Limits())
    return o, (o.decision.action, o.decision.reason)


def test_too_many_preview_matches_keep_the_decision_and_say_capped():
    stats = {}
    hits = keyword_hits("atlas " * 20_001, phrases=("atlas",), stats=stats)
    assert len(hits) == 1 and "keyword" in stats["sure_capped"]
    body = json.dumps({"p": "atlas " * 20_001}).encode()
    o, seen = _decided(body, Policy("v1", "block", 1_048_576, POL.apps, keywords=(KeywordRule(RID, ("atlas",), "warn", "preview"),)))
    assert seen == _decided(body, POL)[1] == ("allow", None)
    assert (o.decision.mode, o.decision.would, o.decision.rules) == ("preview", "record", (RID,))
    assert "keyword" in o.capped
    from ai_guard.events import build_event
    assert {"type": "keyword", "certainty": "near_certain", "count": 1, "capped": True} in build_event(meta(), o)["detectors"]


def test_overlapping_preview_rules_never_stop_a_request():         # review probe: 3 rules, 7,000 repeats
    pol = Policy("v1", "block", 1_048_576, POL.apps, keywords=(
        KeywordRule("kw_00000001", ("projet",), "warn", "preview"),
        KeywordRule("kw_00000002", ("projet atlas",), "warn", "preview"),
        KeywordRule("kw_00000003", ("atlas",), "warn", "preview")))
    body = json.dumps({"p": "le projet atlas avance. " * 7_000}).encode()
    o, seen = _decided(body, pol)
    assert seen == _decided(body, POL)[1] == ("allow", None)
    assert o.decision.mode == "preview" and len(o.decision.rules) == 3 and "keyword" in o.capped


def test_a_big_export_with_a_common_preview_word_is_decided_as_without_the_rule():   # review probe: a CSV
    csv = "\n".join(f"{i},client,Alger,{i % 97} rue des lilas" for i in range(21_000))
    body = json.dumps({"messages": [{"role": "user", "content": csv}]}).encode()
    assert len(body) < 1_048_576
    pol = Policy("v1", "block", 1_048_576, POL.apps, keywords=(KeywordRule(RID, ("client",), "warn", "preview"),))
    o, seen = _decided(body, pol)
    assert seen == _decided(body, POL)[1]
    assert o.decision.mode == "preview" and o.decision.rules == (RID,) and "keyword" in o.capped


def test_preview_phrases_stop_at_the_time_reserve_and_never_make_a_request_cannot_check():
    """Row 17: 119 preview phrases, each a substring of one word repeated through 1 MB (each also present once as a
    whole word, so each is looked for): their raw occurrences alone outlast the 800 ms budget. Once less than a
    quarter of the budget is left the preview phrases stop and the keyword detector says capped; the decision is
    the one without the rules."""
    w = "abcdefghijklmnop"
    subs = sorted({w[i:j] for i in range(len(w)) for j in range(i + 2, len(w) + 1)} - {w})
    body = json.dumps({"p": (w + " ") * 61_000 + " ".join(subs)}).encode()
    assert len(body) < 1_048_576
    pol = Policy("v1", "block", 1_048_576, POL.apps,
                 keywords=tuple(KeywordRule(f"kw_{k:08x}", (sp,), "warn", "preview") for k, sp in enumerate(subs)))
    o, seen = _decided(body, pol)
    assert seen == _decided(body, POL)[1] == ("allow", None)
    assert o.decision.mode == "preview" and "keyword" in o.capped and not o.cannot_check


def test_the_preview_reserve_never_stops_an_enforced_phrase():
    from ai_guard.detect import _Scan
    ks = compile_keywords([KeywordRule("kw_00000001", ("atlas",), "warn", "preview"),
                           KeywordRule("kw_00000002", ("nord",), "block", "enforce")])
    sc = _Scan("le nord et atlas", None, preview_until=0.0)          # the reserve is already reached
    kw_module.scan_keywords(sc, ks)
    assert [p.rule for p in sc.pend] == ["kw_00000002"] and sc.capped == {"keyword"}
    sc = _Scan("le nord et atlas", None, preview_until=None)         # no reserve: both are found
    kw_module.scan_keywords(sc, ks)
    assert sorted(p.rule for p in sc.pend) == ["kw_00000001", "kw_00000002"] and not sc.capped
    preview_only = compile_keywords([KeywordRule("kw_00000001", ("atlas",), "warn", "preview")])
    sc = _Scan("atlas", None, preview_until=0.0)
    kw_module.scan_keywords(sc, preview_only)
    assert sc.pend == [] and sc.capped == {"keyword"}


def test_raw_substrings_do_not_count_toward_the_cap():
    # 30,000 "atlasien" and one whole "atlas": one whole-word hit, enforced, so no over_cap
    hits = keyword_hits("atlasien " * 30_000 + "atlas", phrases=("atlas",), mode="enforce")
    assert len(hits) == 1


def test_enforced_hits_are_counted_before_preview_ones_stop():
    # the preview rule passes the cap first in text order, yet the enforced rule is still found and counted
    ks = compile_keywords([KeywordRule("kw_00000001", ("atlas",), "warn", "preview"),
                           KeywordRule("kw_00000002", ("nord",), "block", "enforce")])
    stats = {}
    hits = detect(normalise("atlas " * 20_001 + "nord", Limits()), level="universal", stats=stats, keywords=ks)
    assert sorted(h.rule for h in hits if h.rule) == ["kw_00000001", "kw_00000002"] and "keyword" in stats["sure_capped"]
    with pytest.raises(CannotCheck, match="over_cap"):
        detect(normalise("atlas " * 10 + "nord " * 20_001, Limits()), level="universal", keywords=ks)
