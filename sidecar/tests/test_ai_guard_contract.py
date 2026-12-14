"""The guard and the sidecar agree on the Redis key, the event schema, counters, heartbeat and policy.

Runs in the sidecar venv, which has no re2/brotli/xds-protos: only the guard modules that do not need
them are imported (ai_guard.identity, ai_guard.events, ai_guard.model, ai_guard.policy,
ai_guard.sidecar_client, and ai_guard.keywords for its fold). The detection pipeline is not run here; the
hit below stands in for what check_request returns for CARD_BODY, and ai-guard/tests/test_events.py::test_card_event_fields asserts
the real pipeline produces exactly these detectors and masked samples (Hit.masked: the masked
excerpt around the match, spec §12.1).
"""

from __future__ import annotations

import importlib.util
import sys
from dataclasses import dataclass, field
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "ai-guard"))
if "dlp_patterns" not in sys.modules:   # same registration as ai-guard/tests/conftest.py
    _spec = importlib.util.spec_from_file_location("dlp_patterns", ROOT / "sidecar/app/dlp/patterns.py")
    _mod = importlib.util.module_from_spec(_spec)
    sys.modules["dlp_patterns"] = _mod
    _spec.loader.exec_module(_mod)

from ai_guard import events, identity  # noqa: E402
from ai_guard.model import Outcome, RequestMeta  # noqa: E402
from ai_guard.policy import policy_from_json  # noqa: E402

from sidecar.app.ai_pack.internal_routes import (  # noqa: E402
    CountersIn,
    Event,
    EventsIn,
    HeartbeatIn,
    Identity,
    build_policy,
)
from sidecar.app.policy.source_identity import source_by_ip_key  # noqa: E402

CARD_BODY = b'{"messages":[{"content":{"parts":["ma carte 4111 1111 1111 1111 exp 12/27"]}}]}'


@dataclass(frozen=True)
class _Hit:            # the fields of ai_guard.detect.Hit the event builder reads
    detector: str
    certainty: str
    reason: str
    masked: str
    value_id: str = field(repr=False)


@dataclass(frozen=True)
class _Decision:       # ai_guard.decide.Decision
    action: str
    reason: str | None
    hits: tuple
    mode: str = "enforce"
    would: str | None = None
    rules: tuple = ()
    exception: str | None = None
    rules_block: tuple = ()
    rules_record: tuple = ()


def _meta(**kw) -> RequestMeta:
    return RequestMeta(**{"app_id": "chatgpt", "client_ip": "10.0.0.7", "method": "POST", "authority": "chatgpt.com",
                          "path": "/backend-api/conversation", "content_type": "application/json",
                          "content_encoding": None, "accept_language": None, **kw})


def _guard_event_for(body: bytes, **meta_kw) -> dict:
    hit = _Hit("card", "near_certain", "card_number", "ma carte 4111********1111 exp 12/27", "0f" * 8)
    outcome = Outcome(_Decision("block", "card_number", (hit,)), "universal", 0, 3, (hit,), len(body), "chat", "universal-1")
    return events.build_event(_meta(**meta_kw), outcome, {"source": "agent", "hostname": "PC-FIN-07",
                                                          "os_user": "k.amrani", "device_id": "dev-1"})


def _outcome(action, reason, hits=(), level="none", reader_version="none", **kw) -> Outcome:
    return Outcome(_Decision(action, reason, tuple(hits)), level, 0, 1, tuple(hits), 0, "chat", reader_version, **kw)


@pytest.mark.parametrize("ip", ["10.0.0.5", "192.168.122.79", "2001:db8::7", "::1", "fe80::1", "2001:db8::"])
def test_source_key_matches(ip):
    assert identity.SOURCE_KEY_FMT.format(ip="10.0.0.5") == source_by_ip_key("global", "10.0.0.5")
    assert identity.source_key(ip) == source_by_ip_key("global", ip)


def test_guard_event_validates_against_the_sidecar_model():
    ev = Event.model_validate(_guard_event_for(CARD_BODY))
    assert ev.decision == "block" and ev.reason == "card_number"
    assert ev.masked_samples == ["ma carte 4111********1111 exp 12/27"]
    assert "4111111111111111" not in ev.model_dump_json() and "4111 1111 1111 1111" not in ev.model_dump_json()


def test_untagged_event_validates():
    ev = Event.model_validate(events.build_event(_meta(app_id=None), _outcome("block", "untagged")))
    assert (ev.app, ev.app_class, ev.reason, ev.level, ev.reader_version) == ("untagged", "chat", "untagged", "none", "none")


def test_cannot_check_and_record_events_validate():
    Event.model_validate(events.build_event(_meta(), _outcome("block", "cannot_check")))
    Event.model_validate(events.build_event(_meta(), _outcome("record", "cannot_check")))
    likely = [_Hit("classification", "likely", "classification", "x Document confidentiel x", "a" * 16),
              _Hit("card", "likely", "card_number", "x 4111********1111", "b" * 16)]
    ev = Event.model_validate(events.build_event(_meta(), _outcome("record", None, likely, "raw", "raw-1")))
    assert ev.reason == "card_number" and {d.type for d in ev.detectors} == {"card", "classification"}


@pytest.mark.parametrize("authority,ip", [("[::1]:443", "::1"), ("AI.TEST:443", "not-an-ip"), ("ai.test.", ""),
                                          ("", "2001:db8::1"), ("x" * 300, "10.0.0.7")])
def test_odd_hosts_and_addresses_still_validate(authority, ip):
    Event.model_validate(_guard_event_for(CARD_BODY, authority=authority, client_ip=ip))


def test_identity_shapes_validate():
    Identity.model_validate(dict(identity.IP_ONLY))
    ident = events.build_event(_meta(), _outcome("block", "untagged"),
                               {"source": "agent", "hostname": "h" * 999, "os_user": "u" * 999, "device_id": "d" * 999})["identity"]
    Identity.model_validate(ident)


class _Capture:
    def __init__(self):
        self.posts: dict[str, list] = {}

    def post_json(self, path, payload):
        self.posts.setdefault(path, []).append(payload)
        return {"stored": 1, "skipped": 0}


def test_event_batch_and_counters_validate():
    cap = _Capture()
    sink = events.EventSink(cap)
    sink.add(_meta(), _outcome("block", "card_number", level="universal", reader_version="universal-1"))
    sink.add(_meta(app_id=None), _outcome("block", "untagged"))
    sink.add(_meta(), _outcome("allow", None))
    sink.count("chatgpt", "upload_unchecked")
    sink.flush()
    for payload in cap.posts["/internal/ai-guard/events"]:
        assert len(EventsIn.model_validate(payload).events) == 2
    (counters,) = cap.posts["/internal/ai-guard/counters"]
    rows = {r.app: r for r in CountersIn.model_validate(counters).counts}
    assert rows["chatgpt"].checked == 2 and rows["chatgpt"].blocked == 1 and rows["untagged"].blocked == 1


def test_heartbeat_validates():
    hb = HeartbeatIn.model_validate(events.heartbeat_payload(2, "abc123def456", serving=2))
    assert hb.isolation.ok is False and hb.isolation.failures == ["not_checked"]
    assert (hb.workers, hb.serving) == (2, 2)
    for n in (0, 1):
        assert HeartbeatIn.model_validate(events.heartbeat_payload(2, "file", serving=n)).serving == n


def test_heartbeat_needs_serving():
    import pydantic

    body = events.heartbeat_payload(2, "abc123def456", serving=2)
    del body["serving"]
    with pytest.raises(pydantic.ValidationError):
        HeartbeatIn.model_validate(body)
    for bad in (-1, 65, True, "2"):
        with pytest.raises(pydantic.ValidationError):
            HeartbeatIn.model_validate({**body, "serving": bad})


def test_guard_reads_the_sidecar_policy():
    body = build_policy()
    pol = policy_from_json(body)
    assert pol.version == body["version"] and pol.cannot_check == "block" and pol.body_cap_bytes == body["body_cap_bytes"]
    assert set(pol.apps) == {a["id"] for a in body["apps"]}
    for a in body["apps"]:
        p = pol.apps[a["id"]]
        assert (p.app_class, p.mode, p.fail_mode) == (a["class"], a["mode"], a["fail_mode"])


def test_selfcheck_result_heartbeat_validates():
    from ai_guard.selfcheck import IsolationResult

    for res in (IsolationResult(True, 1.7e9, ()), IsolationResult(False, 1.7e9, tuple(f"gateway:10.0.0.1:{p}" for p in range(31)) + ("more",))):
        iso = {"ok": res.ok, "checked_at": res.checked_at, "failures": list(res.failures)}
        HeartbeatIn.model_validate(events.heartbeat_payload(2, "abc123def456", iso, serving=2))


def test_library_events_validate():
    hs = [_Hit("dz_rib", "near_certain", "bank_account", "RIB : 001****8938", "a" * 16),
          _Hit("siren", "likely", "business_id", "SIREN 7****0", "b" * 16)]
    ev = Event.model_validate(events.build_event(_meta(), _outcome("block", "bank_account", hs, "universal", "universal-1")))
    assert ev.reason == "bank_account" and {d.type for d in ev.detectors} == {"dz_rib", "siren"}
    ev = Event.model_validate(events.build_event(_meta(), _outcome("record", None, hs[1:], "universal", "universal-1")))
    assert ev.reason == "business_id"


def test_a_capped_detector_row_validates():
    """Plan 5 Task 3: past 50 sure hits of one detector in a text the guard stops building them and says so."""
    rips = [_Hit("dz_rip", "near_certain", "bank_account", f"007****{i:04d}", f"{i:016x}") for i in range(50)]
    ev = Event.model_validate(events.build_event(_meta(), _outcome("block", "bank_account", rips, "universal", "universal-1",
                                                                   capped=frozenset({"dz_rip"}))))
    assert [(d.type, d.count, d.capped) for d in ev.detectors] == [("dz_rip", 50, True)]
    ev = Event.model_validate(_guard_event_for(CARD_BODY))
    assert [(d.type, d.count, d.capped) for d in ev.detectors] == [("card", 1, False)]
    row = {"type": "card", "certainty": "near_certain", "count": 1}
    assert Event.model_validate({**_guard_event_for(CARD_BODY), "detectors": [row]}).detectors[0].capped is False   # an older guard


def test_builtin_actions_match():
    from ai_guard.defaults import BUILTIN_ACTIONS as G
    from ai_guard.defaults import DATA_TYPES, NEVER_ESCALATE, WARN_ONLY
    from sidecar.app.ai_pack.policy_model import ACTIONS_FOR
    from sidecar.app.ai_pack.policy_model import BUILTIN_ACTIONS as S
    from sidecar.app.ai_pack.policy_model import DATA_TYPES as S_TYPES

    assert {c: dict(v) for c, v in G.items()} == S
    assert DATA_TYPES == S_TYPES
    assert WARN_ONLY == {t for t, a in ACTIONS_FOR.items() if "block" not in a} and NEVER_ESCALATE <= WARN_ONLY


# ---- Plan 5 Task 5: the guard folds a text as the sidecar folds a phrase; preview and exception events
_FOLD_SAMPLES = [
    "Projet ATLAS", "projet atlas", "PROJET Atlas", "pRoJeT aTlAs",                       # mixed case
    "Électricité générale", "crème brûlée", "Ñandú", "Straße", "ﬁnance", "İstanbul",      # Latin with accents
    "Écran", "ậ",                                                       # decomposed accents
    "ＰＲＯＪＥＴ ａｔｌａｓ", "Ｐｒｏｊｅｔ　Ａｔｌａｓ", "ｶﾞｲﾄﾞ",                          # full-width, half-width
    "مشـروع الأطلس", "مَشْرُوعُ الأَطْلَسِ", "مـــشـروع", "أين", "آ", "ﻻ",       # Arabic: tatweel, harakat
    "  projet  \t atlas \n", " projet atlas　", "", " ",               # white space
]


@pytest.mark.parametrize("text", _FOLD_SAMPLES)
def test_the_guard_folds_as_the_sidecar_folds(text):
    from ai_guard.keywords import fold

    from sidecar.app.ai_pack.policy_model import fold_phrase

    folded, offsets = fold(text)
    assert folded == fold_phrase(text)
    assert len(offsets) == len(folded) and offsets == sorted(offsets) and all(0 <= i < len(text) for i in offsets)


def test_the_guard_folds_as_the_sidecar_folds_on_random_text():
    import random

    from ai_guard.keywords import fold

    from sidecar.app.ai_pack.policy_model import fold_phrase

    pool = ("a", "Z", " ", " ", "\n", " ", "\x1c", "\x85", "é", "e", "́", "̣", "ß", "ﬁ", "Ⅻ", "ｶ", "ﾞ",
            "ᄀ", "ᅡ", "ᆨ", "ㅐ", "ا", "ٓ", "ٔ", "ـ", "َ", "ّ", "ﹰ", "ﷺ",
            "İ", "Σ", "ς", "େ", "ା", "ཱི", "Ａ", "١", "-", "​")
    rng = random.Random(55)
    for _ in range(5000):
        text = "".join(rng.choice(pool) for _ in range(rng.randint(0, 20)))
        assert fold(text)[0] == fold_phrase(text), ascii(text)


def test_a_stored_phrase_is_found_by_the_guard_fold():
    from ai_guard.keywords import fold

    from sidecar.app.ai_pack.policy_model import KeywordRule

    rule = KeywordRule.new(name="n", phrases=["Projet  ATLAS", "مشـروع الأطلس"], action="warn", user="u", now=1.0)
    for typed, phrase in (("le ＰＲＯＪＥＴ atlas avance", rule.phrases[0]), ("هذا مَشْرُوع الأَطْلَس", rule.phrases[1])):
        assert phrase in fold(typed)[0]


def _kw_hit():
    return _Hit("keyword", "near_certain", "custom_rule", "note: le Projet Atlas avance", "c" * 16)


def test_a_preview_event_validates():
    d = _Decision("allow", None, (_kw_hit(),), mode="preview", would="block", rules=("kw_0a1b2c3d", "kw_11111111"),
                  rules_block=("kw_11111111",), rules_record=("kw_0a1b2c3d",))
    ev = Event.model_validate(events.build_event(_meta(), Outcome(d, "universal", 0, 3, d.hits, 40, "chat", "universal-1")))
    assert (ev.decision, ev.mode, ev.would, ev.reason, ev.drill) == ("allow", "preview", "block", "custom_rule", False)
    assert (ev.rules, ev.rules_block, ev.rules_record) == (["kw_0a1b2c3d", "kw_11111111"], ["kw_11111111"], ["kw_0a1b2c3d"])


def test_an_excepted_event_validates_and_a_bare_allow_does_not():
    import pydantic

    c = _Hit("classification", "likely", "classification", "x confidentiel x", "a" * 16)
    d = _Decision("allow", None, (c,), exception="ex_0a1b2c3d")
    ev = Event.model_validate(events.build_event(_meta(), Outcome(d, "universal", 0, 3, (c,), 40, "chat", "universal-1")))
    assert (ev.decision, ev.exception) == ("allow", "ex_0a1b2c3d")
    with pytest.raises(pydantic.ValidationError):
        Event.model_validate(events.build_event(_meta(), _outcome("allow", None, (c,))))


def test_the_sink_writes_preview_and_excepted_events_only():
    cap = _Capture()
    sink = events.EventSink(cap)
    k = _kw_hit()
    sink.add(_meta(), Outcome(_Decision("allow", None, (k,), mode="preview", would="record", rules=("kw_0a1b2c3d",)),
                              "universal", 0, 3, (k,), 40, "chat", "universal-1"))
    sink.add(_meta(), Outcome(_Decision("allow", None, (k,), exception="ex_0a1b2c3d"), "universal", 0, 3, (k,), 40, "chat",
                              "universal-1"))
    sink.add(_meta(), _outcome("allow", None))
    sink.flush()
    (payload,) = cap.posts["/internal/ai-guard/events"]
    assert [e.mode for e in EventsIn.model_validate(payload).events] == ["preview", "enforce"]


@pytest.mark.parametrize("name", ["CORP\\k.amrani", "A\\B\\user", "  Spaced.Name  ", "CORP\\ Spaced ", "MiXeD\\CaSe.User",
                                  "CORP\\\u0130stanbul", "\u0130", "Stra\u00dfe", "CORP\\Stra\u00dfe.User", "CORP\\", "", "   ", "\\"])
def test_the_guard_folds_a_login_as_the_sidecar_does(name):
    from sidecar.app.ai_pack.policy_model import login_of
    assert identity.login_of(name) == login_of(name)


_HOSTS = ["PC-IT-01", "pc-it-01", "  Pc-It-01  ", "pc-it-01.corp.example.test", "PC-IT-01.CORP.EXAMPLE.TEST", "\u0130STANBUL-PC",
          "Stra\u00dfe-PC", "", "   ", "\tpc-7\n"]


@pytest.mark.parametrize("name", _HOSTS)
def test_the_guard_folds_a_hostname_as_the_sidecar_does(name):
    import time
    from types import SimpleNamespace

    from sidecar.app.ai_pack.policy_store import build_policy
    assert identity.fold_host(name) == name.strip().casefold()
    if not name.strip():
        return                                          # an empty subject is refused before it is ever stored
    ex = SimpleNamespace(id="ex_0a1b2c3d", kind="pc", subject=name, reasons=["classification"],
                         expires_at=time.time() + 600)
    stored = SimpleNamespace(apps={}, actions={}, keywords=[], exceptions=[ex])
    doc = build_policy(stored=stored, now=1.0)
    pcs = policy_from_json(doc).exceptions[0].pcs
    assert pcs == {name.strip().casefold()}
