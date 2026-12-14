import json
import logging
import time
import uuid

import pytest
import re2
from _support import CARD_BODY, POL, FakeSidecar, closed_port_url, meta

from ai_guard.decide import Decision
from ai_guard.detect import Hit
from ai_guard.events import (NOT_CHECKED, EventSink, build_event, client_ip_of, dest_host_of,
                             heartbeat_payload)
from ai_guard.limits import Limits
from ai_guard.model import Outcome
from ai_guard.pipeline import check_request
from ai_guard.sidecar_client import SidecarClient

TOKEN = "t" * 40
EVENTS = "/internal/ai-guard/events"
COUNTERS = "/internal/ai-guard/counters"


def run(m, body=b"", complete=True):
    return check_request(m, body, complete, POL, Limits())


@pytest.fixture
def sidecar():
    s = FakeSidecar()
    yield s
    s.close()


@pytest.fixture
def posted(sidecar):
    return sidecar.posted


@pytest.fixture
def sink(sidecar):
    s = EventSink(SidecarClient(sidecar.url, TOKEN))
    yield s
    s.close()


# ---- the brief's tests

FILLER = " Merci de bien vouloir traiter cette demande rapidement aujourd hui."
PASSWORD = "Zq7Wv9Kp3Rt2"
GH_TOKEN = "ghp_Ab3dEf6hIj9kLm2nOp5qRs8tUv1wXy4zAb7c"
LONG_PROMPT = ("ZEBRA-SENTINEL-PHRASE" + FILLER + FILLER + " ma carte 4111 1111 1111 1111 exp 12/27" + FILLER
               + " et la meme 4111-1111-1111-1111 encore" + FILLER + f" password={PASSWORD} " + FILLER
               + f" token {GH_TOKEN} fin" + FILLER)


def _runs(value, n=4):
    return {value[i:i + n] for i in range(len(value) - n + 1)}


def test_event_keeps_masked_excerpts_but_no_value(sink, posted):   # R30: spec §12.1, excerpt around each match
    body = json.dumps({"messages": [{"content": {"parts": [LONG_PROMPT]}}]}).encode()
    assert LONG_PROMPT.index("ma carte") - len("ZEBRA-SENTINEL-PHRASE") > 40       # the sentinel is far from every match
    sink.add(meta(), run(meta(), body)); sink.flush()
    blob = json.dumps(posted[EVENTS], ensure_ascii=False)
    for written in ("4111111111111111", "4111 1111 1111 1111", "4111-1111-1111-1111"):
        assert written not in blob
    for secret in (PASSWORD, GH_TOKEN[4:]):
        assert not [r for r in _runs(secret) if r in blob], secret                  # no 4-character run of a secret
    assert "ZEBRA" not in blob and "SENTINEL" not in blob
    ev = posted[EVENTS]["events"][0]
    assert ev["decision"] == "block" and ev["level"] == "universal" and ev["mode"] == "enforce"
    card = [m for m in ev["masked_samples"] if re2.search(r"4111\*+1111", m)]
    assert card and "carte" in card[0] and all(len(m) <= 120 for m in ev["masked_samples"])
    assert {d["type"] for d in ev["detectors"]} == {"card", "password", "cloud_key"}


def test_card_event_from_the_brief(sink, posted):
    sink.add(meta(), run(meta(), CARD_BODY)); sink.flush()
    blob = json.dumps(posted[EVENTS])
    assert "4111 1111 1111 1111" not in blob and "4111111111111111" not in blob
    ev = posted[EVENTS]["events"][0]
    assert ev["decision"] == "block" and ev["reason"] == "card_number" and ev["level"] == "universal" and ev["mode"] == "enforce"


def test_queue_is_bounded(sink):
    for _ in range(1500): sink.add(meta(), run(meta(), CARD_BODY))
    assert sink.dropped == 500


def test_allowed_requests_only_count(sink, posted):
    sink.add(meta(), run(meta(), b'{"p":"hi"}')); sink.flush()
    assert "/internal/ai-guard/events" not in posted and posted["/internal/ai-guard/counters"]["counts"][0]["checked"] == 1


# ---- the event

def test_card_event_fields(sink, posted, sidecar):
    sink.add(meta(), run(meta(), CARD_BODY)); sink.flush()
    ev = posted[EVENTS]["events"][0]
    assert uuid.UUID(ev["id"]).version == 4
    assert ev["app"] == "chatgpt" and ev["app_class"] == "chat" and ev["client_ip"] == "10.0.0.7"
    assert ev["identity"] == {"source": "ip", "hostname": "", "os_user": "", "device_id": ""}
    assert ev["detectors"] == [{"type": "card", "certainty": "near_certain", "count": 1, "capped": False}]   # the same value in 2 texts: once
    assert ev["masked_samples"] == ["ma carte 4111********1111 exp 12/27"]                    # this is the contract stand-in
    assert ev["reader_version"] == "universal-1" and ev["dest_host"] == "chatgpt.com"
    assert ev["content_length"] == len(CARD_BODY) and 0 <= ev["latency_ms"] < 5000 and abs(ev["ts"] - time.time()) < 60
    assert ("POST", EVENTS) in [(m, p) for m, p, _ in sidecar.calls]
    assert all(h.get("x-swg-internal-token") == TOKEN for _, _, h in sidecar.calls)


def test_each_event_has_its_own_id(sink, posted):
    o = run(meta(), CARD_BODY)
    sink.add(meta(), o); sink.add(meta(), o); sink.flush()
    ids = [e["id"] for e in posted[EVENTS]["events"]]
    assert len(ids) == 2 and ids[0] != ids[1]


def test_untagged_event():
    ev = build_event(meta(app_id=None), run(meta(app_id=None), CARD_BODY))
    assert (ev["app"], ev["app_class"], ev["reason"], ev["level"], ev["reader_version"]) == \
        ("untagged", "chat", "untagged", "none", "none")
    assert ev["detectors"] == [] and ev["masked_samples"] == [] and ev["decision"] == "block"


def test_value_id_never_leaves_the_pipeline():
    o = run(meta(), CARD_BODY)
    blob = json.dumps(build_event(meta(), o))
    assert "value_id" not in blob and o.hits[0].value_id not in blob


def test_identity_is_carried_and_bounded():
    ident = {"source": "agent", "hostname": "PC-FIN-07" + "x" * 300, "os_user": "k.amrani", "device_id": "d" * 200}
    ev = build_event(meta(), run(meta(), CARD_BODY), ident)
    assert ev["identity"]["source"] == "agent" and len(ev["identity"]["hostname"]) == 255
    assert ev["identity"]["os_user"] == "k.amrani" and len(ev["identity"]["device_id"]) == 128


def test_bad_client_ip_becomes_zero_and_ip_identity():
    ident = {"source": "agent", "hostname": "PC", "os_user": "u", "device_id": "d"}
    ev = build_event(meta(client_ip="not-an-ip"), run(meta(), CARD_BODY), ident)
    assert ev["client_ip"] == "0.0.0.0" and ev["identity"]["source"] == "ip" and ev["identity"]["hostname"] == ""
    assert client_ip_of("") == "0.0.0.0" and client_ip_of(None) == "0.0.0.0" and client_ip_of("2001:db8::1") == "2001:db8::1"


@pytest.mark.parametrize("authority,host", [("AI.TEST:443", "ai.test"), ("ai.test.", "ai.test"), ("[::1]:443", "unknown-host"),
                                            ("chatgpt.com", "chatgpt.com"), ("", "unknown-host"), (None, "unknown-host"),
                                            ("ex ample.com", "unknown-host"), ("a" * 300, "unknown-host"),
                                            ("Ai.Test.:8443", "ai.test")])
def test_dest_host(authority, host):
    assert dest_host_of(authority) == host


def _hit(detector, certainty, reason, masked, vid):
    return Hit(detector, certainty, reason, masked, vid)


def test_detectors_are_grouped_and_samples_bounded():
    hits = tuple(_hit("card", "likely", "card_number", f"4111****{i:04d}", f"v{i}") for i in range(6)) + \
        (_hit("card", "near_certain", "card_number", "5555****4444", "w"), _hit("classification", "likely", "classification", "x" * 300, "c"))
    o = Outcome(Decision("block", "card_number", hits), "universal", 0, 4, hits, 100, "chat", "universal-1")
    ev = build_event(meta(), o)
    assert ev["detectors"] == [{"type": "card", "certainty": "near_certain", "count": 7, "capped": False},
                               {"type": "classification", "certainty": "likely", "count": 1, "capped": False}]
    assert len(ev["masked_samples"]) == 5 and ev["masked_samples"][0] == "5555****4444"
    assert all(len(s) <= 120 for s in ev["masked_samples"])


def test_a_capped_detector_says_so():           # Plan 5 Task 3: count is what was materialised (<= 50 per text)
    rips = tuple(_hit("dz_rip", "near_certain", "bank_account", f"007****{i:04d}", f"r{i}") for i in range(50))
    hits = rips + (_hit("siren", "likely", "business_id", "SIREN 7****0", "s"),)
    o = Outcome(Decision("block", "bank_account", hits), "universal", 0, 4, hits, 100, "chat", "universal-1",
                capped=frozenset({"dz_rip"}))
    assert build_event(meta(), o)["detectors"] == [
        {"type": "dz_rip", "certainty": "near_certain", "count": 50, "capped": True},
        {"type": "siren", "certainty": "likely", "count": 1, "capped": False}]


def test_a_capped_body_says_so_end_to_end():
    from _support import bare_rips
    ev = build_event(meta(), run(meta(), json.dumps({"p": bare_rips(80)}).encode()))
    assert ev["detectors"] == [{"type": "dz_rip", "certainty": "near_certain", "count": 50, "capped": True}]
    assert ev["decision"] == "block" and ev["reason"] == "bank_account"


def test_record_without_a_reason_takes_the_strongest_hit():
    hits = (_hit("classification", "likely", "classification", "confidentiel", "c"), _hit("card", "likely", "card_number", "4111****1111", "v"))
    o = Outcome(Decision("record", None, hits), "universal", 0, 4, hits, 100, "chat", "universal-1")
    assert build_event(meta(), o)["reason"] == "card_number"


def test_odd_app_ids_are_not_sent_verbatim():
    o = run(meta(), CARD_BODY)
    assert build_event(meta(app_id="Bad App!"), o)["app"] == "unknown"


# ---- counters

def test_counters_per_app(sink, posted):
    sink.add(meta(), run(meta(), CARD_BODY))
    sink.add(meta(), run(meta(), b'{"p":"' + b"a" * 2000, complete=False))
    sink.add(meta(app_id=None), run(meta(app_id=None), CARD_BODY))
    sink.count("chatgpt", "upload_unchecked")
    sink.flush()
    rows = {r["app"]: r for r in posted[COUNTERS]["counts"]}
    assert rows["chatgpt"] == {"app": "chatgpt", "checked": 2, "blocked": 2, "recorded": 0, "cannot_check": 1, "upload_unchecked": 1}
    assert rows["untagged"]["blocked"] == 1
    assert posted[COUNTERS]["day"] == time.strftime("%Y-%m-%d", time.gmtime())


def test_counters_are_sent_once(sink, sidecar):
    sink.add(meta(), run(meta(), b'{"p":"hi"}')); sink.flush(); sink.flush()
    assert [p for m, p, _ in sidecar.calls].count(COUNTERS) == 1


def test_unknown_counter_field_is_refused(sink):
    with pytest.raises(ValueError):
        sink.count("chatgpt", "nope")


# ---- transport rules (R8)

class RecordingClient:
    def __init__(self, error=None):
        self.calls, self.error = [], error

    def post_json(self, path, payload):
        self.calls.append((path, payload))
        if self.error:
            raise self.error
        return {"stored": 1, "skipped": 0}


def test_add_does_no_io():
    client = RecordingClient()
    s = EventSink(client)
    o = run(meta(), CARD_BODY)
    for _ in range(120):
        s.add(meta(), o)
    assert client.calls == [] and s.queued == 120
    s.flush()
    assert [p for p, _ in client.calls].count(EVENTS) == 1 and s.queued == 0   # 120 events, one batch of <= 200


def test_a_4xx_drops_the_batch_and_is_not_retried(sink, sidecar):
    sidecar.status[EVENTS] = 422
    sink.add(meta(), run(meta(), CARD_BODY)); sink.flush()
    assert sink.rejected == 1 and sink.queued == 0
    sidecar.status.pop(EVENTS)
    sink.flush()
    assert [p for _, p, _ in sidecar.calls].count(EVENTS) == 1 and EVENTS not in sidecar.posted


def test_a_5xx_keeps_the_batch(sink, sidecar, posted):
    sidecar.status[EVENTS] = 503
    sink.add(meta(), run(meta(), CARD_BODY)); sink.flush()
    assert sink.rejected == 0 and sink.queued == 1 and sink.retry_delay == 1.0
    sidecar.status.pop(EVENTS)
    sink.flush()
    assert sink.queued == 0 and len(posted[EVENTS]["events"]) == 1 and sink.retry_delay == 0.0


def test_a_network_error_keeps_the_batch_and_backs_off():
    s = EventSink(SidecarClient(closed_port_url(), TOKEN))
    s.add(meta(), run(meta(), CARD_BODY))
    delays = []
    for _ in range(8):
        s.flush()
        delays.append(s.retry_delay)
    assert s.queued == 1 and delays == [1.0, 2.0, 4.0, 8.0, 16.0, 32.0, 60.0, 60.0]


def test_counters_are_kept_on_5xx(sink, sidecar, posted):
    sidecar.status[COUNTERS] = 500
    sink.add(meta(), run(meta(), b'{"p":"hi"}')); sink.flush()
    sink.add(meta(), run(meta(), b'{"p":"hi"}'))
    sidecar.status.pop(COUNTERS)
    sink.flush()
    assert posted[COUNTERS]["counts"][0]["checked"] == 2


def test_counters_are_dropped_on_4xx(sink, sidecar, posted):
    sidecar.status[COUNTERS] = 422
    sink.add(meta(), run(meta(), b'{"p":"hi"}')); sink.flush()
    sidecar.status.pop(COUNTERS)
    sink.flush()
    assert COUNTERS not in posted and sink.counters_rejected == 1


def test_a_failed_batch_that_comes_back_still_respects_the_bound():
    s = EventSink(RecordingClient(error=OSError("down")), max_queue=10)
    o = run(meta(), CARD_BODY)
    for _ in range(10):
        s.add(meta(), o)
    s.flush()
    for _ in range(5):
        s.add(meta(), o)
    assert s.queued == 10 and s.dropped == 5


def test_background_thread_flushes_at_50(sidecar, posted):
    s = EventSink(SidecarClient(sidecar.url, TOKEN), flush_every=30.0)
    s.start()
    try:
        o = run(meta(), CARD_BODY)
        for _ in range(50):
            s.add(meta(), o)
        end = time.monotonic() + 5
        while EVENTS not in posted and time.monotonic() < end:
            time.sleep(0.02)
        assert len(posted[EVENTS]["events"]) == 50
    finally:
        s.close()
    assert not s.running


def test_background_thread_flushes_on_its_timer(sidecar, posted):
    s = EventSink(SidecarClient(sidecar.url, TOKEN), flush_every=0.05)
    s.start()
    try:
        s.add(meta(), run(meta(), CARD_BODY))
        end = time.monotonic() + 5
        while EVENTS not in posted and time.monotonic() < end:
            time.sleep(0.02)
        assert len(posted[EVENTS]["events"]) == 1
    finally:
        s.close()


def test_background_thread_backs_off_then_retries(sidecar, posted):
    sidecar.status[EVENTS] = 503
    s = EventSink(SidecarClient(sidecar.url, TOKEN), flush_every=0.05)
    s.start()
    try:
        s.add(meta(), run(meta(), CARD_BODY))

        def attempts():
            return [p for m, p, _ in sidecar.calls].count(EVENTS)
        end = time.monotonic() + 5
        while attempts() == 0 and time.monotonic() < end:
            time.sleep(0.01)
        time.sleep(0.6)
        assert attempts() == 1                          # backing off (1 s): no hammering every 50 ms
        sidecar.status.pop(EVENTS)
        end = time.monotonic() + 5
        while (EVENTS not in posted or s.retry_delay) and time.monotonic() < end:   # the server answers before the sink resets
            time.sleep(0.02)
        assert len(posted[EVENTS]["events"]) == 1 and s.retry_delay == 0.0
    finally:
        s.close()


def test_failures_log_no_content(sidecar, caplog):
    sidecar.status[EVENTS] = 503
    s = EventSink(SidecarClient(sidecar.url, TOKEN))
    with caplog.at_level(logging.DEBUG, logger="ai_guard"):
        s.add(meta(), run(meta(), CARD_BODY)); s.flush()
    assert caplog.records and TOKEN not in caplog.text and "4111" not in caplog.text and "carte" not in caplog.text


# ---- heartbeat

def test_heartbeat_payload():
    assert heartbeat_payload(2, "abc123", serving=1) == {"workers": 2, "serving": 1, "policy_version": "abc123",
                                                         "isolation": {"ok": False, "checked_at": 0.0, "failures": ["not_checked"]}}
    assert heartbeat_payload(2, "v", serving=-3)["serving"] == 0 and heartbeat_payload(2, "v", serving=99)["serving"] == 64
    assert NOT_CHECKED == {"ok": False, "checked_at": 0.0, "failures": ["not_checked"]}


def test_a_business_id_record_names_its_reason():
    s = _hit("siren", "likely", "business_id", "SIREN 7****0", "s")
    o = Outcome(Decision("record", None, (s,)), "universal", 0, 4, (s,), 100, "chat", "universal-1")
    assert build_event(meta(), o)["reason"] == "business_id"
    c = _hit("classification", "likely", "classification", "confidentiel", "c")
    o = Outcome(Decision("record", None, (s, c)), "universal", 0, 4, (s, c), 100, "chat", "universal-1")
    assert build_event(meta(), o)["reason"] == "classification"


def test_event_reason_order_starts_with_the_block_reasons():
    from ai_guard import decide, events
    assert events._REASON_ORDER[:len(decide._REASON_ORDER)] == decide._REASON_ORDER
    assert events._REASON_ORDER[-2:] == ("classification", "business_id")


# ---- Plan 5 Task 5: preview and exception events (made-up phrase and ids)
from ai_guard.model import KeywordRule, Policy  # noqa: E402

KW = "kw_0a1b2c3d"
PREVIEW_POL = Policy("v1", "block", 1_048_576, POL.apps, keywords=(KeywordRule(KW, ("projet atlas",), "block", "preview"),))
EVENT_FIELDS = {"id", "ts", "app", "app_class", "level", "client_ip", "identity", "decision", "mode", "reason", "detectors",
                "masked_samples", "reader_version", "latency_ms", "dest_host", "content_length", "would", "rules",
                "rules_block", "rules_record", "exception", "drill"}


def test_a_preview_event_is_written_and_shaped(sink, posted):
    o = check_request(meta(), b'{"p":"note: le Projet Atlas avance"}', True, PREVIEW_POL, Limits())
    sink.add(meta(), o); sink.flush()
    ev, = posted[EVENTS]["events"]
    assert set(ev) == EVENT_FIELDS
    assert (ev["mode"], ev["decision"], ev["would"], ev["rules"], ev["drill"]) == ("preview", "allow", "block", [KW], False)
    assert ev["reason"] == "custom_rule" and ev["exception"] is None
    assert (ev["rules_block"], ev["rules_record"]) == ([KW], [])
    assert ev["detectors"] == [{"type": "keyword", "certainty": "near_certain", "count": 1, "capped": False}]
    assert any("Projet Atlas" in s for s in ev["masked_samples"])
    counts = posted[COUNTERS]["counts"][0]
    assert (counts["checked"], counts["blocked"], counts["recorded"]) == (1, 0, 0)       # nothing was stopped or recorded


def test_an_enforce_event_carries_the_new_fields_too(sink, posted):
    sink.add(meta(), run(meta(), CARD_BODY)); sink.flush()
    ev, = posted[EVENTS]["events"]
    assert set(ev) == EVENT_FIELDS
    assert (ev["mode"], ev["would"], ev["rules"], ev["exception"], ev["drill"]) == ("enforce", None, [], None, False)
    assert (ev["rules_block"], ev["rules_record"]) == ([], [])


def test_an_excepted_allow_is_written_and_a_plain_allow_is_not(sink, posted):
    c = _hit("classification", "likely", "classification", "x confidentiel x", "c")
    sink.add(meta(), Outcome(Decision("allow", None, (c,)), "universal", 0, 4, (c,), 10, "chat", "universal-1"))
    sink.add(meta(), Outcome(Decision("allow", None, (c,), exception="ex_0a1b2c3d"), "universal", 0, 4, (c,), 10, "chat",
                             "universal-1"))
    sink.flush()
    ev, = posted[EVENTS]["events"]
    assert (ev["decision"], ev["mode"], ev["exception"], ev["reason"]) == ("allow", "enforce", "ex_0a1b2c3d", "classification")


def test_an_app_blocked_event():
    from ai_guard.model import AppPolicy
    pol = Policy("v1", "block", 1_048_576, {"deepseek": AppPolicy("deepseek", "chat", "block", "open")})
    ev = build_event(meta(app_id="deepseek"), check_request(meta(app_id="deepseek"), CARD_BODY, True, pol, Limits()))
    assert (ev["decision"], ev["reason"], ev["level"], ev["detectors"], ev["masked_samples"]) == ("block", "app_blocked", "none", [], [])


def test_an_app_blocked_request_counts_as_blocked_not_checked(sink, posted):
    """m7: a block-mode app's bodies are never read: it counts as blocked, never as checked."""
    from ai_guard.model import AppPolicy
    pol = Policy("v1", "block", 1_048_576, {"deepseek": AppPolicy("deepseek", "chat", "block", "open")})
    sink.add(meta(app_id="deepseek"), check_request(meta(app_id="deepseek"), CARD_BODY, True, pol, Limits()))
    sink.flush()
    row = {r["app"]: r for r in posted[COUNTERS]["counts"]}["deepseek"]
    assert (row["checked"], row["blocked"]) == (0, 1)


def test_rule_and_exception_ids_are_bounded_and_shaped():
    k = Hit("keyword", "near_certain", "custom_rule", "projet atlas", "k")
    rules = tuple(f"kw_{i:08x}" for i in range(20)) + ("kw_NOTHEX0", "bad", "kw_0a1b2c3d0")
    o = Outcome(Decision("record", None, (k,), rules=rules, exception="ex_bad", rules_block=rules[15:18],
                         rules_record=rules[:2] + ("bad",)), "universal", 0, 4, (k,), 10, "chat", "universal-1")
    ev = build_event(meta(), o)
    assert ev["rules"] == [f"kw_{i:08x}" for i in range(16)] and ev["exception"] is None
    assert ev["rules_block"] == ["kw_0000000f"] and ev["rules_record"] == ["kw_00000000", "kw_00000001"]   # within rules
    assert "projet atlas" in ev["masked_samples"][0]          # the admin's own phrase, as typed (never a value)


# ---- pre-review change: each rule's own outcome (the admin's preview counts it per rule)
WARN, BLOCK = "kw_aaaaaaaa", "kw_bbbbbbbb"


def _two_rules(**app):
    from ai_guard.model import AppPolicy
    apps = {"chatgpt": AppPolicy("chatgpt", "chat", "check", "open", **app)}
    return Policy("v1", "block", 1_048_576, apps, keywords=(KeywordRule(WARN, ("projet atlas",), "warn", "preview"),
                                                            KeywordRule(BLOCK, ("client nord",), "block", "preview")))


def test_a_warn_and_a_block_preview_rule_each_say_their_own_outcome(sink, posted):
    o = check_request(meta(), b'{"p":"le projet atlas du client nord"}', True, _two_rules(), Limits())
    sink.add(meta(), o); sink.flush()
    ev, = posted[EVENTS]["events"]
    assert (ev["decision"], ev["mode"], ev["would"]) == ("allow", "preview", "block")
    assert sorted(ev["rules"]) == [WARN, BLOCK] and (ev["rules_record"], ev["rules_block"]) == ([WARN], [BLOCK])


def test_warn_level_block_makes_the_warn_rule_block_on_its_own():
    o = check_request(meta(), b'{"p":"le projet atlas du client nord"}', True, _two_rules(warn_level="block"), Limits())
    ev = build_event(meta(), o)
    assert (ev["would"], sorted(ev["rules_block"]), ev["rules_record"]) == ("block", sorted([WARN, BLOCK]), [])


# ---- Plan 5 Task 9: drill requests are written with drill true and never counted

def test_a_drill_event_is_marked_and_not_counted(sink, posted):
    d = meta(drill=True)
    sink.add(d, run(d, CARD_BODY))                       # a blocked drill: an event, no count
    sink.add(d, run(d, b'{"p":"hi"}'))                   # an allowed drill: neither
    sink.add(d, run(d, b'{"p":"' + b"a" * 2000, complete=False))     # cannot_check drill: not counted either
    sink.flush()
    evs = posted[EVENTS]["events"]
    assert [e["drill"] for e in evs] == [True, True] and set(evs[0]) == EVENT_FIELDS
    assert evs[0]["decision"] == "block" and evs[0]["reason"] == "card_number"
    assert COUNTERS not in posted                        # nothing counted at all
    sink.add(meta(), run(meta(), CARD_BODY)); sink.flush()
    assert posted[EVENTS]["events"][0]["drill"] is False
    row, = posted[COUNTERS]["counts"]
    assert (row["app"], row["checked"], row["blocked"], row["cannot_check"]) == ("chatgpt", 1, 1, 0)


def test_build_event_drill_is_a_strict_bool():
    assert build_event(meta(drill=True), run(meta(), CARD_BODY))["drill"] is True
    assert build_event(meta(), run(meta(), CARD_BODY))["drill"] is False
