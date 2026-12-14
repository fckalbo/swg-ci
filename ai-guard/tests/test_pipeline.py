import dataclasses
import gzip

import pytest

from _support import CARD_BODY, POL, meta
from _support import multipart as _multipart

from ai_guard import pipeline
from ai_guard.limits import CannotCheck, Limits
from ai_guard.model import AppPolicy, Outcome, Policy
from ai_guard.pipeline import check_request


def run(m, body=b"", complete=True, policy=POL):
    return check_request(m, body, complete, policy, Limits())


def _clock_that_jumps(step_ms):
    t = [0.0]

    def now():
        t[0] += step_ms
        return t[0]
    return now


def _boom(*a, **k):
    raise RuntimeError("reader exploded")


# ---- the brief's tests

def test_card_prompt_is_blocked():
    o = run(meta(), CARD_BODY)
    assert o.decision.action == "block" and o.decision.reason == "card_number" and o.level == "universal"


def test_clean_prompt_is_allowed():
    assert run(meta(), b'{"messages":[{"content":"hello"}]}').decision.action == "allow"


def test_untagged_is_refused():
    assert run(meta(app_id=None), CARD_BODY).decision.reason == "untagged"


def test_app_in_allow_mode_is_not_checked():
    assert run(meta(app_id="copilot"), CARD_BODY).decision.action == "allow"


def test_card_in_get_query():   # Review Focus 3
    assert run(meta(method="GET", path="/search?q=carte+4111+1111+1111+1111", content_type=None)).decision.reason == "card_number"


def test_over_cap_text_cannot_be_checked():   # Review Focus 1
    assert run(meta(), b'{"p":"' + b"a" * 1_048_576, complete=False).decision.reason == "cannot_check"


def test_over_cap_upload_passes_and_is_counted():   # Review Focus 1
    body, ct = _multipart(fields={}, files={"f": ("big.bin", b"\0" * 1_048_576)})
    o = run(meta(content_type=ct), body[:1_048_576], complete=False)
    assert o.decision.action == "allow" and o.uploads_skipped == 1


def test_over_cap_multipart_still_checks_its_text_fields():   # Review Focus 1
    body, ct = _multipart(fields={"prompt": "ma carte 4111 1111 1111 1111 exp 12/27"}, files={"f": ("big.bin", b"\0" * 2_000_000)})
    assert run(meta(content_type=ct), body[:1_048_576], complete=False).decision.reason == "card_number"


def test_gzip_body_is_read():
    assert run(meta(content_encoding="gzip"), gzip.compress(CARD_BODY)).decision.reason == "card_number"


def test_time_budget(monkeypatch):
    monkeypatch.setattr(pipeline, "_now_ms", _clock_that_jumps(900))
    assert run(meta(), CARD_BODY).decision.reason == "cannot_check"


def test_reader_crash_is_cannot_check(monkeypatch):
    monkeypatch.setattr(pipeline, "read_universal", _boom)
    assert run(meta(), CARD_BODY).decision.reason == "cannot_check"


# ---- rulings and edges

def test_outcome_carries_hits_and_the_received_size():
    o = run(meta(), CARD_BODY)
    assert isinstance(o, Outcome) and o.content_length == len(CARD_BODY)
    assert o.hits == o.decision.hits and [h.detector for h in o.hits] == ["card"]
    assert o.reader_version == "universal-1" and o.app_class == "chat" and o.checked


def test_the_same_value_in_every_text_is_one_hit():   # R7: texts = each string + the joined string
    body = b'{"a":"ma carte 4111 1111 1111 1111 exp 12/27","b":"et encore ma carte 4111 1111 1111 1111 exp 12/27"}'
    assert [h.detector for h in run(meta(), body).hits] == ["card"]


def test_the_same_value_in_the_url_and_the_body_is_one_hit():
    o = run(meta(path="/c?q=carte+4111+1111+1111+1111"), CARD_BODY)
    assert o.decision.reason == "card_number" and len(o.hits) == 1


def test_a_stronger_copy_replaces_a_weaker_one():
    body = b'{"a":"ref 4111111111111111","b":"ma carte 4111 1111 1111 1111 exp 12/27"}'
    o = run(meta(), body)
    cards = [h for h in o.hits if h.detector == "card"]
    assert len(cards) == 1 and cards[0].certainty == "near_certain"


def test_untagged_reads_nothing():
    o = run(meta(app_id=None), CARD_BODY)
    assert o.decision.action == "block" and o.level == "none" and o.reader_version == "none" and o.hits == ()


def test_unknown_app_is_allowed_and_not_counted_as_checked():
    o = run(meta(app_id="not_in_policy"), CARD_BODY)
    assert o.decision.action == "allow" and not o.checked


def test_bodiless_request_is_decided_on_the_url():
    o = run(meta(method="GET", path="/c/abc", content_type=None))
    assert o.decision.action == "allow" and o.level == "none" and o.reader_version == "none"


def test_path_is_percent_decoded():
    o = run(meta(method="GET", path="/s/carte%204111%201111%201111%201111", content_type=None))
    assert o.decision.reason == "card_number"


def test_over_cap_text_reads_no_body():
    o = run(meta(), b'{"p":"' + b"a" * 1_048_576, complete=False)
    assert o.level == "none" and o.decision.action == "block"


def test_cannot_check_record_mode():
    pol = Policy("v1", "record", 1_048_576, POL.apps)
    o = run(meta(), b'{"p":"' + b"a" * 2000, complete=False, policy=pol)
    assert o.decision.action == "record" and o.decision.reason == "cannot_check"


def test_a_near_certain_url_hit_still_blocks_when_the_body_cannot_be_checked():
    pol = Policy("v1", "record", 1_048_576, POL.apps)
    o = run(meta(path="/c?q=carte+4111+1111+1111+1111"), b'{"p":"' + b"a" * 2000, complete=False, policy=pol)
    assert o.decision.action == "block" and o.decision.reason == "card_number"


def test_a_complete_body_bigger_than_the_cap_is_cut_and_over_cap():   # R22: Envoy may deliver ~1.22 MiB
    pol = Policy("v1", "block", 1000, POL.apps)
    o = run(meta(), b'{"p":"' + b"a" * 5000 + b'"}', complete=True, policy=pol)
    assert o.decision.reason == "cannot_check"


def test_a_partial_body_bigger_than_the_cap_is_cut_before_reading():
    body, ct = _multipart(fields={"prompt": "ma carte 4111 1111 1111 1111 exp 12/27"}, files={"f": ("big.bin", b"\0" * 1_400_000)})
    o = run(meta(content_type=ct), body[:1_280_000], complete=False)
    assert o.decision.reason == "card_number" and o.uploads_skipped == 1


def test_partial_binary_upload_is_skipped_not_cannot_check():
    o = run(meta(content_type="application/pdf"), b"%PDF-1.7\n" + b"\0" * 5000, complete=False)
    assert o.decision.action == "allow" and o.uploads_skipped == 1


def test_complete_binary_upload_gets_the_raw_scan():
    o = run(meta(content_type="application/octet-stream"), b"\0\1\2 ma carte 4111 1111 1111 1111 exp 12/27 \0\3")
    assert o.decision.reason == "card_number" and o.level == "raw" and o.reader_version == "raw-1"


def test_upload_with_an_encoding_we_cannot_undo_is_skipped():
    o = run(meta(content_type="application/octet-stream", content_encoding="zstd"), b"\x28\xb5\x2f\xfd" + b"x" * 50)
    assert o.decision.action == "allow" and o.uploads_skipped == 1


def test_upload_that_cannot_be_scanned_in_time_is_skipped(monkeypatch):
    real = pipeline.detect

    def slow_on_the_file(norm, **k):
        if "obj" in norm.original:
            raise CannotCheck("time_budget")
        return real(norm, **k)
    monkeypatch.setattr(pipeline, "detect", slow_on_the_file)
    o = run(meta(content_type="application/pdf"), b"%PDF-1.7 " + b"1 0 obj << /Length 42 >> " * 100)
    assert o.decision.action == "allow" and o.uploads_skipped == 1


def test_unknown_binary_type_falls_back_to_raw():
    o = run(meta(content_type="application/x-protobuf"), b"\x0a\x30ma carte 4111 1111 1111 1111 exp 12/27")
    assert o.decision.reason == "card_number" and o.level == "raw"


def test_empty_reader_result_still_scans_the_body_text():
    # keys are not collected and floats are skipped, so the reader finds no strings at all
    o = run(meta(), b'{"carte": 4111111111111111.0}')
    # found by the body-text fallback; "...1111.0" is a longer digit run than the card, so under R33
    # the card word alone makes it likely (recorded), not near_certain
    assert [(h.detector, h.reason) for h in o.hits] == [("card", "card_number")]
    assert o.decision.action == "record"


def test_multipart_with_only_a_binary_part_is_not_cannot_check():
    b = "----b"
    body = (f'--{b}\r\nContent-Disposition: form-data; name="blob"\r\nContent-Type: application/octet-stream\r\n\r\n').encode() \
        + b"\xff\xfe\x00\x01binary" + f"\r\n--{b}--\r\n".encode()
    o = run(meta(content_type=f"multipart/form-data; boundary={b}"), body)
    assert o.decision.action == "allow" and o.uploads_skipped == 1


def test_bad_encoding_is_cannot_check():
    assert run(meta(content_encoding="zstd"), CARD_BODY).decision.reason == "cannot_check"


def test_truncated_gzip_is_cannot_check():
    assert run(meta(content_encoding="gzip"), gzip.compress(CARD_BODY)[:-6]).decision.reason == "cannot_check"


def test_detect_always_gets_a_deadline(monkeypatch):
    seen = []
    real = pipeline.detect

    def spy(norm, *, level, deadline=None, **kw):
        seen.append(deadline)
        return real(norm, level=level, deadline=deadline, **kw)
    monkeypatch.setattr(pipeline, "detect", spy)
    run(meta(), CARD_BODY)
    assert seen and all(isinstance(d, float) for d in seen)


def test_cannot_check_from_detect(monkeypatch):
    def over(*a, **k):
        raise CannotCheck("over_cap")
    monkeypatch.setattr(pipeline, "detect", over)
    assert run(meta(), CARD_BODY).decision.reason == "cannot_check"


def test_cannot_check_from_normalise(monkeypatch):
    def deep(*a, **k):
        raise CannotCheck("too_deep")
    monkeypatch.setattr(pipeline, "normalise", deep)
    assert run(meta(), CARD_BODY).decision.reason == "cannot_check"


def test_never_raises_on_nonsense_input():
    o = run(meta(path=None, content_type=12345), object())
    assert o.decision.action == "block" and o.decision.reason == "cannot_check"


def test_policy_body_cap_is_used():
    pol = Policy("v1", "block", 64, {"chatgpt": AppPolicy("chatgpt", "chat", "check", "open")})
    assert run(meta(), CARD_BODY, policy=pol).decision.reason == "cannot_check"


# ---- decoy charsets (spec §8.1 "simple tricks don't work"): a declared charset that turns the
# digits into other letters must not hide what a UTF-8 reader (every JSON server, RFC 8259) sees.



_PROBE = "ma carte 4111 1111 1111 1111 exp 12/27"


@pytest.mark.parametrize("charset", ["cp037", "cp500", "CP037", "ibm500"])
@pytest.mark.parametrize("media", ["application/json", "application/x-ndjson", "application/vnd.api+json"])
def test_decoy_charset_on_json_is_read_as_utf8(media, charset):
    body = ('{"messages":[{"content":"%s"}]}' % _PROBE).encode()
    o = run(meta(content_type=f"{media}; charset={charset}"), body)
    assert (o.decision.action, o.decision.reason) == ("block", "card_number")


@pytest.mark.parametrize("charset", ["cp037", "cp500", "utf-7"])
@pytest.mark.parametrize("body", [_PROBE.encode(), ('{"messages":[{"content":"%s"}]}' % _PROBE).encode()])
def test_decoy_charset_on_text_scans_the_utf8_view_too(body, charset):
    o = run(meta(content_type=f"text/plain; charset={charset}"), body)
    assert (o.decision.action, o.decision.reason) == ("block", "card_number")


@pytest.mark.parametrize("charset", ["cp037", "cp500"])
@pytest.mark.parametrize("media", ["application/json", "text/plain"])
def test_decoy_charset_with_an_invalid_utf8_byte_still_blocks(media, charset):   # R39: lenient UTF-8 view
    body = ('{"messages":[{"content":"%s "}]}' % _PROBE).encode()[:-4] + b'\xff"}]}'
    o = run(meta(content_type=f"{media}; charset={charset}"), body)
    assert (o.decision.action, o.decision.reason) == ("block", "card_number")
    o = run(meta(content_type=f"{media}; charset={charset}"), _PROBE.encode() + b" \xff\xfe")
    assert (o.decision.action, o.decision.reason) == ("block", "card_number")


@pytest.mark.parametrize("charset", ["cp037", "cp500"])
def test_decoy_charset_on_a_multipart_part(charset):
    body, ct = _multipart(fields={}, files={})
    boundary = ct.split("boundary=", 1)[1]
    body = (f"--{boundary}\r\nContent-Disposition: form-data; name=\"prompt\"\r\n"
            f"Content-Type: text/plain; charset={charset}\r\n\r\n{_PROBE}\r\n--{boundary}--\r\n").encode()
    o = run(meta(content_type=ct), body)
    assert (o.decision.action, o.decision.reason) == ("block", "card_number")


def test_decoy_charset_form_body():
    body = ("prompt=" + _PROBE.replace(" ", "+")).encode()
    o = run(meta(content_type="application/x-www-form-urlencoded; charset=cp037"), body)
    assert (o.decision.action, o.decision.reason) == ("block", "card_number")


def test_a_real_cp037_body_is_still_read_in_its_charset():
    o = run(meta(content_type="text/plain; charset=cp037"), _PROBE.encode("cp037"))
    assert (o.decision.action, o.decision.reason) == ("block", "card_number")


def test_legacy_charsets_still_clean_and_still_checked():
    arabic = "مرحبا بكم في المشروع".encode("windows-1256")
    assert run(meta(content_type="text/plain; charset=windows-1256"), arabic).decision.action == "allow"
    french = '{"p":"le café est prêt"}'.encode("iso-8859-1")
    assert run(meta(content_type="application/json; charset=ISO-8859-1"), french).decision.action == "allow"
    card = ('{"p":"carte bancaire é %s"}' % "4111 1111 1111 1111").encode("iso-8859-1")
    assert run(meta(content_type="application/json; charset=ISO-8859-1"), card).decision.reason == "card_number"


# ---- R36: tables whose rows end in other line breaks, and lists of grouped cards

import json as _json  # noqa: E402
import random as _random  # noqa: E402

from ai_guard.events import build_event  # noqa: E402


def _row(rng):
    return " ".join(str(rng.randint(1000, 9999)) for _ in range(4))


@pytest.mark.parametrize("brk", ["\r", "\x0b", "\x0c", "\x85", " ", " ", "\r\r", "\n\r"])
def test_tables_with_other_line_ends_never_block(brk):
    rng = _random.Random(f"r36|{brk!r}")
    bad = []
    for _ in range(500):
        table = brk.join(f"row {i} " + _row(rng) for i in range(rng.randint(5, 20)))
        o = run(meta(content_type="text/plain"), table.encode())
        if o.decision.action == "block":
            bad.append(table)
    assert not bad, f"{len(bad)}/500 tables blocked, e.g. {bad[0]!r}"


def _label_line_table(rng):
    rows = []
    for i in range(rng.randint(5, 20)):
        rows.append(f"{rng.choice(('North', 'South', 'East', 'West', 'Account', 'Batch'))}-{i:02d}:")
        rows.append(_row(rng))
    return "\n".join(rows).encode(), "text/plain"


def _json_string_per_row(rng):
    return _json.dumps({"rows": [_row(rng) for _ in range(rng.randint(5, 20))]}).encode(), "application/json"


@pytest.mark.parametrize("layout", [_label_line_table, _json_string_per_row])
def test_tables_with_label_lines_or_one_json_string_per_row_never_block(layout):   # R40
    rng = _random.Random(f"r40|{layout.__name__}")
    bad = []
    for _ in range(500):
        body, ct = layout(rng)
        if run(meta(content_type=ct), body).decision.action == "block":
            bad.append(body)
    assert not bad, f"{len(bad)}/500 tables blocked, e.g. {bad[0][:200]!r}"


def test_a_grouped_card_next_to_another_grouped_number_is_recorded():   # R40: shapes, not hits
    o = run(meta(), b'{"p":"4111 1111 1111 1111", "q":"order 1234 5678 9012 3456"}')     # 2nd fails Luhn
    assert o.decision.action == "record"
    o = run(meta(), b'{"p":"ma carte 4111 1111 1111 1111", "q":"order 1234 5678 9012 3456"}')
    assert (o.decision.action, o.decision.reason) == ("block", "card_number")       # a card word still counts


def test_a_single_grouped_card_still_blocks():
    for body in (b'{"p":"x 4111 1111 1111 1111"}', b'{"rows":["4111 1111 1111 1111", "hello"]}',
                 b'{"p":"4111 1111 1111 1111", "q":"4111 1111 1111 1111"}'):      # the same card twice: one card
        o = run(meta(), body)
        assert (o.decision.action, o.decision.reason) == ("block", "card_number"), body


@pytest.mark.parametrize("body", [
    b'{"p":"4111 1111 1111 1111 puis 5500 0000 0000 0004"}',
    b'{"rows":["4111 1111 1111 1111", "5500 0000 0000 0004"]}',
    b'{"rows":["4111 1111 1111 1111\\r5500 0000 0000 0004\\r3782 822463 10005"]}',
])
def test_two_grouped_cards_without_a_card_word_are_recorded(body):
    o = run(meta(), body)
    assert o.decision.action == "record"
    assert [h.certainty for h in o.hits if h.detector == "card"] and all(
        h.certainty == "likely" for h in o.hits if h.detector == "card")


def test_a_card_word_is_never_downgraded():
    o = run(meta(), b'{"p":"ma carte 4111 1111 1111 1111 exp 12/27", "q":"5500 0000 0000 0004", "r":"6011 0000 0000 0004"}')
    assert (o.decision.action, o.decision.reason) == ("block", "card_number")
    near = [h for h in o.hits if h.certainty == "near_certain"]
    assert len(near) == 1 and near[0].via == "context"


def test_via_stays_inside_the_guard():
    o = run(meta(), b'{"p":"x 4111 1111 1111 1111"}')
    (h,) = [h for h in o.hits if h.detector == "card"]
    assert h.via == "grouped" and "via" not in repr(h)
    assert h == dataclasses.replace(h, via="context")               # not part of equality
    ev = _json.dumps(build_event(meta(), o))
    assert "via" not in ev and "grouped" not in ev


# ---- R42: a UTF-8 body declared as UTF-16/32 is also read as UTF-8

_CARD_JSON = '{"messages":[{"content":"ma carte 4111 1111 1111 1111 exp 12/27 ok"}]}'
_U_CHARSETS = ["utf-16", "utf-16-le", "utf-16-be", "UTF-16", "utf-32"]
_U_MEDIA = ["application/json", "text/plain"]


@pytest.mark.parametrize("media", _U_MEDIA)
@pytest.mark.parametrize("charset", _U_CHARSETS)
def test_utf8_card_declared_as_utf16_or_32_is_blocked(media, charset):
    o = run(meta(content_type=f"{media}; charset={charset}"), _CARD_JSON.encode())
    assert (o.decision.action, o.decision.reason) == ("block", "card_number")


@pytest.mark.parametrize("media", _U_MEDIA)
@pytest.mark.parametrize("charset", _U_CHARSETS)
def test_utf8_card_declared_as_utf16_or_32_with_an_invalid_byte_is_blocked(media, charset):
    body = _CARD_JSON.encode().replace(b"ma carte", b"ma \xff carte")
    o = run(meta(content_type=f"{media}; charset={charset}"), body)
    assert (o.decision.action, o.decision.reason) == ("block", "card_number")


@pytest.mark.parametrize("charset", ["utf-16", "utf-16-le", "utf-32"])
def test_odd_length_or_invalid_declared_decode_still_scans_the_utf8_view(charset):
    body = _CARD_JSON.encode()
    body += b"x" * ((1 - len(body)) % 4)         # length = 1 mod 4: invalid for UTF-16 and UTF-32
    o = run(meta(content_type=f"application/json; charset={charset}"), body)
    assert (o.decision.action, o.decision.reason) == ("block", "card_number")


def test_undecodable_declared_utf16_with_no_hit_keeps_todays_outcome():
    body = b'{"p":"bonjour tout le monde"}'
    body += b"x" if len(body) % 2 == 0 else b""      # odd length: the UTF-16 decode raises
    assert len(body) % 2 == 1
    o = run(meta(content_type="application/json; charset=utf-16"), body)
    assert o.decision.reason == "cannot_check"


def test_genuine_utf16le_french_prompt_is_allowed():
    body = '{"messages":[{"content":"Bonjour, résume ce texte sur la saison des pommes."}]}'.encode("utf-16-le")
    assert run(meta(content_type="application/json; charset=utf-16-le"), body).decision.action == "allow"


def test_genuine_utf16le_prompt_with_a_card_is_blocked():
    o = run(meta(content_type="application/json; charset=utf-16-le"), _CARD_JSON.encode("utf-16-le"))
    assert (o.decision.action, o.decision.reason) == ("block", "card_number")


def test_a_grouped_iban_is_not_a_second_grouped_number():           # R40 counts shapes outside accounts
    o = run(meta(), b'{"p":"4111 1111 1111 1111", "q":"IBAN DE89 3704 0044 0532 0130 00"}')
    assert (o.decision.action, o.decision.reason) == ("block", "card_number")


def test_a_made_up_iban_country_does_not_hide_a_card_in_the_pipeline():
    o = run(meta(), b'{"p":"ma carte ZZ21 4111 1111 1111 1111 exp 12/27"}')
    assert (o.decision.action, o.decision.reason) == ("block", "card_number")


def test_a_local_card_is_never_downgraded_as_a_table():
    o = run(meta(), b'{"p":"carte CIB 7000 1234 5678 9010", "q":"5500 0000 0000 0004", "r":"1234 5678 9012 3456"}')
    assert (o.decision.action, o.decision.reason) == ("block", "card_number")


# ---- final fix wave I2 (b): the reader's joined view (every string glued with no separator) adds only
# near_certain hits, and its grouped shapes do not count for R40. A near_certain value cut across two
# strings is still found there (G8); a likely hit or a shape made by the glue is not.
_LT = {c: str(d) for d, cs in enumerate(("", "AJ", "BKS", "CLT", "DMU", "ENV", "FOW", "GPX", "HQY", "IRZ")) for c in cs}
def _k97(s): return 97 - int("".join(_LT.get(c, c) for c in s.upper())) * 100 % 97      # the official key, restated
def _dz(b, a, n): return f"{b}{a}{n}{_k97(a + n):02d}"
def _fr(b, g, n): return f"{b}{g}{n}{_k97(b + g + n):02d}"
def _iban(cc, bban): return f"{cc}{98 - int(''.join(str(int(c, 36)) for c in bban + cc + '00')) % 97:02d}{bban}"
def _g4(s): return " ".join(s[i:i + 4] for i in range(0, len(s), 4))
def _digits(rng, n): return "".join(rng.choice("0123456789") for _ in range(n))


def _chat(text):     # a ChatGPT body: the prompt is glued to "text" and "auto" (a fixed id: a random one can hold a Luhn run)
    return _json.dumps({"action": "next", "messages": [{"id": "f3c1e2d4-aaaa-4bbb-8ccc-ddddeeeeffff",
                        "author": {"role": "user"}, "content": {"content_type": "text", "parts": [text]}}],
                        "model": "auto"}).encode()


_PROMPT_ENDS = {
    "dz_layout": lambda r: (lambda v: f"Bonjour, voici mon RIB : {v[:3]} {v[3:8]} {v[8:18]} {v[18:]}")(
        _dz(f"{r.randint(1, 40):03d}", f"{r.randint(1, 99998):05d}", _digits(r, 10))),
    "fr_layout": lambda r: (lambda v: f"Mon RIB : {v[:5]} {v[5:10]} {v[10:21]} {v[21:]}")(
        _fr(str(r.randint(10000, 99999)), f"{r.randint(1, 99999):05d}", _digits(r, 11))),
    "dz_groups_of_4": lambda r: f"RIB {_g4(_dz(f'{r.randint(1, 40):03d}', f'{r.randint(1, 99998):05d}', _digits(r, 10)))}",
    "ma_layout": lambda r: (lambda v: f"mon RIB : {v[:3]} {v[3:6]} {v[6:22]} {v[22:]}")(_digits(r, 24)),
    "de_iban": lambda r: f"IBAN {_g4(_iban('DE', _digits(r, 18)))}",
}


@pytest.mark.parametrize("end", sorted(_PROMPT_ENDS))
def test_an_account_ending_a_chat_prompt_adds_no_card_hit(end):           # final review probe p6
    rng = _random.Random(f"p6|{end}")
    bad = []
    for _ in range(2000):
        o = run(meta(), _chat(_PROMPT_ENDS[end](rng)))
        extra = [(h.detector, h.certainty, h.masked) for h in o.hits if h.reason != "bank_account"]
        if extra:
            bad.append(extra)
    assert not bad, f"{len(bad)}/2000 bodies, e.g. {bad[0]}"


def test_the_joined_view_does_not_undo_r40():                             # final review probe p20
    for tail in (b'', b', "model":"auto"', b', "model":"auto", "x":"gpt-4o"'):
        o = run(meta(), b'{"p":"4111 1111 1111 1111","q":"IBAN CR05 0152 0200 1026 2840 66"' + tail + b'}')
        assert (o.decision.action, o.decision.reason) == ("block", "card_number"), tail


def test_a_card_split_across_two_strings_still_blocks():                  # G8
    for body in (b'{"a":"ma carte 4111 1111","b":" 1111 1111"}', b'{"a":"4111 1111","b":" 1111 1111 ", "model":"auto"}',
                 b'["4111 1111 11", "11 1111"]', b'{"a":"ma carte 41111111","b":"11111111"}'):
        o = run(meta(), body)
        assert (o.decision.action, o.decision.reason) == ("block", "card_number"), body


def test_a_split_card_still_counts_as_a_grouped_number_for_r40():
    o = run(meta(), b'{"a":"4111 1111","b":" 1111 1111 ","c":"order 1234 5678 9012 3456"}')
    assert o.decision.action == "record"                                  # a list of two grouped numbers, as before


def test_a_label_in_one_string_and_the_rib_in_the_next_still_blocks():    # near_certain only in the joined view
    o = run(meta(), b'{"a":"mon RIB :","b":"00100123012345678938"}')
    assert (o.decision.action, o.decision.reason) == ("block", "bank_account")


def test_a_likely_hit_found_only_in_the_joined_view_is_dropped():         # the ruling's stated cost
    assert run(meta(), b'{"a":"ref 4111111","b":"111111111"}').decision.action == "allow"
    assert run(meta(), b'{"a":"ref 4111111111111111"}').decision.action == "record"   # a likely hit in one string stays


# ---- Plan 5 Task 3: 32 KB p95 through the pipeline, one scan per string, sure hits capped at 50 per
# detector (bodies from _support.py, synthetic keys only)
import time as _time  # noqa: E402

from _support import bare_rips, best_p95_ms, dense_32kb, g4, letter_32kb, luhn_complete, prose_32kb, rand  # noqa: E402
from ai_guard.readers import ReadResult  # noqa: E402


@pytest.mark.parametrize("kind", ["dense", "prose", "letter"])
def test_pipeline_p95_on_32kb_prompts_is_at_most_50ms(kind):
    text = {"dense": dense_32kb, "prose": prose_32kb, "letter": letter_32kb}[kind]()
    body = _json.dumps({"messages": [{"role": "user", "content": text}]}).encode()
    p95s = best_p95_ms(lambda: run(meta(), body))
    print(f"{kind}: p95 {', '.join(f'{v:.1f}' for v in p95s)} ms")
    assert min(p95s) <= 50.0, p95s                  # p95 of 40 runs, the best of up to 3 (_support.best_p95_ms)


def test_a_one_string_body_is_scanned_once(monkeypatch):
    calls = []
    monkeypatch.setattr(pipeline, "detect", lambda norm, **kw: calls.append(norm.original) or [])
    run(meta(), b'{"p": "bonjour"}')
    assert calls.count("bonjour") == 1


def test_a_string_seen_twice_is_scanned_once(monkeypatch):
    calls = []
    monkeypatch.setattr(pipeline, "detect", lambda norm, **kw: calls.append(norm.original) or [])
    run(meta(), b'{"a": "bonjour", "b": "bonjour", "c": "merci"}')
    assert sorted(calls) == sorted(["/backend-api/conversation", "bonjour", "merci", "bonjourbonjourmerci"])


def _scans(monkeypatch, *steps):
    """Runs _Run.scan / _Run.scan_read steps and returns (text, level, joined) for every detect call."""
    calls = []

    def spy(norm, *, level, stats, **kw):
        calls.append((norm.original, level, stats is not run_.stats))
        return []
    monkeypatch.setattr(pipeline, "detect", spy)
    run_ = pipeline._Run(Limits())
    for step in steps:
        step(run_)
    return calls


def test_a_text_is_scanned_again_at_another_level_or_when_only_its_joined_copy_was(monkeypatch):
    calls = _scans(monkeypatch, lambda r: r.scan("abcdefgh", "universal"), lambda r: r.scan("abcdefgh", "raw"))
    assert calls == [("abcdefgh", "universal", False), ("abcdefgh", "raw", False)]
    # a joined copy keeps only near_certain hits and no R40 shapes: the same text read as a string is scanned
    rr = ReadResult("x", "universal", ("ab", "cd", "abcd", "abcd"), 0, "universal-1", joined=(2,))
    calls = _scans(monkeypatch, lambda r: r.scan_read(rr))
    assert calls == [("ab", "universal", False), ("cd", "universal", False), ("abcd", "universal", True),
                     ("abcd", "universal", False)]
    # the other way round, the joined copy adds nothing to the full scan of the same text
    rr = ReadResult("x", "universal", ("abcd", "ab", "abcdab"), 0, "universal-1", joined=(2,))
    calls = _scans(monkeypatch, lambda r: r.scan_read(rr), lambda r: r.scan("abcd", "universal", joined=True))
    assert calls == [("abcd", "universal", False), ("ab", "universal", False), ("abcdab", "universal", True)]


def test_dense_bodies_are_decided_in_time():
    o = run(meta(), _json.dumps({"p": bare_rips(40_000)}).encode())
    print(f"bare_rips(40000) through the pipeline: {o.latency_ms} ms, {o.decision.action}/{o.decision.reason}")
    assert o.decision.action == "block" and o.latency_ms < 850


def test_a_capped_detector_is_on_the_outcome():
    o = run(meta(), _json.dumps({"p": bare_rips(60)}).encode())
    assert (o.decision.action, o.decision.reason) == ("block", "bank_account")
    assert o.capped == frozenset({"dz_rip"}) and len([h for h in o.hits if h.detector == "dz_rip"]) == 50
    o = run(meta(), _json.dumps({"p": bare_rips(60), "q": "merci"}).encode())     # and the joined view: at most 50 per text
    assert o.capped == frozenset({"dz_rip"}) and 50 <= len([h for h in o.hits if h.detector == "dz_rip"]) <= 60
    assert run(meta(), _json.dumps({"p": bare_rips(50)}).encode()).capped == frozenset()
    assert run(meta(), CARD_BODY).capped == frozenset()


def test_a_card_word_still_blocks_next_to_a_list_of_grouped_cards_past_the_cap():   # R40 after the cap
    rng = _random.Random(1302)
    rows = "\n".join(f"Batch-{i:02d}:\n{g4(luhn_complete('4' + rand(rng, 14)))}" for i in range(70))
    for tail in ("", f"\nCeci termine la liste des lots du mois dernier.\nma carte {luhn_complete('4970' + rand(rng, 11))} exp 12/27"):
        o = run(meta(content_type="text/plain"), (rows + tail).encode())
        assert o.capped == frozenset({"card"})
        assert (o.decision.action, o.decision.reason) == (("block", "card_number") if tail else ("record", None)), tail


# ---- Plan 5 Task 3: the joined view is read only around its joints, and decides the same
def test_joints_are_where_the_strings_meet():
    assert pipeline._joints(("user", "abc", "userabc"), 2) == (4,)
    assert pipeline._joints(("solo", "a", "", "b", "ab"), 4) == (1, 1)
    assert pipeline._joints(("x", "a", "b", "ba"), 3) == ()                 # not their join: read it whole


def _cut_bodies(n):
    rng = _random.Random(1304)
    words = ["RIB", "RIB :", "compte", "carte", "ma carte", "CIB", "exp", "expir", "cvv", "IBAN", "clé", "clé\nRIB", "CCP", "SIRET",
             "carte cadeau", "commande", "NIR", "password=", "auto", "user"]
    for _ in range(n):
        parts = []
        for _ in range(rng.randint(1, 25)):
            d = rng.choice((_dz(f"{rng.randint(1, 40):03d}", f"{rng.randint(1, 99998):05d}", _digits(rng, 10)),
                            luhn_complete("4" + _digits(rng, 14)), luhn_complete("7000" + _digits(rng, 11)),
                            _iban("DE", _digits(rng, 18)), _digits(rng, rng.choice((9, 14, 15, 16, 20)))))
            form = rng.choice((d, _g4(d), f"{d[:3]} {d[3:8]} {d[8:18]} {d[18:]}" if len(d) == 20 else d))
            parts.append(f"{rng.choice(words)} {form}{rng.choice(('', ' exp 12/27', ' 12/27', ' cvv 123', 'ation 12/27'))}")
        t = rng.choice(("\n", " ", "\n\n", " | ", "")).join(parts)
        cuts = sorted(rng.sample(range(len(t) + 1), min(len(t) + 1, rng.randint(1, 8))))
        yield _json.dumps({"p": [t[a:b] for a, b in zip([0] + cuts, cuts + [len(t)])]}).encode()


def _seen(o): return (o.decision.action, o.decision.reason, [(h.detector, h.certainty, h.value_id, h.via) for h in o.hits])


def test_the_joined_view_read_around_its_joints_decides_as_read_whole(monkeypatch):
    from ai_guard import detect as detect_module
    monkeypatch.setattr(detect_module, "_JOINT_SPACING", 0)        # these short bodies would be read whole
    bodies = list(_cut_bodies(400))
    around = [_seen(run(meta(), b)) for b in bodies]
    monkeypatch.setattr(pipeline, "_joints", lambda texts, i: ())
    whole = [_seen(run(meta(), b)) for b in bodies]
    assert around == whole
    real = pipeline._Run.scan
    monkeypatch.setattr(pipeline._Run, "scan", lambda self, text, level, joined=False, joints=(): None if joined else real(self, text, level))
    assert sum(w != _seen(run(meta(), b)) for w, b in zip(whole, bodies)) > 40     # the joined view matters in many of them


def test_a_layout_key_running_past_the_margin_is_still_read():          # _Scan._key_safe
    # The joint's line is long, so the RIB below it is core only as its neighbour; the margin line below
    # holds a failing layout whose "clé ... RIB" key runs on to the next line. Read whole, that row makes
    # the RIB a table row (recorded); a zone cut at the margin's end would miss it and block.
    lead = prose_32kb()[:3000]
    body = {"a": lead + "\nhello", "b": " world " + "x" * 200 + "\n001 00123 0123456789 38\n000 00000 0000000000 clé\n"
            + " " * 30 + "rib 00"}
    o = run(meta(), _json.dumps(body).encode())
    assert (o.decision.action, [h.certainty for h in o.hits if h.detector == "dz_rib"]) == ("record", ["likely"])
    o = run(meta(), _json.dumps({"a": lead + "\n001 00123 0123456789 clé", "b": "\n\n  rib : 38"}).encode())
    assert (o.decision.action, o.decision.reason) == ("block", "bank_account")     # a key in the next string


def test_a_card_detail_read_across_the_joint_after_a_long_word_still_blocks():   # the letter-run rule of only_near
    # A local card two lines above the joint; "expir" just after it runs on in letters to the joint, and
    # the next string holds the date. Neither within 128 characters nor a neighbour of the joint's line.
    lead = prose_32kb()[:3000]
    a = lead + "\n7000123456789010\nab\nexpir" + "a" * 300
    o = run(meta(), _json.dumps({"a": a, "b": "tion 12/27"}).encode())
    assert (o.decision.action, o.decision.reason) == ("block", "card_number")
    assert run(meta(), _json.dumps({"a": a}).encode()).decision.action == "record"


def test_a_label_made_part_of_a_longer_word_by_the_joint_is_read_as_the_whole_view_reads_it():   # the mark rule
    # "بطاقة الوفاء" (a loyalty card: no payment card) runs through 300 harakat to the joint; the next
    # string's letter makes it no whole word in the joined view, so "exp 12/27" counts there. The card is
    # two lines up, past 128 characters: only the run of marks makes its lines core.
    lead = prose_32kb()[:3000]
    a = lead + "\n7000123456789010 exp 12/27\nab\nبطاقة الوفاء" + "ً" * 300
    assert run(meta(), _json.dumps({"a": a}).encode()).decision.action == "record"
    o = run(meta(), _json.dumps({"a": a, "b": "ب"}).encode())
    assert (o.decision.action, o.decision.reason) == ("block", "card_number")


# ---- fix round 1, C1: many joints in one long run of letters, marks, blank lines or "clé" line ends are
# decided in a time linear in the body, well inside the 800 ms budget
_LONG_RUNS = {
    "letters": [("b%04d" % i).translate(str.maketrans("0123456789", "cdefghijkl")) + "a" * 45 for i in range(1000)],
    "marks": ["\u064b" * 50 + "\u0652" * (i % 7) for i in range(2000)],
    "blank lines": ["\n" * 50 + " " * (i % 5) for i in range(1999)] + ["\n" * 50 + "x"],
    "clé lines": ["x clé\n" * 8 for _ in range(2000)],
    "sparse letters": [("a" * 999 + " ") * 2 for _ in range(100)],          # 100 joints: the walks' budget
    "sparse marks": ["\u064b" * 1500 for _ in range(100)],
    "sparse blank lines": ["\n" * 2000 for _ in range(99)] + ["\n" * 2000 + "x"],
    "sparse clé lines": ["x clé\n" * 400 for _ in range(100)],
}


@pytest.mark.parametrize("shape", sorted(_LONG_RUNS))
def test_many_joints_in_a_long_run_are_decided_in_time(shape):
    t0 = _time.perf_counter()
    o = run(meta(), _json.dumps({"p": _LONG_RUNS[shape]}).encode())
    ms = (_time.perf_counter() - t0) * 1000
    print(f"{shape}: {ms:.0f} ms, {o.decision.action}")
    assert o.decision.action == "allow" and ms < 850, (shape, ms, o.decision)


# ---- Plan 5 Task 5: the pipeline decides by the policy (app mode, per-app cannot_check, keywords)
from _support import bare_rips as _bare_rips  # noqa: E402
from _support import labelled_ribs, local_cards, rib_column  # noqa: E402
from ai_guard.decide import Decision  # noqa: E402
from ai_guard.defaults import BUILTIN_ACTIONS  # noqa: E402
from ai_guard.model import KeywordRule  # noqa: E402


def mode(m, **kw):
    return AppPolicy("app", "chat", m, "open", **kw)


def pol(apps=None, **kw):
    named = {k: dataclasses.replace(v, id=k) for k, v in (apps or {}).items()}
    return Policy("v1", kw.pop("cannot_check", "block"), 1_048_576, {**POL.apps, **named}, **kw)


def test_app_mode_block_answers_app_blocked_without_reading():
    o = run(meta(app_id="deepseek"), b'{"p":"4111 1111 1111 1111"}', policy=pol(apps={"deepseek": mode("block")}))
    assert (o.decision.action, o.decision.reason, o.level) == ("block", "app_blocked", "none")
    assert not o.checked and o.hits == () and o.reader_version == "none" and o.content_length == 27   # m7


def test_an_app_in_block_mode_is_blocked_on_its_headers_alone(monkeypatch):
    monkeypatch.setattr(pipeline, "detect", _boom)                   # nothing is scanned, not even the URL
    o = run(meta(app_id="deepseek", method="GET", path="/c?q=4111+1111+1111+1111", content_type=None),
            policy=pol(apps={"deepseek": mode("block")}))
    assert (o.decision.action, o.decision.reason) == ("block", "app_blocked")
    assert not pipeline.needs_check(meta(app_id="deepseek"), pol(apps={"deepseek": mode("block")}))


def test_per_app_cannot_check_record():
    p = pol(apps={"deepseek": mode("check", cannot_check="record"), "other": mode("check")})
    o = run(meta(app_id="deepseek"), b'{"p":"' + b"a" * 2000, complete=False, policy=p)
    assert (o.decision.action, o.decision.reason) == ("record", "cannot_check")
    o = run(meta(app_id="other"), b'{"p":"' + b"a" * 2000, complete=False, policy=p)        # the policy's own setting
    assert (o.decision.action, o.decision.reason) == ("block", "cannot_check")
    p = pol(apps={"deepseek": mode("check", cannot_check="block")}, cannot_check="record")
    assert run(meta(app_id="deepseek"), b'{"p":"' + b"a" * 2000, complete=False, policy=p).decision.action == "block"


_KW = "kw_0a1b2c3d"


def _kw_pol(action, state, **kw):
    return pol(keywords=(KeywordRule(_KW, ("projet atlas",), action, state),), **kw)


def test_a_preview_keyword_lets_the_request_through_and_says_what_it_would_do():
    o = run(meta(), b'{"p":"le projet atlas avance"}', policy=_kw_pol("block", "preview"))
    d = o.decision
    assert (d.action, d.reason, d.mode, d.would, d.rules) == ("allow", None, "preview", "block", (_KW,))
    assert [h.detector for h in o.hits] == ["keyword"] and "projet atlas" in o.hits[0].masked


def test_an_enforced_keyword_blocks_in_the_body_and_in_the_url():
    p = _kw_pol("block", "enforce")
    d = run(meta(), b'{"p":"le Projet Atlas avance"}', policy=p).decision
    assert (d.action, d.reason) == ("block", "custom_rule")
    o = run(meta(method="GET", path="/s?q=projet+atlas", content_type=None), policy=p)
    assert (o.decision.action, o.decision.reason) == ("block", "custom_rule")


def test_a_sure_block_found_before_the_cap_still_blocks_with_a_policy():          # R28 with the policy
    big = b'{"p":"' + b"a" * 2000
    url = meta(path="/c?q=projet+atlas")
    d = run(url, big, complete=False, policy=_kw_pol("block", "enforce", cannot_check="record")).decision
    assert (d.action, d.reason) == ("block", "custom_rule")
    # a card whose action is warn is no block: the request is cannot_check, and the preview rule's would is kept
    p = pol(apps={"chatgpt": dataclasses.replace(POL.apps["chatgpt"], actions={"card_number": "warn"})},
            keywords=(KeywordRule(_KW, ("projet atlas",), "block", "preview"),), cannot_check="record")
    o = run(meta(path="/c?q=carte+4111+1111+1111+1111+projet+atlas"), big, complete=False, policy=p)
    d = o.decision
    assert (d.action, d.reason, d.mode, d.would, d.rules) == ("record", "cannot_check", "enforce", "block", (_KW,))


def _secret(rng):
    alnum = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
    return rng.choice((
        lambda: "ghp_" + "".join(rng.choice(alnum) for _ in range(36)),
        lambda: f"password={rng.choice('ABCDEFGH')}{rand(rng, 4)}{rng.choice('xyzw')}{rand(rng, 5)}",
        lambda: "AKIA" + "".join(rng.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567") for _ in range(16))
                + " secret " + "".join(rng.choice(alnum) for _ in range(40)),
        lambda: f"postgres://app:{rng.choice('QRST')}{rand(rng, 6)}kx@10.1.2.{rng.randint(2, 250)}/db",
    ))()


def _plan_1_corpus(n):
    """Bodies made from the generators of _support.py and this file: cards, local cards, RIBs (labelled, in a column,
    bare RIPs), IBANs, secrets, confidentiality words and prose. All values made up."""
    rng = _random.Random(1310)
    prose, letter, dense = prose_32kb(), letter_32kb(), dense_32kb()
    gens = (
        lambda: f"ma carte {g4(luhn_complete('4' + rand(rng, 14)))} exp 12/27",
        lambda: g4(luhn_complete("5" + str(rng.randint(1, 5)) + rand(rng, 13))),
        lambda: f"ref {luhn_complete('4' + rand(rng, 14))}",
        lambda: local_cards(rng.randint(1, 3)),
        lambda: labelled_ribs(rng.randint(1, 3)),
        lambda: rib_column(rng.randint(1, 4)),
        lambda: _bare_rips(rng.randint(1, 3)),
        lambda: f"IBAN {_g4(_iban(rng.choice(('DE', 'FR', 'MA')), _digits(rng, rng.choice((18, 22, 24)))))}",
        lambda: _secret(rng),
        lambda: rng.choice(("Document confidentiel", "INTERNAL ONLY", "سري للغاية", "diffusion restreinte")),
        lambda: f"SIREN {rand(rng, 9)}",
        lambda: "",
    )
    for i in range(n):
        lead = rng.choice((prose, letter, dense))
        a = rng.randrange(0, len(lead) - 400)
        parts = [lead[a:a + rng.randint(20, 400)]] + [rng.choice(gens)() for _ in range(rng.randint(0, 3))]
        rng.shuffle(parts)
        body = _json.dumps({"messages": [{"content": {"parts": [rng.choice(("\n", " ", " | ")).join(parts)]}}]}).encode()
        complete = i % 25 != 0                               # some bodies are cut: cannot check, unless a sure hit
        path = "/c?q=" + rng.choice(("", "", "", "bonjour", "carte+4111+1111+1111+1111"))
        yield meta(path=path), (body if complete else body + b"x" * 64), complete


def _plan_1_decide(hits, *, cannot_check, cannot_check_action, **_):
    """Plan 1's decision with Plan 1's R28 step (pipeline._cannot), restated: the Plan 1 path."""
    hits = tuple(hits)
    near = {h.reason for h in hits if h.certainty == "near_certain"}
    if cannot_check is not None and not near:
        return Decision("record" if cannot_check_action == "record" else "block", "cannot_check", hits)
    if near:
        r = next((r for r in ("secret_key", "password", "card_number", "bank_account", "national_id") if r in near), None)
        return Decision("block", r or sorted(near)[0], hits)
    return Decision("record", None, hits) if hits else Decision("allow", None, ())


def test_the_builtin_policy_decides_every_corpus_body_as_no_policy_and_as_plan_1(monkeypatch):
    corpus = list(_plan_1_corpus(300))
    builtin = Policy("v1", "block", 1_048_576, POL.apps, actions=BUILTIN_ACTIONS)

    def seen(policy):
        return [(o.decision.action, o.decision.reason) for o in (run(m, b, c, policy=policy) for m, b, c in corpus)]
    with_policy = seen(builtin)
    real = pipeline.decide
    monkeypatch.setattr(pipeline, "decide", lambda hits, *, cannot_check, cannot_check_action, **_:
                        real(hits, cannot_check=cannot_check, cannot_check_action=cannot_check_action))
    no_policy = seen(builtin)                                # decide called with policy=None, app=None
    monkeypatch.setattr(pipeline, "decide", _plan_1_decide)
    plan_1 = seen(builtin)
    assert with_policy == no_policy == plan_1
    actions = {a for a, _ in with_policy}
    reasons = {r for _, r in with_policy}
    assert actions == {"block", "record", "allow"}, actions                    # the corpus exercises each outcome
    assert {"card_number", "bank_account", "secret_key", "password", "cannot_check"} <= reasons, reasons



def test_each_keyword_rule_s_own_outcome_comes_through_the_pipeline():   # pre-review change
    p = pol(keywords=(KeywordRule("kw_aaaaaaaa", ("projet atlas",), "warn", "preview"),
                      KeywordRule("kw_bbbbbbbb", ("client nord",), "block", "preview")))
    d = run(meta(), b'{"p":"le projet atlas du client nord"}', policy=p).decision
    assert (d.action, d.mode, d.would) == ("allow", "preview", "block")
    assert (d.rules_record, d.rules_block) == (("kw_aaaaaaaa",), ("kw_bbbbbbbb",))
    big = run(meta(path="/c?q=projet+atlas"), b'{"p":"' + b"a" * 2000, complete=False, policy=p).decision
    assert (big.reason, big.rules_record, big.rules_block) == ("cannot_check", ("kw_aaaaaaaa",), ())
