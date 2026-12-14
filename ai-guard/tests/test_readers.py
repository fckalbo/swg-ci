import json
import urllib.parse

import pytest

from ai_guard.limits import CannotCheck, Limits
from ai_guard.readers.raw import read_raw
from ai_guard.readers.universal import body_kind, read_universal

L = Limits()
CHAT = b'{"messages":[{"content":{"parts":["my card 4111 1111 1111 1111"]}}]}'
BOUNDARY = "XxBoUnDaRyxX"


def _multipart(fields=None, files=None, boundary=BOUNDARY):
    out = b""
    for name, value in (fields or {}).items():
        out += (f'--{boundary}\r\nContent-Disposition: form-data; name="{name}"\r\n\r\n').encode()
        out += (value if isinstance(value, bytes) else value.encode()) + b"\r\n"
    for name, (fname, data) in (files or {}).items():
        out += (f'--{boundary}\r\nContent-Disposition: form-data; name="{name}"; filename="{fname}"\r\n'
                "Content-Type: application/octet-stream\r\n\r\n").encode()
        out += data + b"\r\n"
    out += f"--{boundary}--\r\n".encode()
    return out, f"multipart/form-data; boundary={boundary}"


def test_json_chat_body():
    r = read_universal(CHAT, "application/json", "chatgpt", L)
    assert r.level == "universal" and "my card 4111 1111 1111 1111" in r.texts
    assert r.app == "chatgpt" and r.reader_version == "universal-1" and r.uploads_skipped == 0


@pytest.mark.parametrize("ct", ["text/plain;charset=UTF-8", None, "application/x-unknown-text"])
def test_json_without_a_json_content_type(ct):
    assert "my card 4111 1111 1111 1111" in read_universal(CHAT, ct, "chatgpt", L).texts


def test_content_type_case_insensitive_and_parameters():
    assert "my card 4111 1111 1111 1111" in read_universal(CHAT, "Application/JSON; charset=utf-8", "x", L).texts


def test_ndjson():
    r = read_universal(b'{"a":"one"}\n{"b":"two"}\n', "application/x-ndjson", "x", L)
    assert {"one", "two"} <= set(r.texts)


def test_form_with_nested_json():
    body = urllib.parse.urlencode({"f.req": json.dumps([None, json.dumps([["hello 4111 1111 1111 1111"]])])}).encode()
    assert any("4111 1111 1111 1111" in t for t in read_universal(body, "application/x-www-form-urlencoded", "gemini", L).texts)


def test_form_values_collected_keys_ignored_blank_kept():
    r = read_universal(b"secretkey=plain+value&empty=", "application/x-www-form-urlencoded", "x", L)
    assert "plain value" in r.texts and not any("secretkey" in t for t in r.texts)


def test_json_keys_ignored():
    r = read_universal(b'{"thekey":"theval"}', "application/json", "x", L)
    assert "theval" in r.texts and not any("thekey" in t for t in r.texts)


def test_long_number_literal():
    assert "4111111111111111" in read_universal(b'{"n":4111111111111111}', "application/json", "x", L).texts


def test_numbers_short_float_bool_not_collected_negative_collected():
    r = read_universal(b'{"a":1234567,"b":12345678.5,"c":true,"d":-12345678,"e":[12345678]}', "application/json", "x", L)
    assert "1234567" not in r.texts and "true" not in r.texts and "True" not in r.texts
    assert not any("12345678.5" in t for t in r.texts)
    assert "-12345678" in r.texts and "12345678" in r.texts


def test_nested_json_string_walked_and_kept():
    inner = json.dumps({"k": "deep secret"})
    r = read_universal(json.dumps({"x": inner}).encode(), "application/json", "x", L)
    assert "deep secret" in r.texts and inner in r.texts


def test_nested_json_depth_accumulates():
    s = "x"
    for _ in range(4):
        s = json.dumps([s])
    with pytest.raises(CannotCheck) as e:
        read_universal(s.encode(), "application/json", "x", Limits(json_max_depth=3))
    assert e.value.reason == "too_deep"
    assert read_universal(s.encode(), "application/json", "x", Limits(json_max_depth=4)) is not None


def test_nodes_counted_across_nested_json():
    body = json.dumps(["[1,2,3,4]", "[5,6,7,8]"]).encode()
    with pytest.raises(CannotCheck) as e:
        read_universal(body, "application/json", "x", Limits(json_max_nodes=8))
    assert e.value.reason == "too_deep"


def test_too_many_nodes():
    with pytest.raises(CannotCheck) as e:
        read_universal(json.dumps(list(range(50))).encode(), "application/json", "x", Limits(json_max_nodes=20))
    assert e.value.reason == "too_deep"


def test_too_many_form_fields():
    body = b"&".join(b"a=%d" % i for i in range(30))
    with pytest.raises(CannotCheck) as e:
        read_universal(body, "application/x-www-form-urlencoded", "x", Limits(json_max_nodes=20))
    assert e.value.reason == "too_deep"


def test_value_split_across_two_fields():
    r = read_universal(b'{"a":"4111 1111","b":" 1111 1111"}', "application/json", "x", L)
    assert "4111 1111 1111 1111" in r.texts[-1]


def test_joined_entry_rules():
    r = read_universal(b'{"a":"one","b":"two"}', "application/json", "x", L)
    assert r.texts == ("one", "two", "onetwo")
    assert read_universal(b'["solo"]', "application/json", "x", L).texts == ("solo",)     # one string: nothing to join
    assert read_universal(b"{}", "application/json", "x", L).texts == ()


def test_too_deep():
    with pytest.raises(CannotCheck) as e:
        read_universal(b"[" * 65 + b"]" * 65, "application/json", "x", L)
    assert e.value.reason == "too_deep"


def test_very_deep_json_does_not_recurse():
    with pytest.raises(CannotCheck) as e:
        read_universal(b"[" * 200_000 + b"]" * 200_000, "application/json", "x", L)
    assert e.value.reason == "too_deep"


def test_text_plain_non_json_is_one_text():
    r = read_universal(b"my card 4111 1111 1111 1111", "text/plain", "x", L)
    assert "my card 4111 1111 1111 1111" in r.texts and r.level == "universal"


def test_no_content_type_non_json_is_one_text():
    assert "my card 4111 1111 1111 1111" in read_universal(b"my card 4111 1111 1111 1111", None, "x", L).texts


def test_charset_honoured():
    r = read_universal("café plan".encode("latin-1"), "text/plain; charset=iso-8859-1", "x", L)
    assert "café plan" in r.texts


def test_bad_utf8_text_is_cannot_check():
    with pytest.raises(CannotCheck) as e:
        read_universal(b"\xff\xfe\xfa", "text/plain", "x", L)
    assert e.value.reason == "undecodable"


@pytest.mark.parametrize("ct", ["application/x-protobuf", "application/grpc", "application/grpc+proto",
                                "application/octet-stream"])
def test_binary_types_are_not_universal(ct):
    assert read_universal(b"\x0a\x12\x08\x96\x01", ct, "x", L) is None


def test_protobuf_is_not_universal():
    assert read_universal(b"\x0a\x12\x08\x96\x01", "application/x-protobuf", "x", L) is None


def test_multipart_text_part_read_file_part_skipped():
    body, ct = _multipart(fields={"prompt": "secret plan"}, files={"f": ("a.png", b"\x89PNG....")})
    r = read_universal(body, ct, "x", L)
    assert "secret plan" in r.texts and r.uploads_skipped == 1 and not any("PNG" in t for t in r.texts)


def test_multipart_json_text_part_is_walked():
    body, ct = _multipart(fields={"p": json.dumps({"q": "walked value"})})
    assert "walked value" in read_universal(body, ct, "x", L).texts


def test_multipart_part_charset():
    body = (f'--{BOUNDARY}\r\nContent-Disposition: form-data; name="p"\r\n'
            "Content-Type: text/plain; charset=iso-8859-1\r\n\r\n").encode() + "café plan".encode("latin-1") \
        + f"\r\n--{BOUNDARY}--\r\n".encode()
    assert "café plan" in read_universal(body, f"multipart/form-data; boundary={BOUNDARY}", "x", L).texts


def test_truncated_multipart_still_gives_its_first_text_field():
    body, ct = _multipart(fields={"prompt": "secret plan"}, files={"f": ("big.bin", b"\0" * 4096)})
    r = read_universal(body[:-2000], ct, "x", L, truncated=True)
    assert "secret plan" in r.texts and r.uploads_skipped == 1


def test_truncated_multipart_drops_last_unfinished_text_part():
    body, ct = _multipart(fields={"a": "first field", "b": "second field is cut off here"})
    cut = body[: body.index(b"second") + 8]
    r = read_universal(cut, ct, "x", L, truncated=True)
    assert "first field" in r.texts and not any("second" in t for t in r.texts)


def test_multipart_without_boundary_param():
    body, _ = _multipart(fields={"a": "x"})
    with pytest.raises(CannotCheck) as e:
        read_universal(body, "multipart/form-data", "x", L)
    assert e.value.reason == "undecodable"


def test_multipart_wrong_boundary():
    body, _ = _multipart(fields={"a": "secret"})
    with pytest.raises(CannotCheck) as e:
        read_universal(body, "multipart/form-data; boundary=other", "x", L)
    assert e.value.reason == "undecodable"


def test_multipart_missing_close_boundary_not_truncated_is_refused():
    body, ct = _multipart(fields={"a": "secret"})
    with pytest.raises(CannotCheck) as e:
        read_universal(body.replace(f"--{BOUNDARY}--\r\n".encode(), b""), ct, "x", L)
    assert e.value.reason == "undecodable"


def test_body_kind():
    assert body_kind("application/json", b"{}") == "text" and body_kind(None, b"{}") == "text"
    assert body_kind("image/png", b"") == "upload" and body_kind("application/octet-stream", b"") == "upload"
    body, ct = _multipart(fields={}, files={"f": ("a.pdf", b"%PDF")})
    assert body_kind(ct, body) == "upload"


@pytest.mark.parametrize("ct", ["audio/mpeg", "VIDEO/mp4", "application/pdf", "Application/ZIP; x=y"])
def test_body_kind_upload_types(ct):
    assert body_kind(ct, b"") == "upload"


def test_body_kind_multipart_text_only_and_garbage():
    body, ct = _multipart(fields={"a": "b"})
    assert body_kind(ct, body) == "text"
    assert body_kind("multipart/form-data; boundary=zz", b"garbage") == "text"
    assert body_kind("text/plain", b"x") == "text"


def test_raw_finds_text_runs_in_binary():
    r = read_raw(b"\x00\x01" + b"-----BEGIN RSA PRIVATE KEY-----" + b"\xff\x00", "x", L)
    assert r.level == "raw" and any("BEGIN RSA PRIVATE KEY" in t for t in r.texts)
    assert r.reader_version == "raw-1" and r.uploads_skipped == 0


def test_raw_short_runs_dropped_and_joined_entry():
    r = read_raw(b"short\x00abcdefgh\x01\x02ijklmnopq", "x", L)
    assert r.texts == ("abcdefgh", "ijklmnopq", "abcdefghijklmnopq")
    assert read_raw(b"\x00\x01\x02 abc", "x", L).texts == ()


def test_raw_utf8_text_and_tab_newline_kept():
    r = read_raw("\x00café au lait\tnoir\nfin\x00".encode(), "x", L)
    assert "café au lait\tnoir\nfin" in r.texts


def test_raw_caps_number_of_runs():
    data = b"\x00".join(b"abcdefghij" for _ in range(50))
    r = read_raw(data, "x", Limits(json_max_nodes=10))
    assert len(r.texts) == 11


@pytest.mark.parametrize("body", [b'{"p":"my card 4111 1111 1111 1111"}', b"my card 4111 1111 1111 1111"])
def test_form_labelled_body_is_still_scanned(body):
    r = read_universal(body, "application/x-www-form-urlencoded", "x", L)
    assert "my card 4111 1111 1111 1111" in r.texts


def test_normal_form_still_gives_values():
    r = read_universal(b"a=1&prompt=hello+4111", "application/x-www-form-urlencoded", "x", L)
    assert "hello 4111" in r.texts and "1" in r.texts


def test_form_json_containing_equals_and_ampersand():
    r = read_universal(b'{"p":"a=b&c 4111 1111 1111 1111"}', "application/x-www-form-urlencoded", "x", L)
    assert "a=b&c 4111 1111 1111 1111" in r.texts


def test_binary_part_without_filename_is_skipped_not_refused():
    body, ct = _multipart(fields={"prompt": "secret plan"})
    extra = (f'--{BOUNDARY}\r\nContent-Disposition: form-data; name="blob"\r\n'
             "Content-Type: application/octet-stream\r\n\r\n").encode() + b"\xff\xfe\x00\x81\r\n"
    body = extra + body
    r = read_universal(body, ct, "x", L)
    assert "secret plan" in r.texts and r.uploads_skipped == 1


def test_document_order_ndjson_and_array():
    assert read_universal(b'{"a":"one"}\n{"b":"two"}', "application/x-ndjson", "x", L).texts[-1] == "onetwo"
    r = read_universal(b'["4111 1111", " 1111 1111"]', "application/json", "x", L)
    assert r.texts[-1] == "4111 1111 1111 1111"


def _joined_after_each_view(r):
    start = 0
    for j in r.joined:
        assert r.texts[j] == "".join(r.texts[start:j]), r
        start = j + 1
    assert start == len(r.texts), r


def test_the_joined_entries_are_marked():          # final fix wave I2: the pipeline keeps only near_certain hits there
    r = read_universal(b'{"a":"one","b":"two"}', "application/json", "x", L)
    assert r.texts == ("one", "two", "onetwo") and r.joined == (2,)
    r = read_universal('{"a":"café","b":"thé"}'.encode(), "application/json; charset=iso-8859-1", "x", L)   # two views, each joined
    assert len(r.joined) == 2 and r.texts[-3:] == ("café", "thé", "caféthé")
    _joined_after_each_view(r)
    assert read_universal(b"{}", "application/json", "x", L).joined == ()
    r = read_raw(b"short\x00abcdefgh\x01\x02ijklmnopq", "x", L)
    assert r.joined == (2,) and r.texts[2] == "abcdefghijklmnopq"
    assert read_raw(b"\x00\x01\x02 abc", "x", L).joined == ()


def test_a_view_of_one_string_has_no_joined_entry():   # Plan 5 Task 3: it would be the same text, scanned twice
    r = read_universal(b'{"p": "bonjour"}', "application/json", "x", L)
    assert (r.texts, r.joined) == (("bonjour",), ())
    r = read_universal(b'{"p":"one"}', "application/json; charset=cp037", "x", L)      # two views of one string each
    assert len(r.texts) == 2 and r.texts[-1] == "one" and r.joined == ()
    r = read_universal(b'{"a":"one","b":"two"}', "application/json; charset=cp037", "x", L)    # the cp037 view is one string
    assert len(r.texts) == 4 and r.texts[1:] == ("one", "two", "onetwo") and r.joined == (3,)
    r = read_universal(b"a=one+two", "application/x-www-form-urlencoded", "x", L)
    assert (r.texts, r.joined) == (("one two",), ())
