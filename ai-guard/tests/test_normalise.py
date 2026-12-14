import base64
import gzip
import os
import time
import zlib

import brotli
import pytest

from ai_guard.limits import CannotCheck, Limits
from ai_guard.normalise import decode_body, normalise, to_text

L = Limits()
CARD = "4111111111111111"


def test_arabic_indic_digits():      assert normalise("٤١١١ ١١١١ ١١١١ ١١١١", L).clean == "4111 1111 1111 1111"
def test_zero_width_characters():    assert normalise("41​11 1111‍1111 11‮11", L).clean == "4111 11111111 1111"
def test_fullwidth_digits():         assert normalise("４１１１", L).clean == "4111"
def test_url_encoded():              assert normalise("4111%201111%201111%201111", L).clean == "4111 1111 1111 1111"
def test_original_is_kept():         assert normalise("٤١١١", L).original == "٤١١١"
def test_plus_is_not_a_space():      assert normalise("a+b", L).clean == "a+b"
def test_soft_hyphen_and_bom():      assert normalise("4\u00ad1\ufeff1\u2060\u2066", L).clean == "411"


def test_base64_two_layers():
    inner = base64.b64encode(b"card 4111 1111 1111 1111").decode()
    outer = base64.b64encode(inner.encode()).decode()
    assert any("4111 1111 1111 1111" in d for d in normalise(f"data: {outer}", L).decoded)


def test_base64_three_layers_cannot_be_checked():
    blob = b"card 4111 1111 1111 1111"
    for _ in range(3): blob = base64.b64encode(blob)
    with pytest.raises(CannotCheck) as e: normalise(blob.decode(), L)
    assert e.value.reason == "too_deep"


def test_base64_urlsafe_blob():
    raw = "secret ??>> 4111 1111 1111 1111".encode()
    b = base64.urlsafe_b64encode(raw).decode()
    assert any("4111 1111" in d for d in normalise(f"x {b}", L).decoded)


def test_binary_base64_is_ignored():
    assert normalise(base64.b64encode(os.urandom(64)).decode(), L).decoded == ()


def test_short_run_is_not_a_blob():
    assert normalise(base64.b64encode(b"hello").decode(), L).decoded == ()


def test_hex_blob():                 assert any(CARD in d for d in normalise("blob " + CARD.encode().hex(), L).decoded)


def test_oversized_binary_blob_is_ignored():   # image data URLs keep working
    n = normalise("data:image/png;base64," + base64.b64encode(os.urandom(375_000)).decode(), L)
    assert n.decoded == ()


def test_oversized_text_blob_is_over_cap():
    text = base64.b64encode((b"filler text line " * 40_000) + b" 4111 1111 1111 1111").decode()
    assert len(text) > 786_000 - 1000
    with pytest.raises(CannotCheck) as e: normalise(text, L)
    assert e.value.reason == "over_cap"


def test_cumulative_text_blobs_over_cap():
    lim = Limits(blob_max_bytes=100)
    text = " ".join(base64.b64encode(b"A card number 4111 %02d padding padding" % i).decode() for i in range(10))
    with pytest.raises(CannotCheck) as e: normalise(text, lim)
    assert e.value.reason == "over_cap"


def test_blobs_within_cap_are_all_decoded():
    lim = Limits(blob_max_bytes=1000)
    text = " ".join(base64.b64encode(b"A card number 4111 %02d padding padding" % i).decode() for i in range(10))
    assert len(normalise(text, lim).decoded) == 10


def test_time_budget():
    lim = Limits(time_budget_ms=0)
    with pytest.raises(CannotCheck) as e: normalise("a" * 1000, lim)
    assert e.value.reason == "time_budget"


def test_gzip_and_brotli_chain():
    body = brotli.compress(gzip.compress(b'{"p":"hello"}'))
    assert decode_body(body, "gzip, br", L) == b'{"p":"hello"}'


def test_codings_undone_in_reverse_order():
    # "br, gzip" means br applied first, then gzip
    body = gzip.compress(brotli.compress(b"hi"))
    assert decode_body(body, "br, gzip", L) == b"hi"
    assert decode_body(body, " BR , GZip ", L) == b"hi"


def test_identity_and_empty():
    assert decode_body(b"abc", None, L) == b"abc"
    assert decode_body(b"abc", "", L) == b"abc"
    assert decode_body(b"abc", "identity", L) == b"abc"


def test_deflate():
    assert decode_body(zlib.compress(b"hello"), "deflate", L) == b"hello"


def test_gzip_bomb_is_refused():
    with pytest.raises(CannotCheck) as e: decode_body(gzip.compress(b"\0" * 50_000_000), "gzip", L)
    assert e.value.reason == "over_cap"


def test_ratio_limit():
    lim = Limits(decompressed_cap=10_000_000, max_decompress_ratio=10)
    with pytest.raises(CannotCheck) as e: decode_body(gzip.compress(b"\0" * 1_000_000), "gzip", lim)
    assert e.value.reason == "over_cap"


def test_brotli_bomb_is_refused():
    with pytest.raises(CannotCheck) as e: decode_body(brotli.compress(b"\0" * 50_000_000), "br", L)
    assert e.value.reason == "over_cap"


def test_corrupt_stream():
    with pytest.raises(CannotCheck) as e: decode_body(b"not gzip at all", "gzip", L)
    assert e.value.reason == "undecodable"
    with pytest.raises(CannotCheck) as e: decode_body(b"\x01\x02garbage", "br", L)
    assert e.value.reason == "undecodable"


def test_unknown_content_encoding():
    with pytest.raises(CannotCheck) as e: decode_body(b"x", "gzip, x-thing", L)
    assert e.value.reason == "bad_encoding"


def test_cannotcheck_shape():
    e = CannotCheck("over_cap")
    assert e.reason == "over_cap" and str(e) == "over_cap"


def test_legacy_charsets_decode():   # Review Focus 5
    assert to_text("سري".encode("windows-1256"), "text/plain; charset=windows-1256") == "سري"
    assert to_text("confidentiel é".encode("iso-8859-1"), "application/json; charset=ISO-8859-1") == "confidentiel é"


def test_quoted_charset_and_default_and_bom():
    assert to_text("é".encode("latin-1"), 'text/plain; charset="latin-1"') == "é"
    assert to_text("é".encode(), None) == "é"
    assert to_text(b"\xef\xbb\xbfhi", "application/json") == "hi"


def test_unknown_charset():
    with pytest.raises(CannotCheck) as e: to_text(b"abc", "text/plain; charset=x-made-up")
    assert e.value.reason == "bad_encoding"


def test_invalid_utf8():
    with pytest.raises(CannotCheck) as e: to_text(b"\xff\xfe\xfa", "application/json")
    assert e.value.reason == "undecodable"


def test_dlp_patterns_importable():
    import dlp_patterns  # noqa: F401


def test_body_cap():
    with pytest.raises(CannotCheck) as e: decode_body(b"x" * (L.body_cap + 1), None, L)
    assert e.value.reason == "over_cap"


def test_no_stdlib_re_in_guard():
    import pathlib, re as _re
    for p in pathlib.Path(__file__).resolve().parents[1].glob("ai_guard/*.py"):
        assert not _re.search(r"^\s*(import re|from re import)\b", p.read_text(), _re.M), p


def test_concatenated_gzip_members_all_decoded():
    body = gzip.compress(b"benign ") + gzip.compress(b"SECRET")
    assert decode_body(body, "gzip", L) == b"benign SECRET"


def test_gzip_trailing_junk_is_undecodable():
    for junk in (b"junk", b"\x00", b"\x1f"):
        with pytest.raises(CannotCheck) as e: decode_body(gzip.compress(b"hi") + junk, "gzip", L)
        assert e.value.reason == "undecodable"


def test_deflate_trailing_bytes_are_undecodable():
    with pytest.raises(CannotCheck) as e: decode_body(zlib.compress(b"hi") + b"SECRET", "deflate", L)
    assert e.value.reason == "undecodable"
    raw = zlib.compressobj(wbits=-15); rawdata = raw.compress(b"hi") + raw.flush()
    with pytest.raises(CannotCheck) as e: decode_body(rawdata + b"SECRET", "deflate", L)
    assert e.value.reason == "undecodable"


def test_brotli_trailing_bytes_are_undecodable():
    for payload in (b"hi", os.urandom(150_000)):
        with pytest.raises(CannotCheck) as e: decode_body(brotli.compress(payload) + b"SECRET", "br", L)
        assert e.value.reason == "undecodable"


def test_many_member_gzip_bomb_is_over_cap():
    body = gzip.compress(b"\0" * 4096) * 2000
    with pytest.raises(CannotCheck) as e: decode_body(body, "gzip", L)
    assert e.value.reason == "over_cap"


# ---- decoy charsets (F5)

from ai_guard.normalise import alt_texts  # noqa: E402

_PROBE = "ma carte 4111 1111 1111 1111 exp 12/27"


@pytest.mark.parametrize("ct", ["application/json; charset=cp037", "application/x-ndjson; charset=cp500",
                                "application/problem+json; charset=cp037", "text/plain; charset=cp037"])
def test_a_declared_charset_is_kept_and_the_utf8_view_is_scanned_too(ct):   # R39: JSON or not
    cs = ct.split("charset=")[1]
    assert to_text(_PROBE.encode(), ct) == _PROBE.encode().decode(cs)
    assert alt_texts(_PROBE.encode(), ct) == [_PROBE]


@pytest.mark.parametrize("ct", ["application/json; charset=cp037", "text/plain; charset=cp500"])
def test_the_utf8_view_is_lenient(ct):
    data = _PROBE.encode() + b" \xff"
    assert alt_texts(data, ct) == [_PROBE + " \ufffd"]


@pytest.mark.parametrize("cs", ["utf-8", "UTF8", "utf-16", "utf-16le", "UTF-16BE", "utf-32", "utf-32-le"])
def test_json_keeps_the_unicode_charsets(cs):
    assert to_text(_PROBE.encode(cs), f"application/json; charset={cs}") == _PROBE


@pytest.mark.parametrize("cs", ["cp037", "cp500", "cp1140"])
def test_other_types_scan_the_utf8_view_too(cs):
    data = _PROBE.encode()
    assert to_text(data, f"text/plain; charset={cs}") == data.decode(cs)      # the declared view stays
    assert alt_texts(data, f"text/plain; charset={cs}") == [_PROBE]


def test_no_second_view_when_it_would_not_differ_or_the_charset_is_unicode():
    assert alt_texts(b"plain ascii", "text/plain; charset=iso-8859-1") == []
    assert alt_texts("سري".encode("windows-1256"), "text/plain; charset=windows-1256") == ["\ufffd\ufffd\ufffd"]
    assert alt_texts(_PROBE.encode("utf-8"), "application/json; charset=utf-8") == []
    assert alt_texts(_PROBE.encode(), "text/plain; charset=UTF-8") == []
    # R42: UTF-16/32 get the lenient UTF-8 view too; a genuine UTF-16 body reads as ASCII + NULs (no digit runs)
    [view] = alt_texts(_PROBE.encode("utf-16-le"), "application/json; charset=utf-16-le")
    assert "\x00" in view and "4111 1111" not in view
    assert alt_texts(_PROBE.encode(), "application/json; charset=utf-16") != []
    assert alt_texts(_PROBE.encode(), "text/plain") == []
    assert alt_texts(_PROBE.encode(), None) == []
    assert alt_texts(_PROBE.encode(), "text/plain; charset=x-made-up") == []
