"""Decode, decompress and normalise untrusted request bodies. All regexes use RE2."""
import base64
import binascii
import codecs
import time
import unicodedata
import zlib
from dataclasses import dataclass
from email.message import Message
from urllib.parse import unquote

import brotli
import re2

from .limits import CannotCheck, Limits


@dataclass(frozen=True)
class Normalised:
    original: str
    clean: str                 # URL-decoded once, NFKC, invisible/bidi controls removed, Unicode digits -> 0-9
    decoded: tuple[str, ...]   # text recovered from base64 / hex blobs, depth <= blob_decode_depth


# ---------------------------------------------------------------- decode_body

_CHUNK = 65536


def _limit(n_in: int, limits: Limits) -> int:
    return min(limits.decompressed_cap, limits.max_decompress_ratio * max(n_in, 1))


def _zlib_stream(data: bytes, wbits: int, limit: int, multi: bool = False) -> bytes:
    """Inflate. multi=True decodes every concatenated member (gzip); otherwise any
    bytes after the end of the stream are refused. limit is cumulative over all members."""
    out = bytearray()
    rest = data
    try:
        while True:
            d = zlib.decompressobj(wbits)
            buf = rest
            while True:
                chunk = d.decompress(buf, _CHUNK)
                out += chunk
                if len(out) > limit:
                    raise CannotCheck("over_cap")
                buf = d.unconsumed_tail
                if d.eof:
                    break
                if not buf and not chunk:
                    out += d.flush()
                    if len(out) > limit:
                        raise CannotCheck("over_cap")
                    break
            if not d.eof:
                raise CannotCheck("undecodable")   # truncated stream
            rest = d.unused_data
            if not rest:
                return bytes(out)
            if not multi:
                raise CannotCheck("undecodable")   # trailing bytes after end of stream
    except zlib.error as exc:
        raise CannotCheck("undecodable") from exc


def _brotli_stream(data: bytes, limit: int) -> bytes:
    d = brotli.Decompressor()
    out = bytearray()
    buf = data
    try:
        while True:
            chunk = d.process(buf, output_buffer_limit=_CHUNK)
            buf = b""
            out += chunk
            if len(out) > limit:
                raise CannotCheck("over_cap")
            if d.is_finished():
                return bytes(out)
            if not chunk and d.can_accept_more_data():
                raise CannotCheck("undecodable")   # truncated stream
    except brotli.error as exc:
        raise CannotCheck("undecodable") from exc


def _undo(coding: str, data: bytes, limits: Limits) -> bytes:
    limit = _limit(len(data), limits)
    if coding in ("gzip", "x-gzip"):
        return _zlib_stream(data, 16 + zlib.MAX_WBITS, limit, multi=True)
    if coding == "deflate":
        try:
            return _zlib_stream(data, zlib.MAX_WBITS, limit)
        except CannotCheck as exc:
            if exc.reason != "undecodable":
                raise
            return _zlib_stream(data, -zlib.MAX_WBITS, limit)   # raw deflate sent by some clients
    if coding == "br":
        return _brotli_stream(data, limit)
    raise CannotCheck("bad_encoding")


def decode_body(raw: bytes, content_encoding: str | None, limits: Limits) -> bytes:
    """Undo Content-Encoding. Codings are listed in the order applied (RFC 9110 8.4),
    so they are undone in reverse order."""
    if len(raw) > limits.body_cap:
        raise CannotCheck("over_cap")
    codings = [t.strip().lower() for t in (content_encoding or "").split(",")]
    codings = [t for t in codings if t and t != "identity"]
    for coding in reversed(codings):
        if coding not in ("gzip", "x-gzip", "deflate", "br"):
            raise CannotCheck("bad_encoding")
    data = raw
    for coding in reversed(codings):
        data = _undo(coding, data, limits)
    return data


# -------------------------------------------------------------------- to_text

_UNICODE_CODECS = {"utf-8", "utf-8-sig", "utf-16", "utf-16-le", "utf-16-be", "utf-32", "utf-32-le", "utf-32-be"}


def _declared_charset(content_type: str | None) -> str | None:
    if not content_type:
        return None
    m = Message()
    m["content-type"] = content_type
    cs = m.get_content_charset()
    return cs.strip() if cs else None


def _codec(charset: str) -> str:
    try:
        return codecs.lookup(charset).name
    except LookupError as exc:
        raise CannotCheck("bad_encoding") from exc


def to_text(data: bytes, content_type: str | None) -> str:
    """Decode with the declared charset (default UTF-8); alt_texts() gives the other view to scan."""
    codec = _codec(_declared_charset(content_type) or "utf-8")
    try:
        text = data.decode(codec)
    except LookupError as exc:                 # a codec that is not a text encoding (base64, rot13)
        raise CannotCheck("bad_encoding") from exc
    except (UnicodeDecodeError, ValueError) as exc:
        raise CannotCheck("undecodable") from exc
    return text.removeprefix("\ufeff")


def alt_texts(data: bytes, content_type: str | None) -> list[str]:
    """Other views of the body a receiver may read (R39, R42): when the body declares any charset other
    than exactly UTF-8 (a non-Unicode decoy such as cp037, or UTF-16/32 on a body that is really UTF-8),
    the lenient UTF-8 view of the same bytes (errors="replace"), so a decoy charset cannot turn the
    digits into other letters or CJK, even with an invalid byte added. Genuine UTF-16/32 text read this
    way is ASCII interleaved with NULs, so it forms no digit runs. Empty when it is the same text as
    to_text(), or when the declared decode fails (see lenient_text). Never raises."""
    try:
        charset = _declared_charset(content_type)
        if charset is None or _codec(charset) == "utf-8":
            return []
        view = lenient_text(data)
        return [view] if view != to_text(data, content_type) else []
    except CannotCheck:
        return []


def lenient_text(data: bytes) -> str:
    """The body read the way a receiver that ignores the declared charset reads it."""
    return data.decode("utf-8", errors="replace").removeprefix("\ufeff")


# ------------------------------------------------------------------ normalise

_INVISIBLE = {0x00AD, 0xFEFF}
_INVISIBLE.update(range(0x200B, 0x2010))
_INVISIBLE.update(range(0x202A, 0x202F))
_INVISIBLE.update(range(0x2060, 0x2065))
_INVISIBLE.update(range(0x2066, 0x206A))
_STRIP = {cp: None for cp in _INVISIBLE}

_B64_RUN = re2.compile(r"[A-Za-z0-9+/=_-]{24,}")
_HEX_RUN = re2.compile(r"[0-9a-fA-F]{32,}")
_B64_TO_STD = bytes.maketrans(b"-_", b"+/")


class _Deadline:
    def __init__(self, ms: int):
        self.end = time.monotonic() + ms / 1000.0

    def check(self) -> None:
        if time.monotonic() >= self.end:
            raise CannotCheck("time_budget")


def _digits(s: str) -> str:
    if s.isascii():
        return s
    out = []
    for ch in s:
        if ch.isascii():
            out.append(ch)
        else:
            d = unicodedata.decimal(ch, None)
            out.append(str(d) if d is not None else ch)
    return "".join(out)


def _clean(text: str) -> str:
    s = unquote(text)
    s = unicodedata.normalize("NFKC", s)
    s = s.translate(_STRIP)
    return _digits(s)


def _as_text(b: bytes) -> str | None:
    """Return the text if b is valid UTF-8 and mostly printable, else None."""
    if not b or b"\0" in b:
        return None
    try:
        t = b.decode("utf-8")
    except UnicodeDecodeError:
        return None
    printable = sum(1 for c in t if c.isprintable() or c in "\n\r\t")
    if printable < 0.9 * len(t):
        return None
    return t


def _b64(run: str) -> bytes | None:
    s = run.rstrip("=").encode("ascii")
    if b"=" in s:
        return None
    s = s.translate(_B64_TO_STD)
    if len(s) % 4 == 1:
        s = s[:-1]
    s += b"=" * (-len(s) % 4)
    try:
        return base64.b64decode(s, validate=True)
    except (binascii.Error, ValueError):
        return None


_SNIFF_BYTES = 3072


def _looks_like_text(b: bytes) -> bool:
    """Lenient check for a truncated prefix: text unless it has NUL or is mostly unprintable."""
    if not b or b"\0" in b:
        return False
    t = b.decode("utf-8", errors="ignore")
    if not t:
        return False
    return sum(1 for c in t if c.isprintable() or c in "\n\r\t") >= 0.9 * len(t)


def _candidates(run: str):
    """(kind, estimated decoded size) for each way a run may be decoded."""
    if len(run) >= 32 and len(run) % 2 == 0 and _HEX_RUN.fullmatch(run):
        yield "hex", len(run) // 2
    yield "b64", len(run) * 3 // 4


def _decode(kind: str, run: str) -> bytes | None:
    return bytes.fromhex(run) if kind == "hex" else _b64(run)


def _blob_texts(text: str, dl: _Deadline, limits: Limits, total):
    """Yield text decoded from each blob in text. total() is the decoded text bytes so far.
    A blob (or the running total) that would exceed blob_max_bytes is sniffed on its first
    3 KiB: text -> CannotCheck(over_cap); binary -> ignored. Other binary results are skipped."""
    cap = limits.blob_max_bytes
    for m in _B64_RUN.finditer(text):
        dl.check()
        run = m.group(0)
        for kind, est in _candidates(run):
            if est > cap or total() + est > cap:
                prefix = run[: _SNIFF_BYTES * 2] if kind == "hex" else run[: _SNIFF_BYTES // 3 * 4]
                head = _decode(kind, prefix)
                if head is not None and _looks_like_text(head):
                    raise CannotCheck("over_cap")
                continue
            raw = _decode(kind, run)
            if raw is None:
                continue
            t = _as_text(raw)
            if t is not None:
                yield t
                break


def normalise(text: str, limits: Limits) -> Normalised:
    dl = _Deadline(limits.time_budget_ms)
    dl.check()
    clean = _clean(text)
    dl.check()

    decoded: list[str] = []
    total = 0

    def scan(s: str, layer: int) -> None:
        nonlocal total
        for t in _blob_texts(s, dl, limits, lambda: total):
            if layer >= limits.blob_decode_depth:
                # a further layer would be needed: cannot be checked fully
                raise CannotCheck("too_deep")
            total += len(t.encode("utf-8"))
            decoded.append(t)
            scan(t, layer + 1)

    scan(clean, 0)
    return Normalised(original=text, clean=clean, decoded=tuple(decoded))
