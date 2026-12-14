"""Universal reader: pull human-written strings out of a request body without knowing the app."""
import json
import urllib.parse
from email.message import Message
from email.parser import BytesParser
from email.policy import HTTP

from ..limits import CannotCheck, Limits
from ..normalise import alt_texts, to_text
from .types import ReadResult

_UPLOAD_TYPES = {"application/pdf", "application/zip", "application/octet-stream"}
_UPLOAD_PREFIXES = ("image/", "audio/", "video/")
_NON_TEXT = {"application/x-protobuf", "application/protobuf", "application/vnd.google.protobuf",
             "application/msgpack", "application/x-msgpack"} | _UPLOAD_TYPES
_NDJSON = {"application/x-ndjson", "application/ndjson", "application/jsonl", "application/x-jsonlines"}
_FORM = "application/x-www-form-urlencoded"
_MULTIPART = "multipart/form-data"


def _media_type(content_type: str | None) -> str:
    if not content_type:
        return ""
    return content_type.split(";", 1)[0].strip().lower()


def _is_upload_type(mt: str) -> bool:
    return mt in _UPLOAD_TYPES or mt.startswith(_UPLOAD_PREFIXES)


# ---------------------------------------------------------------- multipart

def _parse_multipart(body: bytes, content_type: str, *, truncated: bool = False):
    """Return the parsed message or raise CannotCheck("undecodable")."""
    head = Message()
    head["content-type"] = content_type
    if not head.get_boundary():
        raise CannotCheck("undecodable")
    try:
        msg = BytesParser(policy=HTTP).parsebytes(b"Content-Type: " + content_type.encode("utf-8", "replace")
                                                  + b"\r\n\r\n" + body)
    except RecursionError as exc:
        raise CannotCheck("too_deep") from exc
    except Exception as exc:  # the parser must never take the guard down
        raise CannotCheck("undecodable") from exc
    if not msg.is_multipart():
        raise CannotCheck("undecodable")
    if not truncated:
        try:
            defective = any(p.defects for p in msg.walk())
        except RecursionError as exc:
            raise CannotCheck("too_deep") from exc
        if defective:
            raise CannotCheck("undecodable")
    return msg


def _leaves(part):
    if part.is_multipart():
        try:
            yield from (p for p in part.walk() if not p.is_multipart())
        except RecursionError as exc:
            raise CannotCheck("too_deep") from exc
    else:
        yield part


def body_kind(content_type: str | None, body: bytes) -> str:
    mt = _media_type(content_type)
    if _is_upload_type(mt):
        return "upload"
    if mt == _MULTIPART:
        try:
            msg = _parse_multipart(body, content_type or "", truncated=True)
            for top in msg.get_payload():
                for leaf in _leaves(top):
                    if leaf.get_filename() is not None:
                        return "upload"
        except CannotCheck:
            return "text"
    return "text"


# --------------------------------------------------------------------- walk

def _looks_json(s: str) -> bool:
    t = s.lstrip()
    return t[:1] in ("{", "[")


def _loads(s: str):
    """Parse JSON; ValueError if not JSON; CannotCheck if too deep for the parser."""
    try:
        return json.loads(s)
    except RecursionError as exc:
        raise CannotCheck("too_deep") from exc


def _walk(roots: list, limits: Limits) -> list[str]:
    """Iterative walk. roots are (value, depth) pairs. Depth and node count are shared
    across every nested JSON level."""
    out: list[str] = []
    stack = list(reversed(roots))          # popped from the end: keeps document order
    nodes = 0
    while stack:
        value, depth = stack.pop()
        nodes += 1
        if nodes > limits.json_max_nodes:
            raise CannotCheck("too_deep")
        if isinstance(value, str):
            out.append(value)
            if _looks_json(value):
                try:
                    inner = _loads(value.strip())
                except ValueError:
                    continue
                if isinstance(inner, (dict, list)):
                    stack.append((inner, depth))
        elif isinstance(value, bool) or value is None or isinstance(value, float):
            continue
        elif isinstance(value, int):
            digits = str(abs(value))
            if len(digits) >= 8:
                out.append(str(value))
        elif isinstance(value, (dict, list)):
            depth += 1
            if depth > limits.json_max_depth:
                raise CannotCheck("too_deep")
            children = value.values() if isinstance(value, dict) else value
            # reversed so strings come out in document order
            stack.extend((c, depth) for c in reversed(list(children)))
    return out


def _result(app: str, strings: list[str], uploads: int = 0, *, more_views: tuple[list[str], ...] = ()) -> ReadResult:
    """Each view's strings, then that view's strings joined (a number cut across fields). A view of one
    string has no joined entry: it would be the same text, scanned twice."""
    texts: tuple[str, ...] = ()
    joined: tuple[int, ...] = ()
    for view in (strings, *more_views):
        texts += tuple(view)
        if len(view) > 1:
            joined += (len(texts),)
            texts += ("".join(view),)
    return ReadResult(app=app, level="universal", texts=texts, uploads_skipped=uploads,
                      reader_version="universal-1", joined=joined)


def _views(body: bytes, content_type: str | None) -> list[str]:
    """The declared-charset text, then any other view a receiver may read (normalise.alt_texts)."""
    return [to_text(body, content_type), *alt_texts(body, content_type)]


def _json_or_text(text: str, limits: Limits, mt: str) -> list[str]:
    """JSON document, NDJSON, or (failing both) one text value."""
    if _looks_json(text):
        try:
            return _walk([(_loads(text.strip()), 0)], limits)
        except ValueError:
            pass
    if mt in _NDJSON or "\n" in text.strip():
        lines = [ln for ln in text.splitlines() if ln.strip()]
        if lines:
            try:
                return _walk([(_loads(ln.strip()), 0) for ln in lines], limits)
            except ValueError:
                pass
    return _walk([(text, 0)], limits)


def _read_multipart(body: bytes, content_type: str, limits: Limits, truncated: bool):
    msg = _parse_multipart(body, content_type, truncated=truncated)
    parts = list(msg.get_payload())
    strings: list[str] = []
    skipped = 0
    if truncated and parts:
        unfinished = parts.pop()          # not read, but an unfinished upload still counts as skipped
        skipped += sum(1 for leaf in _leaves(unfinished) if leaf.get_filename() is not None)
    for top in parts:
        for leaf in _leaves(top):
            if leaf.get_filename() is not None:
                skipped += 1
                continue
            if _is_upload_type(leaf.get_content_type()) or leaf.get_content_type() in _NON_TEXT:
                skipped += 1
                continue
            payload = leaf.get_payload(decode=True) or b""
            ctype = leaf.get("Content-Type")
            for text in _views(payload, str(ctype) if ctype is not None else None):
                strings.extend(_json_or_text(text, limits, ""))
                if len(strings) > limits.json_max_nodes:
                    raise CannotCheck("too_deep")
    return strings, skipped


def read_universal(body: bytes, content_type: str | None, app: str, limits: Limits,
                   *, truncated: bool = False) -> ReadResult | None:
    mt = _media_type(content_type)
    if mt == _MULTIPART:
        strings, skipped = _read_multipart(body, content_type or "", limits, truncated)
        return _result(app, strings, skipped)
    if mt in _NON_TEXT or mt.startswith(_UPLOAD_PREFIXES) or mt.startswith("application/grpc"):
        return None
    textual = mt == "" or mt.startswith("text/")
    is_json_type = mt == "application/json" or mt.endswith("+json") or mt in _NDJSON
    if mt == _FORM:
        first, *more = [_form_strings(text, limits) for text in _views(body, content_type)]
        return _result(app, first, more_views=tuple(more))
    if not (textual or is_json_type) and body.lstrip()[:1] not in (b"{", b"["):
        return None                        # unknown type that does not look like JSON
    first, *more = [_json_or_text(text, limits, mt) for text in _views(body, content_type)]
    return _result(app, first, more_views=tuple(more))


def _form_strings(text: str, limits: Limits) -> list[str]:
    if _looks_json(text):
        try:
            return _walk([(_loads(text.strip()), 0)], limits)
        except ValueError:
            pass
    try:
        pairs = urllib.parse.parse_qsl(text, keep_blank_values=True, max_num_fields=limits.json_max_nodes)
    except ValueError as exc:
        raise CannotCheck("too_deep") from exc
    values = [v if v else k for k, v in pairs]
    values = [v for v in values if v]
    if not values:
        values = [text]
    return _walk([(v, 0) for v in values], limits)
