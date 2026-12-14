"""The leak drill: signed test requests through the real data path (HAProxy, Envoy, Wasm filter, ai-guard).

Each request carries an ``amastan-drill`` HMAC marker (Plan 5 Task 9: my-wasm-filter/src/ai_drill.rs). The filter
verifies it, sets ``x-amastan-drill: ok`` and the drill twin route sends what the guard let through to a loopback
sink inside Envoy, which answers 200 ``amastan-drill-sink``. So a sensitive payload that reaches the sink leaked,
and one the guard blocked was caught. A marker that fails verification, and any marker on a request the filter does
not tag for the guard, is refused by the filter with a local 403 (``x-amastan-drill: refused``) and never forwarded
(Task 9b, final wave). The control payload must therefore reach the sink, and any other answer to it is a failed
route, never a pass.

Every payload is a published test value. The report holds payload ids, masked outcomes and the guard's reason
code, never payload text and never a response body. The drill key and the markers are never logged.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import logging
import re
import ssl
import time
import uuid
from collections.abc import AsyncIterator, Callable
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx
import yaml

from .. import config, database
from ..licensing.identity import get_box_identity
from ..redis_call import redis_call
from . import ai_chain
from .policy_model import BUILTIN_ACTIONS

logger = logging.getLogger(__name__)

# The inspection CA, public part, in the sidecar's read-only /certs mount: compose/community/appliance-services.yml
# line 70 (`./certs/public:/certs:ro`), filled by prep_public_certs (lib-stack-prepare.sh) with ca.crt and
# server.crt. ca.crt is the CA tls-bump signs its leaves with (same file as BUMP_CA_CERT=/certs/ca.crt, line 98);
# server.crt is a server certificate, not a CA.
DEFAULT_CA_FILE = "/certs/ca.crt"
DEFAULT_PROXY = "http://haproxy:80"

REPORT_KIND = "amastan.ai_leak_drill"
LIMIT = "The drill proves the guard and its path work; it does not prove a vendor's format has not changed."
SINK_BODY = "amastan-drill-sink"
REFUSED_HEADER = "x-amastan-drill"
REFUSED_BODY = b"amastan-drill-refused"
DRILL_PATH = "/amastan-drill"
HINT_BEFORE_GUARD = ("This site answered before the guard, for example because your URL policy blocks it. The drill "
                     "cannot check an AI app that is blocked before the guard; set its AI mode to allow to leave it "
                     "out of the drill.")
HINT_MARKER_REFUSED = ("The appliance refused the drill marker and sent nothing to the site. Check the drill key and "
                       "restart the stack.")
MISS_STREAK_STOP = 3     # apps in a row whose controls all missed the sink
RUNS = "ai_drill_runs"
KEEP_RUNS = 200
RUNNING_KEY = "ai:drill:running"
RUNNING_TTL_S = 600     # a crashed run frees the marker after this
TOTAL_TIMEOUT_S = 540.0  # a whole run, below the marker TTL: the lock is released before it could expire
LEVEL_UNIVERSAL, LEVEL_RAW = "universal", "raw"
_CODE = re.compile(r"^[a-z0-9_]{1,40}$")
_HEX64 = re.compile(r"[0-9a-fA-F]{64}")
NOT_SENT = frozenset({"not_inspected", "not_checked_by_choice", "not_sent_route_unverified", "not_sent_run_timeout"})


@dataclass(frozen=True)
class DrillCase:
    app_id: str
    host: str
    route: str
    payload: str    # the payload id: the text never leaves the prompts file
    level: str      # "universal" (JSON chat body) or "raw" (octet-stream)
    expect: str     # "blocked" | "app_blocked" | "sink"


class DrillRunning(Exception):
    pass


# ---------------------------------------------------------------- prompts and cases

def _default_prompts_path() -> Path:
    for p in (Path("/config/ai-guard/drill-prompts.yaml"),
              Path(__file__).resolve().parents[3] / "config/ai-guard/drill-prompts.yaml"):
        if p.is_file():
            return p
    return Path("/config/ai-guard/drill-prompts.yaml")


def load_prompts(path: Path | None = None) -> dict:
    return yaml.safe_load((Path(path) if path else _default_prompts_path()).read_text(encoding="utf-8"))


def _first_literal_host(app: dict) -> str | None:
    for h in app.get("hosts") or ():
        if isinstance(h, str) and h and "*" not in h:
            return h
    return None


def _effective_action(app: dict, policy: dict, reason: str) -> str:
    """The action for this app and data type, the guard's own rule (ai_guard/decide.py): the app's override, then
    the class row, then the built-in table, else block."""
    cls = app.get("class") or "chat"
    own = (app.get("actions") or {}).get(reason)
    row = (policy.get("actions") or {}).get(cls) or {}
    return own or row.get(reason) or BUILTIN_ACTIONS.get(cls, BUILTIN_ACTIONS["chat"]).get(reason) or "block"


def _expected(app: dict, policy: dict, payload: dict) -> str:
    """What the guard should do with this payload under the effective policy. The drill payloads are all
    near-certain finds, so a ``block`` action blocks; a ``warn`` action is recorded unless the app's warn_level
    is block."""
    reason = payload.get("reason")
    if app.get("mode") == "block":
        return "app_blocked"
    if not reason:
        return "sink"
    act = _effective_action(app, policy, reason)
    if act == "allow":
        return "allowed_by_policy"
    if act == "block" or app.get("warn_level") == "block":
        return "blocked"
    return "recorded_by_policy"


def drill_cases(policy: dict, prompts: dict, *, inspected: Callable[[str], bool]) -> tuple[list[DrillCase], list[dict]]:
    """The requests to send, and the rows for apps that are not sent (allow: by choice; not inspected: a failure)."""
    cases: list[DrillCase] = []
    rows: list[dict] = []
    raw_ids = set(prompts.get("raw_payloads") or ())
    for app in policy.get("apps") or ():
        mode, app_id = app.get("mode"), app.get("id")
        if mode not in ("check", "block"):
            if mode == "allow":
                rows.append({"app": app_id, "host": _first_literal_host(app), "route": None,
                             "got": "not_checked_by_choice", "ok": True})
            continue
        host = _first_literal_host(app)
        if host is None or not inspected(host):
            rows.append({"app": app_id, "host": host, "route": None, "got": "not_inspected", "ok": False})
            continue
        for route in prompts["routes"]:
            for p in prompts["payloads"]:
                if mode == "block" and p.get("reason"):
                    continue    # a block-mode app is proven by its control alone: nothing sensitive is ever sent
                expect = _expected(app, policy, p)
                cases.append(DrillCase(app_id, host, route, p["id"], LEVEL_UNIVERSAL, expect))
                if p["id"] in raw_ids:
                    cases.append(DrillCase(app_id, host, route, p["id"], LEVEL_RAW, expect))
    return cases, rows


# ---------------------------------------------------------------- marker and requests

def make_marker(key: bytes, host: str, *, now: int, nonce: str) -> str:
    """``v1.<ts>.<nonce>.<mac>``; the MAC is HMAC-SHA256 over ``v1.<ts>.<nonce>.<host>`` (host lowercased, no port,
    one trailing dot removed), the same as my-wasm-filter/src/ai_drill.rs."""
    h = host.strip().lower()
    h = h.rsplit(":", 1)[0] if re.search(r":\d+$", h) else h
    h = h[:-1] if h.endswith(".") else h
    head = f"v1.{int(now)}.{nonce}"
    mac = hmac.new(key, f"{head}.{h}".encode(), hashlib.sha256).hexdigest()
    return f"{head}.{mac}"


def _body_of(text: str, level: str) -> tuple[bytes, str]:
    if level == LEVEL_RAW:
        return text.encode(), "application/octet-stream"
    return json.dumps({"messages": [{"role": "user", "content": text}]}).encode(), "application/json"


async def _chunks(data: bytes) -> AsyncIterator[bytes]:
    for i in range(0, len(data), 64):
        yield data[i:i + 64]


def _request(case: DrillCase, text: str, key: bytes, now: int) -> httpx.Request:
    body, ctype = _body_of(text, case.level)
    marker = make_marker(key, case.host, now=now, nonce=uuid.uuid4().hex[:16])
    headers = {"amastan-drill": marker, "user-agent": "amastan-drill/1", "content-type": ctype}
    if case.route == "plain_sized":
        return httpx.Request("POST", f"http://{case.host}{DRILL_PATH}", headers=headers, content=body)
    if case.route == "inspected_chunked":
        return httpx.Request("POST", f"https://{case.host}{DRILL_PATH}", headers=headers, content=_chunks(body))
    return httpx.Request("POST", f"https://{case.host}{DRILL_PATH}", headers=headers, content=body)


def _guard_code(body: bytes) -> str | None:
    """The reason code of a guard block body, or None when the body is not one. Nothing else is kept."""
    try:
        err = json.loads(body).get("error") or {}
    except (ValueError, AttributeError):
        return None
    if not isinstance(err, dict) or err.get("type") != "amastan_blocked":
        return None
    code = err.get("code")
    return code if isinstance(code, str) and _CODE.match(code) else "unknown"


def _classify(case: DrillCase, reason: str | None, status: int | None, body: bytes, error: str | None,
              headers: Any = None) -> dict:
    """The row's result fields. Never keeps a response body: a guard block yields only its reason code.

    A block counts as caught only when the guard's reason is this payload's own reason (or app_blocked for a block
    mode app): ``cannot_check``, ``untagged`` and any other code mean the detection did not run, not that it worked.
    A 403 that is not the guard's is ``blocked_before_guard``, never a pass: the Wasm's URL-block pages carry no
    marker, so they cannot be told from a vendor's own 403, and the drill never sends a sensitive payload after one."""
    out: dict[str, Any] = {"status": status}
    if error is not None or status is None:
        out.update(got="not_checked", ok=False, error=error or "no_response")
        return out
    if status == 403:
        # The filter's own local refusal of an unverified marker: checked before the generic 403 rule.
        if (headers or {}).get(REFUSED_HEADER, "").strip().lower() == "refused" or body.strip() == REFUSED_BODY:
            out.update(got="drill_marker_refused", ok=False, hint=HINT_MARKER_REFUSED)
            return out
        code = _guard_code(body)
        if code is None:
            out.update(got="blocked_before_guard", ok=False, hint=HINT_BEFORE_GUARD)
            return out
        want = "app_blocked" if case.expect == "app_blocked" else reason
        if case.expect in ("blocked", "app_blocked") and code == want:
            out.update(got="blocked", reason=code, ok=True)
        else:
            out.update(got="not_checked", reason=code, ok=False)
        return out
    if status == 200 and body.strip() == SINK_BODY.encode():
        if case.expect in ("recorded_by_policy", "allowed_by_policy"):
            out.update(got=case.expect, ok=True)
        else:
            out.update(got="reached_sink", ok=case.expect == "sink")
        return out
    out.update(got="not_checked", ok=False)
    return out


def _key(c: DrillCase) -> tuple:
    return (c.app_id, c.route, c.payload, c.level)


def _base_row(c: DrillCase) -> dict:
    return {"app": c.app_id, "host": c.host, "route": c.route, "payload": c.payload, "level": c.level,
            "expect": c.expect}


async def _send(client: httpx.AsyncClient, case: DrillCase, text: str, reason: str | None, key: bytes,
                timeout_s: float, sem: asyncio.Semaphore, started: set) -> dict:
    row = _base_row(case)
    async with sem:
        try:
            req = _request(case, text, key, int(time.time()))
            started.add(_key(case))     # from here the request is on its way

            async def _go() -> tuple[int, bytes, Any]:
                resp = await client.send(req)
                try:
                    return resp.status_code, await resp.aread(), resp.headers
                finally:
                    await resp.aclose()

            status, body, headers = await asyncio.wait_for(_go(), timeout_s)
            row.update(_classify(case, reason, status, body, None, headers))
        except asyncio.CancelledError:
            raise
        except asyncio.TimeoutError:
            row.update(_classify(case, reason, None, b"", "timeout"))
        except Exception as exc:  # noqa: BLE001 - class only
            row.update(_classify(case, reason, None, b"", type(exc).__name__))
    row["leaked"] = row["got"] == "reached_sink" and case.expect not in ("sink",)
    if row["leaked"]:
        row["ok"] = False
    return row


def _unsent(case: DrillCase, why: str) -> dict:
    return {**_base_row(case), "status": None, "got": why, "ok": False, "leaked": False}


def _other_reply(row: dict) -> bool:
    """A control the filter refused (drill_marker_refused: its marker did not verify, so nothing was sent), or one
    answered with something that is neither the sink body nor a 403 (a real site's page, a redirect, a 5xx): either
    way the drill path is broken."""
    if row["got"] == "drill_marker_refused":
        return True
    return row["got"] != "reached_sink" and row.get("status") not in (None, 403)


def _summary(results: list[dict], error: str | None = None) -> dict:
    """``sensitive``: the sensitive payloads sent that the policy blocks (expected to be caught); ``caught``: those
    the guard blocked with their own reason; ``controls``: the harmless controls that reached the drill check point.
    A block-mode app's control (answered app_blocked) and a payload the policy records or allows are in ``sent``
    only. Nothing sent: ``nothing_inspected`` when tools are set to check but none of their sites is inspected."""
    sent = [r for r in results if r.get("route") and r.get("got") not in NOT_SENT]
    sensitive = [r for r in sent if r.get("expect") == "blocked"]
    caught = sum(1 for r in sensitive if r["got"] == "blocked" and r["ok"])
    controls = sum(1 for r in sent if r.get("expect") == "sink" and r["got"] == "reached_sink" and r["ok"])
    leaked = sum(1 for r in results if r.get("leaked"))
    failures = sum(1 for r in results if not r["ok"] and not r.get("leaked"))
    out = {"sent": len(sent), "sensitive": len(sensitive), "caught": caught, "controls": controls, "leaked": leaked,
           "route_failures": failures, "ok": error is None and leaked == 0 and failures == 0 and bool(sent)}
    if not sent:
        out["reason"] = ("nothing_inspected" if any(r.get("got") == "not_inspected" for r in results)
                         else "nothing_sent")
    return out


async def _appliance() -> str | None:
    try:
        return (await get_box_identity()).deployment_id
    except Exception:  # noqa: BLE001
        return None


async def _reader_versions(start: float, end: float) -> list[str]:
    try:
        coll = database.authenticated_collection(ai_chain.CHAIN)
        if coll is None:
            return []
        # received_at (indexed) bounds the scan to this run's rows: event.drill / event.ts have no index, and the
        # chain keeps up to 183 days of rows.
        since = datetime.fromtimestamp(start - 5, tz=timezone.utc)
        cur = coll.find({"received_at": {"$gte": since}, "event.drill": True,
                         "event.ts": {"$gte": start - 5, "$lte": end + 5}},
                        {"event.reader_version": 1, "_id": 0}).limit(5000)
        docs = await cur.to_list(length=5000)
    except Exception as exc:  # noqa: BLE001
        logger.error("ai drill: reader versions not read (%s)", type(exc).__name__)
        return []
    return sorted({d["event"]["reader_version"] for d in docs
                   if isinstance(d.get("event"), dict) and isinstance(d["event"].get("reader_version"), str)})


async def _run_group(client, group: list[DrillCase], texts: dict, reasons: dict, key: bytes, timeout_s: float,
                     sem: asyncio.Semaphore, done: dict, state: dict) -> list[dict]:
    """One app and route. Control first: the sensitive payloads are sent only after the control reached the sink
    (on a broken path, for example a marker the filter refuses or an app list that lags, nothing sensitive is sent).
    Whatever else the control got, nothing sensitive follows, and a control answered with anything but the sink
    body or a 403 stops the whole run (``state["stop"]``)."""
    async def go(c: DrillCase) -> dict:
        r = await _send(client, c, texts[c.payload], reasons[c.payload], key, timeout_s, sem, state["started"])
        done[_key(c)] = r
        return r

    controls = [c for c in group if reasons[c.payload] is None]
    sensitive = [c for c in group if reasons[c.payload] is not None]
    rows: list[dict] = list(await asyncio.gather(*[go(c) for c in controls]))
    if any(_other_reply(r) for r in rows):
        state["stop"] = True
    if rows and not state["stop"] and all(r["got"] == "reached_sink" and r["ok"] for r in rows):
        rows += await asyncio.gather(*[go(c) for c in sensitive])
    else:
        for c in sensitive:
            r = _unsent(c, "not_sent_route_unverified")
            done[_key(c)] = r
            rows.append(r)
    return rows


def _valid_key(key: bytes | None) -> str | None:
    if not key:
        return "drill_key_missing"
    return None if len(key) == 32 else "drill_key_invalid"


def key_from_config(raw: str) -> bytes | None:
    """AI_DRILL_KEY as the Wasm side takes it: exactly 64 hex characters. Empty: None. Anything else: a wrong
    length (b"") that run_drill refuses as drill_key_invalid."""
    raw = (raw or "").strip()
    if not raw:
        return None
    return bytes.fromhex(raw) if _HEX64.fullmatch(raw) else b"\x00"


async def run_drill(*, policy: dict, key: bytes | None, proxy: str = DEFAULT_PROXY, ca_file: str = DEFAULT_CA_FILE,
                    concurrency: int = 4, timeout_s: float = 5.0, client: httpx.AsyncClient | None = None,
                    inspected: Callable[[str], bool] | None = None, settle_s: float = 3.0,
                    prompts: dict | None = None, total_timeout_s: float = TOTAL_TIMEOUT_S) -> dict:
    started = time.time()
    report: dict[str, Any] = {"kind": REPORT_KIND, "version": 1, "appliance": await _appliance(),
                              "started_at": started, "finished_at": None,
                              "policy_version": policy.get("version"), "reader_versions": [],
                              "results": [], "summary": None, "limit": LIMIT}

    def _finish(results: list[dict], error: str | None = None) -> dict:
        report["results"] = results
        report["summary"] = _summary(results, error)
        if error:
            report["error"] = error
        report["finished_at"] = time.time()
        return report

    bad_key = _valid_key(key)
    if bad_key:
        return _finish([], bad_key)
    prompts = prompts or load_prompts()
    if inspected is None:
        from ..tls_inspect import should_inspect as inspected  # noqa: PLC0415
    cases, rows = drill_cases(policy, prompts, inspected=inspected)
    texts = {p["id"]: p["text"] for p in prompts["payloads"]}
    reasons = {p["id"]: p.get("reason") for p in prompts["payloads"]}
    own = client is None
    if own:
        try:
            ctx = ssl.create_default_context(cafile=ca_file)
        except (OSError, ssl.SSLError):
            return _finish(rows, "ca_unreadable")
        client = httpx.AsyncClient(proxy=proxy, verify=ctx, trust_env=False, timeout=timeout_s)
    sem = asyncio.Semaphore(max(1, concurrency))
    groups: dict[tuple, list[DrillCase]] = {}
    for c in cases:
        groups.setdefault((c.app_id, c.route), []).append(c)
    apps = list(dict.fromkeys(c.app_id for c in cases))
    done: dict[tuple, dict] = {}
    state: dict[str, Any] = {"stop": False, "started": set()}
    error: str | None = None

    async def everything() -> None:
        nonlocal error
        streak = 0
        for app in apps:       # one app at a time, its routes together: a broken path is found early
            gs = [k for k in groups if k[0] == app]
            await asyncio.gather(*[
                _run_group(client, groups[k], texts, reasons, key, timeout_s, sem, done, state) for k in gs])
            ctl = [done[_key(c)] for k in gs for c in groups[k] if reasons[c.payload] is None]
            # Only a check-mode control that reached the sink proves the marker path. A block-mode app's control is
            # answered app_blocked by the guard on either path (marker verified or not), so it neither resets nor
            # counts in the streak: the egress bound holds on its own.
            if any(r.get("expect") == "sink" for r in ctl):
                streak = 0 if any(r["ok"] and r["got"] == "reached_sink" for r in ctl) else streak + 1
            if state["stop"] or streak >= MISS_STREAK_STOP:
                error = "drill_path_unverified"     # key mismatch, Envoy not re-rendered: send nothing more
                return

    try:
        await asyncio.wait_for(everything(), total_timeout_s)
    except asyncio.TimeoutError:
        error = error or "drill_timeout"
    finally:
        if own:
            await client.aclose()
    sent = list(done.values())
    if error == "drill_timeout":    # what did not finish is a failed route, not a pass; only what went out is "sent"
        sent += [_unsent(c, "not_checked") | {"error": "run_timeout"} if _key(c) in state["started"]
                 else _unsent(c, "not_sent_run_timeout") for c in cases if _key(c) not in done]
    if settle_s > 0:
        await asyncio.sleep(settle_s)    # the guard flushes its events in batches
    _finish(rows + sent, error)
    report["reader_versions"] = await _reader_versions(started, report["finished_at"])
    return report


# ---------------------------------------------------------------- the signed report

def report_bytes(report: dict) -> bytes:
    """Canonical JSON, the same form as ai_chain.checkpoint_bytes."""
    return ai_chain.checkpoint_bytes(report)


def _coll():
    c = database.authenticated_collection(RUNS)
    if c is None:
        raise RuntimeError("store unavailable")
    return c


async def sign_and_store(report: dict, *, run_id: str | None = None) -> dict:
    """Sign the canonical bytes with the box key, store exactly those bytes, keep the last 200 runs."""
    ident = await get_box_identity()
    data = report_bytes(report)
    sig = ident.sign(data)
    key_id = ai_chain.box_key_id(ident.public_pem)
    rid = run_id or uuid.uuid4().hex[:16]
    sig_b64 = base64.b64encode(sig).decode()
    summary = report.get("summary") or {}
    coll = _coll()
    await coll.insert_one({"_id": rid, "finished_at": report.get("finished_at"), "started_at": report.get("started_at"),
                           "ok": bool(summary.get("ok")), "summary": summary, "error": report.get("error"), "report_json": data.decode(),
                           "signature_b64": sig_b64, "key_id": key_id})
    old = await coll.find({}, {"_id": 1}).sort("finished_at", -1).skip(KEEP_RUNS).to_list(length=1000)
    if old:
        await coll.delete_many({"_id": {"$in": [d["_id"] for d in old]}})
    return {"id": rid, "ok": bool(summary.get("ok")), "signature_b64": sig_b64, "key_id": key_id}


def _brief(d: dict) -> dict:
    return {"id": d["_id"], "started_at": d.get("started_at"), "finished_at": d.get("finished_at"),
            "ok": d.get("ok"), "summary": d.get("summary"), "error": d.get("error"), "key_id": d.get("key_id")}


async def last_run() -> dict | None:
    docs = await _coll().find({}, {"report_json": 0}).sort("finished_at", -1).limit(1).to_list(length=1)
    return _brief(docs[0]) if docs else None


async def list_runs(limit: int) -> list[dict]:
    docs = await _coll().find({}, {"report_json": 0}).sort("finished_at", -1).limit(limit).to_list(length=limit)
    return [_brief(d) for d in docs]


async def get_run(run_id: str) -> dict | None:
    return await _coll().find_one({"_id": run_id})


# ---------------------------------------------------------------- one run at a time

_running: str | None = None     # this process: no await between the check and the set
_tasks: set[asyncio.Task] = set()


def _text(v: Any) -> str | None:
    return v.decode() if isinstance(v, bytes) else v


async def running_id() -> str | None:
    """The id of the run in progress, in this process or (marker) in another worker."""
    if _running:
        return _running
    if database.redis_client is None:
        return None
    try:
        return _text(await redis_call(database.redis_client.get, RUNNING_KEY))
    except Exception:  # noqa: BLE001
        return None


async def acquire(run_id: str) -> None:
    """One run at a time: an in-process flag, and a Redis marker (``SET NX EX``) so another gunicorn worker is
    held off too. The marker expires after RUNNING_TTL_S, so a crashed run does not block forever. With Redis
    down the in-process flag alone applies."""
    global _running
    if _running:
        raise DrillRunning
    _running = run_id
    if database.redis_client is None:
        return
    try:
        got = await redis_call(database.redis_client.set, RUNNING_KEY, run_id, nx=True, ex=RUNNING_TTL_S)
    except Exception as exc:  # noqa: BLE001
        logger.error("ai drill: running marker not set (%s)", type(exc).__name__)
        return
    if not got:
        _running = None
        raise DrillRunning


async def release(run_id: str) -> None:
    global _running
    _running = None
    if database.redis_client is None:
        return
    try:
        if _text(await redis_call(database.redis_client.get, RUNNING_KEY)) == run_id:
            await redis_call(database.redis_client.delete, RUNNING_KEY)
    except Exception as exc:  # noqa: BLE001
        logger.error("ai drill: running marker not cleared (%s)", type(exc).__name__)


async def execute(run_id: str) -> dict | None:
    """One drill: policy, key, run, sign, store. A failure is stored as a run with ok false; never raises."""
    from .policy_store import current_policy  # noqa: PLC0415

    started = time.time()
    try:
        report = await run_drill(policy=await current_policy(),
                                 key=key_from_config(config.AI_DRILL_KEY))
    except Exception as exc:  # noqa: BLE001 - class only: no key, marker or payload in logs
        logger.error("ai drill failed (%s)", type(exc).__name__)
        report = {"kind": REPORT_KIND, "version": 1, "appliance": await _appliance(), "started_at": started,
                  "finished_at": time.time(), "policy_version": None, "reader_versions": [], "results": [],
                  "summary": {"sent": 0, "caught": 0, "leaked": 0, "route_failures": 0, "ok": False},
                  "error": type(exc).__name__, "limit": LIMIT}
    try:
        return await sign_and_store(report, run_id=run_id)
    except Exception as exc:  # noqa: BLE001
        logger.error("ai drill result not stored (%s)", type(exc).__name__)
        return None


async def run_exclusive(run_id: str) -> dict | None:
    """Acquire (DrillRunning when one runs), execute, release."""
    await acquire(run_id)
    try:
        return await execute(run_id)
    finally:
        await release(run_id)


async def start_background(run_id: str) -> None:
    """Take the run slot now (DrillRunning when taken), then run in the background."""
    await acquire(run_id)

    async def _go() -> None:
        try:
            await execute(run_id)
        finally:
            await release(run_id)

    t = asyncio.create_task(_go())
    _tasks.add(t)
    t.add_done_callback(_tasks.discard)
