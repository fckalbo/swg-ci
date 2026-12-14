"""Admin API for AI tools, data-type actions, keyword rules and exceptions (Plan 5, Task 2).

Every write carries the revision it was based on. A stale revision answers 409 ``stale_revision``,
a value a later release will carry out answers 422 ``not_in_this_release``. Audit details hold
ids, names and counts: never a keyword phrase and never prompt text.
"""

from __future__ import annotations

import copy
import json
import logging
import secrets
import time
from datetime import datetime, timezone
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from .. import database, tls_inspect
from ..admin_rate_limit import with_write_limit
from ..audit_chain import write_audit_entry
from ..auth import Identity, require_role
from ..licensing.identity import get_box_identity
from . import ai_chain, drill, policy_store
from .catalogue import AiApp, Catalogue, CatalogueError, load_catalogue
from .gate import require_ai_guard
from .internal_routes import EVENT_CHANNEL, EVENT_TENANT
from .policy_model import (
    ACTIONS_FOR,
    BUILTIN_ACTIONS,
    CLASSES,
    DATA_TYPES,
    EXCEPTION_MAX_DAYS,
    EXCEPTION_TYPES,
    LATER_ACTIONS,
    LATER_MODES,
    MAX_EXCEPTIONS,
    MAX_KEYWORD_RULES,
    PREVIEW_DAYS,
    AppSetting,
    ExceptionRule,
    KeywordRule,
    StoredPolicy,
    fold_phrase,
)
from .policy_store import StaleRevision, StoreUnreadable

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/v1/ai-guard", tags=["ai-guard"], dependencies=[Depends(require_ai_guard())])

SAMPLE_CHARS = 120
SAMPLE_MAX = 20
PREVIEW_COUNT_CAP = 10_000
PREVIEW_MAX_TIME_MS = 3000
APP_MODES = ("allow", "check", "block")
_Reader = Annotated[Identity, Depends(require_role("auditor"))]
_Editor = Annotated[Identity, Depends(with_write_limit("policy_editor"))]


class _Body(BaseModel):
    model_config = ConfigDict(extra="forbid")
    revision: int = Field(ge=0)


class ToolPatch(_Body):
    mode: str | None = None
    fail_mode: str | None = Field(default=None, pattern="^(open|closed)$")
    warn_level: str | None = Field(default=None, pattern="^(record|block)$")
    cannot_check: str | None = Field(default=None, pattern="^(block|record)$")


class ToolActions(_Body):
    actions: dict[str, str] = Field(max_length=len(DATA_TYPES))


class RuleActions(_Body):
    actions: dict[str, dict[str, str]] = Field(max_length=len(CLASSES))


class KeywordCreate(_Body):
    name: str = Field(min_length=1, max_length=64)
    phrases: list[str] = Field(max_length=64)
    action: str


class KeywordPatch(_Body):
    name: str | None = Field(default=None, min_length=1, max_length=64)
    phrases: list[str] | None = Field(default=None, max_length=64)
    action: str | None = None
    state: str | None = Field(default=None, pattern="^(preview|enforce)$")


class ExceptionCreate(_Body):
    kind: str = Field(pattern="^(user|pc|group)$")
    subject: str = Field(min_length=1, max_length=255)
    reasons: list[str] = Field(min_length=1, max_length=len(EXCEPTION_TYPES))
    days: int = Field(ge=1, le=EXCEPTION_MAX_DAYS)
    why: str = Field(min_length=1, max_length=200)


def _err(status: int, code: str, **extra: Any) -> HTTPException:
    return HTTPException(status_code=status, detail={"code": code, **extra})


def _not_this_release(what: str, value: str) -> HTTPException:
    return _err(422, "not_in_this_release", field=what, value=value[:40])


def _invalid(exc: ValidationError) -> HTTPException:
    # Never echo ``input``: it can hold a phrase.
    return _err(422, "invalid", errors=[{"loc": [str(x) for x in e["loc"]], "msg": e["msg"]} for e in exc.errors()])


def _catalogue() -> Catalogue:
    try:
        return load_catalogue()
    except CatalogueError as exc:
        logger.error("ai admin: catalogue not loaded (%s)", type(exc).__name__)
        raise HTTPException(status_code=503, detail={"code": "catalogue_unreadable"}) from exc


def _app_of(cat: Catalogue, app_id: str) -> AiApp:
    for a in cat.apps:
        if a.id == app_id:
            return a
    raise HTTPException(status_code=404, detail={"code": "unknown_app"})


async def _load() -> StoredPolicy:
    try:
        return await policy_store.load_stored()
    except StoreUnreadable as exc:
        raise HTTPException(status_code=503, detail={"code": "store_unreadable"}) from exc


async def _save(new: StoredPolicy, base: StoredPolicy, revision: int, who: Identity, action: str, details: dict) -> dict:
    if revision != base.revision:
        raise _err(409, "stale_revision")
    try:
        out = await policy_store.save_stored(new, expected_revision=revision, user_id=who.user_id,
                                             action=action, details=details)
    except StaleRevision as exc:
        raise _err(409, "stale_revision") from exc
    except ValidationError as exc:
        raise _invalid(exc) from exc
    except Exception as exc:  # noqa: BLE001 - nothing was changed or the store is down
        logger.error("ai admin: save failed (%s)", type(exc).__name__)
        raise HTTPException(status_code=503, detail={"code": "store_unreadable"}) from exc
    return {"revision": out.revision}


def _new_id(prefix: str, taken: set[str]) -> str:
    for _ in range(50):
        i = prefix + secrets.token_hex(4)
        if i not in taken:
            return i
    raise HTTPException(status_code=503, detail={"code": "id_space_exhausted"})


def _check_action_value(data_type: str, action: str) -> None:
    if action in LATER_ACTIONS:
        raise _not_this_release("action", action)
    if data_type not in ACTIONS_FOR:
        raise _err(422, "unknown_data_type", value=data_type[:40])
    if action not in ACTIONS_FOR[data_type]:
        raise _err(422, "action_not_available", data_type=data_type, value=action[:20])


def _check_actions(actions: dict[str, str]) -> None:
    for t, a in actions.items():
        _check_action_value(t, a)


def _inspected(app: AiApp) -> bool:
    literal = [h for h in app.hosts if not h.startswith("*.")] or [h[2:] for h in app.hosts]
    return any(tls_inspect.should_inspect(h) for h in literal)


def _coverage(app: AiApp, mode: str) -> str:
    """Inspection is checked first, block included: an app whose sites are not inspected stays a CONNECT
    tunnel, the Wasm filter never tags a tunnel, so the guard never sees it and can neither check nor block
    it (Plan Call 4: "its coverage says so")."""
    if mode not in ("check", "block"):
        return "not_checked"
    if not _inspected(app):
        return "not_inspected" if mode == "check" else "block_not_enforced"
    return "blocked" if mode == "block" else "universal"


async def _today(app_id: str, day: str) -> dict[str, int]:
    coll = database.authenticated_collection("ai_usage_daily")
    if coll is None:
        raise HTTPException(status_code=503, detail={"code": "store_unreadable"})
    try:
        doc = await coll.find_one({"day": day, "app": app_id}) or {}
    except Exception as exc:  # noqa: BLE001
        logger.error("ai admin: counters read failed (%s)", type(exc).__name__)
        raise HTTPException(status_code=503, detail={"code": "store_unreadable"}) from exc
    return {k: int(doc.get(k) or 0) for k in ("checked", "blocked", "recorded", "cannot_check")}


@router.get("/tools")
async def get_tools(_: _Reader) -> dict:
    stored = await _load()
    cat = _catalogue()
    day = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    apps = []
    for a in cat.apps:
        s = stored.apps.get(a.id) or AppSetting()
        mode = s.mode or a.mode
        apps.append({
            "id": a.id, "name": a.name, "class": a.app_class, "hosts": list(a.hosts),
            "mode": mode, "fail_mode": s.fail_mode or a.fail_mode, "warn_level": s.warn_level,
            "cannot_check": s.cannot_check, "coverage": _coverage(a, mode), "inspected": _inspected(a),
            "note": a.note,
            "risk": dict(a.risk) if a.risk else None, "today": await _today(a.id, day),
        })
    return {"revision": stored.revision, "apps": apps}


@router.patch("/tools/{app_id}")
async def patch_tool(app_id: str, body: ToolPatch, who: _Editor) -> dict:
    if body.mode in LATER_MODES:
        raise _not_this_release("mode", body.mode)
    if body.mode is not None and body.mode not in APP_MODES:
        raise _err(422, "invalid_mode", value=body.mode[:20])
    stored = await _load()
    app = _app_of(_catalogue(), app_id)
    new = stored.model_copy(deep=True)
    s = new.apps.get(app_id) or AppSetting()
    old = stored.apps.get(app_id) or AppSetting()
    changes: dict[str, list] = {}
    for field, default in (("mode", app.mode), ("fail_mode", app.fail_mode), ("warn_level", None), ("cannot_check", None)):
        v = getattr(body, field)
        if v is None:
            continue
        before = getattr(old, field) or default
        changes[field] = [before, v]
        setattr(s, field, v)
    if not changes:
        raise _err(422, "nothing_to_change")
    new.apps[app_id] = s
    return await _save(new, stored, body.revision, who, "app.update", {"app": app_id, "changes": changes})


@router.put("/tools/{app_id}/actions")
async def put_tool_actions(app_id: str, body: ToolActions, who: _Editor) -> dict:
    _check_actions(body.actions)
    stored = await _load()
    _app_of(_catalogue(), app_id)
    new = stored.model_copy(deep=True)
    s = new.apps.get(app_id) or AppSetting()
    before = dict(s.actions)
    s.actions = dict(body.actions)
    new.apps[app_id] = s
    return await _save(new, stored, body.revision, who, "app.actions",
                       {"app": app_id, "changes": {"actions": [before, dict(body.actions)]}})


def _keyword_view(k: KeywordRule) -> dict:
    return {**k.model_dump(mode="json"), "preview_since": k.preview_start}


def _exception_view(e: ExceptionRule, now: float, dropped: dict[str, str] | None = None) -> dict:
    """`not_applied` is why the guard does not get this exception (a group the last policy build left out), else
    None: an exception is never shown as active when it is not."""
    why = (dropped or {}).get(e.subject) if e.kind == "group" and e.expires_at > now else None
    return {**e.model_dump(mode="json"), "expired": e.expires_at <= now, "not_applied": why}


@router.get("/rules")
async def get_rules(_: _Reader) -> dict:
    stored = await _load()
    now = time.time()
    try:
        await policy_store.current_policy()          # the (cached) build that decides which group exceptions apply
    except StoreUnreadable:
        pass
    dropped = policy_store.dropped_groups()
    return {
        "revision": stored.revision,
        "data_types": list(DATA_TYPES),
        "classes": list(CLASSES),
        "actions_for": {t: list(a) for t, a in ACTIONS_FOR.items()},
        "builtin": copy.deepcopy(BUILTIN_ACTIONS),
        "actions": copy.deepcopy(stored.actions),
        "overrides": {a: dict(s.actions) for a, s in stored.apps.items() if s.actions},
        "keywords": [_keyword_view(k) for k in stored.keywords],
        "exceptions": [_exception_view(e, now, dropped) for e in stored.exceptions],
        "groups_available": await policy_store.groups_available(),
    }


@router.put("/rules/actions")
async def put_rule_actions(body: RuleActions, who: _Editor) -> dict:
    for cls_, acts in body.actions.items():
        if cls_ not in CLASSES:
            raise _err(422, "unknown_class", value=cls_[:20])
        _check_actions(acts)
    stored = await _load()
    new = stored.model_copy(deep=True)
    new.actions = {c: dict(a) for c, a in body.actions.items() if a}
    changes = {c: [stored.actions.get(c, {}), new.actions.get(c, {})]
               for c in CLASSES if stored.actions.get(c, {}) != new.actions.get(c, {})}
    return await _save(new, stored, body.revision, who, "rules.actions", {"changes": changes})


def _check_keyword_action(action: str) -> None:
    if action in LATER_ACTIONS:
        raise _not_this_release("action", action)
    if action not in ("warn", "block"):
        raise _err(422, "invalid_action", value=action[:20])


@router.post("/rules/keywords")
async def post_keyword(body: KeywordCreate, who: _Editor) -> dict:
    _check_keyword_action(body.action)
    stored = await _load()
    if len(stored.keywords) >= MAX_KEYWORD_RULES:
        raise _err(422, "too_many_rules", limit=MAX_KEYWORD_RULES)
    try:
        taken = {k.id for k in stored.keywords}
        for _ in range(50):  # regenerate on a collision
            rule = KeywordRule.new(name=body.name.strip(), phrases=body.phrases, action=body.action,
                                   user=who.user_id, now=time.time())
            if rule.id not in taken:
                break
        else:
            raise HTTPException(status_code=503, detail={"code": "id_space_exhausted"})
    except ValidationError as exc:
        raise _invalid(exc) from exc
    new = stored.model_copy(deep=True)
    new.keywords.append(rule)
    out = await _save(new, stored, body.revision, who, "keyword.create",
                      {"rule": rule.id, "name": rule.name, "phrase_count": len(rule.phrases)})
    return {**_keyword_view(rule), **out}


def _find_keyword(p: StoredPolicy, rule_id: str) -> int:
    for i, k in enumerate(p.keywords):
        if k.id == rule_id:
            return i
    raise HTTPException(status_code=404, detail={"code": "unknown_rule"})


@router.patch("/rules/keywords/{rule_id}")
async def patch_keyword(rule_id: str, body: KeywordPatch, who: _Editor) -> dict:
    if body.action is not None:
        _check_keyword_action(body.action)
    stored = await _load()
    i = _find_keyword(stored, rule_id)
    old = stored.keywords[i]
    data = old.model_dump()
    changed: list[str] = []
    now = time.time()
    if body.name is not None and body.name.strip() != old.name:
        data["name"] = body.name.strip()
        changed.append("name")
    if body.action is not None and body.action != old.action:
        data["action"] = body.action
        changed.append("action")
    if body.phrases is not None:
        # Compare the folded form: re-sending the same terms is not a change.
        if [fold_phrase(p) for p in body.phrases] != old.phrases:
            if body.state == "enforce":
                raise _err(422, "new_phrases_need_preview")
            data["phrases"] = body.phrases
            data["state"] = "preview"
            data["enforced_at"] = None
            data["preview_since"] = now          # the old phrases' hits no longer describe this rule
            changed.append("phrases")
    if "action" in changed and old.action == "warn" and body.action == "block":
        # A stricter action is new behaviour: it goes through preview like new phrases do, and its
        # preview data was gathered under warn, so it can never be enforced in the same call.
        if body.state == "enforce":
            raise _err(422, "stricter_action_needs_preview")
        data["preview_since"] = now              # counts gathered under warn do not describe block
        if old.state == "enforce" and "phrases" not in changed:
            data["state"] = "preview"
            data["enforced_at"] = None
            changed.append("state")
    if body.state is not None and "phrases" not in changed and "state" not in changed and body.state != old.state:
        data["state"] = body.state
        data["enforced_at"] = now if body.state == "enforce" else None
        changed.append("state")
    if not changed:
        raise _err(422, "nothing_to_change")
    try:
        rule = KeywordRule.model_validate(data)
    except ValidationError as exc:
        raise _invalid(exc) from exc
    new = stored.model_copy(deep=True)
    new.keywords[i] = rule
    details: dict[str, Any] = {"rule": rule.id, "name": rule.name, "phrase_count": len(rule.phrases), "changed": changed}
    if "state" in changed or "phrases" in changed:
        details["state"] = [old.state, rule.state]
    if "action" in changed:
        details["action"] = [old.action, rule.action]
    out = await _save(new, stored, body.revision, who, "keyword.update", details)
    return {**_keyword_view(rule), **out}


@router.delete("/rules/keywords/{rule_id}")
async def delete_keyword(rule_id: str, who: _Editor, revision: int = Query(ge=0)) -> dict:
    stored = await _load()
    i = _find_keyword(stored, rule_id)
    old = stored.keywords[i]
    new = stored.model_copy(deep=True)
    del new.keywords[i]
    return await _save(new, stored, revision, who, "keyword.delete",
                       {"rule": old.id, "name": old.name, "phrase_count": len(old.phrases)})


@router.get("/rules/keywords/{rule_id}/preview")
async def preview_keyword(rule_id: str, _: _Reader, days: int = Query(PREVIEW_DAYS, ge=1, le=30)) -> dict:
    stored = await _load()
    i = _find_keyword(stored, rule_id)
    coll = database.dlp_events_collection
    if coll is None:
        raise HTTPException(status_code=503, detail={"code": "store_unreadable"})
    # Only events since the rule last entered preview describe its current phrases and action. An enforced rule's
    # counts start when it was enforced: what it stopped and recorded, never its preview's "would have" hits.
    rule = stored.keywords[i]
    start = max(time.time() - days * 86400, rule.preview_start)
    if rule.state == "enforce" and rule.enforced_at is not None:
        start = max(start, rule.enforced_at)
    since = datetime.fromtimestamp(start, tz=timezone.utc)
    base = {"tenant_id": EVENT_TENANT, "channel": EVENT_CHANNEL, "extra.rules": rule_id,
            "timestamp": {"$gte": since}}
    try:
        # The rule's own outcome on each request (the guard's rules_block / rules_record), not the event's would:
        # another rule or a card on the same request must not count as this rule's block.
        would_block = await coll.count_documents({**base, "extra.rules_block": rule_id}, limit=PREVIEW_COUNT_CAP,
                                                 maxTimeMS=PREVIEW_MAX_TIME_MS)
        would_record = await coll.count_documents({**base, "extra.rules_record": rule_id}, limit=PREVIEW_COUNT_CAP,
                                                  maxTimeMS=PREVIEW_MAX_TIME_MS)
        rows = await coll.find(base, {"masked_samples": 1}).sort("timestamp", -1).to_list(SAMPLE_MAX)
    except Exception as exc:  # noqa: BLE001
        logger.error("ai admin: preview read failed (%s)", type(exc).__name__)
        raise HTTPException(status_code=503, detail={"code": "store_unreadable"}) from exc
    samples: list[str] = []
    for r in rows:
        for s in r.get("masked_samples") or []:
            if len(samples) < SAMPLE_MAX:
                samples.append(str(s)[:SAMPLE_CHARS])
    capped = max(would_block, would_record) >= PREVIEW_COUNT_CAP
    return {"would_block": would_block, "would_record": would_record, "samples": samples, "capped": capped}


async def _check_group(guid: str) -> None:
    """A group exception is compiled to the members' logins when the policy is built, so the group must be
    mirrored, complete and have members now."""
    if not await policy_store.groups_available():
        raise _err(409, "groups_unavailable")
    try:
        logins = (await policy_store.group_logins([guid])).get(guid)
    except policy_store.GroupTruncated as exc:
        raise _err(409, "group_truncated") from exc
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=503, detail={"code": "directory_unreadable"}) from exc
    if logins is None:
        raise _err(422, "unknown_group")
    if not logins:
        raise _err(422, "group_has_no_members")


@router.post("/rules/exceptions")
async def post_exception(body: ExceptionCreate, who: _Editor) -> dict:
    if body.kind == "group":
        await _check_group(body.subject.strip())
    stored = await _load()
    if len(stored.exceptions) >= MAX_EXCEPTIONS:
        raise _err(422, "too_many_exceptions", limit=MAX_EXCEPTIONS)
    now = time.time()
    try:
        ex = ExceptionRule(id=_new_id("ex_", {e.id for e in stored.exceptions}), kind=body.kind,
                           subject=body.subject.strip(), reasons=body.reasons,
                           expires_at=now + body.days * 86400, why=body.why.strip(),
                           created_at=now, created_by=who.user_id)
    except ValidationError as exc:
        raise _invalid(exc) from exc
    new = stored.model_copy(deep=True)
    new.exceptions.append(ex)
    out = await _save(new, stored, body.revision, who, "exception.create",
                      {"exception": ex.id, "kind": ex.kind, "subject": ex.subject, "reasons": list(ex.reasons),
                       "expires_at": ex.expires_at, "why": ex.why})
    return {**_exception_view(ex, now), **out}


@router.delete("/rules/exceptions/{exception_id}")
async def delete_exception(exception_id: str, who: _Editor, revision: int = Query(ge=0)) -> dict:
    stored = await _load()
    for i, e in enumerate(stored.exceptions):
        if e.id == exception_id:
            break
    else:
        raise HTTPException(status_code=404, detail={"code": "unknown_exception"})
    new = stored.model_copy(deep=True)
    del new.exceptions[i]
    return await _save(new, stored, revision, who, "exception.delete",
                       {"exception": e.id, "kind": e.kind, "subject": e.subject, "reasons": list(e.reasons),
                        "expires_at": e.expires_at, "why": e.why})


# ---- The AI event chain: verify, signed checkpoints, the key that proves them (Plan 5, Task 8) ----

async def _chain_call(coro):
    try:
        return await coro
    except HTTPException:
        raise
    except Exception as exc:  # noqa: BLE001
        logger.error("ai admin: chain read failed (%s)", type(exc).__name__)
        raise HTTPException(status_code=503, detail={"code": "store_unreadable"}) from exc


async def _checkpoint_doc(seq_to: int) -> dict:
    async def _get():
        return await database.authenticated_collection(ai_chain.CHECKPOINTS).find_one({"_id": seq_to})

    doc = await _chain_call(_get())
    if doc is None:
        raise _err(404, "checkpoint_not_found")
    return doc


@router.get("/chain/verify")
async def chain_verify(_: _Reader) -> dict:
    return await _chain_call(ai_chain.verify())


@router.post("/chain/checkpoint")
async def chain_checkpoint(who: _Editor) -> dict | None:
    cp = await _chain_call(ai_chain.make_checkpoint())
    if cp is not None:
        await write_audit_entry(
            database.admin_audit_collection, database.admin_audit_meta_collection,
            {"user_id": who.user_id, "tenant_id": "global", "action": "ai_guard.chain.checkpoint",
             "details": {"seq_to": cp["seq_to"], "rows": cp["rows"]}})
    return cp


@router.get("/chain/checkpoints")
async def chain_checkpoints(_: _Reader, limit: int = Query(60, ge=1, le=500)) -> dict:
    async def _list():
        cur = database.authenticated_collection(ai_chain.CHECKPOINTS).find({}).sort("_id", -1).limit(limit)
        return await cur.to_list(length=limit)

    docs = await _chain_call(_list())
    return {"checkpoints": [
        {"seq_to": d["_id"], "seq_from": d["checkpoint"]["seq_from"], "rows": d["checkpoint"]["rows"],
         "made_at": d["checkpoint"]["made_at"], "key_id": d.get("key_id")} for d in docs]}


@router.get("/chain/checkpoints/{seq_to}/checkpoint.json")
async def chain_checkpoint_json(seq_to: int, _: _Reader) -> Response:
    doc = await _checkpoint_doc(seq_to)
    # The exact bytes that were signed.
    return Response(content=ai_chain.checkpoint_bytes(doc["checkpoint"]), media_type="application/json")


@router.get("/chain/checkpoints/{seq_to}/checkpoint.sig")
async def chain_checkpoint_sig(seq_to: int, _: _Reader) -> Response:
    import base64

    doc = await _checkpoint_doc(seq_to)
    return Response(content=base64.b64decode(doc["signature_b64"]), media_type="application/octet-stream")


@router.get("/proof/public-key.pem")
async def proof_public_key(_: _Reader) -> Response:
    ident = await _chain_call(get_box_identity())
    return Response(content=ident.public_pem, media_type="application/x-pem-file",
                    headers={"X-Key-Id": ai_chain.box_key_id(ident.public_pem)})


# ---- The leak drill (Plan 5 Task 10) ----

@router.post("/drill", status_code=202)
async def post_drill(who: _Editor) -> dict:
    run_id = secrets.token_hex(8)
    try:
        await drill.start_background(run_id)
    except drill.DrillRunning:
        raise _err(409, "drill_running") from None
    await write_audit_entry(
        database.admin_audit_collection, database.admin_audit_meta_collection,
        {"user_id": who.user_id, "tenant_id": "global", "action": "ai_guard.drill.run", "details": {"id": run_id}})
    return {"id": run_id}


@router.get("/drill/runs")
async def drill_runs(_: _Reader, limit: int = Query(20, ge=1, le=200)) -> dict:
    return {"runs": await _chain_call(drill.list_runs(limit))}


async def _run_doc(run_id: str) -> dict:
    doc = await _chain_call(drill.get_run(run_id))
    if doc is None:
        raise _err(404, "run_not_found")
    return doc


@router.get("/drill/runs/{run_id}")
async def drill_run(run_id: str, _: _Reader, response: Response) -> dict:
    doc = await _chain_call(drill.get_run(run_id))
    if doc is None:
        if await drill.running_id() == run_id:
            response.status_code = 202
            return {"id": run_id, "state": "running"}
        raise _err(404, "run_not_found")
    return {"id": doc["_id"], "ok": doc.get("ok"), "summary": doc.get("summary"), "key_id": doc.get("key_id"),
            "report": json.loads(doc["report_json"])}


@router.get("/drill/runs/{run_id}/report.json")
async def drill_report_json(run_id: str, _: _Reader) -> Response:
    doc = await _run_doc(run_id)
    return Response(content=doc["report_json"].encode(), media_type="application/json")  # the signed bytes


@router.get("/drill/runs/{run_id}/report.sig")
async def drill_report_sig(run_id: str, _: _Reader) -> Response:
    import base64

    doc = await _run_doc(run_id)
    return Response(content=base64.b64decode(doc["signature_b64"]), media_type="application/octet-stream")
