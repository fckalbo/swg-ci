"""Stored AI policy model and its merge into Policy JSON v2 (pure, no stores)."""

from __future__ import annotations

import re

import pytest
from pydantic import ValidationError

from sidecar.app.ai_pack.policy_model import (
    BUILTIN_ACTIONS,
    CLASSES,
    ExceptionRule,
    KeywordRule,
    StoredPolicy,
    fold_phrase,
    login_of,
)
from sidecar.app.ai_pack.policy_store import build_policy


def test_builtin_table():
    for cls in CLASSES:
        assert BUILTIN_ACTIONS[cls] == {"card_number": "block", "bank_account": "block", "national_id": "block",
                                        "secret_key": "block", "password": "block", "business_id": "warn", "classification": "warn"}


def test_defaults_keep_plan_1_apps():
    body = build_policy()
    a = {x["id"]: x for x in body["apps"]}["chatgpt"]
    assert (a["mode"], a["fail_mode"], a["warn_level"], a["cannot_check"], a["actions"]) == ("check", "open", "record", "block", {})
    assert body["actions"] == BUILTIN_ACTIONS and body["keywords"] == [] and body["exceptions"] == []


def test_admin_settings_are_merged():
    stored = StoredPolicy(apps={"deepseek": {"mode": "block"},
                                "claude": {"fail_mode": "closed", "warn_level": "block", "actions": {"classification": "allow"}}},
                          actions={"api": {"password": "warn"}})
    body = build_policy(stored=stored)
    apps = {x["id"]: x for x in body["apps"]}
    assert apps["deepseek"]["mode"] == "block" and apps["claude"]["fail_mode"] == "closed"
    assert apps["claude"]["warn_level"] == "block" and apps["claude"]["actions"] == {"classification": "allow"}
    assert body["actions"]["api"]["password"] == "warn" and body["actions"]["chat"]["password"] == "block"


def test_any_setting_changes_the_version():
    assert build_policy()["version"] != build_policy(stored=StoredPolicy(apps={"poe": {"mode": "allow"}}))["version"]


@pytest.mark.parametrize("bad", [{"apps": {"poe": {"mode": "remote_browser"}}}, {"apps": {"poe": {"mode": "account_only"}}},
                                 {"actions": {"chat": {"card_number": "redact"}}}, {"actions": {"chat": {"business_id": "block"}}},
                                 {"actions": {"chat": {"classification": "block"}}}, {"actions": {"chat": {"topic": "warn"}}}])
def test_values_this_release_cannot_carry_out_are_refused(bad):
    with pytest.raises(ValidationError):
        StoredPolicy.model_validate(bad)


def test_keyword_phrases_are_folded_and_bounded():
    r = KeywordRule.new(name="Atlas", phrases=["  Projet ATLAS ", "ＡＴＬＡＳ", "مشـروع"], action="warn", user="admin", now=1000.0)
    assert r.phrases == ["projet atlas", "atlas", "مشروع"] and r.state == "preview" and re.fullmatch(r"kw_[0-9a-f]{8}", r.id)
    for phrases in ([], ["a"], ["x" * 65], [f"p{i}x" for i in range(21)]):
        with pytest.raises(ValidationError):
            KeywordRule.new(name="n", phrases=phrases, action="warn", user="u", now=1.0)


def test_expired_exceptions_are_left_out():
    ex = ExceptionRule(id="ex_0a1b2c3d", kind="user", subject="CORP\\IT.Admin", reasons=["classification"],
                       expires_at=500.0, why="IT pastes logs", created_at=1.0, created_by="admin")
    assert build_policy(stored=StoredPolicy(exceptions=[ex]), now=499.0)["exceptions"][0]["users"] == ["it.admin"]
    assert build_policy(stored=StoredPolicy(exceptions=[ex]), now=500.0)["exceptions"] == []


def test_pc_and_group_exceptions_are_expanded():
    mk = lambda i, kind, subject: ExceptionRule(id=f"ex_0000000{i}", kind=kind, subject=subject, reasons=["custom_rule"],
                                                expires_at=900.0, why="w", created_at=1.0, created_by="a")
    stored = StoredPolicy(exceptions=[mk(1, "pc", "PC-IT-01"), mk(2, "group", "IT")])
    ex = build_policy(stored=stored, group_logins={"IT": ["A.B", "c.d"]}, now=1.0)["exceptions"]
    assert ex[0]["pcs"] == ["pc-it-01"] and ex[0]["users"] == []
    assert ex[1]["users"] == ["a.b", "c.d"]


def test_fold_and_login():
    assert fold_phrase("A   Bـً") == "a b"
    assert login_of(" CORP\\Sub\\K.Amrani ") == "k.amrani" and login_of("Solo") == "solo"


def test_keywords_reach_the_policy():
    r = KeywordRule.new(name="Atlas", phrases=["Projet Atlas"], action="block", user="a", now=1.0)
    kw = build_policy(stored=StoredPolicy(keywords=[r]))["keywords"]
    assert kw == [{"id": r.id, "phrases": ["projet atlas"], "action": "block", "mode": "preview"}]
