"""W9-1 ruling R3 item 1 (fit review B P1): the page shows exactly what Save creates.

- GET never synthesises ``udp`` + privacy off for a destination that does not exist yet: it shows
  what the §14.1 resolution gives it (TLS, user code ON, no path ON, blocks only OFF) and says the
  transport is a proposal (``syslog_transport_proposed``).
- A stored syslog destination (r1.1.0 or later) still reads as stored (r1.1.0: ``udp``, switches
  OFF, the upgrade banner).
- The page sends every W9 field explicitly; the record it creates equals what GET showed.
"""

from __future__ import annotations

import json
from typing import Any

from sidecar.tests.test_w9_1_siem_tls import (  # noqa: F401  (fixtures)
    KEY,
    NAME,
    PRIVACY_KEYS,
    TLS_PORT,
    _get,
    _put,
    _seed_r110,
    env,
    net,
)

W9_FIELDS = ("syslog_transport", "syslog_hostname", *PRIVACY_KEYS)
BASE_FIELDS = (
    "enabled",
    "destination_type",
    "syslog_host",
    "syslog_port",
    "format",
    "include_investigation_cases",
    "include_notifications",
    "batch_size",
    "batch_interval_sec",
)


def _page_body(shown: dict[str, Any], **edits: Any) -> dict[str, Any]:
    """What SiemForwardingPage sends on Save (R3): the base fields and every W9 field, as shown."""
    view = {**shown, **edits}
    return {k: view[k] for k in (*BASE_FIELDS, *W9_FIELDS) if k in view}


def test_get_for_a_new_destination_proposes_tls_and_the_privacy_defaults(env) -> None:
    assert KEY not in env.redis.kv
    got = _get(env)
    assert got["syslog_transport"] == "tls", got["syslog_transport"]
    assert got["syslog_transport_proposed"] is True
    assert [got[k] for k in PRIVACY_KEYS] == [True, True, False], got
    assert got["may_lose_events"] is False


def test_a_none_row_that_never_had_syslog_still_proposes_tls(env) -> None:
    env.redis.kv[KEY] = json.dumps({"enabled": False, "destination_type": "none"})
    got = _get(env)
    assert got["syslog_transport"] == "tls" and got["syslog_transport_proposed"] is True
    assert [got[k] for k in PRIVACY_KEYS] == [True, True, False], got


def test_an_r1_1_0_syslog_row_reads_as_stored_not_as_a_proposal(env) -> None:
    _seed_r110(env)
    got = _get(env)
    assert got["syslog_transport"] == "udp" and got["syslog_transport_proposed"] is False
    assert got["may_lose_events"] is True
    assert [got[k] for k in PRIVACY_KEYS] == [False, False, False], got


def test_the_record_a_new_syslog_save_creates_equals_what_get_showed(env) -> None:
    shown = _get(env)
    body = _page_body(shown, enabled=True, destination_type="syslog", syslog_host=NAME, syslog_port=TLS_PORT)
    for key in W9_FIELDS:
        assert key in body, f"the page sends {key} explicitly"
    _put(env, body)
    stored = json.loads(env.redis.kv[KEY])
    for key in ("syslog_transport", *PRIVACY_KEYS):
        assert stored[key] == shown[key], (key, stored[key], shown[key])
    assert stored["syslog_port"] == TLS_PORT
    after = _get(env)
    assert after["syslog_transport_proposed"] is False
    assert {k: after[k] for k in ("syslog_transport", *PRIVACY_KEYS)} == {
        k: shown[k] for k in ("syslog_transport", *PRIVACY_KEYS)
    }


def test_saving_an_r1_1_0_row_as_shown_keeps_udp_and_the_switches_off(env) -> None:
    _seed_r110(env)
    shown = _get(env)
    _put(env, _page_body(shown))
    stored = json.loads(env.redis.kv[KEY])
    assert stored["syslog_transport"] == "udp"
    assert [stored[k] for k in PRIVACY_KEYS] == [False, False, False]


def test_a_webhook_row_proposes_tls_for_syslog_and_shows_its_stored_switches(env) -> None:
    env.redis.kv[KEY] = json.dumps(
        {
            "enabled": True,
            "destination_type": "webhook",
            "webhook_url": "",
            "privacy_user_code": False,
            "privacy_no_url_path": True,
            "privacy_blocks_only": True,
            "privacy_chosen": True,
        }
    )
    shown = _get(env)
    assert shown["syslog_transport"] == "tls" and shown["syslog_transport_proposed"] is True
    assert [shown[k] for k in PRIVACY_KEYS] == [False, True, True]
    _put(env, _page_body(shown, destination_type="syslog", syslog_host=NAME, syslog_port=TLS_PORT))
    stored = json.loads(env.redis.kv[KEY])
    assert stored["syslog_transport"] == "tls"
    assert [stored[k] for k in PRIVACY_KEYS] == [False, True, True]
