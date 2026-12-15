"""Neko v3 member env for Goblin sessions (object provider, one non-admin user)."""

from __future__ import annotations

import json
from typing import Any

# Member profile fields: https://neko.m1k1o.net/docs/v3/configuration/authentication#member-profile
# Object provider (no duplicate logins): https://neko.m1k1o.net/docs/v3/configuration/authentication#object-provider
# Upload drop: https://neko.m1k1o.net/docs/v3/configuration/desktop#upload-drop
# File chooser (keep false — do not proxy picker to client local FS):
# https://neko.m1k1o.net/docs/v3/configuration/desktop#file-chooser-dialog

SESSION_USERNAME = "user"

# W4-RB defaults: clipboard out / upload / download blocked. Clipboard in also
# fail-closed unless the policy explicitly allows it.
_DEFAULT_POLICY = {
    "clipboard_in": False,
    "clipboard_out": False,
    "upload": False,
    "download": False,
    "mic": False,
}


def normalize_session_policy(policy: dict[str, Any] | None) -> dict[str, bool]:
    """Normalize create-session policy to explicit boolean controls.

    Legacy ``clipboard`` (single flag) sets both clipboard_in and clipboard_out
    when neither directional key is present.
    """
    raw = dict(policy or {})
    if "clipboard" in raw and "clipboard_in" not in raw and "clipboard_out" not in raw:
        both = bool(raw.get("clipboard"))
        raw["clipboard_in"] = both
        raw["clipboard_out"] = both
    merged = {**_DEFAULT_POLICY, **raw}
    return {
        "clipboard_in": bool(merged.get("clipboard_in")),
        "clipboard_out": bool(merged.get("clipboard_out")),
        "upload": bool(merged.get("upload")),
        "download": bool(merged.get("download")),
        "mic": bool(merged.get("mic")),
    }


def member_env(username: str, password: str, policy: dict[str, Any] | None) -> dict[str, str]:
    """Build Neko v3 env for the object member provider with exactly one user."""
    pol = normalize_session_policy(policy)
    # Neko exposes one clipboard channel; enable only when out is allowed so a
    # blocked clipboard_out cannot exfiltrate to the client viewer.
    clipboard = bool(pol["clipboard_out"])
    upload = bool(pol["upload"])
    share_media = bool(pol["upload"])

    profile = {
        # profile.name — authentication docs member profile table
        "name": username,
        "avatar": "",
        # profile.is_admin
        "is_admin": False,
        # profile.can_login
        "can_login": True,
        # profile.can_connect
        "can_connect": True,
        # profile.can_watch
        "can_watch": True,
        # profile.can_host
        "can_host": True,
        # profile.can_share_media
        "can_share_media": share_media,
        # profile.can_access_clipboard — tied to clipboard_out (exfil path)
        "can_access_clipboard": clipboard,
        # profile.sends_inactive_cursor
        "sends_inactive_cursor": False,
        # profile.can_see_inactive_cursors
        "can_see_inactive_cursors": False,
        "plugins": {},
    }
    users = [{"username": username, "password": password, "profile": profile}]
    env = {
        "NEKO_MEMBER_PROVIDER": "object",
        "NEKO_MEMBER_OBJECT_USERS": json.dumps(users, separators=(",", ":")),
        "NEKO_CAPTURE_MICROPHONE_ENABLED": "true" if pol.get("mic") else "false",
        "NEKO_DESKTOP_UPLOAD_DROP": "true" if upload else "false",
        "NEKO_DESKTOP_FILE_CHOOSER_DIALOG": "false",
        "NEKO_PLUGINS_ENABLED": "false",
        # Directional clipboard hints for future Neko builds / operators.
        "GOBLIN_CLIPBOARD_IN": "true" if pol["clipboard_in"] else "false",
        "GOBLIN_CLIPBOARD_OUT": "true" if pol["clipboard_out"] else "false",
        "GOBLIN_FILE_DOWNLOAD": "true" if pol["download"] else "false",
        "GOBLIN_FILE_UPLOAD": "true" if pol["upload"] else "false",
    }
    return env


def session_login_username() -> str:
    return SESSION_USERNAME
