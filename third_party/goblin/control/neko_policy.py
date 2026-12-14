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

_DEFAULT_POLICY = {"clipboard": False, "upload": False, "download": False, "mic": False}


def member_env(username: str, password: str, policy: dict[str, Any] | None) -> dict[str, str]:
    """Build Neko v3 env for the object member provider with exactly one user."""
    pol = {**_DEFAULT_POLICY, **(policy or {})}
    clipboard = bool(pol.get("clipboard"))
    upload = bool(pol.get("upload"))
    share_media = bool(pol.get("upload"))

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
        # profile.can_access_clipboard — tied to stored session policy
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
    }
    return env


def session_login_username() -> str:
    return SESSION_USERNAME