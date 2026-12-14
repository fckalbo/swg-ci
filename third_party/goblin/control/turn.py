"""Per-session TURN credentials (coturn --use-auth-secret / REST HMAC-SHA1)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import time


def turn_username(expiry_unix: int, session_id: str) -> str:
    return f"{int(expiry_unix)}:{session_id}"


def turn_credential(secret: str, username: str) -> str:
    raw = hmac.new(secret.encode("utf-8"), username.encode("utf-8"), hashlib.sha1).digest()
    return base64.b64encode(raw).decode("ascii")


def mint_turn_credential(
    secret: str,
    session_id: str,
    *,
    ttl_seconds: int,
    grace_seconds: int = 300,
    now: int | None = None,
) -> tuple[str, str]:
    """Return (username, credential) valid until session TTL + grace."""
    base = int(now if now is not None else time.time())
    expiry = base + int(ttl_seconds) + int(grace_seconds)
    user = turn_username(expiry, session_id)
    return user, turn_credential(secret, user)


def _cli() -> int:
    import argparse
    from pathlib import Path

    from .settings import load_settings
    from .turn_server_conf import TurnConfigError, render_turnserver_conf_from_settings

    parser = argparse.ArgumentParser(prog="python -m control.turn")
    parser.add_argument("--render-conf", action="store_true", help="Render turnserver.conf from env")
    parser.add_argument("--out", metavar="PATH", help="Write rendered config to PATH")
    args = parser.parse_args()
    if not args.render_conf:
        parser.error("use --render-conf")
    try:
        text = render_turnserver_conf_from_settings(load_settings())
    except TurnConfigError as exc:
        print(f"turn render: {exc}", file=__import__("sys").stderr)
        return 1
    if args.out:
        out = Path(args.out)
        try:
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(text, encoding="utf-8")
            out.chmod(0o444)
        except OSError as exc:
            import sys

            print(f"turn render: cannot write {out}: {exc}", file=sys.stderr)
            return 1
    else:
        print(text, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(_cli())