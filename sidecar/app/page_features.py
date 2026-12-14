"""Page-text features for heavy_ai: title + form signals + visible body.

Sidecar copy of ai-lite/train/page_features.py (do not import ai-lite.train at runtime)."""
from __future__ import annotations

import re
from html.parser import HTMLParser

_WS = re.compile(r"\s+")
_SKIP = frozenset({"script", "style", "noscript", "svg", "template"})
_LOGIN_HINT = re.compile(
    r"\b(log[\s-]?in|sign[\s-]?in|password|passwd|otp|one[- ]time|verify your|account suspended)\b",
    re.I,
)


class _PageParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._skip = 0
        self._in_title = False
        self.title_parts: list[str] = []
        self.body_parts: list[str] = []
        self.n_forms = 0
        self.n_password = 0
        self.n_iframes = 0
        self.n_hidden = 0
        self.has_email_input = False
        self.form_actions: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        ad = {k.lower(): (v or "") for k, v in attrs}
        if t in _SKIP:
            self._skip += 1
            return
        if t == "title":
            self._in_title = True
        if self._skip:
            return
        if t == "form":
            self.n_forms += 1
            action = ad.get("action", "")
            if action:
                self.form_actions.append(action.strip())
        if t == "iframe":
            self.n_iframes += 1
        if t == "input":
            typ = ad.get("type", "text").lower()
            name = (ad.get("name") or ad.get("id") or "").lower()
            if typ == "password" or "password" in name or "passwd" in name:
                self.n_password += 1
            if typ == "hidden":
                self.n_hidden += 1
            if typ in {"email", "tel"} or "email" in name or "user" in name:
                self.has_email_input = True

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t in _SKIP and self._skip:
            self._skip -= 1
        if t == "title":
            self._in_title = False

    def handle_data(self, data: str) -> None:
        if self._skip:
            return
        text = data.strip()
        if not text:
            return
        if self._in_title:
            self.title_parts.append(text)
        else:
            self.body_parts.append(text)


def extract_page_features(html: str, *, body_limit: int = 1500) -> dict[str, object]:
    parser = _PageParser()
    try:
        parser.feed(html or "")
        parser.close()
    except Exception:
        # Truncated/broken HTML is common in phishing kits; keep what we parsed.
        pass
    title = _WS.sub(" ", " ".join(parser.title_parts)).strip()[:200]
    body = _WS.sub(" ", " ".join(parser.body_parts)).strip()[:body_limit]
    has_login = bool(
        parser.n_password
        or _LOGIN_HINT.search(title)
        or _LOGIN_HINT.search(body[:400])
    )
    return {
        "title": title,
        "body": body,
        "n_forms": parser.n_forms,
        "n_password": parser.n_password,
        "n_iframes": parser.n_iframes,
        "n_hidden": parser.n_hidden,
        "has_email_input": parser.has_email_input,
        "has_login": has_login,
        "form_actions": parser.form_actions[:8],
    }


def page_model_text(html: str, *, body_limit: int = 1500) -> str:
    f = extract_page_features(html, body_limit=body_limit)
    forms = (
        f"password={1 if int(f['n_password']) else 0} "
        f"login={1 if f['has_login'] else 0} "
        f"n_forms={f['n_forms']} n_iframes={f['n_iframes']} "
        f"email_input={1 if f['has_email_input'] else 0}"
    )
    title = f["title"] or "(none)"
    body = f["body"] or ""
    return f"TITLE: {title}\nFORMS: {forms}\nBODY: {body}"
