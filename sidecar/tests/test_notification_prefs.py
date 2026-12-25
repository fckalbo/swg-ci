"""P4-a: per-admin notification preferences; System is locked to immediate server-side."""

from __future__ import annotations

from sidecar.app.notifications import preferences as p


def test_defaults_match_doc21():
    d = p.default_prefs("a@b.c")
    freq = {k: v["frequency"] for k, v in d["categories"].items()}
    assert freq == {
        "system": "immediate", "security": "immediate", "licence": "daily",
        "identity": "daily", "devices": "daily", "reports": "weekly", "dlp": "daily",
        "rules": "immediate",  # W11 s4 (D1): admin and superadmin only (normalize turns it off for the rest)
    }
    assert d["categories"]["system"]["locked"] is True


def test_system_cannot_be_slowed_or_muted():
    for bad in ("off", "weekly", "daily", "hourly", "nonsense", None):
        out = p.normalize({"categories": {"system": {"frequency": bad, "channels": []}}})
        assert out["categories"]["system"]["frequency"] == "immediate"
        assert out["categories"]["system"]["channels"] == ["email"]


def test_admin_can_set_other_categories():
    out = p.normalize({"categories": {"devices": {"frequency": "weekly"}, "security": {"frequency": "off"}}})
    assert out["categories"]["devices"]["frequency"] == "weekly"
    assert out["categories"]["security"]["frequency"] == "off"


def test_invalid_values_fall_back():
    out = p.normalize({
        "categories": {"reports": {"frequency": "yearly", "channels": ["sms", "email"]}, "evil": {"frequency": "off"}},
        "daily_time": "25:00", "weekly_day": "funday", "email": "not an email",
        "quiet_hours": {"enabled": 1, "start": "7pm"},
    }, email_fallback="me@x.y")
    assert out["categories"]["reports"] == {"frequency": "weekly", "channels": ["email"], "locked": False}
    assert "evil" not in out["categories"]
    assert out["daily_time"] == "08:00" and out["weekly_day"] == "mon"
    assert out["email"] == "me@x.y"
    assert out["quiet_hours"] == {"enabled": True, "start": "20:00", "end": "07:00"}


def test_locked_flag_cannot_be_cleared_by_client():
    out = p.normalize({"categories": {"system": {"frequency": "off", "locked": False}}})
    assert out["categories"]["system"]["locked"] is True


def test_category_for():
    assert p.category_for("HostDiskSpaceCritical") == "system"
    assert p.category_for("identity.sync_held") == "system"
    assert p.category_for("licence.expiring") == "licence"
    assert p.category_for("endpoint.unreachable") == "devices"
    assert p.category_for("SomeNewAlert", "critical") == "system"
    assert p.category_for("SomeNewAlert", "warning") == "security"


def test_every_guidance_name_has_a_known_category():
    from sidecar.app.notifications.inbox import GUIDANCE

    for name in GUIDANCE:
        assert p.category_for(name) in p.CATEGORIES


def test_language_defaults_and_validation():
    assert p.normalize({})["lang"] == "en"
    assert p.normalize({"lang": "fr"})["lang"] == "fr"
    assert p.normalize({"lang": "de"})["lang"] == "en"


def test_shared_email_validation():
    assert p.valid_email("it-alerts@customer.com")
    for bad in ("", "nope", "a@b.c\r\nBcc: x@y", "a@b.c, d@e.f"):
        assert not p.valid_email(bad)
