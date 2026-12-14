"""E1: DLP_SAAS_RBI_HOSTS matching."""

from __future__ import annotations

from sidecar.app.policy.service import host_matches_saas_rbi


def test_host_matches_saas_rbi(monkeypatch) -> None:
    from sidecar.app import config as config_mod

    monkeypatch.setattr(
        config_mod,
        "DLP_SAAS_RBI_HOSTS",
        frozenset({"chatgpt.com", "openai.com", "dropbox.com"}),
    )
    # host_matches reads config at call time via getattr
    import sidecar.app.policy.service as svc

    monkeypatch.setattr(
        svc.config,
        "DLP_SAAS_RBI_HOSTS",
        frozenset({"chatgpt.com", "openai.com", "dropbox.com"}),
    )
    assert host_matches_saas_rbi("chatgpt.com") is True
    assert host_matches_saas_rbi("chat.openai.com") is True
    assert host_matches_saas_rbi("www.dropbox.com") is True
    assert host_matches_saas_rbi("example.com") is False
    assert host_matches_saas_rbi("") is False
