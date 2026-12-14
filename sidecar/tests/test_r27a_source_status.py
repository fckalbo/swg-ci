"""R27-A: per-source populated|empty|not_configured helper (no I/O)."""

from sidecar.app.correlation.hydrate import (
    SOURCE_STATUS_DEGRADED,
    ALLOWED_SOURCE_STATUSES,
    SOURCE_STATUS_EMPTY,
    SOURCE_STATUS_NOT_CONFIGURED,
    SOURCE_STATUS_POPULATED,
    _cross_source_links,
    _evidence_mode,
    _primary_source_status,
)


def test_primary_populated_when_entries():
    entries = [{"source_type": "seed", "kind": "proxy.block"}]
    assert _primary_source_status(entries, pack_configured=True) == SOURCE_STATUS_POPULATED
    assert _evidence_mode(entries) == "seed"


def test_primary_empty_when_pack_on_no_entries():
    assert (
        _primary_source_status([], pack_configured=True) == SOURCE_STATUS_EMPTY
    )


def test_primary_not_configured_when_pack_off():
    assert (
        _primary_source_status([], pack_configured=False)
        == SOURCE_STATUS_NOT_CONFIGURED
    )


def test_joined_counts_as_populated():
    assert (
        _primary_source_status([], joined=True, pack_configured=False)
        == SOURCE_STATUS_POPULATED
    )
    assert _evidence_mode([], joined=True) == "joined"


def test_allowed_vocab():
    assert ALLOWED_SOURCE_STATUSES == {
        SOURCE_STATUS_POPULATED,
        SOURCE_STATUS_EMPTY,
        SOURCE_STATUS_NOT_CONFIGURED,
        SOURCE_STATUS_DEGRADED,  # SaaS Data Posture (e9ddbe6)
    }


def test_cross_source_proxy_dns_chip():
    chips = _cross_source_links(
        hosts={"evil.example"},
        qnames={"evil.example"},
        proxy_n=1,
        dns_n=1,
        dlp_n=0,
        rbi_n=0,
        email_n=0,
        email_hosts=set(),
    )
    assert any(c["id"] == "proxy-dns" for c in chips)
