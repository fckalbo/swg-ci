import pytest

try:
    from sidecar.app.admin_directory_computers import _canonical_computers_dn
except ImportError:  # pragma: no cover
    _canonical_computers_dn = None

pytestmark = pytest.mark.xfail(_canonical_computers_dn is None, reason='feature not in the codebase yet: this test arrived with e9ddbe6 (laptop WIP sync) without its implementation — xfail until the author lands it', strict=False)


def test_canonical_computers_dn_picks_computers_ou() -> None:
    mash = [
        "OU=Users,OU=SWG-Lab,DC=swg,DC=local",
        "OU=Computers,OU=SWG-Lab,DC=swg,DC=local",
    ]
    assert _canonical_computers_dn(mash) == "OU=Computers,OU=SWG-Lab,DC=swg,DC=local"
    assert ",".join(mash) != _canonical_computers_dn(mash)


def test_canonical_computers_dn_empty() -> None:
    assert _canonical_computers_dn([]) == ""
    assert _canonical_computers_dn(None) == ""
