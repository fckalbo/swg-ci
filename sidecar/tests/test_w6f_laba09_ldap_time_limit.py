"""LABA-09 (Lab A S48): Keycloak must not wait minutes on a domain controller that does not answer.

With the DC blackholed, an AD user's company sign-in hung and ended on nginx's bare 504 after its
60 s default. The LDAP provider the sidecar saves in Keycloak now carries a connect and a read
time limit (milliseconds; Keycloak 25 ``LDAPConfig`` keys ``connectionTimeout`` / ``readTimeout``,
passed to JNDI as ``com.sun.jndi.ldap.connect.timeout`` / ``read.timeout``), so Keycloak answers
with its own words well inside the Admin UI realm proxy's read limit (nginx.https.conf.template).
"""

from __future__ import annotations

from sidecar.app.admin_keycloak_ldap import _ldap_component_payload
from sidecar.app.models import LdapFederationRequest


def _req(**kw) -> LdapFederationRequest:
    base = {
        "connection_url": "ldaps://dc01.corp.example:636",
        "bind_dn": "CN=svc,OU=Service,DC=corp,DC=example",
        "bind_password": "not-a-real-password",
        "users_dn": "OU=Staff,DC=corp,DC=example",
    }
    base.update(kw)
    return LdapFederationRequest(**base)


def _ms(cfg: dict, key: str) -> int:
    value = cfg.get(key)
    assert isinstance(value, list) and len(value) == 1, (key, value)
    return int(value[0])


def test_new_provider_has_ldap_time_limits() -> None:
    cfg = _ldap_component_payload("realm-id", _req(), component_id=None)["config"]
    connect, read = _ms(cfg, "connectionTimeout"), _ms(cfg, "readTimeout")
    assert 1000 <= connect <= 5000, connect
    assert connect < read <= 10000, read


def test_updated_provider_keeps_ldap_time_limits() -> None:
    """An update (no bind password sent) is a full component PUT: the limits must be in it too."""
    cfg = _ldap_component_payload("realm-id", _req(bind_password=""), component_id="comp-1")["config"]
    assert "bindCredential" not in cfg
    assert _ms(cfg, "connectionTimeout") <= 5000
    assert _ms(cfg, "readTimeout") <= 10000
