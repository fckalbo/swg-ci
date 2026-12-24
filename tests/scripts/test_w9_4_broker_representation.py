"""W9-4: Keycloak objects for identity-provider brokering (pure functions, no Keycloak).

Failing first on 6c46734a: the setup script has no broker builders yet.
Round 2: path (a) is ruled (keycloak-init applies the request), so the builders stay in the setup
script and it re-validates the staged request (parse_broker_request).
Design: docs/design/w9-4-idp-broker.md §3 (Keycloak objects), §3.4 (apply path), threat model T3-T8, T19.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts/identity/keycloak_configure_ai_swg.py"

ALIAS = "corp"
FLOW_ALIAS = "amastan-first-broker-login"
GROUPS_ATTRIBUTE = "amastan_idp_groups"
ALIAS_CLAIM = "identity_provider"
BROKER_GROUPS_CLAIM = "idp_groups"
UPSTREAM = "https://idp.corp.example/realms/corp"
SECRET = "w94-not-a-real-client-secret"

# First-broker-login authenticators that link a brokered identity to an existing user, or let the
# user retype the email/username first. None may ever be in our flow (threat model T4, T6).
LINKING_AUTHENTICATORS = frozenset(
    {
        "idp-auto-link",
        "idp-confirm-link",
        "idp-email-verification",
        "idp-username-password-form",
        "idp-detect-existing-broker-user",
        "idp-confirm-override-link",
        "idp-review-profile",
    }
)


def _builders():
    spec = importlib.util.spec_from_file_location("keycloak_configure_ai_swg_w94", SCRIPT)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture(scope="module")
def kc():
    return _builders()


def _provider(kc, **over):
    kw = {
        "alias": ALIAS,
        "display_name": "Corp sign-in",
        "issuer": UPSTREAM,
        "authorization_url": f"{UPSTREAM}/protocol/openid-connect/auth",
        "token_url": f"{UPSTREAM}/protocol/openid-connect/token",
        "jwks_url": f"{UPSTREAM}/protocol/openid-connect/certs",
        "client_id": "amastan-console",
        "client_secret": SECRET,
    }
    kw.update(over)
    return kc.broker_identity_provider_representation(**kw)


# --- Provider ---


def test_provider_never_trusts_upstream_email(kc) -> None:
    rep = _provider(kc)
    assert rep["trustEmail"] is False


def test_provider_uses_our_first_broker_login_flow(kc) -> None:
    rep = _provider(kc)
    assert kc.BROKER_FIRST_LOGIN_FLOW_ALIAS == FLOW_ALIAS
    assert rep["firstBrokerLoginFlowAlias"] == FLOW_ALIAS
    assert not rep.get("postBrokerLoginFlowAlias")


def test_provider_sync_mode_force_and_no_token_or_role_side_doors(kc) -> None:
    rep = _provider(kc)
    assert rep["providerId"] == "oidc"
    assert rep["alias"] == ALIAS
    # FORCE: upstream group removal applies at the next broker sign-in (IMPORT would keep stale groups).
    assert rep["config"]["syncMode"] == "FORCE"
    assert rep.get("storeToken") is False
    assert rep.get("addReadTokenRoleOnCreate") is False
    assert rep.get("linkOnly") is False
    assert rep.get("authenticateByDefault") is False


def test_provider_checks_upstream_signature_issuer_and_uses_pkce(kc) -> None:
    cfg = _provider(kc)["config"]
    assert cfg["issuer"] == UPSTREAM
    assert cfg["validateSignature"] == "true"
    assert cfg["useJwksUrl"] == "true"
    assert cfg["jwksUrl"] == f"{UPSTREAM}/protocol/openid-connect/certs"
    assert cfg["pkceEnabled"] == "true"
    assert cfg["pkceMethod"] == "S256"
    for key in ("authorizationUrl", "tokenUrl", "jwksUrl", "issuer"):
        assert str(cfg[key]).startswith("https://"), key


def test_provider_shown_on_login_page_per_design(kc) -> None:
    """Design §3.2: shown (the console also sends kc_idp_hint). Keycloak 25 vs 26 keep the switch
    in different places; whichever the builder uses, it must say "not hidden"."""
    rep = _provider(kc)
    cfg = rep["config"]
    values = [v for v in (rep.get("hideOnLogin"), cfg.get("hideOnLoginPage")) if v is not None]
    assert values, "the builder must state hideOnLogin explicitly"
    assert all(str(v).lower() == "false" for v in values)


@pytest.mark.parametrize(
    "field,bad",
    [
        ("issuer", "http://idp.corp.example/realms/corp"),
        ("token_url", "http://idp.corp.example/realms/corp/protocol/openid-connect/token"),
        ("authorization_url", "https://user:pw@idp.corp.example/auth"),
        ("jwks_url", "https://idp.corp.example/certs#frag"),
        ("issuer", "ftp://idp.corp.example/realms/corp"),
    ],
)
def test_provider_refuses_plain_http_credentials_and_fragments(kc, field, bad) -> None:
    with pytest.raises(ValueError):
        _provider(kc, **{field: bad})


@pytest.mark.parametrize(
    "alias",
    ["corp/x", "Corp", "", "a", "-corp", "corp-", "corp_x", "x" * 40, "ldap-corp", "master", "co rp"],
)
def test_alias_is_a_safe_namespace(kc, alias) -> None:
    """No '/', so '<alias>/<group>' is unambiguous; no 'ldap' (the Directory list would call the
    users LDAP, admin_directory_users._user_source); never 'master'."""
    with pytest.raises(ValueError):
        kc.validate_broker_alias(alias)


def test_alias_rule_accepts_ordinary_names(kc) -> None:
    for alias in ("corp", "acme-sso", "c0rp"):
        assert kc.validate_broker_alias(alias) == alias


# --- First broker login flow ---


def test_first_broker_login_flow_creates_or_refuses_never_links(kc) -> None:
    flow = kc.broker_first_login_flow_representation()
    assert flow["alias"] == FLOW_ALIAS
    assert flow["alias"].lower() != "first broker login", "never edit Keycloak's built-in flow"
    assert flow.get("topLevel") is True
    execs = flow["executions"]
    authenticators = [e.get("authenticator") for e in execs]
    assert not set(authenticators) & LINKING_AUTHENTICATORS
    assert authenticators == ["idp-create-user-if-unique"]
    assert execs[0]["requirement"] == "REQUIRED"
    assert not any(e.get("subFlow") or e.get("authenticatorFlow") for e in execs)


def test_flow_drift_check_flags_linking_steps_added_later(kc) -> None:
    """keycloak-init re-reads the live executions on every run: someone adding auto-link fails it."""
    clean = [{"providerId": "idp-create-user-if-unique", "requirement": "REQUIRED", "level": 0, "index": 0}]
    assert kc.broker_flow_offences(clean) == []
    tampered = clean + [
        {"providerId": "idp-auto-link", "requirement": "ALTERNATIVE", "level": 0, "index": 1},
    ]
    assert kc.broker_flow_offences(tampered)
    sub_flow = clean + [
        {"authenticationFlow": True, "displayName": "Handle Existing Account", "requirement": "ALTERNATIVE", "level": 0, "index": 1},
    ]
    assert kc.broker_flow_offences(sub_flow)
    weakened = [{"providerId": "idp-create-user-if-unique", "requirement": "ALTERNATIVE", "level": 0, "index": 0}]
    assert kc.broker_flow_offences(weakened)


# --- Mappers ---


ALLOWED_MAPPERS = {"oidc-user-attribute-idp-mapper", "oidc-username-idp-mapper"}


def test_exact_mapper_set_is_groups_importer_and_username_template(kc) -> None:
    """Round 2 (CTO Q6, approved assertion change): exactly these two mappers, nothing else.
    Round 1 pinned ``len(mappers) == 1`` (groups importer only)."""
    mappers = kc.broker_mapper_representations(ALIAS)
    kinds = sorted(m["identityProviderMapper"] for m in mappers)
    assert kinds == sorted(ALLOWED_MAPPERS), kinds
    for m in mappers:
        assert m["identityProviderAlias"] == ALIAS


def test_groups_importer_shape(kc) -> None:
    m = next(
        m for m in kc.broker_mapper_representations(ALIAS) if m["identityProviderMapper"] == "oidc-user-attribute-idp-mapper"
    )
    cfg = m["config"]
    assert cfg["claim"] == "groups"
    assert cfg["user.attribute"] == GROUPS_ATTRIBUTE
    assert cfg["syncMode"] == "FORCE"


def test_username_template_is_alias_dot_subject(kc) -> None:
    """T5: brokered usernames can never equal a local or LDAP username (Q6)."""
    m = next(m for m in kc.broker_mapper_representations(ALIAS) if m["identityProviderMapper"] == "oidc-username-idp-mapper")
    cfg = m["config"]
    assert cfg["template"] == "${ALIAS}.${CLAIM.sub}"
    assert cfg["target"] == "LOCAL"
    assert cfg["syncMode"] == "IMPORT"


def test_no_role_or_group_mapper_anywhere(kc) -> None:
    """A hard-coded role, claim-to-role, hard-coded group or claim-to-group mapper fails (T1, T2)."""
    for m in kc.broker_mapper_representations(ALIAS):
        kind = str(m.get("identityProviderMapper") or "").lower()
        assert "role" not in kind, kind
        assert "group" not in kind, kind
        assert "hardcoded" not in kind, kind
    assert "mappers" not in _provider(kc)


def test_admin_ui_carries_alias_and_upstream_groups_apart_from_local_groups(kc) -> None:
    """Ruling R2e (re-review 2 A P2): the admin-ui broker claim set is exactly these three; round 1
    pinned two, which contradicted the R2d auth_time mapper being ensured with them."""
    mappers = kc.admin_ui_broker_claim_mapper_representations()
    by_claim = {m["config"].get("claim.name"): m for m in mappers}
    assert set(by_claim) == {ALIAS_CLAIM, BROKER_GROUPS_CLAIM, "auth_time"}
    for m in mappers:
        assert m["protocol"] == "openid-connect"
    time_m = by_claim["auth_time"]
    assert time_m["protocolMapper"] == "oidc-usersessionmodel-note-mapper"
    assert time_m["config"]["user.session.note"] == "AUTH_TIME"
    assert time_m["config"]["jsonType.label"] == "long"
    assert time_m["config"]["access.token.claim"] == "true"
    assert time_m == kc.admin_ui_auth_time_mapper_representation()
    alias_m = by_claim[ALIAS_CLAIM]
    assert alias_m["protocolMapper"] == "oidc-usersessionmodel-note-mapper"
    assert alias_m["config"]["user.session.note"] == "identity_provider"
    assert alias_m["config"]["access.token.claim"] == "true"
    groups_m = by_claim[BROKER_GROUPS_CLAIM]
    assert groups_m["protocolMapper"] == "oidc-usermodel-attribute-mapper"
    assert groups_m["config"]["user.attribute"] == GROUPS_ATTRIBUTE
    assert groups_m["config"]["multivalued"] == "true"
    assert groups_m["config"]["access.token.claim"] == "true"


def test_upstream_groups_attribute_is_admin_only(kc) -> None:
    """The user can neither see nor edit the imported groups in the account console (T7)."""
    attr = kc.broker_user_profile_attribute()
    assert attr["name"] == GROUPS_ATTRIBUTE
    assert attr["multivalued"] is True
    perms = attr["permissions"]
    assert perms["edit"] == ["admin"]
    assert "user" not in (perms.get("view") or [])


# --- Privileged apply path (Q1 = path (a)): keycloak-init re-validates what the console requested ---


def _request(**over) -> dict:
    settings = {
        "alias": ALIAS,
        "display_name": "Corp sign-in",
        "issuer": UPSTREAM,
        "authorization_url": f"{UPSTREAM}/protocol/openid-connect/auth",
        "token_url": f"{UPSTREAM}/protocol/openid-connect/token",
        "jwks_url": f"{UPSTREAM}/protocol/openid-connect/certs",
        "client_id": "amastan-console",
        "client_secret": SECRET,
    }
    doc = {"revision": 3, "alias": ALIAS, "present": True, "enabled": False, "settings": settings}
    for key, value in over.items():
        if key in settings:
            doc["settings"][key] = value
        else:
            doc[key] = value
    return doc


def test_apply_request_is_revalidated_by_the_privileged_path(kc) -> None:
    out = kc.parse_broker_request(_request())
    assert out["alias"] == ALIAS and out["revision"] == 3 and out["enabled"] is False


@pytest.mark.parametrize(
    "over",
    [
        {"alias": "corp/x"},
        {"issuer": "http://idp.corp.example/realms/corp"},
        {"token_url": "https://user:pw@idp.corp.example/token"},
        {"verify": False},
        {"tls_verify": False},
        {"roles": ["superadmin"]},
        {"mappers": [{"identityProviderMapper": "hardcoded-role-idp-mapper"}]},
        {"revision": "three"},
        {"enabled": "yes"},
    ],
)
def test_apply_request_refuses_bad_or_extra_fields(kc, over) -> None:
    with pytest.raises(ValueError):
        kc.parse_broker_request(_request(**over))


def test_apply_request_alias_must_match_its_settings(kc) -> None:
    doc = _request()
    doc["settings"]["alias"] = "other"
    with pytest.raises(ValueError):
        kc.parse_broker_request(doc)


def test_apply_summary_never_carries_the_secret(kc) -> None:
    summary = kc.broker_apply_summary(_request(), state="failed", detail=f"HTTP 400 clientSecret={SECRET}")
    import json as _json

    text = _json.dumps(summary)
    assert SECRET not in text
    assert summary["state"] == "failed" and summary["revision"] == 3 and summary["alias"] == ALIAS


def test_apply_request_comes_from_a_file_never_from_argv(kc) -> None:
    """The request (with the secret) is a staged file; a secret-looking argument is refused."""
    with pytest.raises(SystemExit):
        kc._refuse_password_argument(["--client-secret", SECRET])
    with pytest.raises(SystemExit):
        kc._refuse_password_argument([f"--client-secret={SECRET}"])


# --- The Test runs in keycloak-init (ruling W9-4 R2): discovery fetch, TLS, SSRF checks ---------
#
# The sidecar never fetches the provider (W9-1 Q10 keeps every sidecar off mgmt-egress). The Test is
# ``keycloak_configure_ai_swg.py --test-broker-request <file>`` in keycloak-init, which sits on
# mgmt-egress (source address SWG_MGMT_IP). Contract of the pure part:
#   broker_discovery_test(request, *, resolve, fetch, local_networks) -> {state, ok, revision, detail}
#     local_networks: the runtime CIDRs of keycloak-init's own networks (local_networks_from_routes);
#     empty or None fails the Test closed (ruling R2d)
#     resolve(host, port) -> [address, ...]        called once per host name, never for a literal
#     fetch(url, *, address, server_hostname, timeout, max_bytes, ssl_context) -> (status, headers, body)
#       connects to ``address`` only (pinned), never follows a redirect
# Cases at least as thorough as the SIEM destination checks (siem_forwarder._refused_reason).

import json as _json  # noqa: E402
import ssl as _ssl  # noqa: E402

UP_IP = "203.0.113.10"


def _test_request(**over) -> dict:
    doc = _request(**over)
    doc["settings"].pop("client_secret", None)
    return doc


def _discovery(issuer: str = UPSTREAM, **over) -> bytes:
    doc = {
        "issuer": issuer,
        "authorization_endpoint": f"{UPSTREAM}/protocol/openid-connect/auth",
        "token_endpoint": f"{UPSTREAM}/protocol/openid-connect/token",
        "jwks_uri": f"{UPSTREAM}/protocol/openid-connect/certs",
    }
    doc.update(over)
    return _json.dumps(doc).encode()


class Net:
    def __init__(self, answers: dict[str, list] | None = None, *, status: int = 200, body: bytes | None = None,
                 headers: dict | None = None) -> None:
        self.answers = answers if answers is not None else {"idp.corp.example": [[UP_IP]]}
        self.resolved: list[str] = []
        self.fetched: list[tuple[str, dict]] = []
        self.status, self.body, self.headers = status, body if body is not None else _discovery(), headers or {}

    def resolve(self, host, port):
        self.resolved.append(host)
        seq = self.answers[host]
        return list(seq[min(self.resolved.count(host) - 1, len(seq) - 1)])

    def fetch(self, url, **kw):
        self.fetched.append((url, kw))
        return self.status, self.headers, self.body


# keycloak-internal and mgmt-egress as keycloak-init sees them (runtime CIDRs; ruling R2d).
LOCAL_NETS = ("10.213.80.0/24", "172.31.4.0/28")


def _run(kc, net: Net, request: dict | None = None, **kw) -> dict:
    kw.setdefault("local_networks", LOCAL_NETS)
    return kc.broker_discovery_test(
        kc.parse_broker_test_request(request or _test_request()), resolve=net.resolve, fetch=net.fetch, **kw
    )


def test_test_request_never_carries_the_secret(kc) -> None:
    with pytest.raises(ValueError):
        kc.parse_broker_test_request(_request())
    assert kc.parse_broker_test_request(_test_request())["revision"] == 3


def test_discovery_test_passes_and_is_pinned_to_the_checked_address(kc) -> None:
    net = Net()
    out = _run(kc, net)
    assert out == {"state": "tested", "ok": True, "revision": 3, "detail": ""}
    assert net.resolved.count("idp.corp.example") == 1
    url, kw = net.fetched[0]
    assert url == f"{UPSTREAM}/.well-known/openid-configuration"
    assert kw["address"] == UP_IP and kw["server_hostname"] == "idp.corp.example"
    assert 0 < kw["timeout"] <= 10 and 0 < kw["max_bytes"] <= 1024 * 1024


def test_discovery_test_verifies_tls_with_no_way_to_turn_it_off(kc) -> None:
    net = Net()
    _run(kc, net)
    ctx = net.fetched[0][1]["ssl_context"]
    assert isinstance(ctx, _ssl.SSLContext)
    assert ctx.verify_mode == _ssl.CERT_REQUIRED and ctx.check_hostname is True
    with pytest.raises(TypeError):
        kc.broker_discovery_test(
            kc.parse_broker_test_request(_test_request()), resolve=net.resolve, fetch=net.fetch,
            local_networks=LOCAL_NETS, verify=False,
        )


def test_rebinding_after_the_check_cannot_redirect_the_fetch(kc) -> None:
    """The name answers a public address, then metadata: resolved once, the fetch goes to the checked
    address, never to a second answer."""
    net = Net({"idp.corp.example": [[UP_IP], ["169.254.169.254"]]})
    out = _run(kc, net)
    assert out["ok"] is True
    assert net.resolved.count("idp.corp.example") == 1
    assert all(kw["address"] == UP_IP for _u, kw in net.fetched)


# (answer set, category the detail must name). Code-start ruling: category asserts, not only "refused".
SSRF_ANSWERS = [
    (["169.254.169.254"], "metadata"),
    (["127.0.0.1"], "loopback"),
    (["::1"], "loopback"),
    (["::ffff:127.0.0.1"], "loopback"),
    (["::ffff:169.254.169.254"], "metadata"),
    (["0.0.0.0"], "unspecified"),
    (["224.0.0.1"], "multicast"),
    (["fd00:ec2::254"], "metadata"),
    (["fe80::1"], "link-local"),
    (["fe80::1%eth0"], "link-local"),
    (["::127.0.0.1"], "loopback"),  # IPv4-compatible, unwrapped from the low 32 bits (ruling R2e)
    (["::169.254.169.254"], "metadata"),
    (["::ffff:0:169.254.169.254"], "metadata"),  # SIIT (code-start ruling)
    (["64:ff9b::7f00:1"], "loopback"),  # NAT64 well-known
    (["64:ff9b:1::a9fe:a9fe"], "metadata"),  # NAT64 local-use
    (["2002:a9fe:a9fe::"], "metadata"),  # 6to4
    (["2001:0:cb00:710a::80ff:fffe"], "loopback"),  # Teredo, client 127.0.0.1 (ruling R3)
    (["2001:db8::5efe:169.254.169.254"], "metadata"),  # ISATAP (ruling R3)
    ([UP_IP, "169.254.169.254"], "metadata"),  # one bad answer among good ones refuses
]


@pytest.mark.parametrize("answer,category", SSRF_ANSWERS, ids=[",".join(a) for a, _c in SSRF_ANSWERS])
def test_names_resolving_to_a_refused_address_fail_without_any_fetch(kc, answer, category) -> None:
    net = Net({"idp.corp.example": [answer]})
    out = _run(kc, net)
    assert out["ok"] is False and out["state"] == "failed"
    detail = out["detail"].lower()
    assert "refused" in detail and category in detail, out["detail"]
    assert net.fetched == []


@pytest.mark.parametrize("answer", ["::203.0.113.10", "::ffff:203.0.113.10", "64:ff9b::203.0.113.10", "2002:cb00:710a::"])
def test_names_resolving_to_an_embedded_public_address_pass(kc, answer) -> None:
    """The unwrap refuses by the IPv4 inside, never by the wrapper alone (code-start ruling)."""
    net = Net({"idp.corp.example": [[answer]]})
    out = _run(kc, net)
    assert out["ok"] is True, out
    assert net.fetched and all(kw["address"] == answer for _u, kw in net.fetched)


@pytest.mark.parametrize("field", ["issuer", "authorization_url", "token_url", "jwks_url"])
def test_every_configured_host_is_checked_not_only_the_issuer(kc, field) -> None:
    req = _test_request()
    req["settings"][field] = req["settings"][field].replace("idp.corp.example", "meta.corp.example")
    net = Net({"idp.corp.example": [[UP_IP]], "meta.corp.example": [["169.254.169.254"]]})
    out = _run(kc, net, req)
    assert out["ok"] is False and "refused" in out["detail"].lower()
    assert net.fetched == []


@pytest.mark.parametrize(
    "literal",
    ["169.254.169.254", "127.0.0.1", "[::1]", "[::ffff:127.0.0.1]", "[fd00:ec2::254]", "[fe80::1]", "0.0.0.0",
     "224.0.0.1", "2852039166", *[
         "0xa9fea9fe", "2130706433", "127.1", "0177.0.0.1", "[::ffff:169.254.169.254]", "127.0.0.1.",
         "[::127.0.0.1]", "[::169.254.169.254]",  # NUMERIC_SSRF
     ]],
)
def test_address_literals_fail_without_any_fetch(kc, literal) -> None:
    """Defence in depth: the sidecar refuses these at save; keycloak-init refuses them again."""
    req = _test_request()
    for f in ("issuer", "authorization_url", "token_url", "jwks_url"):
        req["settings"][f] = req["settings"][f].replace("idp.corp.example", literal)
    net = Net({})
    try:
        out = _run(kc, net, req)
    except ValueError:
        out = {"ok": False, "detail": "refused at parse"}
    assert out["ok"] is False
    assert net.fetched == []


@pytest.mark.parametrize("host", ["keycloak", "mongo-rs-0", "sidecar-a"])
def test_compose_service_names_are_refused(kc, host) -> None:
    """keycloak-init can resolve compose service names: a name without a dot is never a provider."""
    req = _test_request()
    for f in ("issuer", "authorization_url", "token_url", "jwks_url"):
        req["settings"][f] = req["settings"][f].replace("idp.corp.example", host)
    net = Net({host: [["10.213.80.20"]]})
    try:
        out = _run(kc, net, req)
    except ValueError:
        out = {"ok": False, "detail": "refused at parse"}
    assert out["ok"] is False
    assert net.fetched == []


def test_addresses_on_the_appliance_own_networks_are_refused(kc) -> None:
    """A real-looking name that resolves into a compose network (or mgmt-egress) is refused."""
    net = Net({"idp.corp.example": [["10.213.80.20"]]})
    out = _run(kc, net)
    assert out["ok"] is False and "refused" in out["detail"].lower()
    assert "appliance network" in out["detail"].lower(), out["detail"]
    assert net.fetched == []


@pytest.mark.parametrize("answer", ["fd00:1234::20", "::ffff:10.213.80.20", "2002:ad5:5014::"])
def test_own_networks_are_checked_for_ipv6_and_embedded_answers(kc, answer) -> None:
    """IPv6 own networks (from /proc/net/ipv6_route) and IPv4 own networks behind an IPv6 wrapper."""
    net = Net({"idp.corp.example": [[answer]]})
    out = _run(kc, net, local_networks=LOCAL_NETS + ("fd00:1234::/64",))
    assert out["ok"] is False and "appliance network" in out["detail"].lower(), out
    assert net.fetched == []


def test_private_customer_addresses_are_allowed(kc) -> None:
    """An on-premises provider on a customer LAN is normal (same rule as the SIEM destination)."""
    net = Net({"idp.corp.example": [["10.20.0.15"]]})
    assert _run(kc, net, local_networks=("10.213.80.0/24",))["ok"] is True


@pytest.mark.parametrize("status", [301, 302, 307, 308])
def test_redirects_are_refused_not_followed(kc, status) -> None:
    net = Net(status=status, headers={"Location": "https://169.254.169.254/latest/meta-data"})
    out = _run(kc, net)
    assert out["ok"] is False and "redirect" in out["detail"].lower()
    assert len(net.fetched) == 1


def test_issuer_mismatch_fails(kc) -> None:
    out = _run(kc, Net(body=_discovery(issuer="https://idp.corp.example/realms/someone-else")))
    assert out["ok"] is False and "issuer" in out["detail"].lower()


def test_discovery_endpoints_must_match_the_configured_urls(kc) -> None:
    body = _discovery(token_endpoint="https://elsewhere.example/token")
    out = _run(kc, Net(body=body))
    assert out["ok"] is False and "token" in out["detail"].lower()


@pytest.mark.parametrize("status,body", [(500, b"{}"), (200, b"not json"), (200, b"[]")])
def test_bad_discovery_answers_fail_plainly(kc, status, body) -> None:
    out = _run(kc, Net(status=status, body=body))
    assert out["ok"] is False and out["detail"]
    assert "Traceback" not in out["detail"]


def test_fetch_errors_fail_plainly(kc) -> None:
    net = Net()

    def boom(url, **kw):
        raise OSError("[Errno 111] Connection refused")

    out = kc.broker_discovery_test(
        kc.parse_broker_test_request(_test_request()), resolve=net.resolve, fetch=boom, local_networks=LOCAL_NETS
    )
    assert out["ok"] is False and out["state"] == "failed"
    assert "Errno" not in out["detail"]



# --- Ruling R2d -------------------------------------------------------------------------------

# Same set as test_w9_4_broker_routes.py and sidecar/tests/test_w9_4_broker_host.py.
NUMERIC_SSRF = [
    "0xa9fea9fe", "2130706433", "127.1", "0177.0.0.1", "[::ffff:169.254.169.254]", "127.0.0.1.",
    "[::127.0.0.1]", "[::169.254.169.254]",  # IPv4-compatible (ruling R2e)
    # Embedded IPv4 (code-start ruling): SIIT, NAT64 well-known and local-use, 6to4; a zone id.
    "[::ffff:0:169.254.169.254]", "[64:ff9b::169.254.169.254]", "[64:ff9b:1::a9fe:a9fe]", "[2002:a9fe:a9fe::]",
    "[::127.0.0.1%25eth0]",
]


@pytest.mark.parametrize("host", NUMERIC_SSRF)
@pytest.mark.parametrize("field", ["issuer", "token_url", "jwks_url", "authorization_url"])
def test_apply_request_refuses_numeric_internal_hosts(kc, field, host) -> None:
    """Review A P2: a compromised sidecar cannot get a metadata or loopback issuer applied."""
    req = _request()
    req["settings"][field] = req["settings"][field].replace("idp.corp.example", host)
    with pytest.raises(ValueError):
        kc.parse_broker_request(req)


@pytest.mark.parametrize("host", ["[::203.0.113.10]", "[64:ff9b::203.0.113.10]", "[2002:cb00:710a::]"])
def test_apply_request_allows_embedded_public_addresses(kc, host) -> None:
    req = _request()
    req["settings"]["issuer"] = req["settings"]["issuer"].replace("idp.corp.example", host)
    assert kc.parse_broker_request(req)["alias"] == ALIAS


def test_setup_script_uses_the_shared_host_check(kc) -> None:
    """One refusal for all three places: the script imports sidecar/app/identity/broker_host.py
    (mounted at /scripts/broker_host.py in keycloak-init)."""
    import inspect

    src = Path(inspect.getsourcefile(kc.refused_host_reason)).resolve()
    assert src == (ROOT / "sidecar/app/identity/broker_host.py").resolve(), src


ROUTE_TABLE = """Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT
eth1\t00000000\t01041FAC\t0003\t0\t0\t0\t00000000\t0\t0\t0
eth1\t00041FAC\t00000000\t0001\t0\t0\t0\tF0FFFFFF\t0\t0\t0
eth0\t0050D50A\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0
"""


def test_local_networks_come_from_keycloak_init_own_routes(kc) -> None:
    """Normative source (§7): the connected routes of keycloak-init's own interfaces, i.e. the runtime
    CIDRs of every network it is attached to (mgmt-egress and keycloak-internal included). The
    default route is not a network."""
    nets = kc.local_networks_from_routes(ROUTE_TABLE)
    assert sorted(nets) == ["10.213.80.0/24", "172.31.4.0/28"], nets


@pytest.mark.parametrize("text", ["", "Iface\tDestination\n", "garbage", ROUTE_TABLE.splitlines()[0] + "\n"])
def test_local_networks_unreadable_gives_nothing(kc, text) -> None:
    assert list(kc.local_networks_from_routes(text)) == []


# /proc/net/ipv6_route: dest, dest plen, src, src plen, next hop, metric, refcnt, use, flags, iface.
# 0x0001 RTF_UP, 0x0002 RTF_GATEWAY, 0x00200000 RTF_NONEXTHOP, 0x80000000 RTF_LOCAL.
_Z = "0" * 32
IPV6_ROUTE_TABLE = "".join(
    f"{dest} {plen} {_Z} 00 {hop} 00000100 00000001 00000000 {flags} {iface:>8}\n"
    for dest, plen, hop, flags, iface in [
        ("fd001234000000000000000000000000", "40", _Z, "00000001", "eth0"),  # connected fd00:1234::/64
        ("fe800000000000000000000000000000", "40", _Z, "00000001", "eth0"),  # connected fe80::/64
        (_Z, "00", "fd001234000000000000000000000001", "00000003", "eth0"),  # default via gateway
        ("20010db8000000000000000000000000", "30", "fd001234000000000000000000000001", "00000003", "eth0"),  # via gateway
        ("fd001234000000000000000000000005", "80", _Z, "80200001", "eth0"),  # own address (host route)
        ("ff000000000000000000000000000000", "08", _Z, "00000001", "eth0"),  # multicast
        ("00000000000000000000000000000001", "80", _Z, "80200001", "lo"),  # ::1 on lo
    ]
)


def test_local_networks_include_keycloak_init_own_ipv6_routes(kc) -> None:
    """Re-review 2/3 remark: the /proc/net/ipv6_route parser. Connected routes of its own interfaces;
    the default route, gateway routes, host routes, multicast and lo are not networks."""
    nets = kc.local_networks_from_ipv6_routes(IPV6_ROUTE_TABLE)
    assert sorted(nets) == ["fd00:1234::/64", "fe80::/64"], nets


@pytest.mark.parametrize(
    "text",
    ["", "garbage", "fd001234 40\n", "zz001234000000000000000000000000 40 " + _Z + " 00 " + _Z + " 0 0 0 00000001 eth0\n"],
)
def test_ipv6_routes_unreadable_gives_nothing(kc, text) -> None:
    assert list(kc.local_networks_from_ipv6_routes(text)) == []


@pytest.mark.parametrize("nets", [(), None])
def test_test_fails_closed_without_local_networks(kc, nets) -> None:
    net = Net()
    out = kc.broker_discovery_test(
        kc.parse_broker_test_request(_test_request()), resolve=net.resolve, fetch=net.fetch, local_networks=nets
    )
    assert out["ok"] is False and out["state"] == "failed"
    assert "appliance networks" in out["detail"].lower()
    assert net.fetched == [] and net.resolved == []


def test_admin_ui_access_token_carries_auth_time(kc) -> None:
    """Review B P2: the brokered exchange refuses a token without auth_time (§6), so setup adds an
    explicit admin-ui mapper instead of relying on the basic scope."""
    m = kc.admin_ui_auth_time_mapper_representation()
    assert m["protocol"] == "openid-connect"
    assert m["protocolMapper"] == "oidc-usersessionmodel-note-mapper"
    cfg = m["config"]
    assert cfg["user.session.note"] == "AUTH_TIME"
    assert cfg["claim.name"] == "auth_time"
    assert cfg["jsonType.label"] == "long"
    assert cfg["access.token.claim"] == "true"
    names = [x["name"] for x in kc.admin_ui_broker_claim_mapper_representations()]
    assert m["name"] in names, "ensured with the other admin-ui broker mappers"


def _ca_pem(tmp_path: Path) -> tuple[Path, str]:
    import datetime

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "W94 Corp Test CA")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    path = tmp_path / "corp-ca.pem"
    path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return path, "W94 Corp Test CA"


def test_tls_context_trusts_the_keycloak_truststore(kc, tmp_path: Path) -> None:
    """Review A P3 / Q4: the Test trusts exactly what Keycloak trusts (its truststore directory),
    so a private-CA provider passes the Test and sign-in alike; still CERT_REQUIRED."""
    assert kc.BROKER_TRUSTSTORE_DIR == "/opt/amastan/truststore"
    _path, cn = _ca_pem(tmp_path)
    ctx = kc.broker_tls_context(truststore_dir=str(tmp_path))
    assert ctx.verify_mode == _ssl.CERT_REQUIRED and ctx.check_hostname is True
    subjects = [dict(x[0] for x in c["subject"]).get("commonName") for c in ctx.get_ca_certs()]
    assert cn in subjects, subjects


def test_discovery_test_uses_the_truststore_context(kc, monkeypatch, tmp_path: Path) -> None:
    seen: list[str | None] = []
    real = kc.broker_tls_context

    def spy(truststore_dir=None):
        seen.append(truststore_dir)
        return real(truststore_dir=str(tmp_path))

    monkeypatch.setattr(kc, "broker_tls_context", spy)
    _run(kc, Net())
    assert seen == [kc.BROKER_TRUSTSTORE_DIR], seen


# --- Directory probe body (review B P3; upgrade pre-check, §7.1) ---------------------------------


LDAP_COMPONENT = {
    "id": "c1",
    "providerId": "ldap",
    "config": {
        "connectionUrl": ["ldaps://dc01.corp.example:636 ldap://dc02.corp.example"],
        "bindCredential": ["bind-secret-never-used-w94"],
        "bindDn": ["cn=svc,dc=corp,dc=example"],
    },
}


def _probe(kc, answering: set[tuple[str, int]], component=LDAP_COMPONENT, mgmt_ip="192.0.2.10"):
    calls: list[tuple] = []

    def connect(host, port, timeout):
        calls.append((host, port, timeout))
        if (host, port) not in answering:
            raise OSError("[Errno 113] No route to host")

    return kc.directory_probe(component, connect=connect, mgmt_ip=mgmt_ip), calls


def test_directory_probe_connects_to_every_address_with_5s_and_no_secret(kc) -> None:
    out, calls = _probe(kc, {("dc01.corp.example", 636), ("dc02.corp.example", 389)})
    assert sorted((h, p) for h, p, _t in calls) == [("dc01.corp.example", 636), ("dc02.corp.example", 389)]
    assert all(t == 5.0 for _h, _p, t in calls)
    assert out["applicable"] is True and out["reachable"] is True
    blob = _json.dumps([out, calls], default=str)
    assert "bind-secret-never-used-w94" not in blob and "cn=svc" not in blob


def test_directory_probe_one_answering_controller_is_enough(kc) -> None:
    out, _ = _probe(kc, {("dc02.corp.example", 389)})
    assert out["reachable"] is True and out["unreached"] == ["dc01.corp.example:636"]


def test_directory_probe_names_the_management_address(kc) -> None:
    out, _ = _probe(kc, set())
    assert out["reachable"] is False
    assert out["unreached"] == ["dc01.corp.example:636", "dc02.corp.example:389"]
    assert out["detail"].startswith("directory not reachable from the management address 192.0.2.10: allow it in the firewall")
    assert "Errno" not in out["detail"]


def test_directory_probe_without_a_directory_is_not_applicable(kc) -> None:
    out, calls = _probe(kc, set(), component=None)
    assert out["applicable"] is False and calls == []


# --- Ruling R3b: the upgrade pre-check dials from the host, bound to SWG_MGMT_IP; keycloak-init only
# lists the directory addresses (connectionUrl only, never the bind credential), and makes no connection.


def test_directory_targets_lists_every_address_and_no_secret(kc) -> None:
    out = kc.directory_targets(LDAP_COMPONENT)
    assert out == {"applicable": True, "targets": ["dc01.corp.example:636", "dc02.corp.example:389"]}
    blob = _json.dumps(out)
    assert "bind-secret-never-used-w94" not in blob and "cn=svc" not in blob


@pytest.mark.parametrize(
    "component",
    [None, {"providerId": "kerberos", "config": {}}, {"providerId": "ldap", "config": {"connectionUrl": [""]}},
     {"providerId": "ldap", "config": {"connectionUrl": ["http://dc01.corp.example"]}}],
)
def test_directory_targets_without_a_directory_is_not_applicable(kc, component) -> None:
    assert kc.directory_targets(component) == {"applicable": False, "targets": []}


def test_directory_targets_ipv6_literal_is_bracketed(kc) -> None:
    comp = {"providerId": "ldap", "config": {"connectionUrl": ["ldaps://[2001:db8::10]:636"]}}
    assert kc.directory_targets(comp) == {"applicable": True, "targets": ["[2001:db8::10]:636"]}


def test_directory_targets_mode_is_a_cli_mode() -> None:
    text = SCRIPT.read_text(encoding="utf-8")
    assert '"--directory-targets"' in text
