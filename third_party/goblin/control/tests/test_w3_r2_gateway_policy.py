"""W3-R2 Goblin unit tests: locked proxy policy, firewall, gateway requirement."""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path

import pytest

from control.firewall import session_firewall_rules
from control.start_url import merge_gateway_proxy_policy, prepare_policy_bind, write_session_overlay

# Neko/Firefox session user inside the appliance image (standard neko uid).
_SESSION_BROWSER_UID = 1000


def _assert_session_browser_readable(path: Path) -> None:
    """CA/policies are mounted into the session container; Firefox runs as neko (~uid 1000).

    Control owns the file (uid 10001 on appliance). Other-read (0644) is required so the
    in-session browser can open the bind without sharing the control uid/gid.
    """
    mode = stat.S_IMODE(path.stat().st_mode)
    assert mode & stat.S_IROTH, f"{path} missing other-read (mode={oct(mode)}); browser uid would get EACCES"
    # Prefer exact public mode for certs / read-only policy mounts (not control-only 0600/0640).
    assert mode == 0o644, f"{path} expected 0644 for session browser, got {oct(mode)}"
    # Content must open for reading under the written mode.
    with open(path, "rb") as fh:
        assert fh.read(1) is not None or path.stat().st_size == 0
    # If we can drop to the session uid, prove open/read still works when owner ≠ browser.
    if os.geteuid() == 0:
        pid = os.fork()
        if pid == 0:
            try:
                os.setuid(_SESSION_BROWSER_UID)
                with open(path, "rb") as fh:
                    fh.read()
            except Exception:
                os._exit(1)
            os._exit(0)
        _, status = os.waitpid(pid, 0)
        assert status == 0, f"session uid {_SESSION_BROWSER_UID} could not read {path}"


def test_merge_gateway_proxy_policy_locked_manual() -> None:
    pol = merge_gateway_proxy_policy(
        {"policies": {}},
        data_proxy="10.0.0.79:80",
        ca_container_path="/etc/goblin/appliance-ca.crt",
    )
    proxy = pol["policies"]["Proxy"]
    assert proxy["Mode"] == "manual"
    assert proxy["Locked"] is True
    assert proxy["HTTPProxy"] == "10.0.0.79:80"
    assert proxy["UseHTTPProxyForAllProtocols"] is True
    assert "/etc/goblin/appliance-ca.crt" in pol["policies"]["Certificates"]["Install"]


def test_merge_gateway_proxy_policy_bare_ip_from_env() -> None:
    """Compose passes SWG_DATA_IP (bare); Firefox policy must still get host:80."""
    from control.start_url import normalize_data_proxy

    ip, hostport = normalize_data_proxy("10.0.0.79")
    assert ip == "10.0.0.79"
    assert hostport == "10.0.0.79:80"
    pol = merge_gateway_proxy_policy({"policies": {}}, data_proxy="10.0.0.79")
    assert pol["policies"]["Proxy"]["HTTPProxy"] == "10.0.0.79:80"
    assert pol["policies"]["Proxy"]["SSLProxy"] == "10.0.0.79:80"


def test_seccomp_host_path_present_and_missing(tmp_path: Path) -> None:
    """Host-path seccomp: present → JSON content in security_opt; appliance missing → refuse."""
    from control import docker_runner as dr

    profile = tmp_path / "neko-session.json"
    body = '{"defaultAction":"SCMP_ACT_ERRNO","syscalls":[]}'
    profile.write_text(body, encoding="utf-8")
    dr._SECCOMP_HOST_PATH_FOR_TEST = profile
    try:
        opt = dr.security_opt_with_neko_seccomp(["no-new-privileges:true"], appliance=True)
        # Docker Engine API needs profile JSON content (path form → invalid character '/').
        assert f"seccomp={body}" in opt
        assert f"seccomp={profile}" not in opt
        dr._SECCOMP_HOST_PATH_FOR_TEST = tmp_path / "missing.json"
        with pytest.raises(RuntimeError, match="seccomp"):
            dr.security_opt_with_neko_seccomp(["no-new-privileges:true"], appliance=True)
    finally:
        dr._SECCOMP_HOST_PATH_FOR_TEST = None


def test_firewall_accepts_data_proxy_and_drops_rest() -> None:
    rules = session_firewall_rules(
        "172.30.0.0/24",
        "goblin-sess0",
        "10.0.0.79",
        turn_enabled=True,
        proxy_ip="172.30.0.2",
        data_proxy_ip="10.0.0.79",
    )
    flat = [" ".join(r) for r in rules]
    assert any(
        "--ctorigdst" in r
        and r[r.index("--ctorigdst") + 1] == "10.0.0.79"
        and "--ctorigdstport" in r
        and r[r.index("--ctorigdstport") + 1] == "80"
        and "-p" in r
        and r[r.index("-p") + 1] == "tcp"
        and "-j" in r
        and r[r.index("-j") + 1] == "ACCEPT"
        for r in rules
    )
    assert any(
        "--ctorigdst" in r
        and r[r.index("--ctorigdst") + 1] == "10.0.0.79"
        and "--ctorigdstport" in r
        and r[r.index("--ctorigdstport") + 1] == "443"
        and "-p" in r
        and r[r.index("-p") + 1] == "tcp"
        and "-j" in r
        and r[r.index("-j") + 1] == "ACCEPT"
        for r in rules
    )
    assert not any(r.endswith("-j RETURN") and "172.30.0.0/24" in r and "conntrack" not in r for r in flat)
    assert any(
        r == ["-A", "GOBLIN-SESSIONS-FWD", "-i", "goblin-sess0", "-s", "172.30.0.0/24", "-j", "DROP"]
        for r in rules
    )


def test_prepare_policy_bind_requires_gateway_proxy(tmp_path: Path) -> None:
    digest = "a" * 64
    image_ref = f"example/firefox@sha256:{digest}"
    with pytest.raises(ValueError, match="gateway proxy"):
        prepare_policy_bind(
            session_id="gbl_aaaaaaaaaaaaaaaa",
            image_id="firefox",
            image_ref=image_ref,
            url="",
            cache_root=tmp_path,
            reader=lambda *_a, **_k: b'{"policies": {}}',
            data_proxy="",
            require_gateway_proxy=True,
        )
    bind = prepare_policy_bind(
        session_id="gbl_aaaaaaaaaaaaaaaa",
        image_id="firefox",
        image_ref=image_ref,
        url="https://example.test/",
        cache_root=tmp_path,
        reader=lambda *_a, **_k: b'{"policies": {}}',
        data_proxy="10.0.0.79:80",
        require_gateway_proxy=True,
    )
    assert bind is not None
    doc = json.loads(bind.host_path.read_text(encoding="utf-8"))
    assert doc["policies"]["Proxy"]["Locked"] is True


def test_prepare_appliance_ca_bind_copies_under_sessions(tmp_path: Path) -> None:
    """CA must be copied under start-url-overlays/.../sessions/, never bound from /run/secrets."""
    from control.start_url import APPLIANCE_CA_CONTAINER, prepare_appliance_ca_bind

    digest = "b" * 64
    image_ref = f"example/firefox@sha256:{digest}"
    sid = "gbl_bbbbbbbbbbbbbbbb"
    src = tmp_path / "tls-ca.crt"
    src.write_text("-----BEGIN CERTIFICATE-----\nXYZ\n-----END CERTIFICATE-----\n", encoding="utf-8")
    cache = tmp_path / "start-url-overlays"
    bind = prepare_appliance_ca_bind(
        session_id=sid,
        image_id="firefox",
        image_ref=image_ref,
        cache_root=cache,
        ca_source=src,
    )
    assert bind.container_path == APPLIANCE_CA_CONTAINER
    assert bind.host_path.is_file()
    assert bind.host_path.parent.name == "sessions"
    assert str(bind.host_path).startswith(str(cache))
    assert bind.host_path.name == f"{sid}-appliance-ca.crt"
    assert bind.host_path.read_text(encoding="utf-8") == src.read_text(encoding="utf-8")
    # Must not point at the original secret path.
    assert bind.host_path.resolve() != src.resolve()


def test_prepare_appliance_ca_bind_readable_by_session_browser(tmp_path: Path) -> None:
    """P1: after prepare_appliance_ca_bind the CA copy must be readable by neko (other-read)."""
    from control.start_url import prepare_appliance_ca_bind

    digest = "c" * 64
    image_ref = f"example/firefox@sha256:{digest}"
    sid = "gbl_cccccccccccccccc"
    src = tmp_path / "tls-ca.crt"
    src.write_text("-----BEGIN CERTIFICATE-----\nABC\n-----END CERTIFICATE-----\n", encoding="utf-8")
    cache = tmp_path / "start-url-overlays"
    bind = prepare_appliance_ca_bind(
        session_id=sid,
        image_id="firefox",
        image_ref=image_ref,
        cache_root=cache,
        ca_source=src,
    )
    _assert_session_browser_readable(bind.host_path)


def test_prepare_appliance_ca_bind_readable_on_setgid_parent(tmp_path: Path) -> None:
    """Setgid shared-volume path must still leave other-read (not control-only 0640)."""
    from control.start_url import prepare_appliance_ca_bind

    digest = "d" * 64
    image_ref = f"example/firefox@sha256:{digest}"
    sid = "gbl_dddddddddddddddd"
    src = tmp_path / "tls-ca.crt"
    src.write_text("-----BEGIN CERTIFICATE-----\nDEF\n-----END CERTIFICATE-----\n", encoding="utf-8")
    cache = tmp_path / "start-url-overlays"
    # prepare_appliance_ca_bind calls ensure_overlay_dirs (chmod 0700 on cache_root),
    # which clears setgid on the root; put setgid on the sessions parent instead by
    # pre-creating the digest/image/sessions tree with setgid after that call path.
    # We exercise _atomic_write_bytes' setgid branch by writing into a setgid sessions dir:
    # call prepare once to create layout, then setgid the sessions dir and rewrite.
    bind1 = prepare_appliance_ca_bind(
        session_id=sid,
        image_id="firefox",
        image_ref=image_ref,
        cache_root=cache,
        ca_source=src,
    )
    sessions = bind1.host_path.parent
    sessions.chmod(0o2775)
    bind = prepare_appliance_ca_bind(
        session_id=sid,
        image_id="firefox",
        image_ref=image_ref,
        cache_root=cache,
        ca_source=src,
    )
    assert bind.host_path.parent == sessions
    _assert_session_browser_readable(bind.host_path)


def test_write_session_overlay_readable_by_session_browser(tmp_path: Path) -> None:
    """P2: policies.json overlay must be other-readable for the in-session Firefox user."""
    dest = tmp_path / "sessions" / "gbl_eeeeeeeeeeeeeeee.json"
    write_session_overlay(dest, {"policies": {"Proxy": {"Mode": "manual", "Locked": True}}})
    _assert_session_browser_readable(dest)


def test_prepare_policy_bind_overlay_readable_by_session_browser(tmp_path: Path) -> None:
    """Full prepare_policy_bind path must leave policies.json world-readable (0644)."""
    digest = "e" * 64
    image_ref = f"example/firefox@sha256:{digest}"
    bind = prepare_policy_bind(
        session_id="gbl_eeeeeeeeeeeeeeee",
        image_id="firefox",
        image_ref=image_ref,
        url="https://example.test/",
        cache_root=tmp_path,
        reader=lambda *_a, **_k: b'{"policies": {}}',
        data_proxy="10.0.0.79:80",
        require_gateway_proxy=True,
    )
    assert bind is not None
    _assert_session_browser_readable(bind.host_path)
