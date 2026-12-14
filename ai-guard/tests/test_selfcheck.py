import errno
import socket
import time

from ai_guard import __main__ as guard_main
from ai_guard import selfcheck
from ai_guard.events import NOT_CHECKED, heartbeat_payload
from ai_guard.selfcheck import GATEWAY_PORTS, PROXY_TARGETS, IsolationResult, check_isolation, default_gateways

NO_ROUTE = "Iface\tDestination\tGateway\nveth0\t0003AC1F\t00000000\n"
WITH_DEFAULT = NO_ROUTE + "veth0\t00000000\t0103AC1F\n"


NO6 = "/nonexistent/ipv6_route"
V6_LOCAL = ("fe800000000000000000000000000000 40 " + "0"*32 + " 00 " + "0"*32 + " 00000100 00000001 00000000 00000001 eth0\n"
            "00000000000000000000000000000001 80 " + "0"*32 + " 00 " + "0"*32 + " 00000000 00000001 00000000 80200001 lo\n")
V6_DEFAULT = V6_LOCAL + "0"*32 + " 00 " + "0"*32 + " 00 fe800000000000000000000000000001 00000400 00000001 00000000 00000003 eth0\n"


def _file(tmp_path, text):
    p = tmp_path / "route"
    p.write_text(text)
    return str(p)


def refuse(host, port, timeout=2.0):
    raise OSError(errno.ENETUNREACH, "unreachable")


def no_dns(*a, **k):
    raise socket.gaierror()


def test_isolated(tmp_path):
    r = check_isolation(route_table=_file(tmp_path, NO_ROUTE), route_table6=NO6, resolve=no_dns, connect=refuse, gateways=["172.31.3.1"])
    assert r.ok and r.failures == ()


def _run(tmp_path, v4, v6=NO6, **kw):
    return check_isolation(route_table=v4, route_table6=v6, resolve=no_dns, connect=refuse, gateways=[], **kw)


def test_missing_ipv4_table_fails(tmp_path):
    assert "route_table_unreadable" in _run(tmp_path, str(tmp_path / "nope")).failures


def test_empty_ipv4_table_fails(tmp_path):
    assert "route_table_unreadable" in _run(tmp_path, _file(tmp_path, "")).failures


def test_header_only_table_is_isolated(tmp_path):
    assert _run(tmp_path, _file(tmp_path, "Iface\tDestination\tGateway\n")).ok


def test_unreadable_existing_v6_file_fails(tmp_path):
    d = tmp_path / "dir"
    d.mkdir()          # open() on a directory raises OSError (not FileNotFoundError)
    assert "route_table_unreadable" in _run(tmp_path, _file(tmp_path, NO_ROUTE), str(d)).failures


def test_v6_default_route_fails(tmp_path):
    r = _run(tmp_path, _file(tmp_path, NO_ROUTE), _file(tmp_path, V6_DEFAULT))
    assert "default_route6" in r.failures and not r.ok


def test_v6_local_rows_only_pass(tmp_path):
    assert _run(tmp_path, _file(tmp_path, NO_ROUTE), _file(tmp_path, V6_LOCAL)).ok


def test_direct6_checks(tmp_path):
    def mk(exc):
        def connect(host, port, timeout=2.0):
            if host == "2001:db8::1":
                if exc is None:
                    return
                raise exc
            raise OSError(errno.ENETUNREACH, "x")
        return connect
    run = lambda c: check_isolation(route_table=_file(tmp_path, NO_ROUTE), route_table6=NO6, resolve=no_dns, connect=c, gateways=[])
    for e in (OSError(errno.ENETUNREACH, "x"), OSError(errno.EHOSTUNREACH, "x"), OSError(errno.EADDRNOTAVAIL, "x"), OSError(errno.EAFNOSUPPORT, "x")):
        assert run(mk(e)).ok
    assert "direct6" in run(mk(TimeoutError())).failures
    assert "direct6" in run(mk(None)).failures


def test_eight_hosts_all_timing_out_is_still_ok(tmp_path):
    hosts = ",".join(f"10.1.0.{i}" for i in range(1, 12))
    def connect(host, port, timeout=2.0):
        time.sleep(1.9)
        if host in ("192.0.2.1", "2001:db8::1"):
            raise OSError(errno.ENETUNREACH, "x")
        raise TimeoutError()
    import os
    os.environ["AI_GUARD_SELFCHECK_HOSTS"] = hosts
    try:
        t = time.monotonic()
        r = check_isolation(route_table=_file(tmp_path, NO_ROUTE), route_table6=NO6, resolve=no_dns, connect=connect)
    finally:
        del os.environ["AI_GUARD_SELFCHECK_HOSTS"]
    assert r.ok and time.monotonic() - t < 10


def test_default_route_fails(tmp_path):
    assert "default_route" in check_isolation(route_table=_file(tmp_path, WITH_DEFAULT), route_table6=NO6, resolve=no_dns, connect=refuse, gateways=[]).failures


def test_dns_answer_fails(tmp_path):
    assert "dns" in check_isolation(route_table=_file(tmp_path, NO_ROUTE), route_table6=NO6, resolve=lambda *a, **k: [("x",)], connect=refuse, gateways=[]).failures


def test_timeout_is_not_unreachable(tmp_path):
    def slow(host, port, timeout=2.0):
        raise TimeoutError()
    assert "direct" in check_isolation(route_table=_file(tmp_path, NO_ROUTE), route_table6=NO6, resolve=no_dns, connect=slow, gateways=[]).failures


def test_direct_connection_fails(tmp_path):
    assert "direct" in check_isolation(route_table=_file(tmp_path, NO_ROUTE), route_table6=NO6, resolve=no_dns, connect=lambda *a, **k: None, gateways=[]).failures


def test_timeouts_on_proxy_and_gateway_are_a_pass(tmp_path):
    def connect(host, port, timeout=2.0):
        if host in ("192.0.2.1", "2001:db8::1"):
            raise OSError(errno.EHOSTUNREACH, "x")
        raise TimeoutError()
    r = check_isolation(route_table=_file(tmp_path, NO_ROUTE), route_table6=NO6, resolve=lambda *a, **k: [("x",)] if a[0] != "example.com" else no_dns(), connect=connect, gateways=["10.0.0.5"])
    assert r.ok


def test_reaching_the_proxy_fails(tmp_path):
    def connect(host, port, timeout=2.0):
        if (host, port) == ("envoy-a", 80):
            return
        raise OSError(errno.ENETUNREACH, "unreachable")
    resolve = lambda host, *a, **k: [("x",)] if host == "envoy-a" else (_ for _ in ()).throw(socket.gaierror())
    r = check_isolation(route_table=_file(tmp_path, NO_ROUTE), route_table6=NO6, resolve=resolve, connect=connect, gateways=[])
    assert "proxy:envoy-a:80" in r.failures and not r.ok


def test_reaching_the_host_gateway_fails(tmp_path):
    def connect(host, port, timeout=2.0):
        if (host, port) == ("172.31.3.1", 22):
            return
        raise OSError(errno.ENETUNREACH, "unreachable")
    assert "gateway:172.31.3.1:22" in check_isolation(route_table=_file(tmp_path, NO_ROUTE), route_table6=NO6, resolve=no_dns, connect=connect, gateways=["172.31.3.1"]).failures


def test_failures_capped_at_32(tmp_path):
    r = check_isolation(route_table=_file(tmp_path, WITH_DEFAULT), route_table6=NO6, resolve=lambda *a, **k: [("x",)],
                        connect=lambda *a, **k: None, gateways=["10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4"])
    assert len(r.failures) == 32 and r.failures[-1] == "more"
    assert len(PROXY_TARGETS) == 6 and len(GATEWAY_PORTS) == 7


def test_default_gateways_from_env():
    env = {"AI_GUARD_SELFCHECK_HOSTS": "192.168.1.5, 10.0.0.9,junk,172.17.0.1,192.168.1.5,"}
    assert default_gateways(env) == ["172.17.0.1", "192.168.1.5", "10.0.0.9"]
    assert default_gateways({}) == ["172.17.0.1"]
    many = {"AI_GUARD_SELFCHECK_HOSTS": ",".join(f"10.0.0.{i}" for i in range(1, 20))}
    assert len(default_gateways(many)) == 9


def test_bounded_when_everything_times_out(tmp_path, monkeypatch):
    monkeypatch.setattr(selfcheck, "OVERALL_TIMEOUT_S", 1.0)
    def hang(host, port, timeout=2.0):
        time.sleep(3)
    t = time.monotonic()
    r = check_isolation(route_table=_file(tmp_path, NO_ROUTE), route_table6=NO6, resolve=no_dns, connect=hang, gateways=["10.0.0.1"])
    assert time.monotonic() - t < 2.5
    assert "direct" in r.failures


def test_status_before_and_after(tmp_path, monkeypatch):
    monkeypatch.setattr(guard_main, "_latest", None)
    assert guard_main.isolation_status() == NOT_CHECKED
    real = lambda: check_isolation(route_table=_file(tmp_path, NO_ROUTE), route_table6=NO6, resolve=no_dns, connect=refuse, gateways=[])
    guard_main.run_selfcheck(real)
    st = guard_main.isolation_status()
    assert st["ok"] is True and st["failures"] == [] and st["checked_at"] > 0


def test_failed_check_is_logged_counted_and_never_raises(monkeypatch, caplog):
    monkeypatch.setattr(guard_main, "_latest", None)
    n = guard_main.failed_checks
    guard_main.run_selfcheck(lambda: IsolationResult(False, 5.0, ("dns", "direct")))
    assert guard_main.failed_checks == n + 1
    assert "dns,direct" in caplog.text
    def boom():
        raise RuntimeError("x")
    guard_main.run_selfcheck(boom)
    assert guard_main.isolation_status()["failures"] == ["selfcheck_error"]


def test_selfcheck_cli(monkeypatch, capsys):
    monkeypatch.setattr(selfcheck, "check_isolation", lambda: IsolationResult(True, 1.0, ()))
    assert guard_main.main(["--selfcheck"]) == 0
    assert capsys.readouterr().out.strip() == "isolation ok"
    monkeypatch.setattr(selfcheck, "check_isolation", lambda: IsolationResult(False, 1.0, ("dns", "direct")))
    assert guard_main.main(["--selfcheck"]) == 1
    assert capsys.readouterr().out.strip() == "isolation FAILED: dns,direct"


def test_heartbeat_payload_shape(monkeypatch):
    guard_main.run_selfcheck(lambda: IsolationResult(False, 5.0, ("dns",)))
    p = heartbeat_payload(2, "v1", guard_main.isolation_status(), serving=2)
    assert p["isolation"] == {"ok": False, "checked_at": 5.0, "failures": ["dns"]}
