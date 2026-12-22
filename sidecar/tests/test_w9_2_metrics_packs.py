"""W9-2: the packs a customer imports, the remote_write render and the export privacy filter.

Design: docs/design/w9-2-metrics-export.md §4-§6.

* Rules export: one generated file holding every rule of ``monitoring/prometheus/alert-rules*.yml``
  (53 alerts and the recording rule they use). A rule added to a source without a regenerated
  export fails here.
* Dashboard pack: the 11 dashboards with a ``${DS_PROMETHEUS}`` input and no literal datasource uid.
* Neither holds an internal host name or a token.
* remote_write render: never ``insecure_skip_verify``; no CA, no render.
* Export profiles: no exported sidecar series carries a user, UPN, URL or query label.
"""

from __future__ import annotations

import datetime as dt
import importlib.util
import json
import re
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
RULE_SOURCES = sorted((ROOT / "monitoring/prometheus").glob("alert-rules*.yml"))
RULES_EXPORT = ROOT / "monitoring/integrations/prometheus-rules/amastan-rules.yml"
DASHBOARD_SOURCES = sorted((ROOT / "monitoring/grafana/dashboards").glob("*.json"))
DASHBOARD_PACK = ROOT / "monitoring/integrations/grafana/dashboards"
GENERATOR = ROOT / "scripts/integrations/gen_metrics_packs.py"
REMOTE_WRITE = ROOT / "scripts/integrations/prometheus_remote_write.py"
REMOTE_WRITE_TPL = ROOT / "monitoring/prometheus/remote-write.yml.tpl"

ALLOWED_DATASOURCES = {"${DS_PROMETHEUS}", "${DS_TEMPO}", "-- Grafana --"}
# host:port of a container or a host, loopback, an IPv4 literal, or a token.
INTERNAL = re.compile(
    r"localhost|127\.0\.0\.1|\b(?:\d{1,3}\.){3}\d{1,3}\b|\b[a-z][a-z0-9_-]*:\d{2,5}\b|amst_|Bearer [A-Za-z0-9._-]{8,}"
)
SECRETS_DIR = "/etc/prometheus/secrets/remote_write/"


def _load(path: Path, name: str):
    """Import a repo script by path. A missing script is a failure, never a skip."""
    assert path.is_file(), f"missing {path.relative_to(ROOT)}"
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _rules(text: str) -> tuple[list[str], list[str]]:
    doc = yaml.safe_load(text) or {}
    alerts, records = [], []
    for group in doc.get("groups") or []:
        for rule in group.get("rules") or []:
            if "alert" in rule:
                alerts.append(rule["alert"])
            elif "record" in rule:
                records.append(rule["record"])
    return alerts, records


# ---------------------------------------------------------------- rules export


def test_rules_export_holds_every_source_rule() -> None:
    assert len(RULE_SOURCES) >= 5, RULE_SOURCES
    src_alerts: list[str] = []
    src_records: list[str] = []
    for f in RULE_SOURCES:
        a, r = _rules(f.read_text(encoding="utf-8"))
        src_alerts += a
        src_records += r
    assert len(src_alerts) >= 53, len(src_alerts)
    assert RULES_EXPORT.is_file(), f"missing {RULES_EXPORT.relative_to(ROOT)}"
    exp_alerts, exp_records = _rules(RULES_EXPORT.read_text(encoding="utf-8"))
    assert sorted(exp_alerts) == sorted(src_alerts), set(src_alerts) ^ set(exp_alerts)
    assert sorted(exp_records) == sorted(src_records), set(src_records) ^ set(exp_records)


def test_rules_export_is_the_generator_output() -> None:
    gen = _load(GENERATOR, "w9_2_gen_metrics_packs")
    assert RULES_EXPORT.read_text(encoding="utf-8") == gen.rules_export_text(ROOT), (
        "regenerate: python scripts/integrations/gen_metrics_packs.py"
    )


def test_rules_export_has_no_internal_host_or_token() -> None:
    text = RULES_EXPORT.read_text(encoding="utf-8")
    hits = sorted({m.group(0) for m in INTERNAL.finditer(text)})
    assert not hits, hits


# ---------------------------------------------------------------- dashboard pack


def _datasource_refs(node, out: list) -> None:
    if isinstance(node, dict):
        for k, v in node.items():
            if k == "datasource":
                if isinstance(v, str):
                    out.append(v)
                elif isinstance(v, dict) and "uid" in v:
                    out.append(str(v["uid"]))
            _datasource_refs(v, out)
    elif isinstance(node, list):
        for v in node:
            _datasource_refs(v, out)


def test_dashboard_pack_has_every_dashboard() -> None:
    assert len(DASHBOARD_SOURCES) == 11, [p.name for p in DASHBOARD_SOURCES]
    pack = sorted(p.name for p in DASHBOARD_PACK.glob("*.json")) if DASHBOARD_PACK.is_dir() else []
    assert pack == [p.name for p in DASHBOARD_SOURCES], pack


@pytest.mark.parametrize("src", DASHBOARD_SOURCES, ids=lambda p: p.name)
def test_dashboard_pack_uses_an_input_not_our_datasource(src: Path) -> None:
    packed = DASHBOARD_PACK / src.name
    assert packed.is_file(), f"missing {packed.relative_to(ROOT)}"
    doc = json.loads(packed.read_text(encoding="utf-8"))
    inputs = {i.get("name"): i for i in doc.get("__inputs") or []}
    assert "DS_PROMETHEUS" in inputs, doc.get("__inputs")
    assert inputs["DS_PROMETHEUS"].get("type") == "datasource"
    assert inputs["DS_PROMETHEUS"].get("pluginId") == "prometheus"
    refs: list = []
    _datasource_refs(doc, refs)
    assert refs, "no datasource reference found"
    assert set(refs) <= ALLOWED_DATASOURCES, set(refs) - ALLOWED_DATASOURCES
    if "${DS_TEMPO}" in refs:
        assert "DS_TEMPO" in inputs, src.name


@pytest.mark.parametrize("src", DASHBOARD_SOURCES, ids=lambda p: p.name)
def test_dashboard_pack_has_no_internal_host_or_token(src: Path) -> None:
    packed = DASHBOARD_PACK / src.name
    assert packed.is_file(), f"missing {packed.relative_to(ROOT)}"
    text = packed.read_text(encoding="utf-8")
    hits = sorted({m.group(0) for m in INTERNAL.finditer(text)})
    assert not hits, hits


def test_dashboard_pack_is_the_generator_output() -> None:
    gen = _load(GENERATOR, "w9_2_gen_metrics_packs")
    for src in DASHBOARD_SOURCES:
        assert (DASHBOARD_PACK / src.name).read_text(encoding="utf-8") == gen.dashboard_pack_text(src), src.name


# ---------------------------------------------------------------- remote_write render


def _ca_pem() -> str:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "w9-2 test CA")])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=1))
        .not_valid_after(now + dt.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM).decode()


def _dest(**over) -> dict:
    d = {
        "name": "corp-mimir",
        "url": "https://mimir.example.test/api/v1/push",
        "ca_pem": _ca_pem(),
        "credentials_file": SECRETS_DIR + "corp-mimir.token",
    }
    d.update(over)
    return d


def test_remote_write_template_never_skips_verification() -> None:
    assert REMOTE_WRITE_TPL.is_file(), f"missing {REMOTE_WRITE_TPL.relative_to(ROOT)}"
    text = REMOTE_WRITE_TPL.read_text(encoding="utf-8").lower()
    assert "insecure_skip_verify" not in text
    assert "ca_file" in text
    assert "credentials_file" in text


def test_remote_write_render_is_locked_down() -> None:
    rw = _load(REMOTE_WRITE, "w9_2_prometheus_remote_write")
    out = rw.render_remote_write([_dest()])
    assert "insecure_skip_verify" not in out.lower()
    doc = yaml.safe_load(out)
    (entry,) = doc["remote_write"]
    assert entry["url"] == "https://mimir.example.test/api/v1/push"
    assert entry["tls_config"]["ca_file"].startswith(SECRETS_DIR), entry["tls_config"]
    assert entry["authorization"]["credentials_file"] == SECRETS_DIR + "corp-mimir.token"
    # The privacy filter rides with the destination (R4).
    keeps = [r for r in entry.get("write_relabel_configs") or [] if r.get("action") == "keep"]
    assert keeps and keeps[0].get("source_labels") == ["__name__"], entry.get("write_relabel_configs")
    # No secret inside the rendered file: only file paths.
    assert "BEGIN CERTIFICATE" not in out


@pytest.mark.parametrize(
    "over",
    [
        {"ca_pem": ""},
        {"ca_pem": "   \n"},
        {"ca_pem": "not a certificate"},
        {"url": "http://mimir.example.test/api/v1/push"},
        {"credentials_file": "/tmp/corp-mimir.token"},
        {"insecure_skip_verify": True},
        {"tls_skip": True},
        {"verify": False},
    ],
    ids=["empty-ca", "blank-ca", "bad-ca", "http", "secret-outside-dir", "skip-verify", "skip-like", "verify-off"],
)
def test_remote_write_render_refuses(over: dict) -> None:
    rw = _load(REMOTE_WRITE, "w9_2_prometheus_remote_write")
    with pytest.raises(ValueError):
        rw.render_remote_write([_dest(**over)])


# ---------------------------------------------------------------- export privacy (R4)

MUST_FORBID = {"user", "username", "user_id", "upn", "email", "url", "query"}
METRIC_NAME = re.compile(r"^[a-zA-Z_:][a-zA-Z0-9_:]*$")
LABEL_NAME = re.compile(r"^[a-zA-Z_][a-zA-Z0-9_]*$")


def test_export_profiles_carry_no_personal_labels() -> None:
    from prometheus_client import REGISTRY

    from sidecar.app import main as _app  # noqa: F401  registers every sidecar metric
    from sidecar.app import metrics_export

    forbidden = set(metrics_export.FORBIDDEN_LABEL_NAMES)
    assert MUST_FORBID <= forbidden, MUST_FORBID - forbidden
    labels_by_name: dict[str, set[str]] = {}
    for collector, names in list(REGISTRY._collector_to_names.items()):
        labelnames = set(getattr(collector, "_labelnames", ()) or ())
        for n in names:
            labels_by_name[n] = labelnames
    profiles = metrics_export.EXPORT_PROFILES
    assert {"operations", "blocks_incidents"} <= set(profiles), set(profiles)
    for profile, names in profiles.items():
        assert names, profile
        # Explicit names only: a regex or prefix would export a future metric unseen.
        bad = [n for n in names if not METRIC_NAME.match(n)]
        assert not bad, (profile, bad)
        sidecar_names = [n for n in names if n in labels_by_name]
        assert sidecar_names, f"{profile}: no sidecar series exported (test would be vacuous)"
        for n in sidecar_names:
            leak = labels_by_name[n] & forbidden
            assert not leak, (profile, n, leak)


# ---------------------------------------------------------------- ruling W9-2 R1, Q7: path label values
# `path` is not a forbidden label because today it is the classify path, a triage path or a bounded
# pilot route. Every value is pinned in metrics_export.PATH_LABEL_VALUES, so a future URL-path value
# (with a user name or a query in it) fails here before it can be exported.

import ast  # noqa: E402

# Receiver (as written at the call site) -> metric family (collector._name).
_PATH_RECEIVERS = {
    "swg_classify_path_total": "swg_classify_path",
    "triage_path_counter": "swg_triage_path",
    "swg_classify_channel_total": "swg_classify_channel",
    "swg_pilot_device_jwt_requests_total": "swg_pilot_device_jwt_requests",
}
_PATH_PASSTHROUGH = "record_classify_channel"
# The only non-literal path= arguments allowed, each bounded: (file, expression).
_PATH_BOUNDED_EXPRS = {
    ("enrol_jwt_guard.py", "_metric_path(path)"),
    ("classifier_metrics.py", "path"),  # record_classify_channel's own pass-through; callers checked
}


def _name_of(node) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return ""


def test_path_label_values_are_pinned() -> None:
    from prometheus_client import REGISTRY

    from sidecar.app import main as _app  # noqa: F401
    from sidecar.app import metrics_export
    from sidecar.app.enrol_jwt_guard import _metric_path

    pinned = {k: set(v) for k, v in metrics_export.PATH_LABEL_VALUES.items()}
    families = {
        getattr(c, "_name", None)
        for c in list(REGISTRY._collector_to_names)
        if "path" in (getattr(c, "_labelnames", ()) or ())
    }
    assert families == set(pinned), ("pin every family with a path label", families ^ set(pinned))

    seen: dict[str, set[str]] = {f: set() for f in pinned}
    unbounded: list[str] = []
    for py in sorted((ROOT / "sidecar/app").rglob("*.py")):
        tree = ast.parse(py.read_text(encoding="utf-8"), filename=str(py))
        for call in ast.walk(tree):
            if not isinstance(call, ast.Call):
                continue
            kw = next((k for k in call.keywords if k.arg == "path"), None)
            if kw is None:
                continue
            fn = call.func
            if isinstance(fn, ast.Attribute) and fn.attr == "labels" and _name_of(fn.value) in _PATH_RECEIVERS:
                family = _PATH_RECEIVERS[_name_of(fn.value)]
            elif _name_of(fn) == _PATH_PASSTHROUGH:
                family = "swg_classify_channel"
            else:
                continue
            where = f"{py.relative_to(ROOT)}:{call.lineno}"
            if isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                assert kw.value.value in pinned[family], (where, family, kw.value.value)
                seen[family].add(kw.value.value)
            elif (py.name, ast.unparse(kw.value)) not in _PATH_BOUNDED_EXPRS:
                unbounded.append(f"{where} {ast.unparse(kw.value)}")
    assert not unbounded, unbounded
    for family in ("swg_classify_path", "swg_triage_path", "swg_classify_channel"):
        assert seen[family], f"{family}: no call site found (test would be vacuous)"

    # The pilot route label is bounded whatever the request path holds.
    for raw in (
        "/pilot/heartbeat",
        "/pilot/status/x",
        "/pilot/users/alice@corp.example/reset?next=/x",
        "/pilot/",
        "/admin/users/bob",
        "",
    ):
        assert _metric_path(raw) in pinned["swg_pilot_device_jwt_requests"], raw


# ---------------------------------------------------------------- ruling W9-2 R1, Q8: no `instance` pushed


def test_remote_write_render_drops_instance() -> None:
    rw = _load(REMOTE_WRITE, "w9_2_prometheus_remote_write")
    (entry,) = yaml.safe_load(rw.render_remote_write([_dest()]))["remote_write"]
    drops = [r for r in entry.get("write_relabel_configs") or [] if r.get("action") == "labeldrop"]
    assert any(re.fullmatch(str(r.get("regex", "")), "instance") for r in drops), entry.get("write_relabel_configs")


# ---------------------------------------------------------------- ruling W9-2 R2 item 1: the closed table
# sidecar/tests/fixtures/w9_2_export_table.json is generated from the code at base by
# sidecar/tests/w9_2_export_table.py (design §5.1). Everything exported (pull and push) comes from it.

from sidecar.tests import w9_2_export_table as table_mod  # noqa: E402

TABLE = json.loads(table_mod.FIXTURE.read_text(encoding="utf-8"))
PROFILES = ("operations", "blocks_incidents")


def _profile_labels(profile: str) -> set[str]:
    return {lbl for n in TABLE["profiles"][profile] for lbl in TABLE["series"][n]["labels"]}


def test_export_table_is_current() -> None:
    """A new metric, a removed one or a new label name anywhere in the sources fails here."""
    assert table_mod.render(table_mod.build_table()) == table_mod.FIXTURE.read_text(encoding="utf-8"), (
        "the export table is stale: review the change, then run "
        "`python -m sidecar.tests.w9_2_export_table --write` (design §5.1)"
    )


def test_export_table_ignores_what_other_tests_registered(monkeypatch: pytest.MonkeyPatch) -> None:
    """Full-suite order (public CI run 51180659784): the cert-rotator tests import the daemon, whose
    gauges then sit in this process's REGISTRY. The table is still the sidecar code's alone."""
    import importlib

    monkeypatch.syspath_prepend(str(ROOT / "scripts/runtime"))
    importlib.import_module("cert_rotation_daemon")
    assert table_mod.render(table_mod.build_table()) == table_mod.FIXTURE.read_text(encoding="utf-8")


def test_export_table_trips_on_a_new_metric(tmp_path: Path) -> None:
    # The families are read in a fresh interpreter, so the new metric is code run there too.
    probe = tmp_path / "w9_2_probe.py"
    probe.write_text(
        'from prometheus_client import Counter\nCounter("w9_2_probe_new_series", "test only", ["user"])\n',
        encoding="utf-8",
    )
    fams = table_mod.sidecar_families(extra=(probe,))
    assert "w9_2_probe_new_series" in fams
    assert fams != TABLE["sidecar_families"]


def test_export_table_has_no_personal_label() -> None:
    for name, d in TABLE["series"].items():
        assert not set(d["labels"]) & MUST_FORBID, (name, d["labels"])
        # R4 item 4: every exported name and label is plain, so an escaped join cannot widen the set.
        assert METRIC_NAME.fullmatch(name), name
        assert all(LABEL_NAME.fullmatch(lbl) for lbl in d["labels"]), (name, d["labels"])
    for p in PROFILES:
        assert TABLE["profiles"][p], p
        assert set(TABLE["profiles"][p]) <= set(TABLE["series"]), p


def test_export_profiles_are_the_table() -> None:
    from sidecar.app import metrics_export

    assert {p: sorted(metrics_export.EXPORT_PROFILES[p]) for p in PROFILES} == {
        p: TABLE["profiles"][p] for p in PROFILES
    }
    assert {p: sorted(metrics_export.FEDERATE_PROFILES[p]) for p in PROFILES} == {
        p: TABLE["pull_profiles"][p] for p in PROFILES
    }
    assert {n: sorted(v) for n, v in metrics_export.EXPORT_LABELS.items()} == {
        n: d["labels"] for n, d in TABLE["series"].items()
    }


# Ruling W9-2 R3: pull serves only Amastan's own prometheus_client registries (labels read from our
# code); node-exporter (and its textfile probe), Envoy (and the Wasm counters), Triton, Prometheus and
# the recording rule on it are push-only.
OWN_REGISTRIES = ("sidecar", "cert-rotator (", "email-ingester (")
THIRD_PARTY_NAME = re.compile(
    r"^(up|node_.*|envoy_.*|nv_.*|DCGM_.*|container_.*|prometheus_.*|process_.*|python_.*|go_.*|loki_.*"
    r"|traces_.*|swg_l1_hit_total_.*|swg_synthetic_gateway_.*|amastan:.*)$"
)


def test_table_pull_profiles_hold_only_own_registries() -> None:
    for p in PROFILES:
        pull = TABLE["pull_profiles"][p]
        assert pull and set(pull) <= set(TABLE["profiles"][p]), p
        for n in pull:
            assert TABLE["series"][n]["source"].startswith(OWN_REGISTRIES), (p, n, TABLE["series"][n]["source"])
            assert not THIRD_PARTY_NAME.match(n), (p, n)
        # Every own-registry series of the push profile is on pull too: nothing of ours is held back.
        own = [n for n in TABLE["profiles"][p] if TABLE["series"][n]["source"].startswith(OWN_REGISTRIES)]
        assert pull == own, p


def test_federate_allowlist_has_no_third_party_name() -> None:
    from sidecar.app import metrics_export

    for p in PROFILES:
        names = list(metrics_export.FEDERATE_PROFILES[p])
        assert names, p
        third = [n for n in names if THIRD_PARTY_NAME.match(n)
                 or not TABLE["series"].get(n, {}).get("source", "").startswith(OWN_REGISTRIES)]
        assert not third, (p, third)


@pytest.mark.parametrize("profile", PROFILES)
def test_remote_write_filter_is_the_closed_set(profile: str) -> None:
    rw = _load(REMOTE_WRITE, "w9_2_prometheus_remote_write")
    (entry,) = yaml.safe_load(rw.render_remote_write([_dest(profile=profile)]))["remote_write"]
    rules = entry["write_relabel_configs"]
    keeps = [r for r in rules if r.get("action") == "keep"]
    assert len(keeps) == 1 and keeps[0]["source_labels"] == ["__name__"], rules
    # Exact names, each regex-escaped (R4 item 4), joined by "|": no ".*", no class, no prefix
    # (Prometheus anchors the regex). Every name is a plain metric name, so escaping cannot widen it.
    names = TABLE["profiles"][profile]
    assert all(METRIC_NAME.fullmatch(n) for n in names), [n for n in names if not METRIC_NAME.fullmatch(n)]
    assert keeps[0]["regex"] == "|".join(re.escape(n) for n in names), keeps[0]["regex"]
    labelkeeps = [r for r in rules if r.get("action") == "labelkeep"]
    assert len(labelkeeps) == 1, rules
    allowed = sorted((_profile_labels(profile) - {"instance"}) | {"__name__"})
    assert all(LABEL_NAME.fullmatch(lbl) for lbl in allowed), allowed
    assert labelkeeps[0]["regex"] == "|".join(re.escape(lbl) for lbl in allowed), labelkeeps[0]["regex"]


def test_agent_config_scrapes_only_the_closed_set() -> None:
    """The metrics-push agent YAML (§4.6): one federate job on the compose network, exact match[]."""
    rw = _load(REMOTE_WRITE, "w9_2_prometheus_remote_write")
    dests = [_dest(), _dest(name="corp-b", profile="blocks_incidents",
                            credentials_file=SECRETS_DIR + "corp-b.token")]
    doc = yaml.safe_load(rw.render_agent_config(dests))
    (job,) = doc["scrape_configs"]
    assert job["metrics_path"] == "/federate" and job["honor_labels"] is True
    assert job["static_configs"] == [{"targets": ["swg-prometheus:9090"]}]
    union = sorted(set(TABLE["profiles"]["operations"]) | set(TABLE["profiles"]["blocks_incidents"]))
    assert job["params"]["match[]"] == [f'{{__name__="{n}"}}' for n in union]
    assert [e["name"] for e in doc["remote_write"]] == ["corp-mimir", "corp-b"]
    text = rw.render_agent_config(dests)
    assert "BEGIN CERTIFICATE" not in text and "insecure_skip_verify" not in text.lower()


# ---------------------------------------------------------------- ruling W9-2 R2 item 4: custody

DATA_CIDRS = ["192.0.2.0/24"]  # RFC 5737 fixture data subnet (render-appliance-env.sh --fixture)


@pytest.mark.parametrize(
    "over",
    [
        {"credentials_file": SECRETS_DIR + "../corp-mimir.token"},
        {"credentials_file": SECRETS_DIR + "a/../../../etc/shadow"},
        {"name": "../../etc"},
        {"url": "https://127.0.0.1/api/v1/push"},
        {"url": "https://127.9.9.9:9090/api/v1/push"},
        {"url": "https://[::1]/api/v1/push"},
        {"url": "https://localhost/api/v1/push"},
        {"url": "https://169.254.169.254/api/v1/push"},
        {"url": "https://[fe80::1]/api/v1/push"},
        {"url": "https://0.0.0.0/api/v1/push"},
        {"url": "https://192.0.2.79/api/v1/push"},
        {"url": "https://172.17.0.5/api/v1/push"},
        {"url": "https://172.29.1.1/api/v1/push"},
        {"url": "https://172.31.2.3/api/v1/push"},
        {"url": "https://172.31.4.2/api/v1/push"},
        {"url": "https://10.213.80.4/api/v1/push"},
    ],
    ids=[
        "secret-dotdot", "secret-deep-dotdot", "name-dotdot", "loopback", "loopback-8", "loopback-v6",
        "localhost", "link-local", "link-local-v6", "unspecified", "data-subnet", "docker-pool-17",
        "docker-pool-29", "tls-bump-subnet", "mgmt-egress-subnet", "swg-network-subnet",
    ],
)
def test_remote_write_custody_refuses(over: dict) -> None:
    rw = _load(REMOTE_WRITE, "w9_2_prometheus_remote_write")
    with pytest.raises(ValueError):
        rw.render_remote_write([_dest(**over)], data_cidrs=DATA_CIDRS)


_URL_CASES = json.loads((ROOT / "sidecar/tests/fixtures/w9_2_url_custody_cases.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize("url", _URL_CASES["refuse"])
def test_remote_write_render_refuses_shared_url_cases(url: str) -> None:
    """R4 item 1: the renderer refuses every shared case, IPv4-mapped and `localhost.` included."""
    rw = _load(REMOTE_WRITE, "w9_2_prometheus_remote_write")
    with pytest.raises(ValueError):
        rw.render_remote_write([_dest(url=url)], data_cidrs=_URL_CASES["data_cidrs"])


def test_remote_write_custody_keeps_a_customer_lan() -> None:
    """172.16.0.0/16 is outside the pinned Docker pools (lib-provision.sh:43): a customer LAN may use it."""
    rw = _load(REMOTE_WRITE, "w9_2_prometheus_remote_write")
    out = rw.render_remote_write([_dest(url="https://172.16.5.10/api/v1/push")], data_cidrs=DATA_CIDRS)
    assert yaml.safe_load(out)["remote_write"][0]["url"] == "https://172.16.5.10/api/v1/push"


# ---------------------------------------------------------------- CTO code start (a), (d), agent copies


def test_remote_write_render_never_follows_redirects() -> None:
    """(a) A 3xx from the destination never moves the token to another host."""
    rw = _load(REMOTE_WRITE, "w9_2_prometheus_remote_write")
    (entry,) = yaml.safe_load(rw.render_remote_write([_dest()]))["remote_write"]
    assert entry["follow_redirects"] is False, entry
    doc = yaml.safe_load(rw.render_agent_config([_dest()]))
    assert all(e["follow_redirects"] is False for e in doc["remote_write"]), doc["remote_write"]


@pytest.mark.parametrize("url", _URL_CASES["keep"])
def test_remote_write_render_keeps_shared_url_cases(url: str) -> None:
    """(d) The renderer keeps what the custody rule keeps (no over-refusal)."""
    rw = _load(REMOTE_WRITE, "w9_2_prometheus_remote_write")
    out = rw.render_remote_write([_dest(url=url)], data_cidrs=_URL_CASES["data_cidrs"])
    assert yaml.safe_load(out)["remote_write"][0]["url"] == url


@pytest.mark.parametrize(
    "rel", ["host-agent/swg_host_agent/metrics_push_profiles.json", "appliance-cli/internal/agent/metrics_push_profiles.json"]
)
def test_agent_profile_copies_are_the_generator_output(rel: str) -> None:
    """The host agents cannot import the sidecar: their profile copy must equal the table."""
    gen = _load(GENERATOR, "w9_2_gen_metrics_packs")
    assert (ROOT / rel).read_text(encoding="utf-8") == gen.agent_profiles_text(ROOT), (
        "regenerate: python scripts/integrations/gen_metrics_packs.py"
    )


# ---------------------------------------------------------------- ruling W9-2 R5 item 8

PACK_README = ROOT / "monitoring/integrations/README.md"


def test_pack_readme_is_the_generator_output() -> None:
    gen = _load(GENERATOR, "w9_2_gen_metrics_packs")
    assert PACK_README.is_file(), "run python scripts/integrations/gen_metrics_packs.py"
    assert PACK_README.read_text(encoding="utf-8") == gen.pack_readme_text(ROOT)


def test_pack_readme_carries_the_three_notes() -> None:
    gen = _load(GENERATOR, "w9_2_gen_metrics_packs")
    text = gen.pack_readme_text(ROOT)
    # 1. instance is the container name on pull (honor_labels keeps our target labels).
    assert "instance" in text and "container name" in text
    # 2. Node, Envoy, Triton and L1-hit panels are empty on pull (third-party registries: push only).
    for word in ("node", "Envoy", "Triton", "L1"):
        assert word in text, word
    assert "empty on pull" in text
    # 3. Tempo and Loki panels stay empty (no traces or logs are exported).
    assert "Tempo" in text and "Loki" in text
    assert "honor_labels: true" in text and ":8443" in text
    assert not INTERNAL.search(text.replace("<management address>:8443", "")), "internal host in the README"
