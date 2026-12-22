"""W9-2 ruling R2 item 1: the closed export table, generated from the code at base.

What a customer Prometheus may receive is a closed table of exact series names, each with its allowed
label names: ``profiles`` for push (remote_write) and ``pull_profiles`` for pull (``/federate``: only
Amastan's own registries, ruling R3). It is built from:

* the sidecar registry after importing every ``sidecar.app`` module (lazy imports included), read in
  a fresh interpreter so that no other code loaded in a test process counts as sidecar code;
* the other Amastan exporters, read from their source (cert-rotator, email ingester, the Wasm filter
  counters, the synthetic gateway probe);
* the series the 11 dashboards and the 53 alert rules (+ 1 recording rule) query.

Run ``python -m sidecar.tests.w9_2_export_table --write`` from the repo root to regenerate
``sidecar/tests/fixtures/w9_2_export_table.json``. ``test_w9_2_metrics_packs`` fails when the code and
the frozen table differ: a new metric, a removed metric or a new label name.

Design: docs/design/w9-2-metrics-export.md §5.
"""

from __future__ import annotations

import ast
import glob
import importlib
import json
import pkgutil
import re
import runpy
import subprocess
import sys
from contextlib import redirect_stdout
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
FIXTURE = ROOT / "sidecar/tests/fixtures/w9_2_export_table.json"
# Importing every sidecar.app module takes a few seconds; a hung import must fail, not hang the suite.
FAMILIES_TIMEOUT_S = 120

# Value series per metric type (``_created`` is a timestamp of the process, never exported).
_SUFFIXES = {
    "counter": ("_total",),
    "gauge": ("",),
    "histogram": ("_bucket", "_count", "_sum"),
    "summary": ("_count", "_sum"),
    "info": ("_info",),
    "stateset": ("",),
    "enum": ("",),
}
# Labels every scraped series carries in our Prometheus (target labels). Pull keeps both (ruling Q8
# documents `instance` as a container name); push drops `instance`.
TARGET_LABELS = ("instance", "job")

# Series the pack queries but that are NOT exported, with the reason (closed decisions, reviewed).
EXCLUDED = {
    "mongodb_rs_members_state": "no MongoDB exporter on any layout (alert-rules.yml:466-471): no source",
    "DCGM_FI_DEV_FB_USED": "DCGM exporter label set not closed offline (adds host identity labels); GPU optional",
    "DCGM_FI_DEV_GPU_UTIL": "DCGM exporter label set not closed offline (adds host identity labels); GPU optional",
    "loki_distributor_bytes_received_total": "Loki internals; label set not closed offline",
    "traces_service_graph_request_server_seconds_bucket": "Tempo-generated; customer has no Tempo; label set not closed",
    "traces_service_graph_request_total": "Tempo-generated; customer has no Tempo; label set not closed",
    "traces_spanmetrics_calls_total": "Tempo-generated; customer has no Tempo; label set not closed",
    "traces_spanmetrics_latency_bucket": "Tempo-generated; customer has no Tempo; label set not closed",
}
# cAdvisor runs with default flags (docker-compose.yml cadvisor block): it copies container and image
# names and Docker labels into series labels. Not a closed set: every container_* series is excluded.
EXCLUDED_PREFIXES = {"container_": "cAdvisor copies container names and Docker labels into labels: not closed"}

# Third-party series kept: their label set is not in this repo, so the allowed labels are the ones the
# pack queries name, plus the target labels. Lab G captures /federate and checks every label against
# this table (a label outside it removes the series before release); push enforces it with labelkeep.
THIRD_PARTY_SOURCES = {
    "up": "prometheus",
    "prometheus_tsdb_head_max_time_seconds": "prometheus",
    "process_resident_memory_bytes": "any prometheus_client process",
}
THIRD_PARTY_PREFIXES = {"node_": "node-exporter", "envoy_": "envoy", "nv_": "triton"}

# Ruling W9-2 R3: pull (/federate) serves ONLY series of Amastan's own prometheus_client registries,
# whose label names are read from our code. Everything exposed through a third-party process (node-
# exporter incl. its textfile probe, Envoy incl. the Wasm counters, Triton, Prometheus itself and the
# recording rule built on it) is push-only, where write_relabel labelkeep drops any other label.
PULL_SOURCES = ("sidecar", "cert-rotator", "email-ingester")

# blocks_incidents: verdict, block, DLP, case and incident *counters* only (rule, then frozen).
_BLOCKS_RE = re.compile(r"verdict|block|dlp|case|incident|casb")

_KEYWORDS = {"by", "without", "on", "ignoring", "group_left", "group_right", "bool", "and", "or",
             "unless", "offset", "inf", "nan", "start", "end"}
_GROUPING = re.compile(r"\b(by|without|on|ignoring|group_left|group_right)\s*\(([^)]*)\)")


# ---------------------------------------------------------------- sources


def sidecar_families(extra: tuple[Path, ...] = ()) -> dict[str, dict]:
    """Every family in the sidecar registry once every sidecar.app module is imported.

    Read in a fresh interpreter: the global REGISTRY of a pytest process also holds what other tests
    imported (the cert-rotator, the email ingester), which is not sidecar code. ``extra``: files run
    after the sidecar imports, in that interpreter (the trip test's probe).
    """
    cmd = [sys.executable, "-m", "sidecar.tests.w9_2_export_table", "--sidecar-families", *map(str, extra)]
    done = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, timeout=FAMILIES_TIMEOUT_S, check=False)
    if done.returncode != 0:
        raise RuntimeError(f"sidecar registry read failed (exit {done.returncode}): {done.stderr[-2000:]}")
    return json.loads(done.stdout)


def _sidecar_families_here(extra: tuple[Path, ...] = ()) -> dict[str, dict]:
    sys.path.insert(0, str(ROOT))
    import sidecar.app as pkg
    from prometheus_client import REGISTRY

    importlib.import_module("sidecar.app.main")
    for mod in sorted(pkgutil.walk_packages(pkg.__path__, "sidecar.app."), key=lambda m: m.name):
        importlib.import_module(mod.name)
    for path in extra:
        runpy.run_path(str(path))
    out: dict[str, dict] = {}
    for collector in list(REGISTRY._collector_to_names):
        fam = getattr(collector, "_name", None)
        if fam:
            out[fam] = {"type": collector._type, "labels": sorted(getattr(collector, "_labelnames", ()) or ())}
    return dict(sorted(out.items()))


def _python_exporter(path: Path) -> dict[str, dict]:
    """``Counter/Gauge/Histogram/Summary(name, doc, [labels])`` read with the AST, not imported."""
    kinds = {"Counter": "counter", "Gauge": "gauge", "Histogram": "histogram", "Summary": "summary"}
    out: dict[str, dict] = {}
    for call in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if not (isinstance(call, ast.Call) and isinstance(call.func, ast.Name) and call.func.id in kinds):
            continue
        if not (call.args and isinstance(call.args[0], ast.Constant)):
            continue
        name = str(call.args[0].value)
        labels_node = call.args[2] if len(call.args) > 2 else next(
            (k.value for k in call.keywords if k.arg == "labelnames"), None
        )
        labels = [e.value for e in getattr(labels_node, "elts", []) if isinstance(e, ast.Constant)]
        fam = name[: -len("_total")] if kinds[call.func.id] == "counter" and name.endswith("_total") else name
        out[fam] = {"type": kinds[call.func.id], "labels": sorted(labels)}
    return out


def other_amastan_exporters() -> dict[str, dict]:
    """Families of Amastan exporters outside the sidecar: {family: {type, labels, source}}."""
    out: dict[str, dict] = {}
    for src, rel in (("cert-rotator", "scripts/runtime/cert_rotation_daemon.py"),
                     ("email-ingester", "ingesters/email/metrics.py")):
        for fam, d in _python_exporter(ROOT / rel).items():
            out[fam] = {**d, "source": f"{src} ({rel})"}
    # Wasm filter counters (Envoy stats, no labels): define_counter("<name>").
    rs = (ROOT / "my-wasm-filter/src/lib.rs").read_text(encoding="utf-8")
    for name in re.findall(r'define_counter\("([a-zA-Z_:][a-zA-Z0-9_:]*)"\)', rs):
        out[name] = {"type": "gauge", "labels": [], "source": "wasm filter (my-wasm-filter/src/lib.rs)"}
    # Synthetic gateway probe (text exposition written by the script).
    sh = (ROOT / "scripts/appliance/synthetic-gateway-probe.sh").read_text(encoding="utf-8")
    for name in sorted(set(re.findall(r"# TYPE ([a-zA-Z_:][a-zA-Z0-9_:]*) ", sh))):
        labels = sorted(set(re.findall(re.escape(name) + r"\{(\w+)=", sh)))
        out[name] = {"type": "gauge", "labels": labels,
                     "source": "synthetic gateway probe (scripts/appliance/synthetic-gateway-probe.sh)"}
    return dict(sorted(out.items()))


def _pack_exprs():
    for f in sorted(glob.glob(str(ROOT / "monitoring/prometheus/alert-rules*.yml"))):
        for group in yaml.safe_load(Path(f).read_text(encoding="utf-8"))["groups"]:
            for rule in group["rules"]:
                yield rule["expr"]
    for f in sorted(glob.glob(str(ROOT / "monitoring/grafana/dashboards/*.json"))):
        stack = [json.loads(Path(f).read_text(encoding="utf-8"))]
        while stack:
            node = stack.pop()
            if isinstance(node, dict):
                for k, v in node.items():
                    # TraceQL / LogQL (Tempo, Loki panels) start with "{": not PromQL.
                    if k in ("expr", "query") and isinstance(v, str):
                        if not v.lstrip().startswith("{"):
                            yield v
                    else:
                        stack.append(v)
            elif isinstance(node, list):
                stack.extend(node)


def pack_series() -> dict[str, list[str]]:
    """Series the pack queries -> label names the queries use with it (matchers and grouping)."""
    out: dict[str, set[str]] = {}
    for expr in _pack_exprs():
        e = re.sub(r'"(?:[^"\\]|\\.)*"', '""', expr)
        grouping = {lbl.strip() for m in _GROUPING.finditer(e) for lbl in m.group(2).split(",") if lbl.strip()}
        e = _GROUPING.sub(" ", e)
        e = re.sub(r"\$\{?\w+\}?", " ", e)
        e = re.sub(r"\[[^\]]*\]", "", e)
        found: dict[str, set[str]] = {}
        for m in re.finditer(r"(?<![\w:.])([a-zA-Z_:][a-zA-Z0-9_:]*)\s*(\{[^}]*\})?(\s*\()?", e):
            name, matchers, call = m.group(1), m.group(2), m.group(3)
            if call or name in _KEYWORDS or re.fullmatch(r"\d+[smhdwy]", name):
                continue
            found.setdefault(name, set()).update(re.findall(r"(\w+)\s*(?:=~|!~|!=|=)", matchers or ""))
        for name, labels in found.items():
            out.setdefault(name, set()).update(labels | grouping)
    return {k: sorted(v) for k, v in sorted(out.items())}


# ---------------------------------------------------------------- table


def _series_of(families: dict[str, dict]) -> dict[str, tuple[str, dict]]:
    out = {}
    for fam, d in families.items():
        for suffix in _SUFFIXES.get(d["type"], ("",)):
            out[fam + suffix] = (fam, d)
    return out


def build_table() -> dict:
    side = sidecar_families()
    other = other_amastan_exporters()
    side_series = _series_of(side)
    other_series = _series_of(other)
    series: dict[str, dict] = {}
    excluded: dict[str, str] = {}
    for name, used in pack_series().items():
        if name in EXCLUDED:
            excluded[name] = EXCLUDED[name]
            continue
        prefix = next((p for p in EXCLUDED_PREFIXES if name.startswith(p)), None)
        if prefix:
            excluded[name] = EXCLUDED_PREFIXES[prefix]
            continue
        mtype = "unknown"
        if name in side_series:
            fam, d = side_series[name]
            labels, source, mtype = list(d["labels"]), "sidecar", d["type"]
        elif name in other_series:
            fam, d = other_series[name]
            labels, source, mtype = list(d["labels"]), d["source"], d["type"]
        elif name.startswith("amastan:"):
            fam, labels, source = name, [], "recording rule (monitoring/prometheus/alert-rules-w6f-outage.yml)"
        elif name in THIRD_PARTY_SOURCES or any(name.startswith(p) for p in THIRD_PARTY_PREFIXES):
            fam = name
            labels = [lbl for lbl in used if lbl not in TARGET_LABELS]
            src = THIRD_PARTY_SOURCES.get(name) or next(v for p, v in THIRD_PARTY_PREFIXES.items() if name.startswith(p))
            source = f"third party: {src} (labels from the pack queries; Lab G verifies)"
        else:
            raise SystemExit(f"pack series with no known source and no exclusion: {name}")
        if name.endswith("_bucket"):
            labels = [*labels, "le"]
        blocks = mtype == "counter" and bool(_BLOCKS_RE.search(fam))
        profiles = ["operations"] + (["blocks_incidents"] if blocks else [])
        series[name] = {"family": fam, "source": source, "labels": sorted(set(labels) | set(TARGET_LABELS)),
                        "profiles": profiles, "pull": source.split(" (")[0] in PULL_SOURCES}
    profiles = {
        p: sorted(n for n, d in series.items() if p in d["profiles"]) for p in ("operations", "blocks_incidents")
    }
    pull_profiles = {p: [n for n in names if series[n]["pull"]] for p, names in profiles.items()}
    return {
        "_generated_by": "python -m sidecar.tests.w9_2_export_table --write (W9-2 ruling R2 item 1)",
        "sidecar_families": side,
        "other_amastan_families": other,
        "series": dict(sorted(series.items())),
        "excluded": dict(sorted(excluded.items())),
        "profiles": profiles,
        "pull_profiles": pull_profiles,
    }


def render(table: dict) -> str:
    return json.dumps(table, indent=1, sort_keys=True) + "\n"


if __name__ == "__main__":
    if sys.argv[1:2] == ["--sidecar-families"]:
        with redirect_stdout(sys.stderr):  # stdout carries the JSON only
            fams = _sidecar_families_here(tuple(Path(p) for p in sys.argv[2:]))
        sys.stdout.write(json.dumps(fams))
        sys.exit(0)
    text = render(build_table())
    if "--write" in sys.argv:
        FIXTURE.write_text(text, encoding="utf-8")
        print(f"wrote {FIXTURE.relative_to(ROOT)}")
    else:
        sys.stdout.write(text)
