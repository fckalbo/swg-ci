"""W11 A38b (CTO ruling W11 role table #12): no shipped env turns the lab benchmark routes on.

``/lab/benchmark/*`` (``sidecar/app/lab_benchmark_routes.py``) has no credential; it answers 404 unless
``LAB_BENCHMARK_UPLOAD`` is true (``sidecar/app/config.py``: "1", "true" or "yes", any case). No shipped
compose file and no env file the installer or the stack writes may set it to a true value, as a literal
or as a ``${VAR:-default}`` default.

Scanned (static, no docker): every ``docker-compose*.yml`` at the repository root, ``compose/layout/*.yml``,
``compose/modules/*``, ``compose/packs/*``, ``compose/community/*.yml``, every compose file a shipped start
path names (``scripts/release/lib-community-compose.sh``, ``scripts/appliance/deploy-appliance.sh``), the SKU
env files the installer reads (``config/sku/*.env``), and the Go sources that write the box env
(``appliance-cli/internal/stackenv/*.go``, ``appliance-cli/internal/setup/fullapply.go``; tests excluded).
Compose ``env_file`` mounts are all ``./secrets/*.env``, which stackenv writes (scanned through its Go).

One exception, named: ``docker-compose.load-test.yml``. It is the lab load-test overlay (its header: "Temporary
overlay for formal mixed load tests (enables /lab/benchmark/* routes)"), added by hand with ``-f`` for a
throughput run and dropped again (its "Revert" line). The test checks that it still sets the switch (a stale
exception fails) and that no shipped start path, installer or package names it.

A value the scan cannot read (another variable, a line it did not parse) fails: a check that cannot verify
must not pass.
"""

from __future__ import annotations

import glob
import re
from pathlib import Path
from typing import Any, Iterator

import yaml

ROOT = Path(__file__).resolve().parents[2]
KEY = "LAB_BENCHMARK_UPLOAD"
EXCEPTION = "docker-compose.load-test.yml"
EXCEPTION_REASON = (
    "lab load-test overlay: enables /lab/benchmark/* for a formal mixed load test, added by hand with -f and "
    "reverted after the run; no shipped start path names it"
)
START_PATHS = ("scripts/release/lib-community-compose.sh", "scripts/appliance/deploy-appliance.sh")
GO_ENV_WRITERS = ("appliance-cli/internal/setup/fullapply.go",)
_TRUE = ("1", "true", "yes")  # config.py: os.getenv(KEY, "").lower() in ("1", "true", "yes")


class _Loader(yaml.SafeLoader):
    """Safe loader that reads compose's ``!override`` / ``!reset`` nodes as plain nodes."""


def _plain(loader: yaml.SafeLoader, _suffix: str, node: yaml.Node) -> Any:
    if isinstance(node, yaml.MappingNode):
        return loader.construct_mapping(node, deep=True)
    if isinstance(node, yaml.SequenceNode):
        return loader.construct_sequence(node, deep=True)
    return loader.construct_scalar(node)


_Loader.add_multi_constructor("!", _plain)


def _rel(path: Path) -> str:
    return path.relative_to(ROOT).as_posix()


def _named_by_start_paths() -> set[str]:
    named: set[str] = set()
    for rel in START_PATHS:
        text = (ROOT / rel).read_text(encoding="utf-8")
        named |= {m.group(1) for m in re.finditer(r"-f\s+([\w./${}:-]+\.ya?ml)", text)}
    return named


def _compose_files() -> list[Path]:
    rels = set()
    for pattern in ("docker-compose*.yml", "compose/layout/*.yml", "compose/modules/*", "compose/packs/*"):
        rels |= {Path(p).as_posix() for p in glob.glob(pattern, root_dir=ROOT)}
    rels |= {Path(p).as_posix() for p in glob.glob("compose/community/*.yml", root_dir=ROOT)}
    for named in _named_by_start_paths():
        if "$" in named:  # e.g. compose/packs/${pack}-pack.yml: every pack is already in compose/packs/*
            assert named.startswith("compose/packs/"), named
            continue
        rels.add(named)
    files = [ROOT / r for r in sorted(rels)]
    missing = [_rel(f) for f in files if not f.is_file()]
    assert not missing, f"a start path names a compose file that is not in the tree: {missing}"
    return files


def _env_items(service: dict[str, Any]) -> Iterator[tuple[str, str | None]]:
    env = service.get("environment") or {}
    if isinstance(env, list):
        for item in env:
            key, sep, value = str(item).partition("=")
            yield key.strip(), (value if sep else None)
    elif isinstance(env, dict):
        for key, value in env.items():
            yield str(key), (None if value is None else str(value))
    else:
        raise AssertionError(f"environment is neither a list nor a mapping: {env!r}")


_DEFAULT = re.compile(r"^\$\{(?P<name>\w+)(?:(?P<op>:?[-?])(?P<default>[^}]*))?\}$")


def _verdict(value: str | None) -> str:
    """'on', 'off', or 'unknown' (a value the scan cannot verify)."""
    if value is None:  # bare KEY: passed through from the stack's .env (written by stackenv, scanned below)
        return "off"
    v = value.strip().strip("'\"")
    m = _DEFAULT.match(v)
    if m:
        if m.group("name") != KEY:
            return "unknown"
        if m.group("op") in (":-", "-"):
            return "on" if m.group("default").strip().lower() in _TRUE else "off"
        return "off"  # ${KEY} or ${KEY:?...}: the .env value, written by stackenv
    if "$" in v:
        return "unknown"
    return "on" if v.lower() in _TRUE else "off"


def _settings_in_compose(path: Path) -> list[tuple[str, str | None]]:
    doc = yaml.load(path.read_text(encoding="utf-8"), Loader=_Loader) or {}
    found: list[tuple[str, str | None]] = []
    for name, service in (doc.get("services") or {}).items():
        if not isinstance(service, dict):
            continue
        found += [(name, value) for key, value in _env_items(service) if key == KEY]
    return found


_TEXT_VALUE = re.compile(rf"{KEY}\s*[=:]\s*(\S+)")


def _text_lines(path: Path) -> list[tuple[int, str]]:
    """Every non-comment line naming the key, with its line number."""
    out = []
    for no, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        code = line.split(" #", 1)[0]
        if code.lstrip().startswith("#"):
            continue
        if KEY in code:
            out.append((no, code.strip()))
    return out


def test_no_shipped_compose_file_turns_the_lab_benchmark_on() -> None:
    files = _compose_files()
    assert (ROOT / "docker-compose.yml") in files and (ROOT / "docker-compose.lab-appliance.yml") in files
    on: list[str] = []
    unknown: list[str] = []
    parsed_somewhere = 0
    for path in files:
        if _rel(path) == EXCEPTION:
            continue
        for service, value in _settings_in_compose(path):
            parsed_somewhere += 1
            verdict = _verdict(value)
            if verdict == "on":
                on.append(f"{_rel(path)} {service}: {KEY}={value}")
            elif verdict == "unknown":
                unknown.append(f"{_rel(path)} {service}: {KEY}={value}")
        # Independent of the YAML walk: any line naming the key (anchors, x- blocks, other keys) must read off.
        for no, code in _text_lines(path):
            m = _TEXT_VALUE.search(code)
            if not m:
                unknown.append(f"{_rel(path)}:{no}: {code}")
                continue
            verdict = _verdict(m.group(1).rstrip(",]"))
            if verdict == "on":
                on.append(f"{_rel(path)}:{no}: {code}")
            elif verdict == "unknown":
                unknown.append(f"{_rel(path)}:{no}: {code}")
    assert not on, f"a shipped compose file turns the lab benchmark routes on: {on}"
    assert not unknown, f"values this check cannot verify (fail closed): {unknown}"
    # The walk read something: the lab layout pins the switch off on its four sidecars.
    lab = _settings_in_compose(ROOT / "docker-compose.lab-appliance.yml")
    assert sorted(lab) == [(s, "0") for s in ("sidecar-a", "sidecar-b", "sidecar-c", "sidecar-d")], lab
    assert parsed_somewhere >= 4


def test_no_env_file_the_installer_or_stack_writes_turns_it_on() -> None:
    go = sorted(
        p for p in (ROOT / "appliance-cli/internal/stackenv").glob("*.go") if not p.name.endswith("_test.go")
    ) + [ROOT / rel for rel in GO_ENV_WRITERS]
    assert len(go) > 5 and all(p.is_file() for p in go), [_rel(p) for p in go]
    sku = sorted((ROOT / "config/sku").glob("*.env*"))
    assert sku, "config/sku/*.env not found"
    on: list[str] = []
    unknown: list[str] = []
    go_value = re.compile(rf'{KEY}(?:=([^"\s]*)"|"\s*,\s*"([^"]*)")')
    for path in go:
        for no, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if KEY not in line or line.strip().startswith("//"):
                continue
            m = go_value.search(line)
            if not m:
                unknown.append(f"{_rel(path)}:{no}: {line.strip()}")
            elif _verdict(m.group(1) if m.group(1) is not None else m.group(2)) != "off":
                on.append(f"{_rel(path)}:{no}: {line.strip()}")
    for path in sku:
        for no, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            stripped = line.strip()
            if stripped.startswith("#") or KEY not in stripped:
                continue
            key, sep, value = stripped.removeprefix("export ").partition("=")
            if key.strip() != KEY or not sep:
                unknown.append(f"{_rel(path)}:{no}: {stripped}")
            elif _verdict(value) != "off":
                on.append(f"{_rel(path)}:{no}: {stripped}")
    assert not on, f"an env template turns the lab benchmark routes on: {on}"
    assert not unknown, f"values this check cannot verify (fail closed): {unknown}"


def test_the_one_exception_is_the_lab_load_test_overlay() -> None:
    path = ROOT / EXCEPTION
    assert EXCEPTION_REASON
    # Not stale: it still exists and still turns the routes on (else drop the exception).
    assert path.is_file(), EXCEPTION
    settings = _settings_in_compose(path)
    assert settings and all(_verdict(v) == "on" for _s, v in settings), settings
    head = path.read_text(encoding="utf-8")
    assert "load test" in head and "Revert:" in head
    # No shipped start path, installer or package names it.
    assert EXCEPTION not in _named_by_start_paths()
    namers = []
    for base in ("scripts", "appliance-cli", "packaging", "compose", "config"):
        for p in (ROOT / base).rglob("*"):
            if not p.is_file() or "archive" in p.parts or p.name.endswith("_test.go") or p.suffix in (".md",):
                continue
            try:
                text = p.read_text(encoding="utf-8")
            except (UnicodeDecodeError, OSError):
                continue
            if EXCEPTION in text:
                namers.append(_rel(p))
    assert not namers, f"a shipped path names the lab load-test overlay: {namers}"
