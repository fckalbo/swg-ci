#!/usr/bin/env python3
"""Derive the files an update ships under /opt/amastan (UPDATE_CONFIG_PATHS).

W9 item 7 (RULING (CTO) Q-ITEM7): the update list is derived, not kept by hand. This module is its
one source of truth. ``build-update-bundle.sh`` carries the result as its literal
UPDATE_CONFIG_PATHS block, and both the build and the tests stop when the two differ.

**What a box reads from its install root** (four classes, each derived from this tree):

* ``compose``: every compose file the image ships (``docker-compose*.yml``, ``compose/**``: the
  set the start path's argv is built from, the files the bundle guard watches), and every
  install-root bind mount and env_file in them (``./x``, ``${SWG_REPO_ROOT:-.}/x``,
  ``${AMASTAN_STACK_ROOT:-/opt/amastan}/x``). A directory mount counts each file the image ships under it, unless
  the service runs a file there (its command or entrypoint, else its Dockerfile's CMD or
  ENTRYPOINT): then that file and what it imports.
* ``prepare``: ``amastan-stack-up`` (``amastan-stack.service``'s ExecStart) and every file it
  sources or runs, read as path literals, Python imports and sibling helpers, transitively (the
  prepare library and its helpers, the compose builders, the SKU templates, the gateway reserve,
  and the Envoy templates the renderer builds from its CONFIGS: ``envoy_templates``).
* ``units``: the host files the update refresh installs or runs in place
  (``appliance-cli/cmd/amastan-priv/update_host_units.go``) and the files the image build copies
  from /opt/amastan into the host (``packaging/image/scripts/01-install-amastan-host.sh``,
  ``02-stage-appliance-tag.sh``), with what they run.
* ``runners``: install-root files the appliance's Go programs run or read (path literals of the
  ``appliance-cli`` non-test code), with what they run.

Only files the image ships count (``packaging/image/amastan-source-paths.txt``: tracked, listed,
not export-ignore). ``POLICY`` classifies each one (first match wins): ``box-local`` (written on the
box: never bundled), ``image`` (code baked into an image or a binary: what runs is not the
/opt/amastan copy, unless a compose file mounts it) and ``member`` (shipped as its own bundle
member). Everything else is product-owned.

**Decision** for a product-owned file (``decide``):

* ``unchanged``: no commit since the base release (``scripts/release/update-base-ref``) and no
  working-tree change touched it. Every box an update applies on has these bytes: not shipped,
  not rewritten.
* ``ship``: touched. These are UPDATE_CONFIG_PATHS.

``risk`` reports, without changing a decision, what the installer does to a shipped file: the
update writes config files 0640 root:root (``appliance-cli/internal/update/rollbackfiles.go``
installFileMode), so a container that reads one as a non-root user (``mode``), or a unit that runs
one directly from /opt/amastan while the refresh does not give it its mode back (``exec``), loses
it. That is the installer's question (W9 item 7 Q-MODE), not the list's.

Lite (``--edition lite``) ships UPDATE_CONFIG_PATHS_LITE, frozen by the CTO lock (W9 item 7
brief) until the lead rules; ``lite_gap`` reports what the derivation would add or drop there.
"""

from __future__ import annotations

import argparse
import json
import re
import shlex
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BUNDLE_SCRIPT = "scripts/release/build-update-bundle.sh"
ALLOWLIST = "packaging/image/amastan-source-paths.txt"
BASE_REF_FILE = "scripts/release/update-base-ref"

STACK_UP = "packaging/image/files/amastan-stack-up"
REFRESH_GO = "appliance-cli/cmd/amastan-priv/update_host_units.go"
IMAGE_INSTALL = ("packaging/image/scripts/01-install-amastan-host.sh", "packaging/image/scripts/02-stage-appliance-tag.sh")
GO_TREE = "appliance-cli"
CLASSES = ("compose", "prepare", "units", "runners")
# Q-LITE: the compose files a Lite box never loads. Derived: the pack files of other packs and the
# files lib-modules.sh appends only off the Lite pack (its non-Lite block); data: a file appended only
# when one of those is in the argv (its partner must be such a file, or it is not excluded).
LITE_MODULES = "scripts/appliance/lib-modules.sh"
_LITE_BLOCK = re.compile(r'(?ms)^\s*if \[\[ "\$\{layout\}" != "lite" \|\| "\$\{SWG_PACK:-\}" == "community" \]\]; then\n(.*?)^\s*fi\b')
LITE_ONLY_WITH: dict[str, str] = {
    # W9-5b part 4 (RULING (CTO) W9-5b PART 4): amastan-stack-up appends it right after the egress
    # overlay only when the argv carries the PagerDuty module.
    "compose/overlays/mgmt-egress-alertmanager.yml": "compose/modules/alertmanager-pagerduty.yml",
}

# (glob, class, reason). ** crosses "/", * does not. First match wins; no match is product-owned.
POLICY: tuple[tuple[str, str, str], ...] = (
    (".env", "box-local", "the stack .env: Setup writes it"),
    (".env.example", "product", "the template of the stack .env (the box's own .env is never touched)"),
    (".env.*", "box-local", "stack env variants: Setup and the operator write them"),
    ("secrets/**", "box-local", "service secrets: Setup and stack-prepare write them"),
    ("certs/**", "box-local", "the box CA, leaves and keys"),
    ("config/sku/active.env", "box-local", "the SKU Setup applied"),
    ("config/jwt/**", "box-local", "the box JWT key pair (the examples are not read)"),
    # W9 Goblin pins (RULING (CTO) Q-GOBLIN-BRIDGE (B)): the image pins are the release's, not the
    # box's; the updater reads them from the bundle into release.env. The rest of config/goblin/ stays.
    ("config/goblin/IMAGE", "product", "the Goblin image pins: the update writes them into release.env"),
    ("config/goblin/**", "box-local", "Goblin's hop token, CA and appliance.env: Setup writes them"),
    ("config/mongo/keyfile", "box-local", "the box Mongo keyfile"),
    ("config/generated/**", "box-local", "rendered at every start"),
    ("config/dynamic/**", "box-local", "Envoy listeners rendered at every start"),
    ("config/license/**", "box-local", "the licence keyring as the image staged it (02-stage-appliance-tag.sh)"),
    ("data/**", "box-local", "box data (lists, intel, reports)"),
    ("models/**", "box-local", "model weights"),
    ("monitoring/prometheus/secrets/**", "box-local", "scrape tokens: stack-prepare writes them"),
    ("var/**", "box-local", "box state"),
    ("config/my_wasm_filter.wasm", "member", "shipped as the bundle's wasm/ member"),
    ("Dockerfile*", "build", "image build input (never read on the box)"),
    ("**/Dockerfile*", "build", "image build input (never read on the box)"),
    ("sidecar/**", "image", "baked into the sidecar image"),
    ("admin-ui/**", "image", "baked into the Admin UI image"),
    ("appliance-cli/**", "image", "built into the amastan binaries"),
    ("host-agent/**", "image", "built into the host agent"),
    ("ai-lite/**", "image", "baked into the AI images"),
    ("client/**", "image", "baked into the client image"),
    ("my-wasm-filter/**", "image", "built into config/my_wasm_filter.wasm"),
    ("pilot-connector/**", "image", "the Windows agent, shipped as agent/"),
    ("ingesters/**", "image", "baked into the ingester images"),
    ("third_party/goblin/control/**", "image", "baked into the Goblin control image"),
    ("third_party/goblin/runner/**", "image", "baked into the Goblin runner image"),
)

# Images whose own USER is not root (a service without ``user:`` runs as it). Official images:
# haproxy (uid 99 since 2.4), prom/prometheus and prom/alertmanager (nobody), grafana/grafana (472),
# grafana/loki (10001).
NONROOT_IMAGES = ("haproxy:", "prom/prometheus", "prom/alertmanager", "grafana/grafana", "grafana/loki")

_TOP = ("docker-compose", "compose", "config", "scripts", "packaging", "monitoring", "third_party", "deploy", "data", "sidecar", "appliance-cli", "host-agent")
_PATH = r"[A-Za-z0-9_.@/-]"
_LITERAL = re.compile(r"(?<![A-Za-z0-9_.-])((?:%s)(?:%s|\$\{[A-Za-z_][A-Za-z0-9_]*\})*)" % ("|".join(map(re.escape, _TOP)), _PATH))
_ROOT_VARS = re.compile(r"\$\{(?:SWG_REPO_ROOT|AMASTAN_STACK_ROOT)(?::?-[^}]*)?\}/")
_SIBLING = re.compile(r"(?<![A-Za-z0-9_.-])([A-Za-z0-9_-][A-Za-z0-9_.-]*\.(?:py|sh|json|ya?ml|conf|env|tpl))\b")
_PY_FROM = re.compile(r"^\s*from\s+(\.*[A-Za-z_][\w.]*|\.+)\s+import\s+([\w, ()]+)", re.M)
_PY_IMPORT = re.compile(r"^\s*import\s+([A-Za-z_][\w.]*(?:\s*,\s*[A-Za-z_][\w.]*)*)", re.M)
_READER_SUFFIXES = {"", ".sh", ".py", ".service", ".timer", ".path", ".conf", ".yaml", ".yml", ".json"}
_EXEC = re.compile(r"^\s*Exec[A-Za-z]*=[-@+!:]*(/opt/amastan/\S+)", re.M)

# W9 bundle fix (RULINGS (CTO) W9 BUNDLE FIX, 2026-12-25): the Envoy renderer builds its template
# paths at run time (config_dir / f"{name}.tmpl" over its CONFIGS), so no path literal names them.
# Its CONFIGS is read from the renderer itself (parsed, never copied here), and the build of the
# path is checked in its code (P2 W9-BUNDLE-PATH-BUILD-SUBSTRING: never its text, so a comment or
# a string that keeps the old lines counts for nothing): a renderer that builds it another way
# stops the derivation.
ENVOY_RENDERER = "scripts/runtime/render-envoy-configs.py"


def _envoy_template_build_problem(tree) -> str:  # noqa: ANN001
    """'' when the renderer's render(root, ...) binds config_dir once, to root / "config", then, in its
    one `for name in CONFIGS` loop, binds template_path once, to config_dir / f"{name}.tmpl", and
    reads no other file there (every read_text / read_bytes / open in the loop is template_path's);
    root, CONFIGS and name are never rebound. Else what differs."""
    import ast

    def name(n, ident: str) -> bool:  # noqa: ANN001
        return isinstance(n, ast.Name) and n.id == ident

    def stores(fn, ident: str) -> list:  # noqa: ANN001
        return [n for n in ast.walk(fn) if isinstance(n, ast.Name) and n.id == ident and isinstance(n.ctx, ast.Store)]

    def single_assign(stmts, ident: str) -> list:  # noqa: ANN001
        return [s for s in stmts if isinstance(s, ast.Assign) and len(s.targets) == 1 and name(s.targets[0], ident)]

    fns = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "render"]
    if len(fns) != 1:
        return "no single top-level render()"
    fn = fns[0]
    params = [a.arg for a in fn.args.posonlyargs + fn.args.args]
    if not params or params[0] != "root" or {"config_dir", "CONFIGS", "name", "template_path"} & set(params + [a.arg for a in fn.args.kwonlyargs]):
        return "render() does not take root first, or takes a name the build uses"
    if stores(fn, "root") or stores(fn, "CONFIGS"):
        return "render() rebinds root or CONFIGS"
    if any(isinstance(n, (ast.Global, ast.Nonlocal)) for n in ast.walk(fn)):
        return "render() declares a global or nonlocal name"
    binds = single_assign(fn.body, "config_dir")
    value = binds[0].value if len(binds) == 1 else None
    if not (len(stores(fn, "config_dir")) == 1 and isinstance(value, ast.BinOp) and isinstance(value.op, ast.Div)
            and name(value.left, "root") and isinstance(value.right, ast.Constant) and value.right.value == "config"):  # fmt: skip
        return 'config_dir is not bound once, to root / "config"'
    loops = [s for s in fn.body if isinstance(s, ast.For) and name(s.iter, "CONFIGS")]
    if len(loops) != 1 or not name(loops[0].target, "name") or len(stores(fn, "name")) != 1:
        return "no single `for name in CONFIGS` loop in render() (or name is rebound)"
    loop = loops[0]
    if fn.body.index(loop) < fn.body.index(binds[0]):
        return "the loop runs before config_dir is bound"
    tp = single_assign(loop.body, "template_path")
    value = tp[0].value if len(tp) == 1 else None
    fstr = value.right if isinstance(value, ast.BinOp) else None
    if not (len(stores(fn, "template_path")) == 1 and isinstance(value, ast.BinOp) and isinstance(value.op, ast.Div)
            and name(value.left, "config_dir") and isinstance(fstr, ast.JoinedStr) and len(fstr.values) == 2
            and isinstance(fstr.values[0], ast.FormattedValue) and name(fstr.values[0].value, "name")
            and fstr.values[0].conversion == -1 and fstr.values[0].format_spec is None
            and isinstance(fstr.values[1], ast.Constant) and fstr.values[1].value == ".tmpl"):  # fmt: skip
        return 'template_path is not bound once, in the loop, to config_dir / f"{name}.tmpl"'
    reads = 0
    for n in ast.walk(loop):
        if not isinstance(n, ast.Call):
            continue
        if name(n.func, "open"):
            return "the loop opens a file with open()"
        if isinstance(n.func, ast.Attribute) and n.func.attr in ("read_text", "read_bytes", "open"):
            if not name(n.func.value, "template_path"):
                return "the loop reads a file other than template_path"
            reads += 1
    return "" if reads else "the loop does not read template_path"


def envoy_templates(root: Path, rel: str = ENVOY_RENDERER) -> list[str]:
    """The install-root templates the Envoy renderer reads: config/<name>.tmpl for each name of its CONFIGS."""
    import ast

    text = _text(root, rel)
    try:
        tree = ast.parse(text)
    except SyntaxError as exc:
        raise SystemExit(f"update_config_paths: {rel}: cannot parse it ({exc}); read its templates again") from None
    names = None
    for node in tree.body:
        targets = node.targets if isinstance(node, ast.Assign) else [node.target] if isinstance(node, ast.AnnAssign) else []
        if any(isinstance(t, ast.Name) and t.id == "CONFIGS" for t in targets) and node.value is not None:
            try:
                names = ast.literal_eval(node.value)
            except ValueError:
                names = None
    if not (isinstance(names, (tuple, list)) and names and all(isinstance(n, str) and re.fullmatch(r"[A-Za-z0-9_.-]+", n) for n in names)):
        raise SystemExit(f"update_config_paths: {rel}: no literal CONFIGS tuple of template names; read its templates again")
    problem = _envoy_template_build_problem(tree)
    if problem:
        raise SystemExit(
            f'update_config_paths: {rel}: the template path is no longer built as config_dir / f"{{name}}.tmpl" over CONFIGS '
            f"({problem}); read its templates again"
        )
    return [f"config/{n}.tmpl" for n in names]


def _glob_re(pattern: str) -> re.Pattern[str]:
    out, i = "", 0
    while i < len(pattern):
        if pattern.startswith("**", i):
            out, i = out + ".*", i + 2
        elif pattern[i] == "*":
            out, i = out + "[^/]*", i + 1
        else:
            out, i = out + re.escape(pattern[i]), i + 1
    return re.compile(out + r"\Z")


_POLICY_RE = tuple((_glob_re(g), g, c, r) for g, c, r in POLICY)
_IMAGE_TREES = tuple(g[:-2] for g, c, _ in POLICY if c == "image" and g.endswith("/**"))


def classify(rel: str) -> tuple[str, str, str]:
    """(class, rule, reason) of one install-root path: box-local, image, member or product."""
    for rx, glob, cls, reason in _POLICY_RE:
        if rx.match(rel):
            return cls, glob, reason
    return "product", "", "product-owned"


def box_local(rel: str) -> bool:
    return classify(rel)[0] == "box-local"


# W9 bundle fix (RULINGS (CTO) W9 BUNDLE FIX, 2026-12-25): the bundle guard watches config/ and
# scripts/runtime/. A file there the image ships, that changed since the base and that the update
# does not ship, is named here, one reason each with its reader evidence (file:line), or the build
# stops (update_config_path_missing). An entry is stale, and stops the build too
# (update_config_path_not_on_box_stale), when its file is gone, the image no longer ships it, it is
# box-local, or a reader the derivation sees now reads it from the install root (then ship it).
NOT_ON_BOX: dict[str, str] = {
    "config/my_wasm_filter.wasm": "read on the box (docker-compose.yml:545 mounts it), but shipped as the bundle's wasm/ member, not under config/ (scripts/release/build-update-bundle.sh:494-498)",
    "config/oss.env.example": "an operator template for the OSS stack: only scripts/ops/up-oss-stack.sh:30 (scripts/ops is not on the image allowlist) and a test (sidecar/tests/test_w3_r1_block_appeal_rbi.py:148) read it",
    "config/packs/connection-ceilings.json": "test data: only tests/scripts/test_w3_p_capacity_memory.py:26 reads it",
    "config/packs/memory-limits.json": "no code reads it: a comment names it (compose/packs/community-pack.yml:33) and tests read it (tests/scripts/test_w3_p_capacity_memory.py:25); the box reads the gateway reserve generated from compose instead (it ships)",
    "config/pilot.env.example": "a lab template: only a comment (config/pilot.production.env.example:2) and a test (sidecar/tests/test_w3_r1_block_appeal_rbi.py:146) name it",
    "config/pilot.local-prod-test.env.example": "an operator template copied by hand (config/pilot.local-prod-test.env.example:4); only a test reads it (sidecar/tests/test_w3_r1_block_appeal_rbi.py:147)",
    "config/sku/community-standard.env": "build-time: the image export reads it (scripts/productization/image/build-qcow2.sh:56, scripts/release/verify-image-digests.sh:48); on the box the stack start reads config/sku/community.env (scripts/appliance/stack-prepare/lib-stack-prepare.sh:678), which ships",
    "config/systemd/amastan-selftest.service": "the lab unit, installed only on test VMs (scripts/runtime/install-amastan-selftest-systemd.sh:52); the image installs packaging/image/files/amastan-selftest.service instead (packaging/image/scripts/01-install-amastan-host.sh:332), which ships",
    "scripts/runtime/bootstrap-policy-lists.sh": "a dev helper: only Makefile:62 runs it (the Makefile is not on the image allowlist)",
    "scripts/runtime/bootstrap_appliance_tls.py": "lab and repair only: scripts/appliance/ensure-appliance-tls-certs.sh:32 runs it (not on the image allowlist); image boxes use scripts/appliance/stack-prepare/tls-bootstrap.py, which names it in a comment only (scripts/appliance/stack-prepare/tls-bootstrap.py:130)",
    "scripts/runtime/install-amastan-selftest-systemd.sh": "test VMs only (scripts/runtime/install-amastan-selftest-systemd.sh:2); its callers are CI (scripts/ci/verify-amastan-selftest-systemd.sh:5) and a comment (config/tmpfiles.d/amastan-ai-swg-run.conf:2)",
    "scripts/runtime/reload-envoy-listeners.sh": "operator tools only: scripts/ops/p0-pilot-gate.sh:108, scripts/appliance/repair-dataplane-envoy-proxy.sh:19 and scripts/appliance/verify-dlp-tap-modulo.sh:24, none on the image allowlist (packaging/image/amastan-source-paths.txt:264-268 ships from scripts/appliance only lib-*, resolve_modules.py and stack-prepare/)",
}


# ---------- the tree ----------


def _git(root: Path, *args: str) -> str:
    return subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True, text=True).stdout


def shipped_files(root: Path) -> set[str]:
    """Tracked files the image installs under /opt/amastan (the allowlist, minus export-ignore)."""
    entries = []
    for line in (root / ALLOWLIST).read_text(encoding="utf-8").splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            entries.append(line)
    tracked = [f for f in _git(root, "ls-files", "-z").split("\0") if f]

    def listed(f: str) -> bool:
        return any(f == e.rstrip("/") or (e.endswith("/") and f.startswith(e)) for e in entries)

    cand = [f for f in tracked if listed(f) and (root / f).is_file() and not (root / f).is_symlink()]
    if not cand:
        return set()
    attrs = subprocess.run(
        ["git", "-C", str(root), "check-attr", "-z", "--stdin", "export-ignore"],
        input="\0".join(cand) + "\0", check=True, capture_output=True, text=True,
    ).stdout.split("\0")  # fmt: skip
    ignored = {attrs[i] for i in range(0, len(attrs) - 2, 3) if attrs[i + 2] in ("set", "true")}
    return {f for f in cand if f not in ignored}


def pinned_base(root: Path) -> str:
    f = root / BASE_REF_FILE
    return f.read_text(encoding="utf-8").splitlines()[0].strip() if f.is_file() else ""


def resolve_base(root: Path, ref: str) -> str:
    if not ref:
        raise SystemExit(f"update_config_paths: base_ref_required: no --base-ref and no {BASE_REF_FILE}")
    try:
        return _git(root, "rev-parse", "--verify", "--quiet", ref + "^{commit}").strip()
    except subprocess.CalledProcessError:
        raise SystemExit(f"update_config_paths: base_ref_required: git cannot resolve the base release {ref}") from None


def touched_since(root: Path, base: str) -> set[str]:
    """Paths any commit since the base changed (a box can be on any release in between), and the
    working tree's changes (the bundle copies the working tree)."""
    out = set(_git(root, "log", "--no-renames", "--format=", "--name-only", f"{base}..HEAD").split())
    return out | set(_git(root, "diff", "--no-renames", "--name-only", "HEAD").split())


# ---------- readers ----------


def _text(root: Path, rel: str) -> str:
    try:
        return (root / rel).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return ""


def _code(text: str, rel: str = "") -> str:
    """The text a reader runs: comments dropped (full-line #, //; a shell line's trailing # ...),
    and for Python only its string literals that are not docstrings."""
    if rel.endswith(".py"):
        return _py_strings(text)
    out = []
    for ln in text.splitlines():
        if ln.lstrip().startswith(("#", "//")):
            continue
        out.append(re.sub(r"(?<=\s)#(?![{!]).*$", "", ln) if not rel.endswith(".go") else ln)
    return "\n".join(out)


def _py_strings(text: str) -> str:
    """The string literals of a Python file, docstrings dropped (an unparsable file: all its text)."""
    import io
    import tokenize

    out: list[str] = []
    prev = tokenize.NEWLINE
    try:
        for tok in tokenize.generate_tokens(io.StringIO(text).readline):
            if tok.type == tokenize.STRING and prev not in (tokenize.NEWLINE, tokenize.INDENT, tokenize.DEDENT, tokenize.NL):
                out.append(tok.string)
            elif tok.type == tokenize.STRING:
                pass  # a docstring (an expression statement of one string)
            if tok.type not in (tokenize.COMMENT, tokenize.NL):
                prev = tok.type
    except (tokenize.TokenError, IndentationError, SyntaxError):
        return text
    return "\n".join(out)


def is_compose(rel: str) -> bool:
    return bool(re.fullmatch(r"docker-compose[^/]*\.ya?ml", rel)) or (rel.startswith("compose/") and rel.endswith((".yml", ".yaml")))


def literal_paths(text: str, shipped: set[str]) -> set[str]:
    """Shipped files a text names: path literals (/opt/amastan/<p>, $ROOT/<p> and <p> all name <p>);
    a ${var} inside one stands for one path segment part (compose/packs/${pack}-pack.yml)."""
    out = set()
    for m in _LITERAL.finditer(_ROOT_VARS.sub("", text)):
        p = m.group(1).rstrip("./")
        if "${" not in p:
            if p in shipped:
                out.add(p)
            continue
        rx = re.compile(re.sub(r"\\\$\\\{[A-Za-z_][A-Za-z0-9_]*\\\}", "[^/]+", re.escape(p)) + r"\Z")
        out |= {f for f in shipped if rx.match(f)}
    return out


def sibling_paths(text: str, rel: str, shipped: set[str]) -> set[str]:
    """Shipped files of the reader's own folder it names by file name ("$STACK_PREP_DIR/x.py")."""
    here = str(Path(rel).parent)
    return {f"{here}/{n}" for n in _SIBLING.findall(text) if f"{here}/{n}" in shipped and f"{here}/{n}" != rel}


def python_imports(text: str, rel: str, shipped: set[str]) -> set[str]:
    """Shipped scripts/** modules a Python text (or a bash heredoc) imports, relative ones included."""
    here = Path(rel).parent
    out: set[str] = set()

    def module_file(base: Path, dotted: str) -> str | None:
        stem = base.joinpath(*dotted.split(".")) if dotted else base
        for cand in (f"{stem}.py", f"{stem}/__init__.py"):
            if cand in shipped:
                return cand
        return None

    def absolute(dotted: str) -> None:
        parts = dotted.split(".")
        for k in range(len(parts), 0, -1):
            tail = "/".join(parts[:k])
            hits = sorted(f for f in shipped if f.startswith("scripts/") and (f.endswith("/" + tail + ".py") or f.endswith("/" + tail + "/__init__.py")))
            near = [f for f in hits if f.startswith(str(here) + "/")]
            hits = near or hits
            if len(hits) == 1:
                out.add(hits[0])
                pkg = hits[0][: -len(f"{tail}.py")] if hits[0].endswith(f"/{tail}.py") else hits[0][: -len(f"{tail}/__init__.py")]
                for j in range(1, k):
                    init = f"{pkg}{'/'.join(parts[:j])}/__init__.py"
                    if init in shipped:
                        out.add(init)
                return

    for mod, names in _PY_FROM.findall(text):
        if mod.startswith("."):
            dots = len(mod) - len(mod.lstrip("."))
            base = here
            for _ in range(dots - 1):
                base = base.parent
            dotted = mod.lstrip(".")
            f = module_file(base, dotted)
            if f:
                out.add(f)
            for n in re.findall(r"[A-Za-z_]\w*", names):
                g = module_file(base, f"{dotted}.{n}" if dotted else n)
                if g:
                    out.add(g)
        else:
            absolute(mod)
            for n in re.findall(r"[A-Za-z_]\w*", names):
                absolute(f"{mod}.{n}")
    for group in _PY_IMPORT.findall(text):
        for n in group.split(","):
            absolute(n.strip())
    return out


_SERVICE = re.compile(r"^  ([A-Za-z0-9_.-]+):\s*(?:!\w+)?\s*$")
_SVC_USER = re.compile(r"^    user:\s*[\"']?([^\"'\s#]+)")
_SVC_IMAGE = re.compile(r"^    image:\s*[\"']?([^\"'\s#]+)")
_SRC = r"(?:\./|\$\{(?:SWG_REPO_ROOT|AMASTAN_STACK_ROOT)[^}]*\}/|/opt/amastan/)"
_MOUNT_SHORT = re.compile(r"^\s*-\s*[\"']?(%s[^:\"'\s]*)(?::([^:\"'\s]+))?" % _SRC)
_MOUNT_LONG = re.compile(r"^\s*(?:-\s*)?(?:source|file|env_file):\s*[\"']?(%s[^\"'\s]*)" % _SRC)
_TARGET_LONG = re.compile(r"^\s*target:\s*[\"']?([^\"'\s]+)")
_RUN_KEYS = re.compile(r"^\s+(?:command|entrypoint):(.*)$")


def _norm_src(src: str) -> str:
    src = _ROOT_VARS.sub("./", src)
    if src.startswith("/opt/amastan/"):
        src = "./" + src[len("/opt/amastan/") :]
    return src[2:].rstrip("/") if src.startswith("./") else ""


def _services(text: str) -> dict[str, list[str]]:
    """{service: its lines} of one compose file (comments dropped)."""
    out: dict[str, list[str]] = {}
    cur = top = ""
    for ln in text.splitlines():
        if ln.lstrip().startswith("#"):
            continue
        if re.match(r"^\S", ln):
            top, cur = ln.split(":", 1)[0], ""
            continue
        if top != "services":
            continue
        m = _SERVICE.match(ln)
        if m:
            cur = m.group(1)
            out.setdefault(cur, [])
            continue
        if cur:
            out[cur].append(ln)
    return out


def compose_mounts(text: str) -> list[tuple[str, str, str]]:
    """(service, host path, container path) of each install-root mount or env_file."""
    out: list[tuple[str, str, str]] = []
    for service, lines in _services(text).items():
        for ln in lines:
            m = _MOUNT_LONG.match(ln)
            if m:
                src = _norm_src(m.group(1))
                if src:
                    out.append((service, src, ""))
                continue
            m = _TARGET_LONG.match(ln)
            if m and out and out[-1][0] == service and out[-1][2] == "":
                out[-1] = (service, out[-1][1], m.group(1))
                continue
            m = _MOUNT_SHORT.match(ln)
            if m:
                src = _norm_src(m.group(1))
                if src:
                    out.append((service, src, m.group(2) or ""))
    return out


def service_run_paths(root: Path, lines: list[str]) -> list[str]:
    """Container paths a service runs: its command / entrypoint, else its Dockerfile's CMD / ENTRYPOINT."""
    out: list[str] = []
    for ln in lines:
        m = _RUN_KEYS.match(ln)
        if m:
            out += re.findall(r"(/[A-Za-z0-9_./-]+)", m.group(1))
    if out:
        return out
    for ln in lines:
        m = re.match(r"^\s+dockerfile:\s*[\"']?([^\"'\s]+)", ln)
        if m:
            for dl in _text(root, m.group(1)).splitlines():
                if re.match(r"^\s*(CMD|ENTRYPOINT)\b", dl):
                    out += re.findall(r"(/[A-Za-z0-9_./-]+)", dl)
    return out


def _seeds(root: Path, shipped: set[str]) -> dict[str, dict[str, str]]:
    """{class: {path: via}}: where prepare, units and runners start (compose starts at every
    compose file the image ships)."""
    seeds: dict[str, dict[str, str]] = {c: {} for c in CLASSES}
    seeds["prepare"][STACK_UP] = "amastan-stack.service ExecStart"
    for rel in literal_paths(_code(_text(root, REFRESH_GO)), shipped):
        seeds["units"][rel] = REFRESH_GO
    for script in IMAGE_INSTALL:
        install = _code(_text(root, script))
        for var, prefix in (("FILES_DIR", "packaging/image/files/"), ("FW_DIR", "packaging/host/firewall/"), ("REPO_OPT", ""), ("REPO", "")):
            for m in re.finditer(r"\$\{?%s\}?/([A-Za-z0-9_.@/-]+)" % var, install):
                if prefix + m.group(1) in shipped:
                    seeds["units"].setdefault(prefix + m.group(1), script)
    for go in sorted((root / GO_TREE).rglob("*.go")):
        if go.name.endswith("_test.go") or "testdata" in go.parts:
            continue
        rel_go = str(go.relative_to(root))
        for rel in literal_paths(_code(_text(root, rel_go)), shipped):
            seeds["runners"].setdefault(rel, rel_go)
    return seeds


def _reach(root: Path, shipped: set[str], start: dict[str, str]) -> tuple[dict[str, str], dict[str, set[str]]]:
    """Every shipped file reached from start ({path: via}); and, for each mounted file, the
    services that mount it."""
    reads = dict(start)
    mounters: dict[str, set[str]] = {}
    queue = list(start)

    def add(rel: str, via: str, inherit: str = "") -> None:
        if rel not in shipped:
            return
        if rel not in reads:
            reads[rel] = via
            queue.append(rel)
        if inherit and inherit in mounters:  # read inside the container that runs its reader
            mounters.setdefault(rel, set()).update(mounters[inherit])

    while queue:
        rel = queue.pop(0)
        suffix = Path(rel).suffix
        if suffix not in _READER_SUFFIXES or rel.startswith(_IMAGE_TREES):
            continue  # not a reader; or image code (what it names is read inside its image)
        text = _text(root, rel)
        if not text:
            continue
        if is_compose(rel):
            blocks = _services(text)
            for service, src, dst in compose_mounts(text):
                if src in shipped:
                    files = [src]
                else:
                    under = sorted(f for f in shipped if f.startswith(src + "/"))
                    base = dst.rstrip("/")
                    runs = [p for p in service_run_paths(root, blocks.get(service, [])) if base and p.startswith(base + "/")]
                    files = [src + p[len(base) :] for p in runs if src + p[len(base) :] in shipped] if runs else under
                for f in files:
                    add(f, f"{rel} ({service})")
                    mounters.setdefault(f, set()).add(service)
            continue
        if suffix in (".yaml", ".yml", ".json") and not rel.startswith("config/modules/"):
            continue  # data, not a reader (the module registry names compose modules)
        code = _code(text, rel)
        for p in literal_paths(code, shipped) | sibling_paths(code, rel, shipped):
            add(p, rel, rel)
        if rel == ENVOY_RENDERER:
            for p in envoy_templates(root, rel):
                add(p, rel + " (CONFIGS)", rel)
        if suffix in ("", ".sh", ".py"):
            for p in python_imports(text, rel, shipped):
                add(p, rel + " (import)", rel)
    return reads, mounters


@dataclass
class Read:
    path: str
    classes: dict[str, str] = field(default_factory=dict)  # class -> the reader that reached it there
    services: set[str] = field(default_factory=set)  # compose services that mount it

    @property
    def cls(self) -> str:
        return next(c for c in CLASSES if c in self.classes)

    @property
    def via(self) -> str:
        return self.classes[self.cls]


@dataclass
class Derivation:
    reads: dict[str, Read]
    users: dict[str, str]  # service -> "root" | the non-root user or image
    exec_required: set[str]  # run directly by a unit from /opt/amastan
    refresh_moded: set[str]  # installed elsewhere or given its mode back by the update refresh


def lite_never(root: Path, shipped: set[str] | None = None) -> dict[str, str]:
    """{compose file: why} a Lite box never loads (Q-LITE reach)."""
    shipped = shipped if shipped is not None else shipped_files(root)
    out = {p: "another pack's file" for p in shipped if p.startswith("compose/packs/") and not Path(p).name.startswith("lite-")}
    m = _LITE_BLOCK.search(_text(root, LITE_MODULES))
    if not m:
        raise SystemExit(f"update_config_paths: {LITE_MODULES}: the non-Lite module block moved; read the Lite reach again")
    for rel in re.findall(r"-f (compose/[A-Za-z0-9_./-]+\.ya?ml)", m.group(1)):
        out[rel] = f"{LITE_MODULES} appends it off the Lite pack only"
    for rel, partner in LITE_ONLY_WITH.items():
        if rel in shipped and partner in out:
            out[rel] = f"appended only when {partner} is in the argv"
    return out


def derive(root: Path = ROOT, edition: str = "community") -> Derivation:
    """Every shipped file the box reads from its install root, with the classes that reach it.
    edition "lite": the files a Lite box never loads (lite_never) are not followed, so neither they
    nor what only they mount or run are reached."""
    shipped = shipped_files(root)
    if edition == "lite":
        shipped = shipped - set(lite_never(root, shipped))
    seeds = _seeds(root, shipped)
    by_class: dict[str, dict[str, str]] = {}
    for c in ("prepare", "units", "runners"):
        by_class[c], _ = _reach(root, shipped, seeds[c])
    compose_files = {p: v for c in ("prepare", "units", "runners") for p, v in by_class[c].items() if is_compose(p)}
    for p in sorted(shipped):
        if is_compose(p):
            compose_files.setdefault(p, "the compose set the image ships")
    by_class["compose"], mounters = _reach(root, shipped, compose_files)
    reads: dict[str, Read] = {}
    for c in CLASSES:
        for p, via in by_class[c].items():
            reads.setdefault(p, Read(p)).classes[c] = via
    for p, s in mounters.items():
        reads[p].services |= s
    # Who each service runs as, over every compose file of the start path (a non-root one wins).
    users: dict[str, str] = {}
    for cf in sorted(compose_files):
        for service, lines in _services(_text(root, cf)).items():
            user = next((m.group(1) for ln in lines if (m := _SVC_USER.match(ln))), "")
            image = next((m.group(1) for ln in lines if (m := _SVC_IMAGE.match(ln))), "")
            who = ""
            if user and user.split(":")[0] not in ("0", "root"):
                who = f"user {user}"
            elif not user and image.startswith(NONROOT_IMAGES):
                who = f"image {image.split('@')[0]}"
            if who:
                users[service] = who
            else:
                users.setdefault(service, "root")
    exec_required = set()
    for f in shipped:
        if f.endswith(".service"):
            for m in _EXEC.finditer(_text(root, f)):
                exec_required.add(m.group(1)[len("/opt/amastan/") :])
    refresh_moded = {p for p, v in seeds["units"].items() if v == REFRESH_GO}
    return Derivation(reads, users, exec_required, refresh_moded)


def decide(d: Derivation, rel: str, touched: set[str]) -> tuple[str, str]:
    """(decision, why) for one read: ship, unchanged, never (box-local) or out (image, member)."""
    r = d.reads[rel]
    cls, _, reason = classify(rel)
    if cls == "box-local":
        return "never", reason
    if cls == "image":
        # Reached at all, it is read from the install root: a mount, or a host reader's code (the
        # trees' own files are never scanned: what they name is read inside their image).
        cls, reason = "product", "read from the install root, not from its image (" + r.via + ")"
    if cls != "product":
        return "out", reason
    if rel not in touched:
        return "unchanged", "untouched since the base release"
    return "ship", reason


def risk(d: Derivation, rel: str) -> str:
    """What a 0640 root:root install does to this file's readers ("" when nothing)."""
    out = []
    nonroot = sorted(f"{s}: {d.users[s]}" for s in d.reads[rel].services if d.users.get(s, "root") != "root")
    if nonroot:
        out.append("mode: read by a non-root container (" + "; ".join(nonroot) + ")")
    if rel in d.exec_required and rel not in d.refresh_moded:
        out.append("exec: a unit runs it directly; the refresh does not restore its mode")
    return "; ".join(out)


def table(root: Path = ROOT, base: str = "") -> list[tuple[str, str, str, str, str, str]]:
    """(path, classes, decision, via, why, risk) for every read, sorted."""
    d = derive(root)
    touched = touched_since(root, resolve_base(root, base or pinned_base(root)))
    rows = []
    for p in sorted(d.reads):
        dec, why = decide(d, p, touched)
        rows.append((p, "+".join(c for c in CLASSES if c in d.reads[p].classes), dec, d.reads[p].via, why,
                     risk(d, p) if dec == "ship" else ""))  # fmt: skip
    return rows


def derived_list(root: Path = ROOT, base: str = "") -> list[str]:
    """UPDATE_CONFIG_PATHS: the reads decided ship."""
    return [row[0] for row in table(root, base) if row[2] == "ship"]


def listed(root: Path = ROOT, name: str = "UPDATE_CONFIG_PATHS") -> list[str]:
    m = re.search(r"(?ms)^%s=\((.*?)\)" % re.escape(name), (root / BUNDLE_SCRIPT).read_text(encoding="utf-8"))
    if not m:
        raise SystemExit(f"update_config_paths: {BUNDLE_SCRIPT} has no {name}=( ... ) list")
    return m.group(1).split()


def lite_gap(root: Path = ROOT, base: str = "") -> tuple[list[str], list[str]]:
    """(derived but not in the frozen Lite list, in the frozen Lite list but not derived)."""
    want, lite = set(derived_list(root, base)), set(listed(root, "UPDATE_CONFIG_PATHS_LITE"))
    return sorted(want - lite), sorted(lite - want)


def check(root: Path, paths: list[str], base: str, exact: bool) -> list[str]:
    """Problems of a list against the derivation: a box-local path (never), a derived one missing
    and, when exact, one the derivation does not ship."""
    problems = [f"update_config_path_box_local:{p} ({classify(p)[2]}: never in a bundle)" for p in paths if box_local(p)]
    want = derived_list(root, base)
    problems += [f"update_config_path_underived:{p} (derived from the readers; regenerate UPDATE_CONFIG_PATHS)" for p in want if p not in paths]
    if exact:
        problems += [f"update_config_path_overlisted:{p} (the derivation does not ship it)" for p in paths if p not in want]
    return problems


def not_on_box_problems(root: Path, paths: list[str], d: Derivation | None = None) -> list[str]:
    """Stale NOT_ON_BOX entries: gone from the tree, no longer shipped by the image, box-local
    (never bundled anyway), in the list it ships, or read from the install root by a reader the
    derivation sees (a product-owned read: it ships when touched)."""
    d = d if d is not None else derive(root)
    shipped = shipped_files(root)
    out = []
    for rel in sorted(NOT_ON_BOX):
        stale = ""
        if not (root / rel).is_file():
            stale = "no longer in the tree"
        elif rel not in shipped:
            stale = "the image no longer ships it"
        elif box_local(rel):
            stale = f"box-local ({classify(rel)[2]}): never in a bundle, nothing to name"
        elif rel in paths:
            stale = "the update ships it (it is in the list)"
        elif rel in d.reads and decide(d, rel, {rel})[0] == "ship":
            stale = f"read on the box from the install root ({d.reads[rel].via}): ship it"
        if stale:
            out.append(f"update_config_path_not_on_box_stale:{rel} ({stale})")
    return out


def unaccounted(paths: list[str]) -> tuple[list[str], list[str]]:
    """Of the watched files the guard found changed and unlisted: (the ones it stops on, the
    box-local ones: never bundled, reported). Not stopped on: a NOT_ON_BOX entry, a box-local file,
    and a host file named in REFRESH_NOT_NEEDED or FRESH_IMAGES_ONLY (the units check decides it:
    a touched "unchanged" one stops the build there, update_host_file_not_needed_changed)."""
    ruled = set(NOT_ON_BOX) | set(REFRESH_NOT_NEEDED) | set(FRESH_IMAGES_ONLY)
    missing = [p for p in paths if p not in ruled and not box_local(p)]
    return missing, [p for p in paths if p not in ruled and box_local(p)]


def write_block(root: Path, base: str = "") -> bool:
    """Rewrite the UPDATE_CONFIG_PATHS block from the derivation; True when it changed."""
    script = root / BUNDLE_SCRIPT
    text = script.read_text(encoding="utf-8")
    block = "UPDATE_CONFIG_PATHS=(\n" + "".join(f"  {p}\n" for p in derived_list(root, base)) + ")"
    new = re.sub(r"(?ms)^UPDATE_CONFIG_PATHS=\(.*?\)", lambda _m: block, text, count=1)
    if new != text:
        script.write_text(new, encoding="utf-8")
    return new != text


# ---------- W9 item 7 round 2: modes (Q-MODE), host units (Q-UNITS), Lite (Q-LITE) ----------

INSTALL_ROOT = "/opt/amastan"
PACKER = "packaging/image/packer.pkr.hcl"
DISK_TREE_LIB = "scripts/productization/lib-install-disk-encryption-tree.sh"
DISK_TREE_FILES = "packaging/host/disk-encryption.files"
BRANDING = "scripts/productization/install-host-branding.sh"
# Q-UNITS: host files the image install copies from /opt/amastan that the update refresh does not
# install, each with why. "unchanged ..." is checked: one touched since the base stops the build
# (update_host_file_not_needed_changed), so a later change has to decide (refresh it or say why not).
REFRESH_NOT_NEEDED: dict[str, str] = {
    "config/systemd/amastan-breakglass-boot.service": "unchanged since the base (break-glass policy units, installed only with AMASTAN_SSH_POLICY=breakglass)",
    "config/systemd/amastan-breakglass-expire.service": "unchanged since the base (break-glass policy units, installed only with AMASTAN_SSH_POLICY=breakglass)",
    "config/systemd/amastan-breakglass-expire.timer": "unchanged since the base (break-glass policy units, installed only with AMASTAN_SSH_POLICY=breakglass)",
    "config/systemd/amastan-selftest.timer": "unchanged since the base",
    "config/systemd/getty@tty1.service.d/amastan.conf": "unchanged since the base (console branding, install-host-branding.sh)",
    "config/systemd/logind.conf.d/amastan.conf": "unchanged since the base (console branding, install-host-branding.sh)",
    "packaging/host/bin/amastan-ssh-gate": "unchanged since the base (console branding, install-host-branding.sh)",
    "packaging/host/bin/amastan-tty1": "unchanged since the base (console branding, install-host-branding.sh)",
    "packaging/host/firewall/goblin-session-firewall.service.d-10-amastan.conf": "unchanged since the base",
    "packaging/host/initramfs/clevis-premount": "unchanged since the base (an initramfs hook: it applies only after update-initramfs)",
    "packaging/host/sshd/amastan.conf": "unchanged since the base (console branding, install-host-branding.sh)",
    "packaging/host/systemd/amastan-luks-reencrypt-resume.service": "unchanged since the base",
    "packaging/image/files/amastan-grow-root.service": "unchanged since the base",
    "packaging/image/files/amastan-ssh-hostkeys.service": "unchanged since the base",
    "packaging/image/files/amastan-token-renew.timer": "unchanged since the base",
    "packaging/image/files/sshd_config.d-amastan-breakglass.conf": "unchanged since the base (break-glass policy, installed only with AMASTAN_SSH_POLICY=breakglass)",
    "packaging/image/files/sudoers.d-amastan-support": "unchanged since the base (break-glass policy, installed only with AMASTAN_SSH_POLICY=breakglass; visudo checks it at image build)",
    "packaging/image/files/systemd-networkd-wait-online.service.d-90-amastan.conf": "unchanged since the base",
    "packaging/host/plymouth/amastan/amastan.plymouth": "unchanged since the base (boot splash, install-host-branding.sh)",
    "packaging/host/plymouth/amastan/amastan.script": "unchanged since the base (boot splash, install-host-branding.sh)",
    "packaging/host/plymouth/amastan/logo-mark.png": "unchanged since the base (boot splash, install-host-branding.sh)",
}

# W9 item 7 round 3 (RULINGS (CTO) W9 ITEM 7 ROUND 3, Q-HARDEN): host files 04-harden-os.sh and
# 05-platform-support.sh install that changed since the base but the update does not refresh in
# this cut: a fresh image has them, an updated box does not (the release notes name each one).
FRESH_IMAGES_ONLY: dict[str, str] = {
    "packaging/image/files/apt-conf.d-20auto-upgrades": "fresh images only: unattended upgrades are turned on by the image (04 also enables unattended-upgrades.service)",
    "packaging/image/files/apt-conf.d-50unattended-upgrades": "fresh images only: the unattended-upgrades policy (security origin, kernel and Docker blacklisted)",
    "packaging/image/files/apt-preferences.d-amastan-holds": "fresh images only: the apt holds on linux-*, docker* and containerd*",
    "packaging/image/files/systemd-apt-daily.service.d-amastan-timeout.conf": "fresh images only: apt-daily start timeout",
    "packaging/image/files/systemd-apt-daily-upgrade.service.d-amastan-timeout.conf": "fresh images only: apt-daily-upgrade start timeout",
    "packaging/image/files/journald.conf.d-90-amastan-log-cap.conf": "fresh images only: the system journal size cap",
    "packaging/image/package-set.txt": "fresh images only: the image's package list for operators (/etc/amastan/package-set.txt)",
    "packaging/image/files/systemd/qemu-guest-agent.service.d/amastan-virt.conf": "fresh images only: hypervisor agent condition (05-platform-support.sh)",
    "packaging/image/files/systemd/open-vm-tools.service.d/amastan-virt.conf": "fresh images only: hypervisor agent condition (05-platform-support.sh)",
    "packaging/image/files/systemd/vgauth.service.d/amastan-virt.conf": "fresh images only: hypervisor agent condition (05-platform-support.sh)",
    "packaging/image/files/systemd/hv-fcopy-daemon.service.d/amastan-virt.conf": "fresh images only: hypervisor agent condition (05-platform-support.sh)",
    "packaging/image/files/systemd/hv-kvp-daemon.service.d/amastan-virt.conf": "fresh images only: hypervisor agent condition (05-platform-support.sh)",
    "packaging/image/files/systemd/hv-vss-daemon.service.d/amastan-virt.conf": "fresh images only: hypervisor agent condition (05-platform-support.sh)",
    "packaging/image/files/initramfs-tools-modules-amastan-storage": "fresh images only: the initramfs storage modules (used only by update-initramfs)",
    "packaging/image/files/cloud.cfg.d-99-amastan-datasource.cfg": "fresh images only: the cloud-init datasource (read at first boot)",
}

_ASSIGN = re.compile(r"^(?:local\s+|readonly\s+|export\s+|declare\s+(?:-\w+\s+)*)?([A-Za-z_][A-Za-z0-9_]*)=(.*)$")
_SPLIT = re.compile(r"\s*(?:&&|\|\||;|\bthen\b|\bdo\b|\belse\b)\s*")
_DIRNAME = re.compile(r"\$\(dirname\s+([^()]+)\)")
_VAR = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::?-([^}]*))?\}|\$([A-Za-z_][A-Za-z0-9_]*)")
_INSTALL_ROOT_MENTION = re.compile(r"/opt/amastan\b|\$\{?REPO(?:_OPT|_ROOT)?\b")


def archive_umask(root: Path) -> int | None:
    """The tar.umask ``git archive`` applies to the image's source archive (default 0002); None
    when it is "user" (the build host's umask, unknown here)."""
    try:
        v = _git(root, "config", "--get", "tar.umask").strip()
    except subprocess.CalledProcessError:
        return 0o002
    if v == "user" or not re.fullmatch(r"[0-7]{1,4}", v):
        return None
    return int(v, 8) & 0o777


def _git_modes(root: Path) -> dict[str, str]:
    out = {}
    for entry in _git(root, "ls-files", "-s", "-z").split("\0"):
        if entry:
            meta, path = entry.split("\t", 1)
            out[path] = meta.split()[0]
    return out


def image_scripts(root: Path) -> list[str]:
    """packaging/image/scripts/* in the order the image build runs them (packer.pkr.hcl)."""
    text = _text(root, PACKER)
    return [m.group(1) for m in re.finditer(r'"(packaging/image/scripts/[A-Za-z0-9_.-]+\.sh)"', text)]


def _logical_lines(text: str) -> list[str]:
    out, cur = [], ""
    for line in text.splitlines():
        s = line.rstrip()
        if s.endswith("\\"):
            cur += s[:-1] + " "
            continue
        out.append(cur + s)
        cur = ""
    if cur:
        out.append(cur)
    return [ln.strip() for ln in out]


class _Env:
    """A script's variable assignments: a name with one value is known, else unknown."""

    def __init__(self, lines: list[str], seed: dict[str, str], parent: "_Env | None" = None) -> None:
        self.parent = parent
        self.raw: dict[str, set[str]] = {}
        for ln in lines:
            for seg in _SPLIT.split(ln):
                m = _ASSIGN.match(seg.strip())
                if m and not m.group(2).startswith("("):
                    self.raw.setdefault(m.group(1), set()).add(m.group(2).strip())
        self.seed = seed
        # for NAME in WORD...; do: a loop over literal words (no expansion in them)
        self.loops: dict[str, list[str]] = {}
        for ln in lines:
            m = re.match(r"^for ([A-Za-z_][A-Za-z0-9_]*) in ([^;$`]+);\s*do\b", ln)
            if m:
                self.loops[m.group(1)] = shlex.split(m.group(2))

    def variants(self, toks: list[str]) -> list["_Env"]:
        """This env, or one per value of the literal for-loop variable the words use."""
        used = [n for n in self.loops if any(re.search(r"\$\{?%s\b" % n, t) for t in toks)]
        if not used:
            return [self]
        out = []
        for v in self.loops[used[0]]:
            e = _Env([], {**self.seed, used[0]: v}, self.parent)
            e.raw, e.loops = self.raw, {k: w for k, w in self.loops.items() if k != used[0]}
            out.append(e)
        return out

    def expand(self, word: str, depth: int = 0) -> str | None:
        if depth > 8:
            return None
        w = word
        if w[:1] in "\"'" and w[-1:] == w[:1]:
            w = w[1:-1]
        w = w.replace('"', "")
        for m in list(_DIRNAME.finditer(w)):
            inner = self.expand(m.group(1).strip(), depth + 1)
            if inner is None:
                return None
            w = w.replace(m.group(0), str(Path(inner).parent))
        out, pos = [], 0
        for m in _VAR.finditer(w):
            out.append(w[pos : m.start()])
            name, default = m.group(1) or m.group(3), m.group(2)
            val = self.value(name, depth)
            if val is None and default is not None:
                val = self.expand(default, depth + 1)
            if val is None:
                return None
            out.append(val)
            pos = m.end()
        out.append(w[pos:])
        s = "".join(out)
        return None if "$" in s or "`" in s else s

    def value(self, name: str, depth: int = 0) -> str | None:
        if name in self.seed:
            return self.seed[name]
        vals = self.raw.get(name, set())
        if not vals and self.parent is not None:
            return self.parent.value(name, depth + 1)
        if len(vals) != 1:
            return None
        return self.expand(next(iter(vals)), depth + 1)

    def may_name_the_install_root(self, word: str) -> bool:
        """An unresolved word: True unless every variable in it is assigned, in this script, only
        from values that name no install-root path (a /etc path, a temp file, a probe result)."""
        names = [m.group(1) or m.group(3) for m in _VAR.finditer(word)]
        if not names:
            return True
        for n in names:
            vals = self.raw.get(n) or (self.parent.raw.get(n) if self.parent is not None else None)
            if n in self.seed or not vals:
                return True
            if any(_INSTALL_ROOT_MENTION.search(v) or re.search(r"\$\{?[0-9@*]", v) for v in vals):
                return True
        return False


@dataclass
class ImageModes:
    files: dict[str, tuple[int, str]] = field(default_factory=dict)  # rel -> (mode, where)
    dirs: dict[str, tuple[int, str]] = field(default_factory=dict)
    trees: list[tuple[str, int | None, str]] = field(default_factory=list)  # chmod -R: (rel prefix, mode or None, where)
    owners: list[tuple[str, str, str]] = field(default_factory=list)  # (rel or prefix/, owner, where)
    unplaced: list[tuple[str, str]] = field(default_factory=list)  # (rel prefix, "" = anywhere; where)
    host: dict[str, set[str]] = field(default_factory=dict)  # install-root source -> host destinations


def _rel(path: str) -> str | None:
    if path == INSTALL_ROOT:
        return ""
    if path.startswith(INSTALL_ROOT + "/"):
        return str(Path(path[len(INSTALL_ROOT) + 1 :]))
    return None


def _octal(tok: str) -> int | None:
    return int(tok, 8) & 0o7777 if re.fullmatch(r"0?[0-7]{3}|[0-7]{4}", tok) else None


def _commands(lines: list[str]) -> list[tuple[str, list[str]]]:
    out = []
    for ln in lines:
        code = _code(ln)
        if not code.strip():
            continue
        for seg in _SPLIT.split(code):
            seg = re.sub(r"\s+[12]?>\s*\S+|\s+[12]?>&[12]", "", seg).strip()
            seg = re.sub(r"^(?:if|!|elif|while|sudo)\s+", "", seg)
            if not re.match(r"(chmod|chown|chgrp|install|mkdir|install_file|install_mode)\s", seg):
                continue
            try:
                toks = shlex.split(seg)
            except ValueError:
                toks = seg.split()
            out.append((ln, toks))
    return out


def _note(im: ImageModes, env: _Env, where: str, word: str, kind: str, mode: int | None, owner: str = "",
          recursive: bool = False, src: str = "") -> None:  # fmt: skip
    path = env.expand(word)
    if path is None:
        if env.may_name_the_install_root(word):
            pre = env.expand(word.split("$", 1)[0]) or ""
            im.unplaced.append((_rel(pre.rstrip("/")) or "" if pre.startswith(INSTALL_ROOT) else "", f"{where}: {word}"))
        return
    rel = _rel(path.rstrip("/") or "/")
    if rel is None:
        if src:
            s = env.expand(src)
            srel = _rel(s) if s else None
            if srel:
                im.host.setdefault(srel, set()).add(path)
        return
    if owner and owner.split(":")[0] not in ("root", "0"):
        im.owners.append((rel + ("/" if kind == "dir" or recursive else ""), owner, where))
    if recursive and kind != "owner":
        im.trees.append((rel, mode, where))
    elif mode is not None:
        (im.dirs if kind == "dir" else im.files)[rel] = (mode, where)


def image_modes(root: Path) -> ImageModes:
    """The modes and owners the image build sets under /opt/amastan after it extracts the archive,
    in packer order: chmod/chown/chgrp/install/mkdir in each image script, the disk-encryption
    tree (its manifest's modes) and the console branding (its helpers write host paths only)."""
    im = ImageModes()
    seed = {"REPO": INSTALL_ROOT, "REPO_OPT": INSTALL_ROOT, "REPO_ROOT": INSTALL_ROOT}
    for script in image_scripts(root):
        if not (root / script).is_file():
            continue
        lines = _logical_lines(_text(root, script))
        base_env = _Env(lines, seed)
        for ln, toks, env in ((ln, toks, e) for ln, toks in _commands(lines) for e in base_env.variants(toks)):
            where = f"{script}: {ln[:120]}"
            cmd, args = toks[0], toks[1:]
            if cmd == "chmod":
                rec = any(a in ("-R", "--recursive") for a in args)
                args = [a for a in args if not a.startswith("-") or a.startswith("-") and re.fullmatch(r"-[rwxXst]+", a)]
                if not args:
                    continue
                mode = _octal(args[0])
                for t in args[1:]:
                    _note(im, env, where, t, "file", mode, recursive=rec)
                    if mode is None and not rec:
                        p = env.expand(t)
                        if p is None or _rel(p) is not None:
                            im.unplaced.append((_rel(p) if p else "", where))
            elif cmd in ("chown", "chgrp"):
                rec = any(a in ("-R", "--recursive") for a in args)
                args = [a for a in args if not a.startswith("-")]
                for t in args[1:]:
                    _note(im, env, where, t, "owner", None, owner=args[0] if cmd == "chown" else "root:" + args[0], recursive=rec)
            elif cmd in ("install", "mkdir"):
                mode, owner, group, is_dir, words, it = None, "", "", cmd == "mkdir", [], iter(range(len(args)))
                i = 0
                while i < len(args):
                    a = args[i]
                    if a in ("-m", "--mode"):
                        mode = _octal(args[i + 1]) if i + 1 < len(args) else None
                        if mode is None:
                            mode = -1
                        i += 2
                        continue
                    if a in ("-o", "--owner"):
                        owner = args[i + 1]
                        i += 2
                        continue
                    if a in ("-g", "--group"):
                        group = args[i + 1]
                        i += 2
                        continue
                    if a == "-d":
                        is_dir = True
                    elif not a.startswith("-"):
                        words.append(a)
                    i += 1
                own = (owner or "root") + ":" + (group or "root") if (owner or group) else ""
                m = None if mode == -1 else mode
                if is_dir:
                    for w in words:
                        _note(im, env, where, w, "dir", m, owner=own)
                        if mode == -1:
                            p = env.expand(w)
                            if p is None or _rel(p) is not None:
                                im.unplaced.append((_rel(p) if p else "", where))
                elif len(words) >= 2:
                    dest, srcs = words[-1], words[:-1]
                    dexp = env.expand(dest)
                    as_dir = len(srcs) > 1 or dest.endswith("/") or (dexp is not None and dexp.endswith("/"))
                    for s in srcs:
                        sexp = env.expand(s)
                        target = (dest.rstrip("/") + "/" + Path(sexp).name) if (as_dir and sexp) else dest
                        _note(im, env, where, target, "file", m, owner=own, src=s)
                        if mode == -1:
                            p = env.expand(target)
                            if p is None or _rel(p) is not None:
                                im.unplaced.append((_rel(p) if p else "", where))
        if script.endswith("02-stage-appliance-tag.sh"):
            _disk_tree(root, im)
            _branding(root, im)
    return im


def _disk_tree(root: Path, im: ImageModes) -> None:
    """install_disk_encryption_tree "$REPO" (02-stage-appliance-tag.sh): each entry of its manifest
    gets its mode (default 644) and its directory 0755 (install -d -m 0755 "$(dirname "$dest")")."""
    lib = _text(root, DISK_TREE_LIB)
    assert 'mode=${mode:-644}' in lib and 'install -d -m 0755 "$(dirname "$dest")"' in lib, f"{DISK_TREE_LIB} changed: read its modes again"
    where = f"{DISK_TREE_FILES} (install_disk_encryption_tree)"
    for line in _text(root, DISK_TREE_FILES).splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        mode = _octal(parts[1] if len(parts) > 1 else "644")
        if mode is None:
            im.unplaced.append((parts[0], where))
            continue
        im.files[parts[0]] = (mode, where)
        if str(Path(parts[0]).parent) != ".":
            im.dirs[str(Path(parts[0]).parent)] = (0o755, where)


def _branding(root: Path, im: ImageModes) -> None:
    """install-host-branding.sh (02-stage-appliance-tag.sh runs it): it writes host paths through
    install_file / install_mode, each a $(prefix ...) of an absolute host path. Its install-root
    sources are host installs (Q-UNITS); a destination under /opt/amastan is a mode we cannot place."""
    lines = _logical_lines(_text(root, BRANDING))
    bodies, top, cur = [], [], None
    for ln in lines:
        if cur is None and re.match(r"^[A-Za-z_][A-Za-z0-9_]*\(\)\s*\{\s*$", ln):
            cur = []
        elif cur is not None and ln == "}":
            bodies.append(cur)
            cur = None
        elif cur is not None:
            cur.append(ln)
        else:
            top.append(ln)
    glob = _Env(top, {"REPO_ROOT": INSTALL_ROOT})
    stmts = [(ln, toks, e) for body in bodies for ln, toks in _commands(body) for e in _Env(body, {}, glob).variants(toks)]
    stmts += [(ln, toks, e) for ln, toks in _commands(top) for e in glob.variants(toks)]
    for ln, toks, env in stmts:
        if toks[0] != "install_file" or len(toks) < 4:
            continue
        src, dest = env.expand(toks[1]), env.expand(toks[2])
        where = f"{BRANDING}: {ln[:120]}"
        if dest is None and not env.may_name_the_install_root(toks[2]):
            continue
        if dest is None or _rel(dest) is not None:
            im.unplaced.append((_rel(dest) if dest else "", where))
            continue
        srel = _rel(src) if src else None
        if srel:
            im.host.setdefault(srel, set()).add(dest)


def fresh_modes(root: Path, paths: list[str]) -> tuple[dict[str, int], list[str]]:
    """{path: mode} a fresh image gives each path and each directory above it ("dir/"), and the
    problems (update_config_path_mode_unplaced) for the ones that cannot be placed."""
    umask = archive_umask(root)
    gm = _git_modes(root)
    im = image_modes(root)
    out: dict[str, int] = {}
    problems: list[str] = []

    def bad(p: str, why: str) -> None:
        problems.append(f"update_config_path_mode_unplaced:{p} ({why})")

    def covered(rel: str, prefix: str) -> bool:
        return prefix == "" or rel == prefix or rel.startswith(prefix + "/")

    dirs: set[str] = set()
    for rel in paths:
        for parent in Path(rel).parents:
            if str(parent) != ".":
                dirs.add(str(parent))
        if umask is None:
            bad(rel, "tar.umask is 'user': the archive mode is the build host's umask")
            continue
        g = gm.get(rel)
        if g not in ("100644", "100755"):
            bad(rel, f"git mode {g or 'untracked'}: not a regular file the archive carries")
            continue
        mode = (0o777 if g == "100755" else 0o666) & ~umask
        for prefix, tmode, where in im.trees:
            if covered(rel, prefix):
                if tmode is None:
                    bad(rel, f"a symbolic recursive mode: {where}")
                else:
                    mode = tmode
        if rel in im.files:
            mode = im.files[rel][0]
        hits = [w for pre, w in im.unplaced if covered(rel, pre)]
        if hits:
            bad(rel, "an image script sets a mode or owner here that cannot be resolved: " + hits[0])
            continue
        owners = [f"{o} ({w})" for pre, o, w in im.owners if rel == pre or (pre.endswith("/") and covered(rel, pre.rstrip("/")))]
        if owners:
            bad(rel, "the image gives it a non-root owner, which the bundle cannot carry: " + owners[0])
            continue
        out[rel] = mode
    for d in sorted(dirs):
        if umask is None:
            bad(d + "/", "tar.umask is 'user'")
            continue
        mode = 0o777 & ~umask
        for prefix, tmode, where in im.trees:
            if covered(d, prefix) and tmode is not None:
                mode = tmode
        if d in im.dirs:
            mode = im.dirs[d][0]
        hits = [w for pre, w in im.unplaced if covered(d, pre)]
        if hits:
            bad(d + "/", "an image script sets a mode here that cannot be resolved: " + hits[0])
            continue
        out[d + "/"] = mode
    for k, v in out.items():
        if v & 0o002 or v & ~0o777:
            bad(k, f"mode {v:04o} is world-writable or set-id")
    return dict(sorted(out.items())), problems


def host_installs(root: Path) -> dict[str, set[str]]:
    """Install-root file -> the host paths the image install copies it to (01-install, 02-stage and
    what it runs)."""
    return image_modes(root).host


def refresh_installs(root: Path) -> dict[str, set[tuple[str, int]]]:
    out: dict[str, set[tuple[str, int]]] = {}
    for src, dst, mode in re.findall(r'\{"([^"]+)", "([^"]+)", 0o([0-7]{3})\}', _text(root, REFRESH_GO)):
        out.setdefault(src, set()).add((dst, int(mode, 8)))
    return out


def units_coverage(root: Path, d: Derivation | None = None) -> list[str]:
    """Q-UNITS / Q-HARDEN: every host file the image installs from the install root (01-install,
    02-stage, 04-harden-os, 05-platform-support and what they run) is installed by the refresh
    (where the image puts it), or named in REFRESH_NOT_NEEDED or FRESH_IMAGES_ONLY."""
    host, refreshed = host_installs(root), refresh_installs(root)
    problems = []
    for src in sorted(host):
        if classify(src)[1] == "box-local":
            continue
        named = [n for n, table in (("REFRESH_NOT_NEEDED", REFRESH_NOT_NEEDED), ("FRESH_IMAGES_ONLY", FRESH_IMAGES_ONLY)) if src in table]
        if len(named) > 1:
            problems.append(f"update_host_file_named_twice:{src} (in REFRESH_NOT_NEEDED and FRESH_IMAGES_ONLY)")
            continue
        if named:
            if src in refreshed:
                problems.append(f"update_host_file_named_twice:{src} (refreshed and named in {named[0]})")
            continue
        if src not in refreshed:
            problems.append(f"update_host_file_unrefreshed:{src} (the image installs it at {sorted(host[src])}; refresh it or name it in REFRESH_NOT_NEEDED or FRESH_IMAGES_ONLY)")
            continue
        missing = sorted(host[src] - {dst for dst, _ in refreshed[src]})
        if missing:
            problems.append(f"update_host_file_unrefreshed:{src} (the refresh does not install it at {missing})")
    for src in sorted(REFRESH_NOT_NEEDED) + sorted(FRESH_IMAGES_ONLY):
        if src not in host:
            problems.append(f"update_host_file_named_stale:{src} (named, but the image no longer installs it on the host)")
    return problems


def not_needed_touched(root: Path, base: str) -> list[str]:
    touched = touched_since(root, resolve_base(root, base or pinned_base(root)))
    return [f"update_host_file_not_needed_changed:{src} (named '{why}', but touched since the base: refresh it or say why not)"
            for src, why in sorted(REFRESH_NOT_NEEDED.items()) if why.startswith("unchanged") and src in touched]  # fmt: skip


def lite_missing(root: Path, bases: list[str]) -> list[str]:
    """Q-LITE: the files a Lite box reads (the derivation with the Lite pack's compose set) that
    changed since any of the bases and the frozen Lite list does not carry."""
    d = derive(root, edition="lite")
    lite = set(listed(root, "UPDATE_CONFIG_PATHS_LITE"))
    out: set[str] = set()
    for base in bases:
        touched = touched_since(root, resolve_base(root, base))
        out |= {p for p in d.reads if decide(d, p, touched)[0] == "ship" and p not in lite}
    return sorted(out)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Derive the files an update ships (W9 item 7).")
    ap.add_argument("--root", default=str(ROOT))
    ap.add_argument("--base-ref", default="", help=f"default: {BASE_REF_FILE}")
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--list", action="store_true", help="print the derived UPDATE_CONFIG_PATHS")
    g.add_argument("--table", action="store_true", help="every read: path, classes, decision, via, why")
    g.add_argument("--lite-gap", action="store_true", help="what the derivation would add to / drop from the frozen Lite list")
    g.add_argument("--check", action="store_true", help="the UPDATE_CONFIG_PATHS block equals the derivation")
    g.add_argument("--check-paths", nargs="*", metavar="PATH", help="one edition's list: none box-local, none derived missing")
    g.add_argument("--write", action="store_true", help="rewrite the UPDATE_CONFIG_PATHS block from the derivation")
    g.add_argument("--modes", nargs="*", metavar="PATH", help="the fresh-image mode of each path and its directories (JSON)")
    g.add_argument("--lite-missing", action="store_true", help="files a Lite box reads, touched since the base(s), the frozen Lite list lacks")
    g.add_argument("--units-check", action="store_true", help="Q-UNITS: host files refreshed or named not needed, none touched")
    g.add_argument("--unaccounted", nargs="*", metavar="PATH",
                   help="of the changed, unlisted watched files the guard found: print the ones neither on NOT_ON_BOX nor box-local")
    ap.add_argument("--exact", action="store_true", help="with --check-paths: also refuse a path the derivation does not ship")
    ap.add_argument("--superset", action="store_true", help="with --check-paths: refuse box-local and missing derived paths (the default)")
    ap.add_argument("--box-local-only", action="store_true", help="with --check-paths: only refuse box-local paths")
    args = ap.parse_args(argv)
    root = Path(args.root).resolve()
    if args.list:
        print("\n".join(derived_list(root, args.base_ref)))
    elif args.table:
        for row in table(root, args.base_ref):
            print("\t".join(row))
    elif args.lite_gap:
        add, drop = lite_gap(root, args.base_ref)
        print("\n".join([f"+{p}" for p in add] + [f"-{p}" for p in drop]))
    elif args.modes is not None:
        modes, problems = fresh_modes(root, args.modes)
        for line in problems:
            print(line, file=sys.stderr)
        if problems:
            return 1
        print(json.dumps({k: f"{v:04o}" for k, v in modes.items()}, indent=1, sort_keys=True))
    elif args.lite_missing:
        bases = [b for b in dict.fromkeys([pinned_base(root), args.base_ref]) if b]
        missing = lite_missing(root, bases)
        print("\n".join(missing))
        return 1 if missing else 0
    elif args.units_check:
        problems = units_coverage(root) + not_needed_touched(root, args.base_ref)
        for line in problems:
            print(line, file=sys.stderr)
        return 1 if problems else 0
    elif args.unaccounted is not None:
        missing, local = unaccounted(args.unaccounted)
        for p in local:
            print(f"update_box_local_changed:{p} (changed since the base; {classify(p)[2]}: never in a bundle)", file=sys.stderr)
        print("\n".join(missing))
    elif args.write:
        print("UPDATE_CONFIG_PATHS rewritten" if write_block(root, args.base_ref) else "UPDATE_CONFIG_PATHS already derived")
    else:
        paths = listed(root) if args.check else args.check_paths
        if args.box_local_only:
            problems = [f"update_config_path_box_local:{p} ({classify(p)[2]}: never in a bundle)" for p in paths if box_local(p)]
        else:
            problems = check(root, paths, args.base_ref, exact=args.check or args.exact)
        problems += not_on_box_problems(root, paths)
        for line in problems:
            print(line, file=sys.stderr)
        return 1 if problems else 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
