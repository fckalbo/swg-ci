#!/usr/bin/env python3
"""Generate SYSTEM-FUNCTION-INDEX.md for AI-SWG on the appliance repo."""
from __future__ import annotations

import ast
import json
import re
import subprocess
import urllib.request
from collections import defaultdict
from pathlib import Path

REPO = Path("/home/swg/swg-project")
OUT = REPO / "docs" / "SYSTEM-FUNCTION-INDEX.md"
AUDIT_COPY = REPO / "docs" / "audits" / "full-system-2026-08-07" / "SYSTEM-FUNCTION-INDEX.md"


def module_doc(path: Path) -> str:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
        doc = ast.get_docstring(ast.parse(text)) or ""
        return doc.strip().split("\n")[0].strip()
    except Exception:
        return ""


def public_funcs(path: Path) -> list[tuple[str, int, str]]:
    out: list[tuple[str, int, str]] = []
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
        tree = ast.parse(text)
    except Exception:
        return out
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if node.name.startswith("_"):
                continue
            d = ast.get_docstring(node) or ""
            out.append((node.name, node.lineno, d.strip().split("\n")[0][:140]))
        elif isinstance(node, ast.ClassDef):
            for item in node.body:
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    if item.name.startswith("_") and item.name != "__init__":
                        continue
                    d = ast.get_docstring(item) or ""
                    out.append(
                        (
                            f"{node.name}.{item.name}",
                            item.lineno,
                            d.strip().split("\n")[0][:140],
                        )
                    )
    return out


def openapi_paths() -> list[tuple[str, str, str]]:
    try:
        with urllib.request.urlopen("http://127.0.0.1:8010/openapi.json", timeout=5) as r:
            data = json.load(r)
    except Exception:
        return []
    rows = []
    for path, methods in sorted(data.get("paths", {}).items()):
        for method, meta in sorted(methods.items()):
            if method.startswith("x-") or not isinstance(meta, dict):
                continue
            summ = meta.get("summary") or meta.get("operationId") or ""
            rows.append((method.upper(), path, summ))
    return rows


def ui_pages() -> list[str]:
    pages = REPO / "admin-ui" / "src" / "pages"
    if not pages.is_dir():
        return []
    return sorted(p.name for p in pages.iterdir() if p.suffix in {".jsx", ".tsx", ".js"})


def ui_routes() -> list[str]:
    src = REPO / "admin-ui" / "src"
    found = []
    for p in list(src.rglob("*.jsx")) + list(src.rglob("*.tsx")) + list(src.rglob("*.js")):
        text = p.read_text(encoding="utf-8", errors="replace")
        for i, line in enumerate(text.splitlines(), 1):
            if re.search(r"""path\s*[:=]\s*['\"]""", line):
                found.append(f"{p.relative_to(REPO)}:{i}: `{line.strip()[:140]}`")
    return found[:120]


def wasm_funcs() -> list[tuple[str, int, str]]:
    lib = REPO / "my-wasm-filter" / "src" / "lib.rs"
    if not lib.exists():
        return []
    rows = []
    for i, line in enumerate(lib.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
        m = re.match(r"\s*(?:pub\s+)?fn\s+([A-Za-z0-9_]+)", line)
        if m:
            rows.append((m.group(1), i, ""))
    return rows


DOMAIN_HINTS = [
    ("Classify / policy engine", r"classifier|policy/|whitelist|blocklist|channel|redaction"),
    ("Edge policy / WASM bridge", r"edge_policy"),
    ("Appeals", r"appeal"),
    ("Auth / sessions / JWT", r"auth|jwt|admin_session|admin_identity|blocking_crypto"),
    ("Admin block/whitelist/overrides", r"^sidecar/app/admin\.py|admin_whitelist|admin_wildcards"),
    ("Network / DNS / host", r"admin_network|traffic_host"),
    ("Identity / LDAP / directory", r"keycloak|directory|ldap"),
    ("Email", r"admin_email|email"),
    ("DLP", r"dlp"),
    ("Pilot / endpoints / agent", r"pilot"),
    ("Licensing", r"licens"),
    ("Integrations / export", r"integrations"),
    ("Logs / search / backup", r"logs_api|search_api|backup"),
    ("Dashboard metrics", r"dashboard"),
    ("Models / ML ops", r"admin_models|models"),
    ("Scripts / ops API", r"admin_scripts|admin_ops"),
    ("Audit chain", r"audit_chain"),
    ("Database / Redis", r"database|redis_"),
    ("Shadow IT / categories", r"shadow_it|categories"),
    ("User preferences", r"user_prefs"),
    ("Main / lifespan / health", r"main\.py|config\.py|async_runtime|tracing|gunicorn"),
]


def domain_for(path: str) -> str:
    for name, pat in DOMAIN_HINTS:
        if re.search(pat, path):
            return name
    return "Other sidecar modules"


def main() -> None:
    app = REPO / "sidecar" / "app"
    modules = []
    for p in sorted(app.rglob("*.py")):
        if p.name == "__init__.py" or "__pycache__" in str(p):
            continue
        rel = str(p.relative_to(REPO))
        modules.append((rel, module_doc(p), public_funcs(p)))

    by_domain: dict[str, list] = defaultdict(list)
    for rel, doc, funcs in modules:
        by_domain[domain_for(rel)].append((rel, doc, funcs))

    api = openapi_paths()
    pages = ui_pages()
    routes = ui_routes()
    wasm = wasm_funcs()

    # host-agent
    ha_funcs = []
    for p in sorted((REPO / "host-agent").rglob("*.py")):
        if "__pycache__" in str(p) or "tests" in p.parts:
            continue
        for name, line, doc in public_funcs(p):
            ha_funcs.append((str(p.relative_to(REPO)), name, line, doc))

    # CLI / scripts inventory (top-level names only)
    scripts_appliance = sorted((REPO / "scripts" / "appliance").glob("*.sh"))
    scripts_ops = sorted((REPO / "scripts" / "ops").glob("*")) if (REPO / "scripts" / "ops").exists() else []
    scripts_id = sorted((REPO / "scripts" / "identity").glob("*")) if (REPO / "scripts" / "identity").exists() else []

    lines: list[str] = []
    lines.append("# System Function Index — AI-SWG / Amastan")
    lines.append("")
    lines.append("**Generated:** 2026-08-07 on lab appliance `/home/swg/swg-project`")
    lines.append("**Purpose:** Find each major system function, where it lives, and what it does.")
    lines.append("")
    lines.append("This is a **capability + entrypoint index**, not a dump of every private helper.")
    lines.append(f"Sidecar public callables scanned: **{sum(len(f) for _,_,f in modules)}** across **{len(modules)}** modules.")
    lines.append(f"Live OpenAPI operations: **{len(api)}**.")
    lines.append("")
    lines.append("Quick jumps: [By domain](#1-functions-by-domain) · [HTTP API](#2-http-api-openapi) · [Admin UI](#3-admin-ui) · [Edge WASM](#4-edge-wasm-filter) · [Host agent](#5-host-agent) · [CLI / scripts](#6-cli--ops-scripts) · [Runtime services](#7-runtime-services-compose) · [Module appendix](#8-sidecar-module-appendix)")
    lines.append("")
    lines.append("---")
    lines.append("")
    lines.append("## How to use this file")
    lines.append("")
    lines.append("| If you want… | Go to… |")
    lines.append("|--------------|--------|")
    lines.append("| “Where is blocklist add?” | §2 HTTP API + §1 Admin block/whitelist |")
    lines.append("| “Where does proxy decide allow/block?” | §4 Edge WASM + §1 Classify / edge policy |")
    lines.append("| “Where is the Admin screen?” | §3 Admin UI |")
    lines.append("| “What script deploys the lab?” | §6 CLI / ops scripts |")
    lines.append("| Exact Python symbol | §8 appendix (file → functions) |")
    lines.append("")
    lines.append("---")
    lines.append("")
    lines.append("## 1. Functions by domain")
    lines.append("")

    # Curated high-value map first
    curated = [
        ("Health check", "GET /health", "sidecar/app/main.py", "Liveness for load balancers / QA"),
        ("Classify URL/content", "POST /classify, /classify/fast", "sidecar/app/classifier_routes.py → classifier*.py, policy/", "Core SWG verdict path used by Envoy WASM"),
        ("Edge policy rebuild/status", "GET/POST /admin/edge-policy/*", "sidecar/app/edge_policy/", "Build bloom/exact snapshots for WASM"),
        ("Edge policy bundle fetch", "GET /edge-policy/bundle", "sidecar/app/edge_policy/bundle_route.py", "WASM root fetches policy bundle"),
        ("Block page + appeal submit", "POST /appeal", "sidecar/app/appeals.py + block_page_i18n.py", "User exception request from block HTML"),
        ("Admin appeals queue", "GET/POST /admin/appeals*", "sidecar/app/admin_appeals.py", "Approve/deny appeals"),
        ("Blocklist CRUD / feeds", "/admin/blocklist*", "sidecar/app/admin.py", "Manual + feed/Tranco blocklist ops"),
        ("Whitelist CRUD", "/admin/whitelist*", "sidecar/app/admin_whitelist.py", "Allowlist management"),
        ("Wildcards suggestions", "/admin/wildcards*", "sidecar/app/admin_wildcards.py", "Wildcard policy workflow"),
        ("Categories", "/admin/categories*", "sidecar/app/routes/categories.py", "Category→domain policy"),
        ("Auth login (UI session)", "POST /api/auth/login", "sidecar/app/routers/auth.py + auth_login.py", "Admin UI login"),
        ("JWT / admin identity", "Depends on routes", "sidecar/app/auth.py, jwt_tokens.py, admin_identity.py", "Bearer/Basic + RBAC"),
        ("Audit log + chain verify", "/admin/audit*", "sidecar/app/admin.py + audit_chain.py", "Tamper-evident audit listing/verify"),
        ("Directory users/computers", "/admin/directory/*", "admin_directory_*.py", "LDAP directory sync views"),
        ("Keycloak LDAP federation", "/admin/identity/ldap*", "admin_keycloak_ldap.py", "IdP LDAP config/test"),
        ("Network / DNS / SNI bypass", "/admin/network/*", "admin_network*.py + host-agent", "Appliance networking controls"),
        ("Email security config", "/admin/email/*", "admin_email.py + ingesters/", "Email path configuration/status"),
        ("DLP rules/events/classify", "/api/v1/admin/dlp/* + /dlp/tap/*", "routes/dlp*.py, dlp_tap_routes.py", "Data-loss prevention"),
        ("Pilot device enroll", "/pilot/* + /admin/endpoints/*", "sidecar/app/pilot/", "Endpoint agent lifecycle"),
        ("Windows agent package", "/admin/endpoints/windows-agent*", "pilot/admin_routes.py + dist/SWG-Agent-Windows", "Agent download for clients"),
        ("License activate/status", "/admin/license/*", "sidecar/app/licensing/", "Entitlement gate"),
        ("Integrations / support bundle", "/admin/integrations/*", "sidecar/app/integrations/", "Log export + diagnostics"),
        ("Logs query/export", "/api/logs/*", "sidecar/app/logs_api.py", "Loki-backed log console API"),
        ("Backup/restore", "/api/backup*", "sidecar/app/backup_api.py", "Config/data backup APIs"),
        ("Dashboard metrics", "/api/dashboard/*", "dashboard metrics router module", "Admin home charts/KPIs"),
        ("Global search", "GET /api/search", "sidecar/app/search_api.py", "Admin omnisearch"),
        ("Models import/reload", "/admin/models/*", "admin_models_api.py", "ML model lifecycle"),
        ("Ops scripts runner", "/admin/scripts/*", "admin_scripts_api / admin_scripts", "Run registered maintenance scripts"),
        ("Shadow IT ledger", "/admin/shadow-it/ledger", "routes/shadow_it.py", "Discovered unsanctioned services"),
        ("Fail-open / degrade policy", "tenant config + classify degrade", "classifier_io.py, policy/tenant_config.py, channel.py", "Allow vs block when deps fail"),
        ("Circuit breaker", "internal", "sidecar/circuit_breaker.py + redis_call.py", "Protect Redis/downstream calls"),
        ("Rate limiting", "internal", "redis_rate_limit.py", "Abuse / appeal / API limits"),
        ("PII redaction", "internal", "redaction.py, pii_redactor.py", "Log/content scrubbing"),
        ("Prometheus metrics", "GET /metrics", "main.py + async_runtime helpers", "Scraped by Prometheus (auth required)"),
        ("WASM allow/block decision", "Envoy filter path", "my-wasm-filter/src/lib.rs", "L1 policy + L2 sidecar classify"),
        ("HAProxy L4 entry", ":80/:443", "config/haproxy.cfg (canonical)", "LB to envoy-a/b"),
        ("Envoy proxy config", "envoy-a/b containers", "config/generated/envoy-a.yaml, config/dynamic/", "Listeners, clusters, WASM plugin"),
        ("Lab deploy", "CLI", "scripts/appliance/deploy-lab-appliance-ha.sh", "Build/start HA lab stack"),
        ("Lab QA gate", "CLI", "scripts/appliance/run-lab-qa-manifest.sh", "Long scenario suite"),
        ("Mint test JWTs", "CLI", "scripts/identity/generate_jwt.py", "Admin/classify/auditor tokens"),
        ("Pilot client CLI", "CLI", "bin/pilot-connect", "enroll/heartbeat/PAC/CA"),
        ("Host netplan agent", "host service", "host-agent/swg_host_agent/", "Apply appliance network desired state"),
        ("Keycloak IdP", "service :8090", "compose keycloak service", "Admin/user identity provider"),
        ("Admin console UI", "service :8080", "admin-ui/", "Operator SPA (Amastan)"),
        ("RBI (Goblin)", "service :3000/:4443", "compose goblin", "Remote browser isolation"),
        ("Observability", "Prom/Graf/Loki/Tempo", "monitoring/ + compose", "Metrics, logs, traces, alerts"),
    ]

    lines.append("### 1.1 Capability map (start here)")
    lines.append("")
    lines.append("| Function | How you invoke it | Where to find it | What it does |")
    lines.append("|----------|-------------------|------------------|--------------|")
    for fn, invoke, where, does in curated:
        lines.append(f"| {fn} | `{invoke}` | `{where}` | {does} |")
    lines.append("")

    lines.append("### 1.2 Sidecar modules grouped by domain")
    lines.append("")
    for domain in sorted(by_domain.keys()):
        lines.append(f"#### {domain}")
        lines.append("")
        lines.append("| Module | Role (docstring / inferred) | Key public symbols |")
        lines.append("|--------|-----------------------------|--------------------|")
        for rel, doc, funcs in by_domain[domain]:
            role = doc or "_(no module docstring)_"
            keys = ", ".join(f"`{n}`" for n, _, _ in funcs[:8]) or "—"
            if len(funcs) > 8:
                keys += f" … (+{len(funcs)-8})"
            lines.append(f"| `{rel}` | {role} | {keys} |")
        lines.append("")

    lines.append("---")
    lines.append("")
    lines.append("## 2. HTTP API (OpenAPI)")
    lines.append("")
    lines.append("Source of truth while stack is up: `http://127.0.0.1:8010/openapi.json` · Swagger UI usually `/docs`.")
    lines.append("")
    lines.append("| Method | Path | Summary |")
    lines.append("|--------|------|---------|")
    for method, path, summ in api:
        lines.append(f"| `{method}` | `{path}` | {summ} |")
    if not api:
        lines.append("| _(unavailable)_ | | Stack health/OpenAPI not reachable at generation time |")
    lines.append("")
    lines.append("Router registration lives in `sidecar/app/main.py` (`app.include_router(...)`).")
    lines.append("")

    lines.append("---")
    lines.append("")
    lines.append("## 3. Admin UI")
    lines.append("")
    lines.append("Package: `admin-ui/` · Pages: `admin-ui/src/pages/`")
    lines.append("")
    lines.append("| Page file | Typical function |")
    lines.append("|-----------|------------------|")
    page_roles = {
        "Login.jsx": "Operator login",
        "Dashboard.jsx": "Home KPIs / posture",
        "Policies.jsx": "Policy management",
        "Categories.jsx": "Category lists",
        "WhitelistTools.jsx": "Allowlist tools",
        "Wildcards.jsx": "Wildcard suggestions",
        "Appeals.jsx": "Appeal queue",
        "Audit.jsx": "Audit log viewer",
        "Traffic.jsx": "Traffic inspection",
        "TestUrl.jsx": "URL classification test",
        "Identity.jsx": "Identity settings",
        "LdapFederation.jsx": "LDAP federation",
        "DirectoryUsers.jsx": "Directory users",
        "Endpoints.jsx": "Pilot endpoints",
        "WindowsAgent.jsx": "Windows agent download/docs",
        "EmailSecurity.jsx": "Email security",
        "DnsResolvers.jsx": "DNS resolver config",
        "SniBypass.jsx": "SNI bypass exceptions",
        "Integrations.jsx": "SIEM/export integrations",
        "Logs.jsx": "Log explorer",
        "Backup.jsx": "Backup/restore",
        "Health.jsx": "System health",
        "Settings.jsx": "System settings",
        "Preferences.jsx": "User preferences",
        "Scripts.jsx": "Run ops scripts",
        "ShadowIt.jsx": "Shadow IT ledger",
        "SecurityActivity.jsx": "Security activity feed",
        "Compliance.jsx": "Compliance views / DLP",
        "Billing.jsx": "License/billing",
        "Onboarding.jsx": "First-run wizard",
        "Admin.jsx": "Admin shell / users",
        "NotFound.jsx": "404",
    }
    for page in pages:
        lines.append(f"| `{page}` | {page_roles.get(page, 'Admin UI screen')} |")
    lines.append("")
    if routes:
        lines.append("### Route declarations (extracted)")
        lines.append("")
        for r in routes:
            lines.append(f"- {r}")
        lines.append("")

    lines.append("---")
    lines.append("")
    lines.append("## 4. Edge WASM filter")
    lines.append("")
    lines.append("Crate: `my-wasm-filter/` · Entrypoint: `my-wasm-filter/src/lib.rs`")
    lines.append("Supporting: `policy_snapshot.rs`, `tap_content.rs`, `verdict_cache.rs`")
    lines.append("")
    lines.append("| Function | File:line | Role |")
    lines.append("|----------|-----------|------|")
    role_map = {
        "_start": "WASM start hook",
        "on_configure": "Load plugin config",
        "on_tick": "Periodic tasks / bundle refresh",
        "create_http_context": "Per-request filter context",
        "dispatch_policy_bundle_fetch": "Pull edge policy bundle",
        "apply_fetched_bundle": "Install policy snapshot",
        "apply_classify_verdict": "Apply sidecar classify result",
        "send_block_response": "Emit block HTML",
        "dispatch_sidecar_post": "Call sidecar classify",
        "dispatch_dlp_tap_call": "Send upload tap to DLP",
        "should_tap_upload": "Decide body tap",
        "host_fronting_mismatch": "SNI/Host anti-fronting check",
        "on_degraded_allow": "Fail-open path",
        "on_degraded_block": "Fail-closed path",
        "handle_sidecar_failure": "Sidecar error handling",
    }
    for name, line, _ in wasm:
        if name.startswith("record_") or name in {"define_counter", "increment_counter"}:
            continue
        lines.append(
            f"| `{name}` | `my-wasm-filter/src/lib.rs:{line}` | {role_map.get(name, 'Filter helper')} |"
        )
    lines.append("")

    lines.append("---")
    lines.append("")
    lines.append("## 5. Host agent")
    lines.append("")
    lines.append("Package: `host-agent/swg_host_agent/` — applies appliance network desired state (netplan).")
    lines.append("")
    lines.append("| Symbol | Location | What it does |")
    lines.append("|--------|----------|--------------|")
    for rel, name, line, doc in ha_funcs:
        lines.append(f"| `{name}` | `{rel}:{line}` | {doc or '—'} |")
    if not ha_funcs:
        lines.append("| — | `host-agent/` | See package README |")
    lines.append("")

    lines.append("---")
    lines.append("")
    lines.append("## 6. CLI / ops scripts")
    lines.append("")
    lines.append("### Primary CLIs")
    lines.append("")
    lines.append("| Tool | Path | Functions |")
    lines.append("|------|------|-----------|")
    lines.append("| pilot-connect | `bin/pilot-connect` | `enroll`, `heartbeat`, `status`, `install-ca`, `fetch-pac`, `tray` |")
    lines.append("| generate_jwt | `scripts/identity/generate_jwt.py` | Mint RS256 JWTs for admin/classify/auditor |")
    lines.append("| deploy HA | `scripts/appliance/deploy-lab-appliance-ha.sh` | Build/start lab HA compose profiles |")
    lines.append("| lab QA | `scripts/appliance/run-lab-qa-manifest.sh` | Run LAB-QA-MANIFEST scenarios |")
    lines.append("| audit smokes | `tests/audit-rebuild/` | Live contract tests (health/auth/proxy/block) |")
    lines.append("")
    lines.append(f"### `scripts/appliance/` ({len(scripts_appliance)} shell scripts)")
    lines.append("")
    for p in scripts_appliance:
        # first comment line as hint
        hint = ""
        try:
            for line in p.read_text(encoding="utf-8", errors="replace").splitlines()[:15]:
                if line.startswith("#") and "!" not in line[:2]:
                    hint = line.lstrip("# ").strip()
                    if hint:
                        break
        except Exception:
            pass
        lines.append(f"- `{p.relative_to(REPO)}` — {hint or 'appliance ops script'}")
    lines.append("")
    if scripts_ops:
        lines.append("### `scripts/ops/`")
        lines.append("")
        for p in scripts_ops:
            if p.is_file():
                lines.append(f"- `{p.relative_to(REPO)}`")
        lines.append("")
    if scripts_id:
        lines.append("### `scripts/identity/`")
        lines.append("")
        for p in scripts_id:
            if p.is_file():
                lines.append(f"- `{p.relative_to(REPO)}`")
        lines.append("")

    lines.append("---")
    lines.append("")
    lines.append("## 7. Runtime services (compose)")
    lines.append("")
    lines.append("| Service (container name pattern) | Function |")
    lines.append("|----------------------------------|----------|")
    svc = [
        ("haproxy", "L4 front door :80/:443 → Envoy"),
        ("envoy-a / envoy-b", "L7 proxy + WASM filter"),
        ("sidecar-a", "Admin API + classify (published :8010)"),
        ("sidecar-b/c/d", "Classify HA workers"),
        ("admin-ui", "Operator console :8080"),
        ("keycloak", "OIDC/IdP :8090"),
        ("mongo-rs-*", "Primary datastore replica set"),
        ("redis-master/replica/sentinel*", "Cache, coalesce, rate limits, tenant flags"),
        ("minio", "Object storage"),
        ("milvus + etcd", "Vector index"),
        ("triton", "ML inference"),
        ("cert-rotator", "Certificate rotation/metrics"),
        ("prometheus_ha / grafana_ha / alertmanager", "Metrics & alerting"),
        ("loki / promtail / tempo / otel-collector", "Logs & traces"),
        ("goblin", "Remote browser isolation"),
        ("email-ingester / mail-processing-sidecar", "Email pipeline"),
        ("swg-lab-share", "Samba lab share"),
    ]
    for name, does in svc:
        lines.append(f"| `{name}` | {does} |")
    lines.append("")
    lines.append("Compose entry: `docker-compose.yml` + `docker-compose.lab-appliance.yml` (+ overlays in deploy script).")
    lines.append("")

    lines.append("---")
    lines.append("")
    lines.append("## 8. Sidecar module appendix")
    lines.append("")
    lines.append("Public top-level / class methods per file (private `_helpers` omitted).")
    lines.append("")
    for rel, doc, funcs in modules:
        lines.append(f"### `{rel}`")
        if doc:
            lines.append("")
            lines.append(f"> {doc}")
        lines.append("")
        if not funcs:
            lines.append("_No public top-level functions scanned._")
            lines.append("")
            continue
        lines.append("| Function | Line | Description |")
        lines.append("|----------|------|-------------|")
        for name, line, d in funcs:
            lines.append(f"| `{name}` | {line} | {d or '—'} |")
        lines.append("")

    lines.append("---")
    lines.append("")
    lines.append("## 9. Related docs")
    lines.append("")
    lines.append("- Full audit pack: `docs/audits/full-system-2026-08-07/`")
    lines.append("- User manual: `docs/audits/full-system-2026-08-07/manuals/USER-MANUAL.md`")
    lines.append("- Admin manual: `docs/audits/full-system-2026-08-07/manuals/ADMIN-MANUAL.md`")
    lines.append("- Access/setup (laptop pack): Desktop `Fable/ACCESS-AND-SETUP.md`")
    lines.append("")
    lines.append("_Regenerate on appliance: `python3 /tmp/gen_function_index.py` (or re-run the generator checked into scripts if added)._")
    lines.append("")

    text = "\n".join(lines)
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(text, encoding="utf-8")
    AUDIT_COPY.parent.mkdir(parents=True, exist_ok=True)
    AUDIT_COPY.write_text(text, encoding="utf-8")
    print(f"Wrote {OUT} ({len(text)} bytes, {text.count(chr(10))} lines)")
    print(f"Wrote {AUDIT_COPY}")


if __name__ == "__main__":
    main()
