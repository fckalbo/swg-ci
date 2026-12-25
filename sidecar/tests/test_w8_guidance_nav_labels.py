"""W8-GUIDANCE-NAV-LABELS: page paths in sidecar text match the console menu.

Every " › " path in a sidecar/app string literal (comments and docstrings excluded) must be a path of real
console labels, read from the admin-ui locale files and nav modules, so a renamed menu item fails here.
Old page names fail anywhere, including the bare page word (Health, Santé) and ">" paths (RULING (CTO) W8 SWEEP
EXTENSION). The mail category tags are the console's notification category names
(RULING (CTO) MAIL CATEGORY TAGS). The six W11 s3 directory texts in the admin-ui en locale equal the
sidecar's detail.message.
"""

from __future__ import annotations

import ast
import asyncio
import json
import re
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
APP = REPO / "sidecar" / "app"
ADMIN = REPO / "admin-ui" / "src"
LOCALES = ADMIN / "i18n" / "locales"
NAV = ADMIN / "app" / "nav"

# Rail section label key → the nav modules whose item() rows sit under it (app/nav/index.js).
SECTION_FILES = {
    "nav2.overview": ["overview.js"],
    "nav2.protect": ["protect.js"],
    "nav2.people": ["people.js", "computers.js"],
    "nav2.apps": ["apps.js"],
    "nav2.investigate": ["investigate.js", "dataleaks.js"],
    "nav2.reports": ["reports.js"],
    "nav2.system": ["system.js", "advanced.js"],
}

# The pages sidecar text may name: label keys in order (common nav2.* or system settingsHub.*).
PAGE_PATHS = {
    "service_status": ("common:nav2.system", "common:nav2.status"),
    "certificates": ("common:nav2.system", "common:nav2.certificates"),
    "alerts": ("common:nav2.system", "common:nav2.alerts"),
    "alerts_where": ("common:nav2.system", "common:nav2.alerts", "system:alerts.tabs.where"),
    "settings_email": ("common:nav2.system", "common:nav2.settings", "system:settingsHub.emailTitle"),
    "settings_licence": ("common:nav2.system", "common:nav2.settings", "system:settingsHub.licenceTitle"),
    "directory": ("common:nav2.people", "common:nav2.directoryPlain"),
    "rules": ("common:nav2.protect", "common:nav2.rules"),  # W11 s4 2b rules.more_than_group GUIDANCE
    "file_scanning": ("common:nav2.protect", "common:nav2.fileScan"),
    "network_roles": ("common:nav2.system", "common:nav2.network", "system:network.tabs.overview"),
}

SEP = " › "
OLD_NAMES = [
    re.compile(r"\bHealth ›|› Health\b|System › Health\b"),
    re.compile(r"Santé ›|› Santé\b|Statut des services"),
    re.compile(r"\bIdentity ›|Identité ›"),
    re.compile(r"(?<!System › )\bSettings ›|(?<!Système › )\bParamètres ›"),
    re.compile(r"\bconsole › "),
    # An old arrow path next to a page word (code notes such as "intel → blocky" stay).
    re.compile(r"\b(System|Settings|Health|Billing|Licence|Email|Identity|Système|Paramètres|Santé) → |"
               r" → (System|Settings|Health|Billing|Licence|Email|Identity|Système|Paramètres|Santé)\b"),
    # The old page name as a bare word ("Check Health and…"); "Health checks", "healthy" and /health stay.
    re.compile(r"\bHealth\b(?! checks?\b)|\bSanté\b"),
    # An old ">" path between page words ("Network > Roles and links"); console paths use " › ".
    re.compile(r"\b[A-Z][a-z]{3,}(?: [A-Za-z]+)* > [A-Z][a-z]"),
    # grok w8-sweep-review: the rail item is Alerts, not Notifications; the licence page is a settings hub row.
    re.compile(r"\(Notifications\)|\bLicen[cs]e page\b"),
]


def _load(loc: str, ns: str) -> dict:
    return json.loads((LOCALES / loc / f"{ns}.json").read_text(encoding="utf-8"))


def _label(loc: str, ref: str) -> str | None:
    ns, key = ref.split(":")
    node: object = _load(loc, ns)
    for part in key.split("."):
        node = node.get(part) if isinstance(node, dict) else None
    return node if isinstance(node, str) else None


def _nav_items(files: list[str]) -> set[str]:
    out: set[str] = set()
    for name in files:
        out |= set(re.findall(r"item\(\s*'[^']+',\s*'(nav2\.\w+)'", (NAV / name).read_text(encoding="utf-8")))
    return out


def _hub_rows() -> set[str]:
    text = (ADMIN / "features" / "system" / "settings" / "SettingsHubPage.jsx").read_text(encoding="utf-8")
    return {f"settingsHub.{k}" for k in re.findall(r"to=\"[^\"]+\"\s*\n\s*title=\{t\('settingsHub\.(\w+)'", text)}


def _page_tabs(item: str) -> set[str]:
    """Tabs of a page: Alerts (`alerts.tabs.${id}` for each id in TAB_IDS) and Network (its tab labels)."""
    if item == "nav2.alerts":
        text = (ADMIN / "features" / "system" / "alerts" / "AlertsPage.jsx").read_text(encoding="utf-8")
        ids = re.search(r"const TAB_IDS = \[([^\]]*)\]", text)
        if not ids or "t(`alerts.tabs.${id}`)" not in text:
            return set()
        return {f"alerts.tabs.{i}" for i in re.findall(r"'([\w-]+)'", ids.group(1))}
    if item == "nav2.network":
        text = (ADMIN / "features" / "system" / "network" / "NetworkPage.jsx").read_text(encoding="utf-8")
        return set(re.findall(r"label: t\('(network\.tabs\.\w+)'\)", text))
    return set()


# CTO rulings Q1, Q3, Q4: a text that names a section, row group or button on a page quotes its label
# exactly. Each pin: (sidecar file, the label key, the component that renders it, the page that holds it).
PINS = [
    ("sidecar/app/notifications/inbox.py", "system:mailSettings.chatTitle", "ChatChannels.jsx", "alerts_where",
     "the {label} section on {path}"),
    ("sidecar/app/notifications/inbox.py", "system:mailSettings.snmpTitle", "SnmpTraps.jsx", "alerts_where",
     "the {label} section on {path}"),
    ("sidecar/app/notifications/inbox.py", "system:mailSettings.m365Title", "M365Sync.jsx", "settings_email",
     "the {label} section on {path}"),
    ("sidecar/app/notifications/inbox.py", "system:healthPage.selfTestRun", "HealthPage.jsx", "service_status",
     "Open {path}, choose {label} under Self-test"),
    ("sidecar/app/error_codes/catalog.py", "system:healthPage.group.filtering.title", "healthPlainGroups.js",
     "service_status", "see {label} on {path}"),
    # RULING (CTO) W8 SWEEP EXTENSION: rows, the audit button and the Internet check panel, by their labels.
    ("sidecar/app/notifications/inbox.py", "system:healthPage.components.triton", "healthComponentLabel.js",
     "service_status", "Open {path}: the {label} row says why"),
    ("sidecar/app/notifications/inbox.py", "system:healthPage.components.directory", "healthComponentLabel.js",
     "service_status", "{page} shows the {label} row"),
    ("sidecar/app/notifications/inbox.py", "system:healthPage.components.alerts_notify_path",
     "healthComponentLabel.js", "service_status", "Open {path}: the {label} row gives the reason"),
    ("sidecar/app/notifications/inbox.py", "system:healthPage.auditTrail.ackButton", "HealthPage.jsx",
     "service_status", 'On {path}, a superadmin reviews the unfinished changes and confirms \\"{label}\\"'),
    ("sidecar/app/notifications/inbox.py", "system:networkInternetCheck.title", "InternetCheckPanel.jsx",
     "network_roles", "on {path}, under {label}"),
    ("sidecar/app/notifications/inbox.py", "system:billing.clockResetButton", "LicencePanel.jsx",
     "settings_licence", "on {path} with {label}"),
    ("sidecar/app/selftest/probe.py", "system:billing.clockResetButton", "LicencePanel.jsx",
     "settings_licence", "on {path} with {label}"),
]
# Which page file renders each component above (the pin fails if the section moves to another page).
RENDERED_BY = {
    "ChatChannels.jsx": "features/system/alerts/WhereTheyGoPanel.jsx",
    "SnmpTraps.jsx": "features/system/alerts/WhereTheyGoPanel.jsx",
    "M365Sync.jsx": "features/system/settings/EmailPanel.jsx",
    "HealthPage.jsx": "features/system/health/HealthPage.jsx",
    "healthPlainGroups.js": "features/system/lib/healthPlainGroups.js",
    "healthComponentLabel.js": "features/system/lib/healthPlainGroups.js",
    "InternetCheckPanel.jsx": "features/system/network/NetworkPage.jsx",
    "LicencePanel.jsx": "features/system/settings/LicencePage.jsx",
}
# Where a pinned component's own file lives, when it is not under features/system/settings.
COMPONENT_DIR = {"InternetCheckPanel.jsx": "features/network"}


def rail_problems(segments: tuple[str, ...]) -> list[str]:
    """A path starts at a rail section, then an item of it, then (optionally) a settings hub row."""
    first, second = segments[0].split(":")[1], segments[1].split(":")[1]
    if first not in SECTION_FILES:
        return [f"{first} is not a rail section"]
    if second not in _nav_items(SECTION_FILES[first]):
        return [f"{second} is not an item of {first}"]
    if len(segments) == 3:
        third = segments[2].split(":")[1]
        if second == "nav2.settings":
            if third not in _hub_rows():
                return [f"{segments[2]} is not a settings hub row"]
        elif third not in _page_tabs(second):
            return [f"{segments[2]} is neither a settings hub row nor a tab"]
    if len(segments) > 3:
        return ["more than three segments"]
    return []


def allowed_paths(loc: str) -> list[str]:
    out = []
    for segs in PAGE_PATHS.values():
        labels = [_label(loc, s) for s in segs]
        assert all(labels), (loc, segs)
        out.append(SEP.join(labels))  # type: ignore[arg-type]
    return sorted(out, key=len, reverse=True)


def path_problems(text: str, paths: list[str]) -> list[str]:
    """Every " › " must sit inside one of the allowed paths; old names fail."""
    out = [f"old name {p.pattern!r}" for p in OLD_NAMES if p.search(text)]
    covered: set[int] = set()
    for path in paths:
        start = text.find(path)
        while start != -1:
            covered.update(range(start, start + len(path)))
            start = text.find(path, start + 1)
    for m in re.finditer(re.escape(SEP), text):
        if m.start() not in covered:
            out.append(f"unknown page path near {text[max(0, m.start() - 30):m.end() + 30]!r}")
    return out


def _literals() -> list[tuple[str, int, str]]:
    found = []
    for path in sorted(APP.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        docs = set()
        for node in ast.walk(tree):
            if isinstance(node, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and node.body:
                first = node.body[0]
                if isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant):
                    docs.add(id(first.value))
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in docs:
                found.append((str(path.relative_to(REPO)), node.lineno, node.value))
    return found


ALL_PATHS = allowed_paths("en-US") + allowed_paths("fr-FR")


def test_reads_the_console_menu() -> None:
    assert {p.name for p in NAV.glob("*.js") if ".test." not in p.name} - {"index.js", "item.js"} == {
        f for files in SECTION_FILES.values() for f in files
    }
    assert "System › Service status" in ALL_PATHS and "Système › État des services" in ALL_PATHS
    assert "System › Settings › Licence and billing" in ALL_PATHS
    assert len(_literals()) > 1000


@pytest.mark.parametrize("name", sorted(PAGE_PATHS))
def test_each_allowed_path_is_a_rail_path(name: str) -> None:
    assert rail_problems(PAGE_PATHS[name]) == []


def test_every_sidecar_page_path_is_a_console_path() -> None:
    problems = [f"{f}:{ln}: {p}" for f, ln, text in _literals() for p in path_problems(text, ALL_PATHS)]
    assert problems == []


def test_catalog_uses_each_language_s_own_labels() -> None:
    from sidecar.app.error_codes.catalog import all_entries

    en, fr = allowed_paths("en-US"), allowed_paths("fr-FR")
    for entry in all_entries():
        for field, mine, other in (("what_to_check_en", en, fr), ("what_to_check_fr", fr, en)):
            text = getattr(entry, field) or ""
            assert path_problems(text, mine) == [], (entry.code, field)
            assert not any(p in text for p in other if p not in mine), (entry.code, field)


def test_the_check_fails_on_old_or_unknown_paths() -> None:
    assert path_problems("Check System › Service status.", ALL_PATHS) == []
    assert path_problems("Open Protect web › Rules and check that this person needs it.", ALL_PATHS) == []
    assert path_problems("Vérifiez Système › État des services.", ALL_PATHS) == []
    assert path_problems("Check System › Health.", ALL_PATHS)
    assert path_problems("Open Health › Self-test.", ALL_PATHS)
    assert path_problems("Vérifiez Statut des services.", ALL_PATHS)
    assert path_problems("Check Settings › Email.", ALL_PATHS)
    assert path_problems("Check System › Settings › Email › Chat channels.", ALL_PATHS)
    assert path_problems("Open the Amastan console › Notifications.", ALL_PATHS)
    assert path_problems("Open System › Integrations.", ALL_PATHS)
    assert path_problems("Contact your IT administrator (Settings → Billing).", ALL_PATHS)
    assert path_problems("intel → blocky refresh failed", ALL_PATHS) == []
    # RULING (CTO) W8 SWEEP EXTENSION: the bare page word and ">" paths fail; other uses of the word stay.
    assert path_problems("Check Health and the envoy container logs.", ALL_PATHS)
    assert path_problems("Open Health: the AI row says why.", ALL_PATHS)
    assert path_problems("Health shows the clock.", ALL_PATHS)
    assert path_problems("Vérifiez la page Santé.", ALL_PATHS)
    assert path_problems("a superadmin can change them on Network > Roles and links > Internet check.", ALL_PATHS)
    assert path_problems("switches scanning on in Protect > File scanning.", ALL_PATHS)
    assert path_problems("Health checks are not blocked; NoHealthySidecar; GET /health; healthy.", ALL_PATHS) == []
    assert path_problems("If a > B then stop.", ALL_PATHS) == []
    assert path_problems("change them on System › Network › Roles and links, under Internet check.", ALL_PATHS) == []
    assert path_problems("switches scanning on in Protect web › File scanning.", ALL_PATHS) == []
    assert path_problems("alerts show in the Admin UI (Notifications)", ALL_PATHS)
    assert path_problems("a superadmin gives the time back: Licence page, Reset licence clock", ALL_PATHS)
    assert path_problems("the console (License page)", ALL_PATHS)
    assert path_problems("alerts show in the console (System › Alerts)", ALL_PATHS) == []
    assert path_problems("Notifications are sent by e-mail.", ALL_PATHS) == []
    assert rail_problems(("common:nav2.system", "common:nav2.admins")) == ["nav2.admins is not an item of nav2.system"]
    assert rail_problems(("common:nav2.people", "common:nav2.directoryPlain", "system:settingsHub.emailTitle"))


@pytest.mark.parametrize("pin", PINS, ids=[p[1] for p in PINS])
def test_named_sections_rows_and_buttons_are_quoted_exactly(pin) -> None:
    file, ref, component, page, template = pin
    label = _label("en-US", ref)
    assert label, ref
    owner = (ADMIN / RENDERED_BY[component]).read_text(encoding="utf-8")
    if component.endswith(".jsx") and component != "HealthPage.jsx":
        assert f"<{component[:-4]}" in owner, f"{component} is not on {RENDERED_BY[component]}"
        comp = next((ADMIN / COMPONENT_DIR.get(component, "features/system/settings")).glob(component))
        assert f"t('{ref.split(':')[1]}'" in comp.read_text(encoding="utf-8"), ref
    elif component == "HealthPage.jsx":
        assert f"t('{ref.split(':')[1]}')" in owner, ref
    elif component == "healthComponentLabel.js":
        # A row: its component id is in a Service status group, and the row label is read by that id.
        row_id = ref.rsplit(".", 1)[1]
        assert f"'{row_id}'," in owner, f"{row_id} is in no Service status group"
        labeler = (ADMIN / "features" / "system" / "lib" / component).read_text(encoding="utf-8")
        assert "t(`healthPage.components.${labelId}`" in labeler, "rows are no longer labelled by id"
    else:
        assert "id: 'filtering'" in owner, "the Filtering path group is gone"
    path = SEP.join(_label("en-US", s) for s in PAGE_PATHS[page])  # type: ignore[misc]
    want = template.format(label=label, path=path, page=_label("en-US", PAGE_PATHS[page][-1]))
    assert want in (REPO / file).read_text(encoding="utf-8"), want


def test_the_mail_footer_names_the_alerts_page() -> None:
    from sidecar.app.notifications import dispatch

    assert dispatch._TXT["en"]["console"] == "Open the Amastan console: System › Alerts."
    assert dispatch._TXT["fr"]["console"] == "Ouvrez la console Amastan : Système › Alertes."
    assert dispatch._TXT["en"]["console_url"].endswith("/notifications")  # the URL redirects to /alerts


def test_the_block_page_names_no_console_page() -> None:
    text = (APP / "block_page.py").read_text(encoding="utf-8")
    assert "Contact your IT administrator to activate a valid license.</li>" in text
    assert "Billing" not in text


def test_mail_category_tags_are_the_console_category_names() -> None:
    from sidecar.app.notifications import dispatch

    for lang, loc in (("en", "en-US"), ("fr", "fr-FR")):
        assert dispatch._LABEL[lang] == _load(loc, "overview")["notifPrefs"]["cat"], lang
    # The console carries the names twice (overview and system notifPrefs); FINDING W8-AR-SECURITY-CAT.
    for loc in ("en-US", "fr-FR", "ar-SA"):
        assert _load(loc, "system")["notifPrefs"]["cat"] == _load(loc, "overview")["notifPrefs"]["cat"], loc


def test_directory_error_texts_match_the_console() -> None:
    from sidecar.app.directory_sync import service, store

    people = _load("en-US", "people")["identity"]["import"]["errors"]
    assert service.policy_unreadable_error(store.PolicyUnreadable("x")).detail["message"] == people["policyUnreadable"]
    assert service._policy_not_saved(store.PolicyNotSaved("x")).detail["message"] == people["policyNotSaved"]
    for saved, key in ((False, "snapshotNotSaved"), (True, "snapshotNotSavedSettingsSaved")):
        exc = asyncio.run(service._fail_snapshot(store.SnapshotNotSaved("x"), dry_run=True, settings_saved=saved))
        assert exc.detail["settings_saved"] is saved
        assert exc.detail["message"] == people[key], key
    rollout = _load("en-US", "computers")["rollout"]["directoryPolicyUnreadable"]
    assert rollout.startswith(people["policyUnreadable"].split(" Check")[0])
