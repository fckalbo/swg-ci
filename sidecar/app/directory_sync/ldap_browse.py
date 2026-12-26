"""LDAP OU browse and selected-DN inventory (bind reused from federation)."""

from __future__ import annotations

import logging
import time
import uuid
from typing import Any

from ..ldap_connect import ldap_server, open_ldap
from .models import MEMBER_CAP, DirectoryGroupRecord, InventoryRecord, OuNode

logger = logging.getLogger(__name__)

_KEEP_CONTAINERS = frozenset({"CN=USERS", "CN=COMPUTERS"})
# objectSid: W7 AS-1 matches endpoint activity group members by SID (the SID a PC reports).
_USER_ATTRS = ["objectGUID", "objectSid", "cn", "sAMAccountName", "distinguishedName", "userAccountControl"]
_UAC_ACCOUNTDISABLE = 0x2
_COMPUTER_ATTRS = [
    "objectGUID",
    "cn",
    "dNSHostName",
    "operatingSystem",
    "operatingSystemVersion",
    "distinguishedName",
]
_OU_ATTRS = ["distinguishedName", "name", "ou", "cn", "objectClass"]
_GROUP_ATTRS = [
    "objectGUID",
    "objectSid",
    "cn",
    "sAMAccountName",
    "distinguishedName",
    "member",
    "groupType",
]
# W8 slice 3 (plan R4): every directory read pages with the simple paged results control (RFC 2696)
# instead of ``size_limit=500``, which cut big OUs silently. 500 stays under AD's MaxPageSize (1000).
PAGE_SIZE = 500
_PAGED_RESULTS_OID = "1.2.840.113556.1.4.319"
# Loop guard only (a directory that keeps returning cookies): 2000 pages of 500 is a million entries.
_MAX_PAGES = 2000
_LDAP_NO_SUCH_OBJECT = 32  # RFC 4511 resultCode noSuchObject
# W11 slice 3 (Q3): AD LDAP_MATCHING_RULE_IN_CHAIN, every member through nested groups, worked out by the DC.
_IN_CHAIN_OID = "1.2.840.113556.1.4.1941"
# What a person read through a picked group keeps (rule matching only): id, SID, login, name, DN, disabled
# flag. The SID is what W7 endpoint activity matches group members by.
_PICKED_MEMBER_ATTRS = [
    "objectGUID", "objectSid", "sAMAccountName", "cn", "displayName", "distinguishedName", "userAccountControl",
]
_OU_READS = frozenset({"users", "computers", "group_members"})
# W11 round 3b: the DN-only read of a domain's groups (ldap3 NO_ATTRIBUTES: the DN and nothing else).
_ALL_GROUPS_FILTER = "(objectCategory=group)"
_NO_ATTRIBUTES = "1.1"
# Round 4 (DIRECTORY_IN_CHAIN_ALL_GROUPS): an OU-imported group's in-chain read keeps the GUID only.
_IN_CHAIN_GUID_ATTRS = ["objectGUID"]
# The clock the per-sync in-chain budget runs on (tests move it).
_clock = time.monotonic
# W11 F1: ``ldap_result`` is a closed set (the console keys plain words on it; tell the W11 lead before
# adding one). ldap3's descriptions for these codes (core/results.py); anything else is "other".
LDAP_RESULT_NAMES = {
    1: "operationsError",
    3: "timeLimitExceeded",
    4: "sizeLimitExceeded",
    11: "adminLimitExceeded",
    50: "insufficientAccessRights",
    51: "busy",
    52: "unavailable",
    53: "unwillingToPerform",
}
_RESULT_BY_NAME = {name.casefold(): name for name in LDAP_RESULT_NAMES.values()}


def ldap_result_name(description: Any, code: int | None = None) -> str:
    """ldap3's result ``description`` as one of ``LDAP_RESULT_NAMES``, else ``"other"``.

    Without a description the result code names it; without either (a socket error mid-search) it is
    "other". noSuchObject is not in the set: on an OU read it is the 409 ``selected_ou_missing``.
    """
    text = str(description or "").strip().casefold()
    if text:
        return _RESULT_BY_NAME.get(text, "other")
    return LDAP_RESULT_NAMES.get(code, "other") if code is not None else "other"


class DirectoryReadIncomplete(RuntimeError):
    """A search the import needs was refused or stopped part way (W11 F1): the sync fails, nothing is saved.

    ``search`` is users | computers | group_members | picked_group_members; ``dn`` the selected OU it read
    (the picked group for picked_group_members); ``ldap_result`` one of ``LDAP_RESULT_NAMES`` or "other".
    """

    def __init__(
        self, *, search: str, dn: str, description: str, result_code: int | None, entries: int = 0, why: str = ""
    ) -> None:
        self.search = search
        self.dn = dn
        self.result_code = result_code
        self.ldap_result = ldap_result_name(description, result_code)
        said = why or description or (str(result_code) if result_code is not None else "no result")
        super().__init__(f"paged directory search ({search}) under {dn} stopped after {entries} entries: {said}")

    @property
    def ou_missing(self) -> bool:
        """The selected OU itself is gone (noSuchObject on a read based at that OU)."""
        return self.result_code == _LDAP_NO_SUCH_OBJECT and self.search in _OU_READS


class DirectoryReadRefused(RuntimeError):
    """A tolerated read was refused (the OU group search, a picked group's own read): the sync keeps the
    old group mirrors. ``ldap_result`` names the refusal in the closed set (W11 round 3: ``groups_error_code``).
    """

    def __init__(self, message: str, *, ldap_result: str) -> None:
        super().__init__(message)
        self.ldap_result = ldap_result


class InventoryRead(tuple):
    """``(users, computers)`` as before, plus the forest's NetBIOS → DNS map the same bind read (W11 F4)."""

    netbios_to_dns: dict[str, str]

    def __new__(cls, users: list[InventoryRecord], computers: list[InventoryRecord], *,
                netbios_to_dns: dict[str, str] | None = None) -> InventoryRead:
        read = super().__new__(cls, (users, computers))
        read.netbios_to_dns = dict(netbios_to_dns or {})
        return read


def split_rdns(dn: str) -> list[str]:
    """Split a DN into RDNs without breaking escaped commas."""
    parts: list[str] = []
    buf: list[str] = []
    escaped = False
    for ch in dn or "":
        if escaped:
            buf.append(ch)
            escaped = False
            continue
        if ch == "\\":
            buf.append(ch)
            escaped = True
            continue
        if ch == ",":
            part = "".join(buf).strip()
            if part:
                parts.append(part)
            buf = []
            continue
        buf.append(ch)
    tail = "".join(buf).strip()
    if tail:
        parts.append(tail)
    return parts


def parent_of_dn(dn: str) -> str:
    parts = split_rdns(dn)
    if len(parts) < 2:
        return ""
    return ",".join(parts[1:])


def domain_dn_from(dn: str) -> str:
    dcs = [part for part in split_rdns(dn) if part.upper().startswith("DC=")]
    return ",".join(dcs)


def format_object_guid(value: Any) -> str:
    """Normalize AD objectGUID (bytes / UUID / hex) to a dashed UUID string."""
    if value is None:
        return ""
    if isinstance(value, uuid.UUID):
        return str(value)
    if isinstance(value, (bytes, bytearray)):
        raw = bytes(value)
        if len(raw) == 16:
            return str(uuid.UUID(bytes_le=raw))
        return raw.hex()
    text = str(value).strip()
    if not text:
        return ""
    try:
        return str(uuid.UUID(text))
    except ValueError:
        return text


def _entry_attr(entry: Any, *names: str) -> str:
    for name in names:
        raw = getattr(entry, name, None)
        if raw is None and isinstance(entry, dict):
            raw = entry.get(name)
        if raw is None:
            continue
        value = getattr(raw, "value", raw)
        if isinstance(value, (list, tuple)):
            value = value[0] if value else ""
        text = str(value or "").strip()
        if text:
            return text
    return ""


def _entry_classes(entry: Any) -> list[str]:
    raw = getattr(entry, "objectClass", None)
    if raw is None and isinstance(entry, dict):
        raw = entry.get("objectClass") or entry.get("object_class") or []
    value = getattr(raw, "value", raw)
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, (list, tuple)):
        return [str(v) for v in value]
    values = getattr(raw, "values", None)
    if values:
        return [str(v) for v in values]
    return [str(value)]


def _keep_ou_entry(dn: str, object_classes: list[str]) -> bool:
    classes = {c.lower() for c in object_classes}
    if "organizationalunit" in classes:
        return True
    if "container" in classes:
        rdn = (split_rdns(dn)[0] if split_rdns(dn) else "").upper()
        return rdn in _KEEP_CONTAINERS
    return False


def build_ou_tree(entries: list[dict[str, Any]]) -> list[OuNode]:
    """Build an independent-site OU tree from flat DN rows."""
    nodes: dict[str, OuNode] = {}
    order: list[str] = []
    for raw in entries:
        dn = str(raw.get("dn") or "").strip()
        if not dn:
            continue
        key = dn.casefold()
        if key in nodes:
            continue
        nodes[key] = OuNode(
            dn=dn,
            name=str(raw.get("name") or split_rdns(dn)[0] if split_rdns(dn) else dn),
            object_class=str(raw.get("object_class") or "organizationalUnit"),
        )
        order.append(key)

    children_of: dict[str, list[str]] = {key: [] for key in nodes}
    roots: list[str] = []
    for key in order:
        node = nodes[key]
        parent = parent_of_dn(node.dn).casefold()
        if parent in nodes:
            children_of[parent].append(key)
        else:
            roots.append(key)

    def _attach(key: str) -> OuNode:
        node = nodes[key]
        node.children = [_attach(child) for child in children_of[key]]
        return node

    return [_attach(key) for key in roots]


def _ou_rows_from_entries(entries: Any) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for entry in entries or []:
        dn = _entry_attr(entry, "distinguishedName", "entryDN")
        if not dn:
            dn = str(getattr(entry, "entry_dn", "") or "").strip()
        classes = _entry_classes(entry)
        if not dn or not _keep_ou_entry(dn, classes):
            continue
        name = _entry_attr(entry, "name", "ou", "cn") or (split_rdns(dn)[0] if split_rdns(dn) else dn)
        object_class = "organizationalUnit" if "organizationalunit" in {c.lower() for c in classes} else "container"
        rows.append({"dn": dn, "name": name, "object_class": object_class})
    return rows


def _account_disabled(entry: Any) -> bool:
    """AD userAccountControl ACCOUNTDISABLE bit (non-AD LDAP has no attribute → enabled)."""
    raw = _entry_attr(entry, "userAccountControl")
    try:
        return bool(int(str(raw).strip() or "0") & _UAC_ACCOUNTDISABLE)
    except ValueError:
        return False


def _guid_from_entry(entry: Any) -> str:
    raw = getattr(entry, "objectGUID", None)
    if raw is None and isinstance(entry, dict):
        raw = entry.get("objectGUID") or entry.get("object_guid")
    value = getattr(raw, "raw_values", None)
    if value:
        return format_object_guid(value[0])
    value = getattr(raw, "value", raw)
    return format_object_guid(value)


def format_object_sid(value: Any) -> str:
    """Normalize AD objectSid binary to S-1-5-… string."""
    if value is None:
        return ""
    if isinstance(value, str):
        text = value.strip()
        return text if text.upper().startswith("S-") else text
    raw = value
    if isinstance(value, (list, tuple)) and value:
        raw = value[0]
    if hasattr(raw, "raw_values") and getattr(raw, "raw_values", None):
        raw = raw.raw_values[0]
    elif hasattr(raw, "value"):
        raw = raw.value
    if not isinstance(raw, (bytes, bytearray)):
        return str(raw or "").strip()
    data = bytes(raw)
    if len(data) < 8:
        return data.hex()
    revision = data[0]
    sub_count = data[1]
    authority = int.from_bytes(data[2:8], "big")
    subs: list[str] = []
    offset = 8
    for _ in range(sub_count):
        if offset + 4 > len(data):
            break
        subs.append(str(int.from_bytes(data[offset : offset + 4], "little")))
        offset += 4
    return f"S-{revision}-{authority}-" + "-".join(subs) if subs else f"S-{revision}-{authority}"


def _sid_from_entry(entry: Any) -> str:
    raw = getattr(entry, "objectSid", None)
    if raw is None and isinstance(entry, dict):
        raw = entry.get("objectSid") or entry.get("object_sid")
    return format_object_sid(raw)


def _member_dns_from_entry(entry: Any) -> list[str]:
    raw = getattr(entry, "member", None)
    if raw is None and isinstance(entry, dict):
        raw = entry.get("member")
    values = getattr(raw, "values", None)
    if values is None:
        value = getattr(raw, "value", raw)
        if value is None:
            return []
        if isinstance(value, str):
            values = [value]
        elif isinstance(value, (list, tuple)):
            values = list(value)
        else:
            values = [value]
    out = sorted({str(v).strip() for v in values if str(v).strip()}, key=str.casefold)
    return out


def _group_scope_from_type(group_type_raw: Any) -> str:
    try:
        gt = int(str(getattr(group_type_raw, "value", group_type_raw) or "0"))
    except (TypeError, ValueError):
        return ""
    # AD groupType flags: 2=global, 4=domain_local, 8=universal (security bit 0x80000000 ignored for scope).
    scope_bits = gt & 0x0000000F
    if scope_bits & 0x2:
        return "global"
    if scope_bits & 0x4:
        return "domain_local"
    if scope_bits & 0x8:
        return "universal"
    return ""


def _bind_connection(
    ldap3: Any,
    *,
    connection_url: str,
    bind_dn: str,
    bind_password: str,
    use_start_tls: bool,
):
    conn = ldap3.Connection(
        ldap_server(ldap3, connection_url),
        user=(bind_dn or "").strip(),
        password=bind_password,
        authentication=ldap3.SIMPLE,
        auto_bind=False,
        receive_timeout=20,
    )
    open_ldap(conn, connection_url=connection_url, use_start_tls=use_start_tls)
    if not conn.bind():
        raise RuntimeError(conn.last_error or "ldap bind failed")
    return conn


def _search_result(conn: Any) -> tuple[int | None, str]:
    """(LDAP result code, ldap3 description) of the last answer; (None, "") when there is none."""
    result = getattr(conn, "result", None)
    if not isinstance(result, dict):
        return None, ""
    try:
        code = int(result.get("result"))
    except (TypeError, ValueError):
        code = None
    return code, str(result.get("description") or "").strip()


def _search_ok(conn: Any, ldap3: Any, **kwargs) -> bool:
    """True only when the directory answered success (0).

    ldap3 2.9 also returns True for an answer that stopped with entries (timeLimitExceeded,
    sizeLimitExceeded: ``core/connection.py:861``); those pages are partial, so the result code decides.
    """
    conn.search(**kwargs)
    code, _name = _search_result(conn)
    return code == 0


def _stopped(
    conn: Any, *, read: tuple[str, str] | None, base: str, entries: int, why: str = "", answered: bool = True
) -> RuntimeError:
    """The error for a page that did not complete. ``answered=False``: no LDAP result to name (ldap_result other)."""
    code, description = _search_result(conn) if answered else (None, "")
    if read is not None:
        return DirectoryReadIncomplete(search=read[0], dn=read[1] or base, description=description,
                                       result_code=code, entries=entries, why=why)
    said = why or description or (str(code) if code is not None else "no result")
    return DirectoryReadRefused(f"paged directory search stopped after {entries} entries: {said}",
                                ldap_result=ldap_result_name(description, code))


def _page_cookie(conn: Any) -> bytes | None:
    """Cookie of the paged results control in the last answer (ldap3 2.9 layout); None on the last page."""
    result = getattr(conn, "result", None)
    controls = result.get("controls") if isinstance(result, dict) else None
    control = controls.get(_PAGED_RESULTS_OID) if isinstance(controls, dict) else None
    value = control.get("value") if isinstance(control, dict) else None
    cookie = value.get("cookie") if isinstance(value, dict) else None
    return cookie or None


class _BudgetSpent(Exception):
    """Round 4: the per-sync in-chain budget ran out between two pages of one read (never used part way)."""


def _paged_entries(
    conn: Any, ldap3: Any, *, page_size: int = PAGE_SIZE, read: tuple[str, str] | None = None,
    deadline: float | None = None, **kwargs
) -> list[Any] | None:
    """Every entry of one search, ``page_size`` at a time. None when the first page is refused.

    A page after the first that fails raises (``DirectoryReadIncomplete`` when ``read`` names the
    search), so a partial import is never taken for the whole OU. Callers that need the read use
    ``_entries_or_raise``, where a refused first page raises too (W11 F1). ``deadline`` (``_clock``
    time; round 4's in-chain budget): past it, the next page is not asked for and ``_BudgetSpent`` raises.
    """
    entries: list[Any] = []
    cookie: bytes | None = None
    seen: set[bytes] = set()
    base = str(kwargs.get("search_base") or "")
    for page in range(_MAX_PAGES):
        if deadline is not None and page and _clock() >= deadline:
            raise _BudgetSpent(f"in-chain budget spent after {len(entries)} entries under {base}")
        try:
            ok = _search_ok(conn, ldap3, paged_size=page_size, paged_cookie=cookie, **kwargs)
        except Exception as exc:
            if read is None:
                raise
            # No LDAP result (socket closed, receive timeout): the read did not complete (ldap_result other).
            raise _stopped(conn, read=read, base=base, entries=len(entries), why=type(exc).__name__,
                           answered=False) from exc
        if not ok:
            if page == 0:
                return None
            raise _stopped(conn, read=read, base=base, entries=len(entries))
        entries.extend(list(conn.entries or []))
        cookie = _page_cookie(conn)
        if not cookie:
            return entries
        if cookie in seen:
            raise _stopped(conn, read=read, base=base, entries=len(entries), why="repeated page", answered=False)
        seen.add(cookie)
    raise _stopped(conn, read=read, base=base, entries=len(entries), why=f"passed {_MAX_PAGES} pages", answered=False)


def _entries_or_raise(
    conn: Any, ldap3: Any, *, page_size: int = PAGE_SIZE, read: tuple[str, str] | None = None, **kwargs
) -> list[Any]:
    """``_paged_entries`` for a read the import needs: a refused first page is an error, never "no entries"."""
    entries = _paged_entries(conn, ldap3, page_size=page_size, read=read, **kwargs)
    if entries is None:
        raise _stopped(conn, read=read, base=str(kwargs.get("search_base") or ""), entries=0)
    return entries


def _filter_value(value: str) -> str:
    """RFC 4515 escaping of an assertion value (a DN may hold ``\\ * ( )``)."""
    return "".join(f"\\{ord(ch):02x}" if ch in "\\*()\x00" else ch for ch in value)


def _in_chain_filter(group_dn: str) -> str:
    return f"(&(objectClass=user)(!(objectClass=computer))(memberOf:{_IN_CHAIN_OID}:={_filter_value(group_dn)}))"


def _netbios_map(conn: Any, ldap3: Any, *, page_size: int = PAGE_SIZE) -> dict[str, str]:
    """NetBIOS domain name → DNS domain (casefolded) from the forest's crossRef objects (W11 F4).

    The Partitions container comes from rootDSE ``configurationNamingContext``, never from a guess.
    Unreadable, refused or empty: ``{}`` (people still import; a NetBIOS login is then not resolved).
    Both reads page like every other (the control is not critical, so rootDSE answers as usual).
    """
    out: dict[str, str] = {}
    clash: set[str] = set()
    try:
        root = _paged_entries(
            conn,
            ldap3,
            page_size=page_size,
            search_base="",
            search_filter="(objectClass=*)",
            search_scope=ldap3.BASE,
            attributes=["configurationNamingContext"],
            time_limit=15,
        )
        config_nc = _entry_attr(root[0], "configurationNamingContext") if root else ""
        if not config_nc:
            return {}
        entries = _paged_entries(
            conn,
            ldap3,
            page_size=page_size,
            search_base=f"CN=Partitions,{config_nc}",
            search_filter="(&(objectClass=crossRef)(nETBIOSName=*))",
            search_scope=ldap3.LEVEL,
            attributes=["nETBIOSName", "dnsRoot"],
            time_limit=15,
        )
        for entry in entries or []:
            netbios = _entry_attr(entry, "nETBIOSName").casefold()
            dns = _entry_attr(entry, "dnsRoot").casefold().rstrip(".")
            if not netbios or not dns:
                continue
            if out.get(netbios, dns) != dns:
                clash.add(netbios)  # two domains claim one NetBIOS name: resolve neither
            out[netbios] = dns
    except Exception as exc:  # noqa: BLE001 — the map is optional; it is reported as not readable
        logger.info("directory NetBIOS names not readable (%s)", type(exc).__name__)
        return {}
    for netbios in clash:
        out.pop(netbios, None)
    return out


def browse_ous_sync(
    *,
    connection_url: str,
    bind_dn: str,
    bind_password: str,
    users_dn: str,
    use_start_tls: bool,
    page_size: int = PAGE_SIZE,
) -> list[OuNode]:
    """Blocking OU/container tree from the domain root."""
    import ldap3

    base = domain_dn_from(users_dn) or domain_dn_from(bind_dn) or (users_dn or "").strip()
    if not base:
        return []
    conn = _bind_connection(
        ldap3,
        connection_url=connection_url,
        bind_dn=bind_dn,
        bind_password=bind_password,
        use_start_tls=use_start_tls,
    )
    try:
        filt = "(|(objectClass=organizationalUnit)(objectClass=container))"
        entries = _paged_entries(
            conn,
            ldap3,
            page_size=page_size,
            search_base=base,
            search_filter=filt,
            search_scope=ldap3.SUBTREE,
            attributes=_OU_ATTRS,
            time_limit=15,
        )
        if entries is None:
            desc = str(getattr(conn, "last_error", "") or "ou search failed")
            raise RuntimeError(desc)
        return build_ou_tree(_ou_rows_from_entries(entries))
    finally:
        try:
            conn.unbind()
        except Exception:
            pass


def list_inventory_sync(
    *,
    connection_url: str,
    bind_dn: str,
    bind_password: str,
    use_start_tls: bool,
    selected_ou_dns: list[str],
    include_users: bool,
    include_computers: bool,
    last_seen: str,
    page_size: int = PAGE_SIZE,
    selected_group_dns: list[str] | None = None,
) -> InventoryRead:
    """List users and computers under the selected OU DNs, and the people picked groups hold (Q3).

    W11 slice 3: a refused or partial page of a read raises ``DirectoryReadIncomplete`` (F1). Each
    picked group's in-chain members (users only) get that pick in ``picked_by``, in the OUs or not
    (round 3: full membership); people outside the OUs are added with ``source="picked_group"`` for
    rule matching only. The forest's NetBIOS map rides the same bind (F4).
    """
    import ldap3

    users: list[InventoryRecord] = []
    computers: list[InventoryRecord] = []
    seen_users: set[str] = set()
    ou_people: dict[str, InventoryRecord] = {}
    seen_computers: set[str] = set()
    conn = _bind_connection(
        ldap3,
        connection_url=connection_url,
        bind_dn=bind_dn,
        bind_password=bind_password,
        use_start_tls=use_start_tls,
    )
    try:
        for base in selected_ou_dns:
            dn = (base or "").strip()
            if not dn:
                continue
            if include_users:
                entries = _entries_or_raise(
                    conn,
                    ldap3,
                    page_size=page_size,
                    read=("users", dn),
                    search_base=dn,
                    search_filter="(&(objectClass=user)(!(objectClass=computer)))",
                    search_scope=ldap3.SUBTREE,
                    attributes=_USER_ATTRS,
                    time_limit=15,
                )
                for entry in entries:
                    rec = InventoryRecord(
                        object_guid=_guid_from_entry(entry),
                        kind="user",
                        name=_entry_attr(entry, "sAMAccountName", "cn"),
                        ou_dn=parent_of_dn(_entry_attr(entry, "distinguishedName")) or dn,
                        last_seen=last_seen,
                        disabled=_account_disabled(entry),
                        sid=_sid_from_entry(entry),
                        samaccountname=_entry_attr(entry, "sAMAccountName"),
                    )
                    key = rec.identity_key()
                    if key in seen_users:
                        continue
                    seen_users.add(key)
                    ou_people[key] = rec
                    users.append(rec)
            if include_computers:
                entries = _entries_or_raise(
                    conn,
                    ldap3,
                    page_size=page_size,
                    read=("computers", dn),
                    search_base=dn,
                    search_filter="(objectClass=computer)",
                    search_scope=ldap3.SUBTREE,
                    attributes=_COMPUTER_ATTRS,
                    time_limit=15,
                )
                for entry in entries:
                    os_name = _entry_attr(entry, "operatingSystem")
                    os_ver = _entry_attr(entry, "operatingSystemVersion")
                    operating_system = f"{os_name} {os_ver}".strip() if os_ver else os_name
                    rec = InventoryRecord(
                        object_guid=_guid_from_entry(entry),
                        kind="computer",
                        name=_entry_attr(entry, "cn"),
                        ou_dn=parent_of_dn(_entry_attr(entry, "distinguishedName")) or dn,
                        last_seen=last_seen,
                        dns_hostname=_entry_attr(entry, "dNSHostName"),
                        operating_system=operating_system,
                    )
                    key = rec.identity_key()
                    if key in seen_computers:
                        continue
                    seen_computers.add(key)
                    computers.append(rec)
        picked: dict[str, InventoryRecord] = {}
        for raw in (selected_group_dns or []) if include_users else []:
            gdn = (raw or "").strip()
            if not gdn:
                continue
            entries = _entries_or_raise(
                conn,
                ldap3,
                page_size=page_size,
                read=("picked_group_members", gdn),
                search_base=domain_dn_from(gdn) or gdn,
                search_filter=_in_chain_filter(gdn),
                search_scope=ldap3.SUBTREE,
                attributes=_PICKED_MEMBER_ATTRS,
                time_limit=15,
            )
            for entry in entries:
                guid = _guid_from_entry(entry)
                if not guid:
                    continue  # the index knows people by GUID only
                key = f"user:{guid}"
                # A person a selected OU holds keeps their OU row and gains the pick (full membership).
                rec = picked.get(key) or ou_people.get(key)
                if rec is None:
                    udn = _entry_attr(entry, "distinguishedName")
                    rec = InventoryRecord(
                        object_guid=guid,
                        kind="user",
                        name=_entry_attr(entry, "sAMAccountName", "cn", "displayName"),
                        ou_dn=parent_of_dn(udn),
                        last_seen=last_seen,
                        disabled=_account_disabled(entry),
                        sid=_sid_from_entry(entry),
                        samaccountname=_entry_attr(entry, "sAMAccountName"),
                        source="picked_group",
                        dn=udn,
                    )
                    picked[key] = rec
                    seen_users.add(key)
                    users.append(rec)
                if gdn not in rec.picked_by:
                    rec.picked_by.append(gdn)
        netbios = _netbios_map(conn, ldap3, page_size=page_size)
        users.sort(key=lambda row: row.name.casefold())
        computers.sort(key=lambda row: row.name.casefold())
        return InventoryRead(users, computers, netbios_to_dns=netbios)
    finally:
        try:
            conn.unbind()
        except Exception:
            pass


def _group_record(
    entry: Any,
    *,
    user_guid_by_dn: dict[str, str],
    synced_at: str,
    tenant_id: str,
    member_cap: int,
) -> DirectoryGroupRecord:
    gdn = _entry_attr(entry, "distinguishedName")
    all_members = _member_dns_from_entry(entry)
    truncated = len(all_members) > member_cap
    member_dns = all_members[:member_cap]
    member_user_guids = sorted(
        {user_guid_by_dn[m.casefold()] for m in member_dns if m.casefold() in user_guid_by_dn}
    )
    gt_attr = getattr(entry, "groupType", None)
    if gt_attr is None and isinstance(entry, dict):
        gt_attr = entry.get("groupType")
    return DirectoryGroupRecord(
        object_guid=_guid_from_entry(entry),
        sid=_sid_from_entry(entry),
        dn=gdn,
        cn=_entry_attr(entry, "cn") or (split_rdns(gdn)[0] if gdn else ""),
        samaccountname=_entry_attr(entry, "sAMAccountName"),
        group_scope=_group_scope_from_type(gt_attr),
        member_dns=member_dns,
        member_user_guids=member_user_guids[:member_cap],
        member_count=len(all_members),
        truncated=truncated,
        synced_at=synced_at,
        source_idp="ldap",
        tenant_id=tenant_id,
    )


def _timed_out(exc: BaseException) -> bool:
    """A client-side timeout: ldap3 merges socket.timeout (TimeoutError) into LDAPSocketReceiveError, and
    names its own response timeout LDAPResponseTimeoutError."""
    return isinstance(exc, TimeoutError) or "timeout" in type(exc).__name__.casefold()


def _directory_group_dns(conn: Any, ldap3: Any, *, base: str, page_size: int) -> tuple[set[str] | None, str | None]:
    """(every group DN under ``base``, casefolded; None) or (None, the ``ldap_result`` reason it is not known).

    Paged like every other read, with the same LDAP time limit (no new or longer timeout). A refused or
    incomplete page, or a timeout, is "not known": out of time reads timeLimitExceeded.
    """
    try:
        entries = _paged_entries(
            conn,
            ldap3,
            page_size=page_size,
            search_base=base,
            search_filter=_ALL_GROUPS_FILTER,
            search_scope=ldap3.SUBTREE,
            attributes=[_NO_ATTRIBUTES],
            time_limit=15,
        )
    except DirectoryReadRefused as exc:
        reason = exc.ldap_result
    except Exception as exc:  # noqa: BLE001 — display only: the count says it is not exact, and why
        reason = "timeLimitExceeded" if _timed_out(exc) else "other"
        logger.warning("directory group read under %s raised %s", base, type(exc).__name__, exc_info=True)
    else:
        if entries is not None:
            found = {(getattr(e, "entry_dn", "") or _entry_attr(e, "distinguishedName")).strip().casefold()
                     for e in entries}
            return found - {""}, None
        code, description = _search_result(conn)
        reason = ldap_result_name(description, code)
    return None, reason


def _classify_unknown_members(
    conn: Any, ldap3: Any, groups: list[DirectoryGroupRecord], *, people: set[str], page_size: int
) -> None:
    """W11 round 3b: which unknown member DNs are groups the box did not import (display only).

    Unknown = neither a person nor an imported group. Only when there is one: one DN-only read of the
    groups under each domain those DNs live in (one in a single-domain forest). A DN found there goes
    to ``nested_group_dns_not_imported``; the rest stay members_unresolved (the index counts both).
    A read that is refused, stops part way or runs out of time classifies nothing in its domain: the
    groups holding such DNs get ``members_unresolved_exact`` False and the reason, a warning is logged,
    and membership, blocks and allows are unchanged.
    """
    imported = {g.dn.casefold() for g in groups if g.dn}
    unknown: dict[int, list[str]] = {}
    bases: dict[str, str] = {}
    for i, g in enumerate(groups):
        dns = [m for m in g.member_dns if m.casefold() not in people and m.casefold() not in imported]
        if dns:
            unknown[i] = dns
            for m in dns:
                base = domain_dn_from(m)
                bases.setdefault(base.casefold(), base)
    known: dict[str, set[str] | None] = {}
    why: dict[str, str] = {}
    for key, base in sorted(bases.items()):
        found, reason = _directory_group_dns(conn, ldap3, base=base, page_size=page_size) if base else (None, "other")
        known[key] = found
        if found is None:
            why[key] = reason or "other"
            logger.warning(
                "directory group read under %s did not complete (%s): members_unresolved is an over-count "
                "for the groups with members there", base or "(no domain)", why[key],
            )
    for i, dns in unknown.items():
        g = groups[i]
        reason = None
        for m in dns:
            key = domain_dn_from(m).casefold()
            found = known.get(key)
            if found is None:
                reason = reason or why.get(key, "other")
            elif m.casefold() in found:
                g.nested_group_dns_not_imported.append(m)
        g.members_unresolved_exact = reason is None
        g.members_unresolved_inexact_reason = reason


def _in_chain_guids(conn: Any, ldap3: Any, *, group_dn: str, page_size: int, deadline: float) -> list[str] | None:
    """Round 4: one paged in-chain read of an OU-imported group's people (GUIDs), or None when it did not
    complete: refused, failed, timed out, or cut at a page boundary by the deadline. Never a partial set."""
    remaining = deadline - _clock()
    if remaining <= 0:
        return None
    try:
        entries = _paged_entries(
            conn,
            ldap3,
            page_size=page_size,
            deadline=deadline,
            search_base=domain_dn_from(group_dn) or group_dn,
            search_filter=_in_chain_filter(group_dn),
            search_scope=ldap3.SUBTREE,
            attributes=_IN_CHAIN_GUID_ATTRS,
            time_limit=max(1, min(15, int(remaining))),  # never past the per-search limit nor the budget
        )
    except _BudgetSpent:
        return None
    except Exception as exc:  # noqa: BLE001 — the member walk stands in; the sync goes on (logged below)
        logger.warning("in-chain read of %s did not complete (%s); it uses the member walk", group_dn,
                       "timeLimitExceeded" if _timed_out(exc) else type(exc).__name__)
        return None
    if entries is None:
        code, description = _search_result(conn)
        logger.warning("in-chain read of %s was refused (%s); it uses the member walk", group_dn,
                       ldap_result_name(description, code))
        return None
    return sorted({g for g in (_guid_from_entry(e) for e in entries) if g})


def _read_in_chain_all(
    conn: Any, ldap3: Any, groups: list[DirectoryGroupRecord], *, page_size: int, budget_seconds: float
) -> int:
    """Round 4 (DIRECTORY_IN_CHAIN_ALL_GROUPS): one in-chain read per OU-imported group, in DN order, inside
    ``budget_seconds``. Once it is spent, or when a read does not complete, the group keeps the member walk
    (``in_chain_skipped``; its nested members not covered). Picked groups are not read here: the inventory
    read already holds them in chain, under F1. Returns how many groups were skipped."""
    deadline = _clock() + budget_seconds
    skipped = 0
    ou_groups = sorted((g for g in groups if not g.picked), key=lambda g: g.dn.casefold())
    for g in ou_groups:
        guids = None if _clock() >= deadline else _in_chain_guids(
            conn, ldap3, group_dn=g.dn, page_size=page_size, deadline=deadline)
        if guids is None:
            g.in_chain_skipped = True
            skipped += 1
        else:
            g.in_chain_user_guids = guids
    if skipped:
        logger.warning(
            "directory in-chain reads: %d of %d groups use the member walk (budget %.0f s spent, or the read "
            "did not complete); their nested members are not covered", skipped, len(ou_groups), budget_seconds,
        )
    return skipped


class GroupRead(list):
    """The group read's records, plus round 4's ``in_chain_skipped`` count (0 with the setting off)."""

    in_chain_skipped: int = 0


def list_groups_sync(
    *,
    connection_url: str,
    bind_dn: str,
    bind_password: str,
    use_start_tls: bool,
    selected_ou_dns: list[str],
    synced_at: str,
    tenant_id: str = "global",
    page_size: int = PAGE_SIZE,
    member_cap: int = MEMBER_CAP,
    include_ou_groups: bool = True,
    selected_group_dns: list[str] | None = None,
    known_person_dns: list[str] | None = None,
    in_chain_all_groups: bool = False,
    in_chain_budget_seconds: float = 30.0,
) -> list[DirectoryGroupRecord]:
    """List security/distribution groups under selected OUs (same LDAP bind as inventory).

    W8 slice 3: user GUIDs are collected under every selected OU first, so a member living in an OU
    listed after the groups OU still resolves; ``selected_group_dns`` are read one by one (base scope),
    wherever they live. Members are resolved against the users under the selected OUs only.

    W11 round 3b: a member DN that is neither a person (under the OUs, or ``known_person_dns``: people
    the picked groups' in-chain read found) nor an imported group is classified by one DN-only read of
    its domain's groups (``_classify_unknown_members``; display only, never fails the read).

    Round 4: ``in_chain_all_groups`` (DIRECTORY_IN_CHAIN_ALL_GROUPS, off by default) adds one in-chain read
    per OU-imported group inside ``in_chain_budget_seconds`` (``_read_in_chain_all``). Off: no such read.
    """
    import ldap3

    groups: list[DirectoryGroupRecord] = []
    seen: set[str] = set()
    seen_dns: set[str] = set()
    user_guid_by_dn: dict[str, str] = {}
    bases = [dn for dn in ((b or "").strip() for b in selected_ou_dns) if dn]
    conn = _bind_connection(
        ldap3,
        connection_url=connection_url,
        bind_dn=bind_dn,
        bind_password=bind_password,
        use_start_tls=use_start_tls,
    )

    def _keep(record: DirectoryGroupRecord) -> None:
        key = record.sid or record.object_guid or record.dn.casefold()
        if not key or key in seen:
            return
        seen.add(key)
        seen_dns.add(record.dn.casefold())
        groups.append(record)

    try:
        for dn in bases:
            entries = _entries_or_raise(
                conn,
                ldap3,
                page_size=page_size,
                read=("group_members", dn),
                search_base=dn,
                search_filter="(&(objectClass=user)(!(objectClass=computer)))",
                search_scope=ldap3.SUBTREE,
                attributes=["objectGUID", "distinguishedName"],
                time_limit=15,
            )
            for entry in entries:
                udn = _entry_attr(entry, "distinguishedName")
                uguid = _guid_from_entry(entry)
                if udn and uguid:
                    user_guid_by_dn[udn.casefold()] = uguid
        record_kw = {
            "user_guid_by_dn": user_guid_by_dn,
            "synced_at": synced_at,
            "tenant_id": tenant_id,
            "member_cap": member_cap,
        }
        if include_ou_groups:
            for dn in bases:
                # Refused: DirectoryReadRefused, so the sync keeps the old group mirrors (never "no groups").
                entries = _entries_or_raise(
                    conn,
                    ldap3,
                    page_size=page_size,
                    search_base=dn,
                    search_filter="(objectClass=group)",
                    search_scope=ldap3.SUBTREE,
                    attributes=_GROUP_ATTRS,
                    time_limit=15,
                )
                for entry in entries:
                    _keep(_group_record(entry, **record_kw))
        for picked in selected_group_dns or []:
            gdn = (picked or "").strip()
            if not gdn or gdn.casefold() in seen_dns:
                continue
            # A picked group that is gone (noSuchObject) is not imported; replace_groups then marks
            # the earlier copy deleted_in_ad_at, which rules show as "missing in directory" (E-07).
            # Any other refusal is not "gone": it raises, and the sync keeps the old group mirrors.
            if not _search_ok(
                conn,
                ldap3,
                search_base=gdn,
                search_filter="(objectClass=group)",
                search_scope=ldap3.BASE,
                attributes=_GROUP_ATTRS,
                time_limit=15,
            ):
                if _search_result(conn)[0] == _LDAP_NO_SUCH_OBJECT:
                    continue
                raise _stopped(conn, read=None, base=gdn, entries=0)
            for entry in list(conn.entries or [])[:1]:
                _keep(_group_record(entry, **record_kw))
        picks = {(dn or "").strip().casefold() for dn in selected_group_dns or []} - {""}
        for g in groups:
            g.picked = g.dn.casefold() in picks  # round 3b: an unpicked group clears on the next group read
        skipped = 0
        if in_chain_all_groups:
            skipped = _read_in_chain_all(conn, ldap3, groups, page_size=page_size,
                                         budget_seconds=in_chain_budget_seconds)
        people = set(user_guid_by_dn) | {dn.strip().casefold() for dn in known_person_dns or [] if dn.strip()}
        _classify_unknown_members(conn, ldap3, groups, people=people, page_size=page_size)
        groups.sort(key=lambda g: (g.cn or g.samaccountname or g.dn).casefold())
        read = GroupRead(groups)
        read.in_chain_skipped = skipped
        return read
    finally:
        try:
            conn.unbind()
        except Exception:
            pass
