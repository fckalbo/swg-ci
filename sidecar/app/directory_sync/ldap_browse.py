"""LDAP OU browse and selected-DN inventory (bind reused from federation)."""

from __future__ import annotations

import uuid
from typing import Any

from .models import MEMBER_CAP, DirectoryGroupRecord, InventoryRecord, OuNode

_KEEP_CONTAINERS = frozenset({"CN=USERS", "CN=COMPUTERS"})
_USER_ATTRS = ["objectGUID", "cn", "sAMAccountName", "distinguishedName", "userAccountControl"]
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
    url = (connection_url or "").strip()
    use_ssl = url.lower().startswith("ldaps://")
    server = ldap3.Server(url, get_info=ldap3.NONE, connect_timeout=8)
    conn = ldap3.Connection(
        server,
        user=(bind_dn or "").strip(),
        password=bind_password,
        authentication=ldap3.SIMPLE,
        auto_bind=False,
        receive_timeout=20,
    )
    conn.open()
    if use_start_tls and not use_ssl:
        conn.start_tls(read_server_info=False)
    if not conn.bind():
        raise RuntimeError(conn.last_error or "ldap bind failed")
    return conn


def _search_ok(conn: Any, ldap3: Any, **kwargs) -> bool:
    ok = bool(conn.search(**kwargs))
    if ok:
        return True
    result = getattr(conn, "result", None)
    if not isinstance(result, dict):
        return False
    return result.get("result") == 0 and str(result.get("description") or "") == "success"


def browse_ous_sync(
    *,
    connection_url: str,
    bind_dn: str,
    bind_password: str,
    users_dn: str,
    use_start_tls: bool,
    max_results: int = 500,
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
        if not _search_ok(
            conn,
            ldap3,
            search_base=base,
            search_filter=filt,
            search_scope=ldap3.SUBTREE,
            attributes=_OU_ATTRS,
            size_limit=max_results,
            time_limit=15,
        ):
            desc = str(getattr(conn, "last_error", "") or "ou search failed")
            raise RuntimeError(desc)
        return build_ou_tree(_ou_rows_from_entries(conn.entries))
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
    max_results: int = 500,
) -> tuple[list[InventoryRecord], list[InventoryRecord]]:
    """List users and computers only under the selected OU DNs."""
    import ldap3

    users: list[InventoryRecord] = []
    computers: list[InventoryRecord] = []
    seen_users: set[str] = set()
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
                _search_ok(
                    conn,
                    ldap3,
                    search_base=dn,
                    search_filter="(&(objectClass=user)(!(objectClass=computer)))",
                    search_scope=ldap3.SUBTREE,
                    attributes=_USER_ATTRS,
                    size_limit=max_results,
                    time_limit=15,
                )
                for entry in conn.entries or []:
                    rec = InventoryRecord(
                        object_guid=_guid_from_entry(entry),
                        kind="user",
                        name=_entry_attr(entry, "sAMAccountName", "cn"),
                        ou_dn=parent_of_dn(_entry_attr(entry, "distinguishedName")) or dn,
                        last_seen=last_seen,
                        disabled=_account_disabled(entry),
                    )
                    key = rec.identity_key()
                    if key in seen_users:
                        continue
                    seen_users.add(key)
                    users.append(rec)
            if include_computers:
                _search_ok(
                    conn,
                    ldap3,
                    search_base=dn,
                    search_filter="(objectClass=computer)",
                    search_scope=ldap3.SUBTREE,
                    attributes=_COMPUTER_ATTRS,
                    size_limit=max_results,
                    time_limit=15,
                )
                for entry in conn.entries or []:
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
        users.sort(key=lambda row: row.name.casefold())
        computers.sort(key=lambda row: row.name.casefold())
        return users, computers
    finally:
        try:
            conn.unbind()
        except Exception:
            pass


def list_groups_sync(
    *,
    connection_url: str,
    bind_dn: str,
    bind_password: str,
    use_start_tls: bool,
    selected_ou_dns: list[str],
    synced_at: str,
    tenant_id: str = "global",
    max_results: int = 500,
    member_cap: int = MEMBER_CAP,
) -> list[DirectoryGroupRecord]:
    """List security/distribution groups under selected OUs (same LDAP bind as inventory)."""
    import ldap3

    groups: list[DirectoryGroupRecord] = []
    seen: set[str] = set()
    # Build DN→GUID map for user members when possible (second pass below).
    user_guid_by_dn: dict[str, str] = {}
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
            # Collect user GUIDs under the same OU for member_user_guids resolution.
            _search_ok(
                conn,
                ldap3,
                search_base=dn,
                search_filter="(&(objectClass=user)(!(objectClass=computer)))",
                search_scope=ldap3.SUBTREE,
                attributes=["objectGUID", "distinguishedName"],
                size_limit=max_results,
                time_limit=15,
            )
            for entry in conn.entries or []:
                udn = _entry_attr(entry, "distinguishedName")
                uguid = _guid_from_entry(entry)
                if udn and uguid:
                    user_guid_by_dn[udn.casefold()] = uguid

            _search_ok(
                conn,
                ldap3,
                search_base=dn,
                search_filter="(objectClass=group)",
                search_scope=ldap3.SUBTREE,
                attributes=_GROUP_ATTRS,
                size_limit=max_results,
                time_limit=15,
            )
            for entry in conn.entries or []:
                gdn = _entry_attr(entry, "distinguishedName")
                guid = _guid_from_entry(entry)
                sid = _sid_from_entry(entry)
                key = sid or guid or gdn.casefold()
                if not key or key in seen:
                    continue
                seen.add(key)
                all_members = _member_dns_from_entry(entry)
                truncated = len(all_members) > member_cap
                member_dns = all_members[:member_cap]
                member_user_guids = sorted(
                    {
                        user_guid_by_dn[m.casefold()]
                        for m in member_dns
                        if m.casefold() in user_guid_by_dn
                    }
                )
                gt_attr = getattr(entry, "groupType", None)
                if gt_attr is None and isinstance(entry, dict):
                    gt_attr = entry.get("groupType")
                groups.append(
                    DirectoryGroupRecord(
                        object_guid=guid,
                        sid=sid,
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
                )
        groups.sort(key=lambda g: (g.cn or g.samaccountname or g.dn).casefold())
        return groups
    finally:
        try:
            conn.unbind()
        except Exception:
            pass
