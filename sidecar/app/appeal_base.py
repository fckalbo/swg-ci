"""Can a staff browser reach the appeal address (``APPEAL_BASE_URL``) through the proxy?

The block page's appeal form and the warning page's "Continue anyway" post to
``{APPEAL_BASE_URL}/appeal``. On an appliance that must be an address the browser sends to its
proxy (the data role) and the host the Wasm filter exempts (``APPEAL_BYPASS_HOST``). A browser
keeps a loopback address off the proxy, so a loopback or empty base makes both forms post to
the staff PC itself, with nothing in any log. The stack start gives the sidecars the data
address (scripts/appliance/stack-prepare/appeal-base.py, the compose default) and replaces a
value that cannot work; this module is the sidecar's own check with the same rule, so a layout
that does not go through the stack start and ends up with a dead form says so.

Pure functions, standard library only: the config module calls them at import.
"""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlparse

INBOX_KEY = "settings:appeal_base_unusable"
INBOX_NAME = "settings.appeal_base_unusable"

# ---- the rule: BEGIN (the same text in scripts/appliance/stack-prepare/appeal-base.py and
# sidecar/app/appeal_base.py; tests/scripts/test_appeal_base_url.py compares the two, and both
# are run against one table, sidecar/tests/fixtures/appeal_base_cases.json)
#
# An explicitly set appeal base is usable on an appliance only as http:// or https://, a host and
# an optional port: the block page adds /appeal itself, a staff browser must send the host to its
# proxy, and the proxy's filter must know the host by the text the browser sends.
REASONS = (
    "empty",       # nothing, or blanks
    "control",     # a control character (a line break, a tab, NUL) anywhere in the value
    "scheme",      # does not start with http:// or https://
    "userinfo",    # a user name or a password in front of the host
    "host",        # no host, or not one a browser accepts
    "loopback",    # loopback or unspecified, in any spelling a browser accepts
    "management",  # the management address (the roles stay apart)
    "spelling",    # an IPv4 address a browser rewrites before it sends it (0xc0.0.2.10, a final dot)
    "port",        # not 1 to 65535
    "path",        # more than "/" after the host
    "query",
    "fragment",
    # An IPv6 host (in brackets), loopback and the management address aside: the Wasm filter cuts the
    # Host header at its first colon (normalize_host), so it never matches one and the form is refused.
    # This class goes when the filter matches IPv6 Hosts (the "ipv6" rows of the table become usable).
    "ipv6",
)
_NAME = re.compile(r"[a-z0-9_-]+(?:\.[a-z0-9_-]+)*\.?")
_IPV6 = re.compile(r"\[([0-9a-f:.]+)\]")
_HEX = re.compile(r"0x[0-9a-f]*")
_OCTAL = re.compile(r"0[0-7]*")
_DECIMAL = re.compile(r"[1-9][0-9]*")


def _address(raw: str):
    """An address as Setup writes it (SWG_DATA_IP, SWG_MGMT_IP), else None."""
    try:
        return ipaddress.ip_address((raw or "").strip())
    except ValueError:
        return None


def _browser_ipv4(name: str):
    """(is it a number host, its address) as a browser reads a host: when the last label is a
    number the whole host is an IPv4 address in the old C notation, so 127.1, 0, 2130706433,
    0x7f.0.0.1 and 0177.0.0.1 are all loopback (WHATWG URL, "IPv4 parser"). (True, None): it ends
    in a number and is no address, the browser refuses the URL. (False, None): a name."""
    parts = name.split(".")
    if not (parts[-1].isascii() and parts[-1].isdigit()) and not _HEX.fullmatch(parts[-1]):
        return False, None
    if len(parts) > 4:
        return True, None
    numbers = []
    for part in parts:
        if _HEX.fullmatch(part):
            numbers.append(int(part[2:] or "0", 16))
        elif _OCTAL.fullmatch(part):
            numbers.append(int(part, 8))
        elif _DECIMAL.fullmatch(part):
            numbers.append(int(part))
        else:
            return True, None
    if any(n > 255 for n in numbers[:-1]) or numbers[-1] >= 256 ** (5 - len(numbers)):
        return True, None
    value = numbers[-1]
    for place, n in enumerate(numbers[:-1]):
        value += n << (8 * (3 - place))
    return True, ipaddress.IPv4Address(value)


def host_verdict(host: str, data_ip: str = "", mgmt_ip: str = "") -> str:
    """Why a host (as in a URL: an IPv6 address in brackets, no port) cannot carry appeals; "" when it can."""
    host = (host or "").lower()
    as_written = True
    bracketed = _IPV6.fullmatch(host)
    if bracketed:
        try:
            ip = ipaddress.IPv6Address(bracketed.group(1))
        except ValueError:
            return "host"
        if ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
    elif not _NAME.fullmatch(host):
        return "host"
    else:
        name = host[:-1] if host.endswith(".") else host
        number, ip = _browser_ipv4(name)
        if not number:
            return "loopback" if name == "localhost" or name.endswith(".localhost") else ""
        if ip is None:
            return "host"
        as_written = host == str(ip)
    if ip.is_loopback or ip.is_unspecified:
        return "loopback"
    mgmt = _address(mgmt_ip)
    if mgmt is not None and mgmt != _address(data_ip) and ip == mgmt:
        return "management"
    if bracketed:
        return "ipv6"  # see REASONS: until the filter matches IPv6 Hosts
    # The browser sends the dotted form; the filter exempts the text it was given.
    return "" if as_written else "spelling"


def unusable(value: str, data_ip: str = "", mgmt_ip: str = "") -> str:
    """Why this APPEAL_BASE_URL cannot be the appeal address of an appliance (a word of REASONS);
    "" when it can. data_ip and mgmt_ip: the appliance's addresses, "" when not known."""
    value = value or ""
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in value):
        return "control"
    value = value.strip()
    if not value:
        return "empty"
    # A browser reads a backslash as a slash after http:// and https://.
    parsed = re.fullmatch(r"(?i:https?)://([^/\\?#]*)(.*)", value)
    if not parsed:
        return "scheme"
    authority, rest = parsed.group(1), parsed.group(2)
    if "@" in authority:
        return "userinfo"
    split = re.fullmatch(r"(\[[^\]]*\]|[^:\[\]]*)(?::(.*))?", authority)
    if not split or not split.group(1):
        return "host"
    host, port = split.group(1), split.group(2)
    why = host_verdict(host, data_ip, mgmt_ip)
    if why:
        return why
    if port is not None and not (re.fullmatch(r"[0-9]{1,5}", port) and 0 < int(port) <= 65535):
        return "port"
    path = re.split(r"[?#]", rest, maxsplit=1)[0]
    if path not in ("", "/"):
        return "path"
    if rest[len(path):].startswith("?"):
        return "query"
    return "fragment" if rest[len(path):] else ""


def is_management_host(host: str, data_ip: str = "", mgmt_ip: str = "") -> bool:
    """Is this exemption host (APPEAL_BYPASS_HOST, or a URL's host without its brackets) the
    management address, in any spelling a browser accepts?"""
    host = (host or "").strip()
    whole = f"[{host}]" if ":" in host and not host.startswith("[") else host
    # The filter compares the text in front of the first colon (it drops a port).
    return "management" in (host_verdict(whole, data_ip, mgmt_ip), host_verdict(host.split(":")[0], data_ip, mgmt_ip))


# ---- the rule: END

_FORMS = "the block page's appeal form and \"Continue anyway\""
_NOWHERE = f"{_FORMS} have no address they can post to"
_ADDS = f"the block page adds /appeal itself, so {_FORMS} post to an address the proxy does not hand to the appliance"
# One sentence per reason of the rule, for the start log and the inbox. Never the value itself:
# it may hold a password or a control character.
_WHY = {
    "empty": f"APPEAL_BASE_URL is not set: {_FORMS} post to the blocked site's own /appeal, which the proxy "
    "does not hand to the appliance",
    "control": f"APPEAL_BASE_URL holds a control character (a line break, a tab): {_NOWHERE}",
    "scheme": f"APPEAL_BASE_URL does not start with http:// or https://: {_NOWHERE}",
    "userinfo": "APPEAL_BASE_URL holds a user name or a password (the part in front of @): the appeal address "
    f"is only http:// or https://, a host and an optional port, so {_FORMS} are refused",
    "host": "APPEAL_BASE_URL has no host a browser accepts after http:// or https:// (a name written with "
    f"letters, digits, dots and hyphens, or a plain IPv4 address): {_NOWHERE}",
    "loopback": "APPEAL_BASE_URL is a loopback address (127.0.0.1, localhost, or another spelling of one such "
    f"as 127.1 or 0): a browser keeps it off the proxy, so {_FORMS} post to the staff PC itself",
    "management": "APPEAL_BASE_URL is the management address: appeals come in through the proxy on the data "
    f"address and the proxy never passes them for the management address, so {_FORMS} are refused",
    "spelling": "APPEAL_BASE_URL writes its address in a form a browser rewrites before it sends it (a leading "
    f"zero, hex, one number, a final dot): the proxy does not know the address the browser sends, so {_FORMS} "
    "are refused",
    "port": f"the port in APPEAL_BASE_URL is not a number from 1 to 65535: {_NOWHERE}",
    "path": f"APPEAL_BASE_URL has a path after the host: {_ADDS}",
    "query": f"APPEAL_BASE_URL has a query (the part from ?) after the host: {_ADDS}",
    "fragment": f"APPEAL_BASE_URL has a fragment (the part from #) after the host: {_ADDS}",
    "ipv6": "APPEAL_BASE_URL is an IPv6 address: the proxy cannot pass appeals for an IPv6 address yet, so "
    f"{_FORMS} are refused; use the data address (IPv4) or a gateway name",
}
# APPEAL_BYPASS_HOST names the management address: passed over (config._resolve_appeal_bypass_host), so the
# filter exempts the appeal address's host and appeals work; but the admin set something that is ignored.
_BYPASS_IS_MANAGEMENT = (
    "APPEAL_BYPASS_HOST is the management address: it is ignored (the proxy never passes appeals for the "
    "management address) and appeals use the host of APPEAL_BASE_URL; remove the APPEAL_BYPASS_HOST line"
)
_SHOWN_HOST = re.compile(r"[a-z0-9._:\[\]-]{1,255}")


def base_host(url: str) -> str:
    """The host of an appeal base URL, lower case; "" when it has none (or is not http/https)."""
    try:
        parsed = urlparse((url or "").strip())
    except ValueError:
        return ""
    if parsed.scheme not in ("http", "https"):
        return ""
    return (parsed.hostname or "").strip().lower()


def problem(
    *, base_url: str, bypass_host: str, appliance: bool, data_ip: str = "", mgmt_ip: str = "", bypass_setting: str = ""
) -> str | None:
    """What is wrong with the appeal address of an appliance, in one sentence; None when it works.

    Not an appliance (the developer single-profile layout, a unit test): None. Loopback is right
    there, the browser and the proxy are on the same machine. data_ip and mgmt_ip: the appliance's
    addresses when known (the management address never carries appeals). bypass_setting:
    APPEAL_BYPASS_HOST as set, before the management address is passed over (said when it is one).
    """
    if not appliance:
        return None
    reason = unusable(base_url, data_ip, mgmt_ip)
    if reason:
        return _WHY[reason]
    host = base_host(base_url)
    if bypass_setting and is_management_host(bypass_setting, data_ip, mgmt_ip):
        return _BYPASS_IS_MANAGEMENT
    exempt = (bypass_host or "").strip().lower()
    if exempt != host:
        shown = exempt if _SHOWN_HOST.fullmatch(exempt) else "(none)" if not exempt else "a value that is no host name"
        return (
            f"the proxy passes appeals for the host {shown} (APPEAL_BYPASS_HOST) but the block "
            f"page posts them to {host} (APPEAL_BASE_URL): appeals and \"Continue anyway\" are refused"
        )
    return None
