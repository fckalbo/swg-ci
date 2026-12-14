#!/usr/bin/env python3
"""amastan-stack-up prepare helper: where the block page's forms post (APPEAL_BASE_URL).

The block page's appeal form and the warning page's "Continue anyway" post to
``{APPEAL_BASE_URL}/appeal``. A browser never sends a loopback address to its proxy, so on an
appliance that URL must be one the staff PC hands to the proxy and the proxy's filter hands to
the sidecar: the data role, ``http://<SWG_DATA_IP>`` (the proxy listens there on port 80).

The compose files already give the sidecars that value when APPEAL_BASE_URL is not set
(``${APPEAL_BASE_URL:-http://${SWG_DATA_IP:-127.0.0.1}}``). This helper is the stack start's
side of the same rule, with what a compose default cannot do: an explicit value that cannot
work on an appliance (``unusable`` below: loopback in any spelling, the management address, a
path, a control character, ...) is replaced. Nothing is written to the stack .env, so a later
change of the data address (runtime-set SWG_DATA_IP) is followed at the next start.

Host Python, standard library only. Never reads a request: the address comes from Setup.

Mode (stdout carries the result; errors go to stderr, exit 1):
  resolve DOTENV   Print ONE line for this start, five fields with one blank between them:
                     appeal-base/1 WHY REASON BASE HOST
                   WHY     explicit  APPEAL_BASE_URL is set and usable: kept as it is
                           derived   it is not set: http://<SWG_DATA_IP>
                           replaced  it is set and not usable: http://<SWG_DATA_IP>
                           unknown   it is not usable and there is no data address: left as it is
                   REASON  why the set value is not usable (a word of REASONS), "-" when it is
                   BASE    http://<SWG_DATA_IP> for derived and replaced: what the stack start
                           exports; "-" for explicit (the value that was judged stays) and
                           for unknown
                   HOST    the exemption host the sidecar will put in the Wasm filter's
                           appeal_bypass_host (sidecar/app/config.py _resolve_appeal_bypass_host):
                           APPEAL_BYPASS_HOST from DOTENV when set, else the appeal base's host,
                           never the management address; "-" when it is not a plain host
                   No field can hold a blank or a control character: BASE is only ever the
                   data address and HOST is printed only when it is made of a host's
                   characters, so no value can split the line or add one (the stack start
                   refuses any other line).
                   APPEAL_BASE_URL, SWG_DATA_IP and SWG_MGMT_IP: the environment (runtime.env)
                   when it has them, else DOTENV (the stack .env, last line wins), as compose
                   reads them. A byte of DOTENV that is not UTF-8 is read as U+FFFD: the line
                   it is in is judged like any other.
"""

from __future__ import annotations

import ipaddress
import os
import re
import sys
from urllib.parse import urlparse

EXPLICIT, DERIVED, REPLACED, UNKNOWN = "explicit", "derived", "replaced", "unknown"
DEFAULT_BYPASS_HOST = "127.0.0.1"  # sidecar/app/config.py, when nothing gives a host
HANDOVER = "appeal-base/1"
_BASE_FIELD = re.compile(r"http://[0-9]{1,3}(?:\.[0-9]{1,3}){3}")
_HOST_FIELD = re.compile(r"[a-z0-9._:\[\]-]+")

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


def base_host(url: str) -> str:
    """The host of an appeal base URL, lower case; "" when it has none (or is not http/https)."""
    try:
        parsed = urlparse((url or "").strip())
    except ValueError:
        return ""
    if parsed.scheme not in ("http", "https"):
        return ""
    return (parsed.hostname or "").strip().lower()


def data_address(raw: str) -> str:
    """SWG_DATA_IP as Setup wrote it (one IPv4 address, never loopback or 0.0.0.0), else ""."""
    try:
        ip = ipaddress.ip_address((raw or "").strip())
    except ValueError:
        return ""
    if ip.version != 4 or ip.is_loopback or ip.is_unspecified:
        return ""
    return str(ip)


def decide(explicit: str, data_ip: str, mgmt_ip: str = "") -> tuple[str, str]:
    """(why, the appeal base the sidecars get) for an appliance start."""
    explicit = explicit or ""
    reason = unusable(explicit, data_ip, mgmt_ip)
    explicit = explicit.strip().rstrip("/")
    if not reason:
        return EXPLICIT, explicit
    data = data_address(data_ip)
    if not data:
        return UNKNOWN, explicit
    return (DERIVED if reason == "empty" else REPLACED), f"http://{data}"


def bypass_host(appeal_base: str, explicit_bypass: str = "", data_ip: str = "", mgmt_ip: str = "") -> str:
    """The exemption host the sidecar derives (mirror of config._resolve_appeal_bypass_host):
    the explicit one, else the appeal base's, and neither when it is the management address.

    F-170: a loopback explicit bypass is replaced with the data address (same as the sidecar),
    and when there is no usable data address the next host in line is used (base host / default).
    """
    explicit_bypass = (explicit_bypass or "").strip().lower()
    if explicit_bypass and not is_management_host(explicit_bypass, data_ip, mgmt_ip):
        # Same loopback spellings the sidecar treats as unusable for a LAN form host.
        whole = (
            f"[{explicit_bypass}]"
            if ":" in explicit_bypass and not explicit_bypass.startswith("[")
            else explicit_bypass
        )
        why = host_verdict(whole, data_ip, mgmt_ip)
        if why != "loopback" and ":" in explicit_bypass and not explicit_bypass.startswith("["):
            why = host_verdict(explicit_bypass.split(":")[0], data_ip, mgmt_ip)
        if why == "loopback":
            data = data_address(data_ip)
            if data:
                return data
            # No usable data address yet: fall through like the sidecar (base / default).
        else:
            return explicit_bypass
    try:
        host = (urlparse((appeal_base or "").strip()).hostname or "").strip().lower()
    except ValueError:
        host = ""
    if host and not is_management_host(host, data_ip, mgmt_ip):
        return host
    return DEFAULT_BYPASS_HOST


def read_dotenv(path: str) -> dict[str, str]:
    """KEY=VALUE lines of the stack .env (last line wins, one pair of quotes removed). Missing file: {}.

    A byte that is not UTF-8 becomes U+FFFD, so one bad byte anywhere in the file does not stop
    the stack start: a value with it in is no usable appeal address and no address at all."""
    out: dict[str, str] = {}
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            lines = f.read().splitlines()
    except FileNotFoundError:
        return out
    for line in lines:
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
            value = value[1:-1]
        out[key.strip()] = value
    return out


def _settings(environ, dotenv: dict[str, str]) -> tuple[str, str, str]:
    """(APPEAL_BASE_URL, SWG_DATA_IP, SWG_MGMT_IP) of this start: the environment (runtime.env) when
    it has them, else the stack .env. As given: the rule refuses a control character anywhere."""
    def setting(key: str) -> str:
        value = environ.get(key) or ""
        return value if value.strip(" ") else (dotenv.get(key) or "")

    return setting("APPEAL_BASE_URL"), setting("SWG_DATA_IP"), setting("SWG_MGMT_IP")


def resolve(environ, dotenv: dict[str, str]) -> tuple[str, str, str]:
    explicit, data_ip, mgmt_ip = _settings(environ, dotenv)
    why, base = decide(explicit, data_ip, mgmt_ip)
    # The sidecars read APPEAL_BYPASS_HOST from the .env only (env_file), never from this shell.
    return why, base, bypass_host(base, dotenv.get("APPEAL_BYPASS_HOST") or "", data_ip, mgmt_ip)


def handover(environ, dotenv: dict[str, str]) -> str:
    """The one line the stack start reads (the module text has the format). Whatever the settings
    hold, the line is made of fixed words, the data address and a host's characters."""
    explicit, data_ip, mgmt_ip = _settings(environ, dotenv)
    why, base, host = resolve(environ, dotenv)
    reason = "-" if why == EXPLICIT else unusable(explicit, data_ip, mgmt_ip)
    if why not in (DERIVED, REPLACED) or not _BASE_FIELD.fullmatch(base):
        base = "-"
    if not _HOST_FIELD.fullmatch(host):
        host = "-"
    return f"{HANDOVER} {why} {'-' if reason == 'empty' else reason} {base} {host}"


def main(argv: list[str]) -> int:
    if len(argv) != 2 or argv[0] != "resolve":
        print("appeal-base: usage: resolve DOTENV", file=sys.stderr)
        return 1
    try:
        dotenv = read_dotenv(argv[1])
    except OSError as exc:
        print(f"appeal-base: cannot read {argv[1]}: {type(exc).__name__}", file=sys.stderr)
        return 1
    print(handover(os.environ, dotenv))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
