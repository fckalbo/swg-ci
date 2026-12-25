"""RULING W9 RELEASE NOTES D1 (CTO): the Zabbix and Nagios READMEs follow the names ruling.

The release notes name only what Lab G tests, each with "not yet tested" or "to be tested":

- Zabbix: 7.0 LTS is the version to be tested; 6.0 will not be, so the README never presents 6.0 as
  supported (the generated 6.0 file may be listed only as not supported).
- The check is "Nagios-style", not yet tested; the README names neither Centreon nor Icinga.
"""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ZABBIX = ROOT / "monitoring/integrations/zabbix/README.md"
NAGIOS = ROOT / "monitoring/integrations/nagios/README.md"
CHECK = ROOT / "monitoring/integrations/nagios/check_amastan.py"


def _lines(path: Path) -> list[str]:
    return path.read_text(encoding="utf-8").splitlines()


def test_zabbix_readme_title_names_7_0_lts_only_to_be_tested() -> None:
    title = _lines(ZABBIX)[0]
    assert title.startswith("# "), title
    assert "7.0 LTS" in title and "to be tested" in title, title
    assert "6.0" not in title, title


def test_zabbix_readme_never_presents_6_0_as_supported() -> None:
    for n, line in enumerate(_lines(ZABBIX), start=1):
        if re.search(r"\b6\.0\b", line):
            assert "not supported" in line, f"{ZABBIX.name}:{n}: {line}"


def test_zabbix_readme_says_not_yet_tested() -> None:
    assert "not yet tested" in ZABBIX.read_text(encoding="utf-8").lower()


def test_nagios_readme_title_is_nagios_style_not_yet_tested() -> None:
    title = _lines(NAGIOS)[0]
    assert title.startswith("# "), title
    assert "Nagios-style" in title and "not yet tested" in title, title


def test_nagios_readme_names_neither_centreon_nor_icinga() -> None:
    for n, line in enumerate(_lines(NAGIOS), start=1):
        assert not re.search(r"centreon|icinga", line, re.I), f"{NAGIOS.name}:{n}: {line}"


def test_the_check_script_says_nagios_style_and_names_neither_centreon_nor_icinga() -> None:
    """RULING (CTO) W9 FOLLOW-UPS: the script's own description follows the README (item A)."""
    lines = _lines(CHECK)
    assert lines[1].startswith('"""Nagios-style check'), lines[1]
    for n, line in enumerate(lines, start=1):
        assert not re.search(r"centreon|icinga", line, re.I), f"{CHECK.name}:{n}: {line}"
