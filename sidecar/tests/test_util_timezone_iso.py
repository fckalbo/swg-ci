"""W11 slice 4 round 2a: ``util/timezone.ms_to_iso_utc`` and ``iso_utc_to_ms`` (slices 6, 7 and 10 reuse them).

``ms_to_iso_utc``: unix ms to ``YYYY-MM-DDTHH:MM:SS.mmmZ``, lossless from year 1 to year 9999. ``iso_utc_to_ms``:
ISO-8601 with ``Z``/``z`` or ``+HH:MM``/``-HH:MM`` to unix ms, digits past the millisecond truncated; anything
else (naive included) raises ``ValueError``. The expected values are computed here with datetime, not with the
helpers. The existing helpers of the module are unchanged (``test_timezone_regression.py``).
"""

from __future__ import annotations

import importlib
from datetime import datetime, timedelta, timezone

import pytest

UTC = timezone.utc
EPOCH = datetime(1970, 1, 1, tzinfo=UTC)


def _tz():
    return importlib.import_module("sidecar.app.util.timezone")


def _ms(dt: datetime) -> int:
    return (dt - EPOCH) // timedelta(milliseconds=1)


@pytest.mark.parametrize(
    "ms,text",
    [
        (0, "1970-01-01T00:00:00.000Z"),
        (1, "1970-01-01T00:00:00.001Z"),
        (-1, "1969-12-31T23:59:59.999Z"),
        (-86_400_000, "1969-12-31T00:00:00.000Z"),
        (_ms(datetime(2028, 2, 29, tzinfo=UTC)), "2028-02-29T00:00:00.000Z"),
        (_ms(datetime(2028, 2, 29, 23, 59, 59, 999_000, tzinfo=UTC)), "2028-02-29T23:59:59.999Z"),
        (_ms(datetime(9999, 12, 31, 23, 59, 59, 999_000, tzinfo=UTC)), "9999-12-31T23:59:59.999Z"),
        (_ms(datetime(1, 1, 1, tzinfo=UTC)), "0001-01-01T00:00:00.000Z"),
        (_ms(datetime(999, 6, 1, tzinfo=UTC)), "0999-06-01T00:00:00.000Z"),
    ],
)
def test_ms_and_iso_both_ways(ms: int, text: str) -> None:
    tz = _tz()
    assert tz.ms_to_iso_utc(ms) == text
    assert tz.iso_utc_to_ms(text) == ms


def test_the_epoch_without_a_fraction() -> None:
    assert _tz().iso_utc_to_ms("1970-01-01T00:00:00Z") == 0


@pytest.mark.parametrize(
    "text",
    [
        "2027-03-01T05:30:00+05:30",
        "2027-02-28T16:00:00-08:00",
        "2027-03-01T00:00:00+00:00",
        "2027-03-01T00:00:00-00:00",
        "2027-03-01T00:00:00Z",
        "2027-03-01T00:00:00z",
        "2027-03-01t00:00:00Z",
        "2027-03-01T00:00:00.000Z",
    ],
)
def test_every_zone_form_gives_the_same_instant(text: str) -> None:
    assert _tz().iso_utc_to_ms(text) == _ms(datetime(2027, 3, 1, tzinfo=UTC))


def test_an_offset_crossing_a_leap_day() -> None:
    # 2028-02-29T23:30 in -08:00 is 2028-03-01T07:30 UTC.
    assert _tz().iso_utc_to_ms("2028-02-29T23:30:00-08:00") == _ms(datetime(2028, 3, 1, 7, 30, tzinfo=UTC))
    assert _tz().ms_to_iso_utc(_ms(datetime(2028, 3, 1, 7, 30, tzinfo=UTC))) == "2028-03-01T07:30:00.000Z"


@pytest.mark.parametrize(
    "fraction,millis",
    [(".1", 100), (".12", 120), (".123", 123), (".123456", 123), (".999999", 999), (".123456789123", 123)],
)
def test_digits_past_the_millisecond_are_truncated_not_rounded(fraction: str, millis: int) -> None:
    base = _ms(datetime(2027, 3, 1, 12, 0, 0, tzinfo=UTC))
    assert _tz().iso_utc_to_ms(f"2027-03-01T12:00:00{fraction}Z") == base + millis


def test_round_trip_is_lossless() -> None:
    tz = _tz()
    samples = [0, 1, -1, 999, 1_000, 1_766_000_000_123, 2_000_000_000_001, -62_135_596_800_000, 253_402_300_799_999]
    samples += [k * 7_919_000_017 for k in range(-50, 50)]
    for ms in samples:
        assert tz.iso_utc_to_ms(tz.ms_to_iso_utc(ms)) == ms, ms


@pytest.mark.parametrize(
    "text",
    [
        "2027-03-01T00:00:00",  # naive
        "2027-03-01T00:00:00.123",  # naive with a fraction
        "2027-03-01",
        "2027-03-01T00:00Z",  # no seconds
        "2027-03-01 00:00:00Z",
        "2027-03-01T00:00:00+0530",
        "2027-03-01T00:00:00+05",
        " 2027-03-01T00:00:00Z",
        "2027-03-01T00:00:00Z ",
        "2027-03-01T00:00:00.Z",
        "2027-02-29T00:00:00Z",  # not a leap year
        "2027-13-01T00:00:00Z",
        "2027-03-01T24:00:00Z",
        "2027-03-01T23:59:60Z",  # a leap second
        "2027-03-01T00:00:00+24:00",
        "2027-03-01T00:00:00+05:60",
        "0000-01-01T00:00:00Z",
        "+2027-03-01T00:00:00Z",
        "tomorrow",
        "",
    ],
)
def test_iso_utc_to_ms_refuses_anything_else(text: str) -> None:
    with pytest.raises(ValueError):
        _tz().iso_utc_to_ms(text)


@pytest.mark.parametrize("value", [None, 0, 1_767_225_600_000, 1.5, True, b"2027-03-01T00:00:00Z"])
def test_iso_utc_to_ms_refuses_a_value_that_is_not_a_string(value) -> None:
    with pytest.raises(ValueError):
        _tz().iso_utc_to_ms(value)


@pytest.mark.parametrize("value", [True, False, 1.0, "0", None])
def test_ms_to_iso_utc_refuses_a_value_that_is_not_an_int(value) -> None:
    with pytest.raises(TypeError):
        _tz().ms_to_iso_utc(value)


@pytest.mark.parametrize("ms", [253_402_300_800_000, -62_135_596_800_001, 10**18, -(10**18)])
def test_ms_to_iso_utc_refuses_outside_years_1_to_9999(ms: int) -> None:
    with pytest.raises(ValueError):
        _tz().ms_to_iso_utc(ms)
