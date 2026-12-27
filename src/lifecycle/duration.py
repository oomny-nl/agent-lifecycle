"""ISO 8601 durations for periods in the SCIM record (`P90D`, `P14D`, `PT2S`).

Supported: weeks, days, hours, minutes and seconds; not years and months (their length depends on
the calendar). That is enough for review and confirmation periods.
"""

from __future__ import annotations

import re
from datetime import timedelta

_DURATION = re.compile(
    r"^P(?!$)(?:(?P<w>\d+)W)?(?:(?P<d>\d+)D)?"
    r"(?:T(?!$)(?:(?P<h>\d+)H)?(?:(?P<m>\d+)M)?(?:(?P<s>\d+(?:\.\d+)?)S)?)?$"
)
# Well above any sensible period and far within the range of `datetime`.
MAX_DURATION = timedelta(days=36525)


def parse_duration(text: str) -> timedelta:
    """Convert an ISO 8601 duration to a `timedelta`.

    Args:
        text: For example `P90D`, `P2W`, `PT36H`, `PT2S` or `P1DT12H`.

    Returns:
        The duration.

    Raises:
        ValueError: For an empty, negative, calendar-dependent (years, months), malformed or too
            long duration (more than 100 years).
    """
    found = _DURATION.match(text.strip())
    if found is None:
        raise ValueError(
            f"invalid ISO 8601 duration {text!r}; use for example P90D, P2W or PT2S "
            "(years and months are not supported)"
        )
    parts = {k: float(v) for k, v in found.groupdict().items() if v is not None}
    try:
        duration = timedelta(
            weeks=parts.get("w", 0),
            days=parts.get("d", 0),
            hours=parts.get("h", 0),
            minutes=parts.get("m", 0),
            seconds=parts.get("s", 0),
        )
    except OverflowError:
        duration = MAX_DURATION + timedelta(days=1)
    if duration <= timedelta(0):
        raise ValueError(f"duration {text!r} must be greater than zero")
    if duration > MAX_DURATION:
        raise ValueError(f"duration {text!r} exceeds the maximum of {MAX_DURATION.days} days")
    return duration
