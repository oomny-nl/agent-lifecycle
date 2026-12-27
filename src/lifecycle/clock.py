"""Registry clock: real time plus an offset that can only advance in demo mode.

The lifecycle, OpenFGA conditions and audit entries use the same test clock.
Agent assertions use wall time.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from lifecycle.duration import MAX_DURATION


def parse_timestamp(text: str) -> datetime:
    """Convert a SCIM/ISO 8601 dateTime to a timezone-aware `datetime` (UTC).

    Raises:
        ValueError: For a value that is unreadable or has no time zone, or an instant that falls
            outside the range of `datetime` in UTC.
    """
    value = datetime.fromisoformat(text.replace("Z", "+00:00"))
    if value.tzinfo is None:
        raise ValueError(f"timestamp {text!r} has no time zone; use for example ...Z")
    try:
        return value.astimezone(UTC)
    except OverflowError as error:
        raise ValueError(f"timestamp {text!r} is outside the date range in UTC") from error


def iso(timestamp: datetime) -> str:
    """Time as ISO 8601 in UTC with `Z`, in milliseconds."""
    return timestamp.astimezone(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


class Clock:
    """Clock with an offset that can be advanced.

    Args:
        demo_mode: Only then may the offset change.
    """

    def __init__(self, demo_mode: bool = False) -> None:
        self.demo_mode = demo_mode
        self._offset = timedelta(0)

    @property
    def offset(self) -> timedelta:
        """Current offset from real time."""
        return self._offset

    def now(self) -> datetime:
        """Registry time (UTC)."""
        return datetime.now(UTC) + self._offset

    def restore(self, offset: timedelta) -> None:
        """Restore the offset after a restart, so that registry time does not jump back.

        Raises:
            PermissionError: For an offset outside demo mode.
        """
        if offset and not self.demo_mode:
            raise PermissionError(
                "the audit log contains demo clock steps, but DEMO_CLOCK is off; start with "
                "DEMO_CLOCK=1 or with an empty registry"
            )
        self._offset = offset

    def advance(self, duration: timedelta) -> datetime:
        """Advance the clock; never back.

        Raises:
            PermissionError: Outside demo mode.
            ValueError: For a zero or negative duration, or a total offset above 100 years.
        """
        if not self.demo_mode:
            raise PermissionError("the registry clock can only be changed with DEMO_CLOCK=1")
        if duration <= timedelta(0):
            raise ValueError("the clock only moves forward")
        if self._offset + duration > MAX_DURATION:
            raise ValueError(f"the demo clock can be at most {MAX_DURATION.days} days ahead")
        self._offset += duration
        return self.now()
