"""Timestamps of Windows CIM answers (JSON ``/Date(ms)/`` or ISO 8601 with an explicit offset) as 100 ns ticks since 1970-01-01 UTC."""
from __future__ import annotations

from datetime import datetime, timezone
import re

_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
TICKS_PER_SECOND = 10_000_000
_JSON_DATE = re.compile(r"/Date\((-?[0-9]{1,15})(?:[+-](?:[01][0-9]|2[0-3])[0-5][0-9])?\)/")
_ISO_DATE = re.compile(
    r"([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2})"
    r"(?:\.([0-9]{1,7}))?(Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])"
)


def timestamp_ticks(value: object) -> int | None:
    if not isinstance(value, str):
        return None
    json_date = _JSON_DATE.fullmatch(value)
    if json_date:
        # The wire timestamp is UTC milliseconds. The optional offset marks a local representation.
        return int(json_date[1]) * 10_000
    iso_date = _ISO_DATE.fullmatch(value)
    if not iso_date or iso_date[3] == "-00:00":
        return None
    try:
        instant = datetime.fromisoformat(iso_date[1] + iso_date[3])
        delta = instant - _EPOCH
    except (ValueError, OverflowError):
        return None
    # Preserve all seven fractional digits used by .NET, including a single 100ns tick.
    fractions = int((iso_date[2] or "").ljust(7, "0"))
    return (delta.days * 86_400 + delta.seconds) * TICKS_PER_SECOND + fractions
