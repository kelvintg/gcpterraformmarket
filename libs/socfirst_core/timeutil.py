"""Timestamp helpers. Every timestamp in a normalized event is integer microseconds since the epoch
(the representation the Pub/Sub BigQuery subscription accepts for TIMESTAMP columns)."""
from __future__ import annotations

import re
from datetime import datetime, timezone

_ISO = re.compile(
    r"^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})(?:[.,](\d+))?\s*(Z|z|UTC|[+-]\d{2}:?\d{2})?$"
)


def now_micros() -> int:
    return int(datetime.now(timezone.utc).timestamp() * 1_000_000)


def micros_to_datetime(us: int) -> datetime:
    return datetime.fromtimestamp(us / 1_000_000, tz=timezone.utc)


def datetime_to_micros(dt: datetime) -> int:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return int(dt.timestamp() * 1_000_000)


def micros_to_iso(us: int) -> str:
    return micros_to_datetime(us).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def parse_iso(value: str | None) -> int | None:
    """Parse RFC 3339 / ISO 8601 (any number of fractional digits). Naive times are rejected (None)
    unless they carry an explicit offset, because device-local clocks are ambiguous."""
    if not value or not isinstance(value, str):
        return None
    m = _ISO.match(value.strip())
    if not m:
        return None
    y, mo, d, h, mi, s, frac, tz = m.groups()
    if tz is None:
        return None
    micros = int((frac or "0")[:6].ljust(6, "0"))
    try:
        dt = datetime(int(y), int(mo), int(d), int(h), int(mi), int(s), micros, tzinfo=timezone.utc)
    except ValueError:
        return None
    if tz not in ("Z", "z", "UTC"):
        sign = 1 if tz[0] == "+" else -1
        tz = tz[1:].replace(":", "")
        offset = sign * (int(tz[:2]) * 3600 + int(tz[2:]) * 60)
        return datetime_to_micros(dt) - offset * 1_000_000
    return datetime_to_micros(dt)


def parse_any(value, fallback: int | None = None) -> int | None:
    """Best effort: ISO strings with offset, epoch seconds / milliseconds / microseconds."""
    if value is None or value == "":
        return fallback
    if isinstance(value, (int, float)) or (isinstance(value, str) and value.isdigit()):
        n = float(value)
        if n > 1e17:  # nanoseconds
            return int(n / 1000)
        if n > 1e14:  # microseconds
            return int(n)
        if n > 1e11:  # milliseconds
            return int(n * 1000)
        if n > 1e8:  # seconds
            return int(n * 1_000_000)
        return fallback
    if isinstance(value, str):
        parsed = parse_iso(value)
        if parsed is not None:
            return parsed
    return fallback


def plausible(us: int | None, reference: int) -> bool:
    """Reject clocks that are more than 1 day in the future or 400 days in the past."""
    if us is None:
        return False
    return reference - 400 * 86400 * 1_000_000 <= us <= reference + 86400 * 1_000_000
