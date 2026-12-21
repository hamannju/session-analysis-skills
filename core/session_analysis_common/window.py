"""DST-safe half-open `[start_utc, end_exclusive_utc)` time window utilities."""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import date, datetime, time, timedelta, timezone
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

DEFAULT_TIMEZONE = "Europe/Berlin"
UTC = timezone.utc

_FRAC_ISO_RE = re.compile(
    r"^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2})(?:\.(\d+))?([+-]\d{2}:\d{2}|Z)?$"
)


def resolve_timezone(tz_name: str | None = None) -> ZoneInfo:
    """Resolve an IANA timezone name cleanly, raising ValueError with a helpful hint."""
    name = tz_name or DEFAULT_TIMEZONE
    try:
        return ZoneInfo(name)
    except ZoneInfoNotFoundError as exc:
        raise ValueError(
            f"Unknown timezone '{name}'. Ensure tzdata is installed (`uv run --no-project --with tzdata ...`)."
        ) from exc


def format_iso_utc(dt: datetime, *, timespec: str = "auto") -> str:
    """Format a timezone-aware datetime as canonical ISO-8601 UTC with `Z`."""
    return dt.astimezone(UTC).isoformat(timespec=timespec).replace("+00:00", "Z")


def resolve_strict_local_datetime(raw: str, tz: ZoneInfo) -> datetime:
    """Parse an ISO datetime string, rejecting ambiguous or non-existent DST local times."""
    text = raw.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    dt = datetime.fromisoformat(text)
    if dt.tzinfo is not None:
        return dt.astimezone(UTC)
    fold_zero = dt.replace(tzinfo=tz, fold=0)
    fold_one = dt.replace(tzinfo=tz, fold=1)
    valid_zero = fold_zero.astimezone(UTC).astimezone(tz).replace(tzinfo=None) == dt
    valid_one = fold_one.astimezone(UTC).astimezone(tz).replace(tzinfo=None) == dt
    if not valid_zero and not valid_one:
        raise ValueError(
            f"local time {raw!r} does not exist in {tz.key}; provide an explicit UTC offset"
        )
    if valid_zero and valid_one and fold_zero.utcoffset() != fold_one.utcoffset():
        raise ValueError(
            f"local time {raw!r} is ambiguous in {tz.key}; provide an explicit UTC offset"
        )
    return (fold_zero if valid_zero else fold_one).astimezone(UTC)


def parse_iso_timestamp(
    value: object,
    *,
    allow_naive_utc: bool = True,
    epoch_unit: str = "auto",
) -> datetime | None:
    """Parse an ISO-8601 string or epoch seconds/milliseconds into a UTC datetime.

    Parameters
    ----------
    allow_naive_utc:
        When True (default), naive ISO strings without a timezone offset are treated as UTC.
        When False, naive ISO strings return None.
    epoch_unit:
        `"auto"` treats numeric values > 1e12 as milliseconds and others as seconds;
        `"seconds"` always treats numeric values as seconds;
        `"milliseconds"` always divides numeric values by 1000.0;
        `"none"` rejects numeric inputs.
    """
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        if epoch_unit == "none":
            return None
        if epoch_unit == "auto" and value <= 0:
            return None
        if epoch_unit == "milliseconds":
            seconds = float(value) / 1000.0
        elif epoch_unit == "seconds":
            seconds = float(value)
        else:
            seconds = float(value) / 1000.0 if value > 1e12 else float(value)
        try:
            return datetime.fromtimestamp(seconds, tz=UTC)
        except (OverflowError, OSError, ValueError):
            return None
    if not isinstance(value, str):
        return None
    raw = value.strip()
    if not raw or raw.startswith("0001-01-01"):
        return None
    if raw.endswith("Z"):
        iso = raw[:-1] + "+00:00"
    else:
        iso = raw
    try:
        dt = datetime.fromisoformat(iso)
    except ValueError:
        m = _FRAC_ISO_RE.match(raw)
        if not m:
            return None
        base, frac, off = m.groups()
        frac_us = ("." + frac[:6].ljust(6, "0")) if frac else ""
        off_str = "+00:00" if off == "Z" else (off or ("+00:00" if allow_naive_utc else ""))
        try:
            dt = datetime.fromisoformat(f"{base.replace(' ', 'T')}{frac_us}{off_str}")
        except ValueError:
            return None
    if dt.tzinfo is None:
        if not allow_naive_utc:
            return None
        dt = dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


@dataclass(frozen=True)
class TimeWindow:
    """Canonical half-open analysis interval `[start_utc, end_exclusive_utc)`."""

    start_utc: datetime
    end_exclusive_utc: datetime
    timezone_name: str
    start_local: datetime
    end_exclusive_local: datetime

    @property
    def start_iso(self) -> str:
        return format_iso_utc(self.start_utc)

    @property
    def end_exclusive_iso(self) -> str:
        return format_iso_utc(self.end_exclusive_utc)

    def contains(self, dt: datetime | None) -> bool:
        return is_timestamp_in_window(dt, self.start_utc, self.end_exclusive_utc)


def is_timestamp_in_window(
    dt: datetime | None,
    start_utc: datetime,
    end_exclusive_utc: datetime,
) -> bool:
    """Half-open interval check: `start_utc <= dt < end_exclusive_utc`."""
    if dt is None:
        return False
    dt_utc = dt.astimezone(UTC) if dt.tzinfo is not None else dt.replace(tzinfo=UTC)
    return start_utc <= dt_utc < end_exclusive_utc


def _parse_local_boundary(raw: str, tz: ZoneInfo, *, is_end: bool) -> datetime:
    text = raw.strip()
    if len(text) == 10 and text[4] == "-" and text[7] == "-":
        parsed_date = date.fromisoformat(text)
        if is_end:
            # Inclusive YYYY-MM-DD end date -> exclusive next local midnight.
            next_day = parsed_date + timedelta(days=1)
            return datetime.combine(next_day, time.min, tzinfo=tz)
        return datetime.combine(parsed_date, time.min, tzinfo=tz)

    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    dt = datetime.fromisoformat(text)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=tz)
    else:
        dt = dt.astimezone(tz)
    return dt


def build_time_window(
    *,
    start: str | None = None,
    end: str | None = None,
    days: int | None = None,
    tz_name: str = DEFAULT_TIMEZONE,
    now_utc: datetime | None = None,
) -> TimeWindow:
    """Construct a half-open `TimeWindow` from CLI arguments."""
    tz = resolve_timezone(tz_name)
    now_dt = (now_utc or datetime.now(tz=UTC)).astimezone(UTC)
    now_local = now_dt.astimezone(tz)

    if start:
        start_local = _parse_local_boundary(start, tz, is_end=False)
        if end:
            end_local = _parse_local_boundary(end, tz, is_end=True)
        else:
            # Default end: next local midnight after `now_local` (inclusive of today).
            end_local = datetime.combine(now_local.date() + timedelta(days=1), time.min, tzinfo=tz)
    else:
        lookback = days if days is not None else 7
        if lookback <= 0:
            raise ValueError(f"--days must be > 0, got {lookback}")
        end_local = (
            _parse_local_boundary(end, tz, is_end=True)
            if end
            else datetime.combine(now_local.date() + timedelta(days=1), time.min, tzinfo=tz)
        )
        start_local = datetime.combine(
            end_local.date() - timedelta(days=lookback),
            time.min,
            tzinfo=tz,
        )

    start_utc = start_local.astimezone(UTC)
    end_exclusive_utc = end_local.astimezone(UTC)
    if end_exclusive_utc <= start_utc:
        raise ValueError(
            f"Empty or inverted time window: start={format_iso_utc(start_utc)} >= end={format_iso_utc(end_exclusive_utc)}"
        )

    return TimeWindow(
        start_utc=start_utc,
        end_exclusive_utc=end_exclusive_utc,
        timezone_name=tz_name,
        start_local=start_local,
        end_exclusive_local=end_local,
    )
