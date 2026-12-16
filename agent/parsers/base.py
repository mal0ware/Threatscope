"""Base classes and schemas for log parsing."""

from __future__ import annotations

import abc
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import Enum

__all__ = ["LogParser", "NormalizedEvent", "Severity", "parse_syslog_timestamp"]

# How far ahead of "now" a line may be stamped and still count as current.
# A day covers clock skew between the logging host and this one.
_YEAR_ROLLOVER_GRACE = timedelta(days=1)


def parse_syslog_timestamp(ts_str: str, now: datetime | None = None) -> datetime:
    """Parse a yearless syslog timestamp such as ``Dec 31 23:59:58``.

    Syslog lines carry no year. Next year, this year and last year are
    tried, and the latest one that is no more than a day ahead of ``now``
    wins: that is the reading closest to ``now`` without putting the line
    implausibly in the future. So ``Jan  1 00:00:05`` read at 23:59:59 on
    Dec 31 belongs to the coming year, and ``Dec 31 23:59:58`` read on
    Jan 1 belongs to the year that just ended. Returns a naive datetime in
    the log's own local wall-clock time, like the line itself.
    """
    now = now or datetime.now()
    error: ValueError | None = None
    for year in (now.year + 1, now.year, now.year - 1):
        try:
            ts = datetime.strptime(f"{year} {ts_str}", "%Y %b %d %H:%M:%S")
        except ValueError as exc:  # e.g. Feb 29 outside a leap year
            error = exc
            continue
        if ts <= now + _YEAR_ROLLOVER_GRACE:
            return ts
    if error is not None:
        raise error
    raise ValueError(f"no plausible year for {ts_str!r}")  # unreachable for valid input


class Severity(Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass(frozen=True, slots=True)
class NormalizedEvent:
    """Normalized security event schema.

    All log parsers emit this common structure regardless of source format.
    Immutable by design to prevent downstream mutation of event data.
    """

    timestamp: datetime
    source: str
    event_type: str
    severity: Severity
    raw_message: str
    source_ip: str | None = None
    dest_ip: str | None = None
    dest_port: int | None = None
    metadata: dict[str, object] = field(default_factory=dict)

    def to_dict(self) -> dict[str, object]:
        return {
            "timestamp": self.timestamp.isoformat(),
            "source": self.source,
            "event_type": self.event_type,
            "severity": self.severity.value,
            "raw_message": self.raw_message,
            "source_ip": self.source_ip,
            "dest_ip": self.dest_ip,
            "dest_port": self.dest_port,
            "metadata": self.metadata,
        }


class LogParser(abc.ABC):
    """Abstract base class for log source parsers."""

    @abc.abstractmethod
    def parse_line(self, line: str) -> NormalizedEvent | None:
        """Parse a single log line into a NormalizedEvent.

        Returns None if the line does not match any known pattern.
        """
