"""Base classes and schemas for log parsing."""

from __future__ import annotations

import abc
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import Enum

__all__ = ["LogParser", "NormalizedEvent", "Severity", "parse_syslog_timestamp"]

# How far ahead of "now" a yearless timestamp may sit before we decide it
# belongs to last year. A day covers clock skew between hosts without
# mistaking a December line read in early January for next December.
_YEAR_ROLLOVER_GRACE = timedelta(days=1)


def parse_syslog_timestamp(ts_str: str, now: datetime | None = None) -> datetime:
    """Parse a yearless syslog timestamp such as ``Dec 31 23:59:58``.

    Syslog lines carry no year, so the current year is assumed unless that
    puts the line more than a day in the future, in which case it is from
    last year (a December line read in January). Returns a naive datetime
    in the log's own local wall-clock time, like the line itself.
    """
    now = now or datetime.now()
    candidate: datetime | None = None
    error: ValueError | None = None
    for year in (now.year, now.year - 1):
        try:
            ts = datetime.strptime(f"{year} {ts_str}", "%Y %b %d %H:%M:%S")
        except ValueError as exc:  # e.g. Feb 29 outside a leap year
            error = exc
            continue
        if ts <= now + _YEAR_ROLLOVER_GRACE:
            return ts
        candidate = candidate or ts
    if candidate is not None:
        return candidate
    assert error is not None
    raise error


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
