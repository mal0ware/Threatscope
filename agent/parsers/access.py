"""Parser for web server access logs (the common and combined formats of nginx and Apache)."""

from __future__ import annotations

import re
from datetime import datetime
from urllib.parse import unquote

from .base import LogParser, NormalizedEvent, Severity

__all__ = ["AccessLogParser"]


class AccessLogParser(LogParser):
    """One event per request line: who asked for which path, and the status sent back."""

    # 203.0.113.9 - - [25/Dec/2026:12:00:00 +0000] "GET /.env HTTP/1.1" 404 153 ...
    _REQUEST = re.compile(
        r'^(\S+) \S+ \S+ \[(\d\d/\w{3}/\d{4}:\d\d:\d\d:\d\d) [+-]\d{4}\] '
        r'"([A-Z]+) (\S+)(?: [^"]*)?" (\d{3}) '
    )

    def parse_line(self, line: str) -> NormalizedEvent | None:
        m = self._REQUEST.match(line)
        if not m:
            return None
        ip, stamp, method, target, status = m.groups()
        try:
            # Wall-clock time of the log, like the other parsers; the offset is dropped.
            timestamp = datetime.strptime(stamp, "%d/%b/%Y:%H:%M:%S")
        except ValueError:
            return None
        return NormalizedEvent(
            timestamp=timestamp,
            source="web",
            event_type="http_request",
            severity=Severity.INFO,
            raw_message=line.strip(),
            source_ip=ip,
            # The path without its query, percent-decoded once, so %2Eenv reads as .env.
            metadata={"method": method, "path": unquote(target.split("?", 1)[0]),
                      "status": int(status)},
        )
