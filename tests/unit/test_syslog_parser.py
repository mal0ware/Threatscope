"""Tests for syslog parser."""

import pytest

from agent.parsers.base import Severity
from agent.parsers.syslog import SyslogParser


@pytest.fixture
def parser():
    return SyslogParser()


class TestSyslogParser:
    def test_standard_syslog_line(self, parser):
        line = "Apr  9 10:30:01 webserver CRON[12345]: (root) CMD (/usr/local/bin/backup.sh)"
        event = parser.parse_line(line)

        assert event is not None
        assert event.source == "syslog"
        assert event.event_type == "syslog_CRON"
        assert event.severity == Severity.INFO
        assert event.metadata["hostname"] == "webserver"
        assert event.metadata["process"] == "CRON"

    def test_error_severity_detection(self, parser):
        line = "Apr  9 10:30:01 host kernel[0]: segfault at 0000000000000000 rip 00007f"
        event = parser.parse_line(line)

        assert event is not None
        assert event.severity == Severity.HIGH

    def test_oom_severity_detection(self, parser):
        line = "Apr  9 10:30:01 host kernel[0]: Out of memory: Killed process 1234 (java)"
        event = parser.parse_line(line)

        assert event is not None
        assert event.severity == Severity.HIGH

    def test_critical_panic(self, parser):
        line = "Apr  9 10:30:01 host kernel[0]: Kernel panic - not syncing: Fatal exception"
        event = parser.parse_line(line)

        assert event is not None
        assert event.severity == Severity.CRITICAL

    def test_malformed_line_returns_none(self, parser):
        assert parser.parse_line("not a syslog line at all") is None

    def test_empty_line_returns_none(self, parser):
        assert parser.parse_line("") is None


class TestYearRollover:
    def test_december_line_read_in_january_is_last_year(self):
        from datetime import datetime

        from agent.parsers.base import parse_syslog_timestamp

        now = datetime(2027, 1, 2, 9, 0, 0)
        assert parse_syslog_timestamp("Dec 31 23:59:58", now).year == 2026
        assert parse_syslog_timestamp("Jan  2 08:59:00", now).year == 2027

    def test_small_future_skew_keeps_current_year(self):
        from datetime import datetime

        from agent.parsers.base import parse_syslog_timestamp

        now = datetime(2027, 1, 2, 9, 0, 0)
        assert parse_syslog_timestamp("Jan  2 15:00:00", now).year == 2027

    def test_leap_day_after_leap_year(self):
        from datetime import datetime

        from agent.parsers.base import parse_syslog_timestamp

        now = datetime(2029, 3, 1, 9, 0, 0)
        assert parse_syslog_timestamp("Feb 29 12:00:00", now).year == 2028

    def test_parser_never_returns_a_far_future_time(self):
        from datetime import datetime, timedelta

        from agent.parsers.syslog import SyslogParser

        event = SyslogParser().parse_line("Dec 31 23:59:59 host cron[1]: (root) CMD (true)")
        assert event is not None
        assert event.timestamp <= datetime.now() + timedelta(days=1)


class TestNewYearBoundary:
    def test_january_line_read_just_before_midnight_is_next_year(self):
        from datetime import datetime

        from agent.parsers.base import parse_syslog_timestamp

        now = datetime(2026, 12, 31, 23, 59, 59)
        assert parse_syslog_timestamp("Jan  1 00:00:05", now) == datetime(2027, 1, 1, 0, 0, 5)

    def test_december_line_read_just_after_midnight_is_last_year(self):
        from datetime import datetime

        from agent.parsers.base import parse_syslog_timestamp

        now = datetime(2027, 1, 1, 0, 0, 3)
        assert parse_syslog_timestamp("Dec 31 23:59:58", now) == datetime(2026, 12, 31, 23, 59, 58)

    def test_mid_year_old_line_stays_in_the_past(self):
        from datetime import datetime

        from agent.parsers.base import parse_syslog_timestamp

        now = datetime(2026, 6, 10, 12, 0, 0)
        assert parse_syslog_timestamp("Dec  5 08:00:00", now).year == 2025
        assert parse_syslog_timestamp("Jun 10 11:00:00", now).year == 2026
