"""Tests for the rule engine executor."""

from datetime import datetime, timedelta

from agent.parsers.base import NormalizedEvent, Severity
from ml.rules.engine import RuleEngine


def _ssh_failed_event(source_ip: str = "10.0.0.1") -> NormalizedEvent:
    return NormalizedEvent(
        timestamp=datetime(2026, 4, 9, 12, 0, 0),
        source="auth",
        event_type="ssh_failed",
        severity=Severity.MEDIUM,
        raw_message=f"Failed password for admin from {source_ip}",
        source_ip=source_ip,
        dest_port=22,
        metadata={"username": "admin"},
    )


def _network_event(
    source_ip: str = "10.0.0.1", dest_port: int = 80,
) -> NormalizedEvent:
    return NormalizedEvent(
        timestamp=datetime(2026, 4, 9, 12, 0, 0),
        source="network",
        event_type="connection_attempt",
        severity=Severity.LOW,
        raw_message=f"SYN {source_ip} -> target:{dest_port}",
        source_ip=source_ip,
        dest_port=dest_port,
    )


class TestRuleEngine:
    def test_no_match_below_threshold(self):
        engine = RuleEngine()
        matches = engine.evaluate(_ssh_failed_event())
        assert len(matches) == 0

    def test_brute_force_triggers_at_threshold(self):
        engine = RuleEngine()
        all_matches = []
        for _ in range(10):
            matches = engine.evaluate(_ssh_failed_event("192.168.1.100"))
            all_matches.extend(matches)
        assert len(all_matches) == 1
        assert all_matches[0].rule.rule_id == "BRUTE_001"
        assert all_matches[0].group_key == "192.168.1.100"

    def test_different_ips_dont_aggregate(self):
        engine = RuleEngine()
        for i in range(11):
            engine.evaluate(_ssh_failed_event(f"10.0.0.{i}"))
        assert len(engine.recent_matches) == 0

    def test_alert_dict_generation(self):
        engine = RuleEngine()
        all_matches = []
        for _ in range(10):
            matches = engine.evaluate(_ssh_failed_event("10.0.0.1"))
            all_matches.extend(matches)
        assert len(all_matches) == 1
        alert = engine.to_alert_dict(all_matches[0])
        assert alert["severity"] == "high"
        assert "SSH Brute Force" in str(alert["narrative"])

    def test_network_events_tracked(self):
        engine = RuleEngine()
        # Network events should be tracked but not trigger with few events
        engine.evaluate(_network_event())
        assert len(engine.recent_matches) == 0


def _ssh_failed_at(ts: datetime, source_ip: str = "10.0.0.1") -> NormalizedEvent:
    return NormalizedEvent(
        timestamp=ts,
        source="auth",
        event_type="ssh_failed",
        severity=Severity.MEDIUM,
        raw_message=f"Failed password for admin from {source_ip}",
        source_ip=source_ip,
        dest_port=22,
        metadata={"username": "admin"},
    )


class TestEventTimeWindows:
    def test_failures_spread_over_hours_do_not_aggregate(self):
        """Replayed or backlogged lines must be windowed by log time, not arrival time."""
        engine = RuleEngine()
        start = datetime(2026, 4, 9, 6, 0, 0)
        matches = []
        for i in range(30):  # one failure a minute for half an hour
            matches.extend(engine.evaluate(_ssh_failed_at(start + timedelta(minutes=i))))
        assert matches == []

    def test_burst_inside_window_still_fires(self):
        engine = RuleEngine()
        start = datetime(2026, 4, 9, 6, 0, 0)
        matches = []
        for i in range(10):
            matches.extend(engine.evaluate(_ssh_failed_at(start + timedelta(seconds=20 * i))))
        assert len(matches) == 1


class TestPortScanRule:
    def test_many_connections_to_one_port_is_not_a_scan(self):
        engine = RuleEngine()
        matches = []
        for _ in range(200):
            matches.extend(engine.evaluate(_network_event("10.0.0.50", dest_port=443)))
        assert [m for m in matches if m.rule.rule_id == "SCAN_001"] == []

    def test_fifty_distinct_ports_fire(self):
        engine = RuleEngine()
        matches = []
        for port in range(1, 51):
            matches.extend(engine.evaluate(_network_event("45.33.32.156", dest_port=port)))
        scans = [m for m in matches if m.rule.rule_id == "SCAN_001"]
        assert len(scans) == 1
        assert scans[0].group_key == "45.33.32.156"

    def test_repeated_ports_do_not_count_twice(self):
        engine = RuleEngine()
        matches = []
        for _ in range(3):
            for port in range(1, 40):
                matches.extend(engine.evaluate(_network_event("10.0.0.5", dest_port=port)))
        assert [m for m in matches if m.rule.rule_id == "SCAN_001"] == []
