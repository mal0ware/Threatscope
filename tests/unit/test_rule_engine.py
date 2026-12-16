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


def _sudo(ts: datetime, user: str, ok: bool) -> NormalizedEvent:
    return NormalizedEvent(
        timestamp=ts,
        source="auth",
        event_type="sudo_command" if ok else "sudo_failed",
        severity=Severity.LOW,
        raw_message=f"sudo {'ok' if ok else 'failed'} for {user}",
        metadata={"username": user},
    )


class TestPrivEscRule:
    _T0 = datetime(2026, 4, 9, 12, 0, 0)

    def _priv(self, engine: RuleEngine, event: NormalizedEvent) -> list[str]:
        return [m.group_key for m in engine.evaluate(event) if m.rule.rule_id == "PRIV_001"]

    def test_plain_sudo_success_does_not_fire(self):
        engine = RuleEngine()
        fired = []
        for i in range(20):
            fired += self._priv(engine, _sudo(self._T0 + timedelta(minutes=i), "admin", True))
        assert fired == []

    def test_failure_then_success_fires(self):
        engine = RuleEngine()
        assert self._priv(engine, _sudo(self._T0, "dave", False)) == []
        assert self._priv(engine, _sudo(self._T0 + timedelta(seconds=30), "dave", True)) == [
            "dave"
        ]

    def test_failure_alone_does_not_fire(self):
        engine = RuleEngine()
        assert self._priv(engine, _sudo(self._T0, "dave", False)) == []

    def test_success_after_window_does_not_fire(self):
        engine = RuleEngine()
        self._priv(engine, _sudo(self._T0, "dave", False))
        assert self._priv(engine, _sudo(self._T0 + timedelta(minutes=5), "dave", True)) == []

    def test_failure_by_other_user_does_not_count(self):
        engine = RuleEngine()
        self._priv(engine, _sudo(self._T0, "eve", False))
        assert self._priv(engine, _sudo(self._T0 + timedelta(seconds=10), "dave", True)) == []


def _flow(ts: datetime, source_ip: str, bytes_out: int) -> NormalizedEvent:
    return NormalizedEvent(
        timestamp=ts,
        source="network",
        event_type="flow",
        severity=Severity.INFO,
        raw_message=f"flow {source_ip} {bytes_out}",
        source_ip=source_ip,
        dest_port=443,
        metadata={"bytes_out": bytes_out},
    )


class TestExfilRule:
    _T0 = datetime(2026, 4, 9, 9, 0, 0)

    def _exfil(self, engine: RuleEngine, event: NormalizedEvent) -> int:
        return sum(1 for m in engine.evaluate(event) if m.rule.rule_id == "EXFIL_001")

    def _baseline(self, engine: RuleEngine, ip: str, n: int = 40) -> None:
        for i in range(n):
            size = 40_000 + (i % 5) * 2_000
            assert self._exfil(engine, _flow(self._T0 + timedelta(minutes=i), ip, size)) == 0

    def test_ordinary_network_events_do_not_fire(self):
        """Events without byte counts (e.g. SYNs) are not transfers."""
        engine = RuleEngine()
        for _ in range(10):
            assert self._exfil(engine, _network_event("10.0.0.1", dest_port=80)) == 0

    def test_large_flow_above_baseline_fires(self):
        engine = RuleEngine()
        self._baseline(engine, "10.0.0.5")
        big = _flow(self._T0 + timedelta(hours=2), "10.0.0.5", 500_000_000)
        assert self._exfil(engine, big) == 1

    def test_normal_flow_after_baseline_does_not_fire(self):
        engine = RuleEngine()
        self._baseline(engine, "10.0.0.5")
        assert self._exfil(engine, _flow(self._T0 + timedelta(hours=2), "10.0.0.5", 43_000)) == 0

    def test_no_alert_without_baseline(self):
        engine = RuleEngine()
        self._baseline(engine, "10.0.0.5", n=10)
        big = _flow(self._T0 + timedelta(hours=2), "10.0.0.5", 500_000_000)
        assert self._exfil(engine, big) == 0

    def test_baselines_are_per_host(self):
        engine = RuleEngine()
        self._baseline(engine, "10.0.0.5")
        big = _flow(self._T0 + timedelta(hours=2), "10.0.0.6", 500_000_000)
        assert self._exfil(engine, big) == 0
