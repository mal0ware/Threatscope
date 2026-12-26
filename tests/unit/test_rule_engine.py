"""Tests for the rule engine executor."""

from datetime import datetime, timedelta
from pathlib import Path

from agent.parsers import parser_for_path
from agent.parsers.auth import AuthLogParser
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


class TestExfilBaselineRobustness:
    _T0 = datetime(2026, 4, 9, 9, 0, 0)

    def _fires(self, engine: RuleEngine, ip: str, minute: int, size: int) -> bool:
        event = _flow(self._T0 + timedelta(minutes=minute), ip, size)
        return any(m.rule.rule_id == "EXFIL_001" for m in engine.evaluate(event))

    def test_perfectly_regular_beacon_can_still_fire(self):
        """Zero variance must not disable the rule."""
        engine = RuleEngine()
        for i in range(40):
            assert not self._fires(engine, "10.0.0.9", i, 512)
        assert not self._fires(engine, "10.0.0.9", 41, 1_024)  # 2x: noise
        assert self._fires(engine, "10.0.0.9", 42, 50_000_000)

    # Alerts are deduplicated per host per 10-minute window, so the flows
    # below are spaced 11 minutes apart to look at every flow's verdict.

    def _learn(self, engine: RuleEngine, ip: str = "10.0.0.5") -> None:
        for i in range(40):
            self._fires(engine, ip, i, 40_000 + (i % 5) * 2_000)

    def test_flagged_flows_do_not_poison_the_baseline(self):
        engine = RuleEngine()
        self._learn(engine)
        fired = [self._fires(engine, "10.0.0.5", 60 + 11 * i, 10_000_000) for i in range(25)]
        assert all(fired)

    def test_gradual_ramp_up_is_caught_and_stays_caught(self):
        engine = RuleEngine()
        self._learn(engine)
        size, fired = 40_000.0, []
        for i in range(25):
            size *= 1.25
            fired.append(self._fires(engine, "10.0.0.5", 60 + 11 * i, int(size)))
        assert any(fired)
        first = fired.index(True)
        assert all(fired[first:])

    def test_one_huge_flow_does_not_hide_the_next(self):
        engine = RuleEngine()
        self._learn(engine)
        assert self._fires(engine, "10.0.0.5", 50, 2_000_000_000)
        assert self._fires(engine, "10.0.0.5", 61, 5_000_000)

    def test_one_long_upload_raises_one_alert_per_window(self):
        engine = RuleEngine()
        self._learn(engine)
        start = self._T0 + timedelta(minutes=60)
        alerts = 0
        for i in range(20):  # 20 big flows inside five minutes
            event = _flow(start + timedelta(seconds=15 * i), "10.0.0.5", 50_000_000)
            alerts += sum(1 for m in engine.evaluate(event) if m.rule.rule_id == "EXFIL_001")
        assert alerts == 1
        later = _flow(start + timedelta(minutes=11), "10.0.0.5", 50_000_000)
        assert any(m.rule.rule_id == "EXFIL_001" for m in engine.evaluate(later))

    def test_future_stamped_flow_does_not_silence_the_host(self):
        engine = RuleEngine()
        self._learn(engine)
        assert self._fires(engine, "10.0.0.5", 300 * 24 * 60, 50_000_000)  # +300 days
        assert self._fires(engine, "10.0.0.5", 60, 50_000_000)

    def test_dedupe_is_per_host(self):
        engine = RuleEngine()
        self._learn(engine, "10.0.0.5")
        self._learn(engine, "10.0.0.6")
        assert self._fires(engine, "10.0.0.5", 60, 50_000_000)
        assert self._fires(engine, "10.0.0.6", 60, 50_000_000)

    def test_permanent_shift_is_relearned(self):
        """A host whose normal traffic moves to 100x stops alerting after a sustained run."""
        engine = RuleEngine()
        self._learn(engine)
        fired = [
            self._fires(engine, "10.0.0.5", 60 + 2 * i, 4_000_000 + (i % 7) * 100_000)
            for i in range(200)
        ]
        assert fired[0]
        assert sum(fired) <= 7  # one per 10-minute window until the run re-baselines
        assert not any(fired[40:])
        # The new baseline still catches a jump from the new level.
        assert self._fires(engine, "10.0.0.5", 60 + 2 * 200 + 30, 4_000_000_000)

    def test_interleaved_normal_flows_prevent_relearning(self):
        """Ordinary flows between big ones break the run, so the alerting continues."""
        engine = RuleEngine()
        self._learn(engine)
        fired = []
        for i in range(60):
            minute = 60 + 11 * i
            fired.append(self._fires(engine, "10.0.0.5", minute, 50_000_000))
            self._fires(engine, "10.0.0.5", minute + 1, 41_000)
        assert all(fired)


class TestWindowClockRobustness:
    _T0 = datetime(2026, 4, 9, 6, 0, 0)

    def _brute(self, engine: RuleEngine, ts: datetime) -> int:
        return sum(1 for m in engine.evaluate(_ssh_failed_at(ts, "45.1.1.1"))
                   if m.rule.rule_id == "BRUTE_001")

    def test_out_of_order_burst_fires_once(self):
        engine = RuleEngine()
        offsets = [40, 5, 55, 20, 0, 35, 10, 50, 25, 15]
        fired = sum(self._brute(engine, self._T0 + timedelta(seconds=s)) for s in offsets)
        assert fired == 1

    def test_skewed_future_event_does_not_wipe_history(self):
        engine = RuleEngine()
        fired = 0
        for i in range(9):
            fired += self._brute(engine, self._T0 + timedelta(seconds=10 * i))
        fired += self._brute(engine, self._T0 + timedelta(days=330))  # bad clock / year
        fired += self._brute(engine, self._T0 + timedelta(seconds=95))
        assert fired == 1

    def test_naive_times_ignore_local_dst(self):
        from ml.rules.engine import event_seconds

        before = event_seconds(datetime(2026, 11, 1, 0, 30))
        after = event_seconds(datetime(2026, 11, 1, 1, 30))
        assert after - before == 3600


class _FakeClock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


class TestIdleEviction:
    def test_idle_windows_are_dropped(self):
        clock = _FakeClock()
        engine = RuleEngine(clock=clock)
        t0 = datetime(2026, 4, 9, 6, 0, 0)
        for i in range(100):
            engine.evaluate(_ssh_failed_at(t0, f"10.1.0.{i}"))
        assert engine.tracked_windows == 200  # BRUTE_001 and USER_001 each
        clock.now += 2 * 3600
        engine.evaluate(_ssh_failed_at(t0 + timedelta(hours=2), "10.2.0.1"))
        assert engine.tracked_windows == 2

    def test_recent_windows_survive_a_sweep(self):
        clock = _FakeClock()
        engine = RuleEngine(clock=clock)
        t0 = datetime(2026, 4, 9, 6, 0, 0)
        engine.evaluate(_ssh_failed_at(t0, "10.1.0.1"))
        clock.now += 120
        engine.evaluate(_ssh_failed_at(t0 + timedelta(minutes=2), "10.1.0.2"))
        assert engine.tracked_windows == 4

    def test_idle_baselines_are_dropped(self):
        clock = _FakeClock()
        engine = RuleEngine(clock=clock)
        t0 = datetime(2026, 4, 9, 6, 0, 0)
        for i in range(50):
            engine.evaluate(_flow(t0, f"10.3.0.{i}", 1000))
        assert engine.tracked_baselines == 50
        clock.now += 2 * 86400
        engine.evaluate(_flow(t0 + timedelta(days=2), "10.3.1.1", 1000))
        assert engine.tracked_baselines == 1


class TestPrivEscOrdering:
    def test_failure_logged_after_the_success_does_not_count(self):
        engine = RuleEngine()
        t0 = datetime(2026, 4, 9, 12, 0, 0)
        engine.evaluate(_sudo(t0 + timedelta(seconds=30), "dave", False))  # arrives first
        fired = [m for m in engine.evaluate(_sudo(t0, "dave", True))
                 if m.rule.rule_id == "PRIV_001"]
        assert fired == []


class TestUsernameGuessingRule:
    """Whole made-up auth logs, read with the real parser."""

    def _fired(self, lines: list[str]) -> list[str]:
        parser, engine = AuthLogParser(), RuleEngine()
        events = [parser.parse_line(line) for line in lines]
        return [m.group_key for e in events if e is not None
                for m in engine.evaluate(e) if m.rule.rule_id == "USER_001"]

    def test_one_address_trying_many_names_fires(self):
        names = ["root", "admin", "test", "oracle", "postgres", "git", "ftp", "guest"]
        log = [f"Apr  9 12:00:0{i} host sshd[1]: Failed password for invalid user {name} "
               f"from 203.0.113.9 port 4000{i} ssh2" for i, name in enumerate(names)]
        assert self._fired(log) == ["203.0.113.9"]

    def test_a_normal_day_does_not_fire(self):
        # One person mistyping their own password, and others on other addresses.
        log = [f"Apr  9 12:00:0{i} host sshd[1]: Failed password for sam "
               f"from 198.51.100.4 port 4000{i} ssh2" for i in range(9)]
        log += [f"Apr  9 12:01:0{i} host sshd[1]: Failed password for {name} "
                f"from 198.51.100.{20 + i} port 4100{i} ssh2"
                for i, name in enumerate(["ana", "ben", "cho", "dev", "eli"])]
        log.append("Apr  9 12:02:00 host sshd[1]: Accepted password for sam "
                   "from 198.51.100.4 port 40009 ssh2")
        assert self._fired(log) == []


class TestSecretFileRule:
    """Whole made-up access logs, read with the parser the file name picks."""

    def _fired(self, lines: list[str]) -> list[str]:
        parser, engine = parser_for_path(Path("access.log")), RuleEngine()
        events = [parser.parse_line(line) for line in lines]
        assert None not in events
        return [m.group_key for e in events
                for m in engine.evaluate(e) if m.rule.rule_id == "WEB_001"]

    def _log(self, paths: list[str], ip: str = "203.0.113.9") -> list[str]:
        return [f'{ip} - - [25/Dec/2026:12:00:{i:02d} +0000] "GET {path} HTTP/1.1" 404 153 '
                f'"-" "curl/8.0"' for i, path in enumerate(paths)]

    def test_a_probe_for_secret_files_fires_once_per_address(self):
        log = self._log(["/.env", "/app/.env.local", "/.git/config"])
        log += self._log(["/%2Eenv"], ip="198.51.100.7")
        assert self._fired(log) == ["203.0.113.9", "198.51.100.7"]

    def test_an_ordinary_day_does_not_fire(self):
        log = self._log(["/", "/favicon.ico", "/environment", "/docs/env.html",
                         "/search?q=/.env", "/repo.git/info/refs", "/.well-known/security.txt",
                         "/blog/dot-env-files", "/.github/workflows"])
        assert self._fired(log) == []
