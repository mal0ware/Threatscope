"""Rule engine that evaluates deterministic detection rules against sliding event windows.

Maintains per-rule sliding windows of matching events and triggers alerts
when thresholds are exceeded. Designed to run as a coroutine consuming
events from the event bus.
"""

from __future__ import annotations

import calendar
import json
import logging
import math
import re
import statistics
import time
from collections import defaultdict, deque
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime

from agent.parsers.base import NormalizedEvent
from ml.rules.detection import DETECTION_RULES, DetectionRule

__all__ = ["RuleEngine", "RuleMatch"]

logger = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class RuleMatch:
    """A triggered detection rule with supporting evidence."""

    rule: DetectionRule
    matched_events: tuple[NormalizedEvent, ...]
    triggered_at: float
    group_key: str


def event_seconds(ts: datetime) -> float:
    """Seconds on a single consistent axis for comparing event times.

    Parsers emit naive datetimes in the log's wall-clock time. Converting
    those with ``.timestamp()`` would apply this machine's timezone and DST
    rules, so a DST change could shift or reorder events. Naive times are
    read as UTC instead (pure wall-clock arithmetic); aware times use their
    real offset.
    """
    if ts.tzinfo is None:
        return calendar.timegm(ts.timetuple()) + ts.microsecond / 1e6
    return ts.timestamp()


# How many recent arrivals a window uses to decide what "now" is when
# pruning. Taking the median means one event with a skewed or mis-yeared
# timestamp cannot drag the window's clock forward and wipe its history.
_CLOCK_SAMPLES = 5


class _EventWindow:
    """Sliding time window of events grouped by a key.

    Windows are measured in event time (the log timestamp), not in the
    time the engine happened to see the event. Replaying a backlog, or a
    tailer catching up after a restart, would otherwise squash hours of
    log lines into one window.

    Events may arrive out of order or with a skewed clock. A query counts
    the events in one rule-length span that contains the current event and
    ends at the newest stored event no more than one window ahead of it, so
    a burst still adds up when its lines arrive shuffled, while an event
    stamped far in the future is ignored. Pruning only drops events older
    than the window behind the median of the latest arrivals, so a single
    bad timestamp cannot wipe the history either.
    """

    __slots__ = ("_events", "_recent", "last_seen")

    def __init__(self) -> None:
        self._events: list[tuple[float, NormalizedEvent]] = []
        self._recent: deque[float] = deque(maxlen=_CLOCK_SAMPLES)
        self.last_seen = 0.0

    def add(self, event: NormalizedEvent, seen_at: float) -> float:
        """Store an event; returns its event-time in seconds."""
        t = event_seconds(event.timestamp)
        self._events.append((t, event))
        self._recent.append(t)
        self.last_seen = seen_at
        return t

    def get_in_window(self, window_seconds: int, now: float) -> list[NormalizedEvent]:
        """Events in the rule window around ``now`` (see the class docstring)."""
        reference = min(statistics.median(self._recent), now) if self._recent else now
        prune_before = reference - window_seconds
        self._events = [(t, e) for t, e in self._events if t >= prune_before]
        end = max((t for t, _ in self._events if t <= now + window_seconds), default=now)
        start = end - window_seconds
        return [e for t, e in self._events if start <= t <= end]


# EXFIL_001 compares each outbound flow with the sending host's own history.
# Flow sizes span orders of magnitude and are heavily right-skewed, so the
# comparison is done on log(bytes) with a median/MAD estimate of the spread,
# which a few huge flows cannot drag around. Flows that fire are kept out of
# the history so a ramp-up or chunked exfiltration cannot teach the baseline
# that large uploads are normal.
_EXFIL_MIN_BASELINE = 30  # same floor as NetworkAnomalyDetector
_EXFIL_MAX_BASELINE = 1000
_MAD_TO_STD = 1.4826  # MAD of a normal distribution times this is its std
# Spread floor, in log units: with no variation at all (a beacon that always
# sends the same size), threshold x floor = ln(10), so a flow has to be ten
# times the host's typical size before it counts as a bulk transfer.
_EXFIL_MIN_FOLD = 10.0


# A run of this many consecutive flagged flows from one host means its normal
# traffic has changed (a new backup job, a bigger sync client), not that it is
# still exfiltrating: the run replaces the host's history. Alerts have already
# been raised for the start of the run by then. Same count as the minimum
# baseline, so the new history is exactly big enough to score against.
_EXFIL_REBASELINE_STREAK = _EXFIL_MIN_BASELINE
# A flow stamped more than this far past the host's latest flow is treated as
# clock skew when timing alert dedupe. A day matches how long an idle host's
# baseline is kept, so a real gap that long starts from a fresh baseline.
_EXFIL_MAX_CLOCK_JUMP = 86400.0


class _FlowBaseline:
    """Robust rolling baseline of one host's per-flow outbound bytes."""

    __slots__ = ("_values", "_streak", "_latest", "last_seen", "quiet_until")

    def __init__(self) -> None:
        self._values: deque[float] = deque(maxlen=_EXFIL_MAX_BASELINE)
        self._streak: list[float] = []
        self._latest: float | None = None
        self.last_seen = 0.0
        # Event time (seconds) before which further alerts for this host are
        # suppressed, so one long upload raises one alert per rule window.
        self.quiet_until = -math.inf

    def clock(self, t: float) -> float:
        """Record a flow's event time; return a skew-resistant "now" for this host.

        A stamp more than _EXFIL_MAX_CLOCK_JUMP past the latest accepted one
        is treated as a bad clock: it does not advance the host's time, and
        the latest accepted time is returned instead.
        """
        if self._latest is None or t <= self._latest + _EXFIL_MAX_CLOCK_JUMP:
            self._latest = t if self._latest is None else max(self._latest, t)
            return t
        return self._latest

    def __len__(self) -> int:
        return len(self._values)

    def score(self, value: float, threshold: float) -> float | None:
        """Robust z-score of ``value`` on a log scale, or None without enough history."""
        if len(self._values) < _EXFIL_MIN_BASELINE:
            return None
        median = statistics.median(self._values)
        mad = statistics.median(abs(v - median) for v in self._values)
        scale = max(_MAD_TO_STD * mad, math.log(_EXFIL_MIN_FOLD) / threshold)
        return (math.log1p(value) - median) / scale

    def add(self, value: float) -> None:
        """Admit an unflagged flow; it also ends any run of flagged flows."""
        self._values.append(math.log1p(value))
        self._streak.clear()

    def flagged(self, value: float) -> bool:
        """Record a flagged flow. Returns True if the run just re-baselined the host."""
        self._streak.append(math.log1p(value))
        if len(self._streak) < _EXFIL_REBASELINE_STREAK:
            return False
        self._values.clear()
        self._values.extend(self._streak)
        self._streak.clear()
        return True


# /.env, /.env.local and the like, and a repository's own config file.
_SECRET_PATH = re.compile(r"/\.env(\.[\w-]+)?$|/\.git/config$", re.IGNORECASE)


# Idle state is dropped after this long without a matching event (measured on
# the engine's clock, not log time). Windows only matter for minutes; a host's
# flow baseline is worth keeping for a day.
_WINDOW_IDLE_SECONDS = 3600.0
_BASELINE_IDLE_SECONDS = 86400.0
_SWEEP_INTERVAL_SECONDS = 60.0


class RuleEngine:
    """Evaluates detection rules against incoming events.

    Each rule tracks events in sliding windows grouped by a key
    (typically source_ip or username). When the count of matching
    events in a window exceeds the rule's threshold, a RuleMatch
    is generated.
    """

    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        # rule_id -> group_key -> EventWindow
        self._windows: dict[str, dict[str, _EventWindow]] = defaultdict(dict)
        self._matches: list[RuleMatch] = []
        self._flow_baselines: dict[str, _FlowBaseline] = {}
        # source_ip -> event time before which WEB_001 stays quiet
        self._web_quiet: dict[str, float] = {}
        self._clock = clock
        self._last_sweep = clock()

    @property
    def recent_matches(self) -> list[RuleMatch]:
        return list(self._matches[-100:])

    @property
    def tracked_windows(self) -> int:
        """Number of live (rule, key) windows."""
        return sum(len(by_key) for by_key in self._windows.values())

    @property
    def tracked_baselines(self) -> int:
        """Number of hosts with an EXFIL_001 baseline."""
        return len(self._flow_baselines)

    def evaluate(self, event: NormalizedEvent) -> list[RuleMatch]:
        """Evaluate all rules against a new event. Returns any new matches."""
        new_matches: list[RuleMatch] = []
        seen_at = self._clock()
        self._maybe_sweep(seen_at)

        for rule in DETECTION_RULES:
            if not self._event_matches_rule(event, rule):
                continue

            group_key = self._get_group_key(event, rule)
            if rule.rule_id == "EXFIL_001":
                exfil = self._evaluate_exfil(rule, event, group_key, seen_at)
                if exfil is not None:
                    new_matches.append(exfil)
                    self._matches.append(exfil)
                continue

            # A scanner asks for dozens of variants; one alert per address is enough.
            if rule.rule_id == "WEB_001":
                t = event_seconds(event.timestamp)
                if t < self._web_quiet.get(group_key, -math.inf):
                    continue
                self._web_quiet[group_key] = t + rule.window_seconds

            by_key = self._windows[rule.rule_id]
            window = by_key.get(group_key)
            if window is None:
                window = by_key[group_key] = _EventWindow()
            now = window.add(event, seen_at)

            events_in_window = window.get_in_window(rule.window_seconds, now)
            if self._is_triggered(rule, event, events_in_window):
                match = RuleMatch(
                    rule=rule,
                    matched_events=tuple(events_in_window),
                    triggered_at=time.time(),
                    group_key=group_key,
                )
                new_matches.append(match)
                self._matches.append(match)
                # Reset window to avoid re-firing on same events
                del by_key[group_key]
                logger.warning(
                    "Rule %s triggered: %s (key=%s, events=%d)",
                    rule.rule_id,
                    rule.name,
                    group_key,
                    len(events_in_window),
                )

        return new_matches

    def _maybe_sweep(self, now: float) -> None:
        """Drop windows and baselines that have been idle for too long."""
        if now - self._last_sweep < _SWEEP_INTERVAL_SECONDS:
            return
        self._last_sweep = now
        for rule_id in list(self._windows):
            by_key = self._windows[rule_id]
            for key in [k for k, w in by_key.items()
                        if now - w.last_seen > _WINDOW_IDLE_SECONDS]:
                del by_key[key]
            if not by_key:
                del self._windows[rule_id]
        for key in [k for k, b in self._flow_baselines.items()
                    if now - b.last_seen > _BASELINE_IDLE_SECONDS]:
            del self._flow_baselines[key]

    def _evaluate_exfil(
        self, rule: DetectionRule, event: NormalizedEvent, group_key: str, seen_at: float
    ) -> RuleMatch | None:
        """Fire when a flow's outbound bytes sit `threshold` spreads above the host's baseline.

        The unit is one flow record, compared with the same host's earlier
        flows. Flows that do not fire join that history; flows that fire
        do not, until a run of them is long enough to count as the host's
        new normal (see _EXFIL_REBASELINE_STREAK). After an alert, the host
        is quiet for the rule window, so a long upload made of many flows
        raises one alert per window rather than one per flow.
        """
        value = float(event.metadata["bytes_out"])  # type: ignore[arg-type]
        baseline = self._flow_baselines.get(group_key)
        if baseline is None:
            baseline = self._flow_baselines[group_key] = _FlowBaseline()
        baseline.last_seen = seen_at
        t = event_seconds(event.timestamp)
        host_now = baseline.clock(t)
        z = baseline.score(value, rule.threshold)
        if z is None or z <= rule.threshold:
            baseline.add(value)
            return None
        if baseline.flagged(value):
            logger.info("Rule %s: re-baselined %s after a sustained shift", rule.rule_id, group_key)
        if t < baseline.quiet_until:
            return None
        # Measured on the host's skew-resistant clock, not blindly on this
        # flow's own stamp, so a flow dated months ahead cannot silence the
        # host for months.
        baseline.quiet_until = host_now + rule.window_seconds
        logger.warning(
            "Rule %s triggered: %s (key=%s, bytes_out=%d, z=%.1f)",
            rule.rule_id, rule.name, group_key, int(value), z,
        )
        return RuleMatch(
            rule=rule,
            matched_events=(event,),
            triggered_at=time.time(),
            group_key=group_key,
        )

    def to_alert_dict(self, match: RuleMatch) -> dict[str, object]:
        """Convert a RuleMatch into an alert record for database insertion."""
        event_ids = [
            e.to_dict()["timestamp"] for e in match.matched_events[:10]
        ]
        return {
            "detector": match.rule.rule_id,
            "event_cluster": json.dumps(event_ids),
            "severity": match.rule.severity.value,
            "narrative": (
                f"Rule '{match.rule.name}' triggered: "
                f"{len(match.matched_events)} matching events from "
                f"{match.group_key} within {match.rule.window_seconds}s window. "
                f"Recommended action: {match.rule.response}"
            ),
        }

    @staticmethod
    def _is_triggered(
        rule: DetectionRule, event: NormalizedEvent, events: list[NormalizedEvent]
    ) -> bool:
        """Apply the rule's threshold to the events currently in its window."""
        if rule.rule_id == "PRIV_001":
            # A sudo success that follows at least `threshold` failures by the
            # same user inside the window. A success on its own is routine.
            if event.event_type != "sudo_command":
                return False
            succeeded_at = event_seconds(event.timestamp)
            failures = sum(
                1 for e in events
                if e.event_type == "sudo_failed"
                and event_seconds(e.timestamp) <= succeeded_at
            )
            return failures >= rule.threshold
        if rule.rule_id == "USER_001":
            # Distinct names, so one person retrying their own never counts.
            names = {e.metadata.get("username") for e in events}
            return len(names - {None, ""}) >= rule.threshold
        if rule.rule_id == "SCAN_001":
            # The rule counts distinct destination ports, not connections:
            # a browser opening 100 connections to :443 is not a port scan.
            ports = {e.dest_port for e in events if e.dest_port is not None}
            return len(ports) >= rule.threshold
        return len(events) >= rule.threshold

    @staticmethod
    def _event_matches_rule(event: NormalizedEvent, rule: DetectionRule) -> bool:
        """Check if an event is relevant to a given rule."""
        rule_id = rule.rule_id
        if rule_id == "BRUTE_001":
            return event.event_type in ("ssh_failed", "ssh_brute_force")
        if rule_id == "USER_001":
            return event.event_type in ("ssh_failed", "ssh_invalid_user", "ssh_brute_force")
        if rule_id == "PRIV_001":
            return event.event_type in ("sudo_command", "sudo_failed")
        if rule_id == "SCAN_001":
            return event.source == "network"
        if rule_id == "WEB_001":
            path = str(event.metadata.get("path", ""))
            return event.source == "web" and _SECRET_PATH.search(path) is not None
        if rule_id == "EXFIL_001":
            bytes_out = event.metadata.get("bytes_out")
            return (
                event.source == "network"
                and isinstance(bytes_out, int | float)
                and not isinstance(bytes_out, bool)
            )
        return False

    @staticmethod
    def _get_group_key(event: NormalizedEvent, rule: DetectionRule) -> str:
        """Determine the grouping key for a rule (e.g., source IP, username)."""
        rule_id = rule.rule_id
        if rule_id in ("BRUTE_001", "USER_001", "SCAN_001", "EXFIL_001", "WEB_001"):
            return event.source_ip or "unknown"
        if rule_id == "PRIV_001":
            return str(event.metadata.get("username", "unknown"))
        return "global"
