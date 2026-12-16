"""Rule engine that evaluates deterministic detection rules against sliding event windows.

Maintains per-rule sliding windows of matching events and triggers alerts
when thresholds are exceeded. Designed to run as a coroutine consuming
events from the event bus.
"""

from __future__ import annotations

import json
import logging
import math
import time
from collections import defaultdict, deque
from dataclasses import dataclass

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


class _EventWindow:
    """Sliding time window of events grouped by a key.

    Windows are measured in event time (the log timestamp), not in the
    time the engine happened to see the event. Replaying a backlog, or a
    tailer catching up after a restart, would otherwise squash hours of
    log lines into one window.
    """

    __slots__ = ("_events",)

    def __init__(self) -> None:
        self._events: list[tuple[float, NormalizedEvent]] = []

    def add(self, event: NormalizedEvent) -> None:
        self._events.append((event.timestamp.timestamp(), event))

    def get_in_window(self, window_seconds: int, now: float) -> list[NormalizedEvent]:
        """Events with timestamps in ``[now - window_seconds, now]``."""
        cutoff = now - window_seconds
        # Prune expired events
        self._events = [(t, e) for t, e in self._events if t >= cutoff]
        return [e for t, e in self._events if t <= now]


# EXFIL_001 compares each outbound flow with the sending host's own history.
# The minimum matches NetworkAnomalyDetector's baseline floor; the history is
# capped so memory stays bounded on busy hosts.
_EXFIL_MIN_BASELINE = 30
_EXFIL_MAX_BASELINE = 1000


class _FlowBaseline:
    """Rolling mean/std of one host's per-flow outbound bytes."""

    __slots__ = ("_values", "_sum", "_sumsq")

    def __init__(self) -> None:
        self._values: deque[float] = deque()
        self._sum = 0.0
        self._sumsq = 0.0

    def zscore(self, value: float) -> float | None:
        """Z-score of ``value`` against the history, or None if too little history."""
        n = len(self._values)
        if n < _EXFIL_MIN_BASELINE:
            return None
        mean = self._sum / n
        std = math.sqrt(max(self._sumsq / n - mean * mean, 0.0))
        if std == 0.0:
            return None
        return (value - mean) / std

    def add(self, value: float) -> None:
        self._values.append(value)
        self._sum += value
        self._sumsq += value * value
        if len(self._values) > _EXFIL_MAX_BASELINE:
            old = self._values.popleft()
            self._sum -= old
            self._sumsq -= old * old


class RuleEngine:
    """Evaluates detection rules against incoming events.

    Each rule tracks events in sliding windows grouped by a key
    (typically source_ip or username). When the count of matching
    events in a window exceeds the rule's threshold, a RuleMatch
    is generated.
    """

    def __init__(self) -> None:
        # rule_id -> group_key -> EventWindow
        self._windows: dict[str, dict[str, _EventWindow]] = defaultdict(
            lambda: defaultdict(_EventWindow)
        )
        self._matches: list[RuleMatch] = []
        self._flow_baselines: dict[str, _FlowBaseline] = defaultdict(_FlowBaseline)

    @property
    def recent_matches(self) -> list[RuleMatch]:
        return list(self._matches[-100:])

    def evaluate(self, event: NormalizedEvent) -> list[RuleMatch]:
        """Evaluate all rules against a new event. Returns any new matches."""
        new_matches: list[RuleMatch] = []

        for rule in DETECTION_RULES:
            if not self._event_matches_rule(event, rule):
                continue

            group_key = self._get_group_key(event, rule)
            if rule.rule_id == "EXFIL_001":
                exfil = self._evaluate_exfil(rule, event, group_key)
                if exfil is not None:
                    new_matches.append(exfil)
                    self._matches.append(exfil)
                continue

            window = self._windows[rule.rule_id][group_key]
            window.add(event)

            events_in_window = window.get_in_window(
                rule.window_seconds, event.timestamp.timestamp()
            )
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
                self._windows[rule.rule_id][group_key] = _EventWindow()
                logger.warning(
                    "Rule %s triggered: %s (key=%s, events=%d)",
                    rule.rule_id,
                    rule.name,
                    group_key,
                    len(events_in_window),
                )

        return new_matches

    def _evaluate_exfil(
        self, rule: DetectionRule, event: NormalizedEvent, group_key: str
    ) -> RuleMatch | None:
        """Fire when a flow's outbound bytes sit `threshold` std devs above the host's baseline.

        The unit is one flow record: each is compared with the same host's
        earlier flows, then added to that history.
        """
        value = float(event.metadata["bytes_out"])  # type: ignore[arg-type]
        baseline = self._flow_baselines[group_key]
        z = baseline.zscore(value)
        baseline.add(value)
        if z is None or z <= rule.threshold:
            return None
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
            failures = sum(1 for e in events if e.event_type == "sudo_failed")
            return failures >= rule.threshold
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
        if rule_id == "PRIV_001":
            return event.event_type in ("sudo_command", "sudo_failed")
        if rule_id == "SCAN_001":
            return event.source == "network"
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
        if rule_id in ("BRUTE_001", "SCAN_001", "EXFIL_001"):
            return event.source_ip or "unknown"
        if rule_id == "PRIV_001":
            return str(event.metadata.get("username", "unknown"))
        return "global"
