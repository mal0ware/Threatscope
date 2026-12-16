#!/usr/bin/env python3
"""Replay the labelled corpus through the detection pipeline and score it.

Log lines go through the real parsers (auth, dnsmasq, syslog) and every
event goes through ``DetectionPipeline._process_event``, the same method the
live pipeline calls for each event it takes off the bus. The only thing
replaced is alert storage: alerts are collected in memory instead of being
written to SQLite.

Scoring:

- An alert is attributed to the event whose processing raised it, and so to
  that event's scenario.
- An alert is a true positive when its detector is in the scenario's
  ``expected`` list, otherwise it is a false alert.
- Recall is per scenario: an attack scenario counts as detected by a
  detector when that detector raised at least one true-positive alert on it.
- False alerts per 1,000 benign events counts only false alerts raised on
  benign scenarios, divided by the number of benign events that reached the
  pipeline (lines the parsers drop are not events).

Missed (scenario, detector) pairs print as GAP. Gaps are findings, not
failures: the script exits 0 whatever the score.

    python -m evals.run_scorecard
    python -m evals.run_scorecard --markdown      # table for the README
    python -m evals.run_scorecard --json out.json
"""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import sys
from collections import Counter
from dataclasses import dataclass, field
from datetime import date, datetime
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from agent.event_bus import EventBus  # noqa: E402
from agent.parsers.auth import AuthLogParser  # noqa: E402
from agent.parsers.base import LogParser, NormalizedEvent, Severity  # noqa: E402
from agent.parsers.dns import DNSLogParser  # noqa: E402
from agent.parsers.syslog import SyslogParser  # noqa: E402
from evals.generate_corpus import (  # noqa: E402
    CORPUS_DIR,
    DETECTORS,
    EVENTS_FILE,
    SCENARIOS_FILE,
)
from ml.pipeline import DetectionPipeline  # noqa: E402


class _RecordingPipeline(DetectionPipeline):
    """The real pipeline with alert storage swapped for a list."""

    def __init__(self) -> None:
        super().__init__(EventBus(), db=None)  # type: ignore[arg-type]
        self.alerts: list[dict[str, object]] = []

    async def _create_alert(self, alert_data: dict[str, object]) -> None:
        self.alerts.append(alert_data)


def _network_event(rec: dict[str, Any], year: int) -> NormalizedEvent:
    ts = datetime.strptime(f"{year} {rec['ts']}", "%Y %b %d %H:%M:%S")
    metadata: dict[str, object] = {"protocol": rec["protocol"]}
    if "bytes_out" in rec:
        metadata["bytes_out"] = rec["bytes_out"]
    return NormalizedEvent(
        timestamp=ts,
        source="network",
        event_type=rec["event_type"],
        severity=Severity.INFO,
        raw_message=(
            f"{rec['event_type']} {rec['source_ip']} -> {rec['dest_ip']}:{rec['dest_port']}"
        ),
        source_ip=rec["source_ip"],
        dest_ip=rec["dest_ip"],
        dest_port=rec["dest_port"],
        metadata=metadata,
    )


@dataclass
class Result:
    scenarios: dict[str, dict[str, Any]]
    records: int = 0
    events: int = 0
    benign_events: int = 0
    unparsed: Counter[str] = field(default_factory=Counter)
    unparsed_attack: Counter[str] = field(default_factory=Counter)
    # (detector, scenario) -> alert count
    alerts: Counter[tuple[str, str]] = field(default_factory=Counter)

    # -- derived numbers ---------------------------------------------------

    def is_tp(self, detector: str, sid: str) -> bool:
        return detector in self.scenarios[sid]["expected"]

    def detector_rows(self) -> list[dict[str, Any]]:
        rows = []
        for det in DETECTORS:
            tp = sum(n for (d, s), n in self.alerts.items() if d == det and self.is_tp(d, s))
            fp = sum(n for (d, s), n in self.alerts.items() if d == det and not self.is_tp(d, s))
            fp_benign = sum(
                n for (d, s), n in self.alerts.items()
                if d == det and not self.scenarios[s]["attack"]
            )
            expected = [s for s, m in self.scenarios.items() if det in m["expected"]]
            hit = [s for s in expected if self.alerts[(det, s)] > 0]
            rows.append({
                "detector": det,
                "alerts": tp + fp,
                "tp": tp,
                "fp": fp,
                "precision": tp / (tp + fp) if tp + fp else None,
                "scenarios": len(expected),
                "detected": len(hit),
                "recall": len(hit) / len(expected) if expected else None,
                "fp_per_1k_benign": 1000 * fp_benign / max(self.benign_events, 1),
            })
        return rows

    def overall(self, rows: list[dict[str, Any]]) -> dict[str, Any]:
        tp = sum(r["tp"] for r in rows)
        fp = sum(r["fp"] for r in rows)
        scen = sum(r["scenarios"] for r in rows)
        hit = sum(r["detected"] for r in rows)
        fp_benign = sum(
            n for (_, s), n in self.alerts.items() if not self.scenarios[s]["attack"]
        )
        return {
            "detector": "OVERALL",
            "alerts": tp + fp,
            "tp": tp,
            "fp": fp,
            "precision": tp / (tp + fp) if tp + fp else None,
            "scenarios": scen,
            "detected": hit,
            "recall": hit / scen if scen else None,
            "fp_per_1k_benign": 1000 * fp_benign / max(self.benign_events, 1),
        }

    def gaps(self) -> list[tuple[str, str, str]]:
        out = []
        for sid, meta in self.scenarios.items():
            if not meta["attack"]:
                continue
            if not meta["expected"]:
                out.append(("(none)", sid, meta["technique"]))
            for det in meta["expected"]:
                if self.alerts[(det, sid)] == 0:
                    out.append((det, sid, meta["technique"]))
        return out

    def false_alert_sources(self) -> list[tuple[str, str, int]]:
        return sorted(
            ((d, s, n) for (d, s), n in self.alerts.items() if not self.is_tp(d, s)),
            key=lambda x: (x[0], -x[2], x[1]),
        )

    def to_json(self) -> dict[str, Any]:
        rows = self.detector_rows()
        return {
            "date": date.today().isoformat(),
            "records": self.records,
            "events": self.events,
            "benign_events": self.benign_events,
            "unparsed": dict(self.unparsed),
            "unparsed_attack": dict(self.unparsed_attack),
            "detectors": rows,
            "overall": self.overall(rows),
            "gaps": [{"detector": d, "scenario": s, "technique": t} for d, s, t in self.gaps()],
            "false_alerts": [
                {"detector": d, "scenario": s, "alerts": n}
                for d, s, n in self.false_alert_sources()
            ],
        }


async def replay(corpus_dir: Path = CORPUS_DIR) -> Result:
    meta = json.loads((corpus_dir / SCENARIOS_FILE).read_text(encoding="utf-8"))
    scenarios = {s["id"]: s for s in meta["scenarios"]}
    result = Result(scenarios=scenarios)

    parsers: dict[str, LogParser] = {
        "auth": AuthLogParser(),
        "dns": DNSLogParser(),
        "syslog": SyslogParser(),
    }
    year = datetime.now().year  # the parsers stamp the current year too

    stream: list[tuple[NormalizedEvent, str]] = []
    with (corpus_dir / EVENTS_FILE).open(encoding="utf-8") as fh:
        for raw in fh:
            rec = json.loads(raw)
            result.records += 1
            sid = rec["scenario"]
            if rec["src"] == "network":
                event: NormalizedEvent | None = _network_event(rec, year)
            else:
                event = parsers[rec["src"]].parse_line(rec["line"])
            if event is None:
                result.unparsed[rec["src"]] += 1
                if scenarios[sid]["attack"]:
                    result.unparsed_attack[sid] += 1
                continue
            stream.append((event, sid))

    # The bus delivers events in arrival order; the corpus is written in time
    # order already, and a stable sort keeps same-second events in file order.
    stream.sort(key=lambda pair: pair[0].timestamp)

    pipeline = _RecordingPipeline()
    for event, sid in stream:
        before = len(pipeline.alerts)
        await pipeline._process_event(event)
        for alert in pipeline.alerts[before:]:
            result.alerts[(str(alert["detector"]), sid)] += 1
        result.events += 1
        if not scenarios[sid]["attack"]:
            result.benign_events += 1
    return result


# ---------------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------------


def _pct(x: float | None) -> str:
    return "n/a" if x is None else f"{100 * x:.1f}%"


def _row_cells(r: dict[str, Any]) -> list[str]:
    return [
        r["detector"],
        str(r["alerts"]),
        str(r["tp"]),
        str(r["fp"]),
        _pct(r["precision"]),
        f"{_pct(r['recall'])} ({r['detected']}/{r['scenarios']})",
        f"{r['fp_per_1k_benign']:.2f}",
    ]


_HEADERS = ["Detector", "Alerts", "TP", "FP", "Precision", "Recall (scenarios)",
            "False alerts / 1k benign"]


def render_text(result: Result) -> str:
    rows = result.detector_rows()
    table = [_HEADERS] + [_row_cells(r) for r in rows] + [_row_cells(result.overall(rows))]
    widths = [max(len(row[i]) for row in table) for i in range(len(_HEADERS))]

    def fmt(row: list[str]) -> str:
        return "  ".join(
            cell.ljust(w) if i == 0 else cell.rjust(w)
            for i, (cell, w) in enumerate(zip(row, widths, strict=True))
        )

    attack_scen = sum(1 for m in result.scenarios.values() if m["attack"])
    out = [
        f"ThreatScope detection scorecard ({date.today().isoformat()})",
        f"Corpus: {result.records} records, {len(result.scenarios)} scenarios "
        f"({attack_scen} attack). Events reaching the pipeline: {result.events} "
        f"({result.benign_events} benign).",
        "Unparsed lines: "
        + (", ".join(f"{k} {v}" for k, v in sorted(result.unparsed.items())) or "none"),
        "",
        fmt(table[0]),
        fmt(["-" * w for w in widths]),
        *(fmt(r) for r in table[1:-1]),
        fmt(["-" * w for w in widths]),
        fmt(table[-1]),
        "",
    ]
    gaps = result.gaps()
    if gaps:
        out.append("Known misses:")
        for det, sid, technique in gaps:
            note = ""
            if result.unparsed_attack.get(sid):
                total = result.scenarios[sid]["records"]
                note = f" [{result.unparsed_attack[sid]}/{total} lines not parsed]"
            out.append(f"  GAP  {det:<14} {sid:<28} {technique}{note}")
        out.append("")
    fas = result.false_alert_sources()
    if fas:
        out.append("False alerts by scenario:")
        for det, sid, n in fas:
            out.append(f"  {det:<14} {sid:<28} {n}")
        out.append("")
    return "\n".join(out)


def render_markdown(result: Result) -> str:
    rows = result.detector_rows()
    lines = [
        "| " + " | ".join(_HEADERS) + " |",
        "|" + "|".join(["---"] + ["---:"] * (len(_HEADERS) - 1)) + "|",
    ]
    for r in [*rows, result.overall(rows)]:
        cells = _row_cells(r)
        if r["detector"] == "OVERALL":
            cells = [f"**{c}**" for c in cells]
        else:
            cells[0] = f"`{cells[0]}`"
        lines.append("| " + " | ".join(cells) + " |")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Score detectors against the eval corpus")
    parser.add_argument("--corpus", type=Path, default=CORPUS_DIR)
    parser.add_argument("--markdown", action="store_true", help="print a markdown table")
    parser.add_argument("--json", type=Path, help="also write full results as JSON")
    args = parser.parse_args(argv)

    logging.disable(logging.WARNING)  # the rule engine logs every match
    result = asyncio.run(replay(args.corpus))
    print(render_markdown(result) if args.markdown else render_text(result))
    if args.json:
        args.json.write_text(json.dumps(result.to_json(), indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
