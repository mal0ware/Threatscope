"""Checks on the labelled evaluation corpus and its scorecard runner."""

import asyncio
import json

from evals.generate_corpus import CORPUS_DIR, DETECTORS, SCENARIOS_FILE, main
from evals.run_scorecard import render_text, replay


def _scenarios() -> list[dict[str, object]]:
    return json.loads((CORPUS_DIR / SCENARIOS_FILE).read_text(encoding="utf-8"))["scenarios"]


def test_committed_corpus_matches_seeded_generator():
    assert main(["--check"]) == 0


def test_every_detector_has_an_attack_scenario():
    expected = {d for s in _scenarios() for d in s["expected"]}  # type: ignore[union-attr]
    assert expected == set(DETECTORS)


def test_benign_scenarios_expect_nothing_and_all_have_records():
    for s in _scenarios():
        assert s["records"] > 0  # type: ignore[operator]
        if not s["attack"]:
            assert s["expected"] == []


def test_runner_replays_corpus_and_reports_every_detector():
    result = asyncio.run(replay())
    assert result.events > 0
    assert result.benign_events > 1000
    assert [r["detector"] for r in result.detector_rows()] == list(DETECTORS)
    text = render_text(result)
    assert "OVERALL" in text
