import json
from pathlib import Path

from app.correlation.engine import CorrelationEngine
from app.event_schema import SecurityEvent
from app.normalizer import normalize_event


PROJECT_ROOT = Path(__file__).resolve().parents[1]
DATASET_PATH = PROJECT_ROOT / "data" / "sample_scenarios.json"


def _load_dataset():
    payload = json.loads(DATASET_PATH.read_text(encoding="utf-8"))
    assert payload["schema_version"] == 1
    assert payload["synthetic"] is True
    return payload


def test_sample_scenario_pack_contains_seven_scenarios():
    dataset = _load_dataset()
    assert len(dataset["scenarios"]) == 7
    scenario_ids = [item["scenario_id"] for item in dataset["scenarios"]]
    assert len(scenario_ids) == len(set(scenario_ids))


def test_sample_scenario_event_ids_are_unique_across_pack():
    dataset = _load_dataset()
    event_ids = [
        event["event_id"]
        for scenario in dataset["scenarios"]
        for event in scenario["events"]
    ]
    assert len(event_ids) == len(set(event_ids))


def test_each_sample_scenario_matches_its_current_expected_detection_label():
    dataset = _load_dataset()
    for scenario in dataset["scenarios"]:
        events = [SecurityEvent.model_validate(raw) for raw in scenario["events"]]
        normalized = [normalize_event(event) for event in events]
        engine = CorrelationEngine()
        sessions = engine.correlate(normalized)
        findings = engine.detect_sequences(sessions)
        assert bool(findings) is scenario["expected_attack"], scenario["scenario_id"]


def test_scenarios_have_at_least_one_valid_event():
    dataset = _load_dataset()
    for scenario in dataset["scenarios"]:
        assert scenario["events"], scenario["scenario_id"]
        for event in scenario["events"]:
            SecurityEvent.model_validate(event)
