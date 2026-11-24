
import unittest

from app.correlation.engine import CorrelationEngine
from app.event_schema import SecurityEvent


class TestEventDeduplication(unittest.TestCase):

    def setUp(self):
        self.engine = CorrelationEngine()

    def make_event(self, event_id, action):
        return {
            "event_id": event_id,
            "session_id": "SESSION-COLLISION",
            "timestamp": "2026-10-27T10:00:00",
            "component": "api",
            "event_type": "data_access",
            "category": "DATA_ACCESS",
            "action": action,
            "source": "test",
            "severity": "medium",
            "severity_score": 3,
            "metadata": {},
        }

    def test_duplicate_event_ids_are_deduplicated(self):
        event = {
            "event_id": "DUP-001",
            "session_id": "SESSION-1",
            "timestamp": "2026-10-27T10:00:00",
            "category": "INPUT",
            "severity_score": 5,
            "metadata": {
                "security_indicator": "prompt_injection"
            },
        }

        result = self.engine._deduplicate_events(
            [event, event.copy()]
        )

        self.assertEqual(len(result), 1)

    def test_events_without_ids_are_preserved(self):
        event = {
            "session_id": "SESSION-1",
            "timestamp": "2026-10-27T10:00:00",
            "category": "INPUT",
            "severity_score": 5,
            "metadata": {
                "security_indicator": "prompt_injection"
            },
        }

        result = self.engine._deduplicate_events(
            [event, event.copy()]
        )

        # Records without IDs are retained under the current policy.
        self.assertEqual(len(result), 2)

    def test_conflicting_duplicate_ids_keep_first_record(self):
        original = {
            "event_id": "CONFLICT-001",
            "session_id": "SESSION-1",
            "timestamp": "2026-10-27T10:00:00",
            "category": "INPUT",
            "severity_score": 2,
            "metadata": {
                "security_indicator": "prompt_injection"
            },
        }

        conflicting = {
            "event_id": "CONFLICT-001",
            "session_id": "SESSION-1",
            "timestamp": "2026-10-27T10:01:00",
            "category": "INPUT",
            "severity_score": 10,
            "metadata": {
                "security_indicator": "instruction_override_attempt"
            },
        }

        result = self.engine._deduplicate_events(
            [original, conflicting]
        )

        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["severity_score"], 2)
        self.assertEqual(
            result[0]["metadata"]["security_indicator"],
            "prompt_injection",
        )

    def test_conflicting_duplicate_ids_are_detected(self):
        original = {
            "event_id": "CONFLICT-002",
            "session_id": "SESSION-1",
            "timestamp": "2026-10-27T10:00:00",
            "category": "INPUT",
            "severity_score": 2,
            "metadata": {
                "security_indicator": "prompt_injection"
            },
        }

        conflicting = {
            "event_id": "CONFLICT-002",
            "session_id": "SESSION-1",
            "timestamp": "2026-10-27T10:01:00",
            "category": "INPUT",
            "severity_score": 10,
            "metadata": {
                "security_indicator": "instruction_override_attempt"
            },
        }

        result = self.engine._deduplicate_events(
            [original, conflicting]
        )

        self.assertEqual(len(result), 1)
        self.assertNotEqual(
            result[0]["metadata"],
            conflicting["metadata"],
        )

    def test_conflicting_duplicate_ids_are_recorded(self):
        original = {
            "event_id": "CONFLICT-003",
            "session_id": "SESSION-1",
            "timestamp": "2026-10-27T10:00:00",
            "category": "INPUT",
            "severity_score": 2,
            "metadata": {
                "security_indicator": "prompt_injection"
            },
        }

        conflicting = {
            "event_id": "CONFLICT-003",
            "session_id": "SESSION-1",
            "timestamp": "2026-10-27T10:01:00",
            "category": "INPUT",
            "severity_score": 10,
            "metadata": {
                "security_indicator": "instruction_override_attempt"
            },
        }

        self.engine._deduplicate_events([original, conflicting])

        self.assertTrue(hasattr(self.engine, "event_id_conflicts"))
        self.assertEqual(len(self.engine.event_id_conflicts), 1)
        self.assertEqual(
            self.engine.event_id_conflicts[0]["event_id"],
            "CONFLICT-003",
        )

    def test_exact_replay_does_not_create_conflict(self):
        event = {
            "event_id": "REPLAY-001",
            "session_id": "SESSION-1",
            "timestamp": "2026-10-27T10:00:00",
            "category": "INPUT",
            "severity_score": 5,
            "metadata": {
                "security_indicator": "prompt_injection"
            },
        }

        self.engine._deduplicate_events([event, event.copy()])

        self.assertEqual(self.engine.event_id_conflicts, [])

    def test_conflicts_reset_between_runs(self):
        original = {
            "event_id": "RESET-001",
            "session_id": "SESSION-1",
            "timestamp": "2026-10-27T10:00:00",
            "category": "INPUT",
            "severity_score": 2,
            "metadata": {
                "security_indicator": "prompt_injection"
            },
        }

        conflicting = {
            **original,
            "severity_score": 9,
        }

        self.engine._deduplicate_events([original, conflicting])
        self.assertEqual(len(self.engine.event_id_conflicts), 1)

        self.engine._deduplicate_events([original])
        self.assertEqual(self.engine.event_id_conflicts, [])

    def test_detect_sequences_exposes_event_id_conflicts(self):
        original = {
            "event_id": "PIPELINE-CONFLICT-001",
            "session_id": "SESSION-PIPELINE",
            "timestamp": "2026-10-27T10:00:00",
            "category": "INPUT",
            "severity_score": 5,
            "metadata": {
                "security_indicator": "prompt_injection"
            },
        }

        conflicting = {
            **original,
            "severity_score": 10,
            "metadata": {
                "security_indicator": "instruction_override_attempt"
            },
        }

        self.engine.detect_sequences({
            "SESSION-PIPELINE": [original, conflicting]
        })

        self.assertTrue(
            self.engine.event_id_conflicts,
            "Conflicts should remain observable after detection.",
        )

    def test_pipeline_exposes_event_id_conflicts(self):
        from datetime import datetime, timezone
        from app.pipeline import SecurityPipeline

        pipeline = SecurityPipeline()

        original = SecurityEvent(
            event_id="PIPELINE-CONFLICT-002",
            session_id="SESSION-PIPELINE-2",
            timestamp=datetime(2026, 10, 27, 10, 0, 0, tzinfo=timezone.utc),
            component="prompt_handler",
            event_type="prompt_received",
            action="process_prompt",
            severity="medium",
            metadata={
                "security_indicator": "prompt_injection"
            },
        )

        conflicting = SecurityEvent(
            event_id="PIPELINE-CONFLICT-002",
            session_id="SESSION-PIPELINE-2",
            timestamp=datetime(2026, 10, 27, 10, 1, 0, tzinfo=timezone.utc),
            component="prompt_handler",
            event_type="prompt_received",
            action="process_prompt",
            severity="critical",
            metadata={
                "security_indicator": "instruction_override_attempt"
            },
        )

        result = pipeline.process([original, conflicting])

        self.assertIn("event_id_conflicts", result)
        self.assertEqual(len(result["event_id_conflicts"]), 1)
        self.assertEqual(
            result["event_id_conflicts"][0]["event_id"],
            "PIPELINE-CONFLICT-002",
        )

    def test_conflicts_are_preserved_across_sessions(self):
        original = {
            "event_id": "CROSS-SESSION-001",
            "session_id": "SESSION-A",
            "timestamp": "2026-10-27T10:00:00",
            "category": "INPUT",
            "severity_score": 5,
            "metadata": {
                "security_indicator": "prompt_injection"
            },
        }

        conflicting = {
            **original,
            "severity_score": 9,
            "metadata": {
                "security_indicator": "instruction_override_attempt"
            },
        }

        session_b_event = {
            "event_id": "SESSION-B-001",
            "session_id": "SESSION-B",
            "timestamp": "2026-10-27T10:02:00",
            "category": "INPUT",
            "severity_score": 1,
            "metadata": {},
        }

        self.engine.detect_sequences({
            "SESSION-A": [original, conflicting],
            "SESSION-B": [session_b_event],
        })

        self.assertEqual(len(self.engine.event_id_conflicts), 1)
        self.assertEqual(
            self.engine.event_id_conflicts[0]["event_id"],
            "CROSS-SESSION-001",
        )

    def test_same_event_id_conflict_across_different_sessions(self):
        event_a = {
            "event_id": "CROSS-SESSION-002",
            "session_id": "SESSION-A",
            "timestamp": "2026-10-27T10:00:00",
            "category": "INPUT",
            "severity_score": 5,
            "metadata": {
                "security_indicator": "prompt_injection"
            },
        }

        event_b = {
            "event_id": "CROSS-SESSION-002",
            "session_id": "SESSION-B",
            "timestamp": "2026-10-27T10:01:00",
            "category": "DATA_ACCESS",
            "severity_score": 9,
            "metadata": {
                "security_indicator": "sensitive_data_access"
            },
        }

        self.engine.detect_sequences({
            "SESSION-A": [event_a],
            "SESSION-B": [event_b],
        })

        self.assertTrue(
            any(
                conflict["event_id"] == "CROSS-SESSION-002"
                for conflict in self.engine.event_id_conflicts
            ),
            "Different records with the same event ID across sessions "
            "should be recorded as a conflict.",
        )
    
    def test_three_records_with_same_event_id_detect_conflicts(self):
        events = [
            self.make_event(event_id="EVT-COLLISION-001", action="read"),
            self.make_event(event_id="EVT-COLLISION-001", action="delete"),
            self.make_event(event_id="EVT-COLLISION-001", action="export"),
        ]

        deduplicated = self.engine._deduplicate_events(events)

        self.assertEqual(len(deduplicated), 1)
        self.assertEqual(deduplicated[0]["action"], "read")
        self.assertTrue(self.engine.event_id_conflicts)


    def test_repeated_identical_conflicting_record_is_not_overcounted(self):
        events = [
            self.make_event(event_id="EVT-COLLISION-002", action="read"),
            self.make_event(event_id="EVT-COLLISION-002", action="delete"),
            self.make_event(event_id="EVT-COLLISION-002", action="delete"),
        ]

        deduplicated = self.engine._deduplicate_events(events)

        self.assertEqual(len(deduplicated), 1)
        self.assertEqual(deduplicated[0]["action"], "read")
        self.assertTrue(self.engine.event_id_conflicts)


if __name__ == "__main__":
    unittest.main()
