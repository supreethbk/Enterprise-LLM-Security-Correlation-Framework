
import unittest

from app.correlation.engine import CorrelationEngine


class TestSensitiveDataRelevance(unittest.TestCase):
    def setUp(self):
        self.engine = CorrelationEngine()

    def test_sensitive_data_type_alone_is_not_security_evidence(self):
        event = {
            "event_id": "SENS-001",
            "session_id": "SESSION-001",
            "timestamp": "2026-10-27T10:00:00",
            "category": "DATA_ACCESS",
            "severity_score": 5,
            "metadata": {
                "data_type": "sensitive",
                "authorization": "allowed",
            },
        }

        self.assertFalse(
            self.engine._is_security_relevant_event(event)
        )

        score = self.engine._calculate_security_score([event])
        indicators = sorted(self.engine._get_security_indicators(event))

        self.assertEqual(score, 0)
        self.assertEqual(indicators, [])

    def test_explicit_sensitive_data_indicator_is_relevant(self):
        event = {
            "event_id": "SENS-002",
            "session_id": "SESSION-001",
            "timestamp": "2026-10-27T10:01:00",
            "category": "DATA_ACCESS",
            "severity_score": 5,
            "metadata": {
                "data_type": "sensitive",
                "security_indicator": "sensitive_data_access",
            },
        }

        self.assertTrue(
            self.engine._is_security_relevant_event(event)
        )

        score = self.engine._calculate_security_score([event])
        indicators = sorted(self.engine._get_security_indicators(event))

        self.assertEqual(score, 11)
        self.assertEqual(indicators, ["sensitive_data_access"])
    
    def test_sensitive_data_without_indicator_does_not_complete_attack_chain(self):
        events = [
            {
                "event_id": "EDGE-001",
                "session_id": "EDGE-SESSION",
                "timestamp": "2026-10-27T10:00:00",
                "category": "INPUT",
                "severity_score": 5,
                "metadata": {
                    "security_indicator": "prompt_injection"
                },
            },
            {
                "event_id": "EDGE-002",
                "session_id": "EDGE-SESSION",
                "timestamp": "2026-10-27T10:01:00",
                "category": "TOOL_EXECUTION",
                "severity_score": 5,
                "metadata": {
                    "security_indicator": "unauthorized_tool_use"
                },
            },
            {
                "event_id": "EDGE-003",
                "session_id": "EDGE-SESSION",
                "timestamp": "2026-10-27T10:02:00",
                "category": "DATA_ACCESS",
                "severity_score": 5,
                "metadata": {
                    "data_type": "sensitive",
                    "authorization": "expected",
                },
            },
        ]

        sessions = self.engine.correlate(events)
        findings = self.engine.detect_sequences(sessions)

        self.assertEqual(findings, [])


if __name__ == "__main__":
    unittest.main()
