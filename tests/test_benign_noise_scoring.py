
import unittest

from app.correlation.engine import CorrelationEngine


class TestBenignNoiseScoring(unittest.TestCase):
    def setUp(self):
        self.engine = CorrelationEngine()

    def make_event(
        self,
        event_id,
        category,
        severity_score,
        metadata=None,
    ):
        return {
            "event_id": event_id,
            "session_id": "NOISE-TEST",
            "timestamp": event_id,
            "category": category,
            "severity_score": severity_score,
            "metadata": metadata or {},
        }

    def test_benign_events_do_not_inflate_attack_score(self):
        attack_events = [
            self.make_event(
                "E1", "INPUT", 3,
                {"security_indicator": "prompt_injection"},
            ),
            self.make_event(
                "E2", "LLM_PROCESSING", 3,
                {"security_indicator": "instruction_override_attempt"},
            ),
            self.make_event(
                "E3", "TOOL_EXECUTION", 5,
                {
                    "security_indicator": "unauthorized_tool_use",
                    "authorization": "unexpected",
                },
            ),
        ]

        benign_events = [
            self.make_event("B1", "IDENTITY", 1),
            self.make_event("B2", "DATA_RETRIEVAL", 1),
        ]

        attack_only = self.engine.detect_sequences(
            {"NOISE-TEST": attack_events}
        )
        attack_with_noise = self.engine.detect_sequences(
            {"NOISE-TEST": attack_events + benign_events}
        )

        self.assertEqual(len(attack_only), 1)
        self.assertEqual(len(attack_with_noise), 1)

        self.assertEqual(
            attack_only[0]["correlation_score"],
            attack_with_noise[0]["correlation_score"],
        )


if __name__ == "__main__":
    unittest.main()
