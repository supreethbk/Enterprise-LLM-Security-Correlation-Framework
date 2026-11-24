import tempfile
import unittest
from pathlib import Path

from app.application.security_incident_store import (
    SecurityIncidentStore,
)


class TestSecurityIncidentStore(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()

        self.database_path = (
            Path(self.temp_dir.name) / "test_incidents.sqlite3"
        )

        self.store = SecurityIncidentStore(
            self.database_path
        )

    def tearDown(self):
        self.temp_dir.cleanup()

    def make_analysis(
        self,
        findings=None,
        risk_score=0,
        risk_level="LOW",
        normalized_events=None,
    ):
        return {
            "findings": findings or [],
            "risk_results": [
                {
                    "risk_score": risk_score,
                    "risk_level": risk_level,
                    "attack_stages": [],
                    "security_indicators": [],
                }
            ],
            "analyst_results": [],
            "normalized_events": normalized_events or [],
        }

    def append_test_incident(
        self,
        source="run",
        scenario="Test Scenario",
        risk_level="HIGH",
        status_findings=True,
        normalized_events=None,
    ):
        findings = []

        if status_findings:
            findings = [
                {
                    "finding": "Potential multi-stage attack detected",
                    "attack_stages": [
                        "INITIAL_ACCESS",
                        "LLM_MANIPULATION",
                    ],
                    "security_indicators": [
                        "prompt_injection",
                    ],
                }
            ]

        analysis = self.make_analysis(
            findings=findings,
            risk_score=88 if risk_level == "CRITICAL" else 65,
            risk_level=risk_level,
            normalized_events=normalized_events or [],
        )

        return self.store.append_incident(
            session_id="TEST-SESSION-001",
            user_id="analyst1",
            source=source,
            scenario=scenario,
            analysis=analysis,
            generated_event_count=3,
        )

    def test_append_and_retrieve_incident(self):
        incident = self.append_test_incident()

        self.assertIn("incident_id", incident)
        self.assertEqual(incident["status"], "FINDING")
        self.assertEqual(incident["risk_level"], "HIGH")

        retrieved = self.store.get_incident(
            incident["incident_id"]
        )

        self.assertIsNotNone(retrieved)
        self.assertEqual(
            retrieved["incident_id"],
            incident["incident_id"],
        )
        self.assertIn("analysis", retrieved)

    def test_indicator_without_finding_is_observation(self):
        events = [
            {
                "metadata": {
                    "security_indicator": "prompt_injection"
                }
            }
        ]

        analysis = self.make_analysis(
            findings=[],
            normalized_events=events,
        )

        incident = self.store.append_incident(
            session_id="OBSERVATION-001",
            user_id="analyst1",
            source="employee_chat",
            scenario="Chat Security Observation",
            analysis=analysis,
            generated_event_count=1,
        )

        self.assertEqual(
            incident["status"],
            "OBSERVATION",
        )

        self.assertIn(
            "prompt_injection",
            incident["security_indicators"],
        )

    def test_benign_analysis_is_no_finding(self):
        analysis = self.make_analysis(
            findings=[],
            risk_score=0,
            risk_level="LOW",
            normalized_events=[{}, {}],
        )

        incident = self.store.append_incident(
            session_id="BENIGN-001",
            user_id="analyst1",
            source="run",
            scenario="Benign Test",
            analysis=analysis,
            generated_event_count=2,
        )

        self.assertEqual(
            incident["status"],
            "NO_FINDING",
        )

        self.assertEqual(
            incident["finding_count"],
            0,
        )

    def test_list_filter_and_pagination(self):
        self.append_test_incident(
            source="run",
            risk_level="CRITICAL",
        )

        self.append_test_incident(
            source="employee_chat",
            risk_level="HIGH",
        )

        self.append_test_incident(
            source="run",
            risk_level="HIGH",
        )

        result = self.store.list_incidents(
            limit=2,
            offset=0,
        )

        self.assertEqual(result["total"], 3)
        self.assertEqual(len(result["items"]), 2)

        filtered = self.store.list_incidents(
            limit=10,
            offset=0,
            source="employee_chat",
        )

        self.assertEqual(filtered["total"], 1)
        self.assertEqual(
            filtered["items"][0]["source"],
            "employee_chat",
        )

        critical = self.store.list_incidents(
            risk_level="CRITICAL",
        )

        self.assertEqual(critical["total"], 1)

    def test_summary_counts(self):
        self.append_test_incident(
            risk_level="CRITICAL",
        )

        self.append_test_incident(
            risk_level="HIGH",
        )

        summary = self.store.get_summary()

        self.assertEqual(
            summary["total_incidents"],
            2,
        )

        self.assertEqual(
            summary["by_status"]["FINDING"],
            2,
        )

        self.assertEqual(
            summary["by_risk_level"]["CRITICAL"],
            1,
        )

        self.assertEqual(
            summary["by_risk_level"]["HIGH"],
            1,
        )

    def test_invalid_source_is_rejected(self):
        analysis = self.make_analysis()

        with self.assertRaises(ValueError):
            self.store.append_incident(
                session_id="INVALID-001",
                user_id="analyst1",
                source="unknown_source",
                scenario="Invalid Source",
                analysis=analysis,
            )

    def test_missing_incident_returns_none(self):
        result = self.store.get_incident(
            "non-existent-incident"
        )

        self.assertIsNone(result)

    def test_invalid_pagination_is_rejected(self):
        with self.assertRaises(ValueError):
            self.store.list_incidents(limit=0)

        with self.assertRaises(ValueError):
            self.store.list_incidents(offset=-1)


if __name__ == "__main__":
    unittest.main()