
import unittest

from app.application.api import APIService
from app.application.data_movement import DataMovementService
from app.correlation.engine import CorrelationEngine
from app.containment.validator import ContainmentValidator
from app.risk.assessor import RiskAssessor
from app.data_classification import is_sensitive_data_type


class TestSensitiveDataClassificationConsistency(unittest.TestCase):

    # ---------------------------------------------------------
    # 1. Application API classification
    # ---------------------------------------------------------

    def test_api_recognizes_confidential_compound_type(self):
        event = APIService().access_data(
            session_id="CLASS-API-001",
            user_id="USER-001",
            data_type="confidential_customer_information",
            authorization="allowed",
        )

        self.assertEqual(event.severity, "medium")

    def test_api_does_not_misclassify_insensitive_data(self):
        event = APIService().access_data(
            session_id="CLASS-API-002",
            user_id="USER-001",
            data_type="insensitive_customer_information",
            authorization="allowed",
        )

        self.assertEqual(event.severity, "low")

    # ---------------------------------------------------------
    # 2. Data movement classification
    # ---------------------------------------------------------

    def test_data_movement_recognizes_pii_compound_type(self):
        event = DataMovementService().transfer(
            session_id="CLASS-TRANSFER-001",
            user_id="USER-001",
            data_type="customer_pii_records",
            destination="internal_service",
            authorization="allowed",
        )

        self.assertEqual(event.severity, "high")

    def test_data_movement_does_not_misclassify_insensitive_data(self):
        event = DataMovementService().transfer(
            session_id="CLASS-TRANSFER-002",
            user_id="USER-001",
            data_type="insensitive_customer_information",
            destination="internal_service",
            authorization="allowed",
        )

        self.assertEqual(event.severity, "low")

    # ---------------------------------------------------------
    # 3. Correlation classification
    # ---------------------------------------------------------

    def test_correlation_recognizes_sensitive_compound_type(self):
        event = {
            "event_id": "CLASS-CORR-001",
            "session_id": "CLASS-SESSION-001",
            "timestamp": "2026-11-20T10:00:00+00:00",
            "category": "DATA_ACCESS",
            "severity_score": 5,
            "metadata": {
                "data_type": "sensitive_customer_information",
                "authorization": "allowed",
                "security_indicator": "sensitive_data_access",
            },
        }

        score = CorrelationEngine()._calculate_security_score([event])

        self.assertEqual(score, 11)

    def test_authorized_sensitive_data_alone_is_not_security_evidence(self):
        event = {
            "event_id": "CLASS-CORR-002",
            "session_id": "CLASS-SESSION-002",
            "timestamp": "2026-11-20T10:01:00+00:00",
            "category": "DATA_ACCESS",
            "severity_score": 5,
            "metadata": {
                "data_type": "sensitive_customer_information",
                "authorization": "allowed",
            },
        }

        engine = CorrelationEngine()

        self.assertFalse(
            engine._is_security_relevant_event(event)
        )

        self.assertEqual(
            engine._calculate_security_score([event]),
            0,
        )

    # ---------------------------------------------------------
    # 4. Risk assessor classification
    # ---------------------------------------------------------

    def test_risk_assessor_recognizes_personal_compound_type(self):
        finding = {
            "session_id": "CLASS-RISK-001",
            "correlation_score": 0,
            "attack_stages": [],
            "security_indicators": [],
        }

        graph = {
            "nodes": [
                {
                    "severity": "low",
                    "metadata": {
                        "data_type": "personal_customer_information",
                        "authorization": "allowed",
                    },
                }
            ],
            "edges": [],
        }

        result = RiskAssessor().assess(finding, graph)

        self.assertEqual(result["risk_score"], 4)

    def test_risk_and_containment_reject_insensitive_data(self):
        finding = {
            "session_id": "CLASS-RISK-002",
            "correlation_score": 0,
            "attack_stages": [],
            "security_indicators": [],
        }

        graph = {
            "nodes": [
                {
                    "severity": "low",
                    "metadata": {
                        "data_type": "insensitive_customer_information",
                        "authorization": "allowed",
                    },
                }
            ],
            "edges": [],
        }

        result = RiskAssessor().assess(finding, graph)

        self.assertEqual(result["risk_score"], 0)

        event = {
            "event_type": "data_access",
            "metadata": {
                "data_type": "insensitive_customer_information",
                "access_status": "success",
                "authorization": "allowed",
            },
        }

        self.assertFalse(
            ContainmentValidator()._is_successful_sensitive_access(event)
        )

    # ---------------------------------------------------------
    # 5. Containment classification
    # ---------------------------------------------------------

    def test_containment_recognizes_pii_compound_type(self):
        event = {
            "event_type": "data_access",
            "metadata": {
                "data_type": "customer_pii_records",
                "access_status": "success",
                "authorization": "allowed",
            },
        }

        result = ContainmentValidator()._is_successful_sensitive_access(
            event
        )

        self.assertTrue(result)

    # ---------------------------------------------------------
    # 6. Shared classifier: negation handling
    # ---------------------------------------------------------

    def test_explicit_negated_classifications_are_rejected(self):
        values = [
            "non_sensitive_data",
            "not_pii_data",
            "non_confidential_records",
            "customer_not_restricted_information",
        ]

        for value in values:
            with self.subTest(value=value):
                self.assertFalse(
                    is_sensitive_data_type(value)
                )

    # ---------------------------------------------------------
    # 7. Shared classifier: case and separator handling
    # ---------------------------------------------------------

    def test_classification_is_case_and_separator_insensitive(self):
        values = [
            "SENSITIVE_CUSTOMER_DATA",
            "Confidential-Customer-Information",
            "customer.PII.records",
            "restricted account records",
        ]

        for value in values:
            with self.subTest(value=value):
                self.assertTrue(
                    is_sensitive_data_type(value)
                )

    # ---------------------------------------------------------
    # 8. Shared classifier: invalid input handling
    # ---------------------------------------------------------

    def test_invalid_classification_values_are_rejected(self):
        values = [
            None,
            "",
            "   ",
            123,
            [],
            {},
        ]

        for value in values:
            with self.subTest(value=value):
                self.assertFalse(
                    is_sensitive_data_type(value)
                )


if __name__ == "__main__":
    unittest.main()
