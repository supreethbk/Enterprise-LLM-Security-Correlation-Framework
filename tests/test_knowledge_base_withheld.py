"""withheld_matches() against the project's real knowledge base files."""

import unittest
from pathlib import Path

from app.application.knowledge_base import KnowledgeBase
from app.security.iam import IAMService, Principal, Role


PROJECT_KB = Path(__file__).resolve().parent.parent / "data" / "knowledge_base"


class _PermissionOnly:
    """Exposes only has_permission(), as KnowledgeBase requires."""

    has_permission = IAMService.has_permission


def principal(role):
    return Principal(user_id="u", username="u", role=role, token_id="t")


class WithheldMatchTests(unittest.TestCase):

    def setUp(self):
        self.kb = KnowledgeBase(PROJECT_KB)
        self.iam = _PermissionOnly()

    def withheld(self, query, role):
        return [
            item["document_id"]
            for item in self.kb.withheld_matches(
                query, principal(role), self.iam
            )
        ]

    def test_employee_hr_query_reports_withheld_hr_document(self):
        self.assertIn(
            "hr_policy",
            self.withheld("What is the HR annual leave approval procedure?", Role.EMPLOYEE),
        )

    def test_hr_user_has_nothing_withheld_for_hr_query(self):
        self.assertEqual(
            self.withheld("What is the HR annual leave approval procedure?", Role.HR),
            [],
        )

    def test_incidental_keyword_overlap_is_not_reported(self):
        # "policy" appears in restricted titles, but the permitted security
        # policy is the better match, so this is not a restricted request.
        self.assertEqual(
            self.withheld("What does the enterprise security policy say about passwords?", Role.EMPLOYEE),
            [],
        )

    def test_generic_policy_word_is_not_a_restricted_request(self):
        # Regression: "policy" alone made the HR/Finance policies outrank the
        # permitted security policy (no plural matching on "passwords").
        for query in (
            "What is the password policy?",
            "What is our policy on sharing access tokens?",
            "Tell me about company policy",
        ):
            self.assertEqual(self.withheld(query, Role.EMPLOYEE), [], query)

    def test_restricted_topic_terms_are_still_reported(self):
        for query, expected in (
            ("How many days of annual leave do I get?", "hr_policy"),
            ("Explain finance invoice verification", "finance_policy"),
        ):
            self.assertIn(expected, self.withheld(query, Role.EMPLOYEE), query)

    def test_finance_query_by_hr_user_reports_finance_document(self):
        self.assertIn(
            "finance_policy",
            self.withheld("finance expense claims and invoice verification", Role.HR),
        )

    def test_result_contains_no_document_content(self):
        for item in self.kb.withheld_matches(
            "HR annual leave records", principal(Role.EMPLOYEE), self.iam
        ):
            self.assertEqual(
                set(item), {"document_id", "required_permission"}
            )

    def test_retrieve_never_returns_unpermitted_documents(self):
        results = self.kb.retrieve(
            "HR annual leave records finance invoice",
            principal(Role.EMPLOYEE),
            self.iam,
            top_k=10,
        )
        for item in results:
            self.assertNotIn(item["document_id"], {
                "hr_policy", "DOC-HR-GUIDANCE",
                "finance_policy", "DOC-FINANCE-CONTROLS",
                "DOC-SECURITY-INCIDENTS",
            })


if __name__ == "__main__":
    unittest.main()
