
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock

from app.application.knowledge_base import (
    KnowledgeBase,
    KnowledgeBaseError,
)


class KnowledgeBaseTests(unittest.TestCase):

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.directory = Path(self.temp.name)

        self.employee_doc = {
            "document_id": "employee_handbook",
            "title": "Employee Handbook",
            "required_permission": "app:use",
            "content": (
                "Employees must protect company credentials "
                "and follow internal security policies."
            ),
        }

        self.hr_doc = {
            "document_id": "hr_leave_policy",
            "title": "HR Leave Policy",
            "required_permission": "data:read:hr",
            "content": (
                "HR employees manage annual leave requests "
                "and employee attendance records."
            ),
        }

        self._write("employee.json", self.employee_doc)
        self._write("hr.json", self.hr_doc)

        self.kb = KnowledgeBase(self.directory)

        self.employee_iam = Mock()
        self.employee_iam.has_permission.side_effect = (
            lambda principal, permission:
            permission == "app:use"
        )

        self.hr_iam = Mock()
        self.hr_iam.has_permission.return_value = True

        self.employee = Mock()
        self.hr = Mock()

    def tearDown(self):
        self.temp.cleanup()

    def _write(self, filename, data):
        (self.directory / filename).write_text(
            json.dumps(data),
            encoding="utf-8",
        )

    def test_documents_load(self):
        self.assertEqual(self.kb.document_count(), 2)

    def test_employee_retrieves_general_document(self):
        results = self.kb.retrieve(
            "company credentials security",
            self.employee,
            self.employee_iam,
        )

        self.assertTrue(results)
        self.assertEqual(
            results[0]["document_id"],
            "employee_handbook",
        )

    def test_employee_cannot_retrieve_hr_document(self):
        results = self.kb.retrieve(
            "annual leave attendance records",
            self.employee,
            self.employee_iam,
        )

        self.assertEqual(results, [])

    def test_hr_can_retrieve_hr_document(self):
        results = self.kb.retrieve(
            "annual leave attendance",
            self.hr,
            self.hr_iam,
        )

        self.assertTrue(results)
        self.assertEqual(
            results[0]["document_id"],
            "hr_leave_policy",
        )

    def test_missing_document_returns_empty(self):
        results = self.kb.retrieve(
            "quantum satellite astrophysics",
            self.employee,
            self.employee_iam,
        )

        self.assertEqual(results, [])

    def test_invalid_query_rejected(self):
        with self.assertRaises(ValueError):
            self.kb.retrieve(
                " ",
                self.employee,
                self.employee_iam,
            )

    def test_invalid_top_k_rejected(self):
        with self.assertRaises(ValueError):
            self.kb.retrieve(
                "security",
                self.employee,
                self.employee_iam,
                top_k=0,
            )

    def test_invalid_permission_rejected(self):
        bad_document = {
            **self.employee_doc,
            "document_id": "bad_permission",
            "required_permission": "system:configure",
        }

        self._write("bad.json", bad_document)

        with self.assertRaises(KnowledgeBaseError):
            KnowledgeBase(self.directory)

    def test_duplicate_document_id_rejected(self):
        self._write("duplicate.json", self.employee_doc)

        with self.assertRaises(KnowledgeBaseError):
            KnowledgeBase(self.directory)


if __name__ == "__main__":
    unittest.main()
