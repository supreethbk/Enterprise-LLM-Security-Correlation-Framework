import os
import tempfile
import unittest

from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient
from pydantic import ValidationError

TEST_SECRET = "CASE12AP-ISOLATED-CHECKPOINT-SECRET-2026"

with patch.dict(
    os.environ,
    {"CHECKPOINT_API_SECRET": TEST_SECRET},
):
    import checkpoint_service.server as checkpoint_service


class TestCheckpointSequenceStrictness(unittest.TestCase):

    def setUp(self):
        self.original_db_path = checkpoint_service.DB_PATH
        self.original_secret = checkpoint_service.SECRET

        self.temp_directory = tempfile.TemporaryDirectory(
            prefix="case12ap_"
        )

        self.temp_path = Path(self.temp_directory.name)

        checkpoint_service.DB_PATH = (
            self.temp_path / "checkpoint.sqlite3"
        )

        checkpoint_service.SECRET = TEST_SECRET

        self.http = TestClient(checkpoint_service.app)
        self.http.__enter__()

    def tearDown(self):
        try:
            self.http.__exit__(None, None, None)
        finally:
            checkpoint_service.DB_PATH = self.original_db_path
            checkpoint_service.SECRET = self.original_secret
            self.temp_directory.cleanup()

    @property
    def headers(self):
        return {"X-Checkpoint-Secret": TEST_SECRET}

    def prepare_valid_pending(self):
        response = self.http.post(
            "/checkpoint/prepare",
            headers=self.headers,
            json={
                "expected_sequence": 0,
                "expected_hmac": checkpoint_service.GENESIS_HMAC,
                "new_sequence": 1,
                "new_hmac": "1" * 64,
            },
        )

        self.assertEqual(response.status_code, 200, response.text)

    def assert_rejected(self, response):
        self.assertEqual(
            response.status_code,
            422,
            response.text,
        )

    # ---------------------------------------
    # PREPARE: expected_sequence
    # ---------------------------------------

    def test_prepare_rejects_true_expected_sequence(self):
        response = self.http.post(
            "/checkpoint/prepare",
            headers=self.headers,
            json={
                "expected_sequence": True,
                "expected_hmac": checkpoint_service.GENESIS_HMAC,
                "new_sequence": 2,
                "new_hmac": "1" * 64,
            },
        )

        self.assert_rejected(response)

    def test_prepare_rejects_false_expected_sequence(self):
        response = self.http.post(
            "/checkpoint/prepare",
            headers=self.headers,
            json={
                "expected_sequence": False,
                "expected_hmac": checkpoint_service.GENESIS_HMAC,
                "new_sequence": 1,
                "new_hmac": "1" * 64,
            },
        )

        self.assert_rejected(response)

    # ---------------------------------------
    # PREPARE: new_sequence
    # ---------------------------------------

    def test_prepare_rejects_true_new_sequence(self):
        response = self.http.post(
            "/checkpoint/prepare",
            headers=self.headers,
            json={
                "expected_sequence": 0,
                "expected_hmac": checkpoint_service.GENESIS_HMAC,
                "new_sequence": True,
                "new_hmac": "1" * 64,
            },
        )

        self.assert_rejected(response)

    def test_prepare_rejects_false_new_sequence(self):
        response = self.http.post(
            "/checkpoint/prepare",
            headers=self.headers,
            json={
                "expected_sequence": 0,
                "expected_hmac": checkpoint_service.GENESIS_HMAC,
                "new_sequence": False,
                "new_hmac": "1" * 64,
            },
        )

        self.assert_rejected(response)

    # ---------------------------------------
    # COMMIT: sequence
    # ---------------------------------------

    def test_commit_rejects_true_sequence(self):
        self.prepare_valid_pending()

        response = self.http.post(
            "/checkpoint/commit",
            headers=self.headers,
            json={
                "sequence": True,
                "event_hmac": "1" * 64,
            },
        )

        self.assert_rejected(response)

    def test_commit_rejects_false_sequence(self):
        self.prepare_valid_pending()

        response = self.http.post(
            "/checkpoint/commit",
            headers=self.headers,
            json={
                "sequence": False,
                "event_hmac": "1" * 64,
            },
        )

        self.assert_rejected(response)

    # ---------------------------------------
    # ABORT: sequence
    # ---------------------------------------

    def test_abort_rejects_true_sequence(self):
        self.prepare_valid_pending()

        response = self.http.post(
            "/checkpoint/abort",
            headers=self.headers,
            json={
                "sequence": True,
                "event_hmac": "1" * 64,
            },
        )

        self.assert_rejected(response)

    def test_abort_rejects_false_sequence(self):
        self.prepare_valid_pending()

        response = self.http.post(
            "/checkpoint/abort",
            headers=self.headers,
            json={
                "sequence": False,
                "event_hmac": "1" * 64,
            },
        )

        self.assert_rejected(response)

    # ---------------------------------------
    # Valid integer compatibility
    # ---------------------------------------

    def test_valid_integer_prepare_is_accepted(self):
        response = self.http.post(
            "/checkpoint/prepare",
            headers=self.headers,
            json={
                "expected_sequence": 0,
                "expected_hmac": checkpoint_service.GENESIS_HMAC,
                "new_sequence": 1,
                "new_hmac": "1" * 64,
            },
        )

        self.assertEqual(response.status_code, 200)

    def test_valid_integer_commit_is_accepted(self):
        self.prepare_valid_pending()

        response = self.http.post(
            "/checkpoint/commit",
            headers=self.headers,
            json={
                "sequence": 1,
                "event_hmac": "1" * 64,
            },
        )

        self.assertEqual(response.status_code, 200)

    def test_valid_integer_abort_is_accepted(self):
        self.prepare_valid_pending()

        response = self.http.post(
            "/checkpoint/abort",
            headers=self.headers,
            json={
                "sequence": 1,
                "event_hmac": "1" * 64,
            },
        )

        self.assertEqual(response.status_code, 200)

    # ---------------------------------------
    # Existing numeric bounds
    # ---------------------------------------

    def test_negative_and_zero_bounds_remain_enforced(self):

        invalid_cases = [
            (
                checkpoint_service.PrepareRequest,
                {
                    "expected_sequence": -1,
                    "expected_hmac": "0" * 64,
                    "new_sequence": 0,
                    "new_hmac": "1" * 64,
                },
            ),
            (
                checkpoint_service.PrepareRequest,
                {
                    "expected_sequence": 0,
                    "expected_hmac": "0" * 64,
                    "new_sequence": 0,
                    "new_hmac": "1" * 64,
                },
            ),
            (
                checkpoint_service.CommitRequest,
                {"sequence": 0, "event_hmac": "1" * 64},
            ),
            (
                checkpoint_service.AbortRequest,
                {"sequence": 0, "event_hmac": "1" * 64},
            ),
        ]

        for model, payload in invalid_cases:
            with self.subTest(model=model.__name__, payload=payload):
                with self.assertRaises(ValidationError):
                    model.model_validate(payload)
    # ---------------------------------------
    # Reject float and numeric-string inputs
    # ---------------------------------------

    def test_prepare_rejects_float_and_string_expected_sequence(self):

        for value in (0.0, 0.5, "0"):
            with self.subTest(value=value):

                response = self.http.post(
                    "/checkpoint/prepare",
                    headers=self.headers,
                    json={
                        "expected_sequence": value,
                        "expected_hmac": checkpoint_service.GENESIS_HMAC,
                        "new_sequence": 1,
                        "new_hmac": "1" * 64,
                    },
                )

                self.assert_rejected(response)

    def test_prepare_rejects_float_and_string_new_sequence(self):

        for value in (1.0, 1.5, "1"):
            with self.subTest(value=value):

                response = self.http.post(
                    "/checkpoint/prepare",
                    headers=self.headers,
                    json={
                        "expected_sequence": 0,
                        "expected_hmac": checkpoint_service.GENESIS_HMAC,
                        "new_sequence": value,
                        "new_hmac": "1" * 64,
                    },
                )

                self.assert_rejected(response)

    def test_commit_rejects_float_and_string_sequence(self):

        self.prepare_valid_pending()

        for value in (1.0, 1.5, "1"):
            with self.subTest(value=value):

                response = self.http.post(
                    "/checkpoint/commit",
                    headers=self.headers,
                    json={
                        "sequence": value,
                        "event_hmac": "1" * 64,
                    },
                )

                self.assert_rejected(response)

    def test_abort_rejects_float_and_string_sequence(self):

        self.prepare_valid_pending()

        for value in (1.0, 1.5, "1"):
            with self.subTest(value=value):

                response = self.http.post(
                    "/checkpoint/abort",
                    headers=self.headers,
                    json={
                        "sequence": value,
                        "event_hmac": "1" * 64,
                    },
                )

                self.assert_rejected(response)

if __name__ == "__main__":
    unittest.main()