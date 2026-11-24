
import gc
import tempfile
import time
import unittest
from pathlib import Path

from app.security.iam import (
    IAMService,
    Role,
    AccountStatus,
    AuthenticationError,
    AccountDisabledError,
)


class TestIAMIdentityEvidence(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()

        self.db_path = (
            Path(self.temp_dir.name) / "test_iam.sqlite3"
        )

        self.iam: IAMService = IAMService(
            database_path=self.db_path,
            signing_secret="test-secret-key-for-iam-identity-validation",
        )

        self.user_id = self.iam.create_user(
            username="testemployee",
            password="Employee@123456",
            role=Role.EMPLOYEE,
        )

    def tearDown(self):
        gc.collect()

        for attempt in range(5):
            try:
                self.temp_dir.cleanup()
                break
            except PermissionError:
                if attempt == 4:
                    raise
                time.sleep(0.2)

    def test_unknown_username_has_no_user_id(self):
        with self.assertRaises(AuthenticationError) as context:
            self.iam.authenticate(
                "unknownuser",
                "WrongPassword@123",
            )

        self.assertIsNone(context.exception.user_id)

    def test_wrong_password_has_verified_user_id(self):
        with self.assertRaises(AuthenticationError) as context:
            self.iam.authenticate(
                "testemployee",
                "WrongPassword@123",
            )

        self.assertEqual(
            context.exception.user_id,
            self.user_id,
        )

    def test_inactive_account_has_verified_user_id(self):
        self.iam.set_account_status(
            self.user_id,
            AccountStatus.SUSPENDED,
        )

        with self.assertRaises(AccountDisabledError) as context:
            self.iam.authenticate(
                "testemployee",
                "Employee@123456",
            )

        self.assertEqual(
            context.exception.user_id,
            self.user_id,
        )

    def test_successful_login_returns_valid_token(self):
        token = self.iam.authenticate(
            "testemployee",
            "Employee@123456",
        )

        principal = self.iam.authenticate_token(token)

        self.assertEqual(
            principal.user_id,
            self.user_id,
        )

        self.assertEqual(
            principal.username,
            "testemployee",
        )

    def test_existing_login_error_message_is_generic(self):
        with self.assertRaises(AuthenticationError) as context:
            self.iam.authenticate(
                "testemployee",
                "WrongPassword@123",
            )

        self.assertEqual(
            str(context.exception),
            "Invalid username or password",
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
