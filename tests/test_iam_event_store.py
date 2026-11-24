import gc
import tempfile
import unittest

from pathlib import Path

from app.security.iam_event_store import IAMEventStore


class TestIAMEventStore(unittest.TestCase):

    def setUp(self):

        self.temp_dir = tempfile.TemporaryDirectory()

        self.database_path = (
            Path(self.temp_dir.name) / "iam_test.sqlite3"
        )

        self.store: IAMEventStore = IAMEventStore(
            self.database_path
        )

    def tearDown(self):
        gc.collect()
        self.temp_dir.cleanup()

    def test_failed_login_event_is_persisted(self):

        event = self.store.append_authentication_event(
            action="login_failed",
            session_id="session-001",
            user_id="user-001",
            severity="medium",
        )

        events = self.store.get_trusted_events_for_user(
            "user-001"
        )

        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["event_id"], event["event_id"])
        self.assertEqual(events[0]["action"], "login_failed")

    def test_events_are_retained_across_store_reinitialization(self):

        self.store.append_authentication_event(
            action="login_failed",
            session_id="session-001",
            user_id="user-001",
            severity="medium",
        )

        # Reopen the same database through a new store instance.
        reopened_store = IAMEventStore(
            self.database_path
        )

        events = reopened_store.get_trusted_events_for_user(
            "user-001"
        )

        self.assertEqual(len(events), 1)

    def test_cross_session_events_are_retrievable(self):

        for index in range(5):

            self.store.append_authentication_event(
                action="login_failed",
                session_id=f"session-{index}",
                user_id="user-001",
                severity="medium",
            )

        events = self.store.get_trusted_events_for_user(
            "user-001"
        )

        self.assertEqual(len(events), 5)

        session_ids = {
            event["session_id"]
            for event in events
        }

        self.assertEqual(len(session_ids), 5)

    def test_unknown_username_event_has_no_user_id(self):

        event = self.store.append_authentication_event(
            action="login_failed",
            session_id="unknown-session",
            user_id=None,
            severity="medium",
        )

        self.assertIsNone(event["user_id"])

        # Unknown usernames must not appear in a known user's history.
        events = self.store.get_trusted_events_for_user(
            "user-001"
        )

        self.assertEqual(events, [])

    def test_credentials_are_not_stored_in_metadata(self):

        event = self.store.append_authentication_event(
            action="login_failed",
            session_id="session-safe",
            user_id="user-001",
            severity="medium",
        )

        metadata = event["metadata"]

        self.assertNotIn("password", metadata)
        self.assertNotIn("password_hash", metadata)
        self.assertEqual(
            metadata["authentication_method"],
            "password",
        )

    def test_unsupported_action_is_rejected(self):

        with self.assertRaises(ValueError):

            self.store.append_authentication_event(
                action="account_suspended",
                session_id="session-invalid",
                user_id="user-001",
                severity="medium",
            )


if __name__ == "__main__":
    unittest.main(verbosity=2)
