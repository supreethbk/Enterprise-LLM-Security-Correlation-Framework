
import sqlite3
import tempfile
import unittest

from contextlib import closing
from pathlib import Path

from app.security.iam_event_store import IAMEventStore


class TestIAMEventIntegrity(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()

        self.database_path = (
            Path(self.temp_dir.name) / "iam_integrity_test.sqlite3"
        )

        self.integrity_secret = (
            "test-integrity-secret-key-2026-strong"
        )

        self.store = IAMEventStore(
            self.database_path,
            integrity_secret=self.integrity_secret,
        )

    def tearDown(self):
        self.temp_dir.cleanup()

    def _append_two_events(self):
        first = self.store.append_authentication_event(
            action="login_failed",
            session_id="session-001",
            user_id="user-001",
            severity="medium",
        )

        second = self.store.append_authentication_event(
            action="login_success",
            session_id="session-002",
            user_id="user-001",
            severity="low",
        )

        return first, second

    def test_original_events_pass_integrity_verification(self):
        self._append_two_events()

        self.assertTrue(self.store.verify_integrity())

    def test_modified_event_is_detected(self):
        event, _ = self._append_two_events()

        with closing(sqlite3.connect(self.database_path)) as db:
            with db:
                db.execute(
                    """
                    UPDATE iam_security_events
                    SET severity = 'critical'
                    WHERE event_id = ?
                    """,
                    (event["event_id"],),
                )

        self.assertFalse(self.store.verify_integrity())

    def test_deleted_event_is_detected(self):
        first, _ = self._append_two_events()

        with closing(sqlite3.connect(self.database_path)) as db:
            with db:
                db.execute(
                    """
                    DELETE FROM iam_security_events
                    WHERE event_id = ?
                    """,
                    (first["event_id"],),
                )

        self.assertFalse(self.store.verify_integrity())

    def test_reordered_events_are_detected(self):
        first, _ = self._append_two_events()

        with closing(sqlite3.connect(self.database_path)) as db:
            with db:
                db.execute(
                    """
                    UPDATE iam_security_events
                    SET sequence_number = sequence_number + 100
                    WHERE event_id = ?
                    """,
                    (first["event_id"],),
                )

        self.assertFalse(self.store.verify_integrity())

    def test_replayed_event_record_is_detected(self):
        self._append_two_events()

        with closing(sqlite3.connect(self.database_path)) as db:
            with db:
                original = db.execute(
                    """
                    SELECT *
                    FROM iam_security_events
                    ORDER BY sequence_number ASC
                    LIMIT 1
                    """
                ).fetchone()

                self.assertIsNotNone(original)

                columns = [
                    item[1]
                    for item in db.execute(
                        "PRAGMA table_info(iam_security_events)"
                    ).fetchall()
                ]

                replay = list(original)

                event_id_index = columns.index("event_id")
                replay[event_id_index] = "replayed-event-id"

                placeholders = ", ".join("?" for _ in columns)
                column_names = ", ".join(columns)

                db.execute(
                    f"""
                    INSERT INTO iam_security_events ({column_names})
                    VALUES ({placeholders})
                    """,
                    replay,
                )

        self.assertFalse(self.store.verify_integrity())

    def test_events_remain_valid_after_store_reinitialization(self):
        self._append_two_events()

        reopened_store = IAMEventStore(
            self.database_path,
            integrity_secret=self.integrity_secret,
        )

        self.assertTrue(reopened_store.verify_integrity())


if __name__ == "__main__":
    unittest.main(verbosity=2)
