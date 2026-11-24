
import contextlib
import io
import os
import tempfile
import unittest
import sqlite3
from pathlib import Path
from unittest.mock import patch

import httpx

from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.security.checkpoint_client import CheckpointClient
from app.security.checkpoint_config import create_checkpoint_lifespan
from app.security.iam_event_store import IAMEventStore


TEST_SECRET = "CASE12N-ISOLATED-CHECKPOINT-SECRET-2026-11-19"
WRONG_SECRET = "CASE12N-WRONG-CHECKPOINT-SECRET-2026-11-19"

TEST_INTEGRITY_SECRET = b"CASE12N-ISOLATED-IAM-INTEGRITY-KEY"

BASE_URL = "http://case12n-checkpoint.invalid"

with patch.dict(
    os.environ,
    {"CHECKPOINT_API_SECRET": TEST_SECRET}
):
    with contextlib.redirect_stdout(io.StringIO()):
        import checkpoint_service.server as checkpoint_service


class TestCheckpointLifespanIntegration(unittest.TestCase):

    def setUp(self):

        self.original_db_path = checkpoint_service.DB_PATH
        self.original_secret = checkpoint_service.SECRET

        self.temp_directory = tempfile.TemporaryDirectory(
            prefix="case12n_"
        )

        self.temp_path = Path(self.temp_directory.name)

        checkpoint_service.DB_PATH = (
            self.temp_path / "checkpoint.sqlite3"
        )

        checkpoint_service.SECRET = TEST_SECRET

        # Start the actual checkpoint-service FastAPI application.
        # Its startup handler initializes the isolated database.
        self.checkpoint_http = TestClient(
            checkpoint_service.app
        )

        self.checkpoint_http.__enter__()

    def tearDown(self):

        try:
            self.checkpoint_http.__exit__(None, None, None)

        finally:
            checkpoint_service.DB_PATH = self.original_db_path
            checkpoint_service.SECRET = self.original_secret
            self.temp_directory.cleanup()

    def create_checkpoint_client(self, secret=TEST_SECRET):

        client = CheckpointClient(
            base_url=BASE_URL,
            secret=secret,
        )

        def isolated_request(method, path, **kwargs):

            headers = dict(
                kwargs.pop("headers", {})
            )

            headers["X-Checkpoint-Secret"] = secret

            response = self.checkpoint_http.request(
                method,
                path,
                headers=headers,
                **kwargs,
            )

            response.raise_for_status()

            return response.json()

        client._request = isolated_request

        return client

    def create_event_store(
        self,
        database_name,
        checkpoint_client,
    ):

        return IAMEventStore(
            database_path=self.temp_path / database_name,
            integrity_secret=TEST_INTEGRITY_SECRET,
            checkpoint_client=checkpoint_client,
        )

    @staticmethod
    def create_application(event_store):

        application = FastAPI(
            lifespan=create_checkpoint_lifespan(event_store)
        )

        @application.get("/ready")
        def ready():
            return {"status": "ready"}

        return application

    def test_real_checkpoint_service_allows_valid_startup(self):

        checkpoint_client = self.create_checkpoint_client()

        event_store = self.create_event_store(
            "valid_iam.sqlite3",
            checkpoint_client,
        )

        application = self.create_application(event_store)

        with TestClient(application) as client:

            response = client.get("/ready")

            self.assertEqual(response.status_code, 200)
            self.assertEqual(
                response.json()["status"],
                "ready",
            )

    def test_real_checkpoint_service_rejects_invalid_secret(self):

        checkpoint_client = self.create_checkpoint_client(
            secret=WRONG_SECRET
        )

        event_store = self.create_event_store(
            "unauthorized_iam.sqlite3",
            checkpoint_client,
        )

        application = self.create_application(event_store)

        with self.assertRaisesRegex(
            RuntimeError,
            "Refusing to start"
        ):

            with TestClient(application):
                self.fail(
                    "Application started despite checkpoint authentication failure"
                )

    def test_startup_rejects_unavailable_checkpoint_service(self):

        checkpoint_client = self.create_checkpoint_client()

        def simulate_connection_failure(
            method,
            path,
            **kwargs,
        ):

            raise httpx.ConnectError(
                "Simulated checkpoint-service connection failure"
            )

        checkpoint_client._request = simulate_connection_failure

        event_store = self.create_event_store(
            "unavailable_iam.sqlite3",
            checkpoint_client,
        )

        application = self.create_application(event_store)

        with self.assertRaisesRegex(
            RuntimeError,
            "Refusing to start"
        ):

            with TestClient(application):
                self.fail(
                    "Application started while checkpoint service was unavailable"
                )

    def test_startup_rejects_local_remote_checkpoint_mismatch(self):

        checkpoint_client = self.create_checkpoint_client()

        # First store creates and commits a legitimate event.
        writer_store = self.create_event_store(
            "writer_iam.sqlite3",
            checkpoint_client,
        )

        writer_store.append_authentication_event(
            action="login_failed",
            session_id="CASE12N-WRITER-SESSION",
            user_id="CASE12N-USER",
            severity="medium",
        )

        self.assertTrue(writer_store.verify_integrity())

        # A second independent local store starts at genesis.
        # The remote checkpoint is now ahead of this local store.
        divergent_store = self.create_event_store(
            "divergent_iam.sqlite3",
            checkpoint_client,
        )

        application = self.create_application(divergent_store)

        with self.assertRaisesRegex(
            RuntimeError,
            "Refusing to start"
        ):

            with TestClient(application):
                self.fail(
                    "Application started with inconsistent local and remote checkpoints"
                )
    def test_sqlite_failure_after_remote_prepare_rolls_back_and_aborts_pending(self):

        checkpoint_client = self.create_checkpoint_client()

        event_store = self.create_event_store(
            "rollback_after_prepare_iam.sqlite3",
            checkpoint_client,
        )

        # --------------------------------------------------
        # 1. Inject a database failure at integrity-head update.
        # --------------------------------------------------

        with event_store._connect() as db:

            db.execute("""
                CREATE TRIGGER fail_integrity_head_update
                BEFORE UPDATE ON iam_event_integrity_state
                BEGIN
                    SELECT RAISE(
                        ABORT,
                        'injected integrity-head update failure'
                    );
                END;
            """)

        # --------------------------------------------------
        # 2. Attempt to append an authentication event.
        #
        # Remote PREPARE succeeds.
        # Local event INSERT occurs.
        # Integrity-head UPDATE deliberately fails.
        # --------------------------------------------------

        with self.assertRaisesRegex(
            sqlite3.IntegrityError,
            "injected integrity-head update failure",
        ):

            event_store.append_authentication_event(
                action="login_failed",
                session_id="CASE12AS-ROLLBACK-SESSION",
                user_id="CASE12AS-USER",
                severity="medium",
            )

        # --------------------------------------------------
        # 3. Verify local transaction rollback.
        # --------------------------------------------------

        with event_store._connect() as db:

            local_valid = event_store._verify_local_integrity_db(db)

            local_sequence, local_hmac = (
                event_store._get_local_head(db)
            )

            event_count = db.execute("""
                SELECT COUNT(*) AS total
                FROM iam_security_events
            """).fetchone()["total"]

        self.assertTrue(local_valid)
        self.assertEqual(local_sequence, 0)
        self.assertEqual(event_count, 0)

        # --------------------------------------------------
        # 4. Verify remote PREPARE remains pending.
        # --------------------------------------------------

        remote_pending = checkpoint_client.get_checkpoint()

        self.assertEqual(
            remote_pending["committed_sequence"],
            0,
        )

        self.assertEqual(
            remote_pending["pending_sequence"],
            1,
        )

        self.assertIsNotNone(
            remote_pending["pending_hmac"]
        )

        self.assertEqual(
            remote_pending["pending_previous_hmac"],
            local_hmac,
        )

        # --------------------------------------------------
        # 5. Perform actual reconciliation.
        #
        # Local state still matches remote committed state.
        # Therefore recovery must ABORT the pending transition.
        # --------------------------------------------------

        self.assertTrue(event_store.verify_integrity())

        remote_after_recovery = (
            checkpoint_client.get_checkpoint()
        )

        self.assertEqual(
            remote_after_recovery["committed_sequence"],
            0,
        )

        self.assertIsNone(
            remote_after_recovery["pending_sequence"]
        )

        self.assertIsNone(
            remote_after_recovery["pending_hmac"]
        )

        self.assertIsNone(
            remote_after_recovery["pending_previous_hmac"]
        )

        # --------------------------------------------------
        # 6. Verify local database remains clean.
        # --------------------------------------------------

        with event_store._connect() as db:

            self.assertTrue(
                event_store._verify_local_integrity_db(db)
            )

            final_sequence, final_hmac = (
                event_store._get_local_head(db)
            )

            final_count = db.execute("""
                SELECT COUNT(*) AS total
                FROM iam_security_events
            """).fetchone()["total"]

        self.assertEqual(final_sequence, 0)
        self.assertEqual(final_count, 0)
        self.assertEqual(final_hmac, local_hmac)
    def test_explicit_local_only_startup_verifies_local_integrity(self):

        event_store = self.create_event_store(
            "local_only_iam.sqlite3",
            checkpoint_client=None,
        )

        application = self.create_application(event_store)

        with TestClient(application) as client:

            response = client.get("/ready")

            self.assertEqual(response.status_code, 200)
            self.assertEqual(
                response.json()["status"],
                "ready",
            )


if __name__ == "__main__":
    unittest.main()
