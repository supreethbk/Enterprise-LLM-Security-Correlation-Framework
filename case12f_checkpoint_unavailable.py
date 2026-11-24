from __future__ import annotations

import asyncio
import contextlib
import hmac
import io
import sqlite3
import tempfile

from pathlib import Path

import httpx

from app.security.checkpoint_client import CheckpointClient
from app.security.iam_event_store import IAMEventStore

with contextlib.redirect_stdout(io.StringIO()):
    import checkpoint_service.server as checkpoint_server


# ============================================================
# CONFIGURATION
# ============================================================

TEST_SECRET = "CASE12F-ISOLATED-CHECKPOINT-SECRET-2026-11-19"

TEST_INTEGRITY_SECRET = (
    b"CASE12F-ISOLATED-IAM-INTEGRITY-KEY"
)

GENESIS_HMAC = "0" * 64

BASE_URL = "http://case12f-checkpoint.invalid"


def require(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def read_local_state(database_path: Path):

    db = sqlite3.connect(database_path)

    try:
        state = db.execute(
            """
            SELECT last_sequence, last_hmac
            FROM iam_event_integrity_state
            WHERE state_id = 1
            """
        ).fetchone()

        event_count = db.execute(
            """
            SELECT COUNT(*)
            FROM iam_security_events
            """
        ).fetchone()[0]

        return state, event_count

    finally:
        db.close()


# ============================================================
# MAIN TEST
# ============================================================

def main():

    print("=" * 65)
    print("CASE 12F: CHECKPOINT SERVICE UNAVAILABLE / FAIL-CLOSED")
    print("=" * 65)

    original_db_path = checkpoint_server.DB_PATH
    original_secret = checkpoint_server.SECRET

    try:

        with tempfile.TemporaryDirectory(
            prefix="case12f_"
        ) as temporary_directory:

            temp_path = Path(temporary_directory)

            test_checkpoint_db = (
                temp_path / "checkpoint.sqlite3"
            )

            test_iam_db = temp_path / "iam.sqlite3"

            # ------------------------------------------------
            # 1. Initialize isolated checkpoint service
            # ------------------------------------------------

            checkpoint_server.DB_PATH = test_checkpoint_db
            checkpoint_server.SECRET = TEST_SECRET

            checkpoint_server.initialize_database()

            print("\n[PASS] Isolated checkpoint service initialized")

            # ------------------------------------------------
            # 2. Initialize isolated client
            # ------------------------------------------------

            client = CheckpointClient(
                base_url=BASE_URL,
                secret=TEST_SECRET,
            )

            transport = httpx.ASGITransport(
                app=checkpoint_server.app
            )

            async def async_request(
                method,
                path,
                headers,
                kwargs,
            ):

                async with httpx.AsyncClient(
                    transport=transport,
                    base_url=BASE_URL,
                    timeout=5.0,
                ) as http:

                    response = await http.request(
                        method,
                        path,
                        headers=headers,
                        **kwargs,
                    )

                response.raise_for_status()

                return response.json()

            def isolated_request(method, path, **kwargs):

                headers = dict(
                    kwargs.pop("headers", {})
                )

                headers["X-Checkpoint-Secret"] = TEST_SECRET

                return asyncio.run(
                    async_request(
                        method,
                        path,
                        headers,
                        kwargs,
                    )
                )

            client._request = isolated_request

            # ------------------------------------------------
            # 3. Initialize isolated IAM event store
            # ------------------------------------------------

            store = IAMEventStore(
                database_path=test_iam_db,
                integrity_secret=TEST_INTEGRITY_SECRET,
                checkpoint_client=client,
            )

            require(
                store.verify_integrity(),
                "Initial integrity verification failed",
            )

            initial_remote = client.get_checkpoint()

            require(
                initial_remote["committed_sequence"] == 0,
                "Initial remote sequence is not zero",
            )

            require(
                initial_remote["committed_hmac"] == GENESIS_HMAC,
                "Initial remote HMAC is invalid",
            )

            print("[PASS] Initial local and remote state verified")

            # ------------------------------------------------
            # 4. Simulate complete checkpoint service outage
            # ------------------------------------------------

            original_request = client._request

            def checkpoint_unavailable(
                method,
                path,
                **kwargs,
            ):

                raise httpx.ConnectError(
                    "Simulated checkpoint service outage"
                )

            client._request = checkpoint_unavailable

            append_rejected = False

            print(
                "\n[INJECTED] Checkpoint service is unavailable"
            )

            try:

                store.append_authentication_event(
                    action="login_failed",
                    session_id="CASE12F-OUTAGE-SESSION",
                    user_id="CASE12F-USER",
                    severity="medium",
                )

            except Exception as exc:

                append_rejected = True

                print(
                    "[PASS] Event append rejected during outage"
                )

                print(
                    "Observed exception:",
                    type(exc).__name__,
                    str(exc),
                )

            finally:

                client._request = original_request

            require(
                append_rejected,
                "Event append unexpectedly succeeded during outage",
            )

            # ------------------------------------------------
            # 5. Verify that no local event was committed
            # ------------------------------------------------

            local_state, event_count = read_local_state(
                test_iam_db
            )

            require(
                local_state is not None,
                "Local integrity state is missing",
            )

            require(
                local_state[0] == 0,
                "Local sequence changed during checkpoint outage",
            )

            require(
                local_state[1] == GENESIS_HMAC,
                "Local HMAC changed during checkpoint outage",
            )

            require(
                event_count == 0,
                "An event was committed during checkpoint outage",
            )

            print(
                "\n[PASS] Local event store remained unchanged"
            )

            print("Local sequence:", local_state[0])
            print("Local event count:", event_count)

            # ------------------------------------------------
            # 6. Verify remote checkpoint remained unchanged
            # ------------------------------------------------

            remote_after_outage = client.get_checkpoint()

            require(
                remote_after_outage["committed_sequence"] == 0,
                "Remote committed sequence unexpectedly changed",
            )

            require(
                remote_after_outage["committed_hmac"] == GENESIS_HMAC,
                "Remote committed HMAC unexpectedly changed",
            )

            require(
                remote_after_outage["pending_sequence"] is None,
                "Unexpected pending checkpoint exists",
            )

            require(
                remote_after_outage["pending_hmac"] is None,
                "Unexpected pending HMAC exists",
            )

            print(
                "[PASS] Remote checkpoint remained unchanged"
            )

            # ------------------------------------------------
            # 7. Restore service and verify integrity
            # ------------------------------------------------

            require(
                store.verify_integrity(),
                "Integrity verification failed after service recovery",
            )

            print(
                "\n[PASS] Integrity verification succeeded after recovery"
            )

            # ------------------------------------------------
            # 8. Verify a legitimate append after recovery
            # ------------------------------------------------

            print(
                "\nTesting legitimate append after recovery..."
            )

            store.append_authentication_event(
                action="login_failed",
                session_id="CASE12F-RECOVERY-SESSION",
                user_id="CASE12F-USER",
                severity="medium",
            )

            final_local, final_count = read_local_state(
                test_iam_db
            )

            final_remote = client.get_checkpoint()

            require(
                final_local[0] == 1,
                "Final local sequence is not one",
            )

            require(
                final_count == 1,
                "Final event count is not one",
            )

            require(
                final_remote["committed_sequence"] == 1,
                "Final remote sequence is not one",
            )

            require(
                hmac.compare_digest(
                    final_local[1],
                    final_remote["committed_hmac"],
                ),
                "Final local and remote HMAC values differ",
            )

            require(
                final_remote["pending_sequence"] is None,
                "Unexpected pending checkpoint remains",
            )

            require(
                store.verify_integrity(),
                "Final integrity verification failed",
            )

            print(
                "[PASS] Legitimate append succeeded after recovery"
            )

            print("Final local sequence:", final_local[0])
            print("Final event count:", final_count)
            print(
                "Final remote sequence:",
                final_remote["committed_sequence"],
            )
            print("Local/remote HMAC match: True")

            print("\n" + "=" * 65)
            print("CASE 12F: PASSED")
            print("=" * 65)

    finally:

        checkpoint_server.DB_PATH = original_db_path
        checkpoint_server.SECRET = original_secret


if __name__ == "__main__":
    main()