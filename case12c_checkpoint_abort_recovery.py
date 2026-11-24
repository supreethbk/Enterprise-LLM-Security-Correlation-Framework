from __future__ import annotations

import asyncio
import contextlib
import io
import sqlite3
import tempfile

from pathlib import Path

import httpx

from app.security.checkpoint_client import CheckpointClient
from app.security.iam_event_store import IAMEventStore

# Suppress the checkpoint service's existing startup diagnostics.
with contextlib.redirect_stdout(io.StringIO()):
    import checkpoint_service.server as checkpoint_server


# ============================================================
# TEST CONFIGURATION
# ============================================================

TEST_SECRET = "CASE12C-ISOLATED-CHECKPOINT-SECRET-2026-11-19"

TEST_INTEGRITY_SECRET = (
    b"CASE12C-ISOLATED-IAM-INTEGRITY-KEY-ONLY"
)

GENESIS_HMAC = "0" * 64

BASE_URL = "http://case12c-checkpoint.invalid"


class SimulatedProcessInterruption(BaseException):
    """
    Simulates abrupt interruption immediately after
    successful remote prepare and before local commit.
    """


def require(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


# ============================================================
# LOCAL DATABASE INSPECTION
# ============================================================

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
    print("CASE 12C: CHECKPOINT PREPARE / CRASH RECOVERY")
    print("=" * 65)

    original_db_path = checkpoint_server.DB_PATH
    original_secret = checkpoint_server.SECRET

    try:

        with tempfile.TemporaryDirectory(
            prefix="case12c_"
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
            # 2. Create isolated checkpoint client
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

            # Replace network transport with isolated ASGI transport.
            client._request = isolated_request

            # ------------------------------------------------
            # 3. Initialize fresh IAM event store
            # ------------------------------------------------

            store = IAMEventStore(
                database_path=test_iam_db,
                integrity_secret=TEST_INTEGRITY_SECRET,
                checkpoint_client=client,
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

            require(
                initial_remote["pending_sequence"] is None,
                "Unexpected initial pending checkpoint",
            )

            require(
                store.verify_integrity(),
                "Initial local integrity verification failed",
            )

            print("[PASS] Local and remote genesis state verified")

            # ------------------------------------------------
            # 4. Inject interruption after remote prepare
            # ------------------------------------------------

            original_prepare = client.prepare

            def prepare_then_interrupt(**kwargs):

                result = original_prepare(**kwargs)

                print(
                    "\n[PASS] Remote PREPARE completed successfully"
                )

                print(
                    "[INJECTED] Interrupting before local commit"
                )

                raise SimulatedProcessInterruption(
                    "Simulated interruption after remote prepare"
                )

            client.prepare = prepare_then_interrupt

            interruption_detected = False

            try:

                store.append_authentication_event(
                    action="login_failed",
                    session_id="CASE12C-SESSION",
                    user_id="CASE12C-USER",
                    severity="medium",
                )

            except SimulatedProcessInterruption:

                interruption_detected = True

                print(
                    "[PASS] Simulated interruption reached"
                )

            finally:

                # Restore the original client method.
                del client.prepare

            require(
                interruption_detected,
                "The expected interruption was not triggered",
            )

            # ------------------------------------------------
            # 5. Verify local transaction rollback
            # ------------------------------------------------

            local_state, event_count = read_local_state(
                test_iam_db
            )

            require(
                local_state is not None,
                "Local integrity state is missing",
            )

            local_sequence, local_hmac = local_state

            require(
                local_sequence == 0,
                "Local sequence unexpectedly advanced",
            )

            require(
                local_hmac == GENESIS_HMAC,
                "Local HMAC unexpectedly changed",
            )

            require(
                event_count == 0,
                "An event was persisted despite interruption",
            )

            print(
                "\n[PASS] Local transaction rolled back"
            )

            print("Local sequence:", local_sequence)
            print("Local event count:", event_count)

            # ------------------------------------------------
            # 6. Verify remote pending transition exists
            # ------------------------------------------------

            remote_pending = client.get_checkpoint()

            require(
                remote_pending["committed_sequence"] == 0,
                "Remote committed sequence unexpectedly changed",
            )

            require(
                remote_pending["pending_sequence"] == 1,
                "Expected remote pending transition is missing",
            )

            require(
                isinstance(remote_pending["pending_hmac"], str)
                and len(remote_pending["pending_hmac"]) == 64,
                "Remote pending HMAC is invalid",
            )

            require(
                remote_pending["pending_previous_hmac"]
                == GENESIS_HMAC,
                "Remote pending predecessor is invalid",
            )

            pending_hmac = remote_pending["pending_hmac"]

            print(
                "[PASS] Remote pending transition preserved"
            )

            print("Remote committed sequence:", 0)
            print("Remote pending sequence:", 1)

            # ------------------------------------------------
            # 7. Simulate application restart
            # ------------------------------------------------

            print("\nSimulating application restart...")

            restarted_store = IAMEventStore(
                database_path=test_iam_db,
                integrity_secret=TEST_INTEGRITY_SECRET,
                checkpoint_client=client,
            )

            print(
                "[PASS] IAM event store reopened"
            )

            # ------------------------------------------------
            # 8. Reconcile abandoned pending transition
            # ------------------------------------------------

            recovery_result = (
                restarted_store.verify_integrity()
            )

            require(
                recovery_result,
                "Integrity verification failed during recovery",
            )

            remote_after_recovery = client.get_checkpoint()

            require(
                remote_after_recovery["committed_sequence"] == 0,
                "Recovery incorrectly advanced committed sequence",
            )

            require(
                remote_after_recovery["committed_hmac"]
                == GENESIS_HMAC,
                "Committed HMAC changed during abort recovery",
            )

            require(
                remote_after_recovery["pending_sequence"] is None,
                "Abandoned pending sequence was not cleared",
            )

            require(
                remote_after_recovery["pending_hmac"] is None,
                "Abandoned pending HMAC was not cleared",
            )

            require(
                remote_after_recovery["pending_previous_hmac"]
                is None,
                "Abandoned predecessor HMAC was not cleared",
            )

            print(
                "[PASS] Abandoned remote transition reconciled"
            )

            # ------------------------------------------------
            # 9. Verify local state remains unchanged
            # ------------------------------------------------

            recovered_state, recovered_count = read_local_state(
                test_iam_db
            )

            require(
                recovered_state[0] == 0,
                "Local sequence changed during recovery",
            )

            require(
                recovered_state[1] == GENESIS_HMAC,
                "Local HMAC changed during recovery",
            )

            require(
                recovered_count == 0,
                "Unexpected local event after recovery",
            )

            print(
                "[PASS] Local state remains consistent"
            )

            # ------------------------------------------------
            # 10. Verify next legitimate append
            # ------------------------------------------------

            print(
                "\nTesting subsequent legitimate event append..."
            )

            event = (
                restarted_store.append_authentication_event(
                    action="login_failed",
                    session_id="CASE12C-RECOVERY-SESSION",
                    user_id="CASE12C-USER",
                    severity="medium",
                )
            )

            require(
                isinstance(event, dict),
                "Event result is malformed",
            )

            final_local_state, final_event_count = (
                read_local_state(test_iam_db)
            )

            final_remote = client.get_checkpoint()

            require(
                final_local_state[0] == 1,
                "Final local sequence is not one",
            )

            require(
                final_event_count == 1,
                "Expected exactly one local event",
            )

            require(
                final_remote["committed_sequence"] == 1,
                "Final remote sequence is not one",
            )

            require(
                final_local_state[1]
                == final_remote["committed_hmac"],
                "Final local and remote HMAC values do not match",
            )

            require(
                final_remote["pending_sequence"] is None,
                "Unexpected pending checkpoint remains",
            )

            require(
                restarted_store.verify_integrity(),
                "Final integrity verification failed",
            )

            print(
                "[PASS] Subsequent legitimate append succeeded"
            )

            print("Final local sequence:", final_local_state[0])
            print("Final event count:", final_event_count)

            print(
                "Final remote sequence:",
                final_remote["committed_sequence"],
            )

            print("Final local/remote HMAC match: True")

            # ------------------------------------------------
            # 11. Final result
            # ------------------------------------------------

            print("\n" + "=" * 65)
            print("CASE 12C: PASSED")
            print("=" * 65)

    finally:

        # Restore actual service configuration.
        checkpoint_server.DB_PATH = original_db_path
        checkpoint_server.SECRET = original_secret


if __name__ == "__main__":
    main()