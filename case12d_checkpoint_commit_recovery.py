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

TEST_SECRET = "CASE12D-ISOLATED-CHECKPOINT-SECRET-2026-11-19"

TEST_INTEGRITY_SECRET = (
    b"CASE12D-ISOLATED-IAM-INTEGRITY-KEY-ONLY"
)

GENESIS_HMAC = "0" * 64

BASE_URL = "http://case12d-checkpoint.invalid"


class SimulatedProcessInterruption(BaseException):
    """Simulate interruption before remote checkpoint commit."""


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
    print("CASE 12D: LOCAL COMMIT / REMOTE COMMIT RECOVERY")
    print("=" * 65)

    original_db_path = checkpoint_server.DB_PATH
    original_secret = checkpoint_server.SECRET

    try:

        with tempfile.TemporaryDirectory(
            prefix="case12d_"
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
            # 2. Initialize isolated checkpoint client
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
            # 3. Initialize IAM event store
            # ------------------------------------------------

            store = IAMEventStore(
                database_path=test_iam_db,
                integrity_secret=TEST_INTEGRITY_SECRET,
                checkpoint_client=client,
            )

            initial_remote = client.get_checkpoint()

            require(
                initial_remote["committed_sequence"] == 0,
                "Initial remote sequence is invalid",
            )

            require(
                initial_remote["committed_hmac"] == GENESIS_HMAC,
                "Initial remote HMAC is invalid",
            )

            require(
                store.verify_integrity(),
                "Initial IAM integrity verification failed",
            )

            print("[PASS] Initial local and remote state verified")

            # ------------------------------------------------
            # 4. Inject interruption at remote COMMIT
            # ------------------------------------------------

            original_commit = client.commit

            def commit_then_interrupt(
                *,
                sequence: int,
                event_hmac: str,
            ):

                print(
                    "\n[INJECTED] Interrupting before remote COMMIT"
                )

                raise SimulatedProcessInterruption(
                    "Simulated interruption after local commit"
                )

            client.commit = commit_then_interrupt

            interruption_detected = False

            try:

                store.append_authentication_event(
                    action="login_failed",
                    session_id="CASE12D-SESSION",
                    user_id="CASE12D-USER",
                    severity="medium",
                )

            except SimulatedProcessInterruption:

                interruption_detected = True

                print(
                    "[PASS] Simulated interruption reached"
                )

            finally:

                # Restore normal commit behavior.
                del client.commit

            require(
                interruption_detected,
                "Expected interruption was not triggered",
            )

            # ------------------------------------------------
            # 5. Verify local transaction committed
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
                local_sequence == 1,
                "Local sequence did not advance to one",
            )

            require(
                event_count == 1,
                "Expected one locally committed event",
            )

            print(
                "\n[PASS] Local transaction committed successfully"
            )

            print("Local sequence:", local_sequence)
            print("Local event count:", event_count)

            # ------------------------------------------------
            # 6. Verify remote transition remains pending
            # ------------------------------------------------

            remote_pending = client.get_checkpoint()

            require(
                remote_pending["committed_sequence"] == 0,
                "Remote committed sequence unexpectedly advanced",
            )

            require(
                remote_pending["pending_sequence"] == 1,
                "Remote pending transition is missing",
            )

            require(
                remote_pending["pending_hmac"] == local_hmac,
                "Local and pending remote HMAC values differ",
            )

            require(
                remote_pending["pending_previous_hmac"]
                == GENESIS_HMAC,
                "Pending predecessor HMAC is invalid",
            )

            require(
                hmac.compare_digest(
                    remote_pending["pending_hmac"],
                    local_hmac,
                ),
                "Pending HMAC comparison failed",
            )

            print(
                "[PASS] Remote checkpoint remains pending"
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

            print("[PASS] IAM event store reopened")

            # ------------------------------------------------
            # 8. Recover and complete remote commit
            # ------------------------------------------------

            recovery_result = (
                restarted_store.verify_integrity()
            )

            require(
                recovery_result,
                "Recovery integrity verification failed",
            )

            print(
                "[PASS] Pending remote transition reconciled"
            )

            # ------------------------------------------------
            # 9. Verify final local and remote state
            # ------------------------------------------------

            final_local, final_event_count = read_local_state(
                test_iam_db
            )

            final_remote = client.get_checkpoint()

            require(
                final_local[0] == 1,
                "Final local sequence is invalid",
            )

            require(
                final_event_count == 1,
                "Local event count changed unexpectedly",
            )

            require(
                final_remote["committed_sequence"] == 1,
                "Remote checkpoint did not commit",
            )

            require(
                hmac.compare_digest(
                    final_local[1],
                    final_remote["committed_hmac"],
                ),
                "Local and remote committed HMAC values differ",
            )

            require(
                final_remote["pending_sequence"] is None,
                "Pending transition was not cleared",
            )

            require(
                final_remote["pending_hmac"] is None,
                "Pending HMAC was not cleared",
            )

            print(
                "[PASS] Local and remote committed heads match"
            )

            # ------------------------------------------------
            # 10. Verify next legitimate append
            # ------------------------------------------------

            print(
                "\nTesting subsequent legitimate event append..."
            )

            restarted_store.append_authentication_event(
                action="login_failed",
                session_id="CASE12D-RECOVERY-SESSION",
                user_id="CASE12D-USER",
                severity="medium",
            )

            next_local, next_event_count = read_local_state(
                test_iam_db
            )

            next_remote = client.get_checkpoint()

            require(
                next_local[0] == 2,
                "Next local sequence is not two",
            )

            require(
                next_event_count == 2,
                "Expected two local events",
            )

            require(
                next_remote["committed_sequence"] == 2,
                "Next remote sequence is not two",
            )

            require(
                hmac.compare_digest(
                    next_local[1],
                    next_remote["committed_hmac"],
                ),
                "Next local and remote HMAC values differ",
            )

            require(
                next_remote["pending_sequence"] is None,
                "Unexpected pending checkpoint remains",
            )

            require(
                restarted_store.verify_integrity(),
                "Final integrity verification failed",
            )

            print(
                "[PASS] Subsequent legitimate append succeeded"
            )

            print("Final local sequence:", next_local[0])
            print("Final event count:", next_event_count)
            print(
                "Final remote sequence:",
                next_remote["committed_sequence"],
            )
            print("Local/remote HMAC match: True")

            # ------------------------------------------------
            # 11. Final result
            # ------------------------------------------------

            print("\n" + "=" * 65)
            print("CASE 12D: PASSED")
            print("=" * 65)

    finally:

        checkpoint_server.DB_PATH = original_db_path
        checkpoint_server.SECRET = original_secret


if __name__ == "__main__":
    main()