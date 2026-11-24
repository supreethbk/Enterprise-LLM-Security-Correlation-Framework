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

TEST_SECRET = "CASE12E-ISOLATED-CHECKPOINT-SECRET-2026-11-19"

TEST_INTEGRITY_SECRET = (
    b"CASE12E-ISOLATED-IAM-INTEGRITY-KEY-ONLY"
)

GENESIS_HMAC = "0" * 64

BASE_URL = "http://case12e-checkpoint.invalid"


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
    print("CASE 12E: REMOTE COMMIT / LOST CLIENT RESPONSE")
    print("=" * 65)

    original_db_path = checkpoint_server.DB_PATH
    original_secret = checkpoint_server.SECRET

    try:

        with tempfile.TemporaryDirectory(
            prefix="case12e_"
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
            # 3. Initialize local IAM event store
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
                "Initial local integrity verification failed",
            )

            print("[PASS] Local and remote genesis verified")

            # ------------------------------------------------
            # 4. Simulate successful server commit followed
            #    by a lost client response
            # ------------------------------------------------

            original_commit = client.commit

            commit_response_lost = False

            def commit_then_drop_response(
                *,
                sequence: int,
                event_hmac: str,
            ):

                nonlocal commit_response_lost

                # The real checkpoint service processes commit.
                server_result = original_commit(
                    sequence=sequence,
                    event_hmac=event_hmac,
                )

                require(
                    server_result.get("status") == "committed",
                    "Checkpoint service did not commit",
                )

                print(
                    "\n[PASS] Checkpoint Service committed successfully"
                )

                print(
                    "[INJECTED] Simulating lost HTTP response"
                )

                commit_response_lost = True

                # Simulate client not receiving the successful response.
                raise httpx.ReadTimeout(
                    "Simulated lost commit response"
                )

            client.commit = commit_then_drop_response

            client_error_detected = False

            try:

                store.append_authentication_event(
                    action="login_failed",
                    session_id="CASE12E-SESSION",
                    user_id="CASE12E-USER",
                    severity="medium",
                )

            except RuntimeError as exc:

                client_error_detected = True

                print(
                    "[PASS] Client detected commit communication failure"
                )

                print("Client error:", str(exc))

            finally:

                client.commit = original_commit

            require(
                commit_response_lost,
                "Commit response-loss injection did not occur",
            )

            require(
                client_error_detected,
                "Client did not report the lost response",
            )

            # ------------------------------------------------
            # 5. Verify local event was committed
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
                "Local sequence is not one",
            )

            require(
                event_count == 1,
                "Expected exactly one local event",
            )

            print(
                "\n[PASS] Local event remains committed"
            )

            print("Local sequence:", local_sequence)
            print("Local event count:", event_count)

            # ------------------------------------------------
            # 6. Verify remote commit actually succeeded
            # ------------------------------------------------

            remote_after = client.get_checkpoint()

            require(
                remote_after["committed_sequence"] == 1,
                "Remote commit did not complete",
            )

            require(
                hmac.compare_digest(
                    local_hmac,
                    remote_after["committed_hmac"],
                ),
                "Local and remote committed HMAC values differ",
            )

            require(
                remote_after["pending_sequence"] is None,
                "Unexpected pending checkpoint remains",
            )

            require(
                remote_after["pending_hmac"] is None,
                "Unexpected pending HMAC remains",
            )

            require(
                remote_after["pending_previous_hmac"] is None,
                "Unexpected pending predecessor remains",
            )

            print(
                "[PASS] Remote commit persisted despite lost response"
            )

            print(
                "Remote committed sequence:",
                remote_after["committed_sequence"],
            )

            # ------------------------------------------------
            # 7. Test idempotent commit retry
            # ------------------------------------------------

            retry_result = client.commit(
                sequence=1,
                event_hmac=local_hmac,
            )

            require(
                retry_result.get("status") == "committed",
                "Idempotent commit retry failed",
            )

            require(
                retry_result.get("idempotent") is True,
                "Service did not identify idempotent commit",
            )

            print(
                "[PASS] Repeated commit accepted idempotently"
            )

            # ------------------------------------------------
            # 8. Simulate application restart
            # ------------------------------------------------

            print("\nSimulating application restart...")

            restarted_store = IAMEventStore(
                database_path=test_iam_db,
                integrity_secret=TEST_INTEGRITY_SECRET,
                checkpoint_client=client,
            )

            print("[PASS] IAM event store reopened")

            # ------------------------------------------------
            # 9. Reconcile after restart
            # ------------------------------------------------

            recovery_result = (
                restarted_store.verify_integrity()
            )

            require(
                recovery_result,
                "Integrity verification failed after restart",
            )

            recovered_local, recovered_count = read_local_state(
                test_iam_db
            )

            recovered_remote = client.get_checkpoint()

            require(
                recovered_local[0] == 1,
                "Recovered local sequence is invalid",
            )

            require(
                recovered_count == 1,
                "Event duplication or loss detected",
            )

            require(
                recovered_remote["committed_sequence"] == 1,
                "Recovered remote sequence is invalid",
            )

            require(
                hmac.compare_digest(
                    recovered_local[1],
                    recovered_remote["committed_hmac"],
                ),
                "Recovered local and remote HMAC values differ",
            )

            print(
                "[PASS] Recovery completed without duplicate event"
            )

            # ------------------------------------------------
            # 10. Verify subsequent legitimate append
            # ------------------------------------------------

            print(
                "\nTesting subsequent legitimate append..."
            )

            restarted_store.append_authentication_event(
                action="login_failed",
                session_id="CASE12E-RECOVERY-SESSION",
                user_id="CASE12E-USER",
                severity="medium",
            )

            final_local, final_count = read_local_state(
                test_iam_db
            )

            final_remote = client.get_checkpoint()

            require(
                final_local[0] == 2,
                "Final local sequence is not two",
            )

            require(
                final_count == 2,
                "Final event count is not two",
            )

            require(
                final_remote["committed_sequence"] == 2,
                "Final remote sequence is not two",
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
                restarted_store.verify_integrity(),
                "Final integrity verification failed",
            )

            print(
                "[PASS] Subsequent legitimate append succeeded"
            )

            print("Final local sequence:", final_local[0])
            print("Final event count:", final_count)

            print(
                "Final remote sequence:",
                final_remote["committed_sequence"],
            )

            print("Local/remote HMAC match: True")

            # ------------------------------------------------
            # 11. Final result
            # ------------------------------------------------

            print("\n" + "=" * 65)
            print("CASE 12E: PASSED")
            print("=" * 65)

    finally:

        checkpoint_server.DB_PATH = original_db_path
        checkpoint_server.SECRET = original_secret


if __name__ == "__main__":
    main()