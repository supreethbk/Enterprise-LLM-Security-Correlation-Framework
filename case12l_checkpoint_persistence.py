from __future__ import annotations

import asyncio
import contextlib
import io
import sqlite3
import tempfile

from pathlib import Path

import httpx

with contextlib.redirect_stdout(io.StringIO()):
    import checkpoint_service.server as checkpoint_server


# ============================================================
# CONFIGURATION
# ============================================================

TEST_SECRET = "CASE12L-ISOLATED-CHECKPOINT-SECRET-2026-11-19"

BASE_URL = "http://case12l-checkpoint.invalid"

GENESIS_HMAC = "0" * 64
EVENT_1_HMAC = "a" * 64
EVENT_2_HMAC = "b" * 64


def require(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def read_database(database_path: Path):

    db = sqlite3.connect(database_path)

    try:
        db.row_factory = sqlite3.Row

        row = db.execute("""
            SELECT *
            FROM checkpoint_state
            WHERE id = 1
        """).fetchone()

        require(
            row is not None,
            "Checkpoint database row is missing",
        )

        return dict(row)

    finally:
        db.close()


def create_client():

    transport = httpx.ASGITransport(
        app=checkpoint_server.app
    )

    return httpx.AsyncClient(
        transport=transport,
        base_url=BASE_URL,
        timeout=5.0,
    )


# ============================================================
# MAIN TEST
# ============================================================

async def main():

    print("=" * 65)
    print("CASE 12L: CHECKPOINT DATABASE PERSISTENCE")
    print("=" * 65)

    original_db_path = checkpoint_server.DB_PATH
    original_secret = checkpoint_server.SECRET

    try:

        with tempfile.TemporaryDirectory(
            prefix="case12l_"
        ) as temporary_directory:

            test_database = (
                Path(temporary_directory)
                / "checkpoint.sqlite3"
            )

            checkpoint_server.DB_PATH = test_database
            checkpoint_server.SECRET = TEST_SECRET

            # ------------------------------------------------
            # 1. Initialize isolated database
            # ------------------------------------------------

            checkpoint_server.initialize_database()

            print("\n[PASS] Isolated checkpoint database initialized")

            initial_state = read_database(test_database)

            require(
                initial_state["committed_sequence"] == 0,
                "Initial committed sequence is invalid",
            )

            require(
                initial_state["committed_hmac"] == GENESIS_HMAC,
                "Initial committed HMAC is invalid",
            )

            print("[PASS] Genesis checkpoint verified")

            # ------------------------------------------------
            # 2. Create and commit the first transition
            # ------------------------------------------------

            async with create_client() as client:

                headers = {
                    "X-Checkpoint-Secret": TEST_SECRET
                }

                prepare_response = await client.post(
                    "/checkpoint/prepare",
                    headers=headers,
                    json={
                        "expected_sequence": 0,
                        "expected_hmac": GENESIS_HMAC,
                        "new_sequence": 1,
                        "new_hmac": EVENT_1_HMAC,
                    },
                )

                require(
                    prepare_response.status_code == 200,
                    "First PREPARE failed: "
                    + prepare_response.text,
                )

                commit_response = await client.post(
                    "/checkpoint/commit",
                    headers=headers,
                    json={
                        "sequence": 1,
                        "event_hmac": EVENT_1_HMAC,
                    },
                )

                require(
                    commit_response.status_code == 200,
                    "First COMMIT failed: "
                    + commit_response.text,
                )

            print("[PASS] First checkpoint transition committed")

            # ------------------------------------------------
            # 3. Verify database contents after connections
            #    have been closed.
            # ------------------------------------------------

            persisted_state = read_database(test_database)

            require(
                persisted_state["committed_sequence"] == 1,
                "Committed sequence was not persisted",
            )

            require(
                persisted_state["committed_hmac"] == EVENT_1_HMAC,
                "Committed HMAC was not persisted",
            )

            require(
                persisted_state["pending_sequence"] is None,
                "Unexpected pending sequence",
            )

            print("[PASS] Committed state persisted after connection closure")

            # ------------------------------------------------
            # 4. Simulate checkpoint service reinitialization.
            #
            # The startup handler calls initialize_database().
            # This exercises the actual startup initialization
            # logic without destroying the temporary database.
            # ------------------------------------------------

            print("\nSimulating checkpoint service restart...")

            checkpoint_server.startup()

            print("[PASS] Checkpoint service startup initialization completed")

            async with create_client() as client:

                response = await client.get(
                    "/checkpoint",
                    headers=headers,
                )

                require(
                    response.status_code == 200,
                    "Checkpoint read after restart failed",
                )

                restarted_state = response.json()

                require(
                    restarted_state["committed_sequence"] == 1,
                    "Committed sequence changed after restart",
                )

                require(
                    restarted_state["committed_hmac"] == EVENT_1_HMAC,
                    "Committed HMAC changed after restart",
                )

                require(
                    restarted_state["pending_sequence"] is None,
                    "Unexpected pending transition after restart",
                )

            print("[PASS] Committed checkpoint survived reinitialization")

            # ------------------------------------------------
            # 5. Create a second pending transition, but do
            #    not commit it.
            # ------------------------------------------------

            async with create_client() as client:

                prepare_response = await client.post(
                    "/checkpoint/prepare",
                    headers=headers,
                    json={
                        "expected_sequence": 1,
                        "expected_hmac": EVENT_1_HMAC,
                        "new_sequence": 2,
                        "new_hmac": EVENT_2_HMAC,
                    },
                )

                require(
                    prepare_response.status_code == 200,
                    "Second PREPARE failed: "
                    + prepare_response.text,
                )

            pending_state = read_database(test_database)

            require(
                pending_state["committed_sequence"] == 1,
                "Committed sequence changed before second COMMIT",
            )

            require(
                pending_state["pending_sequence"] == 2,
                "Pending sequence was not persisted",
            )

            require(
                pending_state["pending_hmac"] == EVENT_2_HMAC,
                "Pending HMAC was not persisted",
            )

            require(
                pending_state["pending_previous_hmac"] == EVENT_1_HMAC,
                "Pending predecessor was not persisted",
            )

            print("[PASS] Second pending transition persisted")

            # ------------------------------------------------
            # 6. Reinitialize service while transition is
            #    still pending.
            # ------------------------------------------------

            print(
                "\nSimulating restart with pending transition..."
            )

            checkpoint_server.startup()

            async with create_client() as client:

                response = await client.get(
                    "/checkpoint",
                    headers=headers,
                )

                require(
                    response.status_code == 200,
                    "Checkpoint read after pending restart failed",
                )

                recovered_state = response.json()

                require(
                    recovered_state["committed_sequence"] == 1,
                    "Committed sequence changed after restart",
                )

                require(
                    recovered_state["committed_hmac"] == EVENT_1_HMAC,
                    "Committed HMAC changed after restart",
                )

                require(
                    recovered_state["pending_sequence"] == 2,
                    "Pending sequence was lost after restart",
                )

                require(
                    recovered_state["pending_hmac"] == EVENT_2_HMAC,
                    "Pending HMAC was lost after restart",
                )

                require(
                    recovered_state["pending_previous_hmac"] == EVENT_1_HMAC,
                    "Pending predecessor was lost after restart",
                )

                print(
                    "[PASS] Pending transition survived reinitialization"
                )

                # ------------------------------------------------
                # 7. Commit the recovered pending transition.
                # ------------------------------------------------

                commit_response = await client.post(
                    "/checkpoint/commit",
                    headers=headers,
                    json={
                        "sequence": 2,
                        "event_hmac": EVENT_2_HMAC,
                    },
                )

                require(
                    commit_response.status_code == 200,
                    "Recovered pending COMMIT failed: "
                    + commit_response.text,
                )

            print(
                "[PASS] Recovered pending transition committed"
            )

            # ------------------------------------------------
            # 8. Verify final persistence after another restart.
            # ------------------------------------------------

            print(
                "\nVerifying final checkpoint after reinitialization..."
            )

            checkpoint_server.startup()

            async with create_client() as client:

                response = await client.get(
                    "/checkpoint",
                    headers=headers,
                )

                require(
                    response.status_code == 200,
                    "Final checkpoint read failed",
                )

                final_state = response.json()

                require(
                    final_state["committed_sequence"] == 2,
                    "Final committed sequence is invalid",
                )

                require(
                    final_state["committed_hmac"] == EVENT_2_HMAC,
                    "Final committed HMAC is invalid",
                )

                require(
                    final_state["pending_sequence"] is None,
                    "Final pending sequence should be empty",
                )

                require(
                    final_state["pending_hmac"] is None,
                    "Final pending HMAC should be empty",
                )

                require(
                    final_state["pending_previous_hmac"] is None,
                    "Final pending predecessor should be empty",
                )

            print("[PASS] Final committed state survived reinitialization")

            print(
                "Final committed sequence:",
                final_state["committed_sequence"],
            )

            print(
                "Final pending sequence:",
                final_state["pending_sequence"],
            )

            print("\n" + "=" * 65)
            print("CASE 12L: PASSED")
            print("=" * 65)

    finally:

        checkpoint_server.DB_PATH = original_db_path
        checkpoint_server.SECRET = original_secret


if __name__ == "__main__":
    asyncio.run(main())