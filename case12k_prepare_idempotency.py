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


TEST_SECRET = "CASE12K-ISOLATED-CHECKPOINT-SECRET-2026-11-19"

BASE_URL = "http://case12k-checkpoint.invalid"

GENESIS_HMAC = "0" * 64
EVENT_HMAC = "a" * 64
WRONG_PREVIOUS_HMAC = "f" * 64


def require(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


async def main():

    print("=" * 65)
    print("CASE 12K: PREPARE IDEMPOTENCY / PREDECESSOR VALIDATION")
    print("=" * 65)

    original_db_path = checkpoint_server.DB_PATH
    original_secret = checkpoint_server.SECRET

    try:

        with tempfile.TemporaryDirectory(
            prefix="case12k_"
        ) as temporary_directory:

            checkpoint_server.DB_PATH = (
                Path(temporary_directory) / "checkpoint.sqlite3"
            )

            checkpoint_server.SECRET = TEST_SECRET

            checkpoint_server.initialize_database()

            print("\n[PASS] Isolated checkpoint service initialized")

            transport = httpx.ASGITransport(
                app=checkpoint_server.app
            )

            async with httpx.AsyncClient(
                transport=transport,
                base_url=BASE_URL,
                timeout=5.0,
            ) as client:

                headers = {
                    "X-Checkpoint-Secret": TEST_SECRET
                }

                prepare_body = {
                    "expected_sequence": 0,
                    "expected_hmac": GENESIS_HMAC,
                    "new_sequence": 1,
                    "new_hmac": EVENT_HMAC,
                }

                # ------------------------------------------------
                # 1. Create the initial legitimate transition.
                # ------------------------------------------------

                response = await client.post(
                    "/checkpoint/prepare",
                    headers=headers,
                    json=prepare_body,
                )

                require(
                    response.status_code == 200,
                    "Initial PREPARE failed: " + response.text,
                )

                print(
                    "[PASS] Initial PREPARE succeeded"
                )

                # ------------------------------------------------
                # 2. Repeat an identical, valid PREPARE.
                # ------------------------------------------------

                response = await client.post(
                    "/checkpoint/prepare",
                    headers=headers,
                    json=prepare_body,
                )

                require(
                    response.status_code == 200,
                    "Valid repeated PREPARE failed",
                )

                valid_retry = response.json()

                require(
                    valid_retry.get("idempotent") is True,
                    "Valid retry was not identified as idempotent",
                )

                print(
                    "[PASS] Valid repeated PREPARE is idempotent"
                )

                # ------------------------------------------------
                # 3. Corrupt the pending predecessor in the
                #    isolated database.
                # ------------------------------------------------

                db = sqlite3.connect(
                    checkpoint_server.DB_PATH
                )

                try:

                    db.execute(
                        """
                        UPDATE checkpoint_state
                        SET pending_previous_hmac = ?
                        WHERE id = 1
                        """,
                        (WRONG_PREVIOUS_HMAC,),
                    )

                    db.commit()

                finally:

                    db.close()

                print(
                    "[INJECTED] Corrupted pending predecessor HMAC"
                )

                # ------------------------------------------------
                # 4. Retry the same PREPARE request.
                # ------------------------------------------------

                response = await client.post(
                    "/checkpoint/prepare",
                    headers=headers,
                    json=prepare_body,
                )

                print(
                    "Repeated PREPARE HTTP status:",
                    response.status_code,
                )

                # ------------------------------------------------
                # 5. Inspect state after the retry.
                # ------------------------------------------------

                state_response = await client.get(
                    "/checkpoint",
                    headers=headers,
                )

                require(
                    state_response.status_code == 200,
                    "Checkpoint inspection failed",
                )

                state = state_response.json()

                require(
                    state["committed_sequence"] == 0,
                    "Committed sequence unexpectedly changed",
                )

                require(
                    state["committed_hmac"] == GENESIS_HMAC,
                    "Committed HMAC unexpectedly changed",
                )

                require(
                    state["pending_sequence"] == 1,
                    "Pending sequence unexpectedly changed",
                )

                require(
                    state["pending_hmac"] == EVENT_HMAC,
                    "Pending HMAC unexpectedly changed",
                )

                require(
                    state["pending_previous_hmac"]
                    == WRONG_PREVIOUS_HMAC,
                    "Injected predecessor value unexpectedly changed",
                )

                # ------------------------------------------------
                # 6. Report whether PREPARE accepted the
                #    inconsistent idempotent retry.
                # ------------------------------------------------

                if response.status_code == 200:

                    result = response.json()

                    if result.get("idempotent") is True:

                        print(
                            "[SECURITY FINDING] PREPARE reported "
                            "an inconsistent pending transition "
                            "as idempotently prepared"
                        )

                        print(
                            "[FINDING CONFIRMED] Incorrect predecessor "
                            "remained stored"
                        )

                    else:

                        print(
                            "[INFO] PREPARE returned success without "
                            "the expected idempotent indicator"
                        )

                elif response.status_code == 409:

                    print(
                        "[PASS] PREPARE rejected inconsistent "
                        "idempotent transition"
                    )

                else:

                    raise AssertionError(
                        "Unexpected PREPARE response: "
                        f"{response.status_code} {response.text}"
                    )

                print(
                    "\nCommitted sequence:",
                    state["committed_sequence"],
                )

                print(
                    "Pending sequence:",
                    state["pending_sequence"],
                )

                print(
                    "Pending predecessor matches committed HMAC:",
                    state["pending_previous_hmac"]
                    == state["committed_hmac"],
                )

                print("\n" + "=" * 65)

                if (
                    response.status_code == 409
                    and state["pending_previous_hmac"]
                    == WRONG_PREVIOUS_HMAC
                ):

                    print(
                        "CASE 12K: PASSED — INCONSISTENT RETRY REJECTED"
                    )

                elif (
                    response.status_code == 200
                    and response.json().get("idempotent") is True
                ):

                    print(
                        "CASE 12K: VALIDATION GAP CONFIRMED"
                    )

                else:

                    print(
                        "CASE 12K: REVIEW REQUIRED"
                    )

                print("=" * 65)

    finally:

        checkpoint_server.DB_PATH = original_db_path
        checkpoint_server.SECRET = original_secret


if __name__ == "__main__":
    asyncio.run(main())