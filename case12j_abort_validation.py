from __future__ import annotations

import asyncio
import contextlib
import io
import tempfile

from pathlib import Path

import httpx

with contextlib.redirect_stdout(io.StringIO()):
    import checkpoint_service.server as checkpoint_server


TEST_SECRET = "CASE12J-ISOLATED-CHECKPOINT-SECRET-2026-11-19"

BASE_URL = "http://case12j-checkpoint.invalid"

GENESIS_HMAC = "0" * 64
EVENT_HMAC = "a" * 64
WRONG_HMAC = "b" * 64


def require(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


async def main():

    print("=" * 65)
    print("CASE 12J: ABORT VALIDATION / IDEMPOTENCY")
    print("=" * 65)

    original_db_path = checkpoint_server.DB_PATH
    original_secret = checkpoint_server.SECRET

    try:

        with tempfile.TemporaryDirectory(
            prefix="case12j_"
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

                async def get_state():

                    response = await client.get(
                        "/checkpoint",
                        headers=headers,
                    )

                    require(
                        response.status_code == 200,
                        "Checkpoint state inspection failed",
                    )

                    return response.json()

                # ------------------------------------------------
                # 1. Create a legitimate pending transition.
                # ------------------------------------------------

                response = await client.post(
                    "/checkpoint/prepare",
                    headers=headers,
                    json={
                        "expected_sequence": 0,
                        "expected_hmac": GENESIS_HMAC,
                        "new_sequence": 1,
                        "new_hmac": EVENT_HMAC,
                    },
                )

                require(
                    response.status_code == 200,
                    "PREPARE failed: " + response.text,
                )

                print(
                    "[PASS] Legitimate pending transition created"
                )

                # ------------------------------------------------
                # 2. Attempt ABORT with incorrect sequence.
                # ------------------------------------------------

                response = await client.post(
                    "/checkpoint/abort",
                    headers=headers,
                    json={
                        "sequence": 2,
                        "event_hmac": EVENT_HMAC,
                    },
                )

                require(
                    response.status_code == 409,
                    (
                        "Incorrect-sequence ABORT was not rejected: "
                        + response.text
                    ),
                )

                print(
                    "[PASS] Incorrect-sequence ABORT rejected"
                )

                state = await get_state()

                require(
                    state["pending_sequence"] == 1,
                    "Incorrect-sequence ABORT changed pending sequence",
                )

                require(
                    state["pending_hmac"] == EVENT_HMAC,
                    "Incorrect-sequence ABORT changed pending HMAC",
                )

                # ------------------------------------------------
                # 3. Attempt ABORT with incorrect HMAC.
                # ------------------------------------------------

                response = await client.post(
                    "/checkpoint/abort",
                    headers=headers,
                    json={
                        "sequence": 1,
                        "event_hmac": WRONG_HMAC,
                    },
                )

                require(
                    response.status_code == 409,
                    (
                        "Incorrect-HMAC ABORT was not rejected: "
                        + response.text
                    ),
                )

                print(
                    "[PASS] Incorrect-HMAC ABORT rejected"
                )

                state = await get_state()

                require(
                    state["pending_sequence"] == 1,
                    "Incorrect-HMAC ABORT changed pending sequence",
                )

                require(
                    state["pending_hmac"] == EVENT_HMAC,
                    "Incorrect-HMAC ABORT changed pending HMAC",
                )

                print(
                    "[PASS] Rejected ABORT requests preserved pending state"
                )

                # ------------------------------------------------
                # 4. Perform the exact matching ABORT.
                # ------------------------------------------------

                response = await client.post(
                    "/checkpoint/abort",
                    headers=headers,
                    json={
                        "sequence": 1,
                        "event_hmac": EVENT_HMAC,
                    },
                )

                require(
                    response.status_code == 200,
                    "Correct ABORT failed: " + response.text,
                )

                abort_result = response.json()

                require(
                    abort_result.get("status") == "aborted",
                    "Correct ABORT returned unexpected status",
                )

                print(
                    "[PASS] Matching ABORT succeeded"
                )

                # ------------------------------------------------
                # 5. Verify committed state was not changed.
                # ------------------------------------------------

                state = await get_state()

                require(
                    state["committed_sequence"] == 0,
                    "ABORT unexpectedly changed committed sequence",
                )

                require(
                    state["committed_hmac"] == GENESIS_HMAC,
                    "ABORT unexpectedly changed committed HMAC",
                )

                require(
                    state["pending_sequence"] is None,
                    "ABORT did not clear pending sequence",
                )

                require(
                    state["pending_hmac"] is None,
                    "ABORT did not clear pending HMAC",
                )

                require(
                    state["pending_previous_hmac"] is None,
                    "ABORT did not clear pending predecessor",
                )

                print(
                    "[PASS] ABORT cleared pending state without changing committed state"
                )

                # ------------------------------------------------
                # 6. Repeat the same ABORT.
                # ------------------------------------------------

                response = await client.post(
                    "/checkpoint/abort",
                    headers=headers,
                    json={
                        "sequence": 1,
                        "event_hmac": EVENT_HMAC,
                    },
                )

                require(
                    response.status_code == 200,
                    "Repeated ABORT failed",
                )

                repeated_result = response.json()

                require(
                    repeated_result.get("status")
                    == "no_pending_transition",
                    "Repeated ABORT returned an unexpected status",
                )

                print(
                    "[PASS] Repeated ABORT handled as no pending transition"
                )

                # ------------------------------------------------
                # 7. Test an unrelated ABORT with no pending state.
                # ------------------------------------------------

                response = await client.post(
                    "/checkpoint/abort",
                    headers=headers,
                    json={
                        "sequence": 99,
                        "event_hmac": WRONG_HMAC,
                    },
                )

                require(
                    response.status_code == 200,
                    "No-pending ABORT response was unexpected",
                )

                unrelated_result = response.json()

                require(
                    unrelated_result.get("status")
                    == "no_pending_transition",
                    "Unexpected no-pending ABORT response",
                )

                final_state = await get_state()

                require(
                    final_state["committed_sequence"] == 0,
                    "Unrelated ABORT changed committed sequence",
                )

                require(
                    final_state["committed_hmac"] == GENESIS_HMAC,
                    "Unrelated ABORT changed committed HMAC",
                )

                require(
                    final_state["pending_sequence"] is None,
                    "Unrelated ABORT changed pending state",
                )

                print(
                    "[INFO] Unrelated ABORT with no pending state "
                    "returned no_pending_transition"
                )

                print(
                    "[PASS] No-pending ABORT caused no state mutation"
                )

                print("\n" + "=" * 65)
                print("CASE 12J: PASSED")
                print("=" * 65)

    finally:

        checkpoint_server.DB_PATH = original_db_path
        checkpoint_server.SECRET = original_secret


if __name__ == "__main__":
    asyncio.run(main())