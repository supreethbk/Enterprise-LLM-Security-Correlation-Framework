from __future__ import annotations

import asyncio
import contextlib
import io
import tempfile

from pathlib import Path

import httpx

with contextlib.redirect_stdout(io.StringIO()):
    import checkpoint_service.server as checkpoint_server


# ============================================================
# CONFIGURATION
# ============================================================

TEST_SECRET = "CASE12H-ISOLATED-CHECKPOINT-SECRET-2026-11-19"

BASE_URL = "http://case12h-checkpoint.invalid"

GENESIS_HMAC = "0" * 64

# Correct length, deliberately invalid hexadecimal characters.
INVALID_HMAC = "g" * 64


def require(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


# ============================================================
# MAIN TEST
# ============================================================

async def main():

    print("=" * 65)
    print("CASE 12H: CHECKPOINT HMAC FORMAT VALIDATION")
    print("=" * 65)

    original_db_path = checkpoint_server.DB_PATH
    original_secret = checkpoint_server.SECRET

    try:

        with tempfile.TemporaryDirectory(
            prefix="case12h_"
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

                # ------------------------------------------------
                # 1. Confirm invalid input has the expected length
                # ------------------------------------------------

                require(
                    len(INVALID_HMAC) == 64,
                    "Invalid test HMAC does not have length 64",
                )

                try:
                    int(INVALID_HMAC, 16)
                    invalid_hex = False
                except ValueError:
                    invalid_hex = True

                require(
                    invalid_hex,
                    "Test value unexpectedly contains valid hexadecimal",
                )

                print(
                    "[PASS] Test value is 64 characters but not hexadecimal"
                )

                # ------------------------------------------------
                # 2. Attempt PREPARE with invalid HMAC
                # ------------------------------------------------

                prepare_body = {
                    "expected_sequence": 0,
                    "expected_hmac": GENESIS_HMAC,
                    "new_sequence": 1,
                    "new_hmac": INVALID_HMAC,
                }

                prepare_response = await client.post(
                    "/checkpoint/prepare",
                    headers=headers,
                    json=prepare_body,
                )

                if prepare_response.status_code in (400, 422):

                    print(
                        "\n[PASS] PREPARE rejected non-hexadecimal HMAC"
                    )

                elif prepare_response.status_code == 200:

                    print(
                        "\n[SECURITY FINDING] PREPARE accepted "
                        "a non-hexadecimal HMAC"
                    )

                else:

                    raise AssertionError(
                        "Unexpected PREPARE response: "
                        f"{prepare_response.status_code} "
                        f"{prepare_response.text}"
                    )

                # ------------------------------------------------
                # 3. Inspect state after PREPARE
                # ------------------------------------------------

                state_response = await client.get(
                    "/checkpoint",
                    headers=headers,
                )

                require(
                    state_response.status_code == 200,
                    "Could not inspect checkpoint state",
                )

                state = state_response.json()

                prepare_accepted = (
                    prepare_response.status_code == 200
                )

                if prepare_accepted:

                    require(
                        state["pending_sequence"] == 1,
                        "Accepted PREPARE did not create expected pending sequence",
                    )

                    require(
                        state["pending_hmac"] == INVALID_HMAC,
                        "Stored pending HMAC differs from submitted value",
                    )

                    print(
                        "[FINDING CONFIRMED] Invalid HMAC persisted "
                        "in pending checkpoint state"
                    )

                else:

                    require(
                        state["pending_sequence"] is None,
                        "Rejected PREPARE unexpectedly changed pending state",
                    )

                    print(
                        "[PASS] Rejected PREPARE left checkpoint unchanged"
                    )

                # ------------------------------------------------
                # 4. Test COMMIT if PREPARE accepted the value
                # ------------------------------------------------

                commit_accepted = False

                if prepare_accepted:

                    commit_body = {
                        "sequence": 1,
                        "event_hmac": INVALID_HMAC,
                    }

                    commit_response = await client.post(
                        "/checkpoint/commit",
                        headers=headers,
                        json=commit_body,
                    )

                    if commit_response.status_code in (400, 422):

                        print(
                            "[PASS] COMMIT rejected non-hexadecimal HMAC"
                        )

                    elif commit_response.status_code == 200:

                        commit_accepted = True

                        print(
                            "[SECURITY FINDING] COMMIT accepted "
                            "a non-hexadecimal HMAC"
                        )

                    else:

                        raise AssertionError(
                            "Unexpected COMMIT response: "
                            f"{commit_response.status_code} "
                            f"{commit_response.text}"
                        )

                else:

                    print(
                        "[INFO] COMMIT test skipped because PREPARE rejected the input"
                    )

                # ------------------------------------------------
                # 5. Inspect final state
                # ------------------------------------------------

                final_response = await client.get(
                    "/checkpoint",
                    headers=headers,
                )

                require(
                    final_response.status_code == 200,
                    "Final checkpoint inspection failed",
                )

                final_state = final_response.json()

                if commit_accepted:

                    require(
                        final_state["committed_sequence"] == 1,
                        "Expected committed sequence 1",
                    )

                    require(
                        final_state["committed_hmac"] == INVALID_HMAC,
                        "Invalid HMAC was not persisted as expected",
                    )

                    require(
                        final_state["pending_sequence"] is None,
                        "Pending transition was not cleared",
                    )

                    print(
                        "[FINDING CONFIRMED] Invalid HMAC reached committed state"
                    )

                elif prepare_accepted:

                    require(
                        final_state["committed_sequence"] == 0,
                        "Committed sequence unexpectedly changed",
                    )

                    print(
                        "[INFO] Invalid HMAC reached pending state, "
                        "but COMMIT rejected it"
                    )

                else:

                    require(
                        final_state["committed_sequence"] == 0,
                        "Committed state changed after rejected PREPARE",
                    )

                    print(
                        "[PASS] Committed checkpoint state remained unchanged"
                    )

                # ------------------------------------------------
                # 6. Report outcome
                # ------------------------------------------------

                print("\n" + "=" * 65)

                if not prepare_accepted and not commit_accepted:

                    print(
                        "CASE 12H: PASSED — INVALID HMAC REJECTED"
                    )

                else:

                    print(
                        "CASE 12H: VALIDATION GAP DETECTED"
                    )

                print("=" * 65)

    finally:

        checkpoint_server.DB_PATH = original_db_path
        checkpoint_server.SECRET = original_secret


if __name__ == "__main__":
    asyncio.run(main())