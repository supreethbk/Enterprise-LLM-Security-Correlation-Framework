from __future__ import annotations

import asyncio
import contextlib
import hashlib
import io
import tempfile

from pathlib import Path

import httpx

with contextlib.redirect_stdout(io.StringIO()):
    import checkpoint_service.server as checkpoint_server


# ============================================================
# CONFIGURATION
# ============================================================

TEST_SECRET = "CASE12G-ISOLATED-CHECKPOINT-SECRET-2026-11-19"
WRONG_SECRET = "CASE12G-INCORRECT-CHECKPOINT-SECRET-2026"

BASE_URL = "http://case12g-checkpoint.invalid"

GENESIS_HMAC = "0" * 64

NEW_HMAC = hashlib.sha256(
    b"CASE12G-AUTHENTICATION-TEST-EVENT"
).hexdigest()


def require(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def require_unauthorized(response, operation: str):
    require(
        response.status_code in (401, 403, 422),
        (
            f"{operation} was not rejected. "
            f"HTTP status: {response.status_code}; "
            f"Response: {response.text}"
        ),
    )


# ============================================================
# MAIN TEST
# ============================================================

async def run_test():

    original_db_path = checkpoint_server.DB_PATH
    original_secret = checkpoint_server.SECRET

    try:

        with tempfile.TemporaryDirectory(
            prefix="case12g_"
        ) as temporary_directory:

            checkpoint_db = (
                Path(temporary_directory) / "checkpoint.sqlite3"
            )

            checkpoint_server.DB_PATH = checkpoint_db
            checkpoint_server.SECRET = TEST_SECRET

            checkpoint_server.initialize_database()

            print("[PASS] Isolated checkpoint service initialized")

            transport = httpx.ASGITransport(
                app=checkpoint_server.app
            )

            async with httpx.AsyncClient(
                transport=transport,
                base_url=BASE_URL,
                timeout=5.0,
            ) as client:

                async def request(
                    method: str,
                    path: str,
                    *,
                    secret: str | None = None,
                    body: dict | None = None,
                ):

                    headers = {}

                    if secret is not None:
                        headers["X-Checkpoint-Secret"] = secret

                    return await client.request(
                        method,
                        path,
                        headers=headers,
                        json=body,
                    )

                # ------------------------------------------------
                # 1. Unauthenticated read
                # ------------------------------------------------

                response = await request(
                    "GET",
                    "/checkpoint",
                )

                require_unauthorized(
                    response,
                    "Unauthenticated checkpoint read",
                )

                print(
                    "[PASS] Unauthenticated checkpoint read rejected"
                )

                # ------------------------------------------------
                # 2. Incorrect-secret read
                # ------------------------------------------------

                response = await request(
                    "GET",
                    "/checkpoint",
                    secret=WRONG_SECRET,
                )

                require_unauthorized(
                    response,
                    "Incorrect-secret checkpoint read",
                )

                print(
                    "[PASS] Incorrect-secret checkpoint read rejected"
                )

                # ------------------------------------------------
                # 3. Correct-secret read control
                # ------------------------------------------------

                response = await request(
                    "GET",
                    "/checkpoint",
                    secret=TEST_SECRET,
                )

                require(
                    response.status_code == 200,
                    (
                        "Authorized checkpoint read failed: "
                        + response.text
                    ),
                )

                initial_state = response.json()

                require(
                    initial_state["committed_sequence"] == 0,
                    "Initial committed sequence is invalid",
                )

                require(
                    initial_state["committed_hmac"] == GENESIS_HMAC,
                    "Initial committed HMAC is invalid",
                )

                require(
                    initial_state["pending_sequence"] is None,
                    "Unexpected initial pending checkpoint",
                )

                print(
                    "[PASS] Correct-secret checkpoint read succeeded"
                )

                # ------------------------------------------------
                # 4. Incorrect-secret PREPARE
                # ------------------------------------------------

                prepare_body = {
                    "expected_sequence": 0,
                    "expected_hmac": GENESIS_HMAC,
                    "new_sequence": 1,
                    "new_hmac": NEW_HMAC,
                }

                response = await request(
                    "POST",
                    "/checkpoint/prepare",
                    secret=WRONG_SECRET,
                    body=prepare_body,
                )

                require_unauthorized(
                    response,
                    "Incorrect-secret PREPARE",
                )

                print(
                    "[PASS] Unauthorized PREPARE rejected"
                )

                # Verify unauthorized PREPARE made no state change.
                response = await request(
                    "GET",
                    "/checkpoint",
                    secret=TEST_SECRET,
                )

                require(
                    response.status_code == 200,
                    "Could not inspect state after unauthorized PREPARE",
                )

                state = response.json()

                require(
                    state["committed_sequence"] == 0,
                    "Unauthorized PREPARE changed committed sequence",
                )

                require(
                    state["pending_sequence"] is None,
                    "Unauthorized PREPARE created a pending transition",
                )

                print(
                    "[PASS] Unauthorized PREPARE caused no state change"
                )

                # ------------------------------------------------
                # 5. Correct-secret PREPARE control
                # ------------------------------------------------

                response = await request(
                    "POST",
                    "/checkpoint/prepare",
                    secret=TEST_SECRET,
                    body=prepare_body,
                )

                require(
                    response.status_code == 200,
                    (
                        "Authorized PREPARE failed: "
                        + response.text
                    ),
                )

                print(
                    "[PASS] Authorized PREPARE succeeded"
                )

                # ------------------------------------------------
                # 6. Incorrect-secret COMMIT
                # ------------------------------------------------

                commit_body = {
                    "sequence": 1,
                    "event_hmac": NEW_HMAC,
                }

                response = await request(
                    "POST",
                    "/checkpoint/commit",
                    secret=WRONG_SECRET,
                    body=commit_body,
                )

                require_unauthorized(
                    response,
                    "Incorrect-secret COMMIT",
                )

                print(
                    "[PASS] Unauthorized COMMIT rejected"
                )

                # ------------------------------------------------
                # 7. Incorrect-secret ABORT
                # ------------------------------------------------

                abort_body = {
                    "sequence": 1,
                    "event_hmac": NEW_HMAC,
                }

                response = await request(
                    "POST",
                    "/checkpoint/abort",
                    secret=WRONG_SECRET,
                    body=abort_body,
                )

                require_unauthorized(
                    response,
                    "Incorrect-secret ABORT",
                )

                print(
                    "[PASS] Unauthorized ABORT rejected"
                )

                # Verify neither unauthorized operation changed state.
                response = await request(
                    "GET",
                    "/checkpoint",
                    secret=TEST_SECRET,
                )

                require(
                    response.status_code == 200,
                    "Could not inspect pending state",
                )

                pending_state = response.json()

                require(
                    pending_state["committed_sequence"] == 0,
                    "Unauthorized operation changed committed sequence",
                )

                require(
                    pending_state["pending_sequence"] == 1,
                    "Unauthorized operation changed pending sequence",
                )

                require(
                    pending_state["pending_hmac"] == NEW_HMAC,
                    "Unauthorized operation changed pending HMAC",
                )

                print(
                    "[PASS] Unauthorized COMMIT and ABORT caused no state change"
                )

                # ------------------------------------------------
                # 8. Correct-secret COMMIT control
                # ------------------------------------------------

                response = await request(
                    "POST",
                    "/checkpoint/commit",
                    secret=TEST_SECRET,
                    body=commit_body,
                )

                require(
                    response.status_code == 200,
                    (
                        "Authorized COMMIT failed: "
                        + response.text
                    ),
                )

                print(
                    "[PASS] Authorized COMMIT succeeded"
                )

                # ------------------------------------------------
                # 9. Verify final checkpoint state
                # ------------------------------------------------

                response = await request(
                    "GET",
                    "/checkpoint",
                    secret=TEST_SECRET,
                )

                require(
                    response.status_code == 200,
                    "Final authorized checkpoint read failed",
                )

                final_state = response.json()

                require(
                    final_state["committed_sequence"] == 1,
                    "Final committed sequence is invalid",
                )

                require(
                    final_state["committed_hmac"] == NEW_HMAC,
                    "Final committed HMAC is invalid",
                )

                require(
                    final_state["pending_sequence"] is None,
                    "Pending sequence was not cleared",
                )

                require(
                    final_state["pending_hmac"] is None,
                    "Pending HMAC was not cleared",
                )

                require(
                    final_state["pending_previous_hmac"] is None,
                    "Pending predecessor was not cleared",
                )

                print(
                    "[PASS] Final checkpoint state verified"
                )

                print(
                    "Committed sequence:",
                    final_state["committed_sequence"],
                )

                print(
                    "Pending sequence:",
                    final_state["pending_sequence"],
                )

                print("\n" + "=" * 65)
                print("CASE 12G: PASSED")
                print("=" * 65)

    finally:

        checkpoint_server.DB_PATH = original_db_path
        checkpoint_server.SECRET = original_secret


if __name__ == "__main__":
    asyncio.run(run_test())