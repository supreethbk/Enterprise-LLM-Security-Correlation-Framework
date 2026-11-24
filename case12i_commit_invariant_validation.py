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


TEST_SECRET = "CASE12I-ISOLATED-CHECKPOINT-SECRET-2026-11-19"

BASE_URL = "http://case12i-checkpoint.invalid"

GENESIS_HMAC = "0" * 64
EVENT_HMAC = "a" * 64
INCORRECT_PREVIOUS_HMAC = "f" * 64


def require(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


async def run_case(
    case_name: str,
    mutation_column: str,
    mutation_value,
    commit_sequence: int,
):

    print("\n" + "-" * 65)
    print(case_name)
    print("-" * 65)

    original_db_path = checkpoint_server.DB_PATH
    original_secret = checkpoint_server.SECRET

    try:

        with tempfile.TemporaryDirectory(
            prefix="case12i_"
        ) as temporary_directory:

            checkpoint_server.DB_PATH = (
                Path(temporary_directory) / "checkpoint.sqlite3"
            )

            checkpoint_server.SECRET = TEST_SECRET

            checkpoint_server.initialize_database()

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

                # 1. Create a legitimate pending transition.

                prepare_response = await client.post(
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
                    prepare_response.status_code == 200,
                    "Legitimate PREPARE failed: "
                    + prepare_response.text,
                )

                print(
                    "[PASS] Legitimate pending transition created"
                )

                # 2. Corrupt one invariant in the isolated database.

                allowed_columns = {
                    "pending_previous_hmac",
                    "pending_sequence",
                }

                require(
                    mutation_column in allowed_columns,
                    "Unexpected mutation column",
                )

                db = sqlite3.connect(
                    checkpoint_server.DB_PATH
                )

                try:

                    db.execute(
                        f"""
                        UPDATE checkpoint_state
                        SET {mutation_column} = ?
                        WHERE id = 1
                        """,
                        (mutation_value,),
                    )

                    db.commit()

                finally:

                    db.close()

                print(
                    f"[INJECTED] Modified {mutation_column}"
                )

                # 3. Attempt COMMIT using the matching pending values.

                commit_response = await client.post(
                    "/checkpoint/commit",
                    headers=headers,
                    json={
                        "sequence": commit_sequence,
                        "event_hmac": EVENT_HMAC,
                    },
                )

                # 4. Inspect the resulting checkpoint state.

                state_response = await client.get(
                    "/checkpoint",
                    headers=headers,
                )

                require(
                    state_response.status_code == 200,
                    "Could not inspect resulting checkpoint state",
                )

                state = state_response.json()

                if commit_response.status_code == 200:

                    require(
                        state["committed_sequence"] == commit_sequence,
                        "Unexpected committed sequence after acceptance",
                    )

                    require(
                        state["committed_hmac"] == EVENT_HMAC,
                        "Unexpected committed HMAC after acceptance",
                    )

                    require(
                        state["pending_sequence"] is None,
                        "Pending state was not cleared",
                    )

                    print(
                        "[SECURITY FINDING] COMMIT accepted "
                        "an inconsistent pending transition"
                    )

                    print(
                        "Committed sequence:",
                        state["committed_sequence"],
                    )

                    return False

                elif commit_response.status_code == 409:

                    require(
                        state["committed_sequence"] == 0,
                        "Rejected COMMIT changed committed sequence",
                    )

                    print(
                        "[PASS] COMMIT rejected inconsistent transition"
                    )

                    print(
                        "Committed sequence remained:",
                        state["committed_sequence"],
                    )

                    return True

                else:

                    raise AssertionError(
                        "Unexpected COMMIT response: "
                        f"{commit_response.status_code} "
                        f"{commit_response.text}"
                    )

    finally:

        checkpoint_server.DB_PATH = original_db_path
        checkpoint_server.SECRET = original_secret


async def main():

    print("=" * 65)
    print("CASE 12I: COMMIT INVARIANT VALIDATION")
    print("=" * 65)

    results = []

    # Scenario A:
    # Pending predecessor does not match committed HMAC.

    results.append(
        await run_case(
            case_name=(
                "SCENARIO A: INCORRECT PREDECESSOR HMAC"
            ),
            mutation_column="pending_previous_hmac",
            mutation_value=INCORRECT_PREVIOUS_HMAC,
            commit_sequence=1,
        )
    )

    # Scenario B:
    # Pending sequence skips the next expected sequence.

    results.append(
        await run_case(
            case_name=(
                "SCENARIO B: NON-CONTIGUOUS PENDING SEQUENCE"
            ),
            mutation_column="pending_sequence",
            mutation_value=7,
            commit_sequence=7,
        )
    )

    print("\n" + "=" * 65)

    if all(results):

        print(
            "CASE 12I: PASSED — BOTH INVARIANTS ENFORCED"
        )

    elif not any(results):

        print(
            "CASE 12I: BOTH VALIDATION GAPS CONFIRMED"
        )

    else:

        print(
            "CASE 12I: PARTIAL VALIDATION GAP"
        )

    print("=" * 65)


if __name__ == "__main__":
    asyncio.run(main())