
import asyncio
import gc
import sqlite3
import tempfile
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor

import httpx

import app.application.server as application_server
import checkpoint_service.server as checkpoint_server

from app.security.iam_event_store import IAMEventStore
from app.security.checkpoint_client import CheckpointClient


WORKERS = 8
EVENTS_PER_WORKER = 5
EXPECTED_EVENTS = WORKERS * EVENTS_PER_WORKER

print("\n========== CASE 12B: EXTERNAL CHECKPOINT CONCURRENCY ==========\n")


# ---------------------------------------------------------
# 1. Locate and verify original application environment
# ---------------------------------------------------------

original = next(
    (
        value
        for value in vars(application_server).values()
        if isinstance(value, IAMEventStore)
    ),
    None,
)

if original is None:
    raise RuntimeError("Could not locate the original IAMEventStore.")

if not original.verify_integrity():
    raise RuntimeError("Original IAM database integrity check failed.")

real_client = CheckpointClient()
real_before = real_client.get_checkpoint()

print("Original database integrity: True")
print("Original committed sequence:", real_before["committed_sequence"])


# ---------------------------------------------------------
# 2. Create isolated temporary test environment
# ---------------------------------------------------------

old_db_path = checkpoint_server.DB_PATH
old_secret = checkpoint_server.SECRET

passed = False
original_unchanged = False

with tempfile.TemporaryDirectory(prefix="case12b_") as temp_dir:

    temp_path = Path(temp_dir)

    test_checkpoint_db = temp_path / "checkpoint.sqlite3"
    test_iam_db = temp_path / "iam.sqlite3"

    test_secret = "CASE12B-ISOLATED-TEST-SECRET-123456789"

    clone = None
    test_client = None
    transport = None

    try:

        # -------------------------------------------------
        # 3. Configure isolated checkpoint service
        # -------------------------------------------------

        checkpoint_server.DB_PATH = test_checkpoint_db
        checkpoint_server.SECRET = test_secret

        checkpoint_server.initialize_database()

        test_client = CheckpointClient(
            base_url="http://isolated-checkpoint.invalid",
            secret=test_secret,
        )

        transport = httpx.ASGITransport(
            app=checkpoint_server.app
        )

        async def async_isolated_request(
            method, path, headers, kwargs
        ):
            async with httpx.AsyncClient(
                transport=transport,
                base_url="http://isolated-checkpoint.invalid",
                timeout=test_client.timeout,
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

            headers = kwargs.pop("headers", {})
            headers["X-Checkpoint-Secret"] = test_client.secret

            return asyncio.run(
                async_isolated_request(
                    method,
                    path,
                    headers,
                    kwargs,
                )
            )

        test_client._request = isolated_request

        # -------------------------------------------------
        # 4. Create fresh IAM database at genesis
        # -------------------------------------------------

        clone = IAMEventStore(
            database_path=str(test_iam_db),
            integrity_secret=original._secret,
            checkpoint_client=test_client,
        )

        initial_remote = test_client.get_checkpoint()

        print("\nIsolated checkpoint initialized.")
        print(
            "Initial remote sequence:",
            initial_remote["committed_sequence"],
        )

        if not clone.verify_integrity():
            raise RuntimeError(
                "Fresh IAM database failed initial integrity verification."
            )

        print("Initial local integrity: True")

        # -------------------------------------------------
        # 5. Concurrent event append function
        # -------------------------------------------------

        def append_events(worker_id):

            event_ids = []

            for event_number in range(EVENTS_PER_WORKER):

                result = clone.append_authentication_event(
                    action="login_failed",
                    session_id=f"case12b-worker-{worker_id}",
                    user_id="case12b-test-user",
                    severity="medium",
                )

                if isinstance(result, dict):
                    event_id = result.get("event_id")
                else:
                    event_id = getattr(result, "event_id", None)

                if not event_id:
                    raise RuntimeError(
                        f"Worker {worker_id}: event ID not returned."
                    )

                event_ids.append(event_id)

            return event_ids

        # -------------------------------------------------
        # 6. Execute concurrent appends
        # -------------------------------------------------

        print("\nStarting concurrent appends...")
        print("Workers:", WORKERS)
        print("Events per worker:", EVENTS_PER_WORKER)

        with ThreadPoolExecutor(max_workers=WORKERS) as executor:

            results = list(
                executor.map(
                    append_events,
                    range(WORKERS),
                )
            )

        all_event_ids = [
            event_id
            for worker_result in results
            for event_id in worker_result
        ]

        # -------------------------------------------------
        # 7. Verify local database
        # Explicitly close SQLite connection in finally
        # -------------------------------------------------

        db = sqlite3.connect(str(test_iam_db), timeout=30)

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

            sequences = [
                row[0]
                for row in db.execute(
                    """
                    SELECT sequence_number
                    FROM iam_security_events
                    ORDER BY sequence_number
                    """
                ).fetchall()
            ]

        finally:
            db.close()

        if state is None:
            raise RuntimeError("Integrity state row is missing.")

        local_sequence, local_hmac = state

        # -------------------------------------------------
        # 8. Verify external checkpoint
        # -------------------------------------------------

        remote_after = test_client.get_checkpoint()

        remote_sequence = remote_after["committed_sequence"]
        remote_hmac = remote_after["committed_hmac"]
        pending_sequence = remote_after.get("pending_sequence")

        unique_ids = (
            len(all_event_ids) == EXPECTED_EVENTS
            and len(set(all_event_ids)) == EXPECTED_EVENTS
        )

        contiguous = (
            sequences == list(range(1, EXPECTED_EVENTS + 1))
        )

        heads_match = (
            local_sequence == remote_sequence
            and local_hmac == remote_hmac
        )

        integrity_valid = clone.verify_integrity()

        # -------------------------------------------------
        # 9. Print results
        # -------------------------------------------------

        print("\n========== CASE 12B RESULTS ==========")

        print("Expected events:", EXPECTED_EVENTS)
        print("Returned event IDs:", len(all_event_ids))
        print("Stored events:", event_count)
        print("Unique event IDs:", unique_ids)
        print("Contiguous sequence numbers:", contiguous)

        print("Local sequence:", local_sequence)
        print("Remote committed sequence:", remote_sequence)

        print("Local/remote HMAC match:", heads_match)
        print("Pending checkpoint:", pending_sequence)
        print("HMAC integrity valid:", integrity_valid)

        passed = (
            len(all_event_ids) == EXPECTED_EVENTS
            and event_count == EXPECTED_EVENTS
            and unique_ids
            and contiguous
            and local_sequence == EXPECTED_EVENTS
            and remote_sequence == EXPECTED_EVENTS
            and heads_match
            and pending_sequence is None
            and integrity_valid
        )

        print("\nCASE 12B:", "PASSED" if passed else "FAILED")

    finally:

        # Restore original checkpoint module configuration
        checkpoint_server.DB_PATH = old_db_path
        checkpoint_server.SECRET = old_secret

        # Release references to temporary test objects
        clone = None
        test_client = None
        transport = None

        gc.collect()


# ---------------------------------------------------------
# 10. Verify original environment after temporary test
# ---------------------------------------------------------

print("\n========== ORIGINAL ENVIRONMENT CHECK ==========")

original_integrity = original.verify_integrity()
real_after = real_client.get_checkpoint()

print("Original database integrity:", original_integrity)

print(
    "Original checkpoint before:",
    real_before["committed_sequence"],
)

print(
    "Original checkpoint after:",
    real_after["committed_sequence"],
)

original_unchanged = (
    original_integrity
    and real_before["committed_sequence"]
    == real_after["committed_sequence"]
    and real_before["committed_hmac"]
    == real_after["committed_hmac"]
)

print("Original environment unchanged:", original_unchanged)

if not original_unchanged:
    raise RuntimeError(
        "Original environment verification failed."
    )

if not passed:
    raise RuntimeError("Case 12B did not pass.")

print("\nCASE 12B COMPLETED SUCCESSFULLY.")
