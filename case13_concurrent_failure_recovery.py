import asyncio
import gc
import sqlite3
import tempfile
import threading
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

print("\n========== CASE 13: CONCURRENT FAILURE AND RECOVERY ==========\n")

original = next(
    (
        value
        for value in vars(application_server).values()
        if isinstance(value, IAMEventStore)
    ),
    None,
)

if original is None:
    raise RuntimeError("Could not locate original IAMEventStore.")

if not original.verify_integrity():
    raise RuntimeError("Original IAM database integrity check failed.")

real_client = CheckpointClient()
real_before = real_client.get_checkpoint()

print("Original database integrity: True")
print("Original checkpoint sequence:", real_before["committed_sequence"])

test_client = None
clone = None
transport = None
passed = False

old_db_path = checkpoint_server.DB_PATH
old_secret = checkpoint_server.SECRET

with tempfile.TemporaryDirectory(prefix="case13_") as temp_dir:

    temp_path = Path(temp_dir)
    test_checkpoint_db = temp_path / "checkpoint.sqlite3"
    test_iam_db = temp_path / "iam.sqlite3"

    test_secret = "CASE13-ISOLATED-TEST-SECRET-123456789"

    try:
        # 1. Initialize isolated checkpoint service
        checkpoint_server.DB_PATH = test_checkpoint_db
        checkpoint_server.SECRET = test_secret
        checkpoint_server.initialize_database()

        test_client = CheckpointClient(
            base_url="http://case13-checkpoint.invalid",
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
                base_url="http://case13-checkpoint.invalid",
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
                    method, path, headers, kwargs
                )
            )

        test_client._request = isolated_request

        # 2. Create fresh IAM database
        clone = IAMEventStore(
            database_path=str(test_iam_db),
            integrity_secret=original._secret,
            checkpoint_client=test_client,
        )

        if not clone.verify_integrity():
            raise RuntimeError("Initial isolated integrity failed.")

        print("\nIsolated environment initialized.")
        print("Initial local sequence: 0")
        print("Initial remote sequence:",
              test_client.get_checkpoint()["committed_sequence"])

        # 3. Inject exactly one remote commit failure
        original_commit = test_client.commit
        failure_lock = threading.Lock()
        failure_state = {"injected": False}

        def flaky_commit(*args, **kwargs):
            with failure_lock:
                if not failure_state["injected"]:
                    failure_state["injected"] = True
                    print(
                        "\n[FAULT INJECTION] "
                        "Simulating one checkpoint commit failure."
                    )
                    raise RuntimeError(
                        "CASE13 simulated checkpoint commit failure"
                    )

            return original_commit(*args, **kwargs)

        test_client.commit = flaky_commit

        # 4. Concurrent append workers
        def append_events(worker_id):
            successful_ids = []
            failures = []

            for event_number in range(EVENTS_PER_WORKER):
                try:
                    result = clone.append_authentication_event(
                        action="login_failed",
                        session_id=f"case13-worker-{worker_id}",
                        user_id="case13-test-user",
                        severity="medium",
                    )

                    event_id = (
                        result.get("event_id")
                        if isinstance(result, dict)
                        else getattr(result, "event_id", None)
                    )

                    if not event_id:
                        raise RuntimeError("Missing event ID.")

                    successful_ids.append(event_id)

                except Exception as exc:
                    failures.append(str(exc))

            return successful_ids, failures

        print("\nStarting concurrent workers...")
        print("Workers:", WORKERS)
        print("Events per worker:", EVENTS_PER_WORKER)

        with ThreadPoolExecutor(max_workers=WORKERS) as executor:
            results = list(
                executor.map(append_events, range(WORKERS))
            )

        all_ids = [
            event_id
            for worker_ids, _ in results
            for event_id in worker_ids
        ]

        all_failures = [
            failure
            for _, worker_failures in results
            for failure in worker_failures
        ]

        print("\nConcurrent execution completed.")
        print("Returned event IDs:", len(all_ids))
        print("Append failures:", len(all_failures))
        print("Injected failure occurred:", failure_state["injected"])

        # 5. Restore normal checkpoint commit behavior
        test_client.commit = original_commit

        # 6. Recovery verification
        print("\nRunning recovery verification...")

        integrity_valid = clone.verify_integrity()

        remote = test_client.get_checkpoint()

        remote_sequence = remote["committed_sequence"]
        remote_hmac = remote["committed_hmac"]
        pending_sequence = remote.get("pending_sequence")

        # 7. Inspect local database
        db = sqlite3.connect(test_iam_db)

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

        local_sequence, local_hmac = state

        unique_ids = len(set(all_ids)) == len(all_ids)

        contiguous = (
            sequences == list(range(1, EXPECTED_EVENTS + 1))
        )

        heads_match = (
            local_sequence == remote_sequence
            and local_hmac == remote_hmac
        )

        one_expected_failure = (
            len(all_failures) == 1
            and "checkpoint commit failed" in all_failures[0].lower()
        )

        passed = (
            failure_state["injected"]
            and one_expected_failure
            and len(all_ids) == EXPECTED_EVENTS - 1
            and unique_ids
            and event_count == EXPECTED_EVENTS
            and contiguous
            and local_sequence == EXPECTED_EVENTS
            and heads_match
            and pending_sequence is None
            and integrity_valid
        )

        # 8. Results
        print("\n========== CASE 13 RESULTS ==========")
        print("Expected stored events:", EXPECTED_EVENTS)
        print("Actual stored events:", event_count)
        print("Returned IDs:", len(all_ids))
        print("Unique returned IDs:", unique_ids)
        print("Exactly one injected failure:", one_expected_failure)
        print("Contiguous sequence:", contiguous)
        print("Local sequence:", local_sequence)
        print("Remote sequence:", remote_sequence)
        print("Local/remote HMAC match:", heads_match)
        print("Pending checkpoint:", pending_sequence)
        print("HMAC integrity valid:", integrity_valid)

        print("\nCASE 13:", "PASSED" if passed else "FAILED")

    finally:
        if test_client is not None and "original_commit" in locals():
            test_client.commit = original_commit

        checkpoint_server.DB_PATH = old_db_path
        checkpoint_server.SECRET = old_secret

        clone = None
        test_client = None
        transport = None
        gc.collect()

# 9. Verify real environment unchanged
print("\n========== ORIGINAL ENVIRONMENT CHECK ==========")

original_integrity = original.verify_integrity()
real_after = real_client.get_checkpoint()

original_unchanged = (
    original_integrity
    and real_before["committed_sequence"]
    == real_after["committed_sequence"]
    and real_before["committed_hmac"]
    == real_after["committed_hmac"]
)

print("Original database integrity:", original_integrity)
print("Original checkpoint before:",
      real_before["committed_sequence"])
print("Original checkpoint after:",
      real_after["committed_sequence"])
print("Original environment unchanged:", original_unchanged)

if not original_unchanged:
    raise RuntimeError("Original environment changed.")

if not passed:
    raise RuntimeError("CASE 13 FAILED. Inspect output.")

print("\nCASE 13 COMPLETED SUCCESSFULLY.")
