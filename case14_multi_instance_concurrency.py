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

print("\n========== CASE 14: MULTI-INSTANCE CONCURRENCY ==========\n")


# ---------------------------------------------------------
# 1. Verify original environment before testing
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
    raise RuntimeError("Could not locate original IAMEventStore.")

if not original.verify_integrity():
    raise RuntimeError("Original IAM database integrity failed.")

real_client = CheckpointClient()
real_before = real_client.get_checkpoint()

print("Original database integrity: True")
print("Original checkpoint sequence:",
      real_before["committed_sequence"])


# ---------------------------------------------------------
# 2. Prepare isolated test environment
# ---------------------------------------------------------

old_db_path = checkpoint_server.DB_PATH
old_secret = checkpoint_server.SECRET

clients = []
stores = []
transports = []

passed = False

with tempfile.TemporaryDirectory(prefix="case14_") as temp_dir:

    temp_path = Path(temp_dir)

    test_checkpoint_db = temp_path / "checkpoint.sqlite3"
    test_iam_db = temp_path / "iam.sqlite3"

    test_secret = "CASE14-ISOLATED-TEST-SECRET-123456789"

    try:
        checkpoint_server.DB_PATH = test_checkpoint_db
        checkpoint_server.SECRET = test_secret

        checkpoint_server.initialize_database()

        # -------------------------------------------------
        # 3. Build independent checkpoint clients
        # -------------------------------------------------

        def create_isolated_client():

            client = CheckpointClient(
                base_url="http://case14-checkpoint.invalid",
                secret=test_secret,
            )

            transport = httpx.ASGITransport(
                app=checkpoint_server.app
            )

            async def async_request(
                method, path, headers, kwargs
            ):
                async with httpx.AsyncClient(
                    transport=transport,
                    base_url="http://case14-checkpoint.invalid",
                    timeout=client.timeout,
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
                headers["X-Checkpoint-Secret"] = client.secret

                return asyncio.run(
                    async_request(
                        method,
                        path,
                        headers,
                        kwargs,
                    )
                )

            client._request = isolated_request

            clients.append(client)
            transports.append(transport)

            return client

        client_a = create_isolated_client()
        client_b = create_isolated_client()

        # -------------------------------------------------
        # 4. Create two independent stores on SAME database
        # -------------------------------------------------

        store_a = IAMEventStore(
            database_path=str(test_iam_db),
            integrity_secret=original._secret,
            checkpoint_client=client_a,
        )

        store_b = IAMEventStore(
            database_path=str(test_iam_db),
            integrity_secret=original._secret,
            checkpoint_client=client_b,
        )

        stores.extend([store_a, store_b])

        if not store_a.verify_integrity():
            raise RuntimeError("Store A initial integrity failed.")

        if not store_b.verify_integrity():
            raise RuntimeError("Store B initial integrity failed.")

        initial_remote = client_a.get_checkpoint()

        print("\nTwo independent IAMEventStore instances created.")
        print("Shared IAM database:", test_iam_db.name)
        print("Shared checkpoint database:", test_checkpoint_db.name)
        print("Initial local sequence: 0")
        print("Initial remote sequence:",
              initial_remote["committed_sequence"])

        # Confirm both instances point to the same database.
        if store_a.database_path.resolve() != store_b.database_path.resolve():
            raise RuntimeError("Stores do not share the same database.")

        # -------------------------------------------------
        # 5. Concurrent writers using separate instances
        # -------------------------------------------------

        def append_events(worker_id):

            selected_store = (
                store_a if worker_id % 2 == 0 else store_b
            )

            event_ids = []

            for event_number in range(EVENTS_PER_WORKER):

                result = selected_store.append_authentication_event(
                    action="login_failed",
                    session_id=f"case14-worker-{worker_id}",
                    user_id="case14-test-user",
                    severity="medium",
                )

                event_id = (
                    result.get("event_id")
                    if isinstance(result, dict)
                    else getattr(result, "event_id", None)
                )

                if not event_id:
                    raise RuntimeError(
                        f"Worker {worker_id}: missing event ID."
                    )

                event_ids.append(event_id)

            return event_ids

        print("\nStarting concurrent writers...")
        print("Total workers:", WORKERS)
        print("Workers using Store A:", 4)
        print("Workers using Store B:", 4)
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
        # 6. Verify local database
        # -------------------------------------------------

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

        # -------------------------------------------------
        # 7. Verify external checkpoint
        # -------------------------------------------------

        remote_a = client_a.get_checkpoint()
        remote_b = client_b.get_checkpoint()

        remote_sequence_a = remote_a["committed_sequence"]
        remote_sequence_b = remote_b["committed_sequence"]

        remote_hmac_a = remote_a["committed_hmac"]
        remote_hmac_b = remote_b["committed_hmac"]

        pending_a = remote_a.get("pending_sequence")
        pending_b = remote_b.get("pending_sequence")

        unique_ids = (
            len(all_event_ids) == EXPECTED_EVENTS
            and len(set(all_event_ids)) == EXPECTED_EVENTS
        )

        contiguous = (
            sequences == list(range(1, EXPECTED_EVENTS + 1))
        )

        remote_clients_match = (
            remote_sequence_a == remote_sequence_b
            and remote_hmac_a == remote_hmac_b
        )

        local_remote_match = (
            local_sequence == remote_sequence_a
            and local_hmac == remote_hmac_a
        )

        integrity_a = store_a.verify_integrity()
        integrity_b = store_b.verify_integrity()

        # Read final checkpoint state after both integrity checks.
        final_remote = client_a.get_checkpoint()

        no_pending = (
            final_remote.get("pending_sequence") is None
            and final_remote.get("pending_hmac") is None
            and final_remote.get("pending_previous_hmac") is None
        )

        # -------------------------------------------------
        # 8. Results
        # -------------------------------------------------

        print("\n========== CASE 14 RESULTS ==========")

        print("Expected events:", EXPECTED_EVENTS)
        print("Returned event IDs:", len(all_event_ids))
        print("Stored events:", event_count)

        print("Unique event IDs:", unique_ids)
        print("Contiguous sequence numbers:", contiguous)

        print("Local sequence:", local_sequence)
        print("Remote sequence A:", remote_sequence_a)
        print("Remote sequence B:", remote_sequence_b)

        print("Remote clients agree:", remote_clients_match)
        print("Local/remote HMAC match:", local_remote_match)

        print("Pending checkpoint A:", pending_a)
        print("Pending checkpoint B:", pending_b)
        print("No pending checkpoint after verification:", no_pending)

        print("Store A integrity:", integrity_a)
        print("Store B integrity:", integrity_b)

        passed = (
            len(all_event_ids) == EXPECTED_EVENTS
            and event_count == EXPECTED_EVENTS
            and unique_ids
            and contiguous
            and local_sequence == EXPECTED_EVENTS
            and remote_sequence_a == EXPECTED_EVENTS
            and remote_sequence_b == EXPECTED_EVENTS
            and remote_clients_match
            and local_remote_match
            and no_pending
            and integrity_a
            and integrity_b
        )

        print("\nCASE 14:", "PASSED" if passed else "FAILED")

    finally:
        # Restore the checkpoint service configuration.
        checkpoint_server.DB_PATH = old_db_path
        checkpoint_server.SECRET = old_secret

        stores.clear()
        clients.clear()
        transports.clear()

        gc.collect()


# ---------------------------------------------------------
# 9. Verify original environment is unchanged
# ---------------------------------------------------------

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
    raise RuntimeError("Original environment verification failed.")

if not passed:
    raise RuntimeError("CASE 14 FAILED. Inspect the output.")

print("\nCASE 14 COMPLETED SUCCESSFULLY.")
