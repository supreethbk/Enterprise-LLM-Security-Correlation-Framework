import os
import sys
import hmac
import sqlite3
from pathlib import Path

# Ensure the project root is importable.
PROJECT_ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(PROJECT_ROOT))

from app.security.iam_event_store import IAMEventStore
from app.security.checkpoint_client import CheckpointClient

db_path = Path(os.environ["IAM_DATABASE_PATH"]).resolve()

store = object.__new__(IAMEventStore)
store.database_path = db_path
store.checkpoint_client = None
store._secret = os.environ["IAM_EVENT_INTEGRITY_SECRET"].encode("utf-8")

print("IAM database:", db_path)

connection = sqlite3.connect(
    db_path.as_uri() + "?mode=ro",
    uri=True
)
connection.row_factory = sqlite3.Row
connection.execute("PRAGMA query_only = ON")

try:
    state = connection.execute("""
        SELECT last_sequence, last_hmac
        FROM iam_event_integrity_state
        WHERE state_id = 1
    """).fetchone()

    stats = connection.execute("""
        SELECT COUNT(*) AS event_count,
               COALESCE(MAX(sequence_number), 0) AS max_sequence
        FROM iam_security_events
    """).fetchone()

    print("\n--- LOCAL DATABASE ---")
    print("Event count:", stats["event_count"])
    print("Maximum event sequence:", stats["max_sequence"])

    if state is None:
        raise RuntimeError("Local integrity state is missing")

    print("Stored local sequence:", state["last_sequence"])
    print("Local HMAC format valid:", store._valid_hmac(state["last_hmac"]))

    local_valid = store._verify_local_integrity_db(connection)
    print("Local HMAC chain verification:", local_valid)

    local_sequence, local_hmac = store._get_local_head(connection)

    print("\n--- REMOTE CHECKPOINT ---")

    client = CheckpointClient(
        base_url=os.environ["CHECKPOINT_SERVICE_URL"],
        secret=os.environ["CHECKPOINT_API_SECRET"]
    )

    remote = client.get_checkpoint()

    remote_sequence = remote.get("committed_sequence")
    remote_hmac = remote.get("committed_hmac")

    print("Remote committed sequence:", remote_sequence)
    print("Remote HMAC format valid:", store._valid_hmac(remote_hmac))

    print("\n--- COMPARISON ---")
    print("Sequence matches:", local_sequence == remote_sequence)

    print(
        "Committed HMAC matches:",
        isinstance(remote_hmac, str)
        and hmac.compare_digest(local_hmac, remote_hmac)
    )

    print("Remote pending sequence:", remote.get("pending_sequence"))

finally:
    connection.close()
