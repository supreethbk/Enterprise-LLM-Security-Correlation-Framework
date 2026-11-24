import sqlite3
import hmac
from pathlib import Path

from app.security.iam_event_store import IAMEventStore
from app.security.checkpoint_client import CheckpointClient

DB_PATH = Path("data/iam.sqlite3")
GENESIS_HMAC = "0" * 64


def fail(message):
    raise RuntimeError(message)


# Verify the local chain before trusting it.
store = IAMEventStore(database_path=DB_PATH)

if not store.verify_integrity():
    fail("Local HMAC verification failed. Bootstrap stopped.")

with sqlite3.connect(DB_PATH) as db:
    db.row_factory = sqlite3.Row

    rows = db.execute("""
        SELECT sequence_number, previous_hmac, event_hmac
        FROM iam_security_events
        ORDER BY sequence_number ASC
    """).fetchall()

local_heads = {0: GENESIS_HMAC}

for row in rows:
    local_heads[row["sequence_number"]] = row["event_hmac"]

if not rows:
    fail("No events found. Bootstrap stopped.")

local_sequence = rows[-1]["sequence_number"]
local_hmac = rows[-1]["event_hmac"]

if local_sequence != len(rows):
    fail("Event sequence is not contiguous.")

client = CheckpointClient()

checkpoint = client.get_checkpoint()
print("Initial remote sequence:", checkpoint["committed_sequence"])

for row in rows:
    sequence = row["sequence_number"]
    previous_hmac = row["previous_hmac"]
    event_hmac = row["event_hmac"]

    checkpoint = client.get_checkpoint()

    committed_sequence = checkpoint["committed_sequence"]
    committed_hmac = checkpoint["committed_hmac"]
    pending_sequence = checkpoint["pending_sequence"]

    # Already committed transitions must agree with the local chain.
    if pending_sequence is None and committed_sequence >= sequence:
        if (
            committed_sequence not in local_heads
            or not hmac.compare_digest(
                committed_hmac,
                local_heads[committed_sequence]
            )
        ):
            fail("Remote checkpoint does not match local history.")

        continue

    # Only the immediately next transition can be committed.
    if committed_sequence != sequence - 1:
        fail("Unexpected remote checkpoint sequence.")

    if not hmac.compare_digest(committed_hmac, previous_hmac):
        fail("Remote checkpoint previous HMAC mismatch.")

    # Recover only an exact matching pending transition.
    if pending_sequence is not None:
        if (
            pending_sequence != sequence
            or checkpoint["pending_hmac"] != event_hmac
            or checkpoint["pending_previous_hmac"] != previous_hmac
        ):
            fail("Unexpected pending transition. Manual inspection required.")

    # Prepare is idempotent for an exact matching pending transition.
    client.prepare(
        expected_sequence=committed_sequence,
        expected_hmac=committed_hmac,
        new_sequence=sequence,
        new_hmac=event_hmac,
    )

    client.commit(
        sequence=sequence,
        event_hmac=event_hmac,
    )

    print("Committed external checkpoint:", sequence)

# Verify final remote state.
final_checkpoint = client.get_checkpoint()

if (
    final_checkpoint["committed_sequence"] != local_sequence
    or not hmac.compare_digest(
        final_checkpoint["committed_hmac"],
        local_hmac
    )
    or final_checkpoint["pending_sequence"] is not None
):
    fail("Final external checkpoint verification failed.")

print("\nBOOTSTRAP SUCCESSFUL")
print("Local sequence:", local_sequence)
print("Remote sequence:", final_checkpoint["committed_sequence"])
print("Local and remote HMAC match:", True)
