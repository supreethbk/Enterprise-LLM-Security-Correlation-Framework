import sqlite3
from pathlib import Path
from app.security.iam_event_store import IAMEventStore

database = Path("data/iam.sqlite3")

store = IAMEventStore(database_path=database)

print("LOCAL HMAC VERIFICATION:", store.verify_integrity())

with sqlite3.connect(database) as db:
    db.row_factory = sqlite3.Row

    state = db.execute("""
        SELECT last_sequence, last_hmac
        FROM iam_event_integrity_state
        WHERE state_id = 1
    """).fetchone()

    print("MIGRATED EVENT COUNT:",
          db.execute("SELECT COUNT(*) FROM iam_security_events").fetchone()[0])

    print("LOCAL CHECKPOINT:")
    print("Sequence:", state["last_sequence"])
    print("HMAC:", state["last_hmac"])

    print("\nEVENT CHAIN:")
    rows = db.execute("""
        SELECT sequence_number, event_id, previous_hmac, event_hmac
        FROM iam_security_events
        ORDER BY sequence_number
    """).fetchall()

    for row in rows:
        print(dict(row))

key_path = Path(str(database) + ".integrity.key")

print("\nINTEGRITY KEY EXISTS:", key_path.exists())
if key_path.exists():
    print("INTEGRITY KEY BYTES:", key_path.stat().st_size)
