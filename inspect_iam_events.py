import sqlite3

db = sqlite3.connect("data/iam.sqlite3")
db.row_factory = sqlite3.Row

print("EVENT TABLE COLUMNS:")
for row in db.execute(
    "PRAGMA table_info(iam_security_events)"
):
    print(dict(row))

print("\nEXISTING EVENTS:")
for row in db.execute(
    "SELECT * FROM iam_security_events"
):
    event = dict(row)

    # Do not display sensitive metadata.
    if "metadata_json" in event:
        event["metadata_json"] = "[REDACTED]"

    print(event)

db.close()
