import sqlite3

db = sqlite3.connect("data/iam.sqlite3")

print("TABLES:")
print(db.execute(
    "SELECT name FROM sqlite_master WHERE type='table'"
).fetchall())

print("\nEVENT COUNT:")
try:
    print(db.execute(
        "SELECT COUNT(*) FROM iam_security_events"
    ).fetchone())
except sqlite3.Error as e:
    print("Error:", e)

print("\nINTEGRITY STATE:")
try:
    print(db.execute(
        "SELECT * FROM iam_event_integrity_state"
    ).fetchall())
except sqlite3.Error as e:
    print("Error:", e)

db.close()
