import json
from pathlib import Path

from app.event_schema import SecurityEvent


LOG_DIR = Path("data/logs")
LOG_FILE = LOG_DIR / "security_events.jsonl"


def log_event(event: SecurityEvent) -> None:
    """
    Store a security event as one JSON object per line.
    """

    LOG_DIR.mkdir(parents=True, exist_ok=True)

    with LOG_FILE.open("a", encoding="utf-8") as file:
        file.write(event.model_dump_json() + "\n")