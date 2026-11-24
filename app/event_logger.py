import json
import os
from pathlib import Path

from app.event_schema import SecurityEvent


LOG_DIR = Path("data/logs")
LOG_FILE = LOG_DIR / "security_events.jsonl"


def _log_file() -> Path:
    """Default path, overridable with SECURITY_EVENT_LOG_PATH (e.g. tests)."""

    configured = os.getenv("SECURITY_EVENT_LOG_PATH")

    return Path(configured) if configured else LOG_FILE


def log_event(event: SecurityEvent) -> None:
    """
    Store a security event as one JSON object per line.
    """

    log_file = _log_file()
    log_file.parent.mkdir(parents=True, exist_ok=True)

    with log_file.open("a", encoding="utf-8") as file:
        file.write(event.model_dump_json() + "\n")
