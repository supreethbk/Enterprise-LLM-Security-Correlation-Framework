
"""Persistent, user-scoped telemetry storage for employee chat sessions.

This store is separate from the IAM integrity event store.
It is ordinary SQLite storage and is not HMAC/checkpoint protected.
"""

from __future__ import annotations

import json
import os
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator, Sequence

from app.event_schema import SecurityEvent


class ChatSecurityEventStore:

    def __init__(
        self,
        database_path: str | Path | None = None,
    ) -> None:

        configured_path = database_path or os.getenv(
            "CHAT_SECURITY_EVENT_DATABASE_PATH",
            "data/chat_security_events.sqlite3",
        )

        self.database_path = Path(configured_path)
        self.database_path.parent.mkdir(
            parents=True,
            exist_ok=True,
        )

        self._initialize()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:

        connection = sqlite3.connect(
            self.database_path,
            timeout=10,
            isolation_level=None,
        )

        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA busy_timeout = 10000")

        try:
            yield connection
        finally:
            connection.close()

    def _initialize(self) -> None:

        with self._connect() as db:
            db.execute("PRAGMA journal_mode = WAL")

            db.execute(
                """
                CREATE TABLE IF NOT EXISTS chat_security_events (
                    sequence_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT NOT NULL UNIQUE,
                    session_id TEXT NOT NULL,
                    user_id TEXT NOT NULL,
                    timestamp TEXT NOT NULL,
                    event_json TEXT NOT NULL
                )
                """
            )

            db.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_chat_security_session_owner
                ON chat_security_events(
                    user_id,
                    session_id,
                    sequence_id
                )
                """
            )

    @staticmethod
    def _validate_scope(
        session_id: str,
        user_id: str,
    ) -> None:

        if not isinstance(session_id, str) or not session_id.strip():
            raise ValueError("Invalid session ID")

        if not isinstance(user_id, str) or not user_id.strip():
            raise ValueError("Invalid user ID")

        if len(session_id) > 256 or len(user_id) > 256:
            raise ValueError(
                "Session ID or user ID exceeds maximum length"
            )

    def append_events(
        self,
        events: Sequence[SecurityEvent],
    ) -> int:
        """Atomically append events belonging to one owner/session."""

        if not isinstance(events, (list, tuple)) or not events:
            raise ValueError(
                "At least one security event is required"
            )

        validated: list[SecurityEvent] = []

        for event in events:
            validated_event = SecurityEvent.model_validate(event)

            self._validate_scope(
                validated_event.session_id,
                validated_event.user_id or "",
            )

            validated.append(validated_event)

        scopes = {
            (event.session_id, event.user_id)
            for event in validated
        }

        if len(scopes) != 1:
            raise ValueError(
                "An event batch must belong to one user and session"
            )

        rows = []

        for event in validated:
            payload = event.model_dump(mode="json")

            rows.append(
                (
                    event.event_id,
                    event.session_id,
                    event.user_id,
                    event.timestamp.isoformat(),
                    json.dumps(
                        payload,
                        separators=(",", ":"),
                        ensure_ascii=False,
                    ),
                )
            )

        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")

            try:
                db.executemany(
                    """
                    INSERT INTO chat_security_events (
                        event_id,
                        session_id,
                        user_id,
                        timestamp,
                        event_json
                    )
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    rows,
                )

            except sqlite3.IntegrityError as exc:
                db.rollback()

                raise ValueError(
                    "Duplicate event ID; no events from this batch were stored"
                ) from exc

            except Exception:
                db.rollback()
                raise

            else:
                db.commit()

        return len(rows)

    def get_session_events(
        self,
        session_id: str,
        user_id: str,
        limit: int = 5000,
    ) -> list[SecurityEvent]:
        """Read chronological events for this exact owner and session."""

        self._validate_scope(session_id, user_id)

        if (
            not isinstance(limit, int)
            or isinstance(limit, bool)
            or not 1 <= limit <= 10000
        ):
            raise ValueError(
                "Limit must be an integer between 1 and 10000"
            )

        with self._connect() as db:
            rows = db.execute(
                """
                SELECT event_json
                FROM (
                    SELECT sequence_id, event_json
                    FROM chat_security_events
                    WHERE session_id = ?
                      AND user_id = ?
                    ORDER BY sequence_id DESC
                    LIMIT ?
                ) AS recent_events
                ORDER BY sequence_id ASC
                """,
                (
                    session_id,
                    user_id,
                    limit,
                ),
            ).fetchall()

        return [
            SecurityEvent.model_validate(
                json.loads(row["event_json"])
            )
            for row in rows
        ]

    def count_session_events(
        self,
        session_id: str,
        user_id: str,
    ) -> int:

        self._validate_scope(session_id, user_id)

        with self._connect() as db:
            row = db.execute(
                """
                SELECT COUNT(*) AS event_count
                FROM chat_security_events
                WHERE session_id = ?
                  AND user_id = ?
                """,
                (
                    session_id,
                    user_id,
                ),
            ).fetchone()

        return int(row["event_count"])
