
"""Persistent, user-scoped conversation storage for the employee LLM app."""

from __future__ import annotations

import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator
from uuid import uuid4


class ConversationNotFound(LookupError):
    """Raised when a conversation does not exist or is not owned by a user."""


class ChatStore:
    """SQLite conversation store. Every read/write is scoped to an owner ID."""

    ALLOWED_ROLES = frozenset({"user", "assistant", "system"})
    MAX_MESSAGE_LENGTH = 20_000
    MAX_TITLE_LENGTH = 120

    def __init__(self, database_path: str | Path | None = None) -> None:
        configured_path = database_path or os.getenv(
            "CHAT_DATABASE_PATH", "data/chat.sqlite3"
        )
        self.database_path = Path(configured_path)
        self.database_path.parent.mkdir(parents=True, exist_ok=True)
        self._initialize()

    @staticmethod
    def _now() -> str:
        return datetime.now(timezone.utc).isoformat()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        connection = sqlite3.connect(
            self.database_path,
            timeout=10,
            isolation_level=None,
        )
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA busy_timeout = 10000")
        try:
            yield connection
        finally:
            connection.close()

    @contextmanager
    def _transaction(self) -> Iterator[sqlite3.Connection]:
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                yield db
            except Exception:
                db.rollback()
                raise
            else:
                db.commit()

    def _initialize(self) -> None:
        with self._connect() as db:
            db.execute("PRAGMA journal_mode = WAL")

            db.execute(
                """
                CREATE TABLE IF NOT EXISTS conversations (
                    conversation_id TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL,
                    title TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )

            db.execute(
                """
                CREATE TABLE IF NOT EXISTS chat_messages (
                    message_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    conversation_id TEXT NOT NULL,
                    role TEXT NOT NULL
                        CHECK (role IN ('user', 'assistant', 'system')),
                    content TEXT NOT NULL CHECK (length(content) > 0),
                    created_at TEXT NOT NULL,
                    FOREIGN KEY (conversation_id)
                        REFERENCES conversations(conversation_id)
                        ON DELETE CASCADE
                )
                """
            )

            db.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_conversations_owner_updated
                ON conversations(user_id, updated_at DESC)
                """
            )

            db.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_chat_messages_conversation
                ON chat_messages(conversation_id, message_id)
                """
            )

    @staticmethod
    def _validate_user_id(user_id: str) -> str:
        if (
            not isinstance(user_id, str)
            or not user_id.strip()
            or len(user_id) > 256
        ):
            raise ValueError("Invalid user ID")
        return user_id

    def create_conversation(
        self,
        user_id: str,
        title: str = "",
    ) -> dict[str, str]:

        user_id = self._validate_user_id(user_id)

        if not isinstance(title, str) or len(title) > self.MAX_TITLE_LENGTH:
            raise ValueError("Invalid conversation title")

        conversation_id = str(uuid4())
        now = self._now()
        title = title.strip()

        with self._transaction() as db:
            db.execute(
                """
                INSERT INTO conversations (
                    conversation_id, user_id, title, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?)
                """,
                (conversation_id, user_id, title, now, now),
            )

        return {
            "conversation_id": conversation_id,
            "user_id": user_id,
            "title": title,
            "created_at": now,
            "updated_at": now,
        }

    def append_message(
        self,
        conversation_id: str,
        user_id: str,
        role: str,
        content: str,
    ) -> dict[str, str | int]:

        user_id = self._validate_user_id(user_id)

        if not isinstance(conversation_id, str) or not conversation_id.strip():
            raise ValueError("Invalid conversation ID")

        if not isinstance(role, str) or role not in self.ALLOWED_ROLES:
            raise ValueError("Invalid message role")

        if not isinstance(content, str) or not content.strip():
            raise ValueError("Message content cannot be empty")

        if len(content) > self.MAX_MESSAGE_LENGTH:
            raise ValueError("Message exceeds maximum length")

        now = self._now()

        with self._transaction() as db:
            owner = db.execute(
                """
                SELECT 1 FROM conversations
                WHERE conversation_id = ? AND user_id = ?
                """,
                (conversation_id, user_id),
            ).fetchone()

            if owner is None:
                raise ConversationNotFound("Conversation not found")

            cursor = db.execute(
                """
                INSERT INTO chat_messages (
                    conversation_id, role, content, created_at
                ) VALUES (?, ?, ?, ?)
                """,
                (conversation_id, role, content, now),
            )

            db.execute(
                """
                UPDATE conversations SET updated_at = ?
                WHERE conversation_id = ? AND user_id = ?
                """,
                (now, conversation_id, user_id),
            )

            message_id = int(cursor.lastrowid)

        return {
            "message_id": message_id,
            "conversation_id": conversation_id,
            "role": role,
            "content": content,
            "created_at": now,
        }

    def get_conversation(
        self,
        conversation_id: str,
        user_id: str,
    ) -> dict[str, str]:

        user_id = self._validate_user_id(user_id)

        with self._connect() as db:
            row = db.execute(
                """
                SELECT conversation_id, user_id, title, created_at, updated_at
                FROM conversations
                WHERE conversation_id = ? AND user_id = ?
                """,
                (conversation_id, user_id),
            ).fetchone()

        if row is None:
            raise ConversationNotFound("Conversation not found")

        return dict(row)

    def list_conversations(
        self,
        user_id: str,
        limit: int = 50,
    ) -> list[dict[str, str]]:

        user_id = self._validate_user_id(user_id)

        if (
            not isinstance(limit, int)
            or isinstance(limit, bool)
            or not 1 <= limit <= 100
        ):
            raise ValueError("Limit must be an integer between 1 and 100")

        with self._connect() as db:
            rows = db.execute(
                """
                SELECT conversation_id, user_id, title, created_at, updated_at
                FROM conversations
                WHERE user_id = ?
                ORDER BY updated_at DESC, conversation_id
                LIMIT ?
                """,
                (user_id, limit),
            ).fetchall()

        return [dict(row) for row in rows]

    def get_messages(
        self,
        conversation_id: str,
        user_id: str,
        limit: int = 100,
    ) -> list[dict[str, str | int]]:

        user_id = self._validate_user_id(user_id)

        if (
            not isinstance(limit, int)
            or isinstance(limit, bool)
            or not 1 <= limit <= 200
        ):
            raise ValueError("Limit must be an integer between 1 and 200")

        with self._connect() as db:
            owner = db.execute(
                """
                SELECT 1 FROM conversations
                WHERE conversation_id = ? AND user_id = ?
                """,
                (conversation_id, user_id),
            ).fetchone()

            if owner is None:
                raise ConversationNotFound("Conversation not found")

            rows = db.execute(
                """
                SELECT message_id, conversation_id, role, content, created_at
                FROM chat_messages
                WHERE conversation_id = ?
                ORDER BY message_id DESC
                LIMIT ?
                """,
                (conversation_id, limit),
            ).fetchall()

        return [dict(row) for row in reversed(rows)]
